/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::AuthResult;
use crate::{
    core::{Session, SessionAddress, SessionData, State},
    inbound::{dkim::DkimSign, milter::Modification, session::INSUFFICIENT_STORAGE},
    queue::{
        self, FROM_VERIFIED_RETURN_PATH, Message, MessageSource, MessageWrapper, Metadata,
        QueueEnvelope, RCPT_RELEASE_UNCHECKED, RCPT_SPAM_MASK,
        dsn::PropagateDsn,
        quota::HasQueueQuota,
        rcpt_spam_flag,
        spool::{QueueOutcome, QueueParams},
    },
    reporting::analysis::{AnalyzeReport, ReportData},
    scripts::ScriptResult,
};
use common::{
    config::{
        mailstore::spamfilter::{SpamFilterAction, spam_status},
        smtp::{
            auth::VerifyStrategy,
            queue::{QueueExpiry, QueueName},
            session::Stage,
        },
    },
    expr::{Bump, Variable as ExprVariable},
    network::SessionStream,
    scripts::ScriptModification,
};
use compact_str::{CompactString, ToCompactString};
use mail_auth::{
    AuthenticatedMessage, AuthenticationResults, Dkim2Result, DkimResult, DmarcResult, ReceivedSpf,
    SpfOutput, SpfResult,
    crypto::Algorithm,
    dkim::DkimError,
    dkim2::{Dkim2Dsn, Dkim2DsnFailure, Envelope as Dkim2Envelope},
    dmarc::{self, verify::DmarcParameters},
    headers::HeaderWriter,
    spf::verify::SpfParameters,
};
use mail_builder::headers::{Header, date::Date, message_id::generate_message_id_header};
use mail_parser::{AddressList, MessageParser, PartKind, thread_name};
use registry::schema::structs::Rate;
use sieve::{Envelope, runtime::Variable};
use smtp_proto::{
    MAIL_BY_RETURN, MAIL_SMTPUTF8, RCPT_NOTIFY_DELAY, RCPT_NOTIFY_FAILURE, RCPT_NOTIFY_NEVER,
    RCPT_NOTIFY_SUCCESS,
};
use std::{
    borrow::Cow,
    io::Write,
    time::{Instant, SystemTime},
};
use trc::{LimitEvent, SmtpEvent, SpamEvent};
use utils::DomainPart;

const PROCESSING_MEMORY_FACTOR: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageOrigin {
    Client,
    Internal,
    Submission { account_id: u32 },
}

impl MessageOrigin {
    fn metadata(self) -> Option<Metadata> {
        match self {
            MessageOrigin::Submission { account_id } => Some(Metadata::Submission { account_id }),
            MessageOrigin::Client | MessageOrigin::Internal => None,
        }
    }
}

impl<T: SessionStream> Session<T> {
    pub async fn queue_message(&mut self, origin: MessageOrigin) -> Cow<'static, [u8]> {
        // Parse message
        let raw_message = std::mem::take(&mut self.data.message);
        let _message_memory = match self.data.message_memory.take() {
            Some(mut memory) => {
                let required = (raw_message.len() as u64).saturating_mul(PROCESSING_MEMORY_FACTOR);
                if !memory.reserve_to(required) {
                    trc::event!(
                        Limit(LimitEvent::MemoryBudget),
                        SpanId = self.data.session_id,
                        Size = required,
                        Limit = memory.limit(),
                    );

                    return INSUFFICIENT_STORAGE.into();
                }
                Some(memory)
            }
            None => None,
        };
        let parsed_message = match MessageParser::new()
            .parse(&raw_message)
            .filter(|p| p.headers().has_known())
        {
            Some(parsed_message) => parsed_message,
            None => {
                trc::event!(
                    Smtp(SmtpEvent::MessageParseFailed),
                    SpanId = self.data.session_id,
                );

                return (&b"550 5.7.7 Failed to parse message.\r\n"[..]).into();
            }
        };

        if origin == MessageOrigin::Client
            && let Err(err) = self
                .server
                .core
                .email
                .limits
                .validate_header_section(&parsed_message)
        {
            trc::event!(
                Smtp(SmtpEvent::MessageTooLarge),
                SpanId = self.data.session_id,
                Details = err.to_string(),
            );

            return (&b"552 5.3.4 Message header too large.\r\n"[..]).into();
        }

        // Authenticate message
        let mut auth_message = AuthenticatedMessage::from_parsed(
            &parsed_message,
            &raw_message,
            self.server.core.smtp.mail_auth.dkim.strict,
        );
        let has_date_header = auth_message.has_date_header();
        let has_message_id_header = auth_message.has_message_id_header();

        // Loop detection
        let dc = &self.server.core.smtp.session.data;
        let ac = &self.server.core.smtp.mail_auth;
        let rc = &self.server.core.smtp.report;
        if auth_message.received_headers_count()
            > self.eval_if(&dc.max_received_headers).await.unwrap_or(50)
        {
            trc::event!(
                Smtp(SmtpEvent::LoopDetected),
                SpanId = self.data.session_id,
                Total = auth_message.received_headers_count(),
            );

            return (&b"450 4.4.6 Too many Received headers. Possible loop detected.\r\n"[..])
                .into();
        }

        // Verify DKIM
        let dkim = self
            .eval_if(&ac.dkim.verify)
            .await
            .unwrap_or(VerifyStrategy::Relaxed);
        let dmarc = self
            .eval_if(&ac.dmarc.verify)
            .await
            .unwrap_or(VerifyStrategy::Relaxed);
        let dkim_output = if dkim.verify() || dmarc.verify() {
            // Remove insecure DKIM signatures before verification
            auth_message.retain_dkim_signatures(|signature| {
                if signature.a == Algorithm::RsaSha1
                    || (signature.a == Algorithm::RsaSha256 && signature.b.len() < 128)
                {
                    Err(DkimError::UnsupportedAlgorithm)
                } else {
                    Ok(())
                }
            });

            let time = Instant::now();
            let dkim_output = self
                .server
                .core
                .smtp
                .resolvers
                .dns
                .verify_dkim(self.server.inner.cache.build_auth_parameters(&auth_message))
                .await;
            let pass = dkim_output
                .iter()
                .any(|d| matches!(d.result(), DkimResult::Pass));
            let strict = dkim.is_strict();
            let rejected = strict && !pass;

            // Send reports for failed signatures
            if let Some(rate) = self.eval_if::<Rate>(&rc.dkim.send).await {
                for output in &dkim_output {
                    if let Some(rcpt) = output.report_address() {
                        self.send_dkim_report(rcpt, &auth_message, &rate, rejected, output)
                            .await;
                    }
                }
            }

            trc::event!(
                Smtp(if pass {
                    SmtpEvent::DkimPass
                } else {
                    SmtpEvent::DkimFail
                }),
                SpanId = self.data.session_id,
                Strict = strict,
                Result = dkim_output.iter().map(trc::Error::from).collect::<Vec<_>>(),
                Elapsed = time.elapsed(),
            );

            if rejected {
                // 'Strict' mode violates the advice of Section 6.1 of RFC6376
                return if dkim_output
                    .iter()
                    .any(|d| matches!(d.result(), DkimResult::TempError(_)))
                {
                    (&b"451 4.7.20 No passing DKIM signatures found.\r\n"[..]).into()
                } else {
                    (&b"550 5.7.20 No passing DKIM signatures found.\r\n"[..]).into()
                };
            }

            dkim_output
        } else {
            vec![]
        };

        // naMailu fork: DKIM evidence for the header From, used by the MTA hook as
        // the allowlist fallback when forwarding breaks SPF of the original sender.
        // The DATA hook below sees the same, unmodified message.
        self.data.dkim_verified_from = crate::inbound::hooks::message::dkim_verified_from(
            auth_message.from_addresses(),
            &dkim_output,
        );

        // Verify ARC
        let arc = self
            .eval_if(&ac.arc.verify)
            .await
            .unwrap_or(VerifyStrategy::Relaxed);
        let arc_output = if arc.verify() {
            let time = Instant::now();
            let arc_output = self
                .server
                .core
                .smtp
                .resolvers
                .dns
                .verify_arc(self.server.inner.cache.build_auth_parameters(&auth_message))
                .await;

            let strict = arc.is_strict();
            let pass = matches!(arc_output.result(), DkimResult::Pass | DkimResult::None);

            trc::event!(
                Smtp(if pass {
                    SmtpEvent::ArcPass
                } else {
                    SmtpEvent::ArcFail
                }),
                SpanId = self.data.session_id,
                Strict = strict,
                Result = trc::Error::from(arc_output.result()),
                Elapsed = time.elapsed(),
            );

            if strict && !pass {
                return if matches!(arc_output.result(), DkimResult::TempError(_)) {
                    (&b"451 4.7.29 ARC validation failed.\r\n"[..]).into()
                } else {
                    (&b"550 5.7.29 ARC validation failed.\r\n"[..]).into()
                };
            }

            arc_output.into()
        } else {
            None
        };

        // Verify DKIM2
        let mail_from = self.data.mail_from.as_ref().unwrap();
        let has_dkim2_fields = !auth_message.dkim2_signatures().is_empty()
            || !auth_message.dkim2_instances().is_empty()
            || auth_message.has_dkim2_errors();
        let dkim2_output = if (dkim.verify() || dmarc.verify()) && has_dkim2_fields {
            // Discard forged DKIM2-signed delivery status notifications
            if dkim.verify()
                && !auth_message.dkim2_signatures().is_empty()
                && let Some(dsn) =
                    parse_dkim2_dsn(&parsed_message, &auth_message, raw_message.as_slice())
            {
                match self
                    .server
                    .core
                    .smtp
                    .resolvers
                    .dns
                    .verify_dkim2_dsn(
                        self.server.inner.cache.build_auth_parameters(&dsn),
                        Dkim2Envelope {
                            mail_from: &mail_from.address,
                            rcpt_to: self.data.rcpt_to.iter().map(|r| r.address.as_str()),
                        },
                    )
                    .await
                {
                    Err(failure)
                        if matches!(
                            failure,
                            Dkim2DsnFailure::DsnChainFailed
                                | Dkim2DsnFailure::ReturnedChainFailed
                                | Dkim2DsnFailure::NotAligned
                        ) || (failure == Dkim2DsnFailure::TempError && dkim.is_strict()) =>
                    {
                        trc::event!(
                            Smtp(SmtpEvent::Dkim2DsnRejected),
                            SpanId = self.data.session_id,
                            From = CompactString::from(&mail_from.address),
                            To = self
                                .data
                                .rcpt_to
                                .iter()
                                .map(|rcpt| trc::Value::from(CompactString::from(&rcpt.address)))
                                .collect::<Vec<_>>(),
                            Details = failure.to_compact_string(),
                        );

                        self.data.messages_sent += 1;
                        return if failure == Dkim2DsnFailure::TempError {
                            (b"451 4.7.5 Unable to verify DKIM2 DSN, try again later.\r\n"[..])
                                .into()
                        } else {
                            (b"550 5.7.1 DSN rejected due to DKIM2 verification failure.\r\n"[..])
                                .into()
                        };
                    }
                    Ok(_) if self.data.rcpt_to.len() == 1 => {
                        if let Some(outcome) = self
                            .server
                            .propagate_dkim2_dsn(
                                &parsed_message,
                                dsn.returned.as_ref(),
                                self.data.session_id,
                            )
                            .await
                        {
                            return match outcome {
                                QueueOutcome::Queued => {
                                    self.data.messages_sent += 1;
                                    (b"250 2.0.0 DSN forwarded to the previous hop.\r\n"[..]).into()
                                }
                                QueueOutcome::QuotaExceeded => {
                                    (b"452 4.3.1 Mail system full, try again later.\r\n"[..]).into()
                                }
                                QueueOutcome::Failed => {
                                    (b"451 4.3.5 Unable to forward DSN, try again later.\r\n"[..])
                                        .into()
                                }
                            };
                        }
                    }
                    _ => {}
                }
            }

            let time = Instant::now();
            let output = self
                .server
                .core
                .smtp
                .resolvers
                .dns
                .verify_dkim2(
                    self.server.inner.cache.build_auth_parameters(&auth_message),
                    Dkim2Envelope {
                        mail_from: &mail_from.address,
                        rcpt_to: self.data.rcpt_to.iter().map(|r| r.address.as_str()),
                    },
                )
                .await;

            if !matches!(output.result(), Dkim2Result::None) {
                trc::event!(
                    Smtp(if matches!(output.result(), Dkim2Result::Pass) {
                        SmtpEvent::Dkim2Pass
                    } else {
                        SmtpEvent::Dkim2Fail
                    }),
                    SpanId = self.data.session_id,
                    Result = trc::Error::from(&output),
                    Elapsed = time.elapsed(),
                );
            }

            if dkim.is_strict()
                && matches!(output.result(), Dkim2Result::TempError(_))
                && self
                    .server
                    .eval_signers(&ac.dkim.sign, self, self.data.session_id)
                    .await
                    .is_some_and(|signers| signers.dkim2.is_some())
                && self
                    .server
                    .has_remote_domain(self.data.rcpt_to.iter().map(|rcpt| rcpt.domain.as_str()))
                    .await
            {
                return (b"451 4.7.5 Unable to verify DKIM2 signatures, try again later.\r\n"[..])
                    .into();
            }

            Some(output)
        } else {
            None
        };

        // Build authentication results header
        let mut auth_results = AuthenticationResults::new(&self.hostname);
        if !dkim_output.is_empty() {
            auth_results =
                auth_results.with_dkim_results(&dkim_output, auth_message.first_from_address())
        }
        if let Some(dkim2_output) = &dkim2_output
            && (!matches!(dkim2_output.result(), Dkim2Result::None)
                || !dkim2_output.chain().is_empty())
        {
            auth_results = auth_results.with_dkim2_result(dkim2_output);
        }
        if let Some(spf_ehlo) = &self.data.spf_ehlo {
            auth_results = auth_results.with_spf_result(
                spf_ehlo,
                &SpfParameters::helo(self.data.remote_ip, &self.data.helo_domain, &self.hostname),
            );
        }
        if let Some(spf_mail_from) = &self.data.spf_mail_from {
            auth_results = auth_results.with_spf_result(
                spf_mail_from,
                &SpfParameters::mail_from(
                    self.data.remote_ip,
                    &self.data.helo_domain,
                    &self.hostname,
                    &mail_from.address,
                ),
            );
        }
        if let Some(iprev) = &self.data.iprev {
            auth_results = auth_results.with_iprev_result(iprev, self.data.remote_ip);
        }

        // Verify DMARC
        let is_report = !self.is_authenticated() && self.is_report();
        let (dmarc_result, dmarc_policy) = if dmarc.verify() {
            {
                let synthetic_spf;
                let spf_output = match &self.data.spf_mail_from {
                    Some(spf_output) => spf_output,
                    None => {
                        synthetic_spf = SpfOutput::new(String::new()).with_result(SpfResult::None);
                        &synthetic_spf
                    }
                };
                let time = Instant::now();
                let dmarc_output =
                    self.server
                        .core
                        .smtp
                        .resolvers
                        .dns
                        .verify_dmarc(self.server.inner.cache.build_auth_parameters(
                            DmarcParameters {
                                message: &auth_message,
                                dkim_output: &dkim_output,
                                dkim2_output: dkim2_output.as_ref(),
                                mail_from_domain: if !mail_from.domain.is_empty() {
                                    &mail_from.domain
                                } else {
                                    &self.data.helo_domain
                                },
                                spf_output,
                            },
                        ))
                        .await;

                if origin == MessageOrigin::Client
                    && !self.is_authenticated()
                    && dmarc_output.domain().is_empty()
                    && let Some((author_domain, other_domain)) =
                        conflicting_author_domains(parsed_message.all_from())
                {
                    trc::event!(
                        Smtp(SmtpEvent::MultipleFromDomains),
                        SpanId = self.data.session_id,
                        Domain = vec![
                            trc::Value::String(author_domain.as_ref().into()),
                            trc::Value::String(other_domain.as_ref().into()),
                        ],
                    );

                    return (&b"550 5.7.1 Multiple author domains in From header are not allowed.\r\n"[..])
                        .into();
                }

                let dmarc_result = dmarc_output.result();
                let pass = dmarc_result == DmarcResult::Pass;
                let strict = dmarc.is_strict();
                let is_temp_fail = matches!(dmarc_result, DmarcResult::TempError(_));
                let rejected = strict
                    && dmarc_output.policy() == dmarc::Policy::Reject
                    && (is_temp_fail || matches!(dmarc_result, DmarcResult::Fail(_)));

                // Add to DMARC output to the Authentication-Results header
                auth_results = auth_results.with_dmarc_result(&dmarc_output);
                let dmarc_policy = dmarc_output.policy();

                trc::event!(
                    Smtp(if pass {
                        SmtpEvent::DmarcPass
                    } else {
                        SmtpEvent::DmarcFail
                    }),
                    SpanId = self.data.session_id,
                    Strict = strict,
                    Domain = CompactString::from(dmarc_output.domain()),
                    Policy = dmarc_policy.to_compact_string(),
                    Result = trc::Error::from(&dmarc_result),
                    Elapsed = time.elapsed(),
                );

                // Send DMARC report
                if dmarc_output.requests_reports() && !is_report && !(rejected && is_temp_fail) {
                    self.send_dmarc_report(
                        &auth_message,
                        &auth_results,
                        rejected,
                        dmarc_output,
                        &dkim_output,
                        dkim2_output.as_ref(),
                        &arc_output,
                    )
                    .await;
                }

                if rejected {
                    return if is_temp_fail {
                        (&b"451 4.7.1 Email temporarily rejected per DMARC policy.\r\n"[..]).into()
                    } else {
                        (&b"550 5.7.1 Email rejected per DMARC policy.\r\n"[..]).into()
                    };
                }

                (dmarc_result.into(), dmarc_policy.into())
            }
        } else {
            (None, None)
        };

        // Analyze reports
        if is_report && ReportData::is_present(&parsed_message) {
            if !rc.analysis.forward {
                self.data
                    .rcpt_to
                    .retain(|rcpt| !rc.analysis.is_report_address(rcpt.orig_address()));
            }

            if self.data.rcpt_to.is_empty() {
                self.server
                    .analyze_report(parsed_message.into_owned(), self.data.session_id);
                self.data.messages_sent += 1;
                return (b"250 2.0.0 Message queued for delivery.\r\n"[..]).into();
            } else {
                self.server
                    .analyze_report(parsed_message.clone().into_owned(), self.data.session_id);
            }
        }

        // Add Received header
        let message_id = self.server.inner.data.queue_id_gen.generate();
        let mut headers = Vec::with_capacity(64);
        if self.eval_if(&dc.add_received).await.unwrap_or(true) {
            self.write_received(&mut headers, message_id)
        }

        // Add authentication results header
        if self.eval_if(&dc.add_auth_results).await.unwrap_or(true) {
            auth_results.write_header(&mut headers);
        }

        // Add Received-SPF header
        if let Some(spf_output) = &self.data.spf_mail_from
            && self.eval_if(&dc.add_received_spf).await.unwrap_or(true)
        {
            ReceivedSpf::new(
                spf_output,
                &SpfParameters::mail_from(
                    self.data.remote_ip,
                    &self.data.helo_domain,
                    &self.hostname,
                    &mail_from.address_lcase,
                ),
            )
            .write_header(&mut headers);
        }

        // Run SPAM filter
        let mut train_spam = None;
        let mut spam_result = None;
        self.data.spam_score = None;
        self.data.spam_tags = None;
        if self.server.core.spam.enabled && self.eval_if(&dc.spam_filter).await.unwrap_or(true) {
            match self
                .spam_classify(
                    &parsed_message,
                    &dkim_output,
                    dkim2_output.as_ref(),
                    (&arc_output).into(),
                    dmarc_result.as_ref(),
                    dmarc_policy.as_ref(),
                )
                .await
            {
                SpamFilterAction::Allow(score) => {
                    // Add headers
                    headers.extend_from_slice(score.headers.as_bytes());
                    train_spam = score.train_spam.map(|is_spam| {
                        (
                            is_spam,
                            thread_name(parsed_message.subject().unwrap_or_default()).to_string(),
                        )
                    });
                    let scores = &self.server.core.spam.scores;
                    spam_result = Some((score.score, scores.spam_percentage(score.score)));
                    // naMailu fork: the score also goes to the DATA hook.
                    self.data.spam_score = Some(score.score);

                    // Add scores for local recipients
                    for (user_score, recipient) in
                        score.results.into_iter().zip(self.data.rcpt_to.iter_mut())
                    {
                        recipient.flags = (recipient.flags & !RCPT_SPAM_MASK)
                            | rcpt_spam_flag(scores.spam_percentage(user_score));
                    }
                }
                SpamFilterAction::Discard => {
                    trc::event!(
                        Spam(SpamEvent::Classify),
                        SpanId = self.data.session_id,
                        QueueId = message_id,
                        Result = "discard",
                        Reason = "Message discarded due to excessive spam score.",
                    );

                    self.data.messages_sent += 1;
                    return (b"250 2.0.0 Message queued for delivery.\r\n"[..]).into();
                }
                SpamFilterAction::Reject => {
                    trc::event!(
                        Spam(SpamEvent::Classify),
                        SpanId = self.data.session_id,
                        QueueId = message_id,
                        Result = "reject",
                        Reason = "Message rejected due to excessive spam score.",
                    );

                    self.data.messages_sent += 1;
                    return (b"550 5.7.1 Message rejected due to excessive spam score.\r\n"[..])
                        .into();
                }
                SpamFilterAction::Disabled => {}
            }
        }

        // naMailu fork: authenticated sessions are not classified above; score them
        // for the MTA hook only (see `spam_score_outgoing`).
        if self.is_authenticated()
            && self.server.core.spam.enabled
            && self.eval_if(&dc.spam_filter).await.unwrap_or(true)
            && let Some((score, tags)) = self
                .spam_score_outgoing(
                    &parsed_message,
                    &dkim_output,
                    dkim2_output.as_ref(),
                    (&arc_output).into(),
                    dmarc_result.as_ref(),
                    dmarc_policy.as_ref(),
                )
                .await
        {
            self.data.spam_score = Some(score);
            self.data.spam_tags = Some(tags);
        }

        // naMailu fork: RCPT is where outbound quotas and agent gateway
        // restrictions are charged. A DATA filter must not add a recipient that
        // skipped RCPT.
        let rcpt_before_filters = self
            .data
            .rcpt_to
            .iter()
            .map(|recipient| recipient.address_lcase.clone())
            .collect::<Vec<_>>();

        // Run Milter filters
        let mut modifications = Vec::new();
        match self
            .run_milters(Stage::Data, (&auth_message).into(), message_id.into())
            .await
        {
            Ok(modifications_) => {
                if !modifications_.is_empty() {
                    modifications = modifications_;
                }
            }
            Err(response) => {
                return response.into_bytes();
            }
        };

        // naMailu fork: the DATA MTA hook runs last, on the exact bytes that will
        // be queued (below, after trusted Sieve). Milter changes are applied first:
        // the scanner must never approve a body that a later filter replaces.
        let milter_changed = !modifications.is_empty();

        // Apply modifications
        let needs_arrival_envelope = has_dkim2_fields && dkim2_output.is_none();
        let mut arrival_envelope = None;
        if needs_arrival_envelope
            && modifications.iter().any(|modification| {
                matches!(
                    modification,
                    Modification::ChangeFrom { .. }
                        | Modification::AddRcpt { .. }
                        | Modification::DeleteRcpt { .. }
                )
            })
        {
            arrival_envelope = Some(ArrivalEnvelope::capture(&self.data));
        }
        let mut edited_message = if !modifications.is_empty() {
            self.data
                .apply_milter_modifications(modifications, &auth_message)
        } else {
            None
        };

        // Sieve filtering
        let mut sieve_redirected = false;
        let mut sieve_added_headers = false;
        let mut sieve_changed_envelope = false;
        if let Some((script, script_id)) =
            self.eval_if::<String>(&dc.script).await.and_then(|name| {
                self.server
                    .get_trusted_sieve_script(&name, self.data.session_id)
                    .map(|s| (s, name))
            })
        {
            let edited_parsed_message = edited_message
                .as_deref()
                .and_then(|message| MessageParser::new().parse(message));
            let mut params = self
                .build_script_parameters("data")
                .with_auth_headers(&headers)
                .with_dkim2_verified(dkim2_output.as_ref(), &auth_message);
            if let Some((score, percentage)) = spam_result {
                params = params
                    .with_spam_status(spam_status(Some(percentage)))
                    .set_variable("spam.score", score as f64)
                    .set_variable("spam.is_spam", self.server.core.spam.scores.is_spam(score));
            }
            let params = params
                .set_variable(
                    "arc.result",
                    arc_output
                        .as_ref()
                        .map(|a| a.result().as_str())
                        .unwrap_or_default(),
                )
                .set_variable(
                    "dkim.result",
                    dkim_output
                        .iter()
                        .find(|r| matches!(r.result(), DkimResult::Pass))
                        .or_else(|| dkim_output.first())
                        .map(|r| r.result().as_str())
                        .unwrap_or_default(),
                )
                .set_variable(
                    "dkim.domains",
                    dkim_output
                        .iter()
                        .filter_map(|r| {
                            if matches!(r.result(), DkimResult::Pass) {
                                r.signature().map(|s| Variable::from(s.d.to_lowercase()))
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>(),
                )
                .set_variable(
                    "dmarc.result",
                    dmarc_result
                        .as_ref()
                        .map(|a| a.as_str())
                        .unwrap_or_default(),
                )
                .set_variable(
                    "dmarc.policy",
                    dmarc_policy
                        .as_ref()
                        .map(|a| a.as_str())
                        .unwrap_or_default(),
                )
                .with_message(edited_parsed_message.as_ref().unwrap_or(&parsed_message));

            let modifications = match self.run_script(script_id, script, params).await {
                ScriptResult::Accept {
                    modifications,
                    redirected,
                } => {
                    sieve_redirected = redirected;
                    modifications
                }
                ScriptResult::Replace {
                    message,
                    modifications,
                    redirected,
                } => {
                    edited_message = message.into();
                    sieve_redirected = redirected;
                    modifications
                }
                ScriptResult::Reject(message) => {
                    return message.as_bytes().to_vec().into();
                }
                ScriptResult::Discard => {
                    return (b"250 2.0.0 Message queued for delivery.\r\n"[..]).into();
                }
            };

            // Apply modifications
            for modification in modifications {
                match modification {
                    ScriptModification::AddHeader { name, value } => {
                        sieve_added_headers = true;
                        headers.extend_from_slice(name.as_bytes());
                        headers.extend_from_slice(b": ");
                        headers.extend_from_slice(value.as_bytes());
                        if !value.ends_with('\n') {
                            headers.extend_from_slice(b"\r\n");
                        }
                    }
                    ScriptModification::SetEnvelope { name, value } => {
                        sieve_changed_envelope = true;
                        if needs_arrival_envelope
                            && arrival_envelope.is_none()
                            && matches!(name, Envelope::From | Envelope::To)
                        {
                            arrival_envelope = Some(ArrivalEnvelope::capture(&self.data));
                        }
                        self.data.apply_envelope_modification(name, value);
                    }
                }
            }
        }

        // naMailu fork: normalize the submitted Feedback-ID before the DATA hook.
        // The scanner must see exactly the Feedback-ID bytes that DKIM signs.
        if let Some(account) = &self.data.authenticated_as {
            if let Some(stripped) = strip_submitted_feedback_id(
                edited_message.as_deref().unwrap_or(raw_message.as_slice()),
            ) {
                edited_message = Some(stripped);
            }
            if let Some(stripped) = strip_submitted_feedback_id(&headers) {
                headers = stripped;
            }
            // Read per message (one env lookup and one BLAKE3 key derivation).
            if let Some(key) =
                feedback_id_key(std::env::var(FEEDBACK_ID_KEY_ENV).ok().as_deref()).as_ref()
            {
                #[cfg(feature = "enterprise")]
                let tenant_id = account.account.id_tenant;
                #[cfg(not(feature = "enterprise"))]
                let tenant_id = None;
                headers.extend_from_slice(
                    feedback_id_header(
                        key,
                        feedback_id_org(
                            tenant_id,
                            account.account.addresses.first().map(|a| a.domain_id),
                        ),
                        account.account_id,
                    )
                    .as_bytes(),
                );
            }
        }

        // naMailu fork: a DATA filter (milter, Sieve) cannot add or duplicate a
        // recipient beyond what RCPT authorized.
        let final_recipients = self
            .data
            .rcpt_to
            .iter()
            .map(|recipient| recipient.address_lcase.clone())
            .collect::<Vec<_>>();
        if !final_recipients_authorized(&rcpt_before_filters, &final_recipients) {
            return (&b"451 4.3.0 DATA filter added an unchecked recipient.\r\n"[..]).into();
        }

        // naMailu fork: the DATA hook is the authoritative content and recipient
        // gate. Give it the same bytes that will be queued, including headers
        // generated by trusted DATA Sieve and any milter replacement, and the final
        // envelope. Only scanner verdict headers may change after this point.
        if self
            .server
            .core
            .smtp
            .session
            .hooks
            .iter()
            .any(|hook| hook.run_on_stage.contains(&Stage::Data))
        {
            let body = edited_message.as_deref().unwrap_or(raw_message.as_slice());
            let mut scan_raw = Vec::with_capacity(headers.len() + body.len());
            scan_raw.extend_from_slice(&headers);
            scan_raw.extend_from_slice(body);
            let Some(scan_parsed) = MessageParser::new()
                .parse(&scan_raw)
                .filter(|parsed| parsed.headers().has_known())
            else {
                return (&b"451 4.3.0 Unable to scan final message.\r\n"[..]).into();
            };
            if edited_message.is_some() || sieve_added_headers {
                // Authentication results belong to the original message, not
                // necessarily to the body or From produced by trusted filters.
                self.data.dkim_verified_from = None;
            }
            if (milter_changed || sieve_added_headers || sieve_changed_envelope)
                && self.is_authenticated()
                && self.server.core.spam.enabled
                && self.eval_if(&dc.spam_filter).await.unwrap_or(true)
            {
                self.data.spam_score = None;
                self.data.spam_tags = None;
                if let Some((score, tags)) = self
                    .spam_score_outgoing(&scan_parsed, &[], None, None, None, None)
                    .await
                {
                    self.data.spam_score = Some(score);
                    self.data.spam_tags = Some(tags);
                }
            }
            let scan_auth = AuthenticatedMessage::from_parsed(
                &scan_parsed,
                &scan_raw,
                self.server.core.smtp.mail_auth.dkim.strict,
            );
            let hook_changes = match self
                .run_mta_hooks(Stage::Data, Some(&scan_auth), Some(message_id))
                .await
            {
                Ok(changes) => changes,
                Err(response) => return response.into_bytes(),
            };
            let Some(scanned_message) = apply_scan_verdict_headers(&scan_raw, hook_changes) else {
                return (&b"451 4.3.0 Unsafe post-scan modification.\r\n"[..]).into();
            };
            edited_message = Some(scanned_message);
            headers.clear();
        }

        // Build message
        let mail_from = self.data.mail_from.as_ref().unwrap();
        let arrival_envelope = arrival_envelope.filter(|arrival| !arrival.is_current(&self.data));
        let rcpt_to = std::mem::take(&mut self.data.rcpt_to);
        let source = if !self.is_authenticated() {
            let dmarc_pass = dmarc_result.is_some_and(|result| result == DmarcResult::Pass);

            #[cfg(stalwart_tests)]
            {
                MessageSource::Unauthenticated {
                    dmarc_pass: dmarc_pass || mail_from.address.starts_with("dmarc-"),
                }
            }

            #[cfg(not(stalwart_tests))]
            {
                MessageSource::Unauthenticated { dmarc_pass }
            }
        } else {
            MessageSource::Authenticated
        };
        let has_verified_return_path = self.data.spf_mail_from.as_ref().is_some_and(|spf| {
            matches!(spf.result(), SpfResult::Pass)
                && !mail_from.address.is_empty()
                && spf.domain().eq_ignore_ascii_case(&mail_from.domain)
        });
        let mut message = self
            .build_message(mail_from, rcpt_to, source, message_id, self.data.session_id)
            .await;
        if has_verified_return_path {
            message.message.flags |= FROM_VERIFIED_RETURN_PATH;
        }

        // Add Return-Path
        if self.eval_if(&dc.add_return_path).await.unwrap_or(true) {
            headers.extend_from_slice(b"Return-Path: <");
            headers.extend_from_slice(message.message.return_path.as_bytes());
            headers.extend_from_slice(b">\r\n");
        }

        // Add any missing headers
        if !has_date_header && self.eval_if(&dc.add_date).await.unwrap_or(true) {
            headers.extend_from_slice(b"Date: ");
            Date::now().write_header(&mut headers, 0);
        }
        if !has_message_id_header && self.eval_if(&dc.add_message_id).await.unwrap_or(true) {
            headers.extend_from_slice(b"Message-ID: ");
            generate_message_id_header(&mut headers, &self.hostname);
            headers.extend_from_slice(b"\r\n");
        }

        // Update size
        let original_message = raw_message.as_slice();
        let raw_message = edited_message.as_deref().unwrap_or(raw_message.as_slice());
        message.message.size = (raw_message.len() + headers.len()) as u64;

        // Queue message
        let dkim_signers = self
            .server
            .eval_signers(&ac.dkim.sign, self, self.data.session_id)
            .await;
        let dkim2_proof = if dkim2_output.is_none() {
            match &arrival_envelope {
                Some(arrival) => {
                    self.server
                        .dkim2_signing_proof(
                            dkim_signers.as_deref(),
                            &auth_message,
                            &arrival.mail_from,
                            &arrival.rcpt_to,
                        )
                        .await
                }
                None => {
                    self.server
                        .dkim2_signing_proof(
                            dkim_signers.as_deref(),
                            &auth_message,
                            &mail_from.address,
                            message.message.recipients.iter().map(|rcpt| rcpt.address()),
                        )
                        .await
                }
            }
        } else {
            None
        };
        let dkim2_verified = dkim2_output.as_ref().or(dkim2_proof.as_ref());
        let quotas = self.server.queue_quotas(&message).await;
        // naMailu fork (#8): remember who submitted a held message; the release gate
        // charges this account's quota when the message leaves the queue. Bound to the
        // principal and the submission time: a purged principal may be adopted by a
        // new mailbox at the same address. `id = account_id + 1`, zero = no binding.
        let release_account = if self.data.future_release != 0 {
            self.data
                .authenticated_as
                .as_ref()
                .map(|account| Metadata::ReleaseAccount {
                    value: format!(
                        "{}\0{}",
                        account.account.name(),
                        self.data.future_release_started_at_us
                    )
                    .into_bytes()
                    .into_boxed_slice(),
                    id: u64::from(account.account_id) + 1,
                })
        } else {
            None
        };
        let queue_id = message.queue_id;
        match message
            .queue(
                QueueParams::new(raw_message, self.data.session_id, &self.server)
                    .with_train_spam(train_spam)
                    .with_raw_headers(&headers)
                    .with_dkim_signers(dkim_signers)
                    .with_original_raw_message(original_message)
                    .with_original_authenticated_message(&auth_message)
                    .with_dkim2_verified(dkim2_verified)
                    .with_exploded(sieve_redirected)
                    .with_quotas(quotas)
                    .with_metadata(origin.metadata())
                    .with_metadata(release_account),
            )
            .await
        {
            QueueOutcome::Queued => {
                self.state = State::Accepted(queue_id);
                self.data.messages_sent += 1;
                format!("250 2.0.0 Message queued with id {queue_id:x}.\r\n")
                    .into_bytes()
                    .into()
            }
            QueueOutcome::QuotaExceeded => {
                (b"452 4.3.1 Mail system full, try again later.\r\n"[..]).into()
            }
            QueueOutcome::Failed => {
                (b"451 4.3.5 Unable to accept message at this time.\r\n"[..]).into()
            }
        }
    }

    pub async fn build_message(
        &self,
        mail_from: &SessionAddress,
        mut rcpt_to: Vec<SessionAddress>,
        source: MessageSource,
        queue_id: u64,
        span_id: u64,
    ) -> MessageWrapper {
        // Build message
        let created = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let smtputf8 = if !mail_from.address.is_ascii()
            || rcpt_to.iter().any(|rcpt| !rcpt.address.is_ascii())
        {
            MAIL_SMTPUTF8
        } else {
            0
        };
        let mut message = Message {
            created,
            return_path: mail_from
                .address
                .to_lowercase_address(false)
                .into_boxed_str(),
            recipients: Vec::with_capacity(rcpt_to.len()),
            flags: mail_from.flags | source.flags() | smtputf8,
            priority: self.data.priority,
            size: 0,
            env_id: mail_from.dsn_info.as_deref().map(Box::from),
            blob_hash: Default::default(),
            metadata: Default::default(),
            received_from_ip: self.data.remote_ip,
            received_via_port: self.data.local_port,
            // SPDX-SnippetBegin
            // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
            // SPDX-License-Identifier: LicenseRef-SEL
            #[cfg(feature = "enterprise")]
            tenant_ids: Default::default(),
            // SPDX-SnippetEnd
        };

        // Add recipients
        let future_release = self.data.future_release;
        let mut arena = Bump::new();
        rcpt_to.sort_unstable();
        for rcpt in rcpt_to {
            message.recipients.push(
                queue::Recipient::new(rcpt.address)
                    .with_flags(
                        if rcpt.flags
                            & (RCPT_NOTIFY_DELAY
                                | RCPT_NOTIFY_FAILURE
                                | RCPT_NOTIFY_SUCCESS
                                | RCPT_NOTIFY_NEVER)
                            != 0
                        {
                            rcpt.flags
                        } else {
                            rcpt.flags | RCPT_NOTIFY_DELAY | RCPT_NOTIFY_FAILURE
                        },
                    )
                    .with_orcpt(rcpt.dsn_info.map(|v| v.into_boxed_str())),
            );

            // naMailu fork (#8): the sending quota of a held message is charged when the
            // queue releases it, not now (`outbound/release_gate.rs`).
            if future_release != 0
                && let Some(recipient) = message.recipients.last_mut()
            {
                recipient.flags |= RCPT_RELEASE_UNCHECKED;
            }

            let envelope = QueueEnvelope::new(&message, message.recipients.last().unwrap());

            // Set next retry time
            let retry = if self.data.future_release == 0 {
                queue::Schedule::now()
            } else {
                queue::Schedule::later(future_release)
            };

            // Resolve queue
            let session_id = self.data.session_id;
            let queue = self
                .server
                .eval_if_with(
                    &self.server.core.smtp.queue.queue,
                    &envelope,
                    &mut arena,
                    session_id,
                    |name| match name {
                        ExprVariable::String(name) => {
                            Some(self.server.get_queue_or_default(name, session_id))
                        }
                        _ => None,
                    },
                )
                .await
                .flatten()
                .unwrap_or_else(|| self.server.get_queue_or_default("default", session_id));

            // Set expiration and notification times
            let num_intervals = std::cmp::max(queue.notify.len(), 1);
            let next_notify = queue.notify.first().copied().unwrap_or(86400);
            let (notify, expires) = if self.data.delivery_by == 0 {
                (
                    queue::Schedule::later(future_release + next_notify),
                    match queue.expiry {
                        QueueExpiry::Ttl(time) => QueueExpiry::Ttl(future_release + time),
                        QueueExpiry::Attempts(count) => QueueExpiry::Attempts(count),
                    },
                )
            } else if (message.flags & MAIL_BY_RETURN) != 0 {
                (
                    queue::Schedule::later(future_release + next_notify),
                    QueueExpiry::Ttl(self.data.delivery_by as u64),
                )
            } else {
                let (notify, expires) = match queue.expiry {
                    QueueExpiry::Ttl(expire_secs) => (
                        (if self.data.delivery_by.is_positive() {
                            let notify_at = self.data.delivery_by as u64;
                            if expire_secs > notify_at {
                                notify_at
                            } else {
                                next_notify
                            }
                        } else {
                            let notify_at = -self.data.delivery_by as u64;
                            if expire_secs > notify_at {
                                expire_secs - notify_at
                            } else {
                                next_notify
                            }
                        }),
                        QueueExpiry::Ttl(expire_secs),
                    ),
                    QueueExpiry::Attempts(_) => (
                        next_notify,
                        QueueExpiry::Ttl(self.data.delivery_by.unsigned_abs()),
                    ),
                };

                let mut notify = queue::Schedule::later(future_release + notify);
                notify.inner = (num_intervals - 1) as u32; // Disable further notification attempts

                (notify, expires)
            };

            // Update recipient
            let recipient = message.recipients.last_mut().unwrap();
            recipient.retry = retry;
            recipient.notify = notify;
            recipient.expires = expires;
            recipient.queue = queue.virtual_queue;
        }

        MessageWrapper {
            queue_id,
            queue_name: QueueName::default(),
            is_multi_queue: false,
            span_id,
            message,
        }
    }

    pub async fn can_send_data(&mut self) -> Option<&'static [u8]> {
        if self.data.mail_from.is_none() {
            trc::event!(
                Smtp(SmtpEvent::MailFromMissing),
                SpanId = self.data.session_id,
            );

            Some(b"503 5.5.1 MAIL is required first.\r\n")
        } else if self.data.rcpt_to.is_empty() {
            trc::event!(
                Smtp(SmtpEvent::RcptToMissing),
                SpanId = self.data.session_id,
            );

            Some(b"503 5.5.1 RCPT is required first.\r\n")
        } else if self.data.messages_sent
            < self
                .eval_if(&self.server.core.smtp.session.data.max_messages)
                .await
                .unwrap_or(10)
        {
            None
        } else {
            trc::event!(
                Smtp(SmtpEvent::TooManyMessages),
                SpanId = self.data.session_id,
                Limit = self.data.messages_sent
            );

            Some(b"452 4.4.5 Maximum number of messages per session exceeded.\r\n")
        }
    }

    fn write_received(&self, headers: &mut Vec<u8>, id: u64) {
        headers.extend_from_slice(b"Received: from ");
        headers.extend_from_slice(self.data.helo_domain.as_bytes());
        headers.extend_from_slice(b" (");
        headers.extend_from_slice(
            self.data
                .iprev
                .as_ref()
                .and_then(|ir| ir.ptr.as_ref())
                .and_then(|ptr| ptr.first().map(|s| s.strip_suffix('.').unwrap_or(s)))
                .unwrap_or("unknown")
                .as_bytes(),
        );
        headers.extend_from_slice(b" [");
        headers.extend_from_slice(self.data.remote_ip_str.as_bytes());
        headers.extend_from_slice(b"]");
        if self.data.asn_geo_data.asn.is_some() || self.data.asn_geo_data.country.is_some() {
            headers.extend_from_slice(b" (");
            if let Some(asn) = &self.data.asn_geo_data.asn {
                let _ = write!(headers, "AS{}", asn.id);
                if let Some(name) = &asn.name {
                    headers.extend_from_slice(b" ");
                    headers.extend_from_slice(name.as_bytes());
                }
            }
            if let Some(country) = &self.data.asn_geo_data.country {
                if self.data.asn_geo_data.asn.is_some() {
                    headers.extend_from_slice(b", ");
                }
                headers.extend_from_slice(country.as_bytes());
            }
            headers.extend_from_slice(b")");
        }
        headers.extend_from_slice(b")\r\n\t");
        if self.stream.is_tls() {
            let (version, cipher) = self.stream.tls_version_and_cipher();
            headers.extend_from_slice(b"(using ");
            headers.extend_from_slice(version.as_bytes());
            headers.extend_from_slice(b" with cipher ");
            headers.extend_from_slice(cipher.as_bytes());
            headers.extend_from_slice(b")\r\n\t");
        }
        headers.extend_from_slice(b"by ");
        headers.extend_from_slice(self.hostname.as_bytes());
        headers.extend_from_slice(b" (Stalwart SMTP) with ");
        headers.extend_from_slice(match (self.stream.is_tls(), !self.is_authenticated()) {
            (true, true) => b"ESMTPS",
            (true, false) => b"ESMTPSA",
            (false, true) => b"ESMTP",
            (false, false) => b"ESMTPA",
        });
        let _ = write!(headers, " id {id:X};\r\n\t");
        Date::now().write_header(headers, 0);
    }
}

fn conflicting_author_domains<'m>(
    from: impl Iterator<Item = AddressList<'m>>,
) -> Option<(Cow<'m, str>, Cow<'m, str>)> {
    let mut author_domain: Option<Cow<'m, str>> = None;
    for domain in from
        .flat_map(|list| list.mailboxes())
        .filter_map(|mailbox| mailbox.address()?.rsplit_once('@'))
        .map(|(_, domain)| domain)
        .filter(|domain| !domain.is_empty())
    {
        let domain = if domain.is_ascii() {
            Cow::Borrowed(domain)
        } else {
            domain
                .to_ascii_domain()
                .map_or(Cow::Borrowed(domain), |domain| {
                    Cow::Owned(domain.into_owned())
                })
        };
        match author_domain {
            Some(author_domain) if !author_domain.eq_ignore_ascii_case(&domain) => {
                return Some((author_domain, domain));
            }
            Some(_) => {}
            None => author_domain = Some(domain),
        }
    }
    None
}

struct ArrivalEnvelope {
    mail_from: String,
    rcpt_to: Vec<String>,
}

impl ArrivalEnvelope {
    fn capture(data: &SessionData) -> Self {
        ArrivalEnvelope {
            mail_from: data
                .mail_from
                .as_ref()
                .map(|mail_from| mail_from.address.clone())
                .unwrap_or_default(),
            rcpt_to: data
                .rcpt_to
                .iter()
                .map(|rcpt| rcpt.address.clone())
                .collect(),
        }
    }

    fn is_current(&self, data: &SessionData) -> bool {
        data.mail_from
            .as_ref()
            .map_or("", |mail_from| mail_from.address.as_str())
            == self.mail_from
            && self
                .rcpt_to
                .iter()
                .map(String::as_str)
                .eq(data.rcpt_to.iter().map(|rcpt| rcpt.address.as_str()))
    }
}

/// naMailu fork: remove every top-level Feedback-ID field (including folded
/// continuation lines) from an authenticated submission. The body and all other
/// headers are copied byte for byte; messages without the field are untouched.
fn strip_submitted_feedback_id(message: &[u8]) -> Option<Vec<u8>> {
    let mut cleaned: Option<Vec<u8>> = None;
    let mut offset = 0;
    let mut skip = false;

    while offset < message.len() {
        let end = message[offset..]
            .iter()
            .position(|&byte| byte == b'\r' || byte == b'\n')
            .map_or(message.len(), |pos| {
                let end = offset + pos + 1;
                if message[end - 1] == b'\r' && message.get(end) == Some(&b'\n') {
                    end + 1
                } else {
                    end
                }
            });
        let line = &message[offset..end];
        if line == b"\r\n" || line == b"\n" || line == b"\r" {
            if let Some(cleaned) = &mut cleaned {
                cleaned.extend_from_slice(&message[offset..]);
            }
            break;
        }

        if !matches!(line.first(), Some(b' ' | b'\t')) {
            skip = line
                .iter()
                .position(|&byte| byte == b':')
                .is_some_and(|colon| {
                    line[..colon]
                        .trim_ascii_end()
                        .eq_ignore_ascii_case(b"Feedback-ID")
                });
            if skip && cleaned.is_none() {
                cleaned = Some(message[..offset].to_vec());
            }
        }
        if !skip && let Some(cleaned) = &mut cleaned {
            cleaned.extend_from_slice(line);
        }
        offset = end;
    }

    cleaned
}

/// naMailu fork: secret for opaque Feedback-ID tags. The header must stay stable
/// per organisation/account (Google aggregates by it), but recipients must not
/// learn internal sequential ids. Without a key (or one shorter than 32 bytes)
/// no Feedback-ID is added; client values are still stripped.
const FEEDBACK_ID_KEY_ENV: &str = "STALWART_FEEDBACK_ID_KEY";
const FEEDBACK_ID_KDF_CONTEXT: &str = "namailu 2026-10-18 Feedback-ID tags v1";

fn feedback_id_key(secret: Option<&str>) -> Option<[u8; 32]> {
    secret
        .map(str::trim)
        .filter(|secret| secret.len() >= 32)
        .map(|secret| blake3::derive_key(FEEDBACK_ID_KDF_CONTEXT, secret.as_bytes()))
}

fn feedback_id_tag(key: &[u8; 32], kind: u8, id: u32) -> String {
    let mut input = [0u8; 5];
    input[0] = kind;
    input[1..].copy_from_slice(&id.to_be_bytes());
    blake3::keyed_hash(key, &input).to_hex()[..12].to_string()
}

/// naMailu fork: the first Feedback-ID field identifies the sending organisation.
/// Without a Stalwart tenant the domain of the account's primary address stands
/// in for it: a customer's own domain is one organisation, and the shared domains
/// group their (individually tagged) accounts together.
fn feedback_id_org(tenant_id: Option<u32>, primary_domain_id: Option<u32>) -> (u8, u32) {
    match (tenant_id, primary_domain_id) {
        (Some(tenant_id), _) => (b't', tenant_id),
        (None, Some(domain_id)) => (b'd', domain_id),
        (None, None) => (b't', 0),
    }
}

fn feedback_id_header(key: &[u8; 32], org: (u8, u32), account_id: u32) -> String {
    format!(
        "Feedback-ID: {}:{}:mail:namailu\r\n",
        feedback_id_tag(key, org.0, org.1),
        feedback_id_tag(key, b'a', account_id)
    )
}

#[cfg(test)]
mod namailu_feedback_id_tests {
    use super::{
        feedback_id_header, feedback_id_key, feedback_id_org, strip_submitted_feedback_id,
    };

    #[test]
    fn strips_every_submitted_feedback_id_with_folding() {
        let input = b"From: a@example.test\r\nFeedback-ID: forged:tenant:mail:namailu\r\n\tcontinued\r\nSubject: test\r\nfEeDbAcK-Id : another:forgery\r\nTo: b@example.test\r\n\r\nFeedback-ID: body text\r\n";
        let expected = b"From: a@example.test\r\nSubject: test\r\nTo: b@example.test\r\n\r\nFeedback-ID: body text\r\n";
        assert_eq!(
            strip_submitted_feedback_id(input).as_deref(),
            Some(&expected[..])
        );
    }

    #[test]
    fn leaves_messages_without_feedback_id_untouched() {
        let input = b"From: a@example.test\r\nSubject: test\r\n\r\nbody";
        assert!(strip_submitted_feedback_id(input).is_none());
    }

    #[test]
    fn bare_cr_lines_are_handled() {
        let input = b"From: a@example.test\rFeedback-ID: forged\r\rcontent\r";
        assert_eq!(
            strip_submitted_feedback_id(input).as_deref(),
            Some(&b"From: a@example.test\r\rcontent\r"[..])
        );
    }

    #[test]
    fn opaque_stable_tags() {
        let key = feedback_id_key(Some("0123456789abcdef0123456789abcdef")).unwrap();
        let header = feedback_id_header(&key, (b't', 31), 255);
        assert_eq!(header, feedback_id_header(&key, (b't', 31), 255));
        assert!(header.starts_with("Feedback-ID: ") && header.ends_with(":mail:namailu\r\n"));
        let fields: Vec<&str> = header["Feedback-ID: ".len()..]
            .trim_end()
            .split(':')
            .collect();
        assert_eq!(fields.len(), 4);
        assert!(
            fields[..2]
                .iter()
                .all(|tag| tag.len() == 12 && tag.bytes().all(|b| b.is_ascii_hexdigit()))
        );
        assert_ne!(header, feedback_id_header(&key, (b't', 31), 256));
        assert_ne!(header, feedback_id_header(&key, (b't', 32), 255));
        let other = feedback_id_key(Some("another-secret-another-secret-123")).unwrap();
        assert_ne!(header, feedback_id_header(&other, (b't', 31), 255));
    }

    #[test]
    fn org_falls_back_to_primary_domain() {
        assert_eq!(feedback_id_org(Some(7), Some(3)), (b't', 7));
        assert_eq!(feedback_id_org(None, Some(3)), (b'd', 3));
        assert_eq!(feedback_id_org(None, None), (b't', 0));
        let key = feedback_id_key(Some("0123456789abcdef0123456789abcdef")).unwrap();
        assert_ne!(
            feedback_id_header(&key, (b't', 3), 1),
            feedback_id_header(&key, (b'd', 3), 1)
        );
    }

    #[test]
    fn short_or_missing_key_disables_the_header() {
        assert!(feedback_id_key(None).is_none());
        assert!(feedback_id_key(Some("short")).is_none());
    }
}

/// naMailu fork: headers only the scanner may set after the DATA hook.
/// naMailu fork: verdict headers the scanner may delete from authenticated mail.
const SCANNER_DELETABLE_VERDICTS: [&[u8]; 4] = [
    b"Authentication-Results",
    b"Received-SPF",
    b"X-Spam-Status",
    b"X-Spam-Score",
];

fn is_scanner_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"X-Namailu-Scan-Status")
        || name.eq_ignore_ascii_case(b"X-Namailu-Scan-Engine")
        || name.eq_ignore_ascii_case(b"X-Namailu-Quarantine-Release")
}

/// naMailu fork: every final recipient must have been authorized at RCPT, at
/// most as many times as it was authorized.
fn final_recipients_authorized(original: &[String], final_recipients: &[String]) -> bool {
    let mut permitted = std::collections::HashMap::new();
    for address in original {
        *permitted.entry(address.as_str()).or_insert(0usize) += 1;
    }
    final_recipients.iter().all(|address| {
        let Some(remaining) = permitted.get_mut(address.as_str()) else {
            return false;
        };
        if *remaining == 0 {
            return false;
        }
        *remaining -= 1;
        true
    })
}

/// naMailu fork: apply only the scanner's verdict headers. Every other byte is
/// preserved, including folded MIME headers and 8BITMIME bodies; the generic
/// milter rewrite normalizes all headers and must not run after the content
/// verdict. A missing verdict or any other change fails closed (`None`).
fn apply_scan_verdict_headers(raw: &[u8], changes: Vec<Modification>) -> Option<Vec<u8>> {
    let mut additions = Vec::new();
    // naMailu fork (6 Dec 2026): the scanner strips verdict headers from
    // authenticated mail; a redirected message carries them from its delivery.
    let mut delete_verdicts: Vec<&'static [u8]> = Vec::new();
    let mut status_seen = false;
    let mut engine_seen = false;
    for change in changes {
        match change {
            Modification::AddHeader { name, value }
                if !value.is_empty()
                    && !value.iter().any(|byte| *byte == b'\r' || *byte == b'\n') =>
            {
                if name.eq_ignore_ascii_case("X-Namailu-Scan-Status") && !status_seen {
                    status_seen = true;
                } else if name.eq_ignore_ascii_case("X-Namailu-Scan-Engine") && !engine_seen {
                    engine_seen = true;
                } else {
                    return None;
                }
                additions.extend_from_slice(name.as_bytes());
                additions.extend_from_slice(b": ");
                additions.extend_from_slice(&value);
                additions.extend_from_slice(b"\r\n");
            }
            Modification::ChangeHeader { name, value, .. }
                if value.is_empty() && is_scanner_header(name.as_bytes()) => {}
            Modification::ChangeHeader { name, value, .. } if value.is_empty() => {
                let verdict_name = SCANNER_DELETABLE_VERDICTS
                    .iter()
                    .find(|allowed| allowed.eq_ignore_ascii_case(name.as_bytes()))?;
                delete_verdicts.push(verdict_name);
            }
            _ => return None,
        }
    }
    if !status_seen || !engine_seen {
        return None;
    }

    let mut output = Vec::with_capacity(raw.len() + additions.len());
    output.extend_from_slice(&additions);
    let mut offset = 0;
    let mut keep = true;
    loop {
        let line_end = raw[offset..].iter().position(|byte| *byte == b'\n')? + offset + 1;
        let line = &raw[offset..line_end];
        if line == b"\r\n" || line == b"\n" {
            output.extend_from_slice(&raw[offset..]);
            return Some(output);
        }
        if !line
            .first()
            .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
        {
            let colon = line.iter().position(|byte| *byte == b':')?;
            let name = line[..colon].trim_ascii();
            keep = !is_scanner_header(name)
                && !delete_verdicts
                    .iter()
                    .any(|deleted| deleted.eq_ignore_ascii_case(name));
        }
        if keep {
            output.extend_from_slice(line);
        }
        offset = line_end;
    }
}

#[cfg(test)]
mod namailu_final_scan_tests {
    use super::{Modification, apply_scan_verdict_headers, final_recipients_authorized};

    fn verdict() -> Vec<Modification> {
        vec![
            Modification::ChangeHeader {
                index: 1,
                name: "X-Namailu-Quarantine-Release".into(),
                value: Vec::new(),
            },
            Modification::AddHeader {
                name: "X-Namailu-Scan-Status".into(),
                value: "clean".into(),
            },
            Modification::AddHeader {
                name: "X-Namailu-Scan-Engine".into(),
                value: "clamav".into(),
            },
        ]
    }

    #[test]
    fn preserves_other_header_and_body_bytes() {
        let raw = b"Content-Type:\ttext/plain\r\n\tcharset=utf-8\r\nX-Namailu-Quarantine-Release: secret\r\nX-Other: \xff\r\n\r\n\xff\x80body";
        let expected = b"X-Namailu-Scan-Status: clean\r\nX-Namailu-Scan-Engine: clamav\r\nContent-Type:\ttext/plain\r\n\tcharset=utf-8\r\nX-Other: \xff\r\n\r\n\xff\x80body";
        assert_eq!(
            apply_scan_verdict_headers(raw, verdict()).unwrap(),
            expected
        );
    }

    #[test]
    fn rejects_content_or_envelope_changes_and_missing_verdict() {
        let raw = b"Subject: test\r\n\r\nbody";
        assert!(apply_scan_verdict_headers(raw, vec![]).is_none());
        for unsafe_change in [
            Modification::ReplaceBody {
                value: b"unscanned".to_vec(),
            },
            Modification::ChangeFrom {
                sender: "other@example.test".into(),
                args: String::new(),
            },
            Modification::AddRcpt {
                recipient: "other@example.test".into(),
                args: String::new(),
            },
            Modification::AddHeader {
                name: "Content-Type".into(),
                value: "text/plain".into(),
            },
        ] {
            let mut changes = verdict();
            changes.push(unsafe_change);
            assert!(apply_scan_verdict_headers(raw, changes).is_none());
        }
    }

    #[test]
    fn scanner_may_delete_verdict_headers_only() {
        let raw = b"Authentication-Results: mx; spf=pass\r\n smtp.mailfrom=x\r\nX-Spam-Score: 1\r\nSubject: s\r\n\r\nbody";
        let mut changes = verdict();
        for name in ["Authentication-Results", "X-Spam-Score"] {
            changes.push(Modification::ChangeHeader {
                index: 1,
                name: name.into(),
                value: Vec::new(),
            });
        }
        let output = String::from_utf8(apply_scan_verdict_headers(raw, changes).unwrap()).unwrap();
        assert!(output.ends_with("Subject: s\r\n\r\nbody"), "{output}");
        assert!(!output.contains("Authentication-Results") && !output.contains("X-Spam-Score"));
        let mut subject = verdict();
        subject.push(Modification::ChangeHeader {
            index: 1,
            name: "Subject".into(),
            value: Vec::new(),
        });
        assert!(apply_scan_verdict_headers(raw, subject).is_none());
    }

    #[test]
    fn data_filter_cannot_add_or_duplicate_rcpt_beyond_rcpt_authorization() {
        let authorized = vec!["a@example.test".into(), "b@example.test".into()];
        assert!(final_recipients_authorized(
            &authorized,
            &["a@example.test".into()]
        ));
        assert!(!final_recipients_authorized(
            &authorized,
            &["a@example.test".into(), "c@example.test".into()]
        ));
        assert!(!final_recipients_authorized(
            &authorized,
            &["a@example.test".into(), "a@example.test".into()]
        ));
    }
}

fn parse_dkim2_dsn<'x, 'r>(
    parsed_message: &mail_parser::Message<'x>,
    raw: &'r AuthenticatedMessage<'x>,
    raw_message: &'x [u8],
) -> Option<Dkim2Dsn<'x, &'r AuthenticatedMessage<'x>, AuthenticatedMessage<'x>>> {
    if !parsed_message.content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("multipart")
            && ct
                .subtype()
                .is_some_and(|subtype| subtype.eq_ignore_ascii_case("report"))
            && ct
                .attribute("report-type")
                .is_some_and(|report_type| report_type.eq_ignore_ascii_case("delivery-status"))
    }) {
        return None;
    }
    let root_part = parsed_message.root_part();
    if !matches!(root_part.kind(), PartKind::Multipart) {
        return None;
    }

    let mut returned = &b""[..];
    let mut returned_full = false;
    for part in root_part.children() {
        if part.is_content_type("message", "rfc822") {
            returned = raw_message.get(part.offset_body() as usize..part.offset_end() as usize)?;
            returned_full = true;
        } else if part.is_content_type("text", "rfc822-headers") {
            returned = raw_message.get(part.offset_body() as usize..part.offset_end() as usize)?;
            returned_full = false;
        }
    }

    if !returned.is_empty() {
        Some(Dkim2Dsn::new(
            raw,
            AuthenticatedMessage::parse(returned)?,
            returned_full,
        ))
    } else {
        None
    }
}
