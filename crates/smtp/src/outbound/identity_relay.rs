/*
 * SPDX-FileCopyrightText: 2026 namailu.cz
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

//! naMailu fork (#16): delivery through a relay that re-signs and renames the message.
//!
//! Amazon SES signs with its own DKIM key (Easy DKIM, `d=` our domain) and refuses a
//! message that already carries two `DKIM-Signature` headers ("Duplicate header").
//! It also replaces `Message-ID` with `<{id}@email.amazonses.com>` and answers the
//! DATA command with `250 Ok {id}`. So on a relay route named `ses-…`:
//!
//! - signatures made for the envelope sender's domain are left out of the copy sent
//!   to the relay (the queued message keeps them; other signatures stay);
//! - after `250` the relay's id is paired with the original `Message-ID` and reported
//!   to the control plane, so replies and bounces that quote the relay's id can be
//!   matched to the message the sender knows. The report is fire-and-forget: it never
//!   delays or fails the delivery, and the pair is logged either way.
//!
//! The report goes to `NAMAILU_RELAY_NOTIFY_URL` with a bearer token from
//! `NAMAILU_RELAY_NOTIFY_TOKEN`; without both nothing is sent.

use common::{KV_NAMAILU_RELAY_ID, NAMAILU_RELAY_ID_TTL, Server};
use std::time::Duration;
use store::dispatch::lookup::KeyValue;

pub const RELAY_NOTIFY_URL_ENV: &str = "NAMAILU_RELAY_NOTIFY_URL";
pub const RELAY_NOTIFY_TOKEN_ENV: &str = "NAMAILU_RELAY_NOTIFY_TOKEN";
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ID: usize = 200;

/// Byte length of the header section including the empty line, or the whole input
/// when there is no body separator.
fn header_len(raw: &[u8]) -> usize {
    if raw.starts_with(b"\r\n") {
        return 2;
    }
    if raw.starts_with(b"\n") {
        return 1;
    }
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|pos| pos + 2))
        .unwrap_or(raw.len())
}

/// Splits the header section into whole fields (each with its folded lines and the
/// final line break) followed by the remainder (empty line + body).
fn header_fields(raw: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let end = header_len(raw);
    let mut fields = Vec::new();
    let mut start = 0;
    let mut pos = 0;
    while pos < end {
        let line_end = raw[pos..end]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i + 1)
            .unwrap_or(end);
        let line = &raw[pos..line_end];
        if line == b"\r\n" || line == b"\n" {
            // Empty line: end of headers.
            if start < pos {
                fields.push(&raw[start..pos]);
            }
            return (fields, &raw[pos..]);
        }
        if pos > start && !matches!(line.first(), Some(b' ' | b'\t')) {
            fields.push(&raw[start..pos]);
            start = pos;
        }
        pos = line_end;
    }
    if start < end {
        fields.push(&raw[start..end]);
    }
    (fields, &raw[end..])
}

fn field_name(field: &[u8]) -> &[u8] {
    let colon = field.iter().position(|&b| b == b':').unwrap_or(0);
    field[..colon].trim_ascii()
}

fn field_value(field: &[u8]) -> &[u8] {
    match field.iter().position(|&b| b == b':') {
        Some(colon) => &field[colon + 1..],
        None => b"",
    }
}

/// `d=` tag of a DKIM-Signature value, unfolded and lowercased.
fn dkim_domain(value: &[u8]) -> Option<String> {
    let value: String = String::from_utf8_lossy(value)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    value.split(';').find_map(|tag| {
        let (name, val) = tag.split_once('=')?;
        name.eq_ignore_ascii_case("d")
            .then(|| val.trim_end_matches('.').to_ascii_lowercase())
    })
}

/// The message without the `DKIM-Signature` fields made for `domain`, or `None`
/// when there is nothing to remove (the caller then sends the stored bytes).
pub fn strip_own_dkim(raw: &[u8], domain: &str) -> Option<Vec<u8>> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return None;
    }
    let (fields, rest) = header_fields(raw);
    let mut out = Vec::with_capacity(raw.len());
    let mut removed = false;
    for field in fields {
        if field_name(field).eq_ignore_ascii_case(b"DKIM-Signature")
            && dkim_domain(field_value(field)).as_deref() == Some(domain.as_str())
        {
            removed = true;
        } else {
            out.extend_from_slice(field);
        }
    }
    if !removed {
        return None;
    }
    out.extend_from_slice(rest);
    Some(out)
}

/// The first `Message-ID` of the message, with angle brackets.
pub fn message_id(raw: &[u8]) -> Option<String> {
    let (fields, _) = header_fields(raw);
    fields.into_iter().find_map(|field| {
        if !field_name(field).eq_ignore_ascii_case(b"Message-ID") {
            return None;
        }
        let value: String = String::from_utf8_lossy(field_value(field))
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let inner = value.trim_start_matches('<').trim_end_matches('>');
        (!inner.is_empty() && inner.len() <= MAX_ID && inner.contains('@'))
            .then(|| format!("<{inner}>"))
    })
}

/// The relay's id from a `250` text such as `Ok 0100019...-000000`.
pub fn relay_message_id(response: &str) -> Option<String> {
    let token = response.split_whitespace().last()?;
    let token = token.trim_matches(|c| c == '<' || c == '>');
    (token.len() >= 16
        && token.len() <= MAX_ID
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@')))
    .then(|| token.to_string())
}

/// Domain of the envelope sender (lowercase), empty for a null sender.
pub fn sender_domain(return_path: &str) -> &str {
    return_path.rsplit_once('@').map_or("", |(_, domain)| domain)
}

pub struct RelayAccepted {
    pub relay: String,
    pub queue_id: u64,
    pub from: String,
    pub to: Vec<String>,
    pub message_id: Option<String>,
    pub relay_message_id: String,
}

impl RelayAccepted {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "relay": self.relay,
            "queueId": self.queue_id.to_string(),
            "from": self.from,
            "to": self.to,
            "messageId": self.message_id,
            "relayMessageId": self.relay_message_id,
        })
    }
}

/// Stores the pair for threading and reports it in the background; never fails
/// the delivery.
pub async fn notify(server: &Server, span_id: u64, accepted: RelayAccepted) {
    // Replies quoting `<{relay id}@email.amazonses.com>` join the thread of our
    // original message (`ThreadFields`, crates/email/src/message/ingest.rs).
    if let Some(message_id) = &accepted.message_id {
        let original = message_id.trim_start_matches('<').trim_end_matches('>');
        if let Err(err) = server
            .in_memory_store()
            .key_set(
                KeyValue::with_prefix(
                    KV_NAMAILU_RELAY_ID,
                    accepted.relay_message_id.to_ascii_lowercase(),
                    original.as_bytes().to_vec(),
                )
                .expires(NAMAILU_RELAY_ID_TTL),
            )
            .await
        {
            trc::error!(
                err.span_id(span_id)
                    .details("naMailu relay: failed to store the relay message id")
            );
        }
    }
    trc::event!(
        Delivery(trc::DeliveryEvent::Delivered),
        SpanId = span_id,
        Id = accepted.relay_message_id.clone(),
        Details = format!(
            "naMailu relay {} accepted {} as {}",
            accepted.relay,
            accepted.message_id.as_deref().unwrap_or("(no Message-ID)"),
            accepted.relay_message_id
        ),
    );
    let (Ok(url), Ok(token)) = (
        std::env::var(RELAY_NOTIFY_URL_ENV),
        std::env::var(RELAY_NOTIFY_TOKEN_ENV),
    ) else {
        return;
    };
    if url.is_empty() || token.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let result = async {
            reqwest::Client::builder()
                .timeout(NOTIFY_TIMEOUT)
                .build()?
                .post(&url)
                .bearer_auth(&token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(accepted.to_json().to_string())
                .send()
                .await?
                .error_for_status()
        }
        .await;
        if let Err(err) = result {
            trc::event!(
                Delivery(trc::DeliveryEvent::Delivered),
                SpanId = span_id,
                Id = accepted.relay_message_id,
                Details = format!("naMailu relay report failed: {err}"),
            );
        }
    });
}

#[cfg(test)]
mod namailu_tests {
    use super::*;

    const MSG: &[u8] = b"DKIM-Signature: v=1; a=ed25519-sha256; s=v1-ed25519;\r\n\
\td=namailu.cz; b=abc\r\n\
DKIM-Signature: v=1; a=rsa-sha256; s=v1-rsa; d=NaMailu.cz.;\r\n b=def\r\n\
DKIM-Signature: v=1; a=rsa-sha256; d=list.example; b=ghi\r\n\
From: a@namailu.cz\r\n\
Message-ID:\r\n <abc.123@namailu.cz>\r\n\
Subject: DKIM-Signature: d=namailu.cz\r\n\
\r\n\
DKIM-Signature: d=namailu.cz; body line\r\n";

    #[test]
    fn strips_only_own_signatures_in_headers() {
        let out = strip_own_dkim(MSG, "namailu.cz").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "DKIM-Signature: v=1; a=rsa-sha256; d=list.example; b=ghi\r\n\
From: a@namailu.cz\r\n\
Message-ID:\r\n <abc.123@namailu.cz>\r\n\
Subject: DKIM-Signature: d=namailu.cz\r\n\
\r\n\
DKIM-Signature: d=namailu.cz; body line\r\n"
        );
        assert!(strip_own_dkim(MSG, "mailows.com").is_none());
        assert!(strip_own_dkim(MSG, "").is_none());
    }

    #[test]
    fn bare_lf_and_no_body() {
        let out = strip_own_dkim(b"DKIM-Signature: d=x.cz; b=1\nFrom: a@x.cz\n", "x.cz");
        assert_eq!(out.as_deref(), Some(&b"From: a@x.cz\n"[..]));
    }

    #[test]
    fn ids() {
        assert_eq!(message_id(MSG).as_deref(), Some("<abc.123@namailu.cz>"));
        assert_eq!(message_id(b"From: a@b\r\n\r\n"), None);
        assert_eq!(
            relay_message_id("Ok 010001a2489ad474-08a01d02-cccf-46f3-9bec-112002a200ca-000000")
                .as_deref(),
            Some("010001a2489ad474-08a01d02-cccf-46f3-9bec-112002a200ca-000000")
        );
        assert_eq!(relay_message_id("Ok"), None);
        assert_eq!(relay_message_id("2.0.0 Ok: queued as <x y>"), None);
        assert_eq!(sender_domain("a@namailu.cz"), "namailu.cz");
        assert_eq!(sender_domain(""), "");
        let id = "010001a2489ad474-08a01d02-cccf-46f3-9bec-112002a200ca-000000";
        assert_eq!(
            common::namailu_relay_id_local(&format!("<{id}@email.amazonses.com>")),
            Some(id)
        );
        assert_eq!(
            common::namailu_relay_id_local(&format!("{id}@eu-west-1.AmazonSES.com")),
            Some(id)
        );
        assert_eq!(common::namailu_relay_id_local(&format!("<{id}@namailu.cz>")), None);
        assert_eq!(common::namailu_relay_id_local("<short@email.amazonses.com>"), None);
        assert_eq!(common::namailu_relay_id_local(&format!("<{id}@notamazonses.com>")), None);
    }
}
