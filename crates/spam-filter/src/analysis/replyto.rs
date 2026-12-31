/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    SpamFilterContext,
    analysis::{ExcessEncoding, excess_encoding},
};
use common::Server;
use mail_parser::HeaderName;
use std::future::Future;

pub trait SpamFilterAnalyzeReplyTo: Sync + Send {
    fn spam_filter_analyze_reply_to(
        &self,
        ctx: &mut SpamFilterContext<'_>,
    ) -> impl Future<Output = ()> + Send;
}

impl SpamFilterAnalyzeReplyTo for Server {
    async fn spam_filter_analyze_reply_to(&self, ctx: &mut SpamFilterContext<'_>) {
        let mut reply_to_raw = b"".as_slice();
        let mut is_from_list = false;

        for header in ctx.input.message.headers() {
            match header.name() {
                HeaderName::ReplyTo => {
                    reply_to_raw = header.raw_value();
                }
                HeaderName::ListUnsubscribe | HeaderName::ListId => {
                    is_from_list = true;
                }

                HeaderName::AutoSubmitted => {
                    is_from_list = true;
                }
                HeaderName::Other(name) if !is_from_list => {
                    is_from_list = name.eq_ignore_ascii_case("X-To-Get-Off-This-List")
                        || name.eq_ignore_ascii_case("X-List");
                }
                _ => {}
            }
        }

        if reply_to_raw.is_empty() {
            return;
        }

        if let Some(reply_to) = &ctx.output.reply_to {
            let reply_to_name = reply_to.name.as_deref().unwrap_or_default();
            ctx.result.add_tag("HAS_REPLYTO");

            if reply_to.email == ctx.output.from.email {
                ctx.result.add_tag("REPLYTO_EQ_FROM");
            } else {
                if reply_to.email.domain_part.sld == ctx.output.from.email.domain_part.sld {
                    ctx.result.add_tag("REPLYTO_DOM_EQ_FROM_DOM");
                } else {
                    if !is_from_list
                        && ctx
                            .output
                            .all_recipients()
                            .any(|r| r.email == reply_to.email)
                    {
                        ctx.result.add_tag("REPLYTO_EQ_TO_ADDR");
                    } else {
                        ctx.result.add_tag("REPLYTO_DOM_NEQ_FROM_DOM");
                    }

                    if !(is_from_list
                        || ctx
                            .output
                            .recipients_to
                            .iter()
                            .any(|r| r.email == ctx.output.from.email)
                        || ctx
                            .output
                            .env_to_orig_addr
                            .iter()
                            .any(|r| r.domain_part.sld == ctx.output.from.email.domain_part.sld)
                        || ctx.output.env_to_orig_addr.len() == 1
                            && ctx.output.env_to_orig_addr.contains(&ctx.output.from.email))
                    {
                        ctx.result.add_tag("SPOOF_REPLYTO");
                    }
                }

                if !reply_to_name.is_empty()
                    && reply_to_name == ctx.output.from.name.as_deref().unwrap_or_default()
                {
                    ctx.result.add_tag("REPLYTO_DN_EQ_FROM_DN");
                }
            }

            if reply_to.email == ctx.output.env_from_addr {
                ctx.result.add_tag("REPLYTO_ADDR_EQ_FROM");
            }

            // Validate unnecessary encoding
            if reply_to.email.address.is_ascii() && reply_to_name.is_ascii() {
                match excess_encoding(std::str::from_utf8(reply_to_raw).unwrap_or_default()) {
                    ExcessEncoding::QuotedPrintable => {
                        // Reply-To header is unnecessarily encoded in quoted-printable
                        ctx.result.add_tag("REPLYTO_EXCESS_QP");
                    }
                    ExcessEncoding::Base64 => {
                        // Reply-To header is unnecessarily encoded in base64
                        ctx.result.add_tag("REPLYTO_EXCESS_BASE64");
                    }
                    ExcessEncoding::None | ExcessEncoding::Other => {}
                }
            }
        } else {
            ctx.result.add_tag("REPLYTO_UNPARSABLE");
        }
    }
}

// fork: Reply-To na freemail u ověřeného odesílatele (naMailu.cz, 31. 12. 2026)
//
// Inzertní a tržní servery (Bazoš: From noreply@bazos.cz, Reply-To kupující na
// Gmailu) posílají odpověď na inzerát s Reply-To na jinou, často freemailovou
// adresu. SPOOF_REPLYTO (+6) a FREEMAIL_REPLY_TO_NEQ_FROM_DOM (+3) samy přehlasují
// projitý DMARC, DKIM i výbornou reputaci (16. 12. 2026: skóre 9,1 → Junk).
//
// Když je odesílatelská doména ověřená (DMARC_POLICY_ALLOW + DKIM_ALLOW) a IP
// má reputaci SenderScore 8 nebo 9, Reply-To jinam už nic nepodvrhuje: pravidla
// se nahradí informativním tagem bez skóre. Platí obecně, bez výjimek pro
// jednotlivé servery. Phishing z ukradeného účtu u velkého poskytovatele dál
// chytají obsahová pravidla, URL a klasifikátor.

/// Tagy, které u ověřeného odesílatele s dobrou reputací přestanou platit.
pub const REPLYTO_TAGY_DUVERYHODNY: [&str; 2] = ["SPOOF_REPLYTO", "FREEMAIL_REPLY_TO_NEQ_FROM_DOM"];
/// Informativní tag (bez skóre), který je nahradí — ať je ve výsledku vidět proč.
pub const REPLYTO_TAG_DUVERYHODNY: &str = "REPLYTO_TRUSTED_SENDER";

/// Upraví tagy na místě; vrací `true`, když něco odebral.
pub fn uprav_replyto_duveryhodny(
    tags: &mut store::ahash::AHashSet<compact_str::CompactString>,
) -> bool {
    let has = |tags: &store::ahash::AHashSet<compact_str::CompactString>, t: &str| tags.contains(t);
    if !(has(tags, "DMARC_POLICY_ALLOW")
        && has(tags, "DKIM_ALLOW")
        && (has(tags, "RBL_SENDERSCORE_REPUT_8") || has(tags, "RBL_SENDERSCORE_REPUT_9")))
    {
        return false;
    }
    let mut odebrano = false;
    for tag in REPLYTO_TAGY_DUVERYHODNY {
        odebrano |= tags.remove(tag);
    }
    if odebrano {
        tags.insert(compact_str::CompactString::const_new(REPLYTO_TAG_DUVERYHODNY));
    }
    odebrano
}

#[cfg(test)]
mod replyto_duveryhodny_tests {
    use super::*;
    use store::ahash::AHashSet;
    use compact_str::CompactString;

    fn set(t: &[&str]) -> AHashSet<CompactString> {
        t.iter().map(|s| CompactString::from(*s)).collect()
    }

    #[test]
    fn bazos_odpoved_na_inzerat() {
        let mut t = set(&["RBL_SENDERSCORE_REPUT_9", "DMARC_POLICY_ALLOW", "DKIM_ALLOW", "SPF_ALLOW",
            "FREEMAIL_REPLY_TO", "MISSING_MIME_VERSION", "FREEMAIL_REPLY_TO_NEQ_FROM_DOM", "SPOOF_REPLYTO"]);
        assert!(uprav_replyto_duveryhodny(&mut t));
        assert!(!t.contains("SPOOF_REPLYTO") && !t.contains("FREEMAIL_REPLY_TO_NEQ_FROM_DOM"));
        assert!(t.contains(REPLYTO_TAG_DUVERYHODNY) && t.contains("MISSING_MIME_VERSION"));
    }

    #[test]
    fn reputace_8_staci() {
        let mut t = set(&["RBL_SENDERSCORE_REPUT_8", "DMARC_POLICY_ALLOW", "DKIM_ALLOW", "SPOOF_REPLYTO"]);
        assert!(uprav_replyto_duveryhodny(&mut t));
    }

    #[test]
    fn bez_dmarc_nebo_dkim_nebo_reputace_beze_zmeny() {
        for chybi in ["DMARC_POLICY_ALLOW", "DKIM_ALLOW", "RBL_SENDERSCORE_REPUT_9"] {
            let mut t = set(&["RBL_SENDERSCORE_REPUT_9", "DMARC_POLICY_ALLOW", "DKIM_ALLOW", "SPOOF_REPLYTO"]);
            t.remove(chybi);
            assert!(!uprav_replyto_duveryhodny(&mut t), "{chybi}");
            assert!(t.contains("SPOOF_REPLYTO"));
        }
    }

    #[test]
    fn slaba_reputace_beze_zmeny() {
        let mut t = set(&["RBL_SENDERSCORE_REPUT_7", "DMARC_POLICY_ALLOW", "DKIM_ALLOW", "SPOOF_REPLYTO"]);
        assert!(!uprav_replyto_duveryhodny(&mut t));
    }

    #[test]
    fn bez_replyto_tagu_nic_nepridava() {
        let mut t = set(&["RBL_SENDERSCORE_REPUT_9", "DMARC_POLICY_ALLOW", "DKIM_ALLOW"]);
        assert!(!uprav_replyto_duveryhodny(&mut t));
        assert!(!t.contains(REPLYTO_TAG_DUVERYHODNY));
    }
}
