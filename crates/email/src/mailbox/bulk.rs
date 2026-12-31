/*
 * SPDX-FileCopyrightText: 2026 naMailu
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! naMailu fork (NAMAILU_FORK.md #15): verified bulk mail goes to a "Bulk"
//! folder instead of Junk.
//!
//! A newsletter the recipient subscribed to often scores just over the spam
//! threshold (tracking links on URIBL grey lists, quoted-printable subjects…)
//! and ended in Junk next to real spam. Such a message is filed into the
//! account's bulk folder ("Hromadné" or "Bulk", created with the first such
//! message, see [`bulk_mailbox_id`]) when the spam filter's own verdict shows
//! all of:
//!
//! * a mailing-list marker (`HAS_LIST_UNSUB`, `MAILLIST` or `PRECEDENCE_BULK`),
//! * a valid DKIM signature and a passing DMARC policy (`DKIM_ALLOW` and
//!   `DMARC_POLICY_ALLOW`), so the sender domain is not forged,
//! * no strong finding: no single rule scoring [`BULK_STRONG_TAG_SCORE`] or
//!   more and no phishing rule at all,
//! * a total score below [`BULK_MAX_SCORE`].
//!
//! Everything else that the filter calls spam still goes to Junk. Messages
//! already in Junk are never moved. The verdict is read from the topmost
//! `X-Spam-Result` header, which the spam filter prepends at DATA; a header
//! of the same name supplied by the sender sits below it and is ignored.

use super::{
    FORK_FLAG_BULK_FOLDER, FORK_FLAG_BULK_PROVISIONED, INBOX_ID, Mailbox,
};
use crate::cache::MessageCacheFetch;
use common::{
    MessageStoreCache, Server, auth::AccountCache, storage::index::ObjectIndexBuilder,
};
use registry::schema::enums::{Locale, StorageQuota};
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder},
};
use trc::AddContext;
use types::collection::Collection;

/// Total score at or above which a message stays in Junk even if it is bulk.
pub const BULK_MAX_SCORE: f64 = 9.0;
/// A single rule scoring this much or more is a strong spam signal.
pub const BULK_STRONG_TAG_SCORE: f64 = 3.0;

/// Existing top-level folder names adopted as the bulk folder, lowercase.
const BULK_FOLDER_NAMES: [&str; 2] = ["hromadné", "bulk"];

const LIST_TAGS: [&str; 3] = ["HAS_LIST_UNSUB", "MAILLIST", "PRECEDENCE_BULK"];

/// Parses an `X-Spam-Result` value (`TAG (score),\r\n\tTAG (score)…`).
pub fn parse_spam_result(value: &str) -> Vec<(&str, f64)> {
    value
        .split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            let (tag, rest) = entry.split_once('(')?;
            let score = rest.trim().strip_suffix(')')?.trim().parse::<f64>().ok()?;
            let tag = tag.trim();
            (!tag.is_empty()).then_some((tag, score))
        })
        .collect()
}

/// Decides from the spam filter's rule list whether a spam verdict is
/// verified bulk mail (see the module documentation).
pub fn is_verified_bulk(tags: &[(&str, f64)]) -> bool {
    if tags.is_empty() {
        return false;
    }
    let has = |name: &str| tags.iter().any(|(tag, _)| *tag == name);
    let total: f64 = tags.iter().map(|(_, score)| *score).sum();

    LIST_TAGS.iter().any(|tag| has(tag))
        && has("DKIM_ALLOW")
        && has("DMARC_POLICY_ALLOW")
        && total < BULK_MAX_SCORE
        && !tags.iter().any(|(tag, score)| {
            *score >= BULK_STRONG_TAG_SCORE || tag.contains("PHISH")
        })
}

/// Value of the first (topmost) header `name` in the raw message, unfolded.
pub fn first_header(raw: &[u8], name: &str) -> Option<String> {
    let mut value: Option<String> = None;
    for line in raw.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let is_continuation = line.starts_with(b" ") || line.starts_with(b"\t");
        if let Some(value) = value.as_mut() {
            if is_continuation {
                value.push(' ');
                value.push_str(String::from_utf8_lossy(line).trim());
                continue;
            }
            break;
        }
        if is_continuation {
            continue;
        }
        if let Some(colon) = line.iter().position(|byte| *byte == b':') {
            let field = line[..colon].trim_ascii_end();
            if field.eq_ignore_ascii_case(name.as_bytes()) {
                value = Some(String::from_utf8_lossy(&line[colon + 1..]).trim().to_string());
            }
        }
    }
    value
}

/// The verdict of the message's topmost `X-Spam-Result` header.
pub fn message_is_verified_bulk(raw: &[u8]) -> bool {
    first_header(raw, "X-Spam-Result")
        .is_some_and(|value| is_verified_bulk(&parse_spam_result(&value)))
}

/// Name of a newly created bulk folder for an account whose locale is `locale`,
/// or `None` when the account must not get one.
///
/// The control plane sets the account locale of every human mailbox to the
/// customer's language: `cs-CZ` → "Hromadné", `en-GB` → "Bulk". Agent
/// mailboxes keep the default `en-US` and never get a bulk folder: the agent
/// API only knows the role folders, so a newsletter filed elsewhere would be
/// invisible to the agent, while Junk is exposed as `spam`.
pub fn bulk_folder_name(locale: Locale) -> Option<&'static str> {
    match locale {
        Locale::CsCZ => Some("Hromadné"),
        Locale::EnGB => Some("Bulk"),
        _ => None,
    }
}

fn find_marked(cache: &MessageStoreCache) -> Option<u32> {
    cache
        .mailboxes
        .items
        .iter()
        .find(|item| item.fork_flags & FORK_FLAG_BULK_FOLDER != 0)
        .map(|item| item.document_id)
}

/// A top-level folder named "Hromadné" or "Bulk" (any case).
fn find_by_name(cache: &MessageStoreCache) -> Option<u32> {
    cache
        .mailboxes
        .items
        .iter()
        .find(|item| {
            item.parent_id == u32::MAX
                && BULK_FOLDER_NAMES
                    .iter()
                    .any(|bulk| item.name.chars().flat_map(char::to_lowercase).eq(bulk.chars()))
        })
        .map(|item| item.document_id)
}

fn inbox_provisioned(cache: &MessageStoreCache) -> bool {
    cache
        .mailboxes
        .items
        .iter()
        .any(|item| item.document_id == INBOX_ID && item.fork_flags & FORK_FLAG_BULK_PROVISIONED != 0)
}

/// The account's bulk folder, created on the first verified bulk message.
///
/// * Accounts without a bulk language (agents that did not opt in) get `None`,
///   even if they had a bulk folder before.
/// * A folder carrying the bulk marker is used whatever its current name or
///   place: the user may rename or move it.
/// * An existing top-level "Hromadné"/"Bulk" folder is adopted (marked).
/// * If the account had a bulk folder and the user deleted it (INBOX carries
///   the "provisioned" marker), nothing is created and the message goes to
///   Junk as before. Creating a top-level "Hromadné"/"Bulk" folder by hand
///   turns the feature back on (it is adopted).
/// * Otherwise a new subscribed top-level folder is created in the account's
///   language. Accounts without a bulk language (agents) get `None`.
pub async fn bulk_mailbox_id(server: &Server, account_id: u32) -> trc::Result<Option<u32>> {
    let cache = server
        .get_cached_messages(account_id)
        .await
        .caused_by(trc::location!())?;
    // The locale is checked first: switching an account back to the default
    // locale (agent opt-out) stops filing even into an existing bulk folder.
    let account = server.account(account_id).await.caused_by(trc::location!())?;
    let Some(name) = bulk_folder_name(account.locale) else {
        return Ok(None);
    };
    if let Some(id) = find_marked(&cache) {
        return Ok(Some(id));
    }
    if inbox_provisioned(&cache) && find_by_name(&cache).is_none() {
        return Ok(None);
    }

    // 1.4: upstream dropped the mailbox name lock for optimistic writes. The
    // provisioning batch rewrites INBOX `with_current`, so of two parallel
    // deliveries only one commits; the other fails the assertion and retries
    // on a fresh cache, where it finds the marked folder.
    let mut attempt = 0;
    loop {
        attempt += 1;
        match provision(server, account_id, name, &account).await {
            Err(err) if attempt < 3 && err.is_assertion_failure() => continue,
            result => return result,
        }
    }
}

async fn provision(
    server: &Server,
    account_id: u32,
    name: &str,
    account: &AccountCache,
) -> trc::Result<Option<u32>> {
    // Re-read: a parallel delivery may have created it.
    let cache = server
        .get_current_messages(account_id)
        .await
        .caused_by(trc::location!())?;
    if let Some(id) = find_marked(&cache) {
        return Ok(Some(id));
    }
    let existing = find_by_name(&cache);
    if existing.is_none() && inbox_provisioned(&cache) {
        return Ok(None);
    }

    let mut batch = BatchBuilder::new();
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Mailbox);

    // Mark INBOX so a folder the user deletes is not created again.
    let Some(inbox) = server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            account_id,
            Collection::Mailbox,
            INBOX_ID,
        ))
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(None);
    };
    let inbox = inbox
        .to_unarchived::<Mailbox>()
        .caused_by(trc::location!())?;
    let mut new_inbox = inbox.deserialize::<Mailbox>().caused_by(trc::location!())?;
    new_inbox.flags |= FORK_FLAG_BULK_PROVISIONED;
    batch
        .with_document(INBOX_ID)
        .custom(
            ObjectIndexBuilder::new()
                .with_current(inbox)
                .with_changes(new_inbox),
        )
        .caused_by(trc::location!())?;

    // Adopt an existing top-level folder of that name (any language).
    if let Some(document_id) = existing {
        let Some(current) = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::Mailbox,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?
        else {
            return Ok(None);
        };
        let current = current
            .to_unarchived::<Mailbox>()
            .caused_by(trc::location!())?;
        let mut marked = current.deserialize::<Mailbox>().caused_by(trc::location!())?;
        marked.flags |= FORK_FLAG_BULK_FOLDER;
        batch
            .with_document(document_id)
            .custom(
                ObjectIndexBuilder::new()
                    .with_current(current)
                    .with_changes(marked),
            )
            .caused_by(trc::location!())?;
        server.commit_batch(batch).await.caused_by(trc::location!())?;
        return Ok(Some(document_id));
    }

    if cache.mailboxes.items.len() + 1
        > server.object_quota(account.object_quotas(), StorageQuota::MaxMailboxes) as usize
    {
        return Ok(None);
    }

    let mut mailbox = Mailbox::new(name).with_subscriber(account_id);
    mailbox.flags |= FORK_FLAG_BULK_FOLDER;
    let slot = batch.reserve_document_ids(account_id, Collection::Mailbox, 1);
    let slot = slot.iter().next().ok_or_else(|| {
        trc::StoreEvent::UnexpectedError
            .into_err()
            .details("No document id reserved for the bulk folder")
    })?;
    batch
        .with_account_id(account_id)
        .with_collection(Collection::Mailbox)
        .create_document(slot)
        .custom(ObjectIndexBuilder::<(), _>::new().with_changes(mailbox))
        .caused_by(trc::location!())?;
    let assigned = server.commit_batch(batch).await.caused_by(trc::location!())?;
    Ok(Some(assigned.slot(slot)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real verdicts seen on 2026-11-29 (newsletters and cold outreach).
    const CNHL: &str = "RBL_SENDERSCORE_REPUT_9 (-1.00), DMARC_POLICY_ALLOW (-0.50),\r\n\tDKIM_ALLOW (-0.20), MAILLIST (-0.20), SPF_ALLOW (-0.20), HAS_LIST_UNSUB (-0.01),\r\n\tFORGED_SENDER (0.30), URI_COUNT_ODD (0.50), PARTS_DIFFER (1.00),\r\n\tSUBJECT_HAS_CURRENCY (1.00), SUBJ_EXCESS_QP (1.20), TO_EXCESS_QP (1.20),\r\n\tHTML_SHORT_LINK_IMG_1 (2.00), URIBL_GREY (2.50)";
    const GETFPV_SPAMCOP: &str = "DMARC_POLICY_ALLOW (-0.50), DKIM_ALLOW (-0.20), SPF_ALLOW (-0.20),\r\n\tHAS_LIST_UNSUB (-0.01), FORGED_SENDER (0.30), MID_RHS_NOT_FQDN (0.50),\r\n\tMV_CASE (0.50), URI_COUNT_ODD (0.50), PARTS_DIFFER (1.00),\r\n\tHTML_SHORT_LINK_IMG_1 (2.00), URIBL_GREY (2.50), RBL_SPAMCOP (4.00)";
    const COLD: &str = "DMARC_POLICY_ALLOW (-0.50), DKIM_ALLOW (-0.20), SPF_ALLOW (-0.20),\r\n\tHELO_IPREV_MISMATCH (1.00), MID_RHS_MATCH_FROM (1.00), ABUSE_SURBL (5.00)";
    const PHISH: &str = "DMARC_POLICY_ALLOW (-0.50), DKIM_ALLOW (-0.20), HAS_LIST_UNSUB (-0.01),\r\n\tPHISH_EMOTION (1.00), URI_COUNT_ODD (0.50), MV_CASE (0.50), UNPARSABLE_URL (0.50),\r\n\tPARTS_DIFFER (1.00), FORGED_SENDER (0.30), HTML_SHORT_LINK_IMG_3 (0.50),\r\n\tRCVD_COUNT_ZERO (0.10), SPAM_EXTRA (1.90)";
    const NO_DMARC: &str = "DKIM_ALLOW (-0.20), MAILLIST (-0.20), SPF_ALLOW (-0.20),\r\n\tHAS_LIST_UNSUB (-0.01), DMARC_NA (1.00), EXT_CSS (1.00), SUBJ_EXCESS_QP (1.20),\r\n\tHTML_SHORT_LINK_IMG_1 (2.00), URIBL_GREY (2.50)";

    #[test]
    fn folder_name_follows_account_locale() {
        assert_eq!(bulk_folder_name(Locale::CsCZ), Some("Hromadné"));
        assert_eq!(bulk_folder_name(Locale::EnGB), Some("Bulk"));
        // Default locale = agent mailbox or not yet synced: no bulk folder.
        assert_eq!(bulk_folder_name(Locale::EnUS), None);
        assert_eq!(bulk_folder_name(Locale::default()), None);
        assert_eq!(bulk_folder_name(Locale::DeDE), None);
    }

    #[test]
    fn fork_markers_do_not_touch_role_or_metadata() {
        use crate::mailbox::{FORK_FLAGS_MASK, Mailbox};
        use types::special_use::SpecialUse;
        let mut mailbox = Mailbox::new("x").with_role(SpecialUse::Inbox);
        mailbox.flags |= FORK_FLAG_BULK_PROVISIONED;
        assert_eq!(mailbox.role(), SpecialUse::Inbox);
        mailbox.set_role(SpecialUse::Junk);
        assert_eq!(mailbox.flags & FORK_FLAGS_MASK, FORK_FLAG_BULK_PROVISIONED);
        assert_eq!(mailbox.role(), SpecialUse::Junk);
    }

    fn bulk(value: &str) -> bool {
        is_verified_bulk(&parse_spam_result(value))
    }

    #[test]
    fn parses_folded_header() {
        let tags = parse_spam_result(CNHL);
        assert_eq!(tags.len(), 14);
        assert_eq!(tags[0], ("RBL_SENDERSCORE_REPUT_9", -1.0));
        assert_eq!(tags[13], ("URIBL_GREY", 2.5));
    }

    #[test]
    fn verified_newsletter_is_bulk() {
        assert!(bulk(CNHL));
    }

    #[test]
    fn strong_rule_keeps_junk() {
        assert!(!bulk(GETFPV_SPAMCOP), "RBL listing is a strong signal");
        assert!(!bulk(COLD), "no list marker and ABUSE_SURBL");
    }

    #[test]
    fn phishing_rule_keeps_junk_whatever_its_score() {
        assert!(!bulk(PHISH));
    }

    #[test]
    fn unauthenticated_sender_keeps_junk() {
        assert!(!bulk(NO_DMARC), "DKIM alone does not prove the From domain");
        let no_dkim = CNHL.replace("DKIM_ALLOW (-0.20)", "DKIM_NA (0.00)");
        assert!(!bulk(&no_dkim));
    }

    #[test]
    fn high_total_keeps_junk() {
        let high = format!("{CNHL}, SUBJECT_HAS_EXCLAIM (2.90), HTML_SHORT_3 (2.90)");
        assert!(!bulk(&high));
    }

    #[test]
    fn folded_topmost_header_is_read_whole() {
        let raw = format!("Received: from x\r\nX-Spam-Result: {CNHL}\r\nSubject: s\r\n\r\nX-Spam-Result: {COLD}\r\n");
        assert!(message_is_verified_bulk(raw.as_bytes()));
        let value = first_header(raw.as_bytes(), "x-spam-result").unwrap();
        assert!(value.ends_with("URIBL_GREY (2.50)"));
    }

    #[test]
    fn header_only_in_body_is_ignored() {
        let raw = format!("Subject: s\r\n\r\nX-Spam-Result: {CNHL}\r\n");
        assert!(!message_is_verified_bulk(raw.as_bytes()));
    }

    #[test]
    fn missing_or_garbled_header_is_not_bulk() {
        assert!(!bulk(""));
        assert!(!bulk("garbage, more garbage"));
    }

    #[test]
    fn topmost_header_wins_over_a_forged_one() {
        let raw = format!(
            "X-Spam-Result: {GETFPV_SPAMCOP}\r\nFrom: a@example.com\r\nX-Spam-Result: {CNHL}\r\nSubject: x\r\n\r\nbody\r\n"
        );
        assert!(!message_is_verified_bulk(raw.as_bytes()));
    }
}
