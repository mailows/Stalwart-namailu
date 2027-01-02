# Namailu fork of Stalwart 1.2.3

Branch `namailu-1.2.3`: `namailu-1.2` with upstream `v1.2.3` merged in (6. 12. 2026)
and change 16. Branch `namailu-1.2` was on top of upstream `v1.2.1` (30. 11. 2026,
rebased from `namailu-1.0` on `v1.0.3`; conflicts were textual, see the commit
messages).
Upstream 1.2.1 makes Basic logins on an OIDC directory fail as invalid
credentials; this fork keeps change 1 (the IdP password oracle) on purpose.

Branch `namailu-1.0` (the previous base) carried the changes of the
0.16.26 fork (`namailu-unified-password`, `bad1ab44a`) ported by hand: 1.0 is a
rewrite and none of them applies as a patch. Plan and status:
`mail-server/PLAN_STALWART_1.0.md` in the runbook. Every change is marked
`naMailu fork` in the code and has unit tests in a `namailu_*tests` module
(upstream ships no tests with 1.0).

| # | change | status | files |
|---|---|---|---|
| 1 | unified HUMAN password: Basic credentials verified by the IdP (`password_verification_endpoint`) | ported | `crates/directory/src/backend/oidc/{mod,config,lookup}.rs` |
| 2 | HTTP Basic credential cache capped at 60 s | ported (Bearer is bounded by `exp` upstream) | `crates/http/src/auth/authenticate.rs` |
| 3 | lazy OIDC discovery: a provider that is down at boot does not leave the directory unavailable | ported | `crates/directory/src/backend/oidc/*`, `crates/directory/src/core/dispatch.rs` and its four callers |
| 4 | JMAP session URLs follow the requested host (`STALWART_PUBLIC_URL_HOSTS`) | ported | `crates/http/src/request.rs` |
| 5 | authentication backend error = temporary failure (IMAP `[UNAVAILABLE]`, POP3 `[SYS/TEMP]`) | ported | `crates/{imap,pop3}/src/op/authenticate.rs` |
| 6 | default calendar / address book names without the account name | ported | `crates/groupware/src/cache/mod.rs` |
| 7 | outgoing Sieve (redirect/vacation/notify) asks the RCPT hook, bound to the account | ported | `crates/email/src/sieve/{outbound_hook,outgoing_spam,ingest,mod}.rs`, `crates/email/src/message/delivery.rs`, `crates/smtp/src/outbound/{scan_pending,local,delivery,mod}.rs`, `crates/smtp/src/queue/{mod,spool}.rs` |
| 8 | delayed send with a release-time quota gate | ported | `crates/smtp/src/outbound/{release_gate,delivery,mod}.rs`, `crates/smtp/src/inbound/{mail,data,session}.rs`, `crates/smtp/src/inbound/hooks/{mod,message}.rs`, `crates/smtp/src/core/mod.rs`, `crates/smtp/src/queue/{mod,spool}.rs` |
| 9 | DATA hook on the exact queued bytes, only verdict headers after it | ported | `crates/smtp/src/inbound/data.rs`, `crates/smtp/src/inbound/hooks/{mod,message}.rs` |
| 10 | spam score for the hook also for authenticated mail (`X-Spam-Score`, `X-Spam-Tags`) | ported | `crates/spam-filter/src/analysis/outgoing.rs`, `crates/smtp/src/inbound/{spam,data}.rs`, `crates/smtp/src/inbound/hooks/message.rs` |
| 11 | `verifiedEnvelopeSender`, `dkimVerifiedFrom` in the hook context | ported | `crates/smtp/src/{core/mod,inbound/{mail,session,data}}.rs`, `crates/smtp/src/inbound/hooks/{mod,message}.rs` |
| 12 | scan + strip verdict headers on JMAP import/set and IMAP APPEND | ported | `crates/email/src/message/ingest.rs`, `crates/jmap/src/email/{import,set}.rs`, `crates/imap/src/op/append.rs` |
| 13 | Google FBL: server-owned, DKIM-signed Feedback-ID | ported | `crates/smtp/src/inbound/{data,dkim}.rs`, `crates/common/src/config/smtp/auth.rs` |
| 14 | open IMAP/POP3/ManageSieve sessions revalidate the account (review K5) | **dropped in 1.2**: upstream 1.2.0 does the same (`Server::assert_session_access` before every command and on IDLE wake-ups, `BYE` on revocation) | — |
| 15 | verified bulk mail (newsletters) goes to the account's "Hromadné"/"Bulk" folder instead of Junk | new in 1.2 | `crates/email/src/mailbox/{bulk,mod}.rs`, `crates/email/src/cache/mailbox.rs`, `crates/common/src/lib.rs` (`MailboxCache::fork_flags`), `crates/email/src/message/ingest.rs`, JMAP `namailuIsBulk` |

## Unified password (1, 3, 5)

The OIDC directory reads the private `password_verification_endpoint` from the
provider metadata. 1.0 fetches `/.well-known/oauth-authorization-server` first and
the OpenID configuration second; the Namailu IdP serves the same document on both.
The endpoint must be HTTPS on the issuer's host without userinfo, otherwise
discovery fails. Stalwart POSTs `{"username","password"}` with the bearer token
from `STALWART_OIDC_BASIC_AUTH_TOKEN` (never logged, not in the registry).
`204` = valid, `401/403/429` = invalid credentials, anything else, a network
error or a missing token = provider error. A provider error is answered as a
temporary failure (IMAP `NO [UNAVAILABLE]`, POP3 `-ERR [SYS/TEMP]`, SMTP `454
4.7.0`) and is not counted by the auth fail2ban, so a client never drops a stored
password because the IdP was briefly down. App passwords are checked by Stalwart
before the directory and never reach the endpoint.

Upstream retries discovery for 30 s at startup and then marks the directory
`Unavailable` until the next configuration reload (and a reload with a failing
directory is rejected as a whole). The fork tries once at startup; a transient
failure only logs a warning and the first use retries, at most one attempt per
2 s while the provider is down. A misconfiguration (issuer mismatch, missing
introspection endpoint) still fails the directory at startup. The HTTP timeout
towards the provider is 10 s instead of 30 s.

## Spam score for the hook (10)

Upstream does not classify authenticated sessions. The fork scores them for the
DATA-stage MTA hook only: `serverHeaders` carry `X-Spam-Score` (all mail that was
scored) and `X-Spam-Tags` (authenticated mail). Nothing is added to the message,
nothing is trained and recipients' spam flags are untouched; the hook decides.
For authenticated mail only content tags are added up; tags about the sending
infrastructure (SPF/DKIM/DMARC/ARC, RBL, rDNS, HELO, Received, IP/ASN, AUTH) are
listed with `*` but not counted, because they describe our own server.

## Client ingest (12)

JMAP `Email/import`, `Email/set` and IMAP `APPEND` store bytes the client supplies
and bypass the SMTP DATA hook that writes `X-Namailu-Scan-*`.
`strip_untrusted_ingest_headers` removes `X-Namailu-*`, `X-Spam-*`,
`Authentication-Results` and `Received-SPF` (with folded continuation lines, bare
CR line ends and space before the colon) on all three paths. Before storing,
`email_ingest_into` sends the bytes to the scanner (`<hook base>/scan-message`,
the single HTTPS `/mta-hook` with its headers and client). The verdict must name
`engine=clamav` and the SHA-256 of exactly these bytes; `malware`, `suspicious`
and `limit` are refused (550), anything else that is not clean, a missing scanner
or a network error is a temporary failure (451). An imported blob that was
stripped is stored as a new blob.

## DATA hook on the exact queued bytes (9)

Upstream runs the DATA hook on the received message, before milter changes and
trusted DATA Sieve, and applies its answer through the generic milter modifier,
which rewrites every header. The fork applies milter changes first, runs Sieve,
normalizes `Feedback-ID` (13) and then runs the hook last on exactly the bytes
that will be queued (`message.rawBase64`; the lossy text `contents` is empty at
DATA) with the final envelope. After the hook only `X-Namailu-Scan-Status`,
`X-Namailu-Scan-Engine` (both required) and the removal of
`X-Namailu-Quarantine-Release` are applied, byte for byte; any other change, or a
missing verdict, is `451 4.3.0`. A milter or Sieve that adds or duplicates a
recipient not authorized at RCPT (where quotas and agent restrictions are
charged) is `451`. If a filter changed the message, `dkimVerifiedFrom` is
dropped and authenticated mail is scored again on the final bytes.

## Outgoing Sieve copies (7)

Upstream queues `redirect`, `vacation` and `notify` copies of a user Sieve script
without an SMTP session, so no hook or rate limit sees them. The fork asks the
RCPT-stage hook for every recipient (`context.stage=rcpt`, `sasl.login` = the
account, `context.sieve` = `redirect`/`message`, `sievePhase` = `reserve`/`check`,
`sieveAccountId`, `sieveGeneratedAtUs`, `sieveMessageId` as an idempotency key),
then scans the final bytes with the DATA hook (`rawBase64`, `serverHeaders` with
the outgoing score where forwarding tags are not counted). Only the two
`X-Namailu-Scan-*` headers may change. `accept` allows, `reject` with a 4xx status,
an error, a timeout or a missing hook means *wait*, anything else refuses.

1.0 runs Sieve actions synchronously, so the checks run in `gate_autogenerated`
after the script finished and before the implicit-keep fail-safe: a refused
redirect files the message into the inbox instead of losing it. A copy that has
to wait is queued with `RCPT_SIEVE_UNCHECKED` and/or `RCPT_SIEVE_SCAN_PENDING`
(per recipient, because a multi-queue save merges only recipients). Every queued
Sieve copy carries `FROM_SIEVE_POLICY` and `Metadata::SieveAccount`
(`login\0generated_at_us\0message_id`, id = account id + 1); before every delivery
attempt `scan_pending_gate` checks each due recipient again (`check`, or
`reserve` when the first answer was lost), scans when still pending and
reschedules on an outage. A copy without the binding is held until it expires.
An alias that expands to other addresses needs its own reservation in the queue.

Since 6 Dec 2026 the final scan may also *delete* the verdict headers
(`Authentication-Results`, `Received-SPF`, `X-Spam-Status`, `X-Spam-Score`): the
scanner strips them from authenticated mail, and a redirect of mail from the
internet carries them, so every such redirect used to be dropped ("Final Sieve DATA
scan rejected the generated message"). The DATA hook of authenticated SMTP
(`apply_scan_verdict_headers`, change 9) accepts the same deletions.

Since 2 Jan 2027 a forwarded message keeps the verdict of its own delivery: a
message that was not spam on arrival must not become spam because it is forwarded.
The DATA hook gets `context.sieve` = `redirect` (it used to be `message` for every
copy) and `sieveInboundVerdict` = `ham` when the recipient's inbound percentage is
known and below 50 and the script left the message byte-identical
(`inherits_inbound_ham`); the scanner then checks malware but not the score. The
verdict counts only for mail from outside (`Message::has_inbound_verdict`):
authenticated submissions are classified too, and a Sieve copy carries the
percentage of its original even when rewritten. Internal mail, mail edited by the
script and a forward of a forward whose first copy did not inherit the verdict are
scored as before, so a forward cannot launder outgoing spam. A message
classified as spam on arrival is not redirected at all and is filed as junk. The
verdict survives a postponed scan as `FROM_SIEVE_INBOUND_HAM` (bit 52). The scanner
must be deployed first; an older one ignores the new field.

## Delayed send charges the quota at release (8)

A hook that charges per-account quota at RCPT would charge a held message
(`HOLDFOR`/`HOLDUNTIL`, JMAP `EmailSubmission` with a send time, which 1.0 also
submits through a local SMTP session) when it is submitted, although it leaves days
later: a client could stockpile quota into one release window, and a message held
before a suspension would still go out.

- A hold needs an authenticated session and an RCPT-stage hook, otherwise `MAIL
  FROM` answers `501 5.5.4`.
- RCPT and DATA hook calls of a held submission carry `context.futureRelease =
  "hold"` (check, do not charge). Every recipient is queued with
  `RCPT_RELEASE_UNCHECKED` and `Metadata::ReleaseAccount` stores
  `login\0started_at_us` with `id = account id + 1`.
- When such a recipient is due, `release_gate` asks the RCPT hook for that login
  with `context.futureRelease = "release"`, `releaseAccountId`,
  `releaseQueuedAtUs`, `releaseQueueId` and the recipients released so far.
  `accept` clears the flag; a 4xx reject, a timeout (10 s), an unknown answer or a
  missing hook waits on the queue retry intervals with the submission expiry kept;
  any other reject fails the recipient with the hook's message (DSN).
  Entries without a complete binding wait for operator review.

## Google Feedback Loop header (13)

Authenticated submission: every client `Feedback-ID` (with folded lines) is
removed and one server-owned value is added before the DATA hook:
`<org-tag>:<account-tag>:mail:namailu`, each tag the first 12 hex digits of a
keyed BLAKE3 hash of a Stalwart id, keyed from `STALWART_FEEDBACK_ID_KEY` (at least
32 characters; without it no header is added, client values are still removed).
Same KDF context as the 0.16 fork, so tags stay identical as long as account and
domain ids survive the migration. The org tag is the tenant if there is one (not
with the `postgres s3` build), otherwise the domain of the account's primary
address. Authenticated mail is DKIM1-signed by a second set of signers built from
the same keys that always cover `Feedback-ID`, also for older keys whose persisted
header list lacks it; other mail never signs a `Feedback-ID`. (The registry
default header list is generated code and left unchanged.)

## Bulk folder (15)

A message the spam filter calls spam is filed into the account's bulk folder
instead of Junk when the
filter's own `X-Spam-Result` (the topmost one, prepended at DATA; a sender's
header of the same name is below it and ignored) shows:

- a list marker: `HAS_LIST_UNSUB`, `MAILLIST` or `PRECEDENCE_BULK`;
- `DKIM_ALLOW` and `DMARC_POLICY_ALLOW` (the From domain is not forged);
- no rule scoring 3.0 or more and no rule containing `PHISH`;
- a total below 9.0.

`X-Spam-Status: No, reason=bulk`, no `$Junk` keyword, no classifier training.
Card-in-address-book and trusted-reply overrides still win (they go to Inbox).
Only messages headed for Inbox are considered (a Sieve `fileinto` is kept).

The folder is created with the first such message, by account locale:
`cs-CZ` → "Hromadné", `en-GB` → "Bulk"; any other locale (the default `en-US`)
→ no folder, the behaviour is upstream's. The control plane sets the locale of
human mailboxes (`app/jazyk_uctu.py`); agent mailboxes stay `en-US` and keep
Junk, which their API exposes as `spam`.

Markers live in the upper byte of `Mailbox::flags` (role = low nibble, presence
metadata = next nibble; upstream and 1.0.3 mask both, so a rollback ignores
them):

- `FORK_FLAG_BULK_FOLDER` (bit 15) on the bulk folder: found whatever its name
  or place, so the user may rename or move it;
- `FORK_FLAG_BULK_PROVISIONED` (bit 14) on INBOX once a folder was created: if
  the user deletes the bulk folder it is not created again (mail goes to Junk).
  Creating a top-level "Hromadné"/"Bulk" folder by hand turns it back on.

JMAP `Mailbox/get` has a read-only fork property `namailuIsBulk` (returned only
when requested; `crates/jmap-proto/src/object/mailbox.rs`,
`crates/jmap/src/mailbox/get.rs`). The control plane's agent API and MCP find
the bulk folder by it, whatever its name.

An existing top-level "Hromadné"/"Bulk" folder is adopted instead of creating a
second one. Creation runs under the mailbox-name lock and respects the
`MaxMailboxes` quota.

## Identity relay: Amazon SES (16)

Amazon SES signs with its own key (Easy DKIM, `d=` our domain), refuses a message
that already carries two `DKIM-Signature` headers ("Duplicate header"), replaces
`Message-ID` with `<{id}@email.amazonses.com>` and answers DATA with `250 Ok {id}`.
A signing condition on the recipient cannot help: `dkimSignDomain` is evaluated
after `rcpt_to` is cleared.

A relay route (`x:MtaRoute` Relay) whose name starts with `ses-` is therefore an
*identity relay* (`crates/smtp/src/outbound/identity_relay.rs`):

- the copy sent to the relay leaves out the `DKIM-Signature` fields whose `d=` is the
  envelope sender's domain; other signatures and the queued message stay as they are;
- after `250` the relay's id is paired with the original `Message-ID`, logged as a
  `delivery.delivered` event with `id` = relay id, and POSTed (fire-and-forget,
  10 s) as JSON `{relay, queueId, from, to[], messageId, relayMessageId}` to
  `NAMAILU_RELAY_NOTIFY_URL` with `Authorization: Bearer $NAMAILU_RELAY_NOTIFY_TOKEN`.
  Without both variables nothing is sent. The control plane stores the pair so
  bounces quoting the SES id find the original message;
- the pair is also kept in the in-memory store (`KV_NAMAILU_RELAY_ID`, 400 days).
  On ingest, `In-Reply-To`/`References` ids at `*.amazonses.com` (up to 8) are
  looked up and our original id is added to the thread keys, so a Gmail reply joins
  the sender's thread (webmail, IMAP and JMAP alike) and later replies follow it.

## Build

`Dockerfile.namailu` builds the binary with the features the deployment uses
(`postgres s3`) on top of the official `stalwartlabs/stalwart:v1.2.3` image.
