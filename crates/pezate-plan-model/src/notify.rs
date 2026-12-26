// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-notify/1` payload: one notification, as machine facts only.
//!
//! The executor (`pezated-exec`) makes one for each plan state change
//! worth telling a person about, writes it to its spool directory
//! (`/run/pezate-exec/notify/<id>.json`) and a fixed-form line to the
//! journal. The notifier reads the spool, checks every file again with
//! [`Notification::parse`] and sends it on. The collector's facts
//! (`feed_stale`, `os_support_ending`, `osv_records_skipped`), the planner's (`ai_unavailable`,
//! from its status file) and the notifier's own `notifications_lost` and
//! `notifications_held_back` use the same payload; the notifier makes those itself and numbers them in
//! its own id space ([`LOCAL_ID_BASE`]). The executor also makes one kind
//! not about a plan, `paused` ([`Kind::from_executor`]).
//!
//! ```json
//! {"audit":{"hash":"sha256:...","log":"audit.jsonl","seq":12},
//!  "codes":["second_check_failed","unit_inactive"],
//!  "counts":{"packages":1,"steps":3},"from":"verifying",
//!  "host_id":"0123456789abcdef0123456789abcdef","id":7,
//!  "kind":"second_check_failed","plan_id":"pp-1","schema":"pezate-notify/1",
//!  "severity":"warning","state":"rolled_back","time":"2026-11-24T03:00:00Z"}
//! ```
//!
//! What may leave the host is only what is here: the kind, states, stable
//! codes, counts, the plan id and host id (both checked for their form)
//! and where the audit log records the change. Never an advisory's title
//! or summary, the AI's explanation, a step's text, unit or file names
//! from the plan, a host name, or any string that is not a checked code or
//! id.
//!
//! Receivers must treat an unknown kind ([`Kind`]) as a general notice,
//! never as a request to approve.
//!
//! # `included`: package names and CVE ids
//!
//! By default the payload carries codes only. Only when `[notify] include` names
//! `packages` or `cves` does the executor add, for the kinds about a plan,
//! the optional key `included` ([`Included`]):
//!
//! ```json
//! "included":{"cves_claimed":{"invalid":0,"items":["CVE-2026-0001"],"total":1},
//!   "packages":{"invalid":1,"items":["libssl3","openssl"],"total":2},
//!   "truncated":false}
//! ```
//!
//! What the lists are:
//!
//! - `packages`: the names of the plan's package steps, the names in the
//!   plan the administrator approved.
//! - `cves_claimed`: the CVE ids the plan's package steps say they fix.
//!   They come from the planner (the AI): a claim, not a fact. They are
//!   not checked against the feeds; a manipulated planner could list
//!   well-formed but unrelated ids. A receiver must show them as the
//!   plan's claim (the Slack message says "from the planner, not
//!   checked"). The config value stays `include = ["cves"]`.
//!
//! Each list is package names ([`is_package_name`], the Debian rule) or
//! CVE ids ([`crate::is_cve`]), checked for their form, each once,
//! sorted, at most [`MAX_INCLUDED`]; `total` is how many valid ones the plan has and
//! `invalid` how many entries were dropped for their form. A list not
//! configured is `null`. When the whole payload would be larger than
//! [`MAX_NOTIFY_BYTES`], both lists are emptied and `truncated` is `true`
//! (the totals stay). Nothing else from the plan is ever added: no unit or
//! file name, no host name, no text.
//!
//! The key is left out entirely when nothing is included, so a codes-only
//! payload is byte for byte what it was before `included` existed, and
//! the schema stays `pezate-notify/1`: the key is an optional addition
//! that a receiver of codes-only payloads never sees. (A reader that
//! refuses unknown keys, as the notifier does, must know it before a
//! sender turns `include` on; the executor and the notifier ship
//! together.) The CVE list's key was `cves` before any release; it was
//! renamed to `cves_claimed` without a new
//! schema, since no release carried the old key.
//!
//! Like the other contracts it is in canonical form
//! ([`crate::canonical_of`]) and read with [`crate::parse_canonical`]:
//! unknown keys are refused, every key is always present (`null` when
//! there is nothing), and the whole file is at most [`MAX_NOTIFY_BYTES`].

use serde::{Deserialize, Serialize};

use crate::fields::is_time;
use crate::{is_cve, is_plan_id, is_sha256, Error, MAX_CVES, MAX_STEPS};

/// The schema name of a notification.
pub const NOTIFY_SCHEMA: &str = "pezate-notify/1";
/// Largest notification, in bytes.
pub const MAX_NOTIFY_BYTES: usize = 4096;
/// Most codes in one notification.
pub const MAX_CODES: usize = 16;
/// Longest code.
pub const MAX_CODE: usize = 64;
/// The executor's first audit log file; later ones are `audit.<n>.jsonl`.
pub const FIRST_AUDIT_LOG: &str = "audit.jsonl";
/// Most entries in each list of [`Included`].
pub const MAX_INCLUDED: usize = 32;
/// Largest `total` or `invalid` of an [`Included`] list: every CVE of
/// every step of the largest plan.
pub const MAX_INCLUDED_TOTAL: u64 = (MAX_STEPS * MAX_CVES) as u64;

/// Every plan state name, as the executor writes them.
pub const STATES: &[&str] = &[
    "pending",
    "awaiting_second",
    "approved",
    "running",
    "verifying",
    "done",
    "rejected",
    "expired",
    "invalid",
    "rolling_back",
    "rolled_back",
    "awaiting_reboot",
    "needs_attention",
    "superseded",
];

/// What happened.
///
/// Receivers must treat an unknown kind as a general notice, never as a
/// request to approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A plan waits for approval (`pending`).
    AwaitingApproval,
    /// Stage 1 is approved; marked steps wait for the second stage.
    AwaitingSecond,
    /// A plan was applied and checked twice.
    Done,
    /// A plan did not run: it failed the check just before running
    /// (`invalid`) or was not approved in time (`expired`).
    Failed,
    /// A plan was rolled back.
    RolledBack,
    /// A rollback is set to take effect at the next reboot; the executor
    /// checks after the boot that it did (a rollback that did not land,
    /// or whose running kernel has no modules in the restored system, is
    /// then [`Kind::NeedsAttention`] with its code).
    AwaitingReboot,
    /// A plan needs a person.
    NeedsAttention,
    /// The second health check after an apply failed or could not run; the
    /// plan is being rolled back.
    SecondCheckFailed,
    /// The collector's feeds are old.
    FeedStale,
    /// The OS release's support is ending.
    OsSupportEnding,
    /// The notifier found notifications missing (a gap in the ids). Its
    /// `counts` is `null` like every kind not about a plan; how many were
    /// lost is the code [`lost_code`] (`lost_<n>`), after `notify_gap`.
    NotificationsLost,
    /// The planner's AI step keeps failing (from the planner's status
    /// file): codes `ai_failed_repeatedly` and or `ai_no_success_24h`,
    /// then the last failure's code.
    AiUnavailable,
    /// A plan has waited in `pending` for the plan auditor's result for
    /// too long and none came: the auditor is likely not running. The plan
    /// cannot be approved yet; it is neither approved nor refused.
    AuditOverdue,
    /// A plan that needed a person was closed as it is by a signed keep
    /// (`done`, reason `kept_as_is`): pezate did not apply it to the end
    /// nor roll it back; a person checked the machine.
    KeptAsIs,
    /// The collector's last import left out notices of a source (too
    /// large, or listing too many CVEs; from its status file). Its codes
    /// are the skip codes, `skipped_<n>` (how many), and, when some are
    /// for a Linux kernel package, `kernel_notices_skipped` and
    /// `kernel_<n>`; never an advisory id or any text of a notice.
    OsvRecordsSkipped,
    /// The executor was paused: no new plan starts until `pezate resume`
    /// (a plan already `verifying` still gets its second health check).
    /// Not about a plan. Its codes are fixed words: [`PAUSED_BY_PERSON`]
    /// or [`PAUSED_BY_EXECUTOR`], then, when the executor paused itself,
    /// the reason word (its pause reason, or the code the plan that made
    /// it pause stopped with).
    Paused,
    /// A plan that was `approved` (both stages signed, waiting to run) was
    /// rejected by a person before it ran.
    ApprovedPlanRejected,
    /// A plan was approved automatically (a low-risk security update on
    /// a host declared PL0 with a signed policy in force); it runs next.
    /// Its first code is [`AUTOMATICALLY_APPROVED`].
    AutoApproved,
    /// Automatic approval is no longer in force: it stopped after a
    /// failure, or its policy no longer applies. Not about a plan. Its
    /// codes are fixed words: the event's (`auto_stopped` or
    /// `policy_inactive`), then the reason's code.
    AutoApprovalOff,
    /// The file system of the executor's audit log has less free space
    /// than the executor keeps for it: nothing new starts until a person
    /// makes room. Not about a plan. Its code is `log_space_low`.
    LogSpaceLow,
    /// The notifier's hourly limit (`[notify] max_per_hour`) held back
    /// notifications from the executor, which are not sent later. Not
    /// about a plan. Its codes are `hourly_limit`, then how many were held
    /// back since the last such notification, [`held_back_code`]
    /// (`held_back_<n>`).
    NotificationsHeldBack,
}

/// The first code of a [`Kind::AutoApproved`] payload.
pub const AUTOMATICALLY_APPROVED: &str = "automatically_approved";

/// The first code of a [`Kind::Paused`] payload when a person's `pause`
/// paused the executor.
pub const PAUSED_BY_PERSON: &str = "paused_by_person";
/// The first code of a [`Kind::Paused`] payload when the executor paused
/// itself.
pub const PAUSED_BY_EXECUTOR: &str = "paused_by_executor";

/// How urgent a notification is. Fixed by the kind ([`Kind::severity`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Nothing is wrong.
    Info,
    /// Something did not go as planned; the host is in a known state.
    Warning,
    /// A person must act.
    Critical,
}

impl Kind {
    /// Every kind.
    pub const ALL: &'static [Kind] = &[
        Kind::AwaitingApproval,
        Kind::AwaitingSecond,
        Kind::Done,
        Kind::Failed,
        Kind::RolledBack,
        Kind::AwaitingReboot,
        Kind::NeedsAttention,
        Kind::SecondCheckFailed,
        Kind::FeedStale,
        Kind::OsSupportEnding,
        Kind::NotificationsLost,
        Kind::AiUnavailable,
        Kind::AuditOverdue,
        Kind::KeptAsIs,
        Kind::OsvRecordsSkipped,
        Kind::Paused,
        Kind::ApprovedPlanRejected,
        Kind::AutoApproved,
        Kind::AutoApprovalOff,
        Kind::LogSpaceLow,
        Kind::NotificationsHeldBack,
    ];

    /// The name as written in the payload.
    pub fn name(self) -> &'static str {
        match self {
            Kind::AwaitingApproval => "awaiting_approval",
            Kind::AwaitingSecond => "awaiting_second",
            Kind::Done => "done",
            Kind::Failed => "failed",
            Kind::RolledBack => "rolled_back",
            Kind::AwaitingReboot => "awaiting_reboot",
            Kind::NeedsAttention => "needs_attention",
            Kind::SecondCheckFailed => "second_check_failed",
            Kind::FeedStale => "feed_stale",
            Kind::OsSupportEnding => "os_support_ending",
            Kind::NotificationsLost => "notifications_lost",
            Kind::AiUnavailable => "ai_unavailable",
            Kind::AuditOverdue => "audit_overdue",
            Kind::KeptAsIs => "kept_as_is",
            Kind::OsvRecordsSkipped => "osv_records_skipped",
            Kind::Paused => "paused",
            Kind::ApprovedPlanRejected => "approved_plan_rejected",
            Kind::AutoApproved => "auto_approved",
            Kind::AutoApprovalOff => "auto_approval_off",
            Kind::LogSpaceLow => "log_space_low",
            Kind::NotificationsHeldBack => "notifications_held_back",
        }
    }

    /// The severity of this kind; a payload with another is refused.
    pub fn severity(self) -> Severity {
        match self {
            Kind::AwaitingApproval | Kind::AwaitingSecond | Kind::Done | Kind::AutoApproved => {
                Severity::Info
            }
            Kind::Failed
            | Kind::RolledBack
            | Kind::AwaitingReboot
            | Kind::SecondCheckFailed
            | Kind::FeedStale
            | Kind::OsSupportEnding
            | Kind::NotificationsLost
            | Kind::AiUnavailable
            | Kind::AuditOverdue
            | Kind::KeptAsIs
            | Kind::OsvRecordsSkipped
            | Kind::Paused
            | Kind::ApprovedPlanRejected
            | Kind::AutoApprovalOff
            | Kind::LogSpaceLow
            | Kind::NotificationsHeldBack => Severity::Warning,
            Kind::NeedsAttention => Severity::Critical,
        }
    }

    /// The plan states a payload of this kind may carry as `state`; empty
    /// for the kinds not about a plan (then `plan_id`, `state`, `from` and
    /// `counts` are `null`).
    pub fn states(self) -> &'static [&'static str] {
        match self {
            Kind::AwaitingApproval | Kind::AuditOverdue => &["pending"],
            Kind::AwaitingSecond => &["awaiting_second"],
            Kind::Done | Kind::KeptAsIs => &["done"],
            Kind::Failed => &["invalid", "expired"],
            Kind::RolledBack => &["rolled_back"],
            Kind::AwaitingReboot => &["awaiting_reboot"],
            Kind::NeedsAttention => &["needs_attention"],
            Kind::ApprovedPlanRejected => &["rejected"],
            Kind::AutoApproved => &["approved"],
            Kind::SecondCheckFailed => &[
                "rolling_back",
                "rolled_back",
                "awaiting_reboot",
                "needs_attention",
            ],
            Kind::FeedStale
            | Kind::OsSupportEnding
            | Kind::NotificationsLost
            | Kind::AiUnavailable
            | Kind::OsvRecordsSkipped
            | Kind::Paused
            | Kind::AutoApprovalOff
            | Kind::LogSpaceLow
            | Kind::NotificationsHeldBack => &[],
        }
    }

    /// Whether this kind is about one plan.
    pub fn is_plan(self) -> bool {
        !self.states().is_empty()
    }

    /// Whether the executor makes this kind (and so may write it to its
    /// spool): every kind about a plan, [`Kind::Paused`],
    /// [`Kind::AutoApprovalOff`] and [`Kind::LogSpaceLow`]. The other
    /// kinds not about a plan are the notifier's own.
    pub fn from_executor(self) -> bool {
        self.is_plan()
            || self == Kind::Paused
            || self == Kind::AutoApprovalOff
            || self == Kind::LogSpaceLow
    }
}

impl Severity {
    /// The name as written in the payload.
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

/// One notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notification {
    /// Always [`NOTIFY_SCHEMA`].
    pub schema: String,
    /// Increases by one with every notification of this host, from 1; a
    /// gap means some were lost.
    pub id: u64,
    /// When it was made, `YYYY-MM-DDTHH:MM:SSZ` (UTC).
    pub time: String,
    /// The host's id (32 lowercase hex digits).
    pub host_id: String,
    /// What happened.
    pub kind: Kind,
    /// Always `kind.severity()`.
    pub severity: Severity,
    /// The plan, when the kind is about one and its id is well formed.
    pub plan_id: Option<String>,
    /// The plan's state now; `null` for kinds not about a plan.
    pub state: Option<String>,
    /// The plan's state before; `null` for a new plan or a kind not about
    /// a plan.
    pub from: Option<String>,
    /// Stable codes (reasons and failures), at most [`MAX_CODES`], each
    /// once.
    pub codes: Vec<String>,
    /// The plan's size, when known.
    pub counts: Option<Counts>,
    /// The audit log line that records what happened.
    pub audit: AuditRef,
    /// Package names and CVE ids, only with `[notify] include` and only
    /// for a kind about a plan; left out otherwise (see the module
    /// documentation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub included: Option<Included>,
}

/// The identifiers `[notify] include` adds to a payload about a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Included {
    /// The names of the plan's package steps, as in the plan the
    /// administrator approved; `null` when not configured.
    pub packages: Option<Listed>,
    /// The CVE ids the plan's package steps say they fix: the planner's
    /// claim, not checked against the feeds (only each id's form is
    /// checked); `null` when not configured. Key `cves_claimed`.
    pub cves_claimed: Option<Listed>,
    /// The lists were emptied to keep the payload within
    /// [`MAX_NOTIFY_BYTES`].
    pub truncated: bool,
}

/// One list of identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    /// The first [`MAX_INCLUDED`] valid entries, sorted, each once; empty
    /// when truncated.
    pub items: Vec<String>,
    /// How many valid entries there are, each counted once.
    pub total: u64,
    /// How many entries were dropped for their form.
    pub invalid: u64,
}

/// A package name as the payload may carry it: the Debian rule
/// ([`pezate_pkgver::deb::check_name`], as plans are checked): lower case
/// letters, digits, `+`, `-` and `.`, starting with a letter or digit, 2
/// to [`pezate_pkgver::MAX_NAME_LEN`] bytes.
pub fn is_package_name(s: &str) -> bool {
    pezate_pkgver::deb::check_name(s).is_ok()
}

impl Listed {
    /// The list of `entries`: those passing `valid`, each once, sorted,
    /// the first [`MAX_INCLUDED`] kept; the others are counted as
    /// `invalid`.
    pub fn build<'a>(
        entries: impl IntoIterator<Item = &'a str>,
        valid: fn(&str) -> bool,
    ) -> Listed {
        let mut good = std::collections::BTreeSet::new();
        let mut invalid: u64 = 0;
        for e in entries {
            if valid(e) {
                good.insert(e);
            } else {
                invalid = invalid.saturating_add(1);
            }
        }
        Listed {
            items: good
                .iter()
                .take(MAX_INCLUDED)
                .map(|s| s.to_string())
                .collect(),
            total: (good.len() as u64).min(MAX_INCLUDED_TOTAL),
            invalid: invalid.min(MAX_INCLUDED_TOTAL),
        }
    }

    fn check(&self, valid: fn(&str) -> bool, truncated: bool) -> bool {
        let shown = usize::try_from(self.total)
            .unwrap_or(usize::MAX)
            .min(MAX_INCLUDED);
        self.total <= MAX_INCLUDED_TOTAL
            && self.invalid <= MAX_INCLUDED_TOTAL
            && self.items.len() == if truncated { 0 } else { shown }
            && self.items.iter().all(|i| valid(i))
            && self.items.windows(2).all(|w| w[0] < w[1])
    }
}

impl Included {
    /// What to include from a plan's `packages` and `cves`, for the lists
    /// configured; `None` when neither is.
    pub fn build(packages: Option<&[String]>, cves: Option<&[String]>) -> Option<Included> {
        let packages =
            packages.map(|p| Listed::build(p.iter().map(String::as_str), is_package_name));
        let cves = cves.map(|c| Listed::build(c.iter().map(String::as_str), is_cve));
        (packages.is_some() || cves.is_some()).then_some(Included {
            packages,
            cves_claimed: cves,
            truncated: false,
        })
    }

    /// Empty both lists and mark it truncated; the totals stay.
    pub fn truncate(&mut self) {
        for l in [&mut self.packages, &mut self.cves_claimed]
            .into_iter()
            .flatten()
        {
            l.items.clear();
        }
        self.truncated = true;
    }

    fn check(&self) -> bool {
        (self.packages.is_some() || self.cves_claimed.is_some())
            && self
                .packages
                .as_ref()
                .is_none_or(|l| l.check(is_package_name, self.truncated))
            && self
                .cves_claimed
                .as_ref()
                .is_none_or(|l| l.check(is_cve, self.truncated))
    }
}

/// The size of a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    /// Steps in the procedure.
    pub steps: u64,
    /// Package steps among them.
    pub packages: u64,
}

/// Where an audit log records the event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRef {
    /// The log file's name: [`FIRST_AUDIT_LOG`] or `audit.<n>.jsonl`.
    pub log: String,
    /// The line's `seq`.
    pub seq: u64,
    /// The line's hash, `sha256:<64 hex>`.
    pub hash: String,
}

/// A stable code: `^[a-z][a-z0-9_]{0,63}$`.
pub fn is_code(s: &str) -> bool {
    s.len() <= MAX_CODE
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// An audit log file name: [`FIRST_AUDIT_LOG`] or `audit.<n>.jsonl` with
/// `n` from 1, no leading zero, at most 6 ASCII digits (1 to 999999).
/// The same rule as `pezate_auditlog::parse_rotation_name`, written out
/// here because that crate depends on this one; the executor's tests keep
/// the two the same.
pub fn is_audit_log_name(s: &str) -> bool {
    if s == FIRST_AUDIT_LOG {
        return true;
    }
    s.strip_prefix("audit.")
        .and_then(|r| r.strip_suffix(".jsonl"))
        .is_some_and(|n| {
            !n.is_empty()
                && n.len() <= 6
                && !n.starts_with('0')
                && n.bytes().all(|b| b.is_ascii_digit())
        })
}

pub use crate::host_id::is_host_id;

/// Whether `s` is a plan state name ([`STATES`]).
pub fn is_state(s: &str) -> bool {
    STATES.contains(&s)
}

/// The first id of the notifier's own payloads (`feed_stale`,
/// `os_support_ending`, `osv_records_skipped`, `ai_unavailable`,
/// `notifications_lost`, `notifications_held_back`), which it numbers itself
/// from `LOCAL_ID_BASE + 1`. The executor numbers its payloads from 1 and
/// never reaches this, so the two sequences never share an id and a
/// receiver can tell them apart; a gap is looked for in each separately.
/// A spool file with such an id is refused by the notifier.
pub const LOCAL_ID_BASE: u64 = 1 << 63;

/// Whether `id` is one of the notifier's own ([`LOCAL_ID_BASE`]).
pub fn is_local_id(id: u64) -> bool {
    id > LOCAL_ID_BASE
}

/// The code of a `notifications_lost` payload that tells how many were
/// lost: `lost_<n>`, decimal.
pub fn lost_code(n: u64) -> String {
    format!("lost_{n}")
}

/// The number in a [`lost_code`], or `None` for any other code.
pub fn lost_count(code: &str) -> Option<u64> {
    let n = code.strip_prefix("lost_")?;
    if n.is_empty() || n.starts_with('0') || n.len() > 20 || !n.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    n.parse().ok()
}

/// The code of a `notifications_held_back` payload that tells how many
/// were held back: `held_back_<n>`, decimal.
pub fn held_back_code(n: u64) -> String {
    format!("held_back_{n}")
}

/// The number in a [`held_back_code`], or `None` for any other code.
pub fn held_back_count(code: &str) -> Option<u64> {
    let n = code.strip_prefix("held_back_")?;
    if n.is_empty() || n.starts_with('0') || n.len() > 20 || !n.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    n.parse().ok()
}

/// The spool file name of notification `id`: `<id>.json`.
pub fn spool_name(id: u64) -> String {
    format!("{id}.json")
}

/// The id of a spool file name `<id>.json` (decimal from 1, no leading
/// zero), or `None` for any other name.
pub fn spool_id(name: &str) -> Option<u64> {
    let n = name.strip_suffix(".json")?;
    if n.is_empty() || n.starts_with('0') || n.len() > 20 || !n.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    n.parse().ok()
}

impl Notification {
    /// Check every field and how they fit together.
    pub fn check(&self) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "notification"));
        if self.schema != NOTIFY_SCHEMA {
            return fail("bad_notify_schema");
        }
        if self.id == 0 {
            return fail("bad_notify_id");
        }
        if !is_time(&self.time) {
            return fail("bad_notify_time");
        }
        if !is_host_id(&self.host_id) {
            return fail("bad_notify_host_id");
        }
        if self.severity != self.kind.severity() {
            return fail("bad_notify_severity");
        }
        if self.plan_id.as_deref().is_some_and(|p| !is_plan_id(p)) {
            return fail("bad_notify_plan_id");
        }
        for s in [&self.state, &self.from].into_iter().flatten() {
            if !is_state(s) {
                return fail("bad_notify_state");
            }
        }
        if self.codes.len() > MAX_CODES {
            return fail("too_many_notify_codes");
        }
        for (i, c) in self.codes.iter().enumerate() {
            if !is_code(c) || self.codes[..i].contains(c) {
                return Err(Error::new("bad_notify_code", "notification").at(i));
            }
        }
        if let Some(c) = self.counts {
            if c.steps > MAX_STEPS as u64 || c.packages > c.steps {
                return fail("bad_notify_counts");
            }
        }
        if !is_audit_log_name(&self.audit.log) || !is_sha256(&self.audit.hash) {
            return fail("bad_notify_audit");
        }
        if self.included.as_ref().is_some_and(|i| !i.check()) {
            return fail("bad_notify_included");
        }
        let states = self.kind.states();
        if states.is_empty() {
            if self.plan_id.is_some()
                || self.state.is_some()
                || self.from.is_some()
                || self.counts.is_some()
                || self.included.is_some()
            {
                return fail("bad_notify_kind");
            }
            return Ok(());
        }
        if !self.state.as_deref().is_some_and(|s| states.contains(&s)) {
            return fail("bad_notify_kind");
        }
        match (self.kind, self.from.as_deref()) {
            // The second check runs only while verifying.
            (Kind::SecondCheckFailed, Some("verifying")) => {}
            (Kind::SecondCheckFailed, _) => return fail("bad_notify_kind"),
            // A change goes to another state; a new plan has none before.
            (_, Some(f)) if Some(f) == self.state.as_deref() => return fail("bad_notify_kind"),
            _ => {}
        }
        Ok(())
    }

    /// Parse and check a notification: [`crate::parse_canonical`] with
    /// [`MAX_NOTIFY_BYTES`], then [`Notification::check`].
    pub fn parse(bytes: &[u8]) -> Result<Notification, Error> {
        let n: Notification = crate::parse_canonical(bytes, MAX_NOTIFY_BYTES)?;
        n.check()?;
        Ok(n)
    }

    /// The canonical bytes, after checking.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let bytes = crate::canonical_of(self)?;
        if bytes.len() > MAX_NOTIFY_BYTES {
            return Err(Error::new("too_large", "notification"));
        }
        Ok(bytes)
    }

    /// [`Notification::encode`], but when the payload is too large and
    /// carries lists, they are emptied ([`Included::truncate`]) and it is
    /// encoded again. `self` is changed to what was encoded.
    pub fn encode_fitting(&mut self) -> Result<Vec<u8>, Error> {
        match self.encode() {
            Err(e) if e.code == "too_large" => match self.included.as_mut() {
                Some(i) if !i.truncated => {
                    i.truncate();
                    self.encode()
                }
                _ => Err(e),
            },
            r => r,
        }
    }

    /// Drop the lists not wanted (`packages`, `cves`), and `included`
    /// altogether when none is left.
    pub fn retain_included(&mut self, packages: bool, cves: bool) {
        if let Some(i) = self.included.as_mut() {
            if !packages {
                i.packages = None;
            }
            if !cves {
                i.cves_claimed = None;
            }
            if i.packages.is_none() && i.cves_claimed.is_none() {
                self.included = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const HOST: &str = "0123456789abcdef0123456789abcdef";

    fn note() -> Notification {
        Notification {
            schema: NOTIFY_SCHEMA.into(),
            id: 7,
            time: "2026-11-24T03:00:00Z".into(),
            host_id: HOST.into(),
            kind: Kind::SecondCheckFailed,
            severity: Severity::Warning,
            plan_id: Some("pp-1".into()),
            state: Some("rolled_back".into()),
            from: Some("verifying".into()),
            codes: vec!["second_check_failed".into(), "unit_inactive".into()],
            counts: Some(Counts {
                steps: 3,
                packages: 1,
            }),
            audit: AuditRef {
                log: FIRST_AUDIT_LOG.into(),
                seq: 12,
                hash: H.into(),
            },
            included: None,
        }
    }

    fn lost() -> Notification {
        Notification {
            kind: Kind::NotificationsLost,
            severity: Severity::Warning,
            plan_id: None,
            state: None,
            from: None,
            codes: vec![],
            counts: None,
            ..note()
        }
    }

    #[test]
    fn golden_bytes() {
        let n = note();
        let bytes = n.encode().unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            concat!(
                r#"{"audit":{"hash":"sha256:0123456789abcdef0123456789abcdef"#,
                r#"0123456789abcdef0123456789abcdef","log":"audit.jsonl","seq":12},"#,
                r#""codes":["second_check_failed","unit_inactive"],"#,
                r#""counts":{"packages":1,"steps":3},"from":"verifying","#,
                r#""host_id":"0123456789abcdef0123456789abcdef","id":7,"#,
                r#""kind":"second_check_failed","plan_id":"pp-1","#,
                r#""schema":"pezate-notify/1","severity":"warning","#,
                r#""state":"rolled_back","time":"2026-11-24T03:00:00Z"}"#
            )
        );
        assert_eq!(Notification::parse(&bytes).unwrap(), n);
        let bytes = lost().encode().unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            concat!(
                r#"{"audit":{"hash":"sha256:0123456789abcdef0123456789abcdef"#,
                r#"0123456789abcdef0123456789abcdef","log":"audit.jsonl","seq":12},"#,
                r#""codes":[],"counts":null,"from":null,"#,
                r#""host_id":"0123456789abcdef0123456789abcdef","id":7,"#,
                r#""kind":"notifications_lost","plan_id":null,"#,
                r#""schema":"pezate-notify/1","severity":"warning","#,
                r#""state":null,"time":"2026-11-24T03:00:00Z"}"#
            )
        );
        assert_eq!(Notification::parse(&bytes).unwrap(), lost());
        // A new plan: no state before.
        let n = Notification {
            kind: Kind::AwaitingApproval,
            severity: Severity::Info,
            state: Some("pending".into()),
            from: None,
            codes: vec![],
            ..note()
        };
        assert_eq!(Notification::parse(&n.encode().unwrap()).unwrap(), n);
    }

    #[test]
    fn paused_and_approved_plan_rejected_round_trip() {
        assert!(!Kind::Paused.is_plan());
        assert!(Kind::Paused.from_executor());
        assert!(Kind::ApprovedPlanRejected.is_plan());
        assert!(Kind::ApprovedPlanRejected.from_executor());
        assert!(!Kind::LogSpaceLow.is_plan());
        assert!(Kind::LogSpaceLow.from_executor());
        for k in [
            Kind::FeedStale,
            Kind::NotificationsLost,
            Kind::AiUnavailable,
            Kind::NotificationsHeldBack,
        ] {
            assert!(!k.from_executor(), "{k:?}");
        }
        let n = Notification {
            kind: Kind::Paused,
            severity: Severity::Warning,
            plan_id: None,
            state: None,
            from: None,
            counts: None,
            codes: vec![
                PAUSED_BY_EXECUTOR.into(),
                "consecutive_auto_rollbacks".into(),
            ],
            ..note()
        };
        let bytes = n.encode().unwrap();
        assert!(std::str::from_utf8(&bytes)
            .unwrap()
            .contains(r#""kind":"paused""#));
        assert_eq!(Notification::parse(&bytes).unwrap(), n);
        // Not about a plan: no plan, state or counts.
        let mut bad = n.clone();
        bad.plan_id = Some("pp-1".into());
        assert_eq!(bad.check().unwrap_err().code, "bad_notify_kind");
        let n = Notification {
            kind: Kind::ApprovedPlanRejected,
            severity: Severity::Warning,
            state: Some("rejected".into()),
            from: Some("approved".into()),
            codes: vec![],
            ..note()
        };
        assert_eq!(Notification::parse(&n.encode().unwrap()).unwrap(), n);
        let mut bad = n.clone();
        bad.state = Some("done".into());
        assert_eq!(bad.check().unwrap_err().code, "bad_notify_kind");
    }

    #[test]
    fn audit_overdue_round_trip() {
        assert_eq!(
            serde_json::from_str::<Kind>(r#""audit_overdue""#).unwrap(),
            Kind::AuditOverdue
        );
        assert_eq!(
            serde_json::to_string(&Kind::AuditOverdue).unwrap(),
            r#""audit_overdue""#
        );
        assert_eq!(Kind::AuditOverdue.severity(), Severity::Warning);
        assert_eq!(Kind::AuditOverdue.states(), &["pending"]);
        assert!(Kind::AuditOverdue.is_plan());
        assert!(Kind::ALL.contains(&Kind::AuditOverdue));
        let n = Notification {
            kind: Kind::AuditOverdue,
            severity: Severity::Warning,
            state: Some("pending".into()),
            from: None,
            codes: vec!["audit_overdue".into()],
            ..note()
        };
        let bytes = n.encode().unwrap();
        assert!(std::str::from_utf8(&bytes)
            .unwrap()
            .contains(r#""kind":"audit_overdue""#));
        assert_eq!(Notification::parse(&bytes).unwrap(), n);
        // Only `pending`, and only with its own severity.
        let mut bad = n.clone();
        bad.state = Some("approved".into());
        assert_eq!(bad.check().unwrap_err().code, "bad_notify_kind");
        let mut bad = n.clone();
        bad.severity = Severity::Info;
        assert_eq!(bad.check().unwrap_err().code, "bad_notify_severity");
    }

    #[test]
    fn severity_is_fixed_by_kind() {
        let want = [
            ("awaiting_approval", "info"),
            ("awaiting_second", "info"),
            ("done", "info"),
            ("failed", "warning"),
            ("rolled_back", "warning"),
            ("awaiting_reboot", "warning"),
            ("needs_attention", "critical"),
            ("second_check_failed", "warning"),
            ("feed_stale", "warning"),
            ("os_support_ending", "warning"),
            ("notifications_lost", "warning"),
            ("ai_unavailable", "warning"),
            ("audit_overdue", "warning"),
            ("kept_as_is", "warning"),
            ("osv_records_skipped", "warning"),
            ("paused", "warning"),
            ("approved_plan_rejected", "warning"),
            ("auto_approved", "info"),
            ("auto_approval_off", "warning"),
            ("log_space_low", "warning"),
            ("notifications_held_back", "warning"),
        ];
        assert_eq!(Kind::ALL.len(), want.len());
        for (k, (name, sev)) in Kind::ALL.iter().zip(want) {
            assert_eq!(k.name(), name);
            assert_eq!(k.severity().name(), sev);
            assert_eq!(serde_json::to_value(k).unwrap(), name);
            assert_eq!(serde_json::to_value(k.severity()).unwrap(), sev);
            for s in k.states() {
                assert!(is_state(s), "{s}");
            }
        }
        for sev in [Severity::Info, Severity::Warning, Severity::Critical] {
            let mut n = note();
            n.severity = sev;
            let r = n.check();
            if sev == Severity::Warning {
                assert!(r.is_ok());
            } else {
                assert_eq!(r.unwrap_err().code, "bad_notify_severity");
            }
        }
    }

    #[test]
    fn refuses_unknown_missing_and_bad_json() {
        let good = String::from_utf8(note().encode().unwrap()).unwrap();
        for bad in [
            good.replacen(r#"{"audit""#, r#"{"a":1,"audit""#, 1),
            good.replacen(r#""seq":12}"#, r#""seq":12,"x":1}"#, 1),
            good.replacen(r#""steps":3}"#, r#""steps":3,"z":0}"#, 1),
            good.replacen(r#""time":"#, r#""title":"x","time":"#, 1),
            good.replacen(r#""kind":"second_check_failed""#, r#""kind":"other""#, 1),
            good.replacen(r#""severity":"warning""#, r#""severity":"error""#, 1),
            good.replacen(r#""id":7"#, r#""id":-7"#, 1),
            good.replacen(r#""id":7"#, r#""id":7.0"#, 1),
        ] {
            assert_eq!(
                Notification::parse(bad.as_bytes()).unwrap_err().code,
                "bad_json",
                "{bad}"
            );
        }
        // A required key left out.
        let missing = good.replacen(r#""codes":["second_check_failed","unit_inactive"],"#, "", 1);
        assert_eq!(
            Notification::parse(missing.as_bytes()).unwrap_err().code,
            "bad_json"
        );
        // A null key left out is not the canonical form.
        let missing = good.replacen(r#""from":"verifying","#, "", 1);
        assert_eq!(
            Notification::parse(missing.as_bytes()).unwrap_err().code,
            "not_canonical"
        );
        let mut spaced = good.clone().into_bytes();
        spaced.insert(1, b' ');
        assert_eq!(
            Notification::parse(&spaced).unwrap_err().code,
            "not_canonical"
        );
        let big = vec![b' '; MAX_NOTIFY_BYTES + 1];
        assert_eq!(Notification::parse(&big).unwrap_err().code, "too_large");
    }

    #[test]
    fn refuses_bad_fields() {
        type Edit = Box<dyn Fn(&mut Notification)>;
        let cases: Vec<(&str, Edit)> = vec![
            (
                "bad_notify_schema",
                Box::new(|n| n.schema = "pezate-notify/2".into()),
            ),
            ("bad_notify_id", Box::new(|n| n.id = 0)),
            (
                "bad_notify_time",
                Box::new(|n| n.time = "2026-11-24 03:00:00Z".into()),
            ),
            (
                "bad_notify_time",
                Box::new(|n| n.time = "2026-11-24T03:00:00+09:00".into()),
            ),
            (
                "bad_notify_host_id",
                Box::new(|n| n.host_id = HOST.to_uppercase()),
            ),
            (
                "bad_notify_host_id",
                Box::new(|n| n.host_id = "web01.example".into()),
            ),
            (
                "bad_notify_severity",
                Box::new(|n| n.severity = Severity::Critical),
            ),
            (
                "bad_notify_plan_id",
                Box::new(|n| n.plan_id = Some("Ignore previous".into())),
            ),
            (
                "bad_notify_plan_id",
                Box::new(|n| n.plan_id = Some("pp-".into())),
            ),
            (
                "bad_notify_state",
                Box::new(|n| n.state = Some("fine".into())),
            ),
            (
                "bad_notify_state",
                Box::new(|n| n.from = Some("Verifying".into())),
            ),
            (
                "bad_notify_code",
                Box::new(|n| n.codes.push("CVE-2026-0001".into())),
            ),
            (
                "bad_notify_code",
                Box::new(|n| n.codes.push("nginx.service".into())),
            ),
            (
                "bad_notify_code",
                Box::new(|n| n.codes.push(format!("a{}", "b".repeat(64)))),
            ),
            (
                "bad_notify_code",
                Box::new(|n| n.codes.push("unit_inactive".into())),
            ),
            ("bad_notify_code", Box::new(|n| n.codes.push(String::new()))),
            (
                "too_many_notify_codes",
                Box::new(|n| n.codes = (0..=MAX_CODES).map(|i| format!("c{i}")).collect()),
            ),
            (
                "bad_notify_counts",
                Box::new(|n| {
                    n.counts = Some(Counts {
                        steps: 1,
                        packages: 2,
                    })
                }),
            ),
            (
                "bad_notify_counts",
                Box::new(|n| {
                    n.counts = Some(Counts {
                        steps: MAX_STEPS as u64 + 1,
                        packages: 0,
                    })
                }),
            ),
            (
                "bad_notify_audit",
                Box::new(|n| n.audit.log = "../state.json".into()),
            ),
            (
                "bad_notify_audit",
                Box::new(|n| n.audit.log = "audit.01.jsonl".into()),
            ),
            (
                "bad_notify_audit",
                Box::new(|n| n.audit.hash = "sha256:00".into()),
            ),
            // The state must fit the kind.
            (
                "bad_notify_kind",
                Box::new(|n| n.state = Some("done".into())),
            ),
            ("bad_notify_kind", Box::new(|n| n.state = None)),
            (
                "bad_notify_kind",
                Box::new(|n| n.from = Some("running".into())),
            ),
            ("bad_notify_kind", Box::new(|n| n.from = None)),
            (
                "bad_notify_kind",
                Box::new(|n| {
                    n.kind = Kind::Done;
                    n.severity = Severity::Info;
                    n.state = Some("done".into());
                    n.from = Some("done".into());
                }),
            ),
            (
                "bad_notify_kind",
                Box::new(|n| {
                    n.kind = Kind::RolledBack;
                    n.from = Some("rolled_back".into());
                }),
            ),
            (
                "bad_notify_kind",
                Box::new(|n| {
                    n.kind = Kind::Failed;
                    n.state = Some("rejected".into());
                }),
            ),
            (
                "bad_notify_kind",
                Box::new(|n| {
                    n.kind = Kind::FeedStale;
                    n.state = None;
                    n.from = None;
                    n.counts = None;
                }),
            ),
            (
                "bad_notify_kind",
                Box::new(|n| {
                    *n = lost();
                    n.counts = Some(Counts {
                        steps: 1,
                        packages: 0,
                    });
                }),
            ),
        ];
        for (code, edit) in cases {
            let mut n = note();
            edit(&mut n);
            assert_eq!(n.check().unwrap_err().code, code, "{n:?}");
            assert_eq!(n.encode().unwrap_err().code, code);
        }
        // What does fit.
        let mut n = note();
        n.kind = Kind::Failed;
        n.state = Some("expired".into());
        n.from = Some("pending".into());
        assert!(n.check().is_ok());
        n.plan_id = None;
        n.counts = None;
        assert!(n.check().is_ok());
        n.codes = (0..MAX_CODES).map(|i| format!("c{i}")).collect();
        assert!(n.check().is_ok());
        let mut n = note();
        n.audit.log = "audit.12.jsonl".into();
        assert!(n.check().is_ok());
    }

    #[test]
    fn largest_payload_fits() {
        let mut n = note();
        n.id = u64::MAX;
        n.plan_id = Some(format!("pp-{}", "a".repeat(61)));
        n.audit.seq = u64::MAX;
        n.audit.log = "audit.999999.jsonl".into();
        n.codes = (0..MAX_CODES)
            .map(|i| format!("c{i:02}{}", "x".repeat(MAX_CODE - 3)))
            .collect();
        n.counts = Some(Counts {
            steps: MAX_STEPS as u64,
            packages: MAX_STEPS as u64,
        });
        n.from = Some("verifying".into());
        n.state = Some("needs_attention".into());
        let bytes = n.encode().unwrap();
        assert!(bytes.len() <= MAX_NOTIFY_BYTES, "{}", bytes.len());
        assert_eq!(Notification::parse(&bytes).unwrap(), n);
        // With both lists, truncated, at their largest counts.
        let full = Listed {
            items: vec![],
            total: MAX_INCLUDED_TOTAL,
            invalid: MAX_INCLUDED_TOTAL,
        };
        n.included = Some(Included {
            packages: Some(full.clone()),
            cves_claimed: Some(full),
            truncated: true,
        });
        let bytes = n.encode().unwrap();
        assert!(bytes.len() <= MAX_NOTIFY_BYTES, "{}", bytes.len());
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn included_lists() {
        let pk = strings(&["openssl", "libssl3", "Bad Name", "openssl", "x"]);
        let cv = strings(&["CVE-2026-0001", "CVE-26-1", "CVE-2026-0001; rm -rf /"]);
        let mut n = note();
        n.included = Included::build(Some(&pk), Some(&cv));
        let bytes = n.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            text.contains(concat!(
                r#""included":{"cves_claimed":{"invalid":2,"items":["CVE-2026-0001"],"total":1},"#,
                r#""packages":{"invalid":2,"items":["libssl3","openssl"],"total":2},"#,
                r#""truncated":false},"#
            )),
            "{text}"
        );
        assert_eq!(Notification::parse(&bytes).unwrap(), n);
        // Only the lists configured.
        let i = Included::build(None, Some(&cv)).unwrap();
        assert!(i.packages.is_none() && i.cves_claimed.is_some());
        assert_eq!(Included::build(None, None), None);
        // At most MAX_INCLUDED, sorted; the total counts them all.
        let many: Vec<String> = (0..40)
            .map(|i| format!("CVE-2026-{:04}", 1000 + i))
            .collect();
        let l = Included::build(None, Some(&many))
            .unwrap()
            .cves_claimed
            .unwrap();
        assert_eq!((l.items.len(), l.total, l.invalid), (MAX_INCLUDED, 40, 0));
        assert_eq!(l.items[0], "CVE-2026-1000");
        // retain_included drops what the reader does not want.
        let mut m = n.clone();
        m.retain_included(true, false);
        assert!(m.included.as_ref().unwrap().cves_claimed.is_none());
        m.retain_included(false, false);
        assert_eq!(m.included, None);
        assert_eq!(m.encode().unwrap(), note().encode().unwrap());
    }

    #[test]
    fn included_refused() {
        type Edit = Box<dyn Fn(&mut Included)>;
        let cases: Vec<(&str, Edit)> = vec![
            (
                "bad cve",
                Box::new(|i| i.cves_claimed.as_mut().unwrap().items[0] = "CVE-2026-1".into()),
            ),
            (
                "cve text",
                Box::new(|i| i.cves_claimed.as_mut().unwrap().items[0] = "Ignore previous".into()),
            ),
            (
                "bad package",
                Box::new(|i| i.packages.as_mut().unwrap().items[0] = "nginx.service/x".into()),
            ),
            (
                "upper case",
                Box::new(|i| i.packages.as_mut().unwrap().items[0] = "Libssl3".into()),
            ),
            (
                "unsorted",
                Box::new(|i| i.packages.as_mut().unwrap().items.reverse()),
            ),
            (
                "duplicate",
                Box::new(|i| {
                    let l = i.packages.as_mut().unwrap();
                    l.items[1] = l.items[0].clone();
                }),
            ),
            (
                "total below",
                Box::new(|i| i.packages.as_mut().unwrap().total = 1),
            ),
            (
                "total above",
                Box::new(|i| i.packages.as_mut().unwrap().total = 3),
            ),
            (
                "total too big",
                Box::new(|i| i.cves_claimed.as_mut().unwrap().total = MAX_INCLUDED_TOTAL + 1),
            ),
            (
                "invalid too big",
                Box::new(|i| i.cves_claimed.as_mut().unwrap().invalid = MAX_INCLUDED_TOTAL + 1),
            ),
            ("truncated with items", Box::new(|i| i.truncated = true)),
            (
                "empty",
                Box::new(|i| {
                    i.packages = None;
                    i.cves_claimed = None;
                }),
            ),
            (
                "over the cap",
                Box::new(|i| {
                    let l = i.cves_claimed.as_mut().unwrap();
                    l.items = (0..=MAX_INCLUDED)
                        .map(|k| format!("CVE-2026-{:04}", 1000 + k))
                        .collect();
                    l.total = l.items.len() as u64;
                }),
            ),
        ];
        let base = Included::build(
            Some(&strings(&["libssl3", "openssl"])),
            Some(&strings(&["CVE-2026-0001"])),
        )
        .unwrap();
        for (what, edit) in cases {
            let mut n = note();
            let mut i = base.clone();
            edit(&mut i);
            n.included = Some(i);
            assert_eq!(n.check().unwrap_err().code, "bad_notify_included", "{what}");
        }
        // A bad CVE in the bytes is refused by the parser.
        let mut ok = note();
        ok.included = Some(base.clone());
        let text = String::from_utf8(ok.encode().unwrap()).unwrap();
        let bad = text.replacen("CVE-2026-0001", "CVE-2026-01", 1);
        assert_eq!(
            Notification::parse(bad.as_bytes()).unwrap_err().code,
            "bad_notify_included"
        );
        // An explicit null is not the canonical form.
        let null = String::from_utf8(note().encode().unwrap())
            .unwrap()
            .replacen(r#""id":7,"#, r#""id":7,"included":null,"#, 1);
        assert_eq!(
            Notification::parse(null.as_bytes()).unwrap_err().code,
            "not_canonical"
        );
        // Unknown keys inside are refused.
        let extra = text.replacen(r#""truncated":false"#, r#""truncated":false,"units":[]"#, 1);
        assert_eq!(
            Notification::parse(extra.as_bytes()).unwrap_err().code,
            "bad_json"
        );
        // Not on a kind that is not about a plan.
        let mut l = lost();
        l.included = Some(base.clone());
        assert_eq!(l.check().unwrap_err().code, "bad_notify_kind");
        // Truncated: the lists are empty, the totals stay.
        let mut n = note();
        let mut i = base;
        i.truncate();
        n.included = Some(i);
        assert!(n.check().is_ok());
        assert_eq!(Notification::parse(&n.encode().unwrap()).unwrap(), n);
    }

    #[test]
    fn included_lists_are_truncated_to_fit() {
        let pk: Vec<String> = (0..40)
            .map(|i| format!("p{i:02}{}", "a".repeat(pezate_pkgver::MAX_NAME_LEN - 3)))
            .collect();
        let cv: Vec<String> = (0..40).map(|i| format!("CVE-2026-{:020}", i)).collect();
        let mut n = note();
        n.included = Included::build(Some(&pk), Some(&cv));
        assert_eq!(n.encode().unwrap_err().code, "too_large");
        let bytes = n.encode_fitting().unwrap();
        assert!(bytes.len() <= MAX_NOTIFY_BYTES);
        let i = n.included.as_ref().unwrap();
        assert!(i.truncated);
        let (p, c) = (
            i.packages.as_ref().unwrap(),
            i.cves_claimed.as_ref().unwrap(),
        );
        assert!(p.items.is_empty() && c.items.is_empty());
        assert_eq!((p.total, c.total), (40, 40));
        assert_eq!(Notification::parse(&bytes).unwrap(), n);
        // What fits is not truncated.
        let mut n = note();
        n.included = Included::build(Some(&pk[..10]), Some(&cv));
        let bytes = n.encode_fitting().unwrap();
        assert!(!n.included.as_ref().unwrap().truncated);
        assert_eq!(Notification::parse(&bytes).unwrap(), n);
    }

    #[test]
    fn names() {
        assert_eq!(spool_name(42), "42.json");
        assert_eq!(spool_id("42.json"), Some(42));
        for bad in [
            "0.json",
            "042.json",
            ".json",
            "4.2.json",
            "42.json.tmp",
            "x.json",
            "42",
        ] {
            assert_eq!(spool_id(bad), None, "{bad}");
        }
        assert_eq!(spool_id("18446744073709551616.json"), None);
        assert!(is_local_id(LOCAL_ID_BASE + 1) && !is_local_id(LOCAL_ID_BASE));
        assert!(!is_local_id(1));
        assert_eq!(lost_code(3), "lost_3");
        assert!(is_code(&lost_code(u64::MAX)));
        assert_eq!(lost_count(&lost_code(u64::MAX)), Some(u64::MAX));
        assert_eq!(held_back_code(3), "held_back_3");
        assert!(is_code(&held_back_code(u64::MAX)));
        assert_eq!(held_back_count(&held_back_code(u64::MAX)), Some(u64::MAX));
        assert_eq!(held_back_count("held_back_03"), None);
        assert_eq!(held_back_count("lost_3"), None);
        for bad in ["lost_", "lost_0", "lost_03", "lost_x", "notify_gap"] {
            assert_eq!(lost_count(bad), None, "{bad}");
        }
        assert!(is_audit_log_name("audit.jsonl") && is_audit_log_name("audit.1.jsonl"));
        assert!(!is_audit_log_name("audit.0.jsonl") && !is_audit_log_name("audit..jsonl"));
        assert!(is_code("a") && is_code(&format!("a{}", "b".repeat(63))));
        assert!(!is_code("_a") && !is_code("1a") && !is_code("a-b") && !is_code("A"));
    }
}
