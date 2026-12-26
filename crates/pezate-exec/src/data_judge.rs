// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Whether a package holds data: the judgement automatic approval rests
//! on, on a host declared above `PL0`.
//!
//! On a `PL0` host a fixed list of names decides
//! ([`crate::auto::AUTO_DATA_PACKAGES`]) and nothing here is asked. Above
//! `PL0` a list of names is not enough: the executor judges every package
//! of the transaction itself and gives one of three answers
//! ([`Verdict`]): the package holds data, it does not, or the executor
//! cannot tell. Only a transaction whose packages are all judged
//! [`Verdict::Not`] may go on to the other conditions of automatic
//! approval ([`check`]); a package that holds data, or one the executor
//! cannot tell about, keeps the procedure for a person.
//!
//! The judge ([`DataJudge`]) is given the packages of the transaction the
//! executor resolved itself (binary name, architecture, and the source
//! name of the security-update gate's facts) and nothing else: no field
//! of the procedure, no claim of the planner or the auditor.
//!
//! [`NotReady`] is the judge until one is installed: it answers "cannot
//! tell" ([`Rule::NotReady`]) for every package, so nothing is approved
//! automatically above `PL0` with it. No setting, policy, environment
//! variable or argument installs another judge; only the daemon's code
//! does ([`crate::Executor::set_data_judge`]): at its start it installs
//! the judge that reads the real host.
//!
//! The judge is asked last among the conditions of a transaction: only
//! for one that is upgrades only, with no package on hold, of the
//! automatic shape, whose restarted units its packages ship, and that
//! the security-update gate passed with matching facts and no source on
//! the fixed list of names. A procedure that fails one of these never
//! makes the judge read anything.
//!
//! What is kept of a judgement ([`DataVerdicts`]) is the package names,
//! the answers, the codes of the rules and the version of the rule set:
//! never a path, a user name or a unit name found on the host.

use serde::{Deserialize, Serialize};

use crate::auto::{self, AutoPackage, Refusal};
use crate::Resolution;

/// The version of the rule set a judgement was made with. Raised
/// whenever a rule or one of its fixed lists changes.
pub const DATA_RULES: &str = "data-rules/1";

/// Most packages one judgement keeps. A transaction with more is not
/// judged: every package kept is [`Rule::Unreadable`] and the judgement is
/// [`DataVerdicts::incomplete`].
pub const MAX_JUDGED: usize = 64;

/// The answer for one package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// At least one fact says the package holds data.
    Holds,
    /// Every fact was read, and none says the package holds data or
    /// leaves it open.
    Not,
    /// A fact could not be read, a limit was reached, or the facts leave
    /// it open. A person decides: treated like [`Verdict::Holds`].
    Unknown,
}

impl Verdict {
    /// The stable name: `holds`, `not` or `unknown`.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Holds => "holds",
            Verdict::Not => "not",
            Verdict::Unknown => "unknown",
        }
    }
}

/// The rule that gave a package its answer. Each rule has one stable
/// code ([`Rule::code`]) and always the same answer ([`Rule::verdict`]);
/// the audit log and `status` use the codes, which are never renamed.
/// New rules may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    /// Holds: the binary or the source name is on the fixed list of
    /// names.
    Listed,
    /// Holds: root declared the package in the configuration.
    Declared,
    /// Holds: a unit of the package runs as a user other than root and
    /// has a place for its state.
    ServiceAccount,
    /// Holds: a directory of the package below a data location belongs
    /// to a user other than root.
    OwnedDir,
    /// Unknown: something that had to be read could not be, was not of
    /// its shape, or a limit or the time ran out; also when no other
    /// rule applies.
    Unreadable,
    /// Unknown: a unit of the package is not loaded, or was changed
    /// without a reload, or is a template with no instance.
    UnitUnread,
    /// Unknown: the package ships a path where packages do not usually
    /// put files.
    UnusualPath,
    /// Unknown: a storage tool, whose state lies outside the snapshot
    /// of `/`.
    OffSnapshotState,
    /// Unknown: a unit runs as a user other than root, and no place for
    /// its state was found.
    AccountNoState,
    /// Unknown: the units all run as root, and the package has a place
    /// for state.
    RootServiceState,
    /// Unknown: no `.service` unit, but something else of the package
    /// can start a program (a timer, a socket, a udev rule, a cron
    /// entry, ...).
    ScheduledState,
    /// Unknown: a directory or file named after the package directly
    /// under `/var/cache/` belongs to a user other than root.
    OwnedCache,
    /// Unknown: no judge is installed ([`NotReady`]).
    NotReady,
    /// Not: everything was read and the package has no place for state.
    NoState,
    /// Not: everything was read, and the package only ships directories
    /// of root's below a data location, with nothing that runs.
    StaticDir,
}

impl Rule {
    /// Every rule, strongest answer first: holds, unknown, not.
    pub const ALL: &'static [Rule] = &[
        Rule::Listed,
        Rule::Declared,
        Rule::ServiceAccount,
        Rule::OwnedDir,
        Rule::Unreadable,
        Rule::UnitUnread,
        Rule::UnusualPath,
        Rule::OffSnapshotState,
        Rule::AccountNoState,
        Rule::RootServiceState,
        Rule::ScheduledState,
        Rule::OwnedCache,
        Rule::NotReady,
        Rule::NoState,
        Rule::StaticDir,
    ];

    /// The stable code.
    pub fn code(self) -> &'static str {
        match self {
            Rule::Listed => "listed",
            Rule::Declared => "declared",
            Rule::ServiceAccount => "service_account",
            Rule::OwnedDir => "owned_dir",
            Rule::Unreadable => "unreadable",
            Rule::UnitUnread => "unit_unread",
            Rule::UnusualPath => "unusual_path",
            Rule::OffSnapshotState => "off_snapshot_state",
            Rule::AccountNoState => "account_no_state",
            Rule::RootServiceState => "root_service_state",
            Rule::ScheduledState => "scheduled_state",
            Rule::OwnedCache => "owned_cache",
            Rule::NotReady => "not_ready",
            Rule::NoState => "no_state",
            Rule::StaticDir => "static_dir",
        }
    }

    /// The answer this rule gives.
    pub fn verdict(self) -> Verdict {
        match self {
            Rule::Listed | Rule::Declared | Rule::ServiceAccount | Rule::OwnedDir => Verdict::Holds,
            Rule::Unreadable
            | Rule::UnitUnread
            | Rule::UnusualPath
            | Rule::OffSnapshotState
            | Rule::AccountNoState
            | Rule::RootServiceState
            | Rule::ScheduledState
            | Rule::OwnedCache
            | Rule::NotReady => Verdict::Unknown,
            Rule::NoState | Rule::StaticDir => Verdict::Not,
        }
    }
}

/// One package given to the judge: what the executor resolved, and
/// nothing a procedure, the planner or the auditor says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSubject {
    /// Binary package name.
    pub name: String,
    /// The architecture.
    pub arch: String,
    /// The source package name from the security-update gate's facts;
    /// `None` when there are none for the package.
    pub source: Option<String>,
}

/// Judges whether packages hold data, from facts it reads itself.
pub trait DataJudge {
    /// One rule for each of `packages`, in their order. Whatever cannot
    /// be read or decided is an unknown rule, never [`Verdict::Not`]. An
    /// answer of another length is not used: every package is then
    /// [`Rule::Unreadable`] ([`judge`]). Nothing is remembered between
    /// calls: each call reads everything again.
    ///
    /// The rule of a package may be that of another installed package
    /// built from the same source which the transaction leaves as it
    /// is, when that one's answer is stricter (holds before unknown
    /// before not): a library alone is not judged to hold no data while
    /// the daemon of its source does.
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule>;

    /// Whether this judge can tell at all: false only for the stand-in
    /// ([`NotReady`]).
    fn ready(&self) -> bool {
        true
    }
}

/// The judge until one is installed: it cannot tell for any package, so
/// nothing is approved automatically above `PL0`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotReady;

impl DataJudge for NotReady {
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule> {
        vec![Rule::NotReady; packages.len()]
    }

    fn ready(&self) -> bool {
        false
    }
}

/// When a judgement was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    /// When the procedure started waiting for approval.
    Decide,
    /// Just before step 0.
    BeforeRun,
    /// After the packages were applied.
    AfterApply,
}

/// The answer for one package, as kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageVerdict {
    /// Binary package name.
    pub name: String,
    /// The architecture.
    pub arch: String,
    /// The answer.
    pub verdict: Verdict,
    /// The rule that gave it.
    pub code: Rule,
}

impl PackageVerdict {
    /// The answer of `rule` for a package.
    pub fn new(name: &str, arch: &str, rule: Rule) -> PackageVerdict {
        PackageVerdict {
            name: name.to_string(),
            arch: arch.to_string(),
            verdict: rule.verdict(),
            code: rule,
        }
    }

    /// The answer as read: [`Verdict::Not`] only when both the answer
    /// and the rule say so, [`Verdict::Holds`] when either does.
    pub fn read(&self) -> Verdict {
        match (self.verdict, self.code.verdict()) {
            (Verdict::Holds, _) | (_, Verdict::Holds) => Verdict::Holds,
            (Verdict::Not, Verdict::Not) => Verdict::Not,
            _ => Verdict::Unknown,
        }
    }
}

/// One judgement of a transaction, as kept with the procedure and
/// written to the audit log: names, answers and codes only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataVerdicts {
    /// The version of the rule set ([`DATA_RULES`]).
    pub rules: String,
    /// When it was made.
    pub at: When,
    /// The packages, sorted by name then architecture, each once, at
    /// most [`MAX_JUDGED`].
    pub packages: Vec<PackageVerdict>,
    /// The transaction was not judged as a whole (more than
    /// [`MAX_JUDGED`] packages, a package twice, a name that is not a
    /// package name, or an answer of the wrong length): every package
    /// kept is [`Rule::Unreadable`], and some may be left out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
}

/// Judge every package of `res` with `judge`. `sources` are the
/// security-update gate's facts, read only for the source name of each
/// package (same name and architecture). The judge is not asked when
/// the transaction cannot be judged as a whole
/// ([`DataVerdicts::incomplete`]).
pub fn judge(
    judge: &mut dyn DataJudge,
    res: &Resolution,
    sources: &[AutoPackage],
    at: When,
) -> DataVerdicts {
    let mut subjects: Vec<DataSubject> = res
        .changes
        .iter()
        .filter(|c| pezate_ipc::is_package_token(&c.name) && pezate_ipc::is_package_token(&c.arch))
        .map(|c| DataSubject {
            name: c.name.clone(),
            arch: c.arch.clone(),
            source: sources
                .iter()
                .find(|p| p.name == c.name && p.arch == c.arch)
                .map(|p| p.source.clone()),
        })
        .collect();
    subjects.sort_by(|a, b| (&a.name, &a.arch).cmp(&(&b.name, &b.arch)));
    subjects.dedup_by(|b, a| a.name == b.name && a.arch == b.arch);
    let whole = subjects.len() == res.changes.len() && subjects.len() <= MAX_JUDGED;
    let rules = if whole {
        Some(judge.judge(&subjects)).filter(|r| r.len() == subjects.len())
    } else {
        None
    };
    let incomplete = rules.is_none();
    subjects.truncate(MAX_JUDGED);
    let packages = subjects
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let rule = rules
                .as_ref()
                .and_then(|r| r.get(i).copied())
                .unwrap_or(Rule::Unreadable);
            PackageVerdict::new(&s.name, &s.arch, rule)
        })
        .collect();
    DataVerdicts {
        rules: DATA_RULES.to_string(),
        at,
        packages,
        incomplete,
    }
}

/// Whether a judgement lets a transaction go on to the other conditions
/// of automatic approval: only when it was made with [`DATA_RULES`], is
/// whole, names at least one package, and every package is
/// [`Verdict::Not`]. Else the procedure waits for a person:
/// [`auto::AUTO_DATA_PACKAGE`] naming the first package that holds data,
/// or [`auto::AUTO_DATA_UNKNOWN`] naming the first the executor cannot
/// tell about (no name when the judgement itself is not usable).
pub fn check(v: &DataVerdicts) -> Result<(), Refusal> {
    if let Some(p) = v.packages.iter().find(|p| p.read() == Verdict::Holds) {
        return Err(Refusal::at(auto::AUTO_DATA_PACKAGE, &p.name));
    }
    if let Some(p) = v.packages.iter().find(|p| p.read() != Verdict::Not) {
        return Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, &p.name));
    }
    if v.rules != DATA_RULES || v.incomplete || v.packages.is_empty() {
        return Err(Refusal::new(auto::AUTO_DATA_UNKNOWN));
    }
    Ok(())
}

#[cfg(test)]
#[path = "data_judge_tests.rs"]
mod tests;
