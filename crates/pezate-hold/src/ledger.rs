// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The record of what pezate holds, `held.json`,
//! without I/O: its shape, the strict parse and the canonical bytes.
//!
//! ```json
//! {"done":[{"at":"...","plan_id":"pp-..."}],
//!  "held":[{"approval_id":"...","at":"...","name":"openssl","plan_id":"pp-..."}],
//!  "version":1}
//! ```
//!
//! - `held`: one entry per name pezate put on hold, with the plan, the
//!   approval and the time. A hold that was there before pezate's step
//!   (a person's, another tool's) is never recorded, so pezate can never
//!   release it.
//! - `done`: the plans already run, so that a plan is never run twice; at
//!   most [`MAX_DONE`], the oldest dropped first (a dropped plan is past
//!   its `not_after` long before, and its approval copy outside the
//!   snapshot stays).
//!
//! Anything else (an unknown key, a bad name, a repeated name or plan,
//! more than the limits) is `ledger_invalid`: the record is never
//! repaired by the helper.

use serde::{Deserialize, Serialize};

/// The format version.
pub const LEDGER_VERSION: u32 = 1;
/// Largest record read and written, in bytes: at least [`WORST_CASE`],
/// so a record within the counts always fits.
pub const MAX_LEDGER: usize = 128 * 1024;
/// Most plans kept in `done`.
pub const MAX_DONE: usize = 256;
/// Most names kept in `held`.
pub const MAX_HELD: usize = 256;

/// Longest package name ([`pezate_pkgver::MAX_NAME_LEN`]).
const NAME_MAX: usize = pezate_pkgver::MAX_NAME_LEN;
/// Longest plan id ([`pezate_plan_model::is_plan_id`]).
const PLAN_ID_MAX: usize = 64;
/// An approval id: 32 hex digits.
const APPROVAL_ID_LEN: usize = 32;
/// A time, `YYYY-MM-DDTHH:MM:SSZ`.
const AT_LEN: usize = 20;

/// The canonical bytes of the largest record: [`MAX_HELD`] and
/// [`MAX_DONE`] entries, every field at its longest. No field needs a
/// JSON escape (names, plan ids, approval ids and times are of
/// `[a-z0-9+.:TZ-]`), so each is its length plus two quotes.
///
/// - a `held` entry,
///   `{"approval_id":"..","at":"..","name":"..","plan_id":".."}`:
///   `{` 1, `"approval_id":` 14, `,"at":` 6, `,"name":` 8,
///   `,"plan_id":` 11, `}` 1, four quoted values 8, so 49 bytes beside
///   the values: 49 + 32 + 20 + 128 + 64 = 293;
/// - a `done` entry, `{"at":"..","plan_id":".."}`: `{"at":` 6,
///   `,"plan_id":` 11, `}` 1, two quoted values 4, so 22 beside the
///   values: 22 + 20 + 64 = 106;
/// - the frame, `{"done":[` 9, `],"held":[` 10, `],"version":1}` 14 and
///   the final newline 1: 34;
/// - a comma between entries: 255 in each list.
///
/// 256 * 293 + 255 + 256 * 106 + 255 + 34 = 102 688 bytes.
pub const WORST_CASE: usize = MAX_HELD * (49 + APPROVAL_ID_LEN + AT_LEN + NAME_MAX + PLAN_ID_MAX)
    + (MAX_HELD - 1)
    + MAX_DONE * (22 + AT_LEN + PLAN_ID_MAX)
    + (MAX_DONE - 1)
    + 34;

const _: () = assert!(WORST_CASE <= MAX_LEDGER);

/// A name pezate holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Held {
    /// The package.
    pub name: String,
    /// The plan whose step put it on hold.
    pub plan_id: String,
    /// That plan's approval.
    pub approval_id: String,
    /// When, `YYYY-MM-DDTHH:MM:SSZ`.
    pub at: String,
}

/// A plan already run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Done {
    /// The plan.
    pub plan_id: String,
    /// When it ended, `YYYY-MM-DDTHH:MM:SSZ`.
    pub at: String,
}

/// The whole record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    /// [`LEDGER_VERSION`].
    pub version: u32,
    /// The names pezate holds.
    pub held: Vec<Held>,
    /// The plans already run, oldest first.
    pub done: Vec<Done>,
}

impl Default for Ledger {
    fn default() -> Ledger {
        Ledger {
            version: LEDGER_VERSION,
            held: Vec::new(),
            done: Vec::new(),
        }
    }
}

fn utc_ok(s: &str) -> bool {
    pezate_rollback::state::parse_utc(s).is_some()
}

impl Ledger {
    /// Parse the record strictly; `None` for anything outside the shape
    /// of the module documentation.
    pub fn parse(bytes: &[u8]) -> Option<Ledger> {
        if bytes.len() > MAX_LEDGER {
            return None;
        }
        let l: Ledger = serde_json::from_slice(bytes).ok()?;
        l.valid().then_some(l)
    }

    /// Whether every field is of its shape and nothing repeats.
    pub fn valid(&self) -> bool {
        let mut names = std::collections::BTreeSet::new();
        let mut plans = std::collections::BTreeSet::new();
        self.version == LEDGER_VERSION
            && self.held.len() <= MAX_HELD
            && self.done.len() <= MAX_DONE
            && self.held.iter().all(|h| {
                pezate_pkgver::check_name(pezate_pkgver::Format::Deb, &h.name).is_ok()
                    && pezate_plan_model::is_plan_id(&h.plan_id)
                    && pezate_rollback::tombstone::is_approval_id(&h.approval_id)
                    && utc_ok(&h.at)
                    && names.insert(h.name.as_str())
            })
            && self.done.iter().all(|d| {
                pezate_plan_model::is_plan_id(&d.plan_id)
                    && utc_ok(&d.at)
                    && plans.insert(d.plan_id.as_str())
            })
    }

    /// The canonical bytes (keys sorted, no blanks), with a final newline.
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut b = pezate_plan_model::canonical_of(self).ok()?;
        b.push(b'\n');
        (b.len() <= MAX_LEDGER).then_some(b)
    }

    /// The entry for `name`, if pezate holds it.
    pub fn held(&self, name: &str) -> Option<&Held> {
        self.held.iter().find(|h| h.name == name)
    }

    /// Whether `plan_id` already ran.
    pub fn is_done(&self, plan_id: &str) -> bool {
        self.done.iter().any(|d| d.plan_id == plan_id)
    }

    /// Record `name` as held by this plan (replacing an older entry of
    /// the same name).
    pub fn add(&mut self, entry: Held) {
        self.held.retain(|h| h.name != entry.name);
        self.held.push(entry);
    }

    /// Forget `name`.
    pub fn remove(&mut self, name: &str) {
        self.held.retain(|h| h.name != name);
    }

    /// Record `plan_id` as done at `at`, dropping the oldest beyond
    /// [`MAX_DONE`].
    pub fn finish(&mut self, plan_id: &str, at: &str) {
        if self.is_done(plan_id) {
            return;
        }
        self.done.push(Done {
            plan_id: plan_id.to_string(),
            at: at.to_string(),
        });
        while self.done.len() > MAX_DONE {
            self.done.remove(0);
        }
    }
}
