// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The record of one copy, `<plan_id>/ledger.json` (root 0600), and the
//! index of kept copies, `kept/index.json`. Both are written only by this
//! helper, under its store lock; the executor never reads them. The
//! restore side reads and extends the same record (its fields are here so
//! that the two cannot drift).

use serde::{Deserialize, Serialize};

/// The schema of [`Ledger`].
pub const LEDGER_SCHEMA: &str = "pezate-diffbackup-ledger/1";
/// The largest record read (32 MiB: the installed list dominates).
pub const MAX_LEDGER: u64 = 32 * 1024 * 1024;

/// Where a copy stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerState {
    /// Being written; a later save removes it.
    Saving,
    /// Complete; `latest` may name it.
    Saved,
    /// Closed by the restore side; never taken again.
    Closed,
}

/// Where a stanza that names a `.deb` came from: the signed index bytes
/// kept in the plan's `index/` directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    /// `index/<n>`: the `InRelease` bytes.
    pub inrelease_copy: u32,
    /// `index/<n>`: the `Packages` bytes.
    pub packages_copy: u32,
    /// The path of the `Packages` list under `SHA256` in the `InRelease`.
    pub packages_path: String,
    /// SHA-256 of the `InRelease` bytes.
    pub inrelease_sha256: String,
    /// SHA-256 of the signed text.
    pub body_sha256: String,
    /// The primary key fingerprint of the first good signature.
    pub primary_fingerprint: String,
    /// The primary key fingerprints of every good signature, in order;
    /// written only when there is more than one (absent means the one of
    /// [`Origin::primary_fingerprint`]), so that a record of a file with
    /// one signature stays as it was.
    #[serde(default, skip_serializing_if = "at_most_one")]
    pub primary_fingerprints: Vec<String>,
    /// The signatures not counted; written only when there is one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_signatures: Vec<IgnoredSignature>,
    /// SHA-256 of the `Packages` bytes.
    pub packages_sha256: String,
}

fn at_most_one(v: &[String]) -> bool {
    v.len() <= 1
}

impl Origin {
    /// The primary key fingerprints of every good signature (see
    /// [`Origin::primary_fingerprints`]).
    pub fn signers(&self) -> Vec<String> {
        if self.primary_fingerprints.is_empty() {
            vec![self.primary_fingerprint.clone()]
        } else {
            self.primary_fingerprints.clone()
        }
    }
}

/// Why a signature of the `InRelease` was not counted
/// ([`pezate_apt_index::gpgv::IgnoredKind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoredKind {
    /// The key is not in the keyring.
    UnknownKey,
    /// The key has expired.
    ExpiredKey,
}

/// A signature of the `InRelease` that was not counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IgnoredSignature {
    /// Why.
    pub kind: IgnoredKind,
    /// The fingerprint gpgv gave, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

impl IgnoredSignature {
    /// The record of `i`.
    pub fn of(i: &pezate_apt_index::gpgv::Ignored) -> IgnoredSignature {
        use pezate_apt_index::gpgv::IgnoredKind as K;
        IgnoredSignature {
            kind: match i.kind {
                K::UnknownKey => IgnoredKind::UnknownKey,
                K::ExpiredKey => IgnoredKind::ExpiredKey,
            },
            fingerprint: i.fingerprint.clone(),
        }
    }

    /// The records of `v`.
    pub fn all(v: &[pezate_apt_index::gpgv::Ignored]) -> Vec<IgnoredSignature> {
        v.iter().map(IgnoredSignature::of).collect()
    }
}

/// One copied `.deb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebCopy {
    /// The file number in its directory (`debs/<n>.deb` or `next/<n>.deb`).
    pub copy: u32,
    /// SHA-256 of the bytes written.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// The signed index that names it.
    pub origin: Origin,
}

/// One package the plan changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRow {
    /// Binary package name.
    pub name: String,
    /// Architecture.
    pub arch: String,
    /// The installed version when copied.
    pub from: String,
    /// The version the plan installs.
    pub to: String,
    /// The previous `.deb` (`debs/`).
    pub previous: DebCopy,
    /// The new `.deb` (`next/`), measured for boot parts and conffiles.
    pub next: DebCopy,
}

/// One conffile of a package the plan changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConffileRow {
    /// The package.
    pub package: String,
    /// Its architecture.
    pub arch: String,
    /// The absolute path, from dpkg's conffiles list.
    pub path: String,
    /// Whether a file was there.
    pub existed: bool,
    /// Owner, group and mode (permission bits) when it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<u32>,
    /// Group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<u32>,
    /// Mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// SHA-256 of the bytes when it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `conf/<n>` when it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy: Option<u32>,
    /// SHA-256 of the bytes the new version ships at this path, read
    /// from the checked new `.deb`; `None` when it ships no regular file
    /// there (then the restore side never writes this path back).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_sha256: Option<String>,
}

/// How a person ran a restore by hand (written by the restore side).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByHand {
    /// The real uid.
    pub uid: u32,
    /// `SUDO_UID`, recorded only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sudo_uid: Option<String>,
}

/// The record of one copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    /// [`LEDGER_SCHEMA`].
    pub schema: String,
    /// The plan (and the copy's name).
    pub plan_id: String,
    /// The plan hash the signed record names.
    pub plan_hash: String,
    /// The host.
    pub host_id: String,
    /// The approval.
    pub approval_id: String,
    /// SHA-256 of the raw stage-1 record bytes.
    pub stage1_sha256: String,
    /// The resolution hash the signed record names.
    pub txn_hash: String,
    /// When the copy was made, seconds since 1970 by root's clock.
    pub created_secs: u64,
    /// The same, as UTC text.
    pub created_at: String,
    /// SHA-256 of the approved notice, as `sha256:<64 lowercase hex>`
    /// (`pezate_plan_input::diff::notice_sha256_for`: with the snapshot
    /// sentence when the record says so).
    pub notice_sha256: String,
    /// Where the copy stands.
    pub state: LedgerState,
    /// Every package of the status file when copied, as
    /// [`crate::dpkg_status::render`] gives it, one line each.
    pub installed: Vec<String>,
    /// SHA-256 of those lines joined (each ending in a newline).
    pub installed_sha256: String,
    /// SHA-256 of the listing of `/boot` when copied
    /// ([`crate::boot_list::listing_sha256`]); the restore lists it again.
    pub boot_sha256: String,
    /// The packages the plan changes.
    pub packages: Vec<PackageRow>,
    /// Their conffiles.
    pub conffiles: Vec<ConffileRow>,
    /// Restore side: the conffiles it decided to write back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restore_set: Vec<String>,
    /// Restore side: written before dpkg is called. Read also by its
    /// earlier name, so that a record written in the middle of a restore
    /// by an earlier build is still read.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "restore_started"
    )]
    pub diff_restore_begun: Option<String>,
    /// Restore side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_at: Option<String>,
    /// Restore side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
    /// Restore side: the word it closed with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_word: Option<String>,
    /// Restore side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_hand: Option<ByHand>,
}

impl Ledger {
    /// The bytes written (pretty JSON is not needed: compact).
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        serde_json::to_vec(self).ok()
    }

    /// Parse a record; `None` for anything of another shape or schema.
    pub fn parse(b: &[u8]) -> Option<Ledger> {
        let l: Ledger = serde_json::from_slice(b).ok()?;
        (l.schema == LEDGER_SCHEMA).then_some(l)
    }

    /// Whether the restore side may still take it (saved, never restored
    /// nor closed).
    pub fn open(&self) -> bool {
        self.state == LedgerState::Saved && self.restored_at.is_none() && self.closed_at.is_none()
    }
}

/// The schema of [`KeptIndex`].
pub const KEPT_SCHEMA: &str = "pezate-diffbackup-kept/1";

/// One kept `.deb` with the signed index bytes that named it, in
/// `kept/<dir>/`: `pkg.deb`, `InRelease`, `Packages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// Package name.
    pub name: String,
    /// Architecture.
    pub arch: String,
    /// The version pezate applied.
    pub version: String,
    /// The directory number under `kept/`.
    pub dir: u32,
    /// SHA-256 and size of the `.deb`.
    pub deb_sha256: String,
    /// Size.
    pub deb_size: u64,
    /// SHA-256 of the `InRelease` bytes.
    pub inrelease_sha256: String,
    /// SHA-256 of the `Packages` bytes.
    pub packages_sha256: String,
    /// The `Packages` path under `SHA256`.
    pub packages_path: String,
    /// Total bytes of the three files.
    pub bytes: u64,
    /// When it was kept (seconds since 1970).
    pub at: u64,
}

/// `kept/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptIndex {
    /// [`KEPT_SCHEMA`].
    pub schema: String,
    /// The next directory number.
    pub next_dir: u32,
    /// One entry per (name, arch).
    pub entries: Vec<Kept>,
}

impl Default for KeptIndex {
    fn default() -> KeptIndex {
        KeptIndex {
            schema: KEPT_SCHEMA.to_string(),
            next_dir: 0,
            entries: Vec::new(),
        }
    }
}

impl KeptIndex {
    /// Parse; `None` for another shape or schema.
    pub fn parse(b: &[u8]) -> Option<KeptIndex> {
        let k: KeptIndex = serde_json::from_slice(b).ok()?;
        (k.schema == KEPT_SCHEMA).then_some(k)
    }
}
