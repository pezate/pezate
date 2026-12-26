// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The facts a request is built from, and the advisory record format.
//!
//! Every value that reaches the model is a checked machine field: package
//! names and versions by the distribution's rules, CVE ids by their
//! pattern, units and paths by the rules `pezate-config` already applied.
//! Free text never does. In particular an advisory's `description` is
//! written by whoever publishes the advisory, so it is tainted input
//! (the input policy: advisory and CVE descriptions may go to a reading
//! AI that returns fixed fields, never to the AI that writes procedures).
//! It is parsed and size-limited here so a bad file is still refused, and
//! then dropped.

use std::cmp::Ordering;

use pezate_pkgver::Format;
use serde::{Deserialize, Serialize};

use crate::apt_lists::{AptNewest, Scan};
use crate::scan_summary::{ScanFact, ScanSummary};
use crate::{json, PlanError};

/// The schema name of an advisory file.
pub const ADVISORY_SCHEMA: &str = "pezate-advisories/1";
/// Largest advisory file accepted, in bytes.
pub const MAX_ADVISORY_FILE: usize = 4 * 1024 * 1024;
/// Most records in one advisory file.
pub const MAX_ADVISORIES: usize = 4096;
/// Longest description accepted, in bytes. Descriptions are never sent.
pub const MAX_DESCRIPTION: usize = 16 * 1024;
/// Most affected packages in one request: the length of
/// [`Facts::advisories`], one entry per package however many CVEs it has
/// ([`AdvisoryFact`]). Over it, [`gather`] refuses with
/// `too_many_affected`. It counts packages, not records: with binary
/// package records (OSV), a kernel meta package such as
/// `linux-image-generic` gets one record per CVE of a kernel release, and
/// counting those would refuse the plans of unrelated packages between a
/// new kernel advisory and its install.
pub const MAX_FACT_ADVISORIES: usize = 256;
/// Most CVE ids listed in one [`AdvisoryFact::cves`]. The others are
/// counted in [`AdvisoryFact::cves_omitted`] and still count toward its
/// `fixed` and `kev`. Eight keeps a package with hundreds of CVEs (a
/// kernel meta package) to a few hundred bytes of facts, while a package
/// step still has ids to give as its reason; the facts document as a
/// whole stays bounded by [`crate::MAX_FACTS_BYTES`] (`facts_too_large`).
pub const MAX_FACT_CVES: usize = 8;
/// The code of [`Facts::fixed_epoch_missing`]: an advisory's fixed
/// version has no epoch (or epoch 0) while the installed version has a
/// non-zero one, so the comparison says "fixed" whatever the versions
/// after the epoch are.
///
/// Debian Policy 5.6.12 (Version) and deb-version(7) make an omitted
/// epoch 0, and rpm-version(7) does the same for RPM; the epoch is
/// compared first. A tracker that drops the epoch of `1:2.0-1` and
/// writes `2.0-1` therefore makes every `1:` version count as fixed.
/// The planner cannot tell a dropped epoch from a real one, so it keeps
/// the comparison and names the package instead.
pub const FIXED_EPOCH_MISSING: &str = "fixed_epoch_missing";

/// An advisory file, as the collector writes it after checking the source's
/// signature and shape.
///
/// ```json
/// {"schema":"pezate-advisories/1","advisories":[
///   {"cve":"CVE-2026-10001","package":"openssl","fixed":"3.0.15-1~deb12u2",
///    "kev":true,"description":"free text, never sent"}]}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryFile {
    /// Must be [`ADVISORY_SCHEMA`].
    pub schema: String,
    /// The records.
    pub advisories: Vec<Advisory>,
    /// Records on the running kernel's image made by widening a
    /// source-keyed feed ([`crate::widen`]). They feed only the running
    /// kernel's summary ([`crate::kernel`]) and never become an affected
    /// package, so no step may act on the running image for them, as for
    /// a running image no record names. Never in a file: empty when read.
    #[serde(skip)]
    pub kernel_only: Vec<Advisory>,
    /// Records on an installed kernel meta package made by widening a
    /// source-keyed feed when no installed kernel image has the fix
    /// ([`crate::widen`]); `fixed` is the kernel image's fixed version,
    /// never compared with the meta package's own. They become
    /// [`crate::kernel::KernelMetaFact`]s, never an affected package, and
    /// a step on one is always handed off. Never in a file: empty when
    /// read.
    #[serde(skip)]
    pub kernel_meta: Vec<Advisory>,
    /// Records made by widening a source-keyed feed on a binary whose
    /// version is not its source's (dpkg status `Source: name (version)`,
    /// Debian Policy 5.6.1), when that source version is below `fixed`
    /// ([`crate::widen`]). `fixed` is the source's fixed version, never
    /// compared with the binary's own: [`gather`] takes the binary as
    /// affected, with [`AdvisoryFact::fixed_is_source`]. Never in a file:
    /// empty when read.
    #[serde(skip)]
    pub source_versioned: Vec<Advisory>,
    /// The binaries of [`AdvisoryFile::source_versioned`] whose version is
    /// their source version with an epoch added (`<epoch>:<source
    /// version>`, or that and `+b<digits>`; [`FixedIsSource::Epoch`]).
    /// Never in a file: empty when read.
    #[serde(skip)]
    pub source_epoch: std::collections::BTreeSet<String>,
}

/// One advisory record: one CVE for one source package.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    /// `CVE-YYYY-NNNN...`.
    pub cve: String,
    /// Binary package name, as installed.
    pub package: String,
    /// The first fixed version, from the distribution tracker.
    pub fixed: String,
    /// Listed in CISA KEV.
    #[serde(default)]
    pub kev: bool,
    /// Free text from the advisory. Tainted; never sent to the model.
    #[serde(default)]
    pub description: Option<String>,
}

impl AdvisoryFile {
    /// Parse and check an advisory file. One bad record refuses the whole
    /// file (`bad_advisory` and the record's index); nothing is skipped.
    pub fn parse(bytes: &[u8], format: Format) -> Result<Self, PlanError> {
        if bytes.len() > MAX_ADVISORY_FILE {
            return Err(PlanError::new("advisories_too_large"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| PlanError::new("bad_advisory_file"))?;
        json::check(text, 3).map_err(|_| PlanError::new("bad_advisory_file"))?;
        let file: AdvisoryFile =
            serde_json::from_str(text).map_err(|_| PlanError::new("bad_advisory_file"))?;
        if file.schema != ADVISORY_SCHEMA {
            return Err(PlanError::new("bad_advisory_schema"));
        }
        if file.advisories.len() > MAX_ADVISORIES {
            return Err(PlanError::new("too_many_advisories"));
        }
        file.check_records(format)?;
        Ok(file)
    }

    /// The checks of every record of [`AdvisoryFile::parse`] after its
    /// count: a valid CVE id, package name, version and description, and
    /// no `(cve, package)` twice (`duplicate_advisory`). Also applied to
    /// the records made by widening a source-keyed feed, its
    /// [`AdvisoryFile::kernel_only`], [`AdvisoryFile::kernel_meta`] and
    /// [`AdvisoryFile::source_versioned`] records included.
    pub fn check_records(&self, format: Format) -> Result<(), PlanError> {
        let mut seen = std::collections::BTreeSet::new();
        // The kernel's records after the others, then the meta
        // packages', then the source-versioned ones: one index for all.
        let all = self
            .advisories
            .iter()
            .chain(self.kernel_only.iter())
            .chain(self.kernel_meta.iter())
            .chain(self.source_versioned.iter());
        for (i, a) in all.enumerate() {
            let ok = is_cve(&a.cve)
                && pezate_pkgver::check_name(format, &a.package).is_ok()
                && pezate_pkgver::compare(format, &a.fixed, &a.fixed).is_ok()
                && a.description
                    .as_ref()
                    .is_none_or(|d| d.len() <= MAX_DESCRIPTION);
            if !ok {
                return Err(PlanError::at_record("bad_advisory", i));
            }
            if !seen.insert((a.cve.as_str(), a.package.as_str())) {
                return Err(PlanError::at_record("duplicate_advisory", i));
            }
        }
        Ok(())
    }
}

/// `CVE-` four digits `-` four or more digits, at most 32 bytes: the same
/// rule `pezate-plan-model` applies to a package step's `cves`.
pub(crate) fn is_cve(s: &str) -> bool {
    s.len() <= 32
        && s.strip_prefix("CVE-").is_some_and(|rest| {
            rest.split_once('-').is_some_and(|(y, n)| {
                y.len() == 4
                    && y.bytes().all(|c| c.is_ascii_digit())
                    && n.len() >= 4
                    && n.bytes().all(|c| c.is_ascii_digit())
            })
        })
}

/// The fixed header fields of the procedure, chosen by the planner. The
/// model must copy them exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Header {
    /// Always `procedure/v1`.
    pub schema: String,
    /// The plan id.
    pub plan_id: String,
    /// This host's random id.
    pub host_id: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub expires_at: String,
    /// The inventory hash of the package database read.
    pub inventory_hash: String,
}

impl Header {
    /// A header with the planner's values; `inventory_hash` is filled in
    /// by [`gather`].
    pub fn new(plan_id: &str, host_id: &str, created_at: &str, expires_at: &str) -> Self {
        Header {
            schema: pezate_plan_model::SCHEMA.to_string(),
            plan_id: plan_id.to_string(),
            host_id: host_id.to_string(),
            created_at: created_at.to_string(),
            expires_at: expires_at.to_string(),
            inventory_hash: String::new(),
        }
    }
}

/// One affected package, as sent: machine fields only. All the records
/// of one package whose `fixed` is above the installed version are merged
/// into one fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdvisoryFact {
    /// Installed package.
    pub package: String,
    /// Installed version.
    pub installed: String,
    /// The highest first-fixed version of all its open CVEs, listed or
    /// omitted: an upgrade must reach it (`below_fixed`), so an accepted
    /// upgrade leaves none of them open.
    pub fixed: String,
    /// Whether any of its open CVEs, listed or omitted, is in CISA KEV.
    pub kev: bool,
    /// Open CVE ids, at most [`MAX_FACT_CVES`]: those in KEV first, then
    /// the others, each group in id order (byte order of the string). A
    /// step may name only these (`unknown_cve`). Never empty.
    pub cves: Vec<String>,
    /// How many open CVEs were left out of `cves`. Left out when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub cves_omitted: usize,
    /// The CVE id of the record that set `fixed`: the first record, in
    /// file order, with that version. For the audit log only
    /// ([`crate::event_kind::FIXED_SOURCES`]); never sent to the model,
    /// as it is not part of the facts document.
    #[serde(skip)]
    pub fixed_by: String,
    /// Whether `fixed` is a version of the package's source, not of the
    /// package: its version is one of its own (Debian Policy 5.6.1), so it
    /// was found affected by its source's version
    /// ([`AdvisoryFile::source_versioned`]), and how its version relates
    /// to its source's ([`FixedIsSource`]; `crate::check`). Left out when
    /// `fixed` is a version of the package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_is_source: Option<FixedIsSource>,
    /// The newest version of the package in the host's apt lists, for
    /// the architecture it is installed for or `all`
    /// ([`crate::apt_lists`]): known, not listed, or unknown.
    /// [`gather`] sets unknown; [`Facts::set_apt_newest`] fills it.
    ///
    /// Never part of a request: nothing read from the apt lists goes to
    /// a model. Only the checks of the answer use it
    /// ([`crate::candidate`]).
    #[serde(skip)]
    pub apt_newest: AptNewest,
    /// The version texts the host's apt lists carry for the package,
    /// for the architecture it is installed for or `all`, phased or
    /// not, sorted ([`crate::apt_lists::Scan::listed`]); empty when
    /// [`AdvisoryFact::apt_newest`] is not known. A target the model
    /// wrote that is one of them, fixes the package and is above the
    /// installed version is kept ([`crate::candidate`]).
    ///
    /// Never part of a request, like `apt_newest`.
    #[serde(skip)]
    pub apt_listed: Vec<String>,
}

/// How the version of a package whose `fixed` is its source's
/// ([`AdvisoryFact::fixed_is_source`]) relates to that source version,
/// read from dpkg's status by [`crate::widen`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FixedIsSource {
    /// `"epoch"`: the installed version is `<epoch>:<source version>`,
    /// optionally with a binary-only rebuild suffix `+b<digits>` (Debian
    /// Policy 5.6.12): the package follows its source with an epoch added.
    /// An upgrade must keep that epoch (`epoch_mismatch`), and the part
    /// after it, without such a suffix, is compared with `fixed` as for
    /// any package (`below_fixed`).
    Epoch,
    /// `"own"`: any other version of its own. An upgrade must be above
    /// `installed` and is not compared with `fixed`; the procedure lists
    /// the step in `fixed_unverified`.
    Own,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The allow lists, as sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllowFacts {
    /// Packages that may be changed (exact names).
    pub packages: Vec<String>,
    /// Whether any package with a security update may be upgraded.
    pub packages_all_security: bool,
    /// Units unit steps may act on.
    pub units: Vec<String>,
    /// Directories file steps may write under.
    pub file_paths: Vec<String>,
    /// Health-check profiles a `config_test` check may name
    /// (`[healthcheck] profiles`). Left out of the facts when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub healthcheck_profiles: Vec<String>,
}

/// The `[allow]` lists. `healthcheck_profiles` comes from
/// `[healthcheck]`, so it starts empty here and the caller fills it.
impl From<&pezate_config::Allow> for AllowFacts {
    fn from(a: &pezate_config::Allow) -> Self {
        AllowFacts {
            packages: a.packages.clone(),
            packages_all_security: a.packages_all_security,
            units: a.units.clone(),
            file_paths: a.file_paths.clone(),
            healthcheck_profiles: Vec::new(),
        }
    }
}

/// Everything a request is built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Facts {
    /// Header values the procedure must carry.
    pub header: Header,
    /// `deb` or `rpm`.
    pub format: &'static str,
    /// Affected packages, one entry each ([`AdvisoryFact`]), sorted by
    /// package name. At most [`MAX_FACT_ADVISORIES`].
    pub advisories: Vec<AdvisoryFact>,
    /// The allow lists.
    pub allow: AllowFacts,
    /// The state of the discovery scanner's summary: `present`,
    /// `missing`, `stale` or `refused(<code>)`
    /// ([`crate::scan_summary::ScanSummary::state`]). Left out of the
    /// facts when `None`: [`gather`] leaves it so, the binary always sets
    /// it ([`Facts::set_scan_summary`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_summary: Option<String>,
    /// The summary's counts, only when `scan_summary` is `present`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan: Option<ScanFact>,
    /// The configuration files of the affected packages: paths, owners,
    /// modes and who can write them, never their content
    /// ([`crate::config_files`]). Data only: [`Facts::is_empty`] does not
    /// look at it. Left out when `None`: [`gather`] leaves it so, the
    /// binary sets it ([`Facts::set_config_files`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_files: Option<crate::config_files::ConfigFiles>,
    /// The release of the kernel running now, checked
    /// ([`pezate_pkgver::kernel::release_ok`]), when its image package was
    /// found in the package database ([`crate::kernel`]). Left out when
    /// `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running_kernel_release: Option<String>,
    /// The kernel running now, when it lacks the fix of some CVEs of its
    /// series: one summary, never one record per CVE
    /// ([`crate::kernel::RunningKernelFact`]). It does not count toward
    /// [`MAX_FACT_ADVISORIES`], no step may act on it (`crate::check`),
    /// and it alone is nothing to plan ([`Facts::is_empty`]). Livepatch is
    /// not looked at. Left out when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running_kernel: Option<crate::kernel::RunningKernelFact>,
    /// The installed kernel meta packages whose upgrade would install a
    /// fixed kernel that no installed image has
    /// ([`crate::kernel::KernelMetaFact`]). Beside the running kernel's
    /// summary, which still says what it says
    /// ([`crate::kernel::RUNNING_KERNEL_FIX_NOT_INSTALLED`]). Not affected
    /// packages: a step on one is checked by its own rule
    /// (`crate::check`) and is always a hand-off. Left out when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kernel_meta: Vec<crate::kernel::KernelMetaFact>,
    /// Whether an image of the running kernel's flavour newer than the
    /// running one is installed ([`crate::kernel::RUNNING_KERNEL_OLDER`]):
    /// kernel fixes take effect only after a reboot into it. Data only:
    /// [`Facts::is_empty`] does not look at it. Left out when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub running_kernel_older: bool,
    /// Fixed codes of what the planner could not tell or what no plan
    /// fixes: [`crate::kernel::RUNNING_KERNEL_UNKNOWN`],
    /// [`crate::kernel::RUNNING_KERNEL_FIX_NOT_INSTALLED`]. Sent to the
    /// model with the rest of the facts. Left out when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<&'static str>,
    /// When the feed read from the Ubuntu OSV source was made while its
    /// index had stopped moving (the collector's `osv_upstream_old`), how
    /// old that index was, in whole hours
    /// ([`pezate_plan_model::collect_status::SourceStatus::osv_upstream_old_hours`]).
    /// Sent to the model with the rest of the facts, and copied by the
    /// planner into the procedure's `osv_upstream_old_hours`, over
    /// whatever the answer says. Data only: [`Facts::is_empty`] does not
    /// look at it. [`gather`] leaves it `None`; the caller sets it from
    /// the collector's status. Left out when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub osv_upstream_old_hours: Option<u64>,
    /// On a Debian host, the issues the Debian tracker lists with no
    /// fixed version for the release, when above 0
    /// ([`crate::feeds::debian_open`]): the feed has no record of them,
    /// so "nothing to plan" must not read as nothing vulnerable. [`gather`]
    /// leaves it `None`; the caller sets it from the collector's status.
    /// Not part of the facts document.
    #[serde(skip)]
    pub debian_open: Option<u64>,
    /// What widening a source-keyed feed counted ([`crate::widen`]): set
    /// by the caller when such a feed was read, `None` otherwise (and so
    /// always on Ubuntu). Not part of the facts document.
    #[serde(skip)]
    pub widening: Option<crate::widen::WidenCounts>,
    /// Package names with advisories that were left out because they are
    /// installed for several architectures with different versions.
    #[serde(skip)]
    pub skipped_ambiguous: Vec<String>,
    /// Package names left out as fixed although the installed version
    /// has a non-zero epoch and one of its advisory records has a fixed
    /// version with none ([`FIXED_EPOCH_MISSING`]): the epoch may have
    /// been dropped by the advisory, and then the package is not fixed.
    /// Sorted, unique. Not part of the facts document.
    #[serde(skip)]
    pub fixed_epoch_missing: Vec<String>,
    /// Package format, for version comparison.
    #[serde(skip)]
    pub pkg_format: Format,
    /// Whether script steps (Level-B) may be written: `[level_b] enabled`. It is not
    /// part of the facts document. [`gather`] sets it to `true`, the
    /// configuration's default; the caller sets it from the configuration.
    /// It has effect only once the executor can run script steps
    /// ([`crate::SCRIPTS_EXECUTABLE`]); see [`Facts::offers_scripts`].
    #[serde(skip)]
    pub scripts: bool,
    /// Whether the first fill of a vulnerability source goes on, so not
    /// all notices have been read. It is not part of the facts document
    /// (the model sees the same facts either way); the planner copies it
    /// into the procedure's `notices_incomplete`, over whatever the
    /// answer says. [`gather`] sets it to `false`; the caller sets it
    /// from the collector's status.
    #[serde(skip)]
    pub notices_incomplete: bool,
    /// Test only: offer script steps although
    /// [`crate::SCRIPTS_EXECUTABLE`] is false, so that the tests of this
    /// crate exercise the script path. The field does not exist outside
    /// `cfg(test)`: no configuration, argument or environment variable
    /// of a release build can reach it.
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_scripts: bool,
}

impl Facts {
    /// Put what the planner knows of the discovery scanner's summary into
    /// the facts: its state and, when present, its counts. Data only: it
    /// adds nothing to plan ([`Facts::is_empty`] does not look at it).
    pub fn set_scan_summary(&mut self, s: &ScanSummary) {
        self.scan_summary = Some(s.state());
        self.scan = s.fact().cloned();
    }

    /// Fill each affected package's [`AdvisoryFact::apt_newest`] from a
    /// reading of the apt lists, with the architectures `db` has the
    /// package installed for.
    ///
    /// When the reading left some list out ([`Scan::complete`] is
    /// false), a newest version below the package's fixed version is
    /// not kept: the list left out may hold the fix, so the answer is
    /// unknown, as for a package that was not found. The same when the
    /// lists hold a newer version that is phased
    /// ([`Scan::phased_above`]): apt may offer it on this host, so the
    /// step is not refused; a newest not-phased version that fixes the
    /// package is still used. The same again when a list left out for
    /// `NotAutomatic` holds the package
    /// ([`Scan::in_not_automatic`]): the fix may be only there.
    pub fn set_apt_newest(&mut self, db: &pezate_pkgdb::Db, scan: &Scan) {
        let wanted = crate::apt_lists::wanted(self, db);
        let none = std::collections::BTreeSet::new();
        let found: Vec<(AptNewest, Vec<String>)> = self
            .advisories
            .iter()
            .map(|a| {
                let archs = wanted.get(&a.package).unwrap_or(&none);
                let newest = scan.newest(&a.package, archs);
                let unsure = !scan.complete
                    || scan.phased_above(&a.package, archs)
                    || scan.in_not_automatic(&a.package);
                // More versions listed than are kept: whether the
                // model's target is one of them cannot be told.
                let Some(listed) = scan.listed(&a.package, archs) else {
                    return (AptNewest::Unknown, Vec::new());
                };
                let newest = match &newest {
                    AptNewest::Known(v)
                        if unsure
                            && a.fixed_is_source != Some(FixedIsSource::Own)
                            && !matches!(
                                crate::check::against_fixed(a, v, self),
                                Ok(Ordering::Greater | Ordering::Equal)
                            ) =>
                    {
                        AptNewest::Unknown
                    }
                    _ => newest,
                };
                match newest {
                    AptNewest::Known(_) => (newest, listed),
                    _ => (newest, Vec::new()),
                }
            })
            .collect();
        for (a, (n, listed)) in self.advisories.iter_mut().zip(found) {
            a.apt_newest = n;
            a.apt_listed = listed;
        }
    }

    /// A hash (`sha256:...`) of what the apt lists say about every
    /// affected package: its name, [`AdvisoryFact::apt_newest`] and
    /// [`AdvisoryFact::apt_listed`], each field written as its length
    /// (8 bytes, big endian) and its bytes. It is part of the key that
    /// decides whether the model is asked again
    /// ([`crate::last_request::unchanged_key`]), so a change in the
    /// lists alone makes a new plan; it is never part of a request.
    pub fn apt_newest_hash(&self) -> String {
        let mut h = pezate_plan_model::StreamHash::new();
        let mut field = |bytes: &[u8]| {
            h.update(&(bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        };
        field(b"pezate-apt-newest/1");
        for a in &self.advisories {
            field(a.package.as_bytes());
            match &a.apt_newest {
                AptNewest::Known(v) => {
                    field(b"known");
                    field(v.as_bytes());
                }
                AptNewest::NotListed => field(b"not_listed"),
                AptNewest::Unknown => field(b"unknown"),
            }
            field(&(a.apt_listed.len() as u64).to_be_bytes());
            for v in &a.apt_listed {
                field(v.as_bytes());
            }
        }
        h.finish()
    }

    /// Whether there is nothing to plan: no affected advisory and no
    /// kernel meta package to upgrade ([`Facts::kernel_meta`]). The
    /// running kernel's summary ([`Facts::running_kernel`]) alone is
    /// nothing to plan: its remedy is a reboot, or installing a kernel
    /// that some advisory record or kernel meta package brings.
    pub fn is_empty(&self) -> bool {
        self.advisories.is_empty() && self.kernel_meta.is_empty()
    }

    /// Whether script steps are offered to the model and accepted from
    /// it: `[level_b] enabled` ([`Facts::scripts`]), and only once the executor
    /// can run them ([`crate::SCRIPTS_EXECUTABLE`]). This chooses the
    /// system prompt ([`crate::system_prompt`]); when it is false, an
    /// answer with a script step is refused with `level_b_disabled`.
    pub fn offers_scripts(&self) -> bool {
        self.scripts && (crate::SCRIPTS_EXECUTABLE || self.test_switch())
    }

    /// Whether the system prompt tells the fields that only a source-keyed
    /// feed (the Debian security tracker) makes: `fixed_is_source` and
    /// `kernel_meta` ([`crate::system_prompt_for`]). True when a
    /// source-keyed feed was read ([`Facts::widening`] is set), so that a
    /// host reading one is always sent the same text whether or not this
    /// run's facts carry either field; and true whenever the facts do
    /// carry one, so that neither is ever sent unexplained. False
    /// otherwise, and so on a host whose feeds are all binary-keyed (Ubuntu),
    /// where the text is the one sent before these fields existed. Made
    /// from the facts only, so the same facts always give the same text.
    pub fn source_fields(&self) -> bool {
        self.widening.is_some()
            || !self.kernel_meta.is_empty()
            || self.advisories.iter().any(|a| a.fixed_is_source.is_some())
    }

    #[cfg(test)]
    fn test_switch(&self) -> bool {
        self.test_scripts
    }

    #[cfg(not(test))]
    fn test_switch(&self) -> bool {
        false
    }
}

/// Match installed packages against the advisories.
///
/// The running kernel is not looked at here; [`crate::gather_with_kernel`]
/// does that as well, and the binary uses it.
///
/// A record counts when its package is installed at a version older than
/// `fixed`. Packages not installed and packages already fixed are left out.
/// The records that count are merged by package ([`AdvisoryFact`]), and
/// the number of packages is held to [`MAX_FACT_ADVISORIES`].
/// `header.inventory_hash` is replaced by the database's own hash, so the
/// two can never differ.
///
/// These arguments are the only input to a request. The audit log and
/// earlier model answers (saved plans and refusals in the output directory,
/// earlier responses in the log) are never read as input: what the planner
/// itself wrote, or what a model said before, cannot steer the next
/// request. A recording is read only as the answer to a request already
/// built. The binary test
/// `audit_log_and_earlier_answers_do_not_change_the_request` holds this.
pub fn gather(
    db: &pezate_pkgdb::Db,
    advisories: &AdvisoryFile,
    allow: &pezate_config::Allow,
    mut header: Header,
) -> Result<Facts, PlanError> {
    let format = Format::Deb;
    header.schema = pezate_plan_model::SCHEMA.to_string();
    header.inventory_hash = db.inventory_hash();
    let time_ok = |t: &str| {
        t.len() == 20
            && t.bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'-' | b'T' | b':' | b'Z'))
    };
    let header_ok = pezate_plan_model::is_plan_id(&header.plan_id)
        && header.host_id.len() == 32
        && header
            .host_id
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && time_ok(&header.created_at)
        && time_ok(&header.expires_at);
    if !header_ok {
        return Err(PlanError::new("bad_header"));
    }
    // pezate-config has checked these already; checked again because they
    // go into the request.
    let allow_ok = allow
        .packages
        .iter()
        .all(|p| pezate_pkgver::check_name(format, p).is_ok())
        && allow
            .units
            .iter()
            .all(|u| pezate_plan_model::check_unit_name(u).is_ok())
        && allow
            .file_paths
            .iter()
            .all(|p| pezate_plan_model::check_path(p).is_ok());
    if !allow_ok {
        return Err(PlanError::new("bad_allow"));
    }
    // Per package: installed version, highest fixed, and its open
    // (cve, kev) records.
    struct Group<'a> {
        installed: &'a str,
        fixed: &'a str,
        fixed_by: &'a str,
        cves: Vec<(&'a str, bool)>,
        fixed_is_source: Option<FixedIsSource>,
    }
    let mut groups: std::collections::BTreeMap<&str, Group<'_>> = Default::default();
    let mut skipped = Vec::new();
    let mut epoch_missing = std::collections::BTreeSet::new();
    // The source-versioned records come after the others in the advisory
    // checks' index ([`AdvisoryFile::check_records`]).
    let base =
        advisories.advisories.len() + advisories.kernel_only.len() + advisories.kernel_meta.len();
    let records = advisories
        .advisories
        .iter()
        .enumerate()
        .map(|(i, a)| (i, a, false))
        .chain(
            advisories
                .source_versioned
                .iter()
                .enumerate()
                .map(|(i, a)| (base + i, a, true)),
        );
    // A package an ordinary record names is compared by its own version
    // only (the widening never makes both).
    let named: std::collections::BTreeSet<&str> = if advisories.source_versioned.is_empty() {
        Default::default()
    } else {
        advisories
            .advisories
            .iter()
            .map(|a| a.package.as_str())
            .collect()
    };
    for (i, a, by_source) in records {
        if by_source && named.contains(a.package.as_str()) {
            continue;
        }
        let installed = match db.installed(&a.package) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(e) if e.code == "ambiguous_arch" => {
                if !skipped.contains(&a.package) {
                    skipped.push(a.package.clone());
                }
                continue;
            }
            Err(_) => return Err(PlanError::at_record("bad_advisory", i)),
        };
        // A source-versioned record's binary was found affected by its
        // source's version; its own version is never compared with a
        // source's fixed version.
        let ord = if by_source {
            Ordering::Less
        } else {
            pezate_pkgver::compare(format, installed, &a.fixed)
                .map_err(|_| PlanError::at_record("bad_version", i))?
        };
        if ord != Ordering::Less {
            if epoch_dropped(format, installed, &a.fixed) {
                epoch_missing.insert(a.package.clone());
            }
            continue;
        }
        let g = groups.entry(a.package.as_str()).or_insert(Group {
            installed,
            fixed: a.fixed.as_str(),
            fixed_by: a.cve.as_str(),
            cves: Vec::new(),
            fixed_is_source: by_source.then(|| {
                if advisories.source_epoch.contains(&a.package) {
                    FixedIsSource::Epoch
                } else {
                    FixedIsSource::Own
                }
            }),
        });
        let higher = pezate_pkgver::compare(format, &a.fixed, g.fixed)
            .map_err(|_| PlanError::at_record("bad_version", i))?;
        if higher == Ordering::Greater {
            g.fixed = a.fixed.as_str();
            g.fixed_by = a.cve.as_str();
        }
        g.cves.push((a.cve.as_str(), a.kev));
    }
    if groups.len() > MAX_FACT_ADVISORIES {
        return Err(PlanError::new("too_many_affected"));
    }
    let out: Vec<AdvisoryFact> = groups
        .into_iter()
        .map(|(package, mut g)| {
            // KEV first, then id order.
            g.cves.sort_by(|x, y| (!x.1, x.0).cmp(&(!y.1, y.0)));
            let kev = g.cves.iter().any(|c| c.1);
            let cves_omitted = g.cves.len().saturating_sub(MAX_FACT_CVES);
            AdvisoryFact {
                package: package.to_string(),
                installed: g.installed.to_string(),
                fixed: g.fixed.to_string(),
                kev,
                cves: g
                    .cves
                    .iter()
                    .take(MAX_FACT_CVES)
                    .map(|c| c.0.to_string())
                    .collect(),
                cves_omitted,
                fixed_by: g.fixed_by.to_string(),
                fixed_is_source: g.fixed_is_source,
                apt_newest: AptNewest::Unknown,
                apt_listed: Vec::new(),
            }
        })
        .collect();
    skipped.sort();
    Ok(Facts {
        header,
        format: "deb",
        advisories: out,
        allow: AllowFacts::from(allow),
        scan_summary: None,
        scan: None,
        config_files: None,
        running_kernel: None,
        kernel_meta: Vec::new(),
        running_kernel_release: None,
        running_kernel_older: false,
        codes: Vec::new(),
        osv_upstream_old_hours: None,
        debian_open: None,
        widening: None,
        skipped_ambiguous: skipped,
        fixed_epoch_missing: epoch_missing.into_iter().collect(),
        pkg_format: format,
        scripts: true,
        notices_incomplete: false,
        #[cfg(test)]
        test_scripts: false,
    })
}

/// Whether `installed` has a non-zero epoch and `fixed` has none (or 0):
/// the case of [`FIXED_EPOCH_MISSING`]. Versions that do not parse are
/// not this case; [`gather`] refuses them before asking.
fn epoch_dropped(format: Format, installed: &str, fixed: &str) -> bool {
    let epoch = |v: &str| match format {
        Format::Deb => pezate_pkgver::deb::parse(v).map(|p| p.epoch).ok(),
        Format::Rpm => pezate_pkgver::rpm::parse(v).map(|p| p.epoch).ok(),
    };
    matches!((epoch(installed), epoch(fixed)), (Some(i), Some(0)) if i != 0)
}

/// Most entries in one `fixed_sources` audit event ([`fixed_sources`]).
/// An entry is at most a package name (128 bytes), a version (256 bytes)
/// and a CVE id (32 bytes) with their keys, so 64 entries stay well under
/// the audit log's [`pezate_auditlog::MAX_DATA`].
pub const FIXED_SOURCES_PER_EVENT: usize = 64;

/// The data of the `fixed_sources` audit events: for each affected
/// package, which record set its highest `fixed` (`package`, `fixed`,
/// `cve`), in package order, at most [`FIXED_SOURCES_PER_EVENT`] per
/// event. Bounded as a whole by [`MAX_FACT_ADVISORIES`], so at most four
/// events. Each event also carries `part` (from 1) and `parts`. Empty
/// when there is no affected package.
///
/// This goes to the planner's audit log only, never into a request: it
/// lets a person find the one wrong record that makes every upgrade of a
/// package `below_fixed` (see the known limits in `crate::check`).
pub fn fixed_sources(facts: &Facts) -> Vec<serde_json::Value> {
    let chunks: Vec<&[AdvisoryFact]> = facts.advisories.chunks(FIXED_SOURCES_PER_EVENT).collect();
    let parts = chunks.len();
    chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let entries: Vec<serde_json::Value> = c
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "package": a.package,
                        "fixed": a.fixed,
                        "cve": a.fixed_by,
                    })
                })
                .collect();
            serde_json::json!({
                "plan_id": facts.header.plan_id,
                "part": i + 1,
                "parts": parts,
                "packages": entries,
            })
        })
        .collect()
}
