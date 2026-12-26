// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The kernel running now, matched against the advisories.
//!
//! Debian and Ubuntu install a newer kernel as a new image package beside
//! the old one (`linux-image-6.8.0-50-generic` beside
//! `linux-image-6.8.0-49-generic`, see [`pezate_pkgver::kernel`]). Matching
//! installed packages only ([`crate::gather`]) would then call a CVE fixed
//! while the old kernel still runs, on every host that has not rebooted.
//! [`gather_with_kernel`] adds what the kernel running now lacks:
//!
//! - The release comes from `uname(2)` ([`uname_release`]; the
//!   planner's unit has `ProcSubset=pid`, so `/proc/sys/kernel/osrelease`
//!   is not there for it) and is checked here ([`parse_osrelease`]): at
//!   most 64 bytes, ASCII alphanumerics and `.`, `_`, `+`, `-`, starting
//!   with a digit. Only a checked value goes into the facts.
//! - Its image package is `linux-image-<release>`, or else
//!   `linux-image-unsigned-<release>`, in the package database.
//! - Its series is `(upstream, flavour)`, `("6.8.0", "generic")` for
//!   `6.8.0-49-generic` ([`pezate_pkgver::kernel::release_series`]). Only
//!   advisories on image packages of that series count (meta packages
//!   such as `linux-image-generic` are skipped: their versions are of
//!   another format; so are other lines of the same flavour, such as an
//!   HWE kernel beside the GA one, whose versions say nothing about this
//!   one). For each CVE the highest `fixed` of those records is compared
//!   with the running image's version. The CVEs whose fix the running
//!   image lacks are not listed one by one: they go into one summary of
//!   fixed shape, [`crate::Facts::running_kernel`] ([`RunningKernelFact`]),
//!   with their count, how many of them are in KEV, the highest fixed
//!   version they need, and [`RunningKernelFact::reboot_fixes`]:
//!   - `true` when an installed image of the series is at that highest
//!     fixed version or later: a reboot into it fixes them all;
//!   - `false` when none is: the fixed kernel is not installed. Installing
//!     it is a plain package upgrade, planned from the record of the
//!     package that brings it when [`crate::gather`] made one (the meta
//!     package below its fixed version, say); the running image itself is
//!     never acted on. When no affected package in the facts could bring
//!     it either (a meta package, or another image of the running series;
//!     not the running image, not an image of another series), the facts
//!     also get [`RUNNING_KERNEL_FIX_NOT_INSTALLED`].
//!
//!   The summary does not count toward
//!   [`crate::MAX_FACT_ADVISORIES`]: a kernel advisory with hundreds of
//!   CVEs, on a host waiting for its reboot, must not refuse the facts
//!   and so block the plans of unrelated packages.
//! - [`crate::Facts::running_kernel_older`] says whether a newer image of
//!   that flavour is installed.
//! - [`crate::Facts::kernel_meta`] lists the installed Debian kernel meta
//!   packages ([`pezate_pkgver::kernel::DEBIAN_META_IMAGES`]) that widening
//!   a source-keyed feed matched because no installed image has a kernel
//!   fix ([`crate::widen`], [`AdvisoryFile::kernel_meta`]): one
//!   [`KernelMetaFact`] each, with the CVEs, their KEV flag and the
//!   highest fixed kernel version. Upgrading one installs the fixed
//!   kernel as a new image package, which pezate never applies itself:
//!   the step is checked by its own rule (`crate::check`: an upgrade
//!   above the meta package's installed version, never compared with the
//!   kernel's fixed version) and the executor always hands it off
//!   (Depth-B, `outside_restore_scope`). It sits beside the running
//!   kernel's summary and does not change it: the summary still says
//!   [`RUNNING_KERNEL_FIX_NOT_INSTALLED`] when it did, since the fix is
//!   not installed and pezate will not install it. A meta package that an
//!   affected package's record names already is left to that record.
//!
//! When the release cannot be read, is refused, has no flavour, or its
//! image is not in the database, the facts get [`RUNNING_KERNEL_UNKNOWN`]
//! and nothing else changes. `/run/reboot-required` is not read: it is a
//! hint written by package scripts, not a fact about the running kernel.
//! Livepatch is not looked at.
//!
//! No step may act on the summary (`crate::check`: a step on the running
//! image is `step_from_running_kernel` when the remedy is a reboot, else
//! `package_not_affected`, unless an advisory names that image itself),
//! and the summary alone is nothing to plan ([`crate::Facts::is_empty`]):
//! the reboot is a person's decision, made apart from any procedure.
//!
//! Debian 13 names its images without an ABI part:
//! `linux-image-6.12.38+deb13-amd64`, release `6.12.38+deb13-amd64`.
//! The planner reads that shape too ([`series_of_release`]); its series
//! is the upstream's first two parts and the flavour, `("6.12", "amd64")`,
//! since each upstream update there is a new image package of the same
//! line, and its versions (`6.12.38-1`, `6.12.41-1`) compare.
//!
//! Known limits:
//!
//! - [`Facts::running_kernel_older`] is the executor's test, which reads
//!   only the `<upstream>-<abi>-<flavour>` shape
//!   ([`pezate_pkgver::kernel`]), so it stays false on a Debian 13 host;
//!   the summary's [`RunningKernelFact::reboot_fixes`] still tells
//!   whether a fixed image is installed.
//! - Only CVEs with an advisory on an image of the running kernel's
//!   series are seen. A CVE whose records name only other series, or
//!   only meta packages, does not appear in the summary.
//! - On Debian, a fix can be released as a new upload of an image of the
//!   same name (the same ABI, `linux-image-6.1.0-28-amd64` at a higher
//!   version). Reinstalling it makes the package database's version look
//!   fixed while the old binary still runs until a reboot, and the
//!   release `uname(2)` gives does not change. Before Debian advisories
//!   are supported, the running kernel's own version (uname's `version`
//!   field, which names the package version on Debian) must be compared
//!   with the dpkg version of its image, and a mismatch treated as not
//!   fixed.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use pezate_pkgver::kernel::{
    image_flavour, image_release, release_ok, release_series, DEBIAN_META_IMAGES, IMAGE_PREFIXES,
};
use pezate_pkgver::Format;
use serde::Serialize;

use crate::{AdvisoryFile, Facts, Header, PlanError};

/// The code in [`Facts::codes`] when the running kernel could not be told.
pub const RUNNING_KERNEL_UNKNOWN: &str = "running_kernel_unknown";
/// The code in [`Facts::codes`] when the running kernel lacks fixes
/// ([`Facts::running_kernel`]), no installed image of its series has
/// them ([`RunningKernelFact::reboot_fixes`] is false), and no affected
/// package in the facts could bring one (a meta package, or an image of
/// the running series other than the running image): nothing in this
/// plan, and no reboot, fixes the running kernel. A kernel meta package
/// of [`Facts::kernel_meta`] does not count: its upgrade is only ever
/// handed to a person to run.
pub const RUNNING_KERNEL_FIX_NOT_INSTALLED: &str = "running_kernel_fix_not_installed";
/// The meaning of [`Facts::running_kernel_older`], the same code as the
/// executor's `status` warning.
pub const RUNNING_KERNEL_OLDER: &str = "running_kernel_older";
/// Most bytes read from the file given with `--osrelease` (tests only):
/// a release and a newline.
pub const MAX_OSRELEASE_FILE: usize = pezate_pkgver::kernel::MAX_RELEASE + 1;

/// The kernel running now, when it lacks the fix of at least one CVE of
/// its series: one summary of fixed shape, whatever the number of CVEs.
/// The CVE ids are not listed, so no step can name them (`unknown_cve`)
/// and their number does not count toward [`crate::MAX_FACT_ADVISORIES`].
/// Every string is a checked machine value: `package` a name built from
/// the checked release and found in the package database, `release`
/// checked by [`pezate_pkgver::kernel::release_ok`] (at most 64 bytes),
/// `installed` the database's version, `highest_fixed` a version from
/// the advisory file, checked when it was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunningKernelFact {
    /// The running image's package name.
    pub package: String,
    /// The running kernel's release.
    pub release: String,
    /// The running image's installed version.
    pub installed: String,
    /// How many CVEs of the series have a highest fixed version above
    /// `installed`. Never 0: there is no summary then.
    pub open: usize,
    /// How many of those are listed in CISA KEV (on any of their records
    /// of the series).
    pub kev: usize,
    /// Whether an installed image of the series is at `highest_fixed` or
    /// later, so a reboot into it fixes every open CVE. pezate does not
    /// propose the reboot (a step on the running image is
    /// `step_from_running_kernel`). False: the fixed kernel must be
    /// installed first, which is a package upgrade planned from its own
    /// record when there is one (such as the meta package's).
    pub reboot_fixes: bool,
    /// The highest fixed version the open CVEs need.
    pub highest_fixed: String,
}

/// The running kernel's release as `uname(2)` gives it, unchecked (see
/// [`parse_osrelease`]). The binary's default source: unlike
/// `/proc/sys/kernel/osrelease`, it needs no file, so `ProcSubset=pid`
/// does not hide it, and `ProtectHostname=yes` leaves the release as it
/// is (only the host and domain names are namespaced).
pub fn uname_release() -> Vec<u8> {
    rustix::system::uname().release().to_bytes().to_vec()
}

/// An installed Debian kernel meta package whose upgrade would install a
/// kernel fix that no installed image has ([`crate::Facts::kernel_meta`]).
/// A step on it can only be a hand-off (Depth-B). Every string is a
/// checked machine value: `package` a name of
/// [`pezate_pkgver::kernel::DEBIAN_META_IMAGES`] installed in the package
/// database, `installed` the database's version, `kernel_fixed` and
/// `cves` from the feed, checked when it was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelMetaFact {
    /// The meta package's name.
    pub package: String,
    /// Its installed version: an upgrade step's `from`, and the version
    /// its `to` must be above.
    pub installed: String,
    /// The highest fixed kernel image version its CVEs need. Of the
    /// kernel's version format, not the meta package's: never compared
    /// with `installed` or a step's `to`.
    pub kernel_fixed: String,
    /// Whether any of its CVEs, listed or omitted, is in CISA KEV.
    pub kev: bool,
    /// Its CVE ids, at most [`crate::MAX_FACT_CVES`]: those in KEV first,
    /// then the others, each group in id order. A step may name only
    /// these (`unknown_cve`). Never empty.
    pub cves: Vec<String>,
    /// How many CVEs were left out of `cves`. Left out when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub cves_omitted: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The series of a release (see the module documentation): the
/// `<upstream>-<abi>-<flavour>` shape of Debian 12 and Ubuntu
/// ([`pezate_pkgver::kernel::release_series`]), or else Debian 13's
/// `<upstream>+deb<digits>-<flavour>` ([`debian_tag_series`]). The two
/// shapes never both match one release: the first has only digits and
/// dots before its first `-`.
pub(crate) fn series_of_release(release: &str) -> Option<(&str, &str)> {
    release_series(release).or_else(|| debian_tag_series(release))
}

/// The series of Debian 13's release shape, `<upstream>+deb<digits>-<flavour>`
/// (`6.12.38+deb13-amd64`, `6.12.38+deb13-cloud-amd64`): `<upstream>`
/// digits and dots with at least two parts, each not empty; the tag
/// `deb` and one or more digits; `<flavour>` not empty. The series is
/// `(<major>.<minor>, flavour)`, `("6.12", "amd64")`. `None` for a
/// release that is not [`release_ok`] or not of that shape, such as a
/// backports tag other than `+deb<digits>`.
///
/// Naming assumptions. Taken as given for the default `amd64` flavour:
/// the image `linux-image-6.12.38+deb13-amd64` has the version
/// `6.12.38-1` and runs as the release `6.12.38+deb13-amd64`, with no ABI
/// part. Unconfirmed: that the other flavours (`cloud-amd64`, `rt-amd64`,
/// `arm64`, ...) follow the same shape, and that the images of one
/// `<major>.<minor>` are one line whose versions compare, whatever the
/// `deb<digits>` tag. Any other tag (a backports one, say) is refused.
fn debian_tag_series(release: &str) -> Option<(&str, &str)> {
    if !release_ok(release) {
        return None;
    }
    let (head, flavour) = release.split_once('-')?;
    let (upstream, tag) = head.split_once('+')?;
    let tag_ok = tag
        .strip_prefix("deb")
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
    let mut parts = upstream.split('.');
    let (major, minor) = (parts.next()?, parts.next()?);
    let parts_ok = [major, minor]
        .into_iter()
        .chain(parts)
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let line = &upstream[..major.len() + 1 + minor.len()];
    (tag_ok && parts_ok && !flavour.is_empty()).then_some((line, flavour))
}

/// The release in the name of a kernel image package: as
/// [`pezate_pkgver::kernel::image_release`], or else `linux-image-` and a
/// Debian 13 release ([`debian_tag_series`]). Debian has no
/// `linux-image-unsigned-` prefix, so that one is not read for the
/// Debian 13 shape.
pub(crate) fn release_of_image(name: &str) -> Option<&str> {
    image_release(name).or_else(|| {
        name.strip_prefix(IMAGE_PREFIXES[0])
            .filter(|r| debian_tag_series(r).is_some())
    })
}

/// The series of a kernel image package's release ([`release_of_image`],
/// [`series_of_release`]).
pub(crate) fn series_of_image(name: &str) -> Option<(&str, &str)> {
    release_of_image(name).and_then(series_of_release)
}

/// The release in `bytes` (from [`uname_release`], or a file in the
/// format of `/proc/sys/kernel/osrelease`): one line with an optional
/// final newline, accepted by [`pezate_pkgver::kernel::release_ok`].
/// `None` otherwise.
pub fn parse_osrelease(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let release = text.strip_suffix('\n').unwrap_or(text);
    release_ok(release).then(|| release.to_string())
}

/// [`crate::gather`], then the running kernel's records and flags from
/// `osrelease`, the release's bytes ([`uname_release`], or the test
/// override file; `None` when it could not be read). See the module
/// documentation.
pub fn gather_with_kernel(
    db: &pezate_pkgdb::Db,
    advisories: &AdvisoryFile,
    allow: &pezate_config::Allow,
    header: Header,
    osrelease: Option<&[u8]>,
) -> Result<Facts, PlanError> {
    let mut facts = crate::gather(db, advisories, allow, header)?;
    add_running_kernel(&mut facts, db, advisories, osrelease)?;
    add_kernel_meta(&mut facts, db, advisories)?;
    Ok(facts)
}

/// The running image: its package name and installed version. A Debian
/// 13 release is looked up under `linux-image-` only
/// ([`release_of_image`]).
fn running_image<'a>(db: &'a pezate_pkgdb::Db, release: &str) -> Option<(String, &'a str)> {
    let prefixes = if release_series(release).is_some() {
        &IMAGE_PREFIXES[..]
    } else {
        &IMAGE_PREFIXES[..1]
    };
    for prefix in prefixes {
        let name = format!("{prefix}{release}");
        match db.installed(&name) {
            Ok(Some(v)) => return Some((name, v)),
            Ok(None) => {}
            // A name dpkg would not accept, or one installed for several
            // architectures at different versions: not told.
            Err(_) => return None,
        }
    }
    None
}

fn add_running_kernel(
    facts: &mut Facts,
    db: &pezate_pkgdb::Db,
    advisories: &AdvisoryFile,
    osrelease: Option<&[u8]>,
) -> Result<(), PlanError> {
    let format = Format::Deb;
    let release = osrelease.and_then(parse_osrelease);
    let found = release.as_deref().and_then(|r| {
        let series = series_of_release(r)?;
        let (name, version) = running_image(db, r)?;
        Some((series, name, version))
    });
    let (Some(release), Some((series, image, running))) = (release.as_deref(), found) else {
        facts.codes.push(RUNNING_KERNEL_UNKNOWN);
        return Ok(());
    };
    // The highest fixed version of each CVE in the running kernel's
    // series, and whether any of its records is in KEV. Only that series:
    // another line of the same flavour (an HWE kernel beside the GA one,
    // both `generic`) has versions that never compare with this one's. The
    // highest within it: a record is never taken as fixed on a guess.
    let mut highest: BTreeMap<&str, (&str, bool)> = BTreeMap::new();
    // The records on the running image made by widening a source-keyed
    // feed count here too ([`AdvisoryFile::kernel_only`]).
    let records = advisories
        .advisories
        .iter()
        .chain(advisories.kernel_only.iter());
    for (i, a) in records.enumerate() {
        if series_of_image(&a.package) != Some(series) {
            continue;
        }
        let e = highest
            .entry(a.cve.as_str())
            .or_insert((a.fixed.as_str(), false));
        let ord = pezate_pkgver::compare(format, &a.fixed, e.0)
            .map_err(|_| PlanError::at_record("bad_version", i))?;
        if ord == Ordering::Greater {
            e.0 = a.fixed.as_str();
        }
        e.1 |= a.kev;
    }
    let mut open = 0;
    let mut kev = 0;
    let mut needed: Option<&str> = None;
    for (fixed, in_kev) in highest.into_values() {
        let ord = pezate_pkgver::compare(format, running, fixed)
            .map_err(|_| PlanError::new("bad_version"))?;
        if ord != Ordering::Less {
            continue;
        }
        open += 1;
        kev += usize::from(in_kev);
        let higher = match needed {
            None => true,
            Some(n) => {
                pezate_pkgver::compare(format, fixed, n)
                    .map_err(|_| PlanError::new("bad_version"))?
                    == Ordering::Greater
            }
        };
        if higher {
            needed = Some(fixed);
        }
    }
    if let Some(highest_fixed) = needed {
        // A reboot fixes them only when an image at the highest fix they
        // need is installed.
        let reboot_fixes = series_images(db, series).iter().any(|v| {
            pezate_pkgver::compare(format, v, highest_fixed).is_ok_and(|o| o != Ordering::Less)
        });
        if !reboot_fixes
            && !facts
                .advisories
                .iter()
                .any(|a| may_bring_fix(&a.package, series, &image))
        {
            facts.codes.push(RUNNING_KERNEL_FIX_NOT_INSTALLED);
        }
        facts.running_kernel = Some(RunningKernelFact {
            package: image,
            release: release.to_string(),
            installed: running.to_string(),
            open,
            kev,
            reboot_fixes,
            highest_fixed: highest_fixed.to_string(),
        });
    }
    facts.running_kernel_older = newer_installed(db, series.1, running);
    facts.running_kernel_release = Some(release.to_string());
    Ok(())
}

/// The [`KernelMetaFact`]s of `advisories.kernel_meta`: by package, only
/// names of [`DEBIAN_META_IMAGES`] installed in `db` and not already an
/// affected package. The meta package's version is read, never compared
/// with a record's fixed version; the fixed versions are compared with
/// each other only, to keep the highest.
fn add_kernel_meta(
    facts: &mut Facts,
    db: &pezate_pkgdb::Db,
    advisories: &AdvisoryFile,
) -> Result<(), PlanError> {
    let format = Format::Deb;
    // The meta records come after the others in the advisory checks'
    // index ([`AdvisoryFile::check_records`]).
    let base = advisories.advisories.len() + advisories.kernel_only.len();
    // Per meta package: the highest fixed version and its (CVE, KEV).
    type Group<'a> = (&'a str, Vec<(&'a str, bool)>);
    let mut groups: BTreeMap<&str, Group<'_>> = BTreeMap::new();
    for (i, a) in advisories.kernel_meta.iter().enumerate() {
        if !DEBIAN_META_IMAGES.contains(&a.package.as_str())
            || facts.advisories.iter().any(|f| f.package == a.package)
        {
            continue;
        }
        let g = groups
            .entry(a.package.as_str())
            .or_insert((a.fixed.as_str(), Vec::new()));
        let ord = pezate_pkgver::compare(format, &a.fixed, g.0)
            .map_err(|_| PlanError::at_record("bad_version", base + i))?;
        if ord == Ordering::Greater {
            g.0 = a.fixed.as_str();
        }
        match g.1.iter_mut().find(|c| c.0 == a.cve) {
            Some(c) => c.1 |= a.kev,
            None => g.1.push((a.cve.as_str(), a.kev)),
        }
    }
    for (package, (fixed, mut cves)) in groups {
        let Ok(Some(installed)) = db.installed(package) else {
            continue;
        };
        cves.sort_by(|x, y| (!x.1, x.0).cmp(&(!y.1, y.0)));
        facts.kernel_meta.push(KernelMetaFact {
            package: package.to_string(),
            installed: installed.to_string(),
            kernel_fixed: fixed.to_string(),
            kev: cves.iter().any(|c| c.1),
            cves: cves
                .iter()
                .take(crate::MAX_FACT_CVES)
                .map(|c| c.0.to_string())
                .collect(),
            cves_omitted: cves.len().saturating_sub(crate::MAX_FACT_CVES),
        });
    }
    Ok(())
}

/// Whether an affected package named `name` may bring a fixed kernel of
/// the running `series`, so that [`RUNNING_KERNEL_FIX_NOT_INSTALLED`] is
/// not said: a meta package (a `linux-image-` name that is not an image
/// of a release, [`release_of_image`], such as `linux-image-generic`), or an
/// image package of the same series other than the running image itself.
/// An image of another series (another flavour, or an HWE line beside
/// the GA one) brings no fix of this one, and upgrading the running image
/// replaces only the files of a kernel that keeps running. Which flavour
/// a meta package depends on is not in its name in a form read here
/// (`linux-image-generic-hwe-24.04`), so any meta package counts.
fn may_bring_fix(name: &str, series: (&str, &str), running_image: &str) -> bool {
    if name == running_image {
        return false;
    }
    match series_of_image(name) {
        Some(s) => s == series,
        None => {
            IMAGE_PREFIXES.iter().any(|p| name.starts_with(p)) && release_of_image(name).is_none()
        }
    }
}

/// The versions of the installed images of `series`
/// ([`series_of_image`]). A name installed for
/// several architectures at different versions is left out: its version
/// would be a guess.
fn series_images(db: &pezate_pkgdb::Db, series: (&str, &str)) -> Vec<String> {
    db.by_name()
        .installed
        .into_iter()
        .filter(|(n, _)| series_of_image(n) == Some(series))
        .map(|(_, v)| v)
        .collect()
}

/// Whether an image of `flavour` newer than `running` is installed.
/// Entries whose version does not compare are passed over.
///
/// By flavour, not by series, on purpose: it is the same test as the
/// executor's `running_kernel_older` warning, which says only that a
/// newer kernel is installed. A host running a GA kernel with an HWE one
/// of the same flavour installed (`5.15.0-126-generic` beside
/// `6.8.0-49-generic`) is "older" for as long as it runs the GA line,
/// even when [`RunningKernelFact::reboot_fixes`], which looks at the
/// running series only, is false or there is no summary at all.
fn newer_installed(db: &pezate_pkgdb::Db, flavour: &str, running: &str) -> bool {
    db.entries().any(|(name, _, version)| {
        image_flavour(name) == Some(flavour)
            && pezate_pkgver::compare(Format::Deb, running, version) == Ok(Ordering::Less)
    })
}
