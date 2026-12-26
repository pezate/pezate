// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Widening the records of a source-keyed feed to installed binaries.
//!
//! A source-keyed feed ([`pezate_plan_model::feed::SOURCE_KEYED`], the
//! Debian security tracker) says "CVE x is fixed in source package s at
//! version v". The planner matches installed binary packages, so each
//! such record is widened here to the binaries the host has from that
//! source, and only those. A binary-keyed feed (the Ubuntu notices) is
//! never put through this: its records name binaries already.
//!
//! Which source an installed binary comes from is read from the dpkg
//! status database alone ([`pezate_pkgdb::Db::sources`]: its `Source`
//! field, `name` or `name (version)`, Debian Policy 5.6.1, or the binary
//! name and version when the field is absent). The archive's package
//! lists are never read for it: they say what could be installed, not
//! what is. The rules:
//!
//! - **The source must match.** A binary is widened to only when its
//!   status entry names the record's source. A binary that merely has
//!   the source's name, but another `Source`, is never matched; neither
//!   is a record ever matched by a binary name directly.
//! - **An unknown source is never guessed.** An entry whose `Source`
//!   field could not be read ([`SourceState::Unknown`]) is never widened
//!   to, and is counted ([`WidenCounts::unknown_source`]).
//! - **Source versions are compared.** The fixed version is a source
//!   version. When the binary's version is its source's version, or that
//!   version followed by a binary-only rebuild suffix `+b<digits>` (the
//!   binNMU convention of the Debian Developer's Reference), the record
//!   goes to the binary as it is and [`crate::gather`] compares the
//!   binary's version, as for any record. A binary may also have a
//!   version of its own (Debian Policy 5.6.1): dpkg's status then names
//!   the source's version in the field, `Source: name (version)`, and the
//!   binary's (`1:2.38.1-5` from `util-linux (2.38.1-5)`, say) is never
//!   compared with the fixed version. That source version is compared
//!   instead, here: at the fixed version or later the binary is fixed
//!   and gets no record; below it, the record goes to
//!   [`crate::AdvisoryFile::source_versioned`], whose binaries are
//!   affected without any comparison of their own version
//!   ([`crate::AdvisoryFact::fixed_is_source`]). No binary version is
//!   ever made from a source version. When the binary's version is its
//!   source's with an epoch added, `<epoch>:<source version>` or that and
//!   `+b<digits>` (Debian Policy 5.6.12; [`epoch_shape`]), the record goes
//!   to [`Goes::SourceEpoch`] instead: an upgrade step on it keeps that
//!   epoch and the rest is compared with the fixed version
//!   ([`crate::FixedIsSource::Epoch`]). For any other version of its own,
//!   an upgrade step is checked to be above its installed version only,
//!   and the procedure says its fixed version was not verified
//!   ([`crate::FixedIsSource::Own`]; `crate::check`).
//! - **One record per CVE and binary name.** A binary installed for
//!   several architectures (Multi-Arch) is one name: it is widened to
//!   once, only when every architecture's entry names the same source,
//!   else it is counted ([`WidenCounts::arch_mismatch`]), and only when
//!   either every entry's version is its source's (or a `+b<digits>` of
//!   it) or every entry names the same source version of its own, else it
//!   is counted ([`WidenCounts::version_mismatch`]); none is matched
//!   then. Whether its architectures are at one version is then
//!   [`crate::gather`]'s existing rule (`ambiguous_arch`).
//! - **The kernel is apart.** The sources of [`KERNEL_SOURCES`] are never
//!   widened as above. Their records go only to the installed kernel
//!   image packages (`linux-image-<release>`) whose release is of the
//!   shape `<upstream>-<abi>-<flavour>` (Debian 12,
//!   `linux-image-6.1.0-28-amd64`) or `<upstream>+deb<digits>-<flavour>`
//!   (Debian 13, `linux-image-6.12.38+deb13-amd64`, which has no ABI
//!   part; [`crate::kernel::series_of_release`]), compared by the image's
//!   own version; their other binaries (headers, tools) are not matched.
//!   An image of any other release shape, an unsigned image
//!   (`linux-image-unsigned-<release>`, `linux-image-<release>-unsigned`)
//!   and a debug image (`-dbg`) are not matched and are counted
//!   ([`WidenCounts::kernel_unmatched`]). The records on the running
//!   kernel's image go to [`crate::AdvisoryFile::kernel_only`]: they feed
//!   the running kernel's summary and are never an affected package, so a
//!   step on the running image is refused as it is today.
//! - **The kernel meta package, as a hand-off.** A Debian kernel fix
//!   released under a new ABI is a new image package, which no installed
//!   image's record can bring. When the installed matched images are all
//!   below a kernel record's fixed version (compared by each image's own
//!   version, as above), the record also goes to each installed kernel
//!   meta package of the closed table
//!   [`pezate_pkgver::kernel::DEBIAN_META_IMAGES`], in
//!   [`crate::AdvisoryFile::kernel_meta`]. The meta package's own version
//!   is never compared with the fixed version: its format is not the
//!   kernel's. A meta package is taken only when dpkg's status has it
//!   installed and names a source of [`KERNEL_SOURCES`] for it. When no
//!   image's version can be read, nothing is made; when no meta package is
//!   installed, the record is counted
//!   ([`WidenCounts::kernel_meta_missing`]). Its step is always a
//!   hand-off (Depth-B): [`crate::kernel`] makes it a fact of its own,
//!   never an affected package, and the executor hands off any step on a
//!   kernel package. Ubuntu's notices are binary-keyed and never come
//!   here.
//! - **Caps.** A source widened to more than [`MAX_WIDEN_BINARIES`]
//!   installed binaries is not widened at all, and counted
//!   ([`WidenCounts::over_cap_sources`]): one large source can then take
//!   at most a quarter of [`crate::MAX_FACT_ADVISORIES`], so it cannot by
//!   itself make the facts refuse (`too_many_affected`) and hide the
//!   plans of unrelated packages. [`MAX_WIDENED`] bounds the records made
//!   in all (`too_many_widened`), which no real feed comes near. The
//!   result then goes through the same checks as an advisory file
//!   ([`crate::AdvisoryFile::check_records`]) and through
//!   [`crate::gather`]'s caps.
//!
//! Written from Debian Policy 5.6.1 (Source), 5.6.12 (Version), 7.8
//! (Built-Using) and the Debian Developer's Reference (binary-only NMU
//! versions) and pezate's own design only; no dpkg, apt or tracker client
//! source was read.

use std::collections::{BTreeMap, BTreeSet};

use pezate_pkgdb::{Db, SourceState};
use pezate_pkgver::kernel::DEBIAN_META_IMAGES;
use pezate_pkgver::Format;
use serde::Serialize;

/// The source packages that build Linux kernel images: the kernel itself
/// and the sources that carry its signed images. Their records go only to
/// kernel image packages (see the module documentation). The names of the
/// signed sources follow Debian's archive (`linux-signed-<arch>`); the
/// set is to be confirmed on Debian 12 and 13 hosts.
pub const KERNEL_SOURCES: &[&str] = &[
    "linux",
    "linux-signed-amd64",
    "linux-signed-arm64",
    "linux-signed-i386",
];

/// Most installed binaries one source may be widened to. A quarter of
/// [`crate::MAX_FACT_ADVISORIES`], so that one source cannot fill the
/// facts by itself.
pub const MAX_WIDEN_BINARIES: usize = 64;
const _: () = assert!(MAX_WIDEN_BINARIES * 4 == crate::MAX_FACT_ADVISORIES);

/// Most `(CVE, binary)` records widening may make in one run; over it the
/// feeds are refused (`too_many_widened`). Five times the most records a
/// feed may hold: far above any real host, and a bound on memory.
pub const MAX_WIDENED: usize = 5 * pezate_plan_model::feed::MAX_FEED_RECORDS;

/// What widening counted. Numbers only: no package or CVE names. The
/// counts of installed binaries are of names (an entry per architecture
/// counts once).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidenCounts {
    /// Source-keyed records for the host's release.
    pub records: usize,
    /// Of those, records whose source has no installed binary matched (or
    /// no kernel image, for a kernel source): nothing to compare.
    pub records_not_installed: usize,
    /// Installed binaries whose `Source` could not be read: never widened
    /// to.
    pub unknown_source: usize,
    /// Installed binaries whose architectures disagree on how their
    /// version relates to their source's: some at the source's version
    /// (or a `+b<digits>` rebuild of it) and some at a version of their
    /// own, or at versions of their own from different source versions.
    /// Not matched. A binary with a version of its own is not counted:
    /// its source's version is compared.
    pub version_mismatch: usize,
    /// Installed binaries whose architectures name different sources:
    /// not matched.
    pub arch_mismatch: usize,
    /// Sources not widened because they have more than
    /// [`MAX_WIDEN_BINARIES`] installed binaries.
    pub over_cap_sources: usize,
    /// The installed binaries of those sources.
    pub over_cap_binaries: usize,
    /// Kernel image packages not matched: a release of neither known
    /// shape, an unsigned or a debug image.
    pub kernel_unmatched: usize,
    /// Kernel records whose fix no installed image has, on a host with no
    /// kernel meta package of [`DEBIAN_META_IMAGES`] installed: no hand-off
    /// upgrade could be made for them. Not an unchecked package
    /// ([`WidenCounts::unchecked`]): the images were compared.
    #[serde(default)]
    pub kernel_meta_missing: usize,
}

impl WidenCounts {
    /// How many installed binaries could not be checked against the
    /// source-keyed feeds. Not 0 means "no affected package" is not a
    /// complete answer.
    pub fn unchecked(&self) -> usize {
        [
            self.unknown_source,
            self.version_mismatch,
            self.arch_mismatch,
            self.over_cap_binaries,
            self.kernel_unmatched,
        ]
        .iter()
        .fold(0usize, |n, c| n.saturating_add(*c))
    }
}

/// An installed binary a source's records go to.
#[derive(Debug, Clone, Copy)]
struct Binary<'a> {
    name: &'a str,
    /// The source version named in its status entry when the binary's
    /// own version is not that version nor a `+b<digits>` rebuild of it:
    /// that version is compared with a record's fixed version. `None`:
    /// the record goes to it as it is.
    own: Option<&'a str>,
    /// With `own`: the binary's version is that source version with an
    /// epoch added ([`epoch_shape`]).
    epoch: bool,
}

/// Where a widened record goes ([`Index::targets`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Goes {
    /// [`crate::AdvisoryFile::advisories`]: compared with the binary's
    /// own version by [`crate::gather`].
    Advisory,
    /// [`crate::AdvisoryFile::kernel_only`]: the running kernel's image.
    KernelOnly,
    /// [`crate::AdvisoryFile::source_versioned`]: a binary with a version
    /// of its own whose source version is below the fixed one.
    SourceVersioned,
    /// As [`Goes::SourceVersioned`], for a binary whose version is its
    /// source's with an epoch added ([`epoch_shape`]); its name also goes
    /// to [`crate::AdvisoryFile::source_epoch`].
    SourceEpoch,
}

/// The installed binaries by source, as widening reads them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Index<'a> {
    by_source: BTreeMap<&'a str, Vec<Binary<'a>>>,
    kernel: Vec<&'a str>,
    /// The installed version of each of `kernel`, `None` when it cannot
    /// be read as one version (installed for several architectures at
    /// different versions).
    kernel_versions: Vec<Option<&'a str>>,
    /// The installed kernel meta packages of [`DEBIAN_META_IMAGES`].
    meta: Vec<&'a str>,
    /// The counts of the database alone (the `unknown_source`,
    /// `version_mismatch`, `arch_mismatch` and `kernel_unmatched` counts).
    pub(crate) counts: WidenCounts,
}

/// Whether `binary` is `source`'s `version`, or that version and a
/// binary-only rebuild suffix `+b<digits>`.
fn same_build(binary: &str, source: &str) -> bool {
    binary == source
        || binary
            .strip_prefix(source)
            .and_then(|r| r.strip_prefix("+b"))
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))
}

/// Whether `binary` is `<epoch>:<source>` or `<epoch>:<source>+b<digits>`
/// ([`same_build`] after the epoch), the epoch being one or more digits
/// (Debian Policy 5.6.12: the epoch is the part before the first colon):
/// a binary that follows its source's version with only an epoch added.
pub(crate) fn epoch_shape(binary: &str, source: &str) -> bool {
    binary.split_once(':').is_some_and(|(epoch, rest)| {
        !epoch.is_empty() && epoch.bytes().all(|c| c.is_ascii_digit()) && same_build(rest, source)
    })
}

/// `version` without a trailing binary-only rebuild suffix `+b<digits>`
/// (the suffix [`same_build`] accepts), else `version` itself.
pub(crate) fn without_binnmu(version: &str) -> &str {
    match version.rsplit_once("+b") {
        Some((base, d)) if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => base,
        _ => version,
    }
}

/// Whether `name` is a kernel image package of a release (not a meta
/// package such as `linux-image-amd64`): `linux-image-` then a digit, or
/// `linux-image-unsigned-`.
fn is_release_image(name: &str) -> bool {
    name.starts_with("linux-image-unsigned-")
        || name
            .strip_prefix("linux-image-")
            .is_some_and(|r| r.bytes().next().is_some_and(|b| b.is_ascii_digit()))
}

/// Whether a kernel image named `name` is matched: a signed, non-debug
/// image whose release is `<upstream>-<abi>-<flavour>` or Debian 13's
/// `<upstream>+deb<digits>-<flavour>` ([`crate::kernel::series_of_image`]).
fn image_matched(name: &str) -> bool {
    !name.starts_with("linux-image-unsigned-")
        && !name.ends_with("-unsigned")
        && !name.ends_with("-dbg")
        && crate::kernel::series_of_image(name).is_some()
}

impl<'a> Index<'a> {
    /// Read the installed binaries of `db` by source.
    pub(crate) fn of(db: &'a Db) -> Self {
        let mut out = Index::default();
        let mut groups: BTreeMap<&'a str, Vec<(&'a str, SourceState<'a>)>> = BTreeMap::new();
        for (name, arch, state) in db.sources() {
            groups.entry(name).or_default().push((arch, state));
        }
        'names: for (name, entries) in groups {
            let mut source: Option<&str> = None;
            for (_, state) in &entries {
                match state {
                    SourceState::Unknown => {
                        out.counts.unknown_source += 1;
                        continue 'names;
                    }
                    SourceState::Known(s) => match source {
                        None => source = Some(s.name),
                        Some(n) if n == s.name => {}
                        Some(_) => {
                            out.counts.arch_mismatch += 1;
                            continue 'names;
                        }
                    },
                }
            }
            let Some(source) = source else {
                continue;
            };
            if KERNEL_SOURCES.contains(&source) {
                // Compared by the image's own version: a signed image's
                // source version is the signing source's, not the
                // kernel's.
                if is_release_image(name) {
                    if image_matched(name) {
                        out.kernel.push(name);
                        out.kernel_versions.push(db.installed(name).ok().flatten());
                    } else {
                        out.counts.kernel_unmatched += 1;
                    }
                } else if DEBIAN_META_IMAGES.contains(&name) {
                    out.meta.push(name);
                }
                continue;
            }
            // Per architecture: `None` when the binary's version is its
            // source's (or a rebuild of it), else the source version and
            // whether the binary's is that with an epoch added.
            let mut own: Option<Option<(&str, bool)>> = None;
            for (arch, state) in &entries {
                let (SourceState::Known(s), Some(v)) = (state, db.installed_arch(name, arch))
                else {
                    out.counts.version_mismatch += 1;
                    continue 'names;
                };
                let this =
                    (!same_build(v, s.version)).then(|| (s.version, epoch_shape(v, s.version)));
                // The same source version on every architecture; the
                // epoch shape only when every entry has it.
                match own {
                    None => own = Some(this),
                    Some(o) if o.map(|o| o.0) == this.map(|t| t.0) => {
                        own = Some(o.zip(this).map(|(o, t)| (o.0, o.1 && t.1)));
                    }
                    Some(_) => {
                        out.counts.version_mismatch += 1;
                        continue 'names;
                    }
                }
            }
            let own = own.flatten();
            out.by_source.entry(source).or_default().push(Binary {
                name,
                own: own.map(|o| o.0),
                epoch: own.is_some_and(|o| o.1),
            });
        }
        out
    }

    /// The binaries a record of `source` fixed in `fixed` is widened to,
    /// each with where its record goes ([`Goes`]): the running kernel's
    /// image (or, when `running` is unknown, any kernel image) to the
    /// running kernel's summary only; a binary with a version of its own
    /// only when its source version is below `fixed`, to
    /// [`crate::AdvisoryFile::source_versioned`]. Counts the record in
    /// `counts`; `over` holds the sources already counted as over
    /// [`MAX_WIDEN_BINARIES`]. `Err` when a version does not compare.
    pub(crate) fn targets(
        &self,
        source: &'a str,
        fixed: &str,
        running: Option<&str>,
        counts: &mut WidenCounts,
        over: &mut BTreeSet<&'a str>,
    ) -> Result<Vec<(&'a str, Goes)>, ()> {
        counts.records += 1;
        let kernel = KERNEL_SOURCES.contains(&source);
        let len = if kernel {
            self.kernel.len()
        } else {
            self.by_source.get(source).map_or(0, Vec::len)
        };
        if len == 0 {
            counts.records_not_installed += 1;
            return Ok(Vec::new());
        }
        if len > MAX_WIDEN_BINARIES {
            if over.insert(source) {
                counts.over_cap_sources += 1;
                counts.over_cap_binaries += len;
            }
            return Ok(Vec::new());
        }
        if kernel {
            return Ok(self
                .kernel
                .iter()
                .map(|b| {
                    let summary_only =
                        running.is_none_or(|r| crate::kernel::release_of_image(b) == Some(r));
                    let goes = if summary_only {
                        Goes::KernelOnly
                    } else {
                        Goes::Advisory
                    };
                    (*b, goes)
                })
                .collect());
        }
        let mut out = Vec::new();
        for b in self.by_source.get(source).map_or(&[][..], Vec::as_slice) {
            let Some(own) = b.own else {
                out.push((b.name, Goes::Advisory));
                continue;
            };
            let ord = pezate_pkgver::compare(Format::Deb, own, fixed).map_err(|_| ())?;
            if ord == std::cmp::Ordering::Less {
                let goes = if b.epoch {
                    Goes::SourceEpoch
                } else {
                    Goes::SourceVersioned
                };
                out.push((b.name, goes));
            }
        }
        Ok(out)
    }

    /// The kernel meta packages a record of `source` fixed in `fixed`
    /// goes to: the installed ones of [`DEBIAN_META_IMAGES`], only when
    /// `source` is a kernel source, at least one image is matched, every
    /// matched image's version can be read and none is at `fixed` or
    /// later. Only image versions are compared with `fixed`, never a meta
    /// package's. Counts [`WidenCounts::kernel_meta_missing`] when such a
    /// record finds no meta package installed. `Err` when a version does
    /// not compare.
    pub(crate) fn kernel_meta(
        &self,
        source: &str,
        fixed: &str,
        counts: &mut WidenCounts,
    ) -> Result<&[&'a str], ()> {
        if !KERNEL_SOURCES.contains(&source) || self.kernel_versions.is_empty() {
            return Ok(&[]);
        }
        for version in &self.kernel_versions {
            // A version that cannot be told might be fixed: no step.
            let Some(version) = version else {
                return Ok(&[]);
            };
            let ord = pezate_pkgver::compare(Format::Deb, version, fixed).map_err(|_| ())?;
            if ord != std::cmp::Ordering::Less {
                return Ok(&[]);
            }
        }
        if self.meta.is_empty() {
            counts.kernel_meta_missing += 1;
        }
        Ok(&self.meta)
    }
}

#[cfg(test)]
#[path = "widen_tests.rs"]
mod tests;
