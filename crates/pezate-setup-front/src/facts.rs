// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The facts `pezate-setup-facts/1` as the front receives them from the
//! launcher, checked again (the front does not trust the inspector), and
//! their lines on the consent screen.
//!
//! The inspector's output is one line ended by one `\n`. [`strip`] takes
//! off exactly that one `\n` and nothing else; the remaining bytes are
//! what the consent screen shows on `v` and what is sent to the AI part,
//! unchanged.

use std::collections::BTreeSet;

use pezate_setup_inspect::check as rule;
use pezate_setup_inspect::{
    DPKG_STATUS_UNREAD, LISTENING_MAX, PACKAGES_BYTES_MAX, PACKAGES_MAX, SNAPPER_MAX, SOURCES,
    UNITS_BYTES_MAX, UNITS_MAX,
};
use serde::Deserialize;

use crate::texts::FACT_LABELS;

/// The `schema` of the facts.
pub const SCHEMA: &str = "pezate-setup-facts/1";

/// The word that must not appear in the facts in any ASCII case: the
/// common part of both markers around the data block that the AI part
/// sends to the model. The AI part refuses facts that hold it
/// (`pezate_setup_ai::pipe::MARKER_WORD`, which a test holds equal); the
/// front refuses them too, before the consent screen and the key, so
/// that facts the AI part would refuse are not offered for sending.
pub const MARKER_WORD: &str = "PEZATE-UNTRUSTED-DATA";

/// Whether `body` holds [`MARKER_WORD`] in any ASCII case.
pub fn holds_marker(body: &[u8]) -> bool {
    let word = MARKER_WORD.as_bytes();
    body.windows(word.len())
        .any(|w| w.eq_ignore_ascii_case(word))
}

/// The facts without their one trailing `\n`, or `None` when they do not
/// end with exactly one.
pub fn strip(raw: &[u8]) -> Option<&[u8]> {
    let body = raw.strip_suffix(b"\n")?;
    if body.is_empty() || body.ends_with(b"\n") {
        return None;
    }
    Some(body)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Os {
    id: Option<String>,
    version_id: Option<String>,
    version_codename: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageManager {
    apt: bool,
    dnf: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootFs {
    #[serde(rename = "type")]
    kind: Option<String>,
    subvolume: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fstab {
    root_entry: bool,
    root_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tools {
    btrfs: bool,
    needrestart: bool,
    packagekitd: bool,
    polkitd: bool,
    snapper: bool,
    ssh_keygen: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dropped {
    os: u64,
    packages: u64,
    units: u64,
    listening: u64,
    snapper_configs: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    units: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverLimit {
    packages: u64,
    units: u64,
    listening: u64,
    snapper_configs: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnreadEntries {
    units: u64,
    snapper_configs: u64,
}

/// The whole document. Every key is required, unknown keys are refused,
/// and a repeated key is refused by the derived reader.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    schema: String,
    os: Os,
    package_manager: PackageManager,
    packages: Vec<(String, String)>,
    units: Vec<String>,
    listening: Vec<(String, u16)>,
    snapper_configs: Vec<String>,
    root_fs: RootFs,
    fstab: Fstab,
    swap: Option<String>,
    tools: Tools,
    dropped: Dropped,
    refused: Refused,
    over_limit: OverLimit,
    unread_entries: UnreadEntries,
    unread: Vec<String>,
}

/// Checked facts: the lines of the consent screen and the inventory the
/// merge checks names against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// One line per key of the data, in [`FACT_LABELS`] order:
    /// `(key, label, value)`.
    pub lines: Vec<(&'static str, &'static str, String)>,
    /// What the merge checks the AI's names against. The health-check
    /// profiles are not among the facts, so that set stays empty and no
    /// profile can be proposed.
    pub inventory: pezate_setup_proposal::Inventory,
    /// The facts the protection level's choices are built from
    /// (`pezate_config::level_offer`): `root_fs.type` is `btrfs`, and
    /// `tools.snapper` (`/usr/bin/snapper` exists). Never sent apart from
    /// the facts themselves; the root writer reads its own.
    pub level: pezate_config::level_offer::LevelFacts,
}

fn word(v: &Option<String>) -> String {
    v.as_deref()
        .map_or_else(|| "(none)".to_string(), pezate_render::ident)
}

/// The words a file system type may be (`pezate_setup_inspect`'s
/// closed list, or `other`).
fn fs_word(v: &Option<String>) -> bool {
    v.as_deref()
        .is_none_or(|w| w == "other" || pezate_setup_inspect::parse::FS_TYPES.contains(&w))
}

/// The second check of every value (table B'), with the inspector's own
/// rules and limits. Any value that fails refuses the whole facts:
/// nothing is dropped here, so the bytes shown stay the bytes sent.
fn values_ok(d: &Doc) -> bool {
    let os = [&d.os.id, &d.os.version_id, &d.os.version_codename]
        .iter()
        .all(|v| v.as_deref().is_none_or(rule::os_value));
    let package_bytes: usize = d.packages.iter().map(|(n, v)| n.len() + v.len()).sum();
    let packages = d.packages.len() <= PACKAGES_MAX
        && package_bytes <= PACKAGES_BYTES_MAX
        && d.packages
            .iter()
            .all(|(n, v)| rule::package_name(n) && rule::package_version(v));
    let unit_bytes: usize = d.units.iter().map(String::len).sum();
    let units = d.units.len() <= UNITS_MAX
        && unit_bytes <= UNITS_BYTES_MAX
        && d.units.iter().all(|u| rule::unit_name(u));
    let listening = d.listening.len() <= LISTENING_MAX
        && d.listening
            .iter()
            .all(|(p, port)| *port != 0 && matches!(p.as_str(), "tcp" | "udp"));
    let snapper = d.snapper_configs.len() <= SNAPPER_MAX
        && d.snapper_configs.iter().all(|c| rule::snapper_config(c));
    let root_fs = fs_word(&d.root_fs.kind)
        && d.root_fs
            .subvolume
            .as_deref()
            .is_none_or(|w| matches!(w, "top_level" | "subvolume" | "not_btrfs"));
    let fstab = fs_word(&d.fstab.root_type);
    let swap = d
        .swap
        .as_deref()
        .is_none_or(|w| matches!(w, "none" | "partition" | "file" | "mixed" | "other"));
    let unread = d
        .unread
        .iter()
        .all(|w| SOURCES.contains(&w.as_str()) || DPKG_STATUS_UNREAD.contains(&w.as_str()));
    os && packages && units && listening && snapper && root_fs && fstab && swap && unread
}

fn yes(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// Check the stripped facts and build their screen lines and inventory.
/// `None` when any byte is outside printable ASCII or is a backslash
/// (the inspector's own rule for its output: nothing needs escaping),
/// when they hold [`MARKER_WORD`] in any ASCII case, when the JSON is not
/// exactly the `pezate-setup-facts/1` shape, or a value fails its rule
/// (`values_ok`). Every value shown goes through `pezate_render::ident`.
pub fn check(body: &[u8]) -> Option<Facts> {
    if !body
        .iter()
        .all(|b| (0x20..=0x7e).contains(b) && *b != b'\\')
    {
        return None;
    }
    if holds_marker(body) {
        return None;
    }
    let d: Doc = serde_json::from_slice(body).ok()?;
    if d.schema != SCHEMA || !values_ok(&d) {
        return None;
    }
    let mut inv = pezate_setup_proposal::Inventory::default();
    for (n, _) in &d.packages {
        inv.packages.insert(n.clone());
    }
    inv.units = d.units.iter().cloned().collect();
    for (_, port) in &d.listening {
        inv.ports.insert(*port);
    }
    inv.snapper_configs = d.snapper_configs.iter().cloned().collect::<BTreeSet<_>>();

    let list = |v: &[String]| {
        if v.is_empty() {
            "(none)".to_string()
        } else {
            pezate_render::ident(&v.join(", "))
        }
    };
    let values: Vec<String> = vec![
        pezate_render::ident(&d.schema),
        format!(
            "id={} version_id={} version_codename={}",
            word(&d.os.id),
            word(&d.os.version_id),
            word(&d.os.version_codename)
        ),
        format!(
            "apt={} dnf={}",
            yes(d.package_manager.apt),
            yes(d.package_manager.dnf)
        ),
        format!("{} entries", d.packages.len()),
        format!("{} names", d.units.len()),
        format!("{} entries", d.listening.len()),
        format!(
            "{} names: {}",
            d.snapper_configs.len(),
            list(&d.snapper_configs)
        ),
        format!(
            "type={} subvolume={}",
            word(&d.root_fs.kind),
            word(&d.root_fs.subvolume)
        ),
        format!(
            "root_entry={} root_type={}",
            yes(d.fstab.root_entry),
            word(&d.fstab.root_type)
        ),
        word(&d.swap),
        format!(
            "btrfs={} needrestart={} packagekitd={} polkitd={} snapper={} ssh_keygen={}",
            yes(d.tools.btrfs),
            yes(d.tools.needrestart),
            yes(d.tools.packagekitd),
            yes(d.tools.polkitd),
            yes(d.tools.snapper),
            yes(d.tools.ssh_keygen)
        ),
        format!(
            "os={} packages={} units={} listening={} snapper_configs={}",
            d.dropped.os,
            d.dropped.packages,
            d.dropped.units,
            d.dropped.listening,
            d.dropped.snapper_configs
        ),
        format!("units={}", d.refused.units),
        format!(
            "packages={} units={} listening={} snapper_configs={}",
            d.over_limit.packages,
            d.over_limit.units,
            d.over_limit.listening,
            d.over_limit.snapper_configs
        ),
        format!(
            "units={} snapper_configs={}",
            d.unread_entries.units, d.unread_entries.snapper_configs
        ),
        list(&d.unread),
    ];
    // One value per label: a key added to the data without a label (or
    // the reverse) cannot pass.
    if values.len() != FACT_LABELS.len() {
        return None;
    }
    let lines = FACT_LABELS
        .iter()
        .zip(values)
        .map(|((k, l), v)| (*k, *l, v))
        .collect();
    let level = pezate_config::level_offer::LevelFacts {
        root_is_btrfs: d.root_fs.kind.as_deref() == Some("btrfs"),
        snapper_installed: d.tools.snapper,
    };
    Some(Facts {
        lines,
        inventory: inv,
        level,
    })
}
