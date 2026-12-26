// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The merge of chosen changes into the current configuration.
//!
//! The merge works on the parsed configuration, never on the AI's text:
//! each change is checked again with the reader's rules, the names it
//! adds are checked against what the machine found on the host
//! ([`Inventory`]), the changes are applied to a copy, and the copy is
//! written by the machine writer and read back with
//! `pezate_config::parse_for`, the same validation, with the same codes,
//! as a hand-written file. The first problem refuses the whole merge:
//! the caller gets an error and no configuration, so nothing is applied
//! in part.
//!
//! A change that is already in effect (adding a value that is there,
//! removing one that is not, setting the current value) does nothing and
//! is not listed in [`Merged::applied`], so applying the same changes to
//! the result changes nothing.

use std::collections::BTreeSet;

use pezate_config::{Config, HealthcheckProfile, RollbackMode, SecondSigner};
use pezate_pkgver::Format;

use crate::read::{check_across, recheck};
use crate::table::{Field, Mark};
use crate::{codes, write_toml, Change, Error, Op, Value};

/// What the machine found on the host, against which the names a change
/// adds are checked. Filled by the caller from the inspected facts; the
/// AI never fills it.
// Open question: the shape of the facts (`pezate-setup-facts/1`) is not
// fixed yet; this holds only what table A needs and is to be filled from
// them once they are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inventory {
    /// Installed packages, for `allow.packages`.
    pub packages: BTreeSet<String>,
    /// Units found on the host, for `allow.units` and
    /// `healthcheck.ignore_units`.
    pub units: BTreeSet<String>,
    /// Listening ports, for `healthcheck.ignore_ports`.
    pub ports: BTreeSet<u16>,
    /// Snapper configurations, for `snapshot.config`.
    pub snapper_configs: BTreeSet<String>,
    /// Health-check profiles defined on the host, for
    /// `healthcheck.profiles` and `healthcheck.net_profiles`: the
    /// `<name>` of each `<name>.toml` found in
    /// `/etc/pezate/healthcheck.d` (`pezate_healthcheck::PROFILE_DIR`).
    pub healthcheck_profiles: BTreeSet<String>,
}

/// One change that made a difference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// Its position in the changes given to [`apply`].
    pub index: usize,
    /// The field changed.
    pub field: Field,
    /// What was done.
    pub op: Op,
    /// The value added, removed or set.
    pub value: Value,
    /// The mark, decided by the machine from the value before and after
    /// (never from the AI's words). A marked change is not chosen by
    /// default and is confirmed on its own.
    pub mark: Option<Mark>,
}

impl Applied {
    /// Whether the front may show this change as chosen by default.
    pub fn chosen_by_default(&self) -> bool {
        self.mark.is_none()
    }
}

/// The result of a merge that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// The configuration, as read back from [`Merged::toml`].
    pub config: Config,
    /// The configuration written by the machine writer.
    pub toml: String,
    /// The changes that made a difference, in the order given.
    pub applied: Vec<Applied>,
}

impl Merged {
    /// Whether nothing changed (setup then writes nothing).
    pub fn unchanged(&self) -> bool {
        self.applied.is_empty()
    }
}

/// The code of the configuration's validation for a network profile that
/// is not among the profiles: the merged configuration cannot even hold
/// it, so the merge gives the same code the validation would.
const NET_PROFILE_NOT_LISTED: &str = "net_profile_not_listed";

/// Merge `changes` into `base`, all or nothing. `format` is the package
/// format of the host, as for `pezate_config::parse_for`.
///
/// Each change is checked again (op, value, reason, and no two changes
/// the same or contradicting), so changes built by a caller are held to
/// the reader's rules. Changes are applied in the order given, except
/// that `healthcheck.net_profiles` comes after every other change, so a
/// profile and its network flag may be proposed together.
///
/// `[ai]` is never changed: no [`Field`] names a key of it. The merge
/// reads the result back with `pezate_config::parse_for` only; it does
/// not run the further checks of `pezate-config-apply` (such as
/// `pezate_config::ai::check` and the checks against the host). The
/// caller (the front) must still run the same full checks as
/// `pezate-config-apply` on [`Merged::config`] before showing the
/// result.
pub fn apply(
    base: &Config,
    changes: &[Change],
    inventory: &Inventory,
    format: Format,
) -> Result<Merged, Error> {
    check_across(changes)?;
    for (i, c) in changes.iter().enumerate() {
        recheck(c).map_err(|e| e.item(i))?;
        in_inventory(c, inventory).map_err(|e| e.item(i))?;
    }
    let mut config = base.clone();
    let mut applied = Vec::new();
    let order = changes
        .iter()
        .enumerate()
        .filter(|(_, c)| c.field != Field::HealthcheckNetProfiles)
        .chain(
            changes
                .iter()
                .enumerate()
                .filter(|(_, c)| c.field == Field::HealthcheckNetProfiles),
        );
    for (i, c) in order {
        if let Some(mark) = one(&mut config, c).map_err(|e| e.item(i))? {
            applied.push(Applied {
                index: i,
                field: c.field,
                op: c.op,
                value: c.value.clone(),
                mark,
            });
        }
    }
    applied.sort_by_key(|a| a.index);
    let toml = write_toml(&config)?;
    let read_back = pezate_config::parse_for(toml.as_bytes(), format)?;
    if read_back != config {
        return Err(Error::new(codes::WRITE_MISMATCH));
    }
    Ok(Merged {
        config: read_back,
        toml,
        applied,
    })
}

/// Check a name a change adds against what the machine found. Every
/// field is listed, so a new one cannot pass unchecked by default.
fn in_inventory(c: &Change, inv: &Inventory) -> Result<(), Error> {
    if c.op == Op::Remove {
        // Taking a name out never needs it to be on the host.
        return Ok(());
    }
    let name = || match &c.value {
        Value::Name(n) => Some(n.as_str()),
        _ => None,
    };
    let found = match c.field {
        Field::AllowPackages => name().is_some_and(|n| inv.packages.contains(n)),
        Field::AllowUnits | Field::HealthcheckIgnoreUnits => {
            name().is_some_and(|n| inv.units.contains(n))
        }
        Field::HealthcheckIgnorePorts => match c.value {
            Value::Number(n) => u16::try_from(n).is_ok_and(|p| inv.ports.contains(&p)),
            _ => false,
        },
        Field::SnapshotConfig => name().is_some_and(|n| inv.snapper_configs.contains(n)),
        Field::HealthcheckProfiles | Field::HealthcheckNetProfiles => {
            name().is_some_and(|n| inv.healthcheck_profiles.contains(n))
        }
        // Names of a fixed table, not of the host: the configuration's
        // own validation refuses a name outside the table.
        Field::AllowSshdOptions | Field::AllowSysctlKeys | Field::AllowModulesBlock => true,
        // Fixed words: the reader and the merge take only listed ones.
        Field::ApprovalSecondSigner | Field::RollbackMode => true,
        // Booleans and numbers name nothing on the host.
        Field::AllowPackagesAllSecurity
        | Field::LevelBEnabled
        | Field::SnapshotRetainDays
        | Field::HealthcheckSettle
        | Field::HealthcheckSecondCheckAfter => true,
    };
    if found {
        Ok(())
    } else {
        Err(Error::at(codes::NOT_IN_INVENTORY, c.field.as_str()))
    }
}

/// Apply one change. `Ok(None)`: it was already in effect. `Ok(Some(m))`:
/// it made a difference, with mark `m`.
fn one(config: &mut Config, c: &Change) -> Result<Option<Option<Mark>>, Error> {
    let bad = Error::at(codes::BAD_VALUE, c.field.as_str());
    let a = &mut config.allow;
    let h = &mut config.healthcheck;
    let list_mark = |widen: Mark| match c.op {
        Op::Add => Some(widen),
        _ => Some(Mark::Remove),
    };
    Ok(match (c.field, &c.value) {
        (Field::AllowPackages, Value::Name(n)) => {
            names(&mut a.packages, c.op, n, false).then(|| list_mark(Mark::Widen))
        }
        (Field::AllowUnits, Value::Name(n)) => {
            names(&mut a.units, c.op, n, false).then(|| list_mark(Mark::Widen))
        }
        (Field::AllowSshdOptions, Value::Name(n)) => {
            names(&mut a.sshd_options, c.op, n, false).then(|| list_mark(Mark::Widen))
        }
        (Field::AllowSysctlKeys, Value::Name(n)) => {
            names(&mut a.sysctl_keys, c.op, n, false).then(|| list_mark(Mark::Widen))
        }
        (Field::AllowModulesBlock, Value::Name(n)) => {
            names(&mut a.modules_block, c.op, n, false).then(|| list_mark(Mark::Widen))
        }
        (Field::HealthcheckIgnoreUnits, Value::Name(n)) => {
            // Kept sorted, as the configuration reads it.
            names(&mut h.ignore_units, c.op, n, true).then(|| list_mark(Mark::Lower))
        }
        (Field::HealthcheckIgnorePorts, Value::Number(n)) => {
            let p = u16::try_from(*n).map_err(|_| bad)?;
            ports(&mut h.ignore_ports, c.op, p).then(|| list_mark(Mark::Lower))
        }
        (Field::HealthcheckProfiles, Value::Name(n)) => {
            let at = h.profiles.iter().position(|p| p.name == *n);
            match (c.op, at) {
                (Op::Add, None) => {
                    // polkit may then start one more unit.
                    h.profiles.push(HealthcheckProfile {
                        name: n.clone(),
                        net: false,
                    });
                    Some(Some(Mark::Widen))
                }
                (Op::Remove, Some(i)) => {
                    h.profiles.remove(i);
                    Some(Some(Mark::Lower))
                }
                _ => None,
            }
        }
        (Field::HealthcheckNetProfiles, Value::Name(n)) => {
            let p = h.profiles.iter_mut().find(|p| p.name == *n);
            match (c.op, p) {
                (Op::Add, None) => {
                    return Err(Error::at(
                        NET_PROFILE_NOT_LISTED,
                        Field::HealthcheckNetProfiles.as_str(),
                    ))
                }
                (Op::Add, Some(p)) if !p.net => {
                    // The profile's check may then reach the network.
                    p.net = true;
                    Some(Some(Mark::Widen))
                }
                (Op::Remove, Some(p)) if p.net => {
                    p.net = false;
                    Some(Some(Mark::Lower))
                }
                _ => None,
            }
        }
        (Field::AllowPackagesAllSecurity, Value::Bool(b)) => set(&mut a.packages_all_security, *b)
            .then_some(Some(if *b { Mark::Widen } else { Mark::Narrow })),
        (Field::LevelBEnabled, Value::Bool(b)) => {
            set(&mut config.level_b.enabled, *b).then(|| (!*b).then_some(Mark::Narrow))
        }
        (Field::ApprovalSecondSigner, Value::Name(w)) => {
            // The reader takes only `other`; `same` would weaken.
            let new = match w.as_str() {
                "other" => SecondSigner::Other,
                _ => return Err(Error::at(codes::WEAKENING, c.field.as_str())),
            };
            set(&mut config.approval.second_signer, new).then_some(None)
        }
        (Field::RollbackMode, Value::Name(w)) => {
            let new = match w.as_str() {
                "auto" => RollbackMode::Auto,
                "manual" => RollbackMode::Manual,
                _ => return Err(bad),
            };
            set(&mut config.rollback.mode, new)
                .then(|| (new == RollbackMode::Manual).then_some(Mark::Lower))
        }
        (Field::SnapshotConfig, Value::Name(n)) => {
            // Open question: table A marks only fewer days as lower; which
            // snapper configuration is used can weaken rollback too, so a
            // change of it is marked lower as well.
            set(&mut config.snapshot.config, n.clone()).then_some(Some(Mark::Lower))
        }
        (Field::SnapshotRetainDays, Value::Number(n)) => {
            let old = config.snapshot.retain_days;
            set(&mut config.snapshot.retain_days, *n).then(|| (*n < old).then_some(Mark::Lower))
        }
        (Field::HealthcheckSettle, Value::Number(n)) => {
            let old = h.settle;
            set(&mut h.settle, u64::from(*n)).then(|| (u64::from(*n) < old).then_some(Mark::Lower))
        }
        (Field::HealthcheckSecondCheckAfter, Value::Number(n)) => {
            let old = h.second_check_after;
            set(&mut h.second_check_after, u64::from(*n))
                .then(|| (u64::from(*n) < old).then_some(Mark::Lower))
        }
        _ => return Err(bad),
    })
}

/// Add or remove a name; whether the list changed.
fn names(list: &mut Vec<String>, op: Op, n: &str, sorted: bool) -> bool {
    let at = list.iter().position(|x| x == n);
    match (op, at) {
        (Op::Add, None) => {
            if sorted {
                let i = list.partition_point(|x| x.as_str() < n);
                list.insert(i, n.to_string());
            } else {
                list.push(n.to_string());
            }
            true
        }
        (Op::Remove, Some(i)) => {
            list.remove(i);
            true
        }
        _ => false,
    }
}

/// Add or remove a port, keeping the list sorted; whether it changed.
fn ports(list: &mut Vec<u16>, op: Op, p: u16) -> bool {
    match (op, list.binary_search(&p)) {
        (Op::Add, Err(i)) => {
            list.insert(i, p);
            true
        }
        (Op::Remove, Ok(i)) => {
            list.remove(i);
            true
        }
        _ => false,
    }
}

/// Set a value; whether it changed.
fn set<T: PartialEq>(slot: &mut T, new: T) -> bool {
    if *slot == new {
        return false;
    }
    *slot = new;
    true
}
