// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The record `/etc/pezate/polkit-applied`, written by
//! `pezate-config-apply` after it generated
//! `/etc/polkit-1/rules.d/50-pezate.rules` from the configuration.
//!
//! The executor compares it with the configuration it loaded: when the
//! values filled into the rules (the configuration's units and profiles,
//! and the stop list this build derives from them), or the template
//! version, differ, the polkit rules may not match the configuration, and
//! no new run should start until root runs `pezate-config-apply` again. A
//! comment or a setting the rules do not use changes nothing. This check
//! keeps a correctly working executor inside its configuration; it is no
//! protection against a compromised executor, which can ignore it. That
//! protection is the polkit rules themselves.
//!
//! The format is plain ASCII, exactly these six lines in this order,
//! each ending in `\n`, nothing else:
//!
//! ```text
//! pezate-polkit-applied: 2
//! template-version: 3
//! rules-input-sha256: sha256:<64 lowercase hex>
//! config-input-sha256: sha256:<64 lowercase hex>
//! rules-sha256: sha256:<64 lowercase hex>
//! applied-at: <seconds since 1970, decimal>
//! ```
//!
//! `rules-input-sha256` is the SHA-256 of [`rules_input`]: the canonical
//! JSON of the values filled into the template, including the stop list
//! ([`stop_units`]), so a build whose protected-stop list differs sees
//! the rules as outdated. The executor compares this one.
//! `config-input-sha256` is the SHA-256 of [`config_input`]: the
//! configuration's values alone. `pezate-config-apply --only-if-unchanged`
//! compares this one, so that an upgrade refreshes the rules for a new
//! template or a new stop list by itself, but never for units the
//! administrator added and did not apply. `rules-sha256` is the SHA-256
//! of the generated rules file.
//!
//! A record of format 1 (five lines, without `config-input-sha256`,
//! written before template version 3) is still read: its
//! `rules-input-sha256` was the hash of [`config_input`], so it serves as
//! the config input; it never matches the current [`rules_input`].
//!
//! A record of format 3 ([`OWNER_FORMAT_VERSION`]) is format 2 with a
//! first line `pezate-polkit-applied: 3` and one more line at the end,
//! `rules-dir-owner: root` or `rules-dir-owner: polkitd`: which of the
//! two accepted shapes of `/etc/polkit-1/rules.d` the rules were written
//! into ([`RulesDirOwner`]). `pezate-config-apply` writes format 3 only
//! for a directory owned by `polkitd`; for a root-owned directory it
//! leaves the shape out ([`PolkitApplied::rules_dir_owner`] `None`), and
//! such a record is rendered as format 2, byte for byte as earlier
//! releases write it, so that they can still read it. Formats 1, 2 and 3
//! (with either shape) are read. The executor does not compare the shape.

use serde::Serialize;

use crate::{Config, Error};

/// Where the record is written in production.
pub const APPLIED_PATH: &str = "/etc/pezate/polkit-applied";

/// The record's file name, in `/etc/pezate` ([`APPLIED_PATH`]).
pub const APPLIED_NAME: &str = "polkit-applied";

/// The version of the polkit rules template
/// (`packaging/polkit-1/pezate-config.rules.in`, its
/// `pezate-template-version:` line) that this build generates and accepts.
/// A record with another version means the rules were generated from
/// another template.
pub const TEMPLATE_VERSION: u32 = 3;

/// Version of the record format itself (its first line).
pub const FORMAT_VERSION: u32 = 2;

/// The older record format still read (see the module documentation).
pub const OLD_FORMAT_VERSION: u32 = 1;

/// The record format with the `rules-dir-owner` line (format 2 and that
/// line; see the module documentation).
pub const OWNER_FORMAT_VERSION: u32 = 3;

/// Which of the two accepted shapes the polkit rules directory had when
/// the rules were written into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesDirOwner {
    /// Owned by root, not writable by group or others.
    Root,
    /// Owned by the system user `polkitd`, group root, mode 0700 (as
    /// Debian 12's polkitd package ships it).
    Polkitd,
}

impl RulesDirOwner {
    /// The value of the `rules-dir-owner` line: `root` or `polkitd`.
    pub fn as_str(self) -> &'static str {
        match self {
            RulesDirOwner::Root => "root",
            RulesDirOwner::Polkitd => "polkitd",
        }
    }

    /// The shape of the value `s` of [`RulesDirOwner::as_str`].
    pub fn from_name(s: &str) -> Option<RulesDirOwner> {
        match s {
            "root" => Some(RulesDirOwner::Root),
            "polkitd" => Some(RulesDirOwner::Polkitd),
            _ => None,
        }
    }
}

/// Largest record accepted, in bytes.
pub const MAX_APPLIED_BYTES: usize = 1024;

/// The parsed record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolkitApplied {
    /// The template version the rules were generated from.
    pub template_version: u32,
    /// `sha256:<hex>` of [`rules_input`] for the configuration used.
    pub rules_input_sha256: String,
    /// `sha256:<hex>` of [`config_input`] for the configuration used.
    pub config_input_sha256: String,
    /// `sha256:<hex>` of the generated rules file.
    pub rules_sha256: String,
    /// When the rules were written, seconds since 1970.
    pub applied_at: u64,
    /// The shape of the rules directory the rules were written into;
    /// `None` in a record of format 1 or 2.
    pub rules_dir_owner: Option<RulesDirOwner>,
}

/// The health-check profiles the configuration declares
/// (`[healthcheck] profiles`, with `net_profiles`), in order. Both
/// `pezate-config-apply` and the executor take the list from here, so they
/// cannot disagree.
pub fn healthcheck_profiles(cfg: &Config) -> &[crate::HealthcheckProfile] {
    &cfg.healthcheck.profiles
}

/// The units the generated rules let the executor `start`, one per
/// profile of [`healthcheck_profiles`]:
/// `pezate-healthcheck@<name>.service`, or
/// `pezate-healthcheck-net@<name>.service` for a net profile.
pub fn healthcheck_units(cfg: &Config) -> Vec<String> {
    healthcheck_profiles(cfg)
        .iter()
        .map(crate::HealthcheckProfile::unit)
        .collect()
}

/// The units of `units` the generated rules let the executor `stop`:
/// those for which [`pezate_unit_policy::is_protected_stop_unit`] is
/// false, in their order. The planner and the executor refuse a stop
/// with the same function, so polkit and they cannot disagree.
pub fn stop_units(units: &[String]) -> Vec<String> {
    units
        .iter()
        .filter(|u| !pezate_unit_policy::is_protected_stop_unit(u))
        .cloned()
        .collect()
}

#[derive(Serialize)]
struct ConfigInput<'a> {
    units: &'a [String],
    healthcheck_profiles: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    net_profiles: Vec<&'a str>,
}

#[derive(Serialize)]
struct RulesInput<'a> {
    units: &'a [String],
    stop_units: &'a [String],
    healthcheck_profiles: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    net_profiles: Vec<&'a str>,
}

fn names(profiles: &[crate::HealthcheckProfile]) -> Vec<&str> {
    profiles.iter().map(|p| p.name.as_str()).collect()
}

fn net_names(profiles: &[crate::HealthcheckProfile]) -> Vec<&str> {
    profiles
        .iter()
        .filter(|p| p.net)
        .map(|p| p.name.as_str())
        .collect()
}

/// The canonical form of the configuration values the rules are
/// generated from, compact JSON with keys in this order:
/// `{"units":[...],"healthcheck_profiles":[...],"net_profiles":[...]}`.
/// `units` and `healthcheck_profiles` are in their validated order;
/// `net_profiles` lists the net profiles in the order of
/// `healthcheck_profiles`, and is left out when empty.
///
/// These are the values of the configuration only, not what a build
/// derives from them, so a change only in how the template is filled
/// (with a new template version, or a new protected-stop list) does not
/// change this hash: `--only-if-unchanged` then rewrites the rules by
/// itself. It is the form that template versions 1 and 2 recorded as
/// their rules input (a configuration without health-check profiles gives
/// the same form as template version 1 did).
pub fn config_input(
    units: &[String],
    profiles: &[crate::HealthcheckProfile],
) -> Result<String, Error> {
    serde_json::to_string(&ConfigInput {
        units,
        healthcheck_profiles: names(profiles),
        net_profiles: net_names(profiles),
    })
    .map_err(|_| Error::new("encode_failed"))
}

/// The canonical form of the values filled into the rules, compact JSON
/// with keys in this order:
/// `{"units":[...],"stop_units":[...],"healthcheck_profiles":[...],"net_profiles":[...]}`,
/// as [`config_input`] plus `stop_units` (always present, also when
/// empty). `stop_units` is passed in so that it is exactly the list that
/// was filled; [`rules_input_sha256`] uses [`stop_units`].
pub fn rules_input(
    units: &[String],
    stop_units: &[String],
    profiles: &[crate::HealthcheckProfile],
) -> Result<String, Error> {
    serde_json::to_string(&RulesInput {
        units,
        stop_units,
        healthcheck_profiles: names(profiles),
        net_profiles: net_names(profiles),
    })
    .map_err(|_| Error::new("encode_failed"))
}

/// `sha256:<hex>` of [`rules_input`] for `cfg`: `allow.units`, its
/// [`stop_units`] and [`healthcheck_profiles`].
pub fn rules_input_sha256(cfg: &Config) -> Result<String, Error> {
    let units = &cfg.allow.units;
    let input = rules_input(units, &stop_units(units), healthcheck_profiles(cfg))?;
    Ok(pezate_plan_model::hash_bytes(input.as_bytes()))
}

/// `sha256:<hex>` of [`config_input`] for `cfg`.
pub fn config_input_sha256(cfg: &Config) -> Result<String, Error> {
    let input = config_input(&cfg.allow.units, healthcheck_profiles(cfg))?;
    Ok(pezate_plan_model::hash_bytes(input.as_bytes()))
}

fn is_sha256(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

/// A decimal number without sign or leading zero.
fn number(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

impl PolkitApplied {
    /// The record as written to the file: format 3 with the shape of the
    /// rules directory when there is one, format 2 otherwise.
    pub fn render(&self) -> String {
        let format = match self.rules_dir_owner {
            Some(_) => OWNER_FORMAT_VERSION,
            None => FORMAT_VERSION,
        };
        let mut text = format!(
            "pezate-polkit-applied: {format}\n\
             template-version: {}\n\
             rules-input-sha256: {}\n\
             config-input-sha256: {}\n\
             rules-sha256: {}\n\
             applied-at: {}\n",
            self.template_version,
            self.rules_input_sha256,
            self.config_input_sha256,
            self.rules_sha256,
            self.applied_at
        );
        if let Some(o) = self.rules_dir_owner {
            text.push_str("rules-dir-owner: ");
            text.push_str(o.as_str());
            text.push('\n');
        }
        text
    }

    /// Parse a record strictly: the seven lines of format 3, the six of
    /// format 2 or the five of format 1, in order, nothing more. Every
    /// problem is `bad_polkit_applied`.
    pub fn parse(bytes: &[u8]) -> Result<PolkitApplied, Error> {
        let bad = || Error::new("bad_polkit_applied");
        if bytes.len() > MAX_APPLIED_BYTES {
            return Err(bad());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
        let body = text.strip_suffix('\n').ok_or_else(bad)?;
        let lines: Vec<&str> = body.split('\n').collect();
        let value = |line: &'_ str, key: &str| -> Result<String, Error> {
            line.strip_prefix(key)
                .and_then(|r| r.strip_prefix(": "))
                .map(str::to_string)
                .ok_or_else(bad)
        };
        let format = number(&value(
            lines.first().ok_or_else(bad)?,
            "pezate-polkit-applied",
        )?);
        let (l1, l2, config, l3, l4, owner) = match (format, lines.as_slice()) {
            (Some(f), [_, l1, l2, lc, l3, l4, lo]) if f == u64::from(OWNER_FORMAT_VERSION) => {
                let owner = RulesDirOwner::from_name(&value(lo, "rules-dir-owner")?);
                (
                    l1,
                    l2,
                    Some(value(lc, "config-input-sha256")?),
                    l3,
                    l4,
                    Some(owner.ok_or_else(bad)?),
                )
            }
            (Some(f), [_, l1, l2, lc, l3, l4]) if f == u64::from(FORMAT_VERSION) => (
                l1,
                l2,
                Some(value(lc, "config-input-sha256")?),
                l3,
                l4,
                None,
            ),
            (Some(f), [_, l1, l2, l3, l4]) if f == u64::from(OLD_FORMAT_VERSION) => {
                (l1, l2, None, l3, l4, None)
            }
            _ => return Err(bad()),
        };
        let template_version = number(&value(l1, "template-version")?)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(bad)?;
        let rules_input_sha256 = value(l2, "rules-input-sha256")?;
        // Format 1 hashed the configuration's values alone.
        let config_input_sha256 = config.unwrap_or_else(|| rules_input_sha256.clone());
        let rules_sha256 = value(l3, "rules-sha256")?;
        if ![&rules_input_sha256, &config_input_sha256, &rules_sha256]
            .iter()
            .all(|h| is_sha256(h))
        {
            return Err(bad());
        }
        let applied_at = number(&value(l4, "applied-at")?).ok_or_else(bad)?;
        Ok(PolkitApplied {
            template_version,
            rules_input_sha256,
            config_input_sha256,
            rules_sha256,
            applied_at,
            rules_dir_owner: owner,
        })
    }

    /// Whether the rules were generated from the rule inputs of `cfg`
    /// (with this build's [`stop_units`]) with the template version of
    /// this build. The executor refuses new
    /// approvals and runs when this is false (code `polkit_rules_outdated`;
    /// a missing or invalid record is `polkit_rules_not_applied`).
    pub fn matches(&self, cfg: &Config) -> bool {
        self.template_version == TEMPLATE_VERSION
            && rules_input_sha256(cfg).is_ok_and(|h| h == self.rules_input_sha256)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const CFG: &str = "[allow]\nunits = [\"nginx.service\"]\n";

    fn cfg(s: &str) -> Config {
        crate::parse(s.as_bytes()).unwrap()
    }

    #[test]
    fn name_is_the_last_component_of_the_path() {
        assert_eq!(APPLIED_PATH.rsplit('/').next(), Some(APPLIED_NAME));
    }

    fn sample() -> PolkitApplied {
        PolkitApplied {
            template_version: TEMPLATE_VERSION,
            rules_input_sha256: rules_input_sha256(&cfg(CFG)).unwrap(),
            config_input_sha256: config_input_sha256(&cfg(CFG)).unwrap(),
            rules_sha256: pezate_plan_model::hash_bytes(b"rules"),
            applied_at: 1_790_000_000,
            rules_dir_owner: None,
        }
    }

    #[test]
    fn canonical_rules_input() {
        use crate::HealthcheckProfile as P;
        let units = vec!["a.service".to_string(), "b@x.service".to_string()];
        let hc = [
            P {
                name: "web".into(),
                net: false,
            },
            P {
                name: "api".into(),
                net: true,
            },
        ];
        assert_eq!(
            config_input(&units, &hc).unwrap(),
            r#"{"units":["a.service","b@x.service"],"healthcheck_profiles":["web","api"],"net_profiles":["api"]}"#
        );
        // Without profiles: exactly the form template version 1 hashed,
        // so an upgrade that only brings a new template keeps the hash.
        assert_eq!(
            config_input(&units, &[]).unwrap(),
            r#"{"units":["a.service","b@x.service"],"healthcheck_profiles":[]}"#
        );
        assert_eq!(
            config_input(&[], &[]).unwrap(),
            r#"{"units":[],"healthcheck_profiles":[]}"#
        );
        let stop = vec!["a.service".to_string()];
        assert_eq!(
            rules_input(&units, &stop, &hc).unwrap(),
            r#"{"units":["a.service","b@x.service"],"stop_units":["a.service"],"healthcheck_profiles":["web","api"],"net_profiles":["api"]}"#
        );
        assert_eq!(
            rules_input(&[], &[], &[]).unwrap(),
            r#"{"units":[],"stop_units":[],"healthcheck_profiles":[]}"#
        );
    }

    #[test]
    fn stop_units_are_the_unprotected_allowed_units() {
        let units: Vec<String> = [
            "nginx.service",
            "ssh.service",
            "getty@tty1.service",
            "a.timer",
        ]
        .map(String::from)
        .into();
        assert_eq!(stop_units(&units), ["nginx.service", "a.timer"]);
        for u in &units {
            assert_eq!(
                stop_units(std::slice::from_ref(u)).is_empty(),
                pezate_unit_policy::is_protected_stop_unit(u)
            );
        }
    }

    #[test]
    fn another_stop_list_changes_the_rules_input_but_not_the_config_input() {
        // Same allow.units, as if a later build protected one more name:
        // the recorded rules input differs (the executor sees the rules
        // as outdated), the config input does not (the upgrade's
        // --only-if-unchanged still rewrites the rules).
        let units: Vec<String> = ["nginx.service", "app.service"].map(String::from).into();
        let now = stop_units(&units);
        assert_eq!(now, units);
        let later = vec!["nginx.service".to_string()];
        let a = rules_input(&units, &now, &[]).unwrap();
        let b = rules_input(&units, &later, &[]).unwrap();
        assert_ne!(a, b);
        assert_ne!(
            pezate_plan_model::hash_bytes(a.as_bytes()),
            pezate_plan_model::hash_bytes(b.as_bytes())
        );
        let c = cfg("[allow]\nunits = [\"nginx.service\", \"app.service\"]\n");
        assert_eq!(
            rules_input_sha256(&c).unwrap(),
            pezate_plan_model::hash_bytes(a.as_bytes())
        );
        let rec = PolkitApplied {
            rules_input_sha256: pezate_plan_model::hash_bytes(b.as_bytes()),
            config_input_sha256: config_input_sha256(&c).unwrap(),
            ..sample()
        };
        assert!(!rec.matches(&c));
        assert_eq!(
            rec.config_input_sha256,
            pezate_plan_model::hash_bytes(config_input(&units, &[]).unwrap().as_bytes())
        );
    }

    #[test]
    fn a_format_1_record_is_read_and_never_matches() {
        // As written by template version 2: its rules input was the
        // config input.
        let c = cfg(CFG);
        let old_hash = config_input_sha256(&c).unwrap();
        let text = format!(
            "pezate-polkit-applied: 1\ntemplate-version: 2\nrules-input-sha256: {old_hash}\n\
             rules-sha256: {}\napplied-at: 1790000000\n",
            pezate_plan_model::hash_bytes(b"rules")
        );
        let rec = PolkitApplied::parse(text.as_bytes()).unwrap();
        assert_eq!(rec.config_input_sha256, old_hash);
        assert_eq!(rec.rules_input_sha256, old_hash);
        assert!(!rec.matches(&c));
        // Even with this build's template version, the old form of the
        // input does not match.
        let same_version = PolkitApplied {
            template_version: TEMPLATE_VERSION,
            ..rec
        };
        assert!(!same_version.matches(&c));
        // Format 1 with six lines, or format 2 with five, is refused.
        let good = sample().render();
        let five = good
            .lines()
            .filter(|l| !l.starts_with("config-input-sha256"))
            .map(|l| format!("{l}\n"))
            .collect::<String>();
        assert!(PolkitApplied::parse(five.as_bytes()).is_err());
        let six_v1 = good.replace("pezate-polkit-applied: 2", "pezate-polkit-applied: 1");
        assert!(PolkitApplied::parse(six_v1.as_bytes()).is_err());
    }

    #[test]
    fn healthcheck_units_from_the_configuration() {
        let c = cfg("[healthcheck]\nprofiles = [\"nginx\", \"api\"]\nnet_profiles = [\"api\"]\n");
        assert_eq!(
            healthcheck_units(&c),
            [
                "pezate-healthcheck@nginx.service",
                "pezate-healthcheck-net@api.service"
            ]
        );
        assert!(healthcheck_units(&cfg(CFG)).is_empty());
    }

    #[test]
    fn changing_a_profile_or_its_net_flag_does_not_match() {
        let base = format!("{CFG}[healthcheck]\nprofiles = [\"web\"]\n");
        let a = PolkitApplied {
            rules_input_sha256: rules_input_sha256(&cfg(&base)).unwrap(),
            config_input_sha256: config_input_sha256(&cfg(&base)).unwrap(),
            ..sample()
        };
        assert!(a.matches(&cfg(&base)));
        assert!(!a.matches(&cfg(CFG)));
        assert!(!a.matches(&cfg(&format!("{base}net_profiles = [\"web\"]\n"))));
        assert!(!a.matches(&cfg(&format!(
            "{CFG}[healthcheck]\nprofiles = [\"web\", \"db\"]\n"
        ))));
        // The second check's wait is not in the rules.
        assert!(a.matches(&cfg(&format!("{base}second_check_after = \"10m\"\n"))));
    }

    #[test]
    fn round_trip_and_match() {
        let a = sample();
        let text = a.render();
        assert!(text.contains("\nrules-input-sha256: sha256:"));
        assert!(text.contains("\nconfig-input-sha256: sha256:"));
        assert_eq!(PolkitApplied::parse(text.as_bytes()).unwrap(), a);
        assert!(a.matches(&cfg(CFG)));
        let old = PolkitApplied {
            template_version: TEMPLATE_VERSION + 1,
            ..a.clone()
        };
        assert!(!old.matches(&cfg(CFG)));
    }

    #[test]
    fn comment_or_unrelated_edit_still_matches() {
        let a = sample();
        let edited =
            format!("# a comment\n{CFG}packages = [\"nginx\"]\n\n[rollback]\nmode = \"manual\"\n");
        assert!(a.matches(&cfg(&edited)));
    }

    #[test]
    fn adding_a_unit_does_not_match() {
        let a = sample();
        assert!(!a.matches(&cfg(
            "[allow]\nunits = [\"nginx.service\", \"ssh.service\"]\n"
        )));
        assert!(!a.matches(&cfg("[allow]\nunits = []\n")));
    }

    #[test]
    fn strict_parse() {
        let good = sample().render();
        let bad = [
            good.trim_end().to_string(),
            format!("{good}\n"),
            format!("{good}extra: 1\n"),
            good.replace("applied-at: ", "applied-at:"),
            good.replace("pezate-polkit-applied: 2", "pezate-polkit-applied: 3"),
            good.replace("config-input-sha256: ", "config-input-sha256:"),
            good.replace("template-version: 3", "template-version: 03"),
            good.replace("sha256:", "SHA256:"),
            good.replace("applied-at: 1", "applied-at: -1"),
            good.replace('\n', "\r\n"),
        ];
        for b in bad {
            assert_eq!(
                PolkitApplied::parse(b.as_bytes()).unwrap_err().code,
                "bad_polkit_applied",
                "{b:?}"
            );
        }
    }

    #[test]
    fn a_format_3_record_holds_the_rules_dir_owner() {
        for owner in [RulesDirOwner::Root, RulesDirOwner::Polkitd] {
            let a = PolkitApplied {
                rules_dir_owner: Some(owner),
                ..sample()
            };
            let text = a.render();
            assert!(text.starts_with("pezate-polkit-applied: 3\n"));
            assert!(text.ends_with(&format!("\nrules-dir-owner: {}\n", owner.as_str())));
            assert_eq!(text.lines().count(), 7);
            assert_eq!(PolkitApplied::parse(text.as_bytes()).unwrap(), a);
            // The executor's comparison does not look at the shape.
            assert!(a.matches(&cfg(CFG)));
        }
        // Without a shape the record stays format 2, byte for byte.
        let two = sample().render();
        assert!(two.starts_with("pezate-polkit-applied: 2\n"));
        assert!(!two.contains("rules-dir-owner"));
        assert_eq!(
            PolkitApplied::parse(two.as_bytes())
                .unwrap()
                .rules_dir_owner,
            None
        );
        let three = PolkitApplied {
            rules_dir_owner: Some(RulesDirOwner::Polkitd),
            ..sample()
        }
        .render();
        let bad = [
            three.replace("rules-dir-owner: polkitd", "rules-dir-owner: other"),
            three.replace("rules-dir-owner: polkitd", "rules-dir-owner: Polkitd"),
            three.replace("rules-dir-owner: polkitd", "rules-dir-owner:polkitd"),
            three.replace("rules-dir-owner: polkitd", "rules-dir-owner: 995"),
            three.replace("pezate-polkit-applied: 3", "pezate-polkit-applied: 2"),
            three.replace("rules-dir-owner: polkitd\n", ""),
            format!("{three}rules-dir-owner: root\n"),
            format!("{two}rules-dir-owner: root\n"),
        ];
        for b in bad {
            assert_eq!(
                PolkitApplied::parse(b.as_bytes()).unwrap_err().code,
                "bad_polkit_applied",
                "{b:?}"
            );
        }
    }
}
