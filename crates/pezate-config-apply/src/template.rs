// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Filling the polkit rules template.
//!
//! The template is JavaScript that polkitd runs, so the values must never
//! be able to change the code: each value is checked again here (whatever
//! the configuration's validation already did), restricted to printable
//! ASCII without quotes or backslashes, and the placeholders are replaced
//! as a whole, in one pass over the original template, by a JSON array
//! written by `serde_json`.

use pezate_config::applied::TEMPLATE_VERSION;

use crate::Error;

/// Largest template accepted, in bytes.
pub const MAX_TEMPLATE: usize = 64 * 1024;

/// The placeholder for `[allow] units`.
pub const UNITS: &str = "@PEZATE_ALLOWED_UNITS@";
/// The placeholder for the allowed units that may also be stopped:
/// `[allow] units` without the protected-stop units
/// ([`stop_units`]).
pub const STOP_UNITS: &str = "@PEZATE_STOP_UNITS@";
/// The placeholder for the health-check units, one per configured
/// profile.
pub const HEALTHCHECK_UNITS: &str = "@PEZATE_HEALTHCHECK_UNITS@";
/// What every placeholder starts with; none may remain after filling.
pub const MARK: &str = "@PEZATE_";
/// The version line's prefix (after `//` and spaces).
pub const VERSION_KEY: &str = "pezate-template-version:";

/// Longest health-check profile name, in bytes (the plan model's limit).
pub const MAX_PROFILE_LEN: usize = pezate_plan_model::MAX_PROFILE_LEN;

/// The template's version, from its one `// pezate-template-version: N`
/// line.
pub fn version(template: &str) -> Result<u32, Error> {
    let mut found = None;
    for line in template.lines() {
        let Some(rest) = line.trim_start().strip_prefix("//") else {
            continue;
        };
        let Some(v) = rest.trim_start().strip_prefix(VERSION_KEY) else {
            continue;
        };
        if found.is_some() {
            return Err(Error::new("template_no_version"));
        }
        let v = v.trim();
        let ok = !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) && !v.starts_with('0');
        let n = if ok { v.parse::<u32>().ok() } else { None };
        found = Some(n.ok_or(Error::new("template_no_version"))?);
    }
    found.ok_or(Error::new("template_no_version"))
}

/// Printable ASCII other than space, `"`, `'` and `\`. Refuses control
/// characters, newlines, DEL and every non-ASCII character (U+2028 and
/// U+2029 end a line in older JavaScript).
pub fn check_chars(s: &str) -> Result<(), Error> {
    let ok = !s.is_empty()
        && s.bytes()
            .all(|c| (0x21..=0x7e).contains(&c) && !matches!(c, b'"' | b'\'' | b'\\'));
    if ok {
        Ok(())
    } else {
        Err(Error::new("bad_value"))
    }
}

/// A health-check unit: exactly `pezate-healthcheck@<profile>.service` or
/// `pezate-healthcheck-net@<profile>.service`, the profile 1 to
/// [`MAX_PROFILE_LEN`] bytes of `[a-z0-9_-]`, not starting with `-`
/// (`bad_healthcheck_profile` otherwise).
pub fn check_healthcheck_unit(s: &str) -> Result<(), Error> {
    let rebuilt = pezate_plan_model::parse_healthcheck_unit(s)
        .and_then(|(p, net)| pezate_plan_model::healthcheck_unit_name(p, net));
    if rebuilt.as_deref() == Some(s) {
        Ok(())
    } else {
        Err(Error::new("bad_healthcheck_profile"))
    }
}

/// The units of `units` that polkit may let `pezate-exec` stop:
/// [`pezate_config::applied::stop_units`], which keeps those for which
/// `pezate_unit_policy::is_protected_stop_unit` is false, in their
/// order. It is the same function the planner and the executor use, so
/// polkit and the executor cannot disagree on which names are protected
/// (no copy of the list or of its matching goes into the JavaScript), and
/// the same list goes into the recorded rules input.
pub fn stop_units(units: &[String]) -> Vec<String> {
    pezate_config::applied::stop_units(units)
}

fn json(values: &[String]) -> Result<String, Error> {
    serde_json::to_string(values).map_err(|_| Error::new("encode_failed"))
}

/// Fill `template` with `units`, the stop units computed from them
/// ([`stop_units`]) and `healthcheck_units`.
///
/// Refuses: a template version other than [`TEMPLATE_VERSION`]; a
/// placeholder that does not occur exactly once; any other `@PEZATE_`
/// in the template; a value that fails its name rule or
/// [`check_chars`]; and a result that still contains `@PEZATE_`.
pub fn fill(
    template: &str,
    units: &[String],
    healthcheck_units: &[String],
) -> Result<String, Error> {
    if version(template)? != TEMPLATE_VERSION {
        return Err(Error::new("template_version_mismatch"));
    }
    if [UNITS, STOP_UNITS, HEALTHCHECK_UNITS]
        .iter()
        .any(|p| template.matches(p).count() != 1)
    {
        return Err(Error::new("template_placeholder_count"));
    }
    if template.matches(MARK).count() != 3 {
        return Err(Error::new("template_unknown_placeholder"));
    }
    for u in units {
        pezate_plan_model::check_unit_name(u).map_err(|_| Error::new("bad_unit_name"))?;
        check_chars(u)?;
    }
    for u in healthcheck_units {
        check_healthcheck_unit(u)?;
        check_chars(u)?;
    }
    let stop = stop_units(units);
    let mut parts = [
        (template.find(UNITS), UNITS, json(units)?),
        (template.find(STOP_UNITS), STOP_UNITS, json(&stop)?),
        (
            template.find(HEALTHCHECK_UNITS),
            HEALTHCHECK_UNITS,
            json(healthcheck_units)?,
        ),
    ];
    parts.sort_by_key(|(at, _, _)| *at);
    // One pass over the original: a value can never be taken for a
    // placeholder.
    let mut out = String::with_capacity(template.len() + 256);
    let mut pos = 0;
    for (at, name, value) in &parts {
        let at = at.ok_or(Error::new("template_placeholder_count"))?;
        out.push_str(template.get(pos..at).ok_or(Error::new("encode_failed"))?);
        out.push_str(value);
        pos = at + name.len();
    }
    out.push_str(template.get(pos..).ok_or(Error::new("encode_failed"))?);
    if out.contains(MARK) {
        return Err(Error::new("leftover_placeholder"));
    }
    Ok(out)
}
