// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Shape checks (V1): rules that need no knowledge of the host.

use std::cmp::Ordering;

use pezate_pkgver::Format;

use crate::model::*;
use crate::Error;

/// Longest time a procedure may stay valid: 7 days.
pub const MAX_VALIDITY_SECS: i64 = 7 * 24 * 3600;
/// Most steps in one procedure.
pub const MAX_STEPS: usize = 64;
/// Most CVEs on one package step.
pub const MAX_CVES: usize = 64;
/// Longest path, in bytes.
pub const MAX_PATH: usize = 4096;
/// Largest file content, in bytes.
pub const MAX_FILE_CONTENT: usize = 256 * 1024;
/// Largest explanation, in bytes.
pub const MAX_EXPLAIN: usize = 64 * 1024;
/// Longest health-check profile name, in bytes.
pub const MAX_PROFILE_LEN: usize = 64;
/// Most script steps (Level-B) in one procedure.
pub const MAX_SCRIPT_STEPS: usize = 4;
/// Most `config_test` checks in one procedure. Each names a different
/// health-check profile ([`validate`] refuses a repeated one).
pub const MAX_HEALTH_CHECKS: usize = 16;
/// Largest sum, over all script steps of a procedure, of the canonical
/// scripts, the human forms and the data sections, in bytes: the bundle
/// that travels beside the procedure.
pub const MAX_SCRIPT_BUNDLE_BYTES: u64 = 1024 * 1024;
/// Largest canonical script or human form, in bytes. A copy of
/// `pezate_l3_parse::MAX_INPUT_BYTES` (checked by a test there).
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;
/// Most data sections on one script step. A copy of
/// `pezate_l3_parse::MAX_DATA_SECTIONS` (checked by a test there).
pub const MAX_DATA_SECTIONS: usize = 32;
/// Largest data section, in bytes. A copy of
/// `pezate_l3_parse::MAX_DATA_BYTES` (checked by a test there).
pub const MAX_DATA_BYTES: usize = 16 * 1024;

/// Directories that only the `unit` step may change.
const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/",
    "/run/systemd/",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/usr/local/lib/systemd/",
];

/// What the shape checks need to know.
#[derive(Debug, Clone, Copy)]
pub struct Context {
    /// The package format of the host.
    pub format: Format,
}

/// Check the shape of a procedure.
pub fn validate(proc: &Procedure, ctx: &Context) -> Result<(), Error> {
    if proc.schema != SCHEMA {
        return Err(Error::new("bad_schema", "unknown schema"));
    }
    check_plan_id(&proc.plan_id)?;
    check_hex("bad_host_id", &proc.host_id, 32)?;
    check_time("bad_created_at", &proc.created_at)?;
    check_time("bad_expires_at", &proc.expires_at)?;
    // Same fixed format, so byte order is time order.
    let (created, expires) = (
        epoch_seconds(&proc.created_at),
        epoch_seconds(&proc.expires_at),
    );
    if expires <= created {
        return Err(Error::new(
            "bad_expires_at",
            "expires before it was created",
        ));
    }
    if expires - created > MAX_VALIDITY_SECS {
        return Err(Error::new("bad_expires_at", "valid for more than 7 days"));
    }
    check_sha256("bad_inventory_hash", &proc.inventory_hash)?;
    if proc
        .osv_upstream_old_hours
        .is_some_and(|h| h > MAX_UPSTREAM_OLD_HOURS)
    {
        return Err(Error::new(
            "bad_osv_upstream_old_hours",
            "osv_upstream_old_hours over the limit",
        ));
    }
    if let Some(n) = &proc.affected_not_planned {
        check_not_planned(n, &proc.steps, ctx)?;
    }
    check_fixed_unverified(&proc.fixed_unverified, &proc.steps)?;
    check_to_replaced(&proc.to_replaced, &proc.steps, ctx)?;
    if let Some(e) = &proc.explain {
        if e.len() > MAX_EXPLAIN {
            return Err(Error::new("explain_too_large", "explanation too large"));
        }
    }

    if proc.steps.is_empty() {
        return Err(Error::new("no_steps", "no steps"));
    }
    if proc.steps.len() > MAX_STEPS {
        return Err(Error::new(
            "too_many_steps",
            format!("over {MAX_STEPS} steps"),
        ));
    }
    if !matches!(proc.steps[0], Step::Snapshot {}) {
        return Err(Error::new("first_not_snapshot", "the first step must be a snapshot").at(0));
    }
    for (i, step) in proc.steps.iter().enumerate() {
        check_step(step, i, ctx).map_err(|e| e.at(i))?;
    }
    check_script_totals(&proc.steps)?;
    crate::fixed::check_procedure(&proc.steps)?;
    // A port check passes for whoever listens on that port, which after a
    // crash may be another process (any user, above 1024). So such a check
    // needs a unit_active check beside it, for the service itself.
    let kinds = || {
        proc.steps.iter().filter_map(|s| match s {
            Step::Check(c) => Some(c.kind),
            _ => None,
        })
    };
    if let Some(i) = proc
        .steps
        .iter()
        .position(|s| matches!(s, Step::Check(c) if c.kind == CheckKind::Port))
    {
        if !kinds().any(|k| k == CheckKind::UnitActive) {
            return Err(Error::new(
                "check_needs_unit_active",
                "a port check needs a unit_active check too",
            )
            .at(i));
        }
    }
    check_unit_checks_agree(&proc.steps)?;
    check_health_checks(&proc.steps)?;
    Ok(())
}

/// The `config_test` checks of a procedure: each health-check profile at
/// most once (`duplicate_health_check`), and at most
/// [`MAX_HEALTH_CHECKS`] of them (`too_many_health_checks`). The error
/// points at the first step over either limit.
fn check_health_checks(steps: &[Step]) -> Result<(), Error> {
    let mut seen: Vec<&str> = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        let Step::Check(c) = s else {
            continue;
        };
        if c.kind != CheckKind::ConfigTest {
            continue;
        }
        let Some(p) = c.profile.as_deref() else {
            continue;
        };
        if seen.contains(&p) {
            return Err(Error::new(
                "duplicate_health_check",
                "a health-check profile is named more than once",
            )
            .at(i));
        }
        if seen.len() == MAX_HEALTH_CHECKS {
            return Err(Error::new(
                "too_many_health_checks",
                format!("over {MAX_HEALTH_CHECKS} health checks"),
            )
            .at(i));
        }
        seen.push(p);
    }
    Ok(())
}

/// A unit cannot be checked both running (`unit_active`) and stopped
/// (`unit_inactive`) in one procedure: one of the two always fails.
fn check_unit_checks_agree(steps: &[Step]) -> Result<(), Error> {
    let named = |kind: CheckKind| {
        steps.iter().filter_map(move |s| match s {
            Step::Check(c) if c.kind == kind => c.name.as_deref(),
            _ => None,
        })
    };
    for (i, s) in steps.iter().enumerate() {
        let Step::Check(c) = s else {
            continue;
        };
        if c.kind != CheckKind::UnitInactive {
            continue;
        }
        if let Some(n) = c.name.as_deref() {
            if named(CheckKind::UnitActive).any(|a| a == n) {
                return Err(Error::new(
                    "unit_active_and_inactive",
                    "one unit checked both active and inactive",
                )
                .at(i));
            }
        }
    }
    Ok(())
}

/// The planner's list of affected packages the procedure leaves out
/// (the bounds of [`AffectedNotPlanned`]).
fn check_not_planned(n: &AffectedNotPlanned, steps: &[Step], ctx: &Context) -> Result<(), Error> {
    let fail = |detail: &str| Err(Error::new("bad_affected_not_planned", detail));
    if n.total == 0 || n.total > MAX_NOT_PLANNED_TOTAL {
        return fail("affected_not_planned total out of range");
    }
    let listed = usize::try_from(n.total)
        .unwrap_or(usize::MAX)
        .min(MAX_NOT_PLANNED_LISTED);
    if n.packages.len() != listed {
        return fail("affected_not_planned lists the wrong number of packages");
    }
    let mut last: Option<&str> = None;
    for p in &n.packages {
        if pezate_pkgver::check_name(ctx.format, &p.name).is_err() {
            return fail("affected_not_planned has a bad package name");
        }
        if last.is_some_and(|l| l >= p.name.as_str()) {
            return fail("affected_not_planned names are not sorted and unique");
        }
        last = Some(&p.name);
        if p.open_cves == 0 || p.open_cves > MAX_NOT_PLANNED_OPEN_CVES {
            return fail("affected_not_planned open_cves out of range");
        }
        let upgraded = steps.iter().any(|s| {
            matches!(s, Step::Package(pk) if pk.action == PackageAction::Upgrade && pk.name == p.name)
        });
        if upgraded {
            return fail("affected_not_planned names a package the procedure upgrades");
        }
    }
    Ok(())
}

/// The planner's list of upgrade steps whose `to` was not compared with
/// the fixed version ([`crate::Procedure::fixed_unverified`]): increasing
/// step indexes, each of a package upgrade step.
fn check_fixed_unverified(list: &[usize], steps: &[Step]) -> Result<(), Error> {
    let fail = |detail: &str| Err(Error::new("bad_fixed_unverified", detail));
    let mut last: Option<usize> = None;
    for &i in list {
        if last.is_some_and(|l| l >= i) {
            return fail("fixed_unverified is not increasing");
        }
        last = Some(i);
        let upgrade = matches!(
            steps.get(i),
            Some(Step::Package(pk)) if pk.action == PackageAction::Upgrade
        );
        if !upgrade {
            return fail("fixed_unverified names a step that is not a package upgrade");
        }
    }
    Ok(())
}

/// The planner's list of upgrade steps whose target version it replaced
/// ([`crate::Procedure::to_replaced`]): increasing step indexes, each of
/// a package upgrade step whose `to` is the entry's `used`; `proposed`
/// is a version of the host's format and another text than `used`.
fn check_to_replaced(list: &[ToReplaced], steps: &[Step], ctx: &Context) -> Result<(), Error> {
    let fail = |detail: &str| Err(Error::new("bad_to_replaced", detail));
    let mut last: Option<usize> = None;
    for r in list {
        if last.is_some_and(|l| l >= r.step) {
            return fail("to_replaced is not increasing");
        }
        last = Some(r.step);
        let to = match steps.get(r.step) {
            Some(Step::Package(pk)) if pk.action == PackageAction::Upgrade => pk.to.as_deref(),
            _ => return fail("to_replaced names a step that is not a package upgrade"),
        };
        if to != Some(r.used.as_str()) {
            return fail("to_replaced does not give the step's target version");
        }
        if pezate_pkgver::compare(ctx.format, &r.proposed, &r.proposed).is_err() {
            return fail("to_replaced holds a proposed version that is not a version");
        }
        if r.proposed == r.used {
            return fail("to_replaced holds a version that was not replaced");
        }
    }
    Ok(())
}

fn check_step(step: &Step, i: usize, ctx: &Context) -> Result<(), Error> {
    match step {
        Step::Snapshot {} => {
            if i != 0 {
                return Err(Error::new(
                    "snapshot_not_first",
                    "only the first step may be a snapshot",
                ));
            }
            Ok(())
        }
        Step::Package(p) => check_package(p, ctx),
        Step::Unit(u) => check_unit(u),
        Step::File(f) => check_file(f),
        Step::Check(c) => check_check(c),
        Step::LevelB(s) => check_script(s),
        Step::SshdOption(_) | Step::Sysctl(_) | Step::ModuleBlock(_) => {
            crate::fixed::check_step(step)
        }
    }
}

/// A unit step. Enable and disable are not part of Level-A in v1: they change
/// what starts at boot, which outlasts the run and the rollback window. The values still parse, so a procedure
/// that uses them is refused here with a clear code rather than as an
/// unknown variant.
fn check_unit(u: &UnitStep) -> Result<(), Error> {
    match u.action {
        UnitAction::Restart | UnitAction::Reload | UnitAction::Stop => {}
        UnitAction::Enable | UnitAction::Disable => {
            return Err(Error::new(
                "unit_action_not_in_level_a",
                "enable and disable are not Level-A unit actions in v1",
            ));
        }
    }
    check_unit_name(&u.name)
}

fn check_package(p: &PackageStep, ctx: &Context) -> Result<(), Error> {
    pezate_pkgver::check_name(ctx.format, &p.name)
        .map_err(|e| Error::new("bad_package_name", e.to_string()))?;
    match p.action {
        PackageAction::Upgrade => {
            let to =
                p.to.as_deref()
                    .ok_or_else(|| Error::new("missing_to", "upgrade needs a target version"))?;
            let ord = pezate_pkgver::compare(ctx.format, &p.from, to)
                .map_err(|e| Error::new("bad_version", e.to_string()))?;
            if ord != Ordering::Less {
                return Err(Error::new(
                    "not_newer",
                    "target is not newer than the current version",
                ));
            }
        }
        PackageAction::Hold | PackageAction::Unhold => {
            if p.to.is_some() {
                return Err(Error::new(
                    "unexpected_to",
                    "only upgrade has a target version",
                ));
            }
            // `from` must still be a valid version.
            pezate_pkgver::compare(ctx.format, &p.from, &p.from)
                .map_err(|e| Error::new("bad_version", e.to_string()))?;
        }
    }
    if p.cves.len() > MAX_CVES {
        return Err(Error::new("too_many_cves", format!("over {MAX_CVES} CVEs")));
    }
    for c in &p.cves {
        check_cve(c)?;
    }
    Ok(())
}

fn check_file(f: &FileStep) -> Result<(), Error> {
    check_path(&f.path)?;
    if f.path.ends_with('/') {
        return Err(Error::new("bad_path", "a file path must not end with /"));
    }
    if UNIT_DIRS.iter().any(|d| f.path.starts_with(d)) {
        return Err(Error::new(
            "unit_dir",
            "systemd units and drop-ins can only be changed by a unit step",
        ));
    }
    if let Some(h) = &f.before_sha256 {
        check_sha256("bad_before_sha256", h)?;
    }
    if f.content.len() > MAX_FILE_CONTENT {
        return Err(Error::new(
            "file_too_large",
            format!("over {MAX_FILE_CONTENT} bytes"),
        ));
    }
    Ok(())
}

fn check_check(c: &CheckStep) -> Result<(), Error> {
    if c.kind == CheckKind::Http {
        return Err(Error::new(
            "http_check_removed",
            "http checks are health-check profiles; name one with config_test",
        ));
    }
    // Exactly the fields the kind needs, and no others.
    let has = (
        c.name.is_some(),
        c.port.is_some(),
        c.url.is_some() || c.expect.is_some(),
        c.profile.is_some(),
    );
    let ok = match c.kind {
        CheckKind::UnitActive | CheckKind::UnitInactive => has == (true, false, false, false),
        CheckKind::Port => has == (false, true, false, false),
        CheckKind::ConfigTest => has == (false, false, false, true),
        CheckKind::Http => false,
    };
    if !ok {
        return Err(Error::new(
            "bad_check_fields",
            "fields do not match the check kind",
        ));
    }
    if let Some(n) = &c.name {
        check_unit_name(n)?;
    }
    if let Some(p) = c.port {
        if p == 0 {
            return Err(Error::new("bad_port", "port 0"));
        }
    }
    if let Some(p) = &c.profile {
        if !is_healthcheck_profile(p) {
            return Err(Error::new(
                "bad_healthcheck_profile",
                format!("1 to {MAX_PROFILE_LEN} bytes of [a-z0-9_-], not starting with -"),
            ));
        }
    }
    Ok(())
}

fn check_script(s: &ScriptStep) -> Result<(), Error> {
    if s.canon_version != LEVEL_B_CANON_VERSION {
        return Err(Error::new(
            "bad_canon_version",
            format!("canon_version must be {LEVEL_B_CANON_VERSION}"),
        ));
    }
    check_sha256("bad_canon_sha256", &s.canon_sha256)?;
    check_sha256("bad_human_sha256", &s.human_sha256)?;
    for (code, n) in [
        ("bad_canon_bytes", s.canon_bytes),
        ("bad_human_bytes", s.human_bytes),
    ] {
        if n == 0 || n > MAX_SCRIPT_BYTES as u64 {
            return Err(Error::new(
                code,
                format!("must be 1 to {MAX_SCRIPT_BYTES} bytes"),
            ));
        }
    }
    if s.data.len() > MAX_DATA_SECTIONS {
        return Err(Error::new(
            "too_many_data_sections",
            format!("over {MAX_DATA_SECTIONS} data sections"),
        ));
    }
    for (k, d) in s.data.iter().enumerate() {
        if d.name != format!("d{}", k + 1) {
            return Err(Error::new(
                "bad_data_name",
                "data sections must be named d1, d2, ... in order",
            ));
        }
        check_sha256("bad_data_sha256", &d.sha256)?;
        if d.bytes > MAX_DATA_BYTES as u64 {
            return Err(Error::new(
                "data_section_too_large",
                format!("over {MAX_DATA_BYTES} bytes"),
            ));
        }
        // The canonical writer keeps one section per distinct body, so two
        // sections with the same content are never canonical.
        if s.data[..k].iter().any(|e| e.sha256 == d.sha256) {
            return Err(Error::new(
                "duplicate_data_sha256",
                "two data sections have the same hash",
            ));
        }
    }
    Ok(())
}

/// The limits over all script steps: how many, and the size of the bundle
/// that carries their scripts and data. Runs after every step passed
/// [`check_script`], so each size is already bounded and the sum cannot
/// overflow.
fn check_script_totals(steps: &[Step]) -> Result<(), Error> {
    let mut count = 0;
    let mut total: u64 = 0;
    for (i, step) in steps.iter().enumerate() {
        let Step::LevelB(s) = step else {
            continue;
        };
        count += 1;
        if count > MAX_SCRIPT_STEPS {
            return Err(Error::new(
                "too_many_level_b_steps",
                format!("over {MAX_SCRIPT_STEPS} Level-B steps; use fewer Level-B steps"),
            )
            .at(i));
        }
        total += s.canon_bytes + s.human_bytes + s.data.iter().map(|d| d.bytes).sum::<u64>();
        if total > MAX_SCRIPT_BUNDLE_BYTES {
            return Err(Error::new(
                "script_bundle_too_large",
                format!(
                    "the scripts and data sections of all Level-B steps are over \
                     {MAX_SCRIPT_BUNDLE_BYTES} bytes; use fewer Level-B steps"
                ),
            )
            .at(i));
        }
    }
    Ok(())
}

/// Is `s` a well-formed plan id: `pp-` and `[a-z0-9-]`, at most 64 bytes.
/// Shared with the socket protocol so both apply the same rule.
pub fn is_plan_id(s: &str) -> bool {
    s.len() <= 64
        && s.len() > 3
        && s.starts_with("pp-")
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Is `s` `sha256:` followed by 64 lowercase hex digits.
pub fn is_sha256(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

fn check_plan_id(s: &str) -> Result<(), Error> {
    if is_plan_id(s) {
        Ok(())
    } else {
        Err(Error::new(
            "bad_plan_id",
            "plan_id must be pp- and [a-z0-9-], at most 64",
        ))
    }
}

fn check_hex(code: &'static str, s: &str, len: usize) -> Result<(), Error> {
    if s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(Error::new(
            code,
            format!("must be {len} lowercase hex digits"),
        ))
    }
}

fn check_sha256(code: &'static str, s: &str) -> Result<(), Error> {
    match s.strip_prefix("sha256:") {
        Some(h) => check_hex(code, h, 64),
        None => Err(Error::new(code, "must start with sha256:")),
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` with plausible ranges.
fn check_time(code: &'static str, s: &str) -> Result<(), Error> {
    let b = s.as_bytes();
    let shape = b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit());
    if !shape {
        return Err(Error::new(code, "must be YYYY-MM-DDTHH:MM:SSZ"));
    }
    let n = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap_or(u32::MAX);
    let (mo, d, h, mi, se) = (n(5..7), n(8..10), n(11..13), n(14..16), n(17..19));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 {
        return Err(Error::new(code, "date or time out of range"));
    }
    Ok(())
}

/// Seconds since 1970 for a time already checked by [`check_time`] (or
/// by the stricter `fields::is_time`).
pub(crate) fn epoch_seconds(s: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().unwrap_or(0);
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + n(11..13) * 3600 + n(14..16) * 60 + n(17..19)
}

/// Is `s` a CVE id: `CVE-`, four digits, `-`, four or more digits, at most
/// 32 bytes. Shared with the advisory feed so both apply the same rule.
pub fn is_cve(s: &str) -> bool {
    s.len() <= 32
        && s.strip_prefix("CVE-").is_some_and(|rest| {
            let mut parts = rest.splitn(2, '-');
            let year = parts.next().unwrap_or("");
            let num = parts.next().unwrap_or("");
            year.len() == 4
                && year.bytes().all(|c| c.is_ascii_digit())
                && num.len() >= 4
                && num.bytes().all(|c| c.is_ascii_digit())
        })
}

/// The CVEs of a fixed-operation step: 1 to [`MAX_CVES`], each a CVE id.
/// A fixed operation is a mitigation, so it must name what it mitigates.
pub(crate) fn check_cve_list(cves: &[String]) -> Result<(), Error> {
    if cves.is_empty() {
        return Err(Error::new("no_cves", "a fixed operation needs its CVEs"));
    }
    if cves.len() > MAX_CVES {
        return Err(Error::new("too_many_cves", format!("over {MAX_CVES} CVEs")));
    }
    cves.iter().try_for_each(|c| check_cve(c))
}

fn check_cve(s: &str) -> Result<(), Error> {
    if is_cve(s) {
        Ok(())
    } else {
        Err(Error::new("bad_cve", "must be CVE-YYYY-NNNN"))
    }
}

/// systemd unit names: `[A-Za-z0-9:_.\-@]`, one of the allowed suffixes.
///
/// Public because the configuration crate (`pezate-config`) uses the same
/// rule for `allow.units`, so a configured unit can match a unit in a
/// procedure.
pub fn check_unit_name(s: &str) -> Result<(), Error> {
    const SUFFIXES: &[&str] = &[".service", ".socket", ".timer", ".path", ".target"];
    let ok = s.len() <= 255
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'-' | b'@'))
        && !s.starts_with(['.', '-'])
        && SUFFIXES.iter().any(|x| s.len() > x.len() && s.ends_with(x));
    if ok {
        Ok(())
    } else {
        Err(Error::new(
            "bad_unit_name",
            "not an allowed systemd unit name",
        ))
    }
}

/// Absolute, normalised path of plain ASCII: no empty, `.` or `..`
/// components and no characters a shell or a terminal would treat specially.
/// A trailing `/` marks a directory.
///
/// Public because the configuration crate (`pezate-config`) uses the same
/// rule for its paths, so a configured path can match a path in a
/// procedure.
pub fn check_path(s: &str) -> Result<(), Error> {
    if s.len() > MAX_PATH || !s.starts_with('/') || s == "/" {
        return Err(Error::new("bad_path", "must be absolute and not /"));
    }
    if !s.bytes().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, b'/' | b'.' | b'_' | b'-' | b'+' | b'@' | b':' | b',')
    }) {
        return Err(Error::new("bad_path", "character not allowed in a path"));
    }
    let body = s.strip_suffix('/').unwrap_or(s);
    for comp in body[1..].split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(Error::new("bad_path", "path is not normalised"));
        }
    }
    Ok(())
}

/// A health-check profile name: 1 to [`MAX_PROFILE_LEN`] bytes of
/// lowercase ASCII letters, digits, `_` and `-`, not starting with `-`.
/// Such a name needs no systemd escaping, so it is the unit's instance
/// name as it is.
pub fn is_healthcheck_profile(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PROFILE_LEN
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The unit template for health-check profiles without network.
pub const HEALTHCHECK_UNIT_PREFIX: &str = "pezate-healthcheck@";
/// The unit template for health-check profiles that reach loopback.
pub const HEALTHCHECK_NET_UNIT_PREFIX: &str = "pezate-healthcheck-net@";

/// The unit that runs `profile`: `pezate-healthcheck@<profile>.service`,
/// or `pezate-healthcheck-net@<profile>.service` when `net`. `None` when
/// the name fails [`is_healthcheck_profile`].
pub fn healthcheck_unit_name(profile: &str, net: bool) -> Option<String> {
    if !is_healthcheck_profile(profile) {
        return None;
    }
    let prefix = if net {
        HEALTHCHECK_NET_UNIT_PREFIX
    } else {
        HEALTHCHECK_UNIT_PREFIX
    };
    Some(format!("{prefix}{profile}.service"))
}

/// The reverse of [`healthcheck_unit_name`]: the profile and whether it is
/// the network template, for a unit name built exactly that way.
pub fn parse_healthcheck_unit(unit: &str) -> Option<(&str, bool)> {
    let body = unit.strip_suffix(".service")?;
    let (profile, net) = if let Some(p) = body.strip_prefix(HEALTHCHECK_NET_UNIT_PREFIX) {
        (p, true)
    } else {
        (body.strip_prefix(HEALTHCHECK_UNIT_PREFIX)?, false)
    };
    is_healthcheck_profile(profile).then_some((profile, net))
}
