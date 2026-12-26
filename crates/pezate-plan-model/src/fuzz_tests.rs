// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Deterministic fuzz-style tests for parsing and validation.
//!
//! The input comes from an AI planner and is untrusted. These tests feed
//! mutated and generated documents to [`parse`] and [`validate`] and check
//! that they never panic or hang, that only the exact canonical bytes are
//! accepted, and that hashing is stable. A fixed-seed xorshift generator
//! keeps every run identical, with no extra dependencies.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use pezate_pkgver::Format;
use serde_json::Value;

use super::*;
use crate::validate::MAX_VALIDITY_SECS;

const DEB: Context = Context {
    format: Format::Deb,
};
const RPM: Context = Context {
    format: Format::Rpm,
};

/// Longest CPU time a single case may use before it counts as a hang.
///
/// CPU time, not wall-clock time: on a loaded machine (a CI runner, the
/// whole workspace tested in parallel) a case that needs 0.1 s of CPU can
/// wait seconds for it, while a real blow-up (quadratic or worse work on a
/// large input) uses the CPU itself and is still caught. The largest case
/// (`limit_max_bytes`, 1 MiB) uses about 0.7 s in a debug build, idle or
/// with a load average near 100 (where it took 5.5 s of wall-clock time),
/// so this leaves room; quadratic work on that input would take minutes.
const CASE_LIMIT: Duration = Duration::from_secs(5);

/// Wall-clock limit, used only where the thread's CPU time cannot be read.
const CASE_WALL_LIMIT: Duration = Duration::from_secs(60);

/// CPU time used so far by the calling thread (user and system), from
/// `/proc/thread-self/stat`; `None` where that cannot be read.
fn thread_cpu() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/thread-self/stat").ok()?;
    // The command name may contain spaces and ')'; the fields after the
    // last ')' start with field 3 (state). utime and stime are fields 14
    // and 15, in clock ticks of USER_HZ, which is 100 in the Linux ABI.
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let mut f = rest.split_ascii_whitespace().skip(11);
    let utime: u64 = f.next()?.parse().ok()?;
    let stime: u64 = f.next()?.parse().ok()?;
    Some(Duration::from_millis((utime + stime).saturating_mul(10)))
}

/// Codes `parse` may return.
const PARSE_CODES: &[&str] = &["too_large", "too_deep", "bad_json", "not_canonical"];

/// Codes `validate` may return (read from validate.rs).
const VALIDATE_CODES: &[&str] = &[
    "bad_schema",
    "bad_plan_id",
    "bad_host_id",
    "bad_created_at",
    "bad_expires_at",
    "bad_inventory_hash",
    "bad_osv_upstream_old_hours",
    "bad_affected_not_planned",
    "bad_fixed_unverified",
    "bad_to_replaced",
    "explain_too_large",
    "no_steps",
    "too_many_steps",
    "first_not_snapshot",
    "snapshot_not_first",
    "check_needs_unit_active",
    "unit_active_and_inactive",
    "duplicate_health_check",
    "too_many_health_checks",
    "bad_package_name",
    "missing_to",
    "bad_version",
    "not_newer",
    "unexpected_to",
    "too_many_cves",
    "bad_cve",
    "bad_path",
    "unit_dir",
    "bad_before_sha256",
    "file_too_large",
    "bad_check_fields",
    "bad_unit_name",
    "unit_action_not_in_level_a",
    "bad_port",
    "http_check_removed",
    "bad_healthcheck_profile",
    "bad_canon_version",
    "bad_canon_sha256",
    "bad_human_sha256",
    "bad_canon_bytes",
    "bad_human_bytes",
    "too_many_data_sections",
    "bad_data_name",
    "bad_data_sha256",
    "data_section_too_large",
    "duplicate_data_sha256",
    "too_many_level_b_steps",
    "no_cves",
    "fixed_key_not_in_table",
    "bad_fixed_value",
    "fixed_value_not_allowed",
    "duplicate_fixed_key",
    "too_many_fixed_steps",
    "sshd_option_needs_reload",
    "script_bundle_too_large",
];

/// Copy of the private list in validate.rs, so generated file steps avoid it.
const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/",
    "/run/systemd/",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/usr/local/lib/systemd/",
];

// ---------------------------------------------------------------------------
// Random numbers

/// xorshift64*: small, fast and the same on every platform.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng((seed ^ 0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// 0..n, n > 0.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// lo..=hi.
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.next() % den < num
    }

    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

// ---------------------------------------------------------------------------
// The probe: every input goes through here

#[derive(Default, Debug)]
struct Stats {
    cases: usize,
    rejected: usize,
    accepted_valid: usize,
    accepted_invalid: usize,
}

enum Outcome {
    Rejected,
    AcceptedValid,
    AcceptedInvalid,
}

impl Stats {
    fn add(&mut self, o: Outcome) {
        self.cases += 1;
        match o {
            Outcome::Rejected => self.rejected += 1,
            Outcome::AcceptedValid => self.accepted_valid += 1,
            Outcome::AcceptedInvalid => self.accepted_invalid += 1,
        }
    }
}

fn show(input: &[u8]) -> String {
    const MAX: usize = 4000;
    if input.len() <= MAX {
        input.escape_ascii().to_string()
    } else {
        format!("{}... ({} bytes)", input[..MAX].escape_ascii(), input.len())
    }
}

fn check_validate_err(e: &Error, p: &Procedure) {
    assert!(VALIDATE_CODES.contains(&e.code), "unknown code {}", e.code);
    if let Some(i) = e.step {
        assert!(i < p.steps.len(), "step index {i} out of range");
    }
}

/// Parse and validate `input`, checking the crate's contract:
///
/// - `parse` and `validate` do not panic and are deterministic;
/// - a refusal carries one of the documented parse codes;
/// - an accepted input is valid UTF-8 and equals `canonical(parsed)` byte for
///   byte (the documented contract of [`parse`]);
/// - `hash` is stable and equals `hash_bytes(input)`.
fn probe_inner(input: &[u8]) -> Outcome {
    match (parse(input), parse(input)) {
        (Ok(p), Ok(q)) => {
            assert_eq!(p, q, "parse is not deterministic");
            assert!(std::str::from_utf8(input).is_ok(), "accepted bad UTF-8");
            let again = canonical(&p).unwrap();
            assert!(again.as_slice() == input, "accepted non-canonical input");
            let h = hash(&p).unwrap();
            assert_eq!(h, hash(&q).unwrap(), "hash is not stable");
            assert_eq!(h, hash_bytes(input), "hash differs from hash of input");
            assert!(is_sha256(&h));
            for s in &p.steps {
                assert_eq!(step_hash(s).unwrap(), step_hash(s).unwrap());
            }
            let a = validate(&p, &DEB);
            assert_eq!(a, validate(&p, &DEB), "validate is not deterministic");
            if let Err(e) = &validate(&p, &RPM) {
                check_validate_err(e, &p);
            }
            match a {
                Ok(()) => Outcome::AcceptedValid,
                Err(e) => {
                    check_validate_err(&e, &p);
                    Outcome::AcceptedInvalid
                }
            }
        }
        (Err(a), Err(b)) => {
            assert_eq!(a, b, "parse error is not deterministic");
            assert!(PARSE_CODES.contains(&a.code), "unknown code {}", a.code);
            assert!(a.step.is_none());
            Outcome::Rejected
        }
        _ => panic!("parse is not deterministic"),
    }
}

/// [`probe_inner`] with a reproducer on panic and a time limit.
fn probe(label: &str, input: &[u8]) -> Outcome {
    let start = Instant::now();
    let cpu_start = thread_cpu();
    let r = catch_unwind(AssertUnwindSafe(|| probe_inner(input)));
    let cpu = cpu_start
        .zip(thread_cpu())
        .map(|(a, b)| b.saturating_sub(a));
    let took = start.elapsed();
    match r {
        Ok(o) => {
            match cpu {
                Some(cpu) => assert!(
                    cpu < CASE_LIMIT,
                    "{label}: used {cpu:?} of CPU ({took:?} in all) on input {}",
                    show(input)
                ),
                None => assert!(
                    took < CASE_WALL_LIMIT,
                    "{label}: took {took:?} on input {}",
                    show(input)
                ),
            }
            o
        }
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            panic!("{label}: panic ({msg}) on input {}", show(input));
        }
    }
}

/// Validate a procedure built in memory (no JSON), checking for panics.
fn probe_struct(label: &str, p: &Procedure) {
    let r = catch_unwind(AssertUnwindSafe(|| {
        for ctx in [DEB, RPM] {
            let a = validate(p, &ctx);
            assert_eq!(a, validate(p, &ctx));
            if let Err(e) = &a {
                check_validate_err(e, p);
            }
        }
        let b = canonical(p).unwrap();
        // Whatever validate says, the canonical bytes parse back to the
        // same procedure unless they are too large.
        if b.len() <= MAX_BYTES {
            assert_eq!(&parse(&b).unwrap(), p);
        }
    }));
    if r.is_err() {
        panic!("{label}: panic on procedure {p:?}");
    }
}

// ---------------------------------------------------------------------------
// Samples

fn sha(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn check(kind: CheckKind) -> CheckStep {
    CheckStep {
        kind,
        name: None,
        port: None,
        url: None,
        expect: None,
        profile: None,
    }
}

fn header(steps: Vec<Step>, explain: Option<String>) -> Procedure {
    Procedure {
        schema: SCHEMA.to_string(),
        plan_id: "pp-20261121-0001".to_string(),
        host_id: "0123456789abcdef0123456789abcdef".to_string(),
        created_at: "2026-11-21T03:00:00Z".to_string(),
        expires_at: "2026-11-22T03:00:00Z".to_string(),
        inventory_hash: sha('a'),
        steps,
        explain,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

/// Every step kind, every check kind, optional fields both present and
/// absent, and strings that need escaping.
fn sample_full() -> Procedure {
    header(
        vec![
            Step::Snapshot {},
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: "openssl".into(),
                from: "3.0.13-0ubuntu3.4".into(),
                to: Some("3.0.13-0ubuntu3.5".into()),
                cves: vec!["CVE-2026-12345".into(), "CVE-2026-0001".into()],
            }),
            Step::Package(PackageStep {
                action: PackageAction::Hold,
                name: "libc6".into(),
                from: "2.39-0ubuntu8".into(),
                to: None,
                cves: vec![],
            }),
            Step::Unit(UnitStep {
                action: UnitAction::Reload,
                name: "nginx.service".into(),
            }),
            Step::File(FileStep {
                path: "/etc/nginx/conf.d/security.conf".into(),
                before_sha256: Some(sha('b')),
                content:
                    "server_tokens off;\n\t# \"q\" \\ /\u{0}\u{1f}\u{7f}\u{e9}\u{2028}\u{1f600}\n"
                        .into(),
            }),
            Step::File(FileStep {
                path: "/etc/new.conf".into(),
                before_sha256: None,
                content: String::new(),
            }),
            Step::Check(CheckStep {
                name: Some("nginx.service".into()),
                ..check(CheckKind::UnitActive)
            }),
            Step::Check(CheckStep {
                port: Some(443),
                ..check(CheckKind::Port)
            }),
            Step::Check(CheckStep {
                profile: Some("nginx".into()),
                ..check(CheckKind::ConfigTest)
            }),
            Step::Check(CheckStep {
                profile: Some("web_1-tls".into()),
                ..check(CheckKind::ConfigTest)
            }),
            Step::LevelB(ScriptStep {
                canon_version: LEVEL_B_CANON_VERSION.into(),
                canon_sha256: sha('c'),
                canon_bytes: 1200,
                human_sha256: sha('f'),
                human_bytes: 900,
                data: vec![
                    DataRef {
                        name: "d1".into(),
                        sha256: sha('d'),
                        bytes: 0,
                    },
                    DataRef {
                        name: "d2".into(),
                        sha256: sha('e'),
                        bytes: MAX_DATA_BYTES as u64,
                    },
                ],
            }),
            Step::SshdOption(SshdOptionStep {
                key: "Ciphers".into(),
                value: "-chacha20-poly1305@openssh.com,aes128-cbc".into(),
                cves: vec!["CVE-2023-48795".into()],
            }),
            Step::Sysctl(SysctlStep {
                key: "kernel.perf_event_paranoid".into(),
                value: "3".into(),
                cves: vec!["CVE-2026-0002".into()],
            }),
            Step::ModuleBlock(ModuleBlockStep {
                module: "n_hdlc".into(),
                cves: vec!["CVE-2017-2636".into()],
            }),
            Step::Unit(UnitStep {
                action: UnitAction::Reload,
                name: "ssh.service".into(),
            }),
            Step::Check(CheckStep {
                name: Some("ssh.service".into()),
                ..check(CheckKind::UnitActive)
            }),
        ],
        Some("Upgrade \"openssl\"\n\u{e9}\u{1f600} [x] {y}".into()),
    )
}

/// A small procedure, for truncation at every length.
fn sample_small() -> Procedure {
    header(
        vec![
            Step::Snapshot {},
            Step::Unit(UnitStep {
                action: UnitAction::Restart,
                name: "a.service".into(),
            }),
            Step::Check(CheckStep {
                name: Some("a.service".into()),
                ..check(CheckKind::UnitActive)
            }),
        ],
        None,
    )
}

/// Canonical procedures that pass validation, used as mutation seeds.
fn seeds() -> Vec<Vec<u8>> {
    let mut rng = Rng::new(7);
    let mut out = vec![
        canonical(&sample_full()).unwrap(),
        canonical(&sample_small()).unwrap(),
    ];
    for _ in 0..6 {
        out.push(canonical(&gen_procedure(&mut rng, 12)).unwrap());
    }
    for b in &out {
        let p = parse(b).unwrap();
        validate(&p, &DEB).unwrap();
    }
    out
}

#[test]
fn samples_are_valid() {
    for p in [sample_full(), sample_small()] {
        let b = canonical(&p).unwrap();
        assert_eq!(parse(&b).unwrap(), p);
        validate(&p, &DEB).unwrap();
        validate(&p, &RPM).unwrap_or_else(|e| assert_eq!(e.code, "bad_version"));
    }
}

// ---------------------------------------------------------------------------
// Generators of valid procedures

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX: &[u8] = b"0123456789abcdef";

/// Characters that exercise escaping: quotes, backslash, controls, DEL,
/// non-ASCII, line separators, BOM, non-characters and astral planes.
const ODD_CHARS: &[char] = &[
    '"',
    '\\',
    '/',
    '\n',
    '\r',
    '\t',
    '\u{0}',
    '\u{1}',
    '\u{8}',
    '\u{c}',
    '\u{1b}',
    '\u{1f}',
    '\u{7f}',
    '\u{80}',
    '\u{a0}',
    '\u{e9}',
    '\u{2028}',
    '\u{2029}',
    '\u{202e}',
    '\u{feff}',
    '\u{fffd}',
    '\u{ffff}',
    '\u{10000}',
    '\u{1f600}',
    '\u{10ffff}',
    '[',
    ']',
    '{',
    '}',
];

fn rand_from(rng: &mut Rng, set: &[u8], len: usize) -> String {
    (0..len).map(|_| *rng.pick(set) as char).collect()
}

fn rand_text(rng: &mut Rng, max: usize) -> String {
    let len = rng.range(0, max);
    (0..len)
        .map(|_| {
            if rng.chance(3, 10) {
                *rng.pick(ODD_CHARS)
            } else {
                (0x20 + rng.below(0x5f) as u8) as char
            }
        })
        .collect()
}

fn rand_sha(rng: &mut Rng) -> String {
    format!("sha256:{}", rand_from(rng, HEX, 64))
}

/// `[a-z0-9-]` unit-name-safe component.
fn rand_unit(rng: &mut Rng) -> String {
    const REST: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:_.-@";
    const SUFFIXES: &[&str] = &[".service", ".socket", ".timer", ".path", ".target"];
    let mut s = rand_from(rng, ALNUM, 1);
    let n = rng.range(0, 30);
    s.push_str(&rand_from(rng, REST, n));
    let suffix = rng.pick::<&str>(SUFFIXES);
    s.push_str(suffix);
    s
}

fn rand_component(rng: &mut Rng) -> String {
    const SET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+@:,";
    loop {
        let n = rng.range(1, 12);
        let c = rand_from(rng, SET, n);
        if c != "." && c != ".." {
            return c;
        }
    }
}

fn rand_path(rng: &mut Rng) -> String {
    loop {
        let mut s = String::new();
        for _ in 0..rng.range(1, 5) {
            s.push('/');
            s.push_str(&rand_component(rng));
        }
        if !UNIT_DIRS.iter().any(|d| s.starts_with(d)) {
            return s;
        }
    }
}

/// Civil date from days since 1970 (Howard Hinnant's algorithm), written
/// independently of the crate so the two can be compared.
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn timestamp(secs: i64) -> String {
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

/// Seconds from 1970-01-01 up to just before 9999-12-25.
fn rand_epoch(rng: &mut Rng) -> i64 {
    const MAX: u64 = 253_402_300_799 - 8 * 86_400;
    if rng.chance(1, 2) {
        // Around now, where real procedures live.
        1_700_000_000 + (rng.next() % 400_000_000) as i64
    } else {
        (rng.next() % MAX) as i64
    }
}

/// (from, to) pairs valid in both formats, `from < to`.
const VERSIONS: &[(&str, &str)] = &[
    ("1.0-1", "1.0-2"),
    ("1.2.3", "1.2.4"),
    ("2.39-0ubuntu8", "2.39-0ubuntu8.1"),
    ("1:2.0-1", "1:2.1-1"),
    ("9.6p1-3", "9.7p1-1"),
];
const PACKAGES: &[&str] = &[
    "openssl",
    "nginx",
    "libc6",
    "python3-urllib3",
    "bash",
    "g++",
];

fn gen_check(rng: &mut Rng, kind: CheckKind) -> CheckStep {
    match kind {
        CheckKind::UnitActive | CheckKind::UnitInactive => CheckStep {
            name: Some(rand_unit(rng)),
            ..check(kind)
        },
        CheckKind::Port => CheckStep {
            port: Some(rng.range(1, 65535) as u16),
            ..check(kind)
        },
        CheckKind::ConfigTest => {
            const FIRST: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
            const REST: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
            let mut name = rand_from(rng, FIRST, 1);
            let n = rng.range(0, MAX_PROFILE_LEN - 1);
            name.push_str(&rand_from(rng, REST, n));
            CheckStep {
                profile: Some(name),
                ..check(kind)
            }
        }
        // Never generated: always refused.
        CheckKind::Http => check(kind),
    }
}

fn gen_step(rng: &mut Rng) -> Step {
    match rng.below(5) {
        0 => {
            let (from, to) = *rng.pick(VERSIONS);
            let action = *rng.pick(&[
                PackageAction::Upgrade,
                PackageAction::Hold,
                PackageAction::Unhold,
            ]);
            let cves = (0..rng.range(0, 4))
                .map(|_| {
                    let n = rng.range(4, 23);
                    format!(
                        "CVE-{}-{}",
                        rng.range(1999, 2099),
                        rand_from(rng, b"0123456789", n)
                    )
                })
                .collect();
            Step::Package(PackageStep {
                action,
                name: rng.pick(PACKAGES).to_string(),
                from: from.into(),
                to: (action == PackageAction::Upgrade).then(|| to.to_string()),
                cves,
            })
        }
        1 => Step::Unit(UnitStep {
            action: *rng.pick(&[UnitAction::Restart, UnitAction::Reload, UnitAction::Stop]),
            name: rand_unit(rng),
        }),
        2 => Step::File(FileStep {
            path: rand_path(rng),
            before_sha256: rng.chance(1, 2).then(|| rand_sha(rng)),
            content: if rng.chance(1, 50) {
                rand_text(rng, 4000)
            } else {
                rand_text(rng, 80)
            },
        }),
        3 => {
            let kind = *rng.pick(&[
                CheckKind::UnitActive,
                CheckKind::UnitInactive,
                CheckKind::Port,
                CheckKind::ConfigTest,
            ]);
            Step::Check(gen_check(rng, kind))
        }
        _ => gen_script(rng),
    }
}

/// A random valid script step. At most a quarter of
/// [`MAX_SCRIPT_BUNDLE_BYTES`], so [`MAX_SCRIPT_STEPS`] of them always fit.
fn gen_script(rng: &mut Rng) -> Step {
    let size = |rng: &mut Rng, max: usize| -> u64 {
        match rng.below(4) {
            0 => max as u64,
            _ => rng.range(0, max) as u64,
        }
    };
    let n = rng.range(0, 8);
    let mut data: Vec<DataRef> = Vec::with_capacity(n);
    while data.len() < n {
        let sha256 = rand_sha(rng);
        if data.iter().any(|d| d.sha256 == sha256) {
            continue;
        }
        data.push(DataRef {
            name: format!("d{}", data.len() + 1),
            sha256,
            bytes: size(rng, MAX_DATA_BYTES),
        });
    }
    Step::LevelB(ScriptStep {
        canon_version: LEVEL_B_CANON_VERSION.to_string(),
        canon_sha256: rand_sha(rng),
        canon_bytes: size(rng, MAX_SCRIPT_BYTES).max(1),
        human_sha256: rand_sha(rng),
        human_bytes: size(rng, MAX_SCRIPT_BYTES).max(1),
        data,
    })
}

/// Whether `step` checks a unit active that `steps` checks inactive, or
/// the other way round (refused: `unit_active_and_inactive`).
fn unit_checks_clash(steps: &[Step], step: &Step) -> bool {
    let Step::Check(c) = step else {
        return false;
    };
    let other = match c.kind {
        CheckKind::UnitActive => CheckKind::UnitInactive,
        CheckKind::UnitInactive => CheckKind::UnitActive,
        _ => return false,
    };
    steps
        .iter()
        .any(|s| matches!(s, Step::Check(o) if o.kind == other && o.name == c.name))
}

/// Whether `step` is a `config_test` check that `steps` cannot take:
/// its profile is already named (refused: `duplicate_health_check`), or
/// [`MAX_HEALTH_CHECKS`] are already there (`too_many_health_checks`).
fn health_check_over(steps: &[Step], step: &Step) -> bool {
    let Step::Check(c) = step else {
        return false;
    };
    if c.kind != CheckKind::ConfigTest {
        return false;
    }
    let named: Vec<&Option<String>> = steps
        .iter()
        .filter_map(|s| match s {
            Step::Check(o) if o.kind == CheckKind::ConfigTest => Some(&o.profile),
            _ => None,
        })
        .collect();
    named.len() >= MAX_HEALTH_CHECKS || named.contains(&&c.profile)
}

/// A random procedure that should pass validation. `max_steps` bounds the
/// usual size; now and then it goes all the way to [`MAX_STEPS`].
fn gen_procedure(rng: &mut Rng, max_steps: usize) -> Procedure {
    let n = if rng.chance(1, 50) {
        MAX_STEPS
    } else {
        rng.range(1, max_steps)
    };
    let mut steps = vec![Step::Snapshot {}];
    while steps.len() < n {
        let step = gen_step(rng);
        let scripts = steps
            .iter()
            .filter(|s| matches!(s, Step::LevelB(_)))
            .count();
        if matches!(step, Step::LevelB(_)) && scripts == MAX_SCRIPT_STEPS {
            continue;
        }
        if unit_checks_clash(&steps, &step) || health_check_over(&steps, &step) {
            continue;
        }
        steps.push(step);
    }
    let needs_unit = steps
        .iter()
        .any(|s| matches!(s, Step::Check(c) if c.kind == CheckKind::Port));
    let has_unit = steps
        .iter()
        .any(|s| matches!(s, Step::Check(c) if c.kind == CheckKind::UnitActive));
    if needs_unit && !has_unit {
        let mut unit = Step::Check(gen_check(rng, CheckKind::UnitActive));
        while unit_checks_clash(&steps, &unit) {
            unit = Step::Check(gen_check(rng, CheckKind::UnitActive));
        }
        if steps.len() < MAX_STEPS {
            steps.push(unit);
        } else {
            let i = rng.range(1, steps.len() - 1);
            steps[i] = unit;
        }
    }
    let created = rand_epoch(rng);
    let valid = match rng.below(4) {
        0 => MAX_VALIDITY_SECS,
        1 => 1,
        _ => rng.range(1, MAX_VALIDITY_SECS as usize) as i64,
    };
    let plan_len = rng.range(1, 61);
    // A third carry the planner's list of affected packages left out:
    // names no generated step uses, the cut-off and the limits included.
    let affected_not_planned = rng.chance(1, 3).then(|| gen_not_planned(rng));
    // A third mark some of their upgrade steps as not compared with the
    // fixed version (written only when one is marked).
    let mut fixed_unverified = Vec::new();
    if rng.chance(1, 3) {
        for (i, s) in steps.iter().enumerate() {
            let upgrade = matches!(s, Step::Package(p) if p.action == PackageAction::Upgrade);
            if upgrade && rng.chance(1, 2) {
                fixed_unverified.push(i);
            }
        }
    }
    // A third record a replaced target for some upgrade steps.
    let mut to_replaced = Vec::new();
    if rng.chance(1, 3) {
        for (i, s) in steps.iter().enumerate() {
            let Step::Package(p) = s else { continue };
            let Some(to) = p.to.as_ref().filter(|_| p.action == PackageAction::Upgrade) else {
                continue;
            };
            if rng.chance(1, 2) {
                to_replaced.push(ToReplaced {
                    step: i,
                    proposed: format!("{to}~was"),
                    used: to.clone(),
                });
            }
        }
    }
    Procedure {
        schema: SCHEMA.to_string(),
        plan_id: format!(
            "pp-{}",
            rand_from(rng, b"abcdefghijklmnopqrstuvwxyz0123456789-", plan_len)
        ),
        host_id: rand_from(rng, HEX, 32),
        created_at: timestamp(created),
        expires_at: timestamp(created + valid),
        inventory_hash: rand_sha(rng),
        steps,
        explain: rng.chance(2, 3).then(|| rand_text(rng, 200)),
        // Half of them carry the planner's first-fill mark, so the round
        // trip covers the field both written and left out.
        notices_incomplete: rng.chance(1, 2),
        // A third carry the upstream-old mark, the limit included.
        osv_upstream_old_hours: rng.chance(1, 3).then(|| match rng.range(0, 4) {
            0 => MAX_UPSTREAM_OLD_HOURS,
            _ => rng.range(0, 1000) as u64,
        }),
        affected_not_planned,
        fixed_unverified,
        to_replaced,
    }
}

/// A valid [`AffectedNotPlanned`]: `unplanned-NNNN` names (never in
/// [`PACKAGES`], so no generated upgrade step names one), sorted, the
/// first [`MAX_NOT_PLANNED_LISTED`] of `total`.
fn gen_not_planned(rng: &mut Rng) -> AffectedNotPlanned {
    let total = match rng.below(4) {
        0 => MAX_NOT_PLANNED_TOTAL,
        1 => rng.range(1, MAX_NOT_PLANNED_LISTED + 1) as u64,
        _ => rng.range(1, 200) as u64,
    };
    let listed = (total as usize).min(MAX_NOT_PLANNED_LISTED);
    let mut n = 0;
    let packages = (0..listed)
        .map(|_| {
            n += rng.range(1, 50);
            NotPlannedPackage {
                name: format!("unplanned-{n:04}"),
                open_cves: match rng.below(4) {
                    0 => MAX_NOT_PLANNED_OPEN_CVES,
                    _ => rng.range(1, 30) as u64,
                },
            }
        })
        .collect();
    AffectedNotPlanned { total, packages }
}

// ---------------------------------------------------------------------------
// 2. Round trip of generated valid procedures

#[test]
fn round_trip_generated() {
    let start = Instant::now();
    let mut rng = Rng::new(2);
    let cases = 600;
    let mut marked = 0;
    for i in 0..cases {
        let p = gen_procedure(&mut rng, 16);
        let label = format!("round trip {i}");
        let ctx = if i % 2 == 0 { DEB } else { RPM };
        if let Err(e) = validate(&p, &ctx) {
            panic!("{label}: generated procedure refused: {e}: {p:?}");
        }
        let b = canonical(&p).unwrap();
        assert!(b.len() <= MAX_BYTES, "{label}: generator made too large");
        let back = match parse(&b) {
            Ok(back) => back,
            Err(e) => panic!("{label}: canonical bytes refused: {e}: {}", show(&b)),
        };
        assert_eq!(back, p, "{label}");
        // The mark is in the bytes exactly when it is set: `false` is
        // never written, so there is one form.
        let text = std::str::from_utf8(&b).unwrap();
        assert_eq!(
            text.contains("\"notices_incomplete\":true"),
            p.notices_incomplete,
            "{label}"
        );
        assert!(!text.contains("\"notices_incomplete\":false"), "{label}");
        marked += usize::from(p.notices_incomplete);
        validate(&back, &ctx).unwrap();
        assert_eq!(canonical(&back).unwrap(), b, "{label}");
        assert_eq!(hash(&back).unwrap(), hash_bytes(&b), "{label}");
        assert_eq!(hash(&back).unwrap(), hash(&p).unwrap(), "{label}");
        for (s, t) in back.steps.iter().zip(&p.steps) {
            assert_eq!(step_hash(s).unwrap(), step_hash(t).unwrap());
        }
        // And the full probe on the bytes.
        assert!(matches!(probe(&label, &b), Outcome::AcceptedValid));
    }
    assert!(marked > 0 && marked < cases, "marked {marked} of {cases}");
    eprintln!(
        "round_trip_generated: {cases} cases in {:?}",
        start.elapsed()
    );
}

#[test]
fn validity_window_matches_calendar() {
    // The crate's own date arithmetic against an independent one, across
    // leap years, month ends and centuries.
    let mut rng = Rng::new(3);
    let mut p = sample_small();
    for _ in 0..1000 {
        let created = rand_epoch(&mut rng);
        p.created_at = timestamp(created);
        p.expires_at = timestamp(created + MAX_VALIDITY_SECS);
        validate(&p, &DEB).unwrap_or_else(|e| panic!("{e}: {} {}", p.created_at, p.expires_at));
        p.expires_at = timestamp(created + MAX_VALIDITY_SECS + 1);
        assert_eq!(validate(&p, &DEB).unwrap_err().code, "bad_expires_at");
        p.expires_at = timestamp(created);
        assert_eq!(validate(&p, &DEB).unwrap_err().code, "bad_expires_at");
    }
}

// ---------------------------------------------------------------------------
// 1. Mutations of canonical procedures

const INTERESTING: &[u8] = &[
    b'{', b'}', b'[', b']', b'"', b':', b',', b'\\', b'0', b'1', b'-', b'+', b'e', b'E', b'.',
    b' ', b'\n', b'\t', b'\r', b'u', b'n', b't', b'f', 0x00, 0x01, 0x1f, 0x7f, 0x80, 0xbf, 0xc0,
    0xc1, 0xed, 0xf4, 0xf5, 0xfe, 0xff,
];

const BAD_UTF8: &[&[u8]] = &[
    b"\x80",
    b"\xbf",
    b"\xc0\x80",
    b"\xc1\xbf",
    b"\xe0\x80\x80",
    b"\xed\xa0\x80",
    b"\xed\xbf\xbf",
    b"\xf0\x80\x80\x80",
    b"\xf4\x90\x80\x80",
    b"\xf8\x88\x80\x80\x80",
    b"\xfe",
    b"\xff",
    b"\xc3",
    b"\xe2\x82",
];

const SNIPPETS: &[&[u8]] = &[
    b"null",
    b"true",
    b"false",
    b"0",
    b"-0",
    b"1e999",
    b"-1e999",
    b"18446744073709551616",
    b"340282366920938463463374607431768211456",
    b"99999999999999999999999999999999999999999999999999",
    b"1.5",
    b"1e2",
    b"0x10",
    b"NaN",
    b"Infinity",
    b"\"\"",
    b"[]",
    b"{}",
    b"\\u0000",
    b"\\ud800",
    b"\\udc00",
    b"\\ud83d\\ude00",
    b"\\u00e9",
    b"\\uZZZZ",
    b"\\x",
    b"\"op\":\"level_b\"",
    b"\"op\":\"snapshot\"",
    b",\"aa\":1",
    b"\"explain\":null",
];

/// Apply 1 to 4 random byte-level mutations.
fn mutate_bytes(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..rng.range(1, 4) {
        let len = b.len();
        let at = rng.below(len + 1);
        match rng.below(12) {
            0 if len > 0 => {
                let i = rng.below(len);
                b[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let i = rng.below(len);
                b[i] = rng.next() as u8;
            }
            2 if len > 0 => {
                let i = rng.below(len);
                b[i] = *rng.pick(INTERESTING);
            }
            3 => b.insert(at, *rng.pick(INTERESTING)),
            4 => b.insert(at, rng.next() as u8),
            5 if len > 0 => {
                let i = rng.below(len);
                let n = rng.range(1, (len - i).min(16));
                b.drain(i..i + n);
            }
            6 if len > 0 => {
                // Duplicate a slice in place.
                let i = rng.below(len);
                let n = rng.range(1, (len - i).min(64));
                let piece: Vec<u8> = b[i..i + n].to_vec();
                let to = rng.below(b.len() + 1);
                b.splice(to..to, piece);
            }
            7 => {
                let s = *rng.pick(BAD_UTF8);
                b.splice(at..at, s.iter().copied());
            }
            8 => {
                let s = *rng.pick(SNIPPETS);
                b.splice(at..at, s.iter().copied());
            }
            9 => {
                let d = rng.range(1, 24);
                let open = *rng.pick(b"[{");
                let close = if open == b'[' { b']' } else { b'}' };
                let mut nest = vec![open; d];
                if rng.chance(1, 2) {
                    nest.extend(std::iter::repeat_n(close, d));
                }
                b.splice(at..at, nest);
            }
            10 => {
                // A long run, as from a very long string.
                let n = rng.range(1, 4_000);
                let c = *rng.pick(b"a\\\"[ \x00");
                b.splice(at..at, std::iter::repeat_n(c, n));
            }
            _ => b.truncate(at),
        }
    }
    b
}

#[test]
fn byte_mutations() {
    let start = Instant::now();
    let seeds = seeds();
    let mut rng = Rng::new(1);
    let mut stats = Stats::default();
    for i in 0..8_000 {
        let seed = &seeds[i % seeds.len()];
        let m = mutate_bytes(&mut rng, seed);
        // A mutation inside a string can give another canonical document;
        // probe checks that anything accepted is exactly canonical.
        stats.add(probe(&format!("byte mutation {i}"), &m));
    }
    eprintln!("byte_mutations: {stats:?} in {:?}", start.elapsed());
}

#[test]
fn truncation_at_every_length() {
    let b = canonical(&sample_small()).unwrap();
    for n in 0..b.len() {
        assert!(matches!(probe("prefix", &b[..n]), Outcome::Rejected), "{n}");
        assert!(
            matches!(probe("suffix", &b[n + 1..]), Outcome::Rejected),
            "{n}"
        );
        // Drop one byte. Inside a string this can still be canonical.
        let mut d = b.clone();
        d.remove(n);
        probe("drop", &d);
    }
    assert!(matches!(probe("whole", &b), Outcome::AcceptedValid));
    eprintln!("truncation_at_every_length: {} bytes x 3", b.len());
}

// --- Equivalent but non-canonical encodings --------------------------------

#[derive(Clone, Copy, Debug)]
enum Enc {
    /// Swap key order.
    Shuffle,
    /// Repeat a key with the same value.
    Dup,
    /// Add whitespace between tokens.
    Ws,
    /// Write plain characters as `\uXXXX`, `/` as `\/`.
    Escape,
    /// Write numbers differently (`8080.0`, `8.08e3`, `08080`).
    Num,
}

fn ws(rng: &mut Rng, enc: Enc, out: &mut Vec<u8>) {
    if matches!(enc, Enc::Ws) && rng.chance(1, 4) {
        for _ in 0..rng.range(1, 3) {
            out.push(*rng.pick(b" \n\t\r"));
        }
    }
}

fn emit_str(rng: &mut Rng, enc: Enc, s: &str, out: &mut Vec<u8>) {
    if !matches!(enc, Enc::Escape) {
        out.extend(serde_json::to_vec(s).unwrap());
        return;
    }
    out.push(b'"');
    for c in s.chars() {
        if rng.chance(1, 3) {
            if c == '/' && rng.chance(1, 2) {
                out.extend(b"\\/");
            } else if (c as u32) < 0x10000 {
                let hex = if rng.chance(1, 2) {
                    format!("\\u{:04x}", c as u32)
                } else {
                    format!("\\u{:04X}", c as u32)
                };
                out.extend(hex.bytes());
            } else {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.extend(format!("\\u{u:04x}").bytes());
                }
            }
        } else {
            let one = serde_json::to_vec(&c.to_string()).unwrap();
            out.extend(&one[1..one.len() - 1]);
        }
    }
    out.push(b'"');
}

fn emit(rng: &mut Rng, enc: Enc, v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Number(n) if matches!(enc, Enc::Num) && rng.chance(1, 2) => {
            let n = n.as_u64().unwrap_or(0);
            let alt = match rng.below(6) {
                0 => format!("{n}.0"),
                1 => format!("{n}e0"),
                2 => format!("{n}E+00"),
                3 => format!("0{n}"),
                4 => format!("{n}.000"),
                _ => format!("{}e{}", n as f64 / 10.0, 1),
            };
            out.extend(alt.bytes());
        }
        Value::String(s) => emit_str(rng, enc, s, out),
        Value::Array(xs) => {
            out.push(b'[');
            for (i, x) in xs.iter().enumerate() {
                if i > 0 {
                    ws(rng, enc, out);
                    out.push(b',');
                }
                ws(rng, enc, out);
                emit(rng, enc, x, out);
                ws(rng, enc, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut entries: Vec<(&String, &Value)> = m.iter().collect();
            if matches!(enc, Enc::Shuffle) && rng.chance(1, 2) {
                for i in (1..entries.len()).rev() {
                    let j = rng.below(i + 1);
                    entries.swap(i, j);
                }
            }
            if matches!(enc, Enc::Dup) && !entries.is_empty() && rng.chance(1, 3) {
                let e = entries[rng.below(entries.len())];
                let at = rng.below(entries.len() + 1);
                entries.insert(at, e);
            }
            out.push(b'{');
            for (i, (k, x)) in entries.iter().enumerate() {
                if i > 0 {
                    ws(rng, enc, out);
                    out.push(b',');
                }
                ws(rng, enc, out);
                emit_str(rng, enc, k, out);
                ws(rng, enc, out);
                out.push(b':');
                ws(rng, enc, out);
                emit(rng, enc, x, out);
                ws(rng, enc, out);
            }
            out.push(b'}');
        }
        other => out.extend(serde_json::to_vec(other).unwrap()),
    }
}

#[test]
fn equivalent_encodings_are_refused() {
    let start = Instant::now();
    let seeds = seeds();
    let mut rng = Rng::new(4);
    let mut changed = 0;
    let cases = 2000;
    for i in 0..cases {
        let seed = &seeds[i % seeds.len()];
        let v: Value = serde_json::from_slice(seed).unwrap();
        let enc = *rng.pick(&[Enc::Shuffle, Enc::Dup, Enc::Ws, Enc::Escape, Enc::Num]);
        let mut out = Vec::new();
        ws(&mut rng, enc, &mut out);
        emit(&mut rng, enc, &v, &mut out);
        ws(&mut rng, enc, &mut out);
        let label = format!("encoding {i} ({enc:?})");
        let o = probe(&label, &out);
        if out == *seed {
            assert!(matches!(o, Outcome::AcceptedValid), "{label}");
        } else {
            changed += 1;
            assert!(
                matches!(o, Outcome::Rejected),
                "{label}: accepted {}",
                show(&out)
            );
        }
    }
    assert!(changed > cases / 2);
    eprintln!(
        "equivalent_encodings_are_refused: {cases} cases ({changed} differ) in {:?}",
        start.elapsed()
    );
}

// --- Semantic mutations, written canonically -------------------------------

const KEYS: &[&str] = &[
    "schema",
    "plan_id",
    "host_id",
    "created_at",
    "expires_at",
    "inventory_hash",
    "steps",
    "explain",
    "op",
    "action",
    "name",
    "from",
    "to",
    "cves",
    "path",
    "before_sha256",
    "content",
    "kind",
    "port",
    "url",
    "expect",
    "profile",
    "package_binary",
    "canon_version",
    "canon_sha256",
    "canon_bytes",
    "human_sha256",
    "human_bytes",
    "data",
    "bytes",
    "sha256",
    "",
    "OP",
    "op ",
    "\u{0}",
    "aa",
];

/// Strings aimed at the shape checks: near-valid values, multi-byte
/// characters at the byte offsets the checks slice at, and so on.
fn odd_strings() -> Vec<String> {
    let mut v: Vec<String> = [
        "",
        "/",
        "//",
        "/.",
        "/..",
        "/a/",
        "/etc/x",
        "/etc/systemd/x",
        "/etc/\u{e9}",
        "\u{e9}",
        "\u{0}",
        "\u{202e}",
        "\u{1f600}",
        "procedure/v1",
        "procedure/v1\u{0}",
        "pp-",
        "pp-a",
        "pp-\u{e9}",
        "pp-A",
        "snapshot",
        "package",
        "unit",
        "file",
        "check",
        "l3",
        "L3",
        "level_b",
        "upgrade",
        "hold",
        "unhold",
        "restart",
        "reload",
        "stop",
        "enable",
        "disable",
        "unit_active",
        "unit_inactive",
        "port",
        "http",
        "config_test",
        "2026-11-21T03:00:00Z",
        "2026-11-21T03:00:0\u{e9}",
        "2026-11-21T03:00:\u{e9}Z",
        "\u{e9}26-11-21T03:00:00Z",
        "2026-11-21T03:00:00Z\u{e9}",
        "0000-01-01T00:00:00Z",
        "9999-12-31T23:59:59Z",
        "2026-02-31T00:00:00Z",
        "2026-00-00T24:60:60Z",
        "+026-11-21T03:00:00Z",
        "-026-11-21T03:00:00Z",
        "sha256:",
        "sha256:\u{e9}",
        "SHA256:0000000000000000000000000000000000000000000000000000000000000000",
        "CVE-2026-1234",
        "CVE-2026-\u{e9}\u{e9}",
        "CVE-\u{e9}",
        "CVE--",
        "CVE-2026-",
        "nginx.service",
        ".service",
        "-.service",
        "a.service\u{0}",
        "a.\u{e9}service",
        "http://127.0.0.1/",
        "http://127.0.0.1",
        "http://127.0.0.1:",
        "http://127.0.0.1:\u{e9}/",
        "http://127.0.0.1:99999999999999999999/",
        "http://[::1",
        "http://[::1]",
        "http://[::1]:",
        "http://[::1]\u{e9}/",
        "http://[\u{e9}]:1/",
        "http://[]/",
        "http://[",
        "http://\u{e9}:\u{e9}/",
        "http://:/",
        "http://@127.0.0.1/",
        "http://127.0.0.1:80@[::1]/",
        "http://127.0.0.1/\u{e9}",
        "https://",
        "http:/",
        "3.0.13-0ubuntu3.4",
        "1:",
        ":1",
        "1-",
        "-1",
        "~",
        "1:2:3",
        "99999999999999999999:1.0",
        "3.0 ; rm",
        "-t",
        "a b",
        "--",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.push(format!("sha256:{}", "a".repeat(63)));
    v.push(format!("sha256:{}\u{e9}", "a".repeat(63)));
    v.push(format!("sha256:{}", "A".repeat(64)));
    v.push(format!("sha256:{}", "a".repeat(65)));
    v.push("a".repeat(33));
    v.push("0".repeat(32));
    v.push("\u{e9}".repeat(16));
    v.push(format!("/{}", "a".repeat(MAX_PATH)));
    v.push(format!("{}.service", "a".repeat(250)));
    v.push(format!("http://127.0.0.1/{}", "a".repeat(2040)));
    v.push("a".repeat(MAX_PROFILE_LEN + 1));
    v
}

fn odd_value(rng: &mut Rng, strings: &[String]) -> Value {
    match rng.below(10) {
        0 => Value::Null,
        1 => Value::Bool(rng.chance(1, 2)),
        2 => {
            let n: &[i64] = &[
                0,
                1,
                -1,
                99,
                100,
                599,
                600,
                65535,
                65536,
                i64::MIN,
                i64::MAX,
            ];
            Value::from(*rng.pick(n))
        }
        3 => Value::from(*rng.pick(&[u64::MAX, 1 << 53, (1 << 53) + 1])),
        4 => Value::from(*rng.pick(&[1.5f64, -0.0, 1e300, 5e-324, 0.1])),
        5 => Value::Array(vec![]),
        6 => serde_json::json!({}),
        7 => Value::String(rand_text(rng, 40)),
        _ => Value::String(rng.pick(strings).clone()),
    }
}

fn mutate_value(rng: &mut Rng, strings: &[String], v: &mut Value) {
    let here = rng.chance(1, 3);
    match v {
        Value::Object(m) if !here && !m.is_empty() => {
            let k = m.keys().nth(rng.below(m.len())).cloned().unwrap();
            mutate_value(rng, strings, m.get_mut(&k).unwrap());
        }
        Value::Array(xs) if !here && !xs.is_empty() => {
            let i = rng.below(xs.len());
            mutate_value(rng, strings, &mut xs[i]);
        }
        Value::Object(m) => match rng.below(4) {
            0 if !m.is_empty() => {
                let k = m.keys().nth(rng.below(m.len())).cloned().unwrap();
                m.remove(&k);
            }
            1 => {
                m.insert(rng.pick(KEYS).to_string(), odd_value(rng, strings));
            }
            2 if !m.is_empty() => {
                // Change a value of an existing key.
                let k = m.keys().nth(rng.below(m.len())).cloned().unwrap();
                m.insert(k, odd_value(rng, strings));
            }
            _ => *v = odd_value(rng, strings),
        },
        Value::Array(xs) => match rng.below(5) {
            0 if !xs.is_empty() => {
                xs.remove(rng.below(xs.len()));
            }
            1 if !xs.is_empty() => {
                let x = xs[rng.below(xs.len())].clone();
                xs.insert(rng.below(xs.len() + 1), x);
            }
            2 => xs.push(odd_value(rng, strings)),
            3 => xs.clear(),
            _ => *v = odd_value(rng, strings),
        },
        _ => *v = odd_value(rng, strings),
    }
}

#[test]
fn semantic_mutations() {
    let start = Instant::now();
    let seeds = seeds();
    let strings = odd_strings();
    let mut rng = Rng::new(5);
    let mut stats = Stats::default();
    for i in 0..6_000 {
        let seed = &seeds[i % seeds.len()];
        let mut v: Value = serde_json::from_slice(seed).unwrap();
        for _ in 0..rng.range(1, 3) {
            mutate_value(&mut rng, &strings, &mut v);
        }
        let b = serde_json::to_vec(&v).unwrap();
        stats.add(probe(&format!("semantic mutation {i}"), &b));
    }
    // The mutations must reach validate, not only the parser.
    assert!(stats.accepted_invalid > 300, "{stats:?}");
    assert!(stats.accepted_valid > 30, "{stats:?}");
    eprintln!("semantic_mutations: {stats:?} in {:?}", start.elapsed());
}

/// Validate procedures with fields replaced by odd strings directly, so that
/// every field's check sees them even where JSON typing would stop them.
#[test]
fn field_mutations_in_memory() {
    let start = Instant::now();
    let strings = odd_strings();
    let mut rng = Rng::new(6);
    let cases = 5_000;
    for i in 0..cases {
        let mut p = if i % 2 == 0 {
            sample_full()
        } else {
            gen_procedure(&mut rng, 8)
        };
        for _ in 0..rng.range(1, 3) {
            let s = rng.pick(&strings).clone();
            let n = p.steps.len();
            match rng.below(8) {
                0 => p.schema = s,
                1 => p.plan_id = s,
                2 => p.host_id = s,
                3 => p.created_at = s,
                4 => p.expires_at = s,
                5 => p.inventory_hash = s,
                6 => p.explain = Some(s),
                _ => {
                    let at = rng.below(n);
                    set_step_field(&mut rng, &mut p.steps[at], s);
                }
            }
        }
        probe_struct(&format!("field mutation {i}"), &p);
    }
    eprintln!(
        "field_mutations_in_memory: {cases} cases in {:?}",
        start.elapsed()
    );
}

fn set_step_field(rng: &mut Rng, step: &mut Step, s: String) {
    match step {
        Step::Snapshot {} => {}
        Step::Package(p) => match rng.below(4) {
            0 => p.name = s,
            1 => p.from = s,
            2 => p.to = Some(s),
            _ => p.cves.push(s),
        },
        Step::Unit(u) => u.name = s,
        Step::File(f) => match rng.below(3) {
            0 => f.path = s,
            1 => f.before_sha256 = Some(s),
            _ => f.content = s,
        },
        Step::Check(c) => match rng.below(4) {
            0 => c.name = Some(s),
            1 => c.url = Some(s),
            2 => c.profile = Some(s),
            _ => {
                c.port = Some(rng.next() as u16);
                c.expect = Some(rng.next() as u16);
            }
        },
        Step::LevelB(l) => match rng.below(7) {
            0 => l.canon_version = s,
            1 => l.canon_sha256 = s,
            2 => l.human_sha256 = s,
            3 => {
                if let Some(d) = l.data.first_mut() {
                    d.name = s;
                }
            }
            4 => {
                if let Some(d) = l.data.last_mut() {
                    d.sha256 = s;
                }
            }
            5 => {
                let bytes = rng.next() >> rng.below(64);
                match rng.below(3) {
                    0 => l.canon_bytes = bytes,
                    1 => l.human_bytes = bytes,
                    _ => {
                        if let Some(d) = l.data.first_mut() {
                            d.bytes = bytes;
                        }
                    }
                }
            }
            _ => l.data.push(DataRef {
                name: s.clone(),
                sha256: s,
                bytes: 1,
            }),
        },
        Step::SshdOption(o) => match rng.below(3) {
            0 => o.key = s,
            1 => o.value = s,
            _ => o.cves.push(s),
        },
        Step::Sysctl(o) => match rng.below(3) {
            0 => o.key = s,
            1 => o.value = s,
            _ => o.cves.push(s),
        },
        Step::ModuleBlock(o) => match rng.below(2) {
            0 => o.module = s,
            _ => o.cves.push(s),
        },
    }
}

#[test]
fn deep_nesting() {
    let b = canonical(&sample_full()).unwrap();
    let text = String::from_utf8(b.clone()).unwrap();
    let explain_at = text.find("\"explain\":").unwrap() + "\"explain\":".len();
    let explain_end = explain_at + text[explain_at..].find("\",\"").unwrap() + 1;
    for d in 0..=64 {
        for (open, close) in [("[", "]"), ("{", "}"), ("[{\"a\":", "}]")] {
            // In a value position.
            let nested = format!(
                "{}{}1{}{}",
                &text[..explain_at],
                open.repeat(d),
                close.repeat(d),
                &text[explain_end..]
            );
            assert!(matches!(
                probe("nest value", nested.as_bytes()),
                Outcome::Rejected
            ));
            // Around the whole document.
            let wrapped = format!("{}{text}{}", open.repeat(d), close.repeat(d));
            let o = probe("nest doc", wrapped.as_bytes());
            assert_eq!(matches!(o, Outcome::Rejected), d > 0);
            // Unclosed.
            let unclosed = format!("{}{text}", open.repeat(d));
            let o = probe("unclosed", unclosed.as_bytes());
            assert_eq!(matches!(o, Outcome::Rejected), d > 0);
        }
    }
    // As deep as the size limit allows, and just over it.
    for n in [MAX_BYTES, MAX_BYTES + 1] {
        for c in *b"[{" {
            let code = parse(&vec![c; n]).unwrap_err().code;
            assert_eq!(
                code,
                if n > MAX_BYTES {
                    "too_large"
                } else {
                    "too_deep"
                }
            );
        }
    }
    // Brackets in strings never count, even next to escapes.
    let mut p = sample_full();
    p.explain = Some(format!("\\\"{}\\", "[{".repeat(1000)));
    assert!(matches!(
        probe("brackets in string", &canonical(&p).unwrap()),
        Outcome::AcceptedValid
    ));
}

// ---------------------------------------------------------------------------
// 3. Limits

/// The canonical bytes of `p` are accepted by `parse` and `validate`.
fn accepted(p: &Procedure) {
    let b = canonical(p).unwrap();
    let back = parse(&b).unwrap_or_else(|e| panic!("parse refused: {e}"));
    validate(&back, &DEB).unwrap_or_else(|e| panic!("validate refused: {e}"));
}

/// The canonical bytes of `p` parse, and `validate` refuses with `code`.
fn refused(p: &Procedure, code: &str) {
    let b = canonical(p).unwrap();
    let back = parse(&b).unwrap_or_else(|e| panic!("parse refused: {e}"));
    assert_eq!(validate(&back, &DEB).unwrap_err().code, code);
}

fn with_step(step: Step) -> Procedure {
    let mut p = sample_small();
    p.steps.push(step);
    p
}

#[test]
fn limit_max_bytes() {
    // Fill file contents until the canonical form is exactly MAX_BYTES.
    let mut p = sample_small();
    for i in 0..5 {
        p.steps.push(Step::File(FileStep {
            path: format!("/srv/f{i}"),
            before_sha256: None,
            content: String::new(),
        }));
    }
    let mut room = MAX_BYTES - canonical(&p).unwrap().len();
    for s in p.steps.iter_mut() {
        if let Step::File(f) = s {
            let n = room.min(MAX_FILE_CONTENT);
            f.content = "a".repeat(n);
            room -= n;
        }
    }
    assert_eq!(room, 0);
    let b = canonical(&p).unwrap();
    assert_eq!(b.len(), MAX_BYTES);
    assert!(matches!(probe("max bytes", &b), Outcome::AcceptedValid));
    if let Some(Step::File(f)) = p.steps.last_mut() {
        f.content.push('a');
    }
    let b = canonical(&p).unwrap();
    assert_eq!(b.len(), MAX_BYTES + 1);
    assert_eq!(parse(&b).unwrap_err().code, "too_large");
    // Note: MAX_FILE_CONTENT counts decoded bytes. Escaped content such as
    // NUL takes six bytes in JSON, so MAX_BYTES binds first.
    let mut p = sample_small();
    p.steps.push(Step::File(FileStep {
        path: "/srv/nul".into(),
        before_sha256: None,
        content: "\u{0}".repeat(MAX_FILE_CONTENT),
    }));
    assert_eq!(
        parse(&canonical(&p).unwrap()).unwrap_err().code,
        "too_large"
    );
    validate(&p, &DEB).unwrap();
}

#[test]
fn limit_max_depth() {
    // check_depth runs before JSON parsing: at MAX_DEPTH the JSON parser
    // decides, one over is too_deep.
    for open_close in [("[", "]"), ("{\"a\":", "}")] {
        let at = format!(
            "{}{}",
            open_close.0.repeat(MAX_DEPTH),
            open_close.1.repeat(MAX_DEPTH)
        );
        assert_eq!(parse(at.as_bytes()).unwrap_err().code, "bad_json");
        let over = format!(
            "{}{}",
            open_close.0.repeat(MAX_DEPTH + 1),
            open_close.1.repeat(MAX_DEPTH + 1)
        );
        assert_eq!(parse(over.as_bytes()).unwrap_err().code, "too_deep");
    }
    // The deepest real document (procedure > steps > step > written > file)
    // is far below the limit.
    accepted(&sample_full());
}

#[test]
fn limit_steps() {
    let unit = || {
        Step::Unit(UnitStep {
            action: UnitAction::Restart,
            name: "a.service".into(),
        })
    };
    let mut p = header(vec![Step::Snapshot {}], None);
    accepted(&p);
    while p.steps.len() < MAX_STEPS {
        p.steps.push(unit());
    }
    accepted(&p);
    p.steps.push(unit());
    refused(&p, "too_many_steps");
    p.steps.clear();
    refused(&p, "no_steps");
}

#[test]
fn limit_explain() {
    let mut p = sample_small();
    p.explain = Some("a".repeat(MAX_EXPLAIN));
    accepted(&p);
    p.explain = Some("\u{e9}".repeat(MAX_EXPLAIN / 2));
    accepted(&p);
    p.explain = Some("a".repeat(MAX_EXPLAIN + 1));
    refused(&p, "explain_too_large");
    p.explain = Some(format!("{}a", "\u{e9}".repeat(MAX_EXPLAIN / 2)));
    refused(&p, "explain_too_large");
}

#[test]
fn limit_file_content_and_path() {
    let file = |path: String, content: String| {
        with_step(Step::File(FileStep {
            path,
            before_sha256: None,
            content,
        }))
    };
    accepted(&file("/srv/x".into(), "a".repeat(MAX_FILE_CONTENT)));
    refused(
        &file("/srv/x".into(), "a".repeat(MAX_FILE_CONTENT + 1)),
        "file_too_large",
    );
    accepted(&file(format!("/{}", "a".repeat(MAX_PATH - 1)), "x".into()));
    refused(
        &file(format!("/{}", "a".repeat(MAX_PATH)), "x".into()),
        "bad_path",
    );
}

#[test]
fn limit_cves() {
    let pkg = |cves: Vec<String>| {
        with_step(Step::Package(PackageStep {
            action: PackageAction::Upgrade,
            name: "openssl".into(),
            from: "1.0-1".into(),
            to: Some("1.0-2".into()),
            cves,
        }))
    };
    let many = |n: usize| (0..n).map(|i| format!("CVE-2026-{}", 10_000 + i)).collect();
    accepted(&pkg(many(MAX_CVES)));
    refused(&pkg(many(MAX_CVES + 1)), "too_many_cves");
    // A CVE id is at most 32 bytes: "CVE-2026-" is 9.
    accepted(&pkg(vec![format!("CVE-2026-{}", "1".repeat(23))]));
    refused(
        &pkg(vec![format!("CVE-2026-{}", "1".repeat(24))]),
        "bad_cve",
    );
    refused(&pkg(vec!["CVE-2026-123".into()]), "bad_cve");
}

#[test]
fn limit_check_fields() {
    let cfg = |profile: String| {
        with_step(Step::Check(CheckStep {
            profile: Some(profile),
            ..check(CheckKind::ConfigTest)
        }))
    };
    accepted(&cfg("nginx".into()));
    accepted(&cfg("a".repeat(MAX_PROFILE_LEN)));
    refused(
        &cfg("a".repeat(MAX_PROFILE_LEN + 1)),
        "bad_healthcheck_profile",
    );

    let unit = |name: String| {
        with_step(Step::Unit(UnitStep {
            action: UnitAction::Stop,
            name,
        }))
    };
    accepted(&unit(format!("{}.service", "a".repeat(255 - 8))));
    refused(
        &unit(format!("{}.service", "a".repeat(256 - 8))),
        "bad_unit_name",
    );

    let http = |url: String, expect: u16| {
        with_step(Step::Check(CheckStep {
            url: Some(url),
            expect: Some(expect),
            ..check(CheckKind::Http)
        }))
    };
    refused(&http("http://127.0.0.1/".into(), 200), "http_check_removed");

    let port = |p: u16| {
        with_step(Step::Check(CheckStep {
            port: Some(p),
            ..check(CheckKind::Port)
        }))
    };
    accepted(&port(1));
    accepted(&port(u16::MAX));
    refused(&port(0), "bad_port");
    // 65536 does not fit the type: a JSON error, not a validation error.
    let b = String::from_utf8(canonical(&port(u16::MAX)).unwrap()).unwrap();
    let over = b.replacen("\"port\":65535", "\"port\":65536", 1);
    assert_ne!(b, over);
    assert_eq!(parse(over.as_bytes()).unwrap_err().code, "bad_json");
}

#[test]
fn limit_health_checks() {
    let cfg = |profile: String| {
        Step::Check(CheckStep {
            profile: Some(profile),
            ..check(CheckKind::ConfigTest)
        })
    };
    let mut p = sample_small();
    for k in 0..MAX_HEALTH_CHECKS {
        p.steps.push(cfg(format!("p{k}")));
    }
    accepted(&p);
    let mut over = p.clone();
    over.steps.push(cfg("p_last".into()));
    refused(&over, "too_many_health_checks");
    p.steps.pop();
    p.steps.push(cfg("p0".into()));
    refused(&p, "duplicate_health_check");
}

#[test]
fn limit_script() {
    let l3 = |n: usize, bytes: u64| {
        with_step(Step::LevelB(ScriptStep {
            canon_version: LEVEL_B_CANON_VERSION.into(),
            canon_sha256: sha('c'),
            canon_bytes: 1,
            human_sha256: sha('c'),
            human_bytes: 1,
            data: (1..=n)
                .map(|k| DataRef {
                    name: format!("d{k}"),
                    sha256: format!("sha256:{k:064x}"),
                    bytes,
                })
                .collect(),
        }))
    };
    accepted(&l3(MAX_DATA_SECTIONS, MAX_DATA_BYTES as u64));
    refused(&l3(MAX_DATA_SECTIONS + 1, 0), "too_many_data_sections");
    refused(&l3(1, MAX_DATA_BYTES as u64 + 1), "data_section_too_large");
    let mut p = l3(0, 0);
    let script = p.steps.pop().unwrap();
    for _ in 0..MAX_SCRIPT_STEPS {
        p.steps.push(script.clone());
    }
    accepted(&p);
    p.steps.push(script);
    refused(&p, "too_many_level_b_steps");
}

#[test]
fn limit_header() {
    let mut p = sample_small();
    p.plan_id = format!("pp-{}", "a".repeat(61));
    accepted(&p);
    p.plan_id = format!("pp-{}", "a".repeat(62));
    refused(&p, "bad_plan_id");
    p.plan_id = "pp-".into();
    refused(&p, "bad_plan_id");
    let mut p = sample_small();
    p.expires_at = "2026-11-28T03:00:00Z".into();
    accepted(&p);
    p.expires_at = "2026-11-28T03:00:01Z".into();
    refused(&p, "bad_expires_at");
}
