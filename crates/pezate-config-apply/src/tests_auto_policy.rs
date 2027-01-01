// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the automatic-approval policy ([`crate::auto_policy`]):
//! `--auto-policy` with a fake ssh-keygen, and the setup's one line. The
//! signatures below were made once over the bytes [`EXPECTED`] (and over
//! other bytes, and in another namespace) with throwaway keys whose
//! private halves were deleted; only the public keys are kept.

use super::*;
use crate::auto_policy::*;

const HOST: &str = "0123456789abcdef0123456789abcdef";
const PID: &str = "fedcba9876543210fedcba9876543210";

/// The policy the code makes for [`HOST`], [`PID`] and the fake clock.
const EXPECTED: &str = "{\"enabled\":true,\"host_id\":\"0123456789abcdef0123456789abcdef\",\
\"issued_at\":\"2026-09-21T14:13:20Z\",\"mode\":\"auto-low-risk\",\
\"not_after\":\"2026-10-21T14:13:20Z\",\"policy_id\":\"fedcba9876543210fedcba9876543210\",\
\"protection_level\":\"PL0\",\"restore_backend\":\"snapper\",\"schema\":\"pezate-policy/1\"}";

/// The person's key (registered) and another key.
const PUB_A: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG7Xr7bqZgFWbGj1Er7tps8DKiJUJd/ASe0l0xQXU7ZO";
const PUB_B: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdVYE9eUUiGen4gyOa4Q9j1puBonab5gz5tR2jfMtgk";

/// Key A over [`EXPECTED`], namespace `pezate-policy/1`.
const SIG_A: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgbtevtupmAVZsaPUSvu2mzwMqIl
Ql38BJ7SXTFBdTtk4AAAAPcGV6YXRlLXBvbGljeS8xAAAAAAAAAAZzaGE1MTIAAABTAAAA
C3NzaC1lZDI1NTE5AAAAQCrRmz7SluuTrevkWUd6n6quSaGAg4nsb4qrsTerIVGHytW3xC
5wXMqnhW6w0uB5lmUcmacisPGtBmXoe74YJAI=
-----END SSH SIGNATURE-----
";

/// Key A over the bytes `other bytes`: a signer that signs something
/// else than what root holds.
const SIG_A_OTHER: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgbtevtupmAVZsaPUSvu2mzwMqIl
Ql38BJ7SXTFBdTtk4AAAAPcGV6YXRlLXBvbGljeS8xAAAAAAAAAAZzaGE1MTIAAABTAAAA
C3NzaC1lZDI1NTE5AAAAQJs6THSyrQtOw8igEtG3/2GeO447R90svOMtbwnB8gDgFXR5gq
5IWhKtyqRcJAlFb2El+5mREIHSsBGSECdrLAk=
-----END SSH SIGNATURE-----
";

/// Key B over [`EXPECTED`]: a key not registered.
const SIG_B: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgl1VgT15RSIZ6fiDI5rhD2PWm4G
idpvmDPm1HaN8y2CQAAAAPcGV6YXRlLXBvbGljeS8xAAAAAAAAAAZzaGE1MTIAAABTAAAA
C3NzaC1lZDI1NTE5AAAAQGAydtfIIbDPP8ckrP5zFBvK0p9gaWKm1fFn6PcxmsM00pNkre
1zVmPse1ciYH8g5eim0UdFFhRH2wq8a4Zg5A8=
-----END SSH SIGNATURE-----
";

/// Key A over [`EXPECTED`] in the namespace `pezate-approval/1`.
const SIG_A_APPROVAL_NS: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgbtevtupmAVZsaPUSvu2mzwMqIl
Ql38BJ7SXTFBdTtk4AAAARcGV6YXRlLWFwcHJvdmFsLzEAAAAAAAAABnNoYTUxMgAAAFMA
AAALc3NoLWVkMjU1MTkAAABAWZfWDVh0BX1s1E8MGVvxJDCuch5kpoA3Uqj2opPvy3gLpp
GSunhZW9lUQADyoX+1NEXlnAyjf11tb+HsLsxtAA==
-----END SSH SIGNATURE-----
";

/// What the private key file holds: it must appear nowhere.
const KEY_CANARY: &str = "pezate-test-not-a-real-private-key";

const PL0: &str = "[host]\nprotection_level = \"PL0\"\n";

fn fp(pubkey: &str) -> String {
    pezate_approval::Signer::parse("x", pubkey)
        .unwrap()
        .fingerprint()
}

/// The uid and gid of the test, when the uid is one of a person (the
/// passwd of the tests gives it to alice; root or a system uid cannot
/// stand for her).
fn person_ids() -> Option<(u32, u32)> {
    let (uid, gid) = ids();
    (approver::HUMAN_IDS.contains(&uid) && gid != 0).then_some((uid, gid))
}

struct Setup {
    env: Env,
    sys: Sys,
    home: PathBuf,
}

/// A host with `current` as pezate.toml, alice (the test's uid) with an
/// approval key 0600 in a 0700 directory, the package's empty
/// `auto-approval/`, and a system that says alice ran sudo. `frame`:
/// the launcher's frame names her and her key; `registered`: her key is
/// in `signers.d` already. `None` when the test does not run as a
/// person's uid.
fn setup(current: Option<&str>, frame_too: bool, registered: bool) -> Option<Setup> {
    let (uid, gid) = person_ids()?;
    let env = Env::new(current);
    let home = env.p("home/alice");
    mkdir(&home, 0o700);
    mkdir(&home.join(".config"), 0o700);
    mkdir(&home.join(".config/pezate"), 0o700);
    std::fs::write(home.join(".config/pezate/approval_ed25519"), KEY_CANARY).unwrap();
    chmod(&home.join(".config/pezate/approval_ed25519"), 0o600);
    put(
        &home.join(".config/pezate/approval_ed25519.pub"),
        &format!("{PUB_A}\n"),
    );
    put(
        &env.p("passwd"),
        &format!(
            "root:x:0:0:root:/root:/bin/bash\nalice:x:{uid}:{gid}::{}:/bin/bash\n",
            home.display()
        ),
    );
    put(&env.p("group"), "root:x:0:\npezate-admin:x:990:\n");
    mkdir(&env.p("etc/pezate/auto-approval"), 0o755);
    if registered {
        mkdir(&env.p("etc/pezate/signers.d"), 0o755);
        put(
            &env.p("etc/pezate/signers.d/alice.pub"),
            &format!("{PUB_A}\n"),
        );
    }
    let mut sys = Sys::all_yes();
    if frame_too {
        sys.launcher = Ok(Some(frame(PUB_A, "alice")));
    }
    sys.sudo_uid = Some(OsString::from(uid.to_string()));
    sys.group_file = Some(env.p("group"));
    // A btrfs host: the setup's own diff-backup proposal is not made.
    sys.snapshot_available = true;
    sys.host_id = Ok(HOST.to_string());
    sys.random_id = Ok(PID.to_string());
    sys.signature = Ok(SIG_A.to_string());
    Some(Setup { env, sys, home })
}

fn answers(sys: &Sys, a: &[Option<&str>]) {
    sys.term.borrow_mut().answers = a.iter().map(|x| x.map(str::to_string)).collect();
}

fn setup_run(s: &Setup, config: &str) -> Outcome {
    let current = std::fs::read_to_string(s.env.p("etc/pezate/pezate.toml")).ok();
    let base = current.as_deref().map_or(BASE_NONE.to_string(), base_of);
    run_with(&s.env, &s.sys, &bundle_json(&base, config, None, "en"))
}

fn policy_files(env: &Env) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(env.p("etc/pezate/auto-approval"))
        .map(|d| {
            d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn skip() {
    eprintln!("skipped: the test's uid is not a person's uid");
}

// --- fixed code ---------------------------------------------------------

#[test]
fn the_policy_is_made_by_code_only() {
    let (p, bytes) = build(HOST, PID, 1_790_000_000).unwrap();
    assert_eq!(String::from_utf8(bytes.clone()).unwrap(), EXPECTED);
    assert_eq!(pezate_approval::policy::parse(&bytes).unwrap(), p);
    assert_eq!(p.mode, "auto-low-risk");
    assert_eq!(p.protection_level, "PL0");
    assert_eq!(p.restore_backend, "snapper");
    assert!(p.enabled);
    // Thirty days, the longest the executor takes.
    assert_eq!(pezate_approval::policy::MAX_DAYS, 30);
    for (secs, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_790_000_000, "2026-09-21T14:13:20Z"),
        (4_102_444_799, "2099-12-31T23:59:59Z"),
    ] {
        assert_eq!(utc(secs), text);
    }
    assert_eq!(SSH_KEYGEN, "/usr/bin/ssh-keygen");
    assert_eq!(
        sign_args("/home/alice/.config/pezate/approval_ed25519"),
        [
            "-Y",
            "sign",
            "-n",
            "pezate-policy/1",
            "-f",
            "/home/alice/.config/pezate/approval_ed25519"
        ]
    );
    assert_eq!(POLICY_DIR, "auto-approval");
    assert_eq!(POLICY_FILE, "policy.json");
    assert_eq!(SIGNATURE_FILE, "policy.json.sig");
    // The policy fits in a pipe, so writing it never waits for the child.
    const { assert!(pezate_approval::policy::MAX_POLICY <= 4096) };
    // The signatures of these tests are what the verifier takes.
    let a = pezate_approval::Signer::parse("a.pub", PUB_A).unwrap();
    let b = pezate_approval::Signer::parse("b.pub", PUB_B).unwrap();
    let ok = |s: &[pezate_approval::Signer], sig: &str| {
        pezate_approval::policy::verify(s, EXPECTED.as_bytes(), sig.as_bytes()).is_ok()
    };
    assert!(ok(std::slice::from_ref(&a), SIG_A));
    // Each bad signature is bad for one reason only: key B is a good key
    // that is not registered, the other two are key A's.
    assert!(ok(&[b], SIG_B));
    assert!(!ok(std::slice::from_ref(&a), SIG_A_OTHER));
    assert!(!ok(&[a], SIG_A_APPROVAL_NS));
}

#[test]
fn the_codes_have_statuses_and_sentences_of_their_own() {
    let mut seen = std::collections::BTreeSet::new();
    for (c, n) in AUTO_CODES {
        assert!(seen.insert(*c), "{c} twice");
        assert!(!CODES.iter().any(|(d, _)| d == c), "{c}");
        assert!(!SETUP_CODES.iter().any(|(d, _)| d == c), "{c}");
        assert_eq!(exit_code(c), *n);
        assert!(!pezate_setup_root::CODES.iter().any(|(_, m)| m == n));
        assert!(sentence(c).is_some(), "{c}");
        assert_eq!(hint(c), sentence(c));
    }
    for (c, n) in [
        (AUTO_NOT_PL0, 16),
        (AUTO_NOT_SNAPPER, 16),
        (AUTO_NO_APPROVAL_KEY, 17),
        (BAD_KEY_MODE, 18),
        (POLICY_SIGN_FAILED, 19),
        (APPROVAL_KEY_NO_PASSPHRASE, 33),
        (APPROVAL_KEY_KIND_NOT_SUPPORTED, 34),
        (PASSPHRASE_CHECK_FAILED, 35),
        (POLICY_EXISTS, 6),
        (POLICY_STAGING_LEFT, 6),
        (AUTO_FD_INHERITED, 3),
    ] {
        assert_eq!(exit_code(c), n, "{c}");
    }
    // The way out of each refusal of a run that stopped names the
    // directory left.
    let left = sentence(POLICY_STAGING_LEFT).unwrap();
    assert!(left.contains("/etc/pezate/.auto-approval.new"));
    assert!(left.contains("sudo rm -r /etc/pezate/.auto-approval.new"));
    let warning = AUTO_WARNINGS[0].1;
    assert!(warning.contains("the directory /etc/pezate/.auto-approval.new"));
    assert!(sentence(AUTO_FD_INHERITED)
        .unwrap()
        .contains("run it through sudo"));
    // POLICY_EXISTS fits a race of --auto-policy, not of the setup.
    assert!(!sentence(POLICY_EXISTS).unwrap().contains("setup"));
}

#[test]
fn the_screen_says_what_else_it_needs_and_what_signing_means() {
    let note = POLICY_NOTE.join(" ");
    assert!(note.contains("[approval] mode = \"auto-low-risk\""));
    assert!(note.contains("[rollback] mode = \"auto\""));
    assert!(note.contains("security updates that pezate's fixed rules class as low-risk"));
    assert!(note.contains("takes a snapper restore point first"));
    assert_eq!(
        IN_ADVANCE,
        "Signing a policy is your approval, given in advance, of every procedure it covers; \
         pezate does not ask you again before it applies them. A rollback itself can fail."
    );
}

const APPROVAL_KEY: &str = "[approval] mode = \"auto-low-risk\"";
const ROLLBACK_KEY: &str = "[rollback] mode = \"auto\"";

/// The line of `--auto-policy` for exactly these settings.
fn not_active(keys: &str) -> String {
    format!(
        "Automatic approval is signed but not active yet: set {keys} in \
         /etc/pezate/pezate.toml, then run sudo pezate-config-apply. See \
         pezate-config-apply(8)."
    )
}

/// The two settings are written as the configuration's reader takes
/// them: each one alone, and both with Protect-0, give the mode asked
/// for, and then no setting is left to name.
#[test]
fn the_settings_named_are_the_ones_the_configuration_reads() {
    assert_eq!(setting_text(APPROVAL_SETTING), APPROVAL_KEY);
    assert_eq!(setting_text(ROLLBACK_SETTING), ROLLBACK_KEY);
    let table = |s: Setting| format!("[{}]\n{} = \"{}\"\n", s.0, s.1, s.2);
    let a = pezate_config::parse(table(APPROVAL_SETTING).as_bytes()).unwrap();
    assert_eq!(a.approval.mode, pezate_config::Mode::AutoLowRisk);
    let r = pezate_config::parse(table(ROLLBACK_SETTING).as_bytes()).unwrap();
    assert_eq!(r.rollback.mode, pezate_config::RollbackMode::Auto);
    let both = format!(
        "{PL0}{}{}",
        table(APPROVAL_SETTING),
        table(ROLLBACK_SETTING)
    );
    let cfg = pezate_config::parse(both.as_bytes()).unwrap();
    assert!(not_active_settings(&cfg).is_empty());
    assert_eq!(not_active_line(&cfg), None);
    // The policy's mode and the configuration's are one word.
    assert_eq!(APPROVAL_SETTING.2, pezate_approval::policy::MODE);
}

/// The line names exactly the settings that still keep automatic
/// approval off: the approval mode, rollback by hand, both, or none.
#[test]
fn the_not_active_line_names_exactly_the_missing_settings() {
    let parse = |t: &str| pezate_config::parse(t.as_bytes()).unwrap();
    // Only the approval mode is missing (rollback is auto, the default).
    let cfg = parse(PL0);
    assert_eq!(not_active_settings(&cfg), [APPROVAL_SETTING]);
    assert_eq!(not_active_line(&cfg), Some(not_active(APPROVAL_KEY)));
    // The same with rollback auto written out.
    let cfg = parse(&format!("{PL0}[rollback]\nmode = \"auto\"\n"));
    assert_eq!(not_active_line(&cfg), Some(not_active(APPROVAL_KEY)));
    // Both: manual approval (the default) and rollback by hand.
    let cfg = parse(&format!("{PL0}[rollback]\nmode = \"manual\"\n"));
    assert_eq!(
        not_active_settings(&cfg),
        [APPROVAL_SETTING, ROLLBACK_SETTING]
    );
    assert_eq!(
        not_active_line(&cfg),
        Some(not_active(&format!("{APPROVAL_KEY} and {ROLLBACK_KEY}")))
    );
    // Only rollback by hand. The reader refuses this file, so
    // `--auto-policy` never gets that far with it; the line is still
    // right for it.
    let text =
        format!("{PL0}[approval]\nmode = \"auto-low-risk\"\n[rollback]\nmode = \"manual\"\n");
    assert!(pezate_config::parse(text.as_bytes()).is_err());
    let mut cfg = parse(&format!("{PL0}[approval]\nmode = \"auto-low-risk\"\n"));
    assert_eq!(not_active_line(&cfg), None);
    cfg.rollback.mode = pezate_config::RollbackMode::Manual;
    assert_eq!(not_active_settings(&cfg), [ROLLBACK_SETTING]);
    assert_eq!(not_active_line(&cfg), Some(not_active(ROLLBACK_KEY)));
}

/// `--auto-policy` ends with the line for the configuration it read,
/// after the line that says the policy was placed.
#[test]
fn auto_policy_ends_with_the_settings_still_to_make() {
    let line_of = |config: &str| {
        let s = setup(Some(config), false, true)?;
        let (r, out) = auto_run(&s);
        assert!(r.is_ok(), "{r:?}");
        let last = out.lines().last().unwrap().to_string();
        assert_eq!(
            out.matches("not active yet").count(),
            usize::from(last.contains("not active yet"))
        );
        Some(last)
    };
    let Some(last) = line_of(PL0) else {
        return skip();
    };
    assert_eq!(last, not_active(APPROVAL_KEY));
    let both = format!("{PL0}[rollback]\nmode = \"manual\"\n");
    assert_eq!(
        line_of(&both).unwrap(),
        not_active(&format!("{APPROVAL_KEY} and {ROLLBACK_KEY}"))
    );
    // Nothing missing: the last line is the one that says it was placed.
    let on = format!("{PL0}[approval]\nmode = \"auto-low-risk\"\n");
    let last = line_of(&on).unwrap();
    assert!(
        last.starts_with("Automatic approval policy placed: "),
        "{last}"
    );
    // With rollback by hand too, the configuration is refused before
    // anything is shown or signed.
    let s = setup(
        Some(&format!("{on}[rollback]\nmode = \"manual\"\n")),
        false,
        true,
    )
    .unwrap();
    let (r, out) = auto_run(&s);
    assert!(r.is_err());
    assert_eq!(out, "");
    assert!(policy_files(&s.env).is_empty());
}

/// The line is English whatever `[ai] language` names, as every other
/// line of `--auto-policy`.
#[test]
fn the_not_active_line_is_english_in_every_language() {
    let config = format!("{PL0}[ai]\nlanguage = \"ja\"\n");
    let Some(s) = setup(Some(&config), false, true) else {
        return skip();
    };
    let (r, out) = auto_run(&s);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(out.lines().last().unwrap(), not_active(APPROVAL_KEY));
    assert!(out.is_ascii(), "{out}");
}

#[test]
fn no_yes_flag_of_any_kind() {
    let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
    assert_eq!(
        parse_args(&args(&["--auto-policy"])).unwrap(),
        Command::AutoPolicy
    );
    for v in [
        &["--auto-policy", "--yes"][..],
        &["--auto-policy", "-y"],
        &["--auto-policy", "--assume-yes"],
        &["--auto-policy", "--dry-run"],
        &["--auto-policy", "--auto-policy"],
        &["--from-setup", "--auto-policy"],
        &["--from-setup", "--yes"],
        &["--yes"],
        &["-y"],
    ] {
        assert_eq!(parse_args(&args(v)).unwrap_err().code, "usage", "{v:?}");
    }
}

#[test]
fn only_0_1_2_and_the_listing_descriptor_may_be_open() {
    let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    // As sudo leaves it: 0, 1, 2, and the descriptor listing them.
    assert!(fds_ok(&names(&["0", "1", "2", "3"]), 3));
    assert!(fds_ok(&names(&["0", "1", "2", "5"]), 5));
    assert!(fds_ok(&names(&["0", "1", "2"]), 3));
    for (v, listing) in [
        // An inherited descriptor beside the listing one.
        (&["0", "1", "2", "3", "4"][..], 4),
        (&["0", "1", "2", "3", "4"], 3),
        (&["0", "1", "2", "3", "7"], 3),
        // The lock's old number of the setup, the launcher's fd 3.
        (&["0", "1", "2", "3", "9"], 9),
        (&["0", "1", "2", "4"], 3),
        // Names the kernel does not write.
        (&["0", "1", "2", "03"], 3),
        (&["0", "1", "2", "+3"], 3),
        (&["0", "1", "2", "3", ""], 3),
        (&["0", "1", "2", "3", "x"], 3),
        (&["0", "1", "2", "3", "-1"], 3),
        (&["00", "1", "2", "3"], 3),
    ] {
        assert!(!fds_ok(&names(v), listing), "{v:?} {listing}");
    }
}

#[test]
fn the_bundle_cannot_carry_automatic_approval() {
    // The mode stays a key the setup never changes, and the setup's list
    // names nothing of the policy.
    assert!(SETUP_FIXED.contains(&"approval.mode"));
    assert!(!SETUP_MAY_CHANGE.contains(&"approval.mode"));
    assert!(!SETUP_MAY_CHANGE
        .iter()
        .any(|k| k.contains("auto") || k.contains("policy")));
    let env = Env::new(Some(PL0));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(
            &base_of(PL0),
            &format!("{PL0}[approval]\nmode = \"auto-low-risk\"\n"),
            None,
            "en",
        ),
    );
    assert_eq!(code(&o), "setup_field_not_allowed");
    assert_eq!(o.result.unwrap_err().detail, Some("approval.mode"));
    // A key of its own in the bundle is refused by the strict reader.
    for extra in [
        r#""auto_policy":true,"#,
        r#""auto_approval":"y","#,
        r#""policy":"x","#,
    ] {
        let b = bundle_json(&base_of(PL0), PL0, None, "en").replacen('{', &format!("{{{extra}"), 1);
        let o = run_again(&env, &Sys::all_yes(), &b);
        assert_eq!(code(&o), "bundle_invalid", "{extra}");
    }
}

// --- the setup: no line, never a signature --------------------------------

/// The protection level `text` declares, as parsed.
fn cfg_level(text: &str) -> pezate_config::Declaration {
    pezate_config::parse(text.as_bytes())
        .unwrap()
        .host
        .protection_level
}

#[test]
fn the_setup_never_signs_and_says_nothing_on_automatic_approval() {
    for (current, proposed) in [
        // The configuration written declares PL0 (the setup keeps a
        // level the current file declares, so it is the current file's).
        (Some(PL0), PL0),
        // It does not.
        (
            Some("[host]\nprotection_level = \"PL1\"\n"),
            "[host]\nprotection_level = \"PL1\"\n",
        ),
        (Some(""), ""),
        (None, ""),
    ] {
        // A person with a key, registered and on fd 3: still nothing is
        // signed.
        for (frame_too, registered) in [(true, false), (false, true)] {
            let Some(s) = setup(current, frame_too, registered) else {
                return skip();
            };
            let o = setup_run(&s, proposed);
            assert!(o.result.is_ok(), "{current:?} {proposed}: {}", o.out);
            assert!(!o.out.contains("Automatic approval"), "{}", o.out);
            assert!(!o.out.contains("--auto-policy"), "{}", o.out);
            let shown = s.sys.shown();
            assert!(!shown.contains(EXPECTED));
            assert!(!shown.contains(SIGN_PROMPT));
            assert!(!shown.contains(IN_ADVANCE));
            assert!(s.sys.sign_calls.borrow().is_empty());
            assert!(policy_files(&s.env).is_empty());
            let record = o.result.unwrap().record.unwrap();
            assert!(record.contains(" ai_key_written=no "), "{record}");
            let level = cfg_level(proposed);
            assert!(
                record.ends_with(&format!(
                    " protection_level={} applies_changes={}",
                    level.code(),
                    if level.applies() { "yes" } else { "no" }
                )),
                "{record}"
            );
            assert!(!record.contains("auto_policy"));
        }
    }
}

#[test]
fn the_not_protect_0_refusal_does_not_lower_the_level() {
    let text = sentence(AUTO_NOT_PL0).unwrap();
    assert_eq!(
        text,
        "This host is not declared Protect-0. Automatic approval works only on a Protect-0 \
         host, a test machine you can rebuild; do not lower the protection level to use it."
    );
    assert!(!text.contains("by hand"));
    assert!(!text.contains("protection_level ="));
}

#[test]
fn the_setup_leaves_a_policy_in_place_alone() {
    let Some(s) = setup(Some(PL0), true, false) else {
        return skip();
    };
    put(&s.env.p("etc/pezate/auto-approval/policy.json"), "old");
    let o = setup_run(&s, PL0);
    assert!(o.result.is_ok());
    assert_eq!(policy_files(&s.env), ["policy.json"]);
    assert_eq!(
        std::fs::read_to_string(s.env.p("etc/pezate/auto-approval/policy.json")).unwrap(),
        "old"
    );
}

// --- --auto-policy --------------------------------------------------------

fn auto_run(s: &Setup) -> (Result<AutoReport, Error>, String) {
    let mut out = Vec::new();
    let r = run_auto_policy(&s.env.paths, &s.env.spaths, &s.sys, &mut out);
    (r, String::from_utf8(out).unwrap())
}

#[test]
fn auto_policy_places_and_records() {
    let Some(s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    let (r, out) = auto_run(&s);
    let report = r.unwrap();
    let shown = s.sys.shown();
    // The whole policy, what it needs, what signing means, then the
    // question, in this order.
    let text = shown.find(EXPECTED).expect("the policy shown");
    let note = shown.find(POLICY_NOTE[0]).expect("the note");
    let advance = shown.find(IN_ADVANCE).expect("the sentence");
    let prompt = shown.find(SIGN_PROMPT).expect("the sign prompt");
    assert!(text < note && note < advance && advance < prompt);
    assert!(!shown.contains(OLD_HEADER));
    // Exactly one signing, after the whole screen, of root's own bytes,
    // with the key's fixed path.
    let calls = s.sys.sign_calls.borrow();
    assert_eq!(calls.len(), 1);
    let c = &calls[0];
    assert!(c.shown_before.contains(IN_ADVANCE) && c.shown_before.contains(SIGN_PROMPT));
    assert_eq!(c.bytes, EXPECTED.as_bytes());
    let (uid, gid) = person_ids().unwrap();
    assert_eq!((c.uid, c.gid), (uid, gid));
    assert_eq!(c.home, s.home.to_str().unwrap());
    assert_eq!(
        c.key,
        format!("{}/.config/pezate/approval_ed25519", s.home.display())
    );
    // One passphrase check before it, after the y and before the line
    // that says ssh-keygen signs, as the same person with the same home
    // and key.
    let checks = s.sys.passphrase_calls.borrow();
    assert_eq!(checks.len(), 1);
    let p = &checks[0];
    assert_eq!(
        (p.uid, p.gid, &p.home, &p.key),
        (c.uid, c.gid, &c.home, &c.key)
    );
    assert!(p.shown_before.contains(SIGN_PROMPT));
    assert!(!p.shown_before.contains(SIGNING_LINE));
    assert!(c.shown_before.contains(SIGNING_LINE));
    // Placed where the executor reads it, root's 0644.
    assert_eq!(policy_files(&s.env), ["policy.json", "policy.json.sig"]);
    let dir = s.env.p("etc/pezate/auto-approval");
    assert_eq!(
        std::fs::read(dir.join("policy.json")).unwrap(),
        EXPECTED.as_bytes()
    );
    assert_eq!(
        std::fs::read(dir.join("policy.json.sig")).unwrap(),
        SIG_A.as_bytes()
    );
    for f in ["policy.json", "policy.json.sig"] {
        let m = std::fs::symlink_metadata(dir.join(f)).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o644, "{f}");
    }
    let sha = pezate_plan_model::hash_bytes(EXPECTED.as_bytes());
    assert_eq!(
        report.record,
        format!(
            "auto_policy_placed policy={sha} policy_id={PID} not_after=2026-10-21T14:13:20Z \
             signer={} replaced=no sudo_uid={uid}",
            fp(PUB_A),
        )
    );
    assert_eq!(
        s.sys.audit.borrow().as_slice(),
        std::slice::from_ref(&report.record)
    );
    assert!(out.contains(&format!(
        "Automatic approval policy placed: /etc/pezate/auto-approval/policy.json ({sha}, \
         signed by {}, until 2026-10-21T14:13:20Z).",
        fp(PUB_A)
    )));
    assert!(out.ends_with(&format!("{}\n", not_active(APPROVAL_KEY))));
    // With the mode asked for already (and rollback auto, the default),
    // no such line.
    let Some(s) = setup(
        Some("[host]\nprotection_level = \"PL0\"\n[approval]\nmode = \"auto-low-risk\"\n"),
        false,
        true,
    ) else {
        return skip();
    };
    let (r, out) = auto_run(&s);
    assert!(r.is_ok());
    assert!(!out.contains("not active yet"));
}

#[test]
fn the_default_is_no() {
    for answer in [
        Some(""),
        Some("Y"),
        Some("yes"),
        Some("n"),
        Some(" y"),
        None,
    ] {
        let Some(s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        answers(&s.sys, &[answer]);
        let (r, _) = auto_run(&s);
        assert_eq!(r.unwrap_err().code, "declined", "{answer:?}");
        assert!(s.sys.shown().contains(EXPECTED));
        assert!(s.sys.shown().contains(DECLINED_LINE));
        assert!(s.sys.sign_calls.borrow().is_empty());
        assert!(policy_files(&s.env).is_empty());
        assert!(s.sys.audit.borrow().is_empty());
    }
}

#[test]
fn root_checks_the_signature_over_its_own_bytes() {
    for sig in [
        Ok(SIG_A_OTHER),
        Ok(SIG_B),
        Ok(SIG_A_APPROVAL_NS),
        Ok("not a signature"),
        Err(()),
    ] {
        let Some(mut s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        s.sys.signature = sig.map(str::to_string);
        let (r, _) = auto_run(&s);
        assert_eq!(r.unwrap_err().code, POLICY_SIGN_FAILED, "{sig:?}");
        assert_eq!(s.sys.sign_calls.borrow().len(), 1);
        assert!(policy_files(&s.env).is_empty(), "{sig:?}");
        assert!(s.sys.audit.borrow().is_empty());
    }
}

#[test]
fn a_key_open_to_others_or_a_link_is_never_signed_with() {
    type Spoil = fn(&Path);
    let cases: [(&str, Spoil); 7] = [
        ("key 0644", |h| {
            chmod(&h.join(".config/pezate/approval_ed25519"), 0o644)
        }),
        ("key 0640", |h| {
            chmod(&h.join(".config/pezate/approval_ed25519"), 0o640)
        }),
        ("key 4600", |h| {
            chmod(&h.join(".config/pezate/approval_ed25519"), 0o4600)
        }),
        ("key 0700", |h| {
            chmod(&h.join(".config/pezate/approval_ed25519"), 0o700)
        }),
        ("dir 0755", |h| chmod(&h.join(".config/pezate"), 0o755)),
        ("key link", |h| {
            let k = h.join(".config/pezate/approval_ed25519");
            std::fs::rename(&k, h.join("elsewhere")).unwrap();
            std::os::unix::fs::symlink(h.join("elsewhere"), &k).unwrap();
        }),
        ("dir link", |h| {
            let d = h.join(".config/pezate");
            std::fs::rename(&d, h.join("moved")).unwrap();
            std::os::unix::fs::symlink(h.join("moved"), &d).unwrap();
        }),
    ];
    for (what, spoil) in cases {
        let Some(s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        spoil(&s.home);
        let (r, _) = auto_run(&s);
        let code = r.unwrap_err().code;
        // Through a linked directory the public key is not found at all.
        if what == "dir link" {
            assert!(
                code == AUTO_NO_APPROVAL_KEY || code == BAD_KEY_MODE,
                "{code}"
            );
        } else {
            assert_eq!(code, BAD_KEY_MODE, "{what}");
        }
        assert!(s.sys.sign_calls.borrow().is_empty(), "{what}");
        assert!(s.sys.passphrase_calls.borrow().is_empty(), "{what}");
        assert!(policy_files(&s.env).is_empty(), "{what}");
    }
}

#[test]
fn no_key_bytes_and_no_signature_in_any_output() {
    let Some(s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    let (r, out) = auto_run(&s);
    assert!(r.is_ok());
    let sig_body = SIG_A.lines().nth(1).unwrap();
    let audit = s.sys.audit.borrow().join("\n");
    for text in [&out, &s.sys.shown(), &audit] {
        assert!(!text.contains(KEY_CANARY));
        assert!(!text.contains(sig_body));
        assert!(!text.contains("AAAAC3NzaC1lZDI1NTE5"));
    }
    // The child is given the key's path, never its bytes.
    let calls = s.sys.sign_calls.borrow();
    assert!(!String::from_utf8_lossy(&calls[0].bytes).contains(KEY_CANARY));
}

#[test]
fn auto_policy_refusals() {
    let cases: [(&str, Option<&str>, bool, &str); 5] = [
        (
            "not PL0",
            Some("[host]\nprotection_level = \"PL1\"\n"),
            true,
            AUTO_NOT_PL0,
        ),
        ("undeclared", Some(""), true, AUTO_NOT_PL0),
        (
            "diff-backup",
            Some("[host]\nprotection_level = \"PL0\"\n[snapshot]\nbackend = \"diff-backup\"\n"),
            true,
            AUTO_NOT_SNAPPER,
        ),
        ("not registered", Some(PL0), false, AUTO_NO_APPROVAL_KEY),
        (
            "other signers",
            Some("[host]\nprotection_level = \"PL0\"\n[approval]\nsigners = \"/etc/pezate/other.d/\"\n"),
            true,
            "signers_not_default",
        ),
    ];
    for (what, current, registered, want) in cases {
        let Some(s) = setup(current, false, registered) else {
            return skip();
        };
        let (r, _) = auto_run(&s);
        assert_eq!(r.unwrap_err().code, want, "{what}");
        assert!(!s.sys.term.borrow().opened, "{what}");
        assert!(policy_files(&s.env).is_empty());
    }
    // No SUDO_UID: nobody to sign.
    let Some(mut s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    s.sys.sudo_uid = None;
    assert_eq!(auto_run(&s).0.unwrap_err().code, AUTO_NO_APPROVAL_KEY);
    // No host id, another signature: nothing placed.
    let Some(mut s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    s.sys.host_id = Err(());
    assert_eq!(auto_run(&s).0.unwrap_err().code, HOST_ID_UNAVAILABLE);
    assert!(s.sys.sign_calls.borrow().is_empty());
    // Not root.
    struct NotRoot(Sys);
    impl System for NotRoot {
        fn euid(&self) -> u32 {
            1000
        }
        fn now(&self) -> Option<u64> {
            self.0.now()
        }
    }
    impl SetupSystem for NotRoot {
        fn as_system(&self) -> &dyn System {
            self
        }
        fn harden(&self) -> Result<(), ()> {
            Ok(())
        }
        fn lock_fd_env(&self) -> Option<OsString> {
            None
        }
        fn terminal(&self) -> Result<Box<dyn Terminal>, ()> {
            self.0.terminal()
        }
        fn audit(&self, line: &str) -> Result<(), ()> {
            self.0.audit(line)
        }
    }
    let env = Env::new(Some(PL0));
    let mut out = Vec::new();
    let e = run_auto_policy(&env.paths, &env.spaths, &NotRoot(Sys::all_yes()), &mut out);
    assert_eq!(e.unwrap_err().code, "not_root");
}

#[test]
fn sudo_uid_must_name_the_person_whose_key_it_is() {
    let (uid, gid) = match person_ids() {
        Some(x) => x,
        None => return skip(),
    };
    let other = if uid + 1 < *approver::HUMAN_IDS.end() {
        uid + 1
    } else {
        uid - 1
    };
    type Passwd = fn(&Path, u32, u32, u32) -> String;
    let cases: [(&str, String, Passwd, &str); 5] = [
        // root.
        (
            "0",
            "0".to_string(),
            |h, u, g, _| {
                format!(
                    "root:x:0:0:root:/root:/bin/bash\nalice:x:{u}:{g}::{}:/bin/bash\n",
                    h.display()
                )
            },
            "approver_refused",
        ),
        // Not a number.
        (
            "not numeric",
            "alice".to_string(),
            |h, u, g, _| format!("alice:x:{u}:{g}::{}:/bin/bash\n", h.display()),
            "approver_refused",
        ),
        // A uid with no passwd entry.
        (
            "no entry",
            other.to_string(),
            |h, u, g, _| format!("alice:x:{u}:{g}::{}:/bin/bash\n", h.display()),
            "approver_refused",
        ),
        // The name of the uid's entry is another uid's first: passwd and
        // SUDO_UID disagree.
        (
            "disagrees",
            uid.to_string(),
            |h, u, g, o| {
                format!(
                    "alice:x:{o}:{g}::{}:/bin/bash\nalice:x:{u}:{g}::{}:/bin/bash\n",
                    h.display(),
                    h.display()
                )
            },
            "approver_refused",
        ),
        // Another person whose home is alice's: the key is not theirs.
        (
            "another owner",
            other.to_string(),
            |h, u, g, o| {
                format!(
                    "alice:x:{u}:{g}::{}:/bin/bash\nbob:x:{o}:{g}::{}:/bin/bash\n",
                    h.display(),
                    h.display()
                )
            },
            BAD_KEY_MODE,
        ),
    ];
    for (what, sudo_uid, passwd, want) in cases {
        let Some(mut s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        put(&s.env.p("passwd"), &passwd(&s.home, uid, gid, other));
        s.sys.sudo_uid = Some(OsString::from(sudo_uid));
        let (r, _) = auto_run(&s);
        assert_eq!(r.unwrap_err().code, want, "{what}");
        assert!(s.sys.sign_calls.borrow().is_empty(), "{what}");
        assert!(policy_files(&s.env).is_empty(), "{what}");
    }
}

#[test]
fn a_policy_that_appears_meanwhile_is_never_overwritten() {
    let Some(mut s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    // Another process puts a signature in place just before policy.json
    // gets its name.
    s.sys.put_before_rename = Some((
        "policy.json",
        s.env.p("etc/pezate/auto-approval/policy.json.sig"),
        "raced".to_string(),
    ));
    let (r, _) = auto_run(&s);
    assert_eq!(r.unwrap_err().code, POLICY_EXISTS);
    // Its file is left; ours is taken away again.
    assert_eq!(policy_files(&s.env), ["policy.json.sig"]);
    assert_eq!(
        std::fs::read_to_string(s.env.p("etc/pezate/auto-approval/policy.json.sig")).unwrap(),
        "raced"
    );
    assert!(s.sys.audit.borrow().is_empty());
}

#[test]
fn a_failed_write_takes_the_new_policy_away() {
    for dir_before in [true, false] {
        let Some(mut s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        if !dir_before {
            std::fs::remove_dir(s.env.p("etc/pezate/auto-approval")).unwrap();
        }
        s.sys.fail_before_rename = Some("policy.json.sig");
        let (r, _) = auto_run(&s);
        assert_eq!(r.unwrap_err().code, "crash");
        assert_eq!(
            s.env.p("etc/pezate/auto-approval").exists(),
            dir_before,
            "{dir_before}"
        );
        assert!(policy_files(&s.env).is_empty());
        assert!(s.sys.audit.borrow().is_empty());
    }
}

#[test]
fn auto_policy_replaces_only_after_showing_both_and_a_y() {
    let old = "{\"old\":\"policy\"}";
    for (answer, replaced) in [(Some("y"), true), (Some(""), false), (None, false)] {
        let Some(s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        put(&s.env.p("etc/pezate/auto-approval/policy.json"), old);
        put(
            &s.env.p("etc/pezate/auto-approval/policy.json.sig"),
            "old sig",
        );
        answers(&s.sys, &[answer]);
        let (r, _) = auto_run(&s);
        let shown = s.sys.shown();
        let o = shown.find(OLD_HEADER).unwrap();
        let old_at = shown.find(old).unwrap();
        let new_at = shown.find(EXPECTED).unwrap();
        let advance = shown.find(IN_ADVANCE).unwrap();
        let ask = shown.find(REPLACE_PROMPT).unwrap();
        assert!(o < old_at && old_at < new_at && new_at < advance && advance < ask);
        let dir = s.env.p("etc/pezate/auto-approval");
        let now = std::fs::read_to_string(dir.join("policy.json")).unwrap();
        if replaced {
            let report = r.unwrap();
            assert_eq!(now, EXPECTED);
            assert!(report.record.contains(" replaced=yes "));
            assert!(report.warnings.is_empty());
            assert!(!s.env.p(&format!("etc/pezate/{STAGING_DIR}")).exists());
            let m = std::fs::symlink_metadata(&dir).unwrap();
            assert_eq!(m.mode() & 0o7777, 0o755);
        } else {
            assert_eq!(r.unwrap_err().code, "declined");
            assert_eq!(now, old);
            assert!(s.sys.sign_calls.borrow().is_empty());
        }
        assert_eq!(policy_files(&s.env), ["policy.json", "policy.json.sig"]);
    }
    // A policy in place that is not text is not shown.
    let Some(s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    std::fs::write(
        s.env.p("etc/pezate/auto-approval/policy.json"),
        b"\x1b]0;title\x07",
    )
    .unwrap();
    chmod(&s.env.p("etc/pezate/auto-approval/policy.json"), 0o644);
    let (r, _) = auto_run(&s);
    assert!(r.is_ok());
    assert!(s.sys.shown().contains(OLD_NOT_SHOWN));
    assert!(!s.sys.shown().contains('\x1b'));
    // Nor one that cannot be read as a file (a link): the line says so,
    // never an empty policy.
    let Some(s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    put(&s.env.p("elsewhere.json"), old);
    std::os::unix::fs::symlink(
        s.env.p("elsewhere.json"),
        s.env.p("etc/pezate/auto-approval/policy.json"),
    )
    .unwrap();
    answers(&s.sys, &[None]);
    let (r, _) = auto_run(&s);
    assert_eq!(r.unwrap_err().code, "declined");
    let shown = s.sys.shown();
    let o = shown.find(OLD_HEADER).unwrap();
    let n = shown.find(OLD_NOT_SHOWN).unwrap();
    let new_at = shown.find(POLICY_HEADER).unwrap();
    assert!(o < n && n < new_at);
    assert!(!shown.contains(old));
}

#[test]
fn a_staging_directory_left_by_a_stopped_run_is_named() {
    let Some(s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    put(&s.env.p("etc/pezate/auto-approval/policy.json"), "{}");
    mkdir(&s.env.p(&format!("etc/pezate/{STAGING_DIR}")), 0o755);
    let (r, _) = auto_run(&s);
    let e = r.unwrap_err();
    assert_eq!(e.code, POLICY_STAGING_LEFT);
    assert!(hint(e.code).unwrap().contains(STAGING_DIR));
    // Nothing changed: the old policy and the left directory stay.
    assert_eq!(
        std::fs::read_to_string(s.env.p("etc/pezate/auto-approval/policy.json")).unwrap(),
        "{}"
    );
    assert!(s.env.p(&format!("etc/pezate/{STAGING_DIR}")).exists());
}

// --- the approval key's passphrase ------------------------------------------

/// A security key's public key: synthetic (made of fixed bytes; no
/// private key was ever made for it).
const PUB_SK: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAABHNzaDo=";

#[test]
fn a_key_without_a_passphrase_is_never_signed_with() {
    let Some(mut s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    s.sys.passphrase = Ok(Passphrase::Empty);
    let (r, out) = auto_run(&s);
    let e = r.unwrap_err();
    assert_eq!(e.code, APPROVAL_KEY_NO_PASSPHRASE);
    assert_eq!(exit_code(e.code), 33);
    // Checked once, after the y; never signed, nothing placed or sent.
    assert_eq!(s.sys.passphrase_calls.borrow().len(), 1);
    assert!(s.sys.passphrase_calls.borrow()[0]
        .shown_before
        .contains(SIGN_PROMPT));
    assert!(s.sys.sign_calls.borrow().is_empty());
    assert!(!s.sys.shown().contains(SIGNING_LINE));
    assert!(policy_files(&s.env).is_empty());
    assert!(s.sys.audit.borrow().is_empty());
    assert!(out.is_empty());
    // The way out adds a passphrase as the person, without sudo, and
    // pezate never reads it.
    let h = hint(e.code).unwrap();
    assert!(h.contains("ssh-keygen -p -f ~/.config/pezate/approval_ed25519"));
    assert!(h.contains("pezate never reads it"));
    assert!(h.contains("sudo pezate-config-apply --auto-policy"));
}

#[test]
fn a_passphrase_check_that_cannot_tell_signs_nothing() {
    let Some(mut s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    s.sys.passphrase = Err(());
    let (r, _) = auto_run(&s);
    let e = r.unwrap_err();
    assert_eq!(e.code, PASSPHRASE_CHECK_FAILED);
    assert_eq!(exit_code(e.code), 35);
    assert_eq!(s.sys.passphrase_calls.borrow().len(), 1);
    assert!(s.sys.sign_calls.borrow().is_empty());
    assert!(policy_files(&s.env).is_empty());
    assert!(hint(e.code).unwrap().contains("10 seconds"));
}

#[test]
fn a_security_key_is_refused_before_anything_is_shown() {
    let Some(s) = setup(Some(PL0), false, false) else {
        return skip();
    };
    put(
        &s.home.join(".config/pezate/approval_ed25519.pub"),
        &format!("{PUB_SK} synthetic\n"),
    );
    mkdir(&s.env.p("etc/pezate/signers.d"), 0o755);
    put(
        &s.env.p("etc/pezate/signers.d/alice.pub"),
        &format!("{PUB_SK}\n"),
    );
    let (r, _) = auto_run(&s);
    let e = r.unwrap_err();
    assert_eq!(e.code, APPROVAL_KEY_KIND_NOT_SUPPORTED);
    assert_eq!(exit_code(e.code), 34);
    assert!(!s.sys.term.borrow().opened);
    assert!(s.sys.passphrase_calls.borrow().is_empty());
    assert!(s.sys.sign_calls.borrow().is_empty());
    assert!(policy_files(&s.env).is_empty());
    assert!(hint(e.code).unwrap().contains("sk-ssh-ed25519"));
    assert!(kind_supported(PUB_A));
    assert!(!kind_supported(PUB_SK));
    assert!(!kind_supported("  sk-ecdsa-sha2-nistp256@openssh.com AAAA"));
    assert!(kind_supported(""));
}

/// A request for `home`, as the test's own uid and gid (std's child
/// then changes nothing, and no root is needed).
fn own_request<'a>(home: &'a str, key: String) -> SignRequest<'a> {
    let (uid, gid) = ids();
    SignRequest {
        uid,
        gid,
        home,
        key,
        bytes: b"",
    }
}

/// A new empty directory for a fake ssh-keygen.
fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pezate-cafs-pp-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    mkdir(&d, 0o700);
    d
}

/// A fake ssh-keygen in `dir` that writes what it was given into `dir`
/// (its `HOME`) and exits with the status in `dir/code`.
fn recorder(dir: &Path) -> String {
    let prog = dir.join("fake-keygen");
    std::fs::write(
        &prog,
        "#!/bin/sh\n\
         d=\"$HOME\"\n\
         for a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$d/argv\"\n\
         env > \"$d/env\"\n\
         f0=\"$(readlink /proc/$$/fd/0)\"\n\
         f1=\"$(readlink /proc/$$/fd/1)\"\n\
         f2=\"$(readlink /proc/$$/fd/2)\"\n\
         printf '%s\\n' \"$f0\" \"$f1\" \"$f2\" > \"$d/fds\"\n\
         cut -d ' ' -f 5 /proc/$$/stat > \"$d/pgrp\"\n\
         echo $$ > \"$d/pid\"\n\
         pwd > \"$d/cwd\"\n\
         exit \"$(cat \"$d/code\")\"\n",
    )
    .unwrap();
    chmod(&prog, 0o755);
    prog.to_str().unwrap().to_string()
}

/// [`crate::auto_policy::real::passphrase_within`], tried again while the fake program did
/// not start (another test's fork may hold it open for writing a moment:
/// ETXTBSY).
fn check_until_started(
    prog: &str,
    req: &SignRequest<'_>,
    dir: &Path,
    timeout: std::time::Duration,
) -> Result<Passphrase, ()> {
    for _ in 0..50 {
        let _ = std::fs::remove_file(dir.join("pid"));
        let r = crate::auto_policy::real::passphrase_within(prog, req, timeout);
        if dir.join("pid").exists() {
            return r;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("the fake ssh-keygen never started");
}

#[test]
fn the_passphrase_check_runs_ssh_keygen_y_with_an_empty_passphrase_only() {
    let dir = scratch();
    let home = dir.to_str().unwrap().to_string();
    let prog = recorder(&dir);
    let key = format!("{home}/.config/pezate/approval_ed25519");
    let req = own_request(&home, key.clone());
    let t = std::time::Duration::from_secs(20);
    // Exit 0: the key opened with the empty passphrase.
    put(&dir.join("code"), "0\n");
    assert_eq!(
        check_until_started(&prog, &req, &dir, t),
        Ok(Passphrase::Empty)
    );
    let read = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap();
    // The argv: the program itself (no shell), -y, -P, one empty
    // argument, -f, the key's path.
    assert_eq!(read("argv"), format!("-y\n-P\n\n-f\n{key}\n"));
    assert_eq!(passphrase_args(&key), ["-y", "-P", "", "-f", key.as_str()]);
    // The environment: HOME and PATH (a shell adds a few of its own);
    // no agent, askpass or display variable.
    let env = read("env");
    let names: Vec<&str> = env
        .lines()
        .filter_map(|l| l.split_once('=').map(|(n, _)| n))
        .collect();
    for n in &names {
        assert!(
            ["HOME", "PATH", "PWD", "OLDPWD", "SHLVL", "_"].contains(n),
            "{n}"
        );
    }
    for v in AGENT_VARS {
        assert!(!names.contains(&v), "{v}");
    }
    assert!(env.lines().any(|l| l == format!("HOME={home}")));
    assert!(env.lines().any(|l| l == format!("PATH={SIGN_PATH}")));
    // Standard input, output and error on /dev/null; its own process
    // group; working directory /.
    assert_eq!(read("fds"), "/dev/null\n/dev/null\n/dev/null\n");
    assert_eq!(read("pgrp"), read("pid"));
    assert_eq!(read("cwd"), "/\n");
    // Any other end: the key has a passphrase (or cannot be opened).
    for code in ["255", "1"] {
        put(&dir.join("code"), &format!("{code}\n"));
        assert_eq!(
            check_until_started(&prog, &req, &dir, t),
            Ok(Passphrase::NotEmpty),
            "{code}"
        );
    }
    // A program that cannot be started: no answer.
    assert_eq!(
        crate::auto_policy::real::passphrase_within(&format!("{home}/missing"), &req, t),
        Err(())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_check_and_the_signing_run_as_the_same_person() {
    // Both children are built on one command: the same program, uid,
    // gid, environment and working directory; only the arguments and
    // the standard streams differ.
    let req = SignRequest {
        uid: 1234,
        gid: 2345,
        home: "/home/alice",
        key: "/home/alice/.config/pezate/approval_ed25519".to_string(),
        bytes: b"x",
    };
    let check = crate::auto_policy::real::passphrase_command(SSH_KEYGEN, &req);
    let sign = crate::auto_policy::real::sign_command(SSH_KEYGEN, &req);
    let base = crate::auto_policy::real::person_command(SSH_KEYGEN, &req);
    let envs = |c: &std::process::Command| {
        c.get_envs()
            .map(|(k, v)| (k.to_owned(), v.map(OsStr::to_owned)))
            .collect::<Vec<_>>()
    };
    for c in [&check, &sign] {
        assert_eq!(c.get_program(), OsStr::new("/usr/bin/ssh-keygen"));
        assert_eq!(envs(c), envs(&base));
        assert_eq!(c.get_current_dir(), Some(Path::new("/")));
        for v in AGENT_VARS {
            assert!(!c.get_envs().any(|(k, _)| k == v), "{v}");
        }
    }
    assert_eq!(
        envs(&base),
        [
            (OsString::from("HOME"), Some(OsString::from("/home/alice"))),
            (OsString::from("PATH"), Some(OsString::from(SIGN_PATH))),
        ]
    );
    let args = |c: &std::process::Command| {
        c.get_args()
            .map(|a| a.to_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(args(&check), passphrase_args(&req.key));
    assert_eq!(args(&sign), sign_args(&req.key));
    // The uid and gid are not readable back from a Command: the fake
    // system above checks that both calls get the same request, and the
    // real run below that the child runs as the request's uid.
}

#[test]
fn a_check_that_does_not_end_is_killed_with_its_group() {
    let dir = scratch();
    let home = dir.to_str().unwrap().to_string();
    let prog = dir.join("fake-keygen");
    std::fs::write(
        &prog,
        "#!/bin/sh\n\
         sleep 60 &\n\
         echo $! > \"$HOME/bg\"\n\
         id -u > \"$HOME/uid\"\n\
         echo $$ > \"$HOME/pid\"\n\
         wait\n",
    )
    .unwrap();
    chmod(&prog, 0o755);
    let req = own_request(&home, format!("{home}/key"));
    let started = std::time::Instant::now();
    let r = check_until_started(
        prog.to_str().unwrap(),
        &req,
        &dir,
        std::time::Duration::from_millis(1500),
    );
    assert_eq!(r, Err(()));
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
    let read = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap();
    assert_eq!(read("uid").trim(), ids().0.to_string());
    // The shell and the sleep it started are gone (or dead, waiting to be
    // reaped by init).
    for f in ["pid", "bg"] {
        let pid = read(f).trim().to_string();
        let gone = (0..100).any(|_| {
            let st = std::fs::read_to_string(format!("/proc/{pid}/stat"));
            let dead = match st {
                Err(_) => true,
                Ok(t) => t
                    .rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z') || rest.starts_with('X')),
            };
            if !dead {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            dead
        });
        assert!(gone, "{f} {pid} still runs");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn real_ssh_keygen_tells_a_key_without_a_passphrase() {
    // Synthetic keys made here, in a scratch directory removed after.
    // Written from ssh-keygen(1) (-t, -N, -C, -f, -q to make them).
    if !Path::new(SSH_KEYGEN).exists() {
        eprintln!("skipped: no {SSH_KEYGEN}");
        return;
    }
    let dir = scratch();
    let home = dir.to_str().unwrap().to_string();
    let make = |name: &str, pp: &str| {
        let ok = std::process::Command::new(SSH_KEYGEN)
            .args([
                "-q",
                "-t",
                "ed25519",
                "-C",
                "synthetic-test",
                "-N",
                pp,
                "-f",
            ])
            .arg(dir.join(name))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "{name}");
    };
    make("nopass", "");
    make("withpass", "synthetic-test-pp");
    let t = std::time::Duration::from_secs(20);
    for (name, want) in [
        ("nopass", Ok(Passphrase::Empty)),
        ("withpass", Ok(Passphrase::NotEmpty)),
        ("missing", Ok(Passphrase::NotEmpty)),
    ] {
        let req = own_request(&home, format!("{home}/{name}"));
        assert_eq!(
            crate::auto_policy::real::passphrase_within(SSH_KEYGEN, &req, t),
            want,
            "{name}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// --- a wrong passphrase is asked for again --------------------------------

use pezate_approval::signing::{
    retry_line, Attempt, MAX_STDERR, SAID_LINE, WRONG_PASSPHRASE_HEAD, WRONG_PASSPHRASE_TAIL,
};

/// The end of a run on a wrong passphrase for the key of `s`.
fn wrong_passphrase_end(s: &Setup) -> Attempt {
    let key = format!("{}/.config/pezate/approval_ed25519", s.home.display());
    Attempt::Exited {
        code: 255,
        stderr: [
            WRONG_PASSPHRASE_HEAD,
            key.as_bytes(),
            WRONG_PASSPHRASE_TAIL,
            b"\r\n",
        ]
        .concat(),
    }
}

#[test]
fn a_wrong_passphrase_is_asked_again_with_the_same_policy() {
    for wrong in [1usize, 2] {
        let Some(s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        for _ in 0..wrong {
            let end = wrong_passphrase_end(&s);
            s.sys.sign_ends.borrow_mut().push_back(end);
        }
        let (r, _) = auto_run(&s);
        r.unwrap();
        // One question, one passphrase check, and every run with the
        // same request: the same person, key and bytes.
        let shown = s.sys.shown();
        assert_eq!(shown.matches(SIGN_PROMPT).count(), 1);
        assert_eq!(shown.matches(SIGNING_LINE).count(), 1);
        assert_eq!(s.sys.passphrase_calls.borrow().len(), 1);
        let calls = s.sys.sign_calls.borrow();
        assert_eq!(calls.len(), wrong + 1);
        for c in calls.iter() {
            assert_eq!(c.bytes, EXPECTED.as_bytes());
            assert_eq!(
                pezate_plan_model::hash_bytes(&c.bytes),
                pezate_plan_model::hash_bytes(EXPECTED.as_bytes())
            );
            assert_eq!(
                (c.uid, c.gid, &c.key),
                (calls[0].uid, calls[0].gid, &calls[0].key)
            );
        }
        // The fixed line before each further run, and nothing ssh-keygen
        // wrote.
        assert!(shown.contains(&format!("{}\n", retry_line(2))));
        assert_eq!(shown.contains(&retry_line(3)), wrong == 2);
        assert!(!shown.contains("incorrect passphrase"));
        assert!(!shown.contains(SAID_LINE));
        assert_eq!(policy_files(&s.env), ["policy.json", "policy.json.sig"]);
    }
}

#[test]
fn the_third_wrong_passphrase_signs_nothing() {
    let Some(s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    for _ in 0..5 {
        let end = wrong_passphrase_end(&s);
        s.sys.sign_ends.borrow_mut().push_back(end);
    }
    let (r, out) = auto_run(&s);
    assert_eq!(r.unwrap_err().code, POLICY_SIGN_FAILED);
    assert_eq!(s.sys.sign_calls.borrow().len(), 3);
    let shown = s.sys.shown();
    assert!(shown.contains(&retry_line(2)) && shown.contains(&retry_line(3)));
    // What the third run wrote is shown on the terminal once, after the
    // fixed line and the last line of a further run; what the first two
    // wrote is not.
    assert_eq!(shown.matches(SAID_LINE).count(), 1);
    assert_eq!(shown.matches("incorrect passphrase").count(), 1);
    let key = format!("{}/.config/pezate/approval_ed25519", s.home.display());
    assert!(shown.contains(&format!(
        "{}\n{SAID_LINE}\nLoad key \"{key}\": incorrect passphrase supplied to decrypt private key\n",
        retry_line(3)
    )));
    assert!(policy_files(&s.env).is_empty());
    // The terminal only: not the standard output, not the audit log.
    assert!(!out.contains(SAID_LINE) && !out.contains("incorrect passphrase"));
    assert!(s.sys.audit.borrow().is_empty());
}

#[test]
fn another_failure_of_the_signing_is_not_run_again() {
    let others = [
        Attempt::Stopped,
        Attempt::Exited {
            code: 255,
            stderr: Vec::new(),
        },
        Attempt::Exited {
            code: 255,
            stderr: b"Couldn't load public key /k: No such file or directory\r\n".to_vec(),
        },
        Attempt::Exited {
            code: 255,
            stderr: [
                WRONG_PASSPHRASE_HEAD,
                b"/another/key",
                WRONG_PASSPHRASE_TAIL,
                b"\r\n",
            ]
            .concat(),
        },
    ];
    for other in others {
        let Some(s) = setup(Some(PL0), false, true) else {
            return skip();
        };
        s.sys.sign_ends.borrow_mut().push_back(other.clone());
        let (r, out) = auto_run(&s);
        assert_eq!(r.unwrap_err().code, POLICY_SIGN_FAILED, "{other:?}");
        assert_eq!(s.sys.sign_calls.borrow().len(), 1, "{other:?}");
        let shown = s.sys.shown();
        assert!(!shown.contains("Try again"));
        // What the run wrote, when it exited and wrote something, once
        // on the terminal.
        let wrote = matches!(&other, Attempt::Exited { stderr, .. } if !stderr.is_empty());
        assert_eq!(
            shown.matches(SAID_LINE).count(),
            usize::from(wrote),
            "{other:?}"
        );
        assert!(!out.contains(SAID_LINE));
        assert!(s.sys.audit.borrow().is_empty());
        assert!(policy_files(&s.env).is_empty());
    }
}

#[test]
fn what_ssh_keygen_wrote_is_shown_without_control_characters_and_never_logged() {
    let Some(s) = setup(Some(PL0), false, true) else {
        return skip();
    };
    let mut stderr = b"\x1b[2J\x1b[31msynthetic-marker failed\x07\r\nnext\rline\n".to_vec();
    let before = stderr.len();
    stderr.resize(before + 2 * MAX_STDERR, b'z');
    s.sys
        .sign_ends
        .borrow_mut()
        .push_back(Attempt::Exited { code: 255, stderr });
    let (r, out) = auto_run(&s);
    let e = r.unwrap_err();
    assert_eq!(e.code, POLICY_SIGN_FAILED);
    let shown = s.sys.shown();
    assert_eq!(shown.matches(SAID_LINE).count(), 1);
    // Cut at 8 KiB of what was written, then the writer's line end.
    let head = format!("{SAID_LINE}\n?[2J?[31msynthetic-marker failed?\nnext?line\n");
    let rest = "z".repeat(MAX_STDERR - before);
    assert!(shown.contains(&format!("{head}{rest}\n")), "{shown:?}");
    assert!(!shown.contains(&format!("{rest}z")));
    assert!(!shown.contains('\x1b') && !shown.contains('\r') && !shown.contains('\x07'));
    // Nothing of it in the standard output, the error or the audit log.
    assert!(!out.contains("synthetic-marker") && !out.contains(SAID_LINE));
    assert!(!format!("{e:?}").contains("synthetic-marker"));
    assert!(s
        .sys
        .audit
        .borrow()
        .iter()
        .all(|l| !l.contains("synthetic-marker")));
    assert!(policy_files(&s.env).is_empty());
}

/// [`crate::auto_policy::real::sign_with`] on `sh -c script`, with `x`
/// on its standard input.
fn sign_with_script(script: &str, timeout: std::time::Duration) -> Attempt {
    let mut c = std::process::Command::new("/bin/sh");
    c.args(["-c", script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    crate::auto_policy::real::sign_with(c, b"x", timeout)
}

#[test]
fn the_signing_child_answers_how_it_ended() {
    let t = std::time::Duration::from_secs(20);
    assert_eq!(
        sign_with_script("cat >/dev/null; echo signature", t),
        Attempt::Signed(b"signature\n".to_vec())
    );
    // What it wrote to standard error is dropped when it signed.
    assert_eq!(
        sign_with_script("cat >/dev/null; echo note >&2; echo signature", t),
        Attempt::Signed(b"signature\n".to_vec())
    );
    // A status other than 0: the status and the whole standard error.
    assert_eq!(
        sign_with_script("cat >/dev/null; printf 'a line\\r\\n' >&2; exit 255", t),
        Attempt::Exited {
            code: 255,
            stderr: b"a line\r\n".to_vec()
        }
    );
    assert_eq!(
        sign_with_script("cat >/dev/null; exit 3", t),
        Attempt::Exited {
            code: 3,
            stderr: Vec::new()
        }
    );
    // A signal, too much on either stream, and the timeout: never an
    // end that is run again.
    assert_eq!(
        sign_with_script("cat >/dev/null; kill -KILL $$", t),
        Attempt::Stopped
    );
    let much = format!(
        "cat >/dev/null; head -c {} /dev/zero >&2; exit 255",
        MAX_STDERR + 1
    );
    assert_eq!(sign_with_script(&much, t), Attempt::Stopped);
    let much = format!(
        "cat >/dev/null; head -c {} /dev/zero; exit 0",
        pezate_approval::MAX_SIGNATURE + 1
    );
    assert_eq!(sign_with_script(&much, t), Attempt::Stopped);
    assert_eq!(
        sign_with_script(
            "cat >/dev/null; echo late >&2; exec sleep 30",
            std::time::Duration::from_millis(300)
        ),
        Attempt::Stopped
    );
    // A program that cannot be started.
    let mut c = std::process::Command::new("/nonexistent/pezate-test-ssh-keygen");
    c.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    assert_eq!(
        crate::auto_policy::real::sign_with(c, b"x", t),
        Attempt::Stopped
    );
}
