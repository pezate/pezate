// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The files of a hand-off and every refusal. `run.sh` and the step files
//! are never run here: only their text is checked.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use pezate_ipc::hand_off::HandOffFetched;
use pezate_ipc::{DataSection, ScriptBundle};
use pezate_plan_model::{
    self as plan, CheckKind, CheckStep, FileStep, PackageAction, PackageStep, Procedure, Step,
    UnitAction, UnitStep,
};

use super::*;

const HOST: &str = "0123456789abcdef0123456789abcdef";
const INV: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
fn proc() -> Procedure {
    Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: HOST.into(),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: INV.into(),
        steps: vec![
            Step::Snapshot {},
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: "openssl".into(),
                from: "1.0-1".into(),
                to: Some("1.0-2".into()),
                cves: vec![],
            }),
            Step::Unit(UnitStep {
                action: UnitAction::Restart,
                name: "nginx.service".into(),
            }),
            Step::Check(CheckStep {
                kind: CheckKind::UnitActive,
                name: Some("nginx.service".into()),
                port: None,
                url: None,
                expect: None,
                profile: None,
            }),
        ],
        explain: Some("Upgrade openssl.\nESC:\u{1b}[31m bidi:\u{202e}".into()),
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

fn fetched(p: &Procedure) -> HandOffFetched {
    let bytes = String::from_utf8(plan::canonical(p).unwrap()).unwrap();
    HandOffFetched {
        plan_id: p.plan_id.clone(),
        plan_hash: plan::hash_bytes(bytes.as_bytes()),
        plan: bytes,
        scripts: vec![],
        format: "deb".into(),
        reasons: vec!["outside_restore_scope".into()],
        causes: vec!["outside_snapshot".into()],
        outside_scope: vec!["/srv/app.conf".into(), "/srv/extra.conf".into()],
        new_packages: vec![],
        details: vec![],
        config_sha256: None,
        stored_at: "2026-11-21T03:00:05Z".into(),
        expires_at: p.expires_at.clone(),
    }
}

fn text_of(files: &Files, path: &str) -> String {
    String::from_utf8(files.file(path).unwrap().to_vec()).unwrap()
}

fn code(r: Result<Files, Stop>) -> &'static str {
    r.unwrap_err().code
}

const STEP_1: &str = "\
# Upgrades an installed package. apt-get shows what it will change, and -o APT::Get::Assume-Yes=false keeps its configuration from answering yes for you. When it asks and you do not answer yes, it changes nothing.
set -euo pipefail
apt-get -o APT::Get::Assume-Yes=false install --only-upgrade 'openssl=1.0-2'
";
const STEP_2: &str = "set -euo pipefail\nsystemctl restart -- 'nginx.service'\n";
const STEP_3: &str = "\
# pezate would check here, after the steps before it, that the following holds. Nothing in this file checks it; check it yourself:
#   this unit is active: nginx.service
";

#[test]
fn golden_files_of_a_small_l2_hand_off() {
    let p = proc();
    let f = fetched(&p);
    let files = build(&f, "pp-1", None).unwrap();
    let names: Vec<String> = files
        .entries
        .iter()
        .map(|e| match e {
            Entry::Dir(p) => format!("{p}/"),
            Entry::File(p, _) => p.clone(),
        })
        .collect();
    assert_eq!(
        names,
        [
            "run.sh",
            "step-1.sh",
            "step-2.sh",
            "step-3.sh",
            "reference.txt",
            "SHA256SUMS",
        ]
    );

    let run = text_of(&files, "run.sh");
    let expected_run = format!(
        "\
# Depth-B: Prepared for you to run - outside pezate's checks
# pezate does not run this procedure and makes no restore point for it, so pezate's checks and rollback do not cover it.
# It was planned with the AI model you configured and may be wrong; read every line before you run it.
# pezate does not know whether or when you run it.
# Prepared from the state of this host at 2026-11-21 03:00:00 UTC. pezate treats this procedure as out of date after 2026-11-22 03:00:00 UTC; ask pezate to plan again instead of running it after that.
# pezate, which produced this procedure, is provided \"AS IS\", without warranties of any kind, under the Apache License 2.0; see sections 7 and 8 of the license. No warranty is given for this procedure either.
# No auditor has reviewed this procedure.
# Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above).
# Why pezate does not apply it:
# - It writes to places that a rollback on this host does not restore:
#     /srv/app.conf
#     /srv/extra.conf
# From this folder, check the files with: sha256sum -c SHA256SUMS (this shows only that the files have not changed since pezate wrote them, not that the procedure does what you want)
# After you have read run.sh, run it as root from this folder with: sudo bash ./run.sh
# Plan pp-1 for host {HOST}; SHA-256 of the procedure: {plan_hash}

set -euo pipefail
case \"$0\" in
    */run.sh) ;;
    *)
        printf '%s\\n' 'Start this file by a path that ends in /run.sh, for example: sudo bash ./run.sh' >&2
        exit 1
        ;;
esac
cd -P -- \"${{0%run.sh}}\" || exit 1
# The procedure starts with a snapshot step; pezate makes no snapshot for a procedure it hands off.
pezate_check() {{
    if ! sha256sum -c -; then
        printf 'Step %s %s\\n' \"$1\" 'was not run: its file is not the one pezate wrote. Nothing after it was run either.' >&2
        exit 1
    fi
}}
pezate_step() {{
    if ! env -u BASH_ENV -u ENV PEZATE_DATA=\"$PWD/data/$1\" bash \"./step-$1.sh\"; then
        printf 'Step %s %s\\n' \"$1\" 'failed; the steps after it were not run. pezate does not know what the steps before it changed and cannot roll them back.' >&2
        exit 1
    fi
}}
pezate_check 1 <<'PEZATE_SUMS'
{h1}  step-1.sh
PEZATE_SUMS
pezate_step 1
pezate_check 2 <<'PEZATE_SUMS'
{h2}  step-2.sh
PEZATE_SUMS
pezate_step 2
pezate_check 3 <<'PEZATE_SUMS'
{h3}  step-3.sh
PEZATE_SUMS
pezate_step 3
printf '%s\\n' 'Every step ran. pezate does not know what they changed; check this host yourself.'
",
        plan_hash = f.plan_hash,
        h1 = sha256_hex(STEP_1.as_bytes()),
        h2 = sha256_hex(STEP_2.as_bytes()),
        h3 = sha256_hex(STEP_3.as_bytes()),
    );
    assert_eq!(run, expected_run);

    assert_eq!(text_of(&files, "step-1.sh"), STEP_1);
    assert_eq!(text_of(&files, "step-2.sh"), STEP_2);
    assert_eq!(text_of(&files, "step-3.sh"), STEP_3);
    assert_eq!(
        text_of(&files, "reference.txt"),
        "\
Reference only. pezate's AI wrote this text; it can contain mistakes or misleading statements. It is not what runs.
Each line below starts with | ; it is the AI's text, escaped, not pezate's.

| Upgrade openssl.
| ESC:\\u{001B}[31m bidi:\\u{202E}
"
    );

    // SHA256SUMS: every other file, in order, in sha256sum's form.
    let sums = text_of(&files, "SHA256SUMS");
    let mut want = String::new();
    for e in &files.entries {
        if let Entry::File(p, b) = e {
            if p != "SHA256SUMS" {
                want.push_str(&format!("{}  {p}\n", sha256_hex(b)));
            }
        }
    }
    assert_eq!(sums, want);
    assert_eq!(sums.lines().count(), 5);
    assert_eq!(files.run_sh_sha256, sha256_hex(run.as_bytes()));
}

#[test]
fn run_sh_holds_a_digest_for_every_step_and_no_plan_value_in_its_body() {
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    let run = text_of(&files, "run.sh");
    let body = run.split_once("\n\n").unwrap().1;
    for e in &files.entries {
        if let Entry::File(p, b) = e {
            if p.starts_with("step-") {
                assert!(body.contains(&format!("{}  {p}\n", sha256_hex(b))), "{p}");
            }
        }
    }
    // The body's own lines are fixed text; the plan's values (names,
    // versions, paths, ids) are only in the head and the step files.
    for v in ["openssl", "nginx", "/srv/", "pp-1", HOST, "1.0-2"] {
        assert!(!body.contains(v), "{v}");
    }
    // It moves to its own folder before anything else runs, and clears
    // BASH_ENV and ENV for each step.
    let cd = body.find("cd -P -- \"${0%run.sh}\" || exit 1").unwrap();
    assert!(cd < body.find("pezate_check 1").unwrap());
    assert!(body.contains("env -u BASH_ENV -u ENV "));
}

#[test]
fn the_runnable_files_hold_no_text_of_the_model_and_only_ascii() {
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    for e in &files.entries {
        if let Entry::File(p, b) = e {
            if p.ends_with(".sh") {
                let s = std::str::from_utf8(b).unwrap();
                assert!(!s.contains("Upgrade openssl."), "{p}");
                assert!(b.iter().all(|c| *c == b'\n' || (0x20..0x7f).contains(c)));
            }
        }
    }
    // The head lines all start with "# ".
    let run = text_of(&files, "run.sh");
    let head: Vec<&str> = run.lines().take_while(|l| !l.is_empty()).collect();
    assert!(head.len() > 10);
    assert!(head.iter().all(|l| l.starts_with("# ")));
}

#[test]
fn hostile_values_are_refused_not_quoted() {
    // A path in the head of run.sh.
    for bad in [
        "/srv/a'b",
        "/srv/a\nb",
        "/srv/x\n# injected",
        "/srv/$(id)",
        "/srv/`id`",
        "/srv/a b",
        "/srv/a\\b",
        "/srv/a\u{202e}b",
        "/srv/a,b",
    ] {
        let mut f = fetched(&proc());
        f.outside_scope = vec![bad.into()];
        assert_eq!(
            code(build(&f, "pp-1", None)),
            HEADER_VALUE_REFUSED,
            "{bad:?}"
        );
    }
    // A unit name.
    let mut p = proc();
    p.steps[2] = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "a'$(id).service".into(),
    });
    assert_eq!(
        code(build(&fetched(&p), "pp-1", None)),
        HEADER_VALUE_REFUSED
    );
    // A package version that leaves its quotes.
    let mut p = proc();
    if let Step::Package(pk) = &mut p.steps[1] {
        pk.to = Some("1.0-2' ; id ; '".into());
    }
    assert_eq!(
        code(build(&fetched(&p), "pp-1", None)),
        HEADER_VALUE_REFUSED
    );
    // A package name that is not a Debian name (would be an option).
    let mut p = proc();
    if let Step::Package(pk) = &mut p.steps[1] {
        pk.name = "Openssl".into();
    }
    assert_eq!(
        code(build(&fetched(&p), "pp-1", None)),
        HEADER_VALUE_REFUSED
    );
}

#[test]
fn a_hash_or_id_mismatch_is_refused() {
    let p = proc();
    let mut f = fetched(&p);
    let mut h = f.plan_hash.clone().into_bytes();
    let last = h.len() - 1;
    h[last] = if h[last] == b'0' { b'1' } else { b'0' };
    f.plan_hash = String::from_utf8(h).unwrap();
    assert_eq!(code(build(&f, "pp-1", None)), MISMATCH);

    let f = fetched(&p);
    assert_eq!(code(build(&f, "pp-2", None)), MISMATCH);

    // Bytes changed but the hash given for the old ones.
    let mut f = fetched(&p);
    f.plan = f.plan.replace("1.0-2", "1.0-3");
    assert_eq!(code(build(&f, "pp-1", None)), MISMATCH);

    // Not canonical, with a hash that matches the bytes.
    let mut f = fetched(&p);
    f.plan = format!(" {}", f.plan);
    f.plan_hash = plan::hash_bytes(f.plan.as_bytes());
    assert_eq!(code(build(&f, "pp-1", None)), MISMATCH);

    // A reason outside the closed list; a new package a step names with
    // another version than the step's target.
    let mut f = fetched(&p);
    f.reasons = vec!["something_else".into()];
    assert_eq!(code(build(&f, "pp-1", None)), MISMATCH);
    let mut f = fetched(&p);
    f.new_packages = vec![pezate_ipc::NewPackage {
        name: "openssl".into(),
        version: "1.0-3".into(),
    }];
    assert_eq!(code(build(&f, "pp-1", None)), MISMATCH);
}

/// A package not installed yet that the update pulls in (no step names
/// it): listed first in `run.sh`, right after the title, with a fixed
/// sentence and the executor's name and version only, then under its
/// reason; the step that pulls it in stays an upgrade; the planner's
/// text stays in `reference.txt` alone.
#[test]
fn a_pulled_in_new_package_is_listed_first() {
    let p = proc();
    let mut f = fetched(&p);
    f.reasons = vec!["new_package_unverified".into()];
    f.causes = vec!["new_package_on_boot_eligible_host".into()];
    f.outside_scope = vec![];
    f.new_packages = vec![pezate_ipc::NewPackage {
        name: "libnew1".into(),
        version: "1.0-1".into(),
    }];
    let files = build(&f, "pp-1", None).unwrap();
    let run = text_of(&files, "run.sh");
    let lines: Vec<&str> = run.lines().collect();
    assert_eq!(
        &lines[..4],
        [
            format!("# {}", text::TITLE).as_str(),
            format!("# {}", text::NEW_PACKAGES_FIRST).as_str(),
            "#     libnew1 1.0-1",
            format!("# {}", text::NOT_RUN).as_str(),
        ]
    );
    assert!(run.contains(&format!(
        "# - {}\n#     libnew1 1.0-1\n",
        text::NEW_PACKAGE_UNVERIFIED
    )));
    assert_eq!(text_of(&files, "step-1.sh"), STEP_1);
    assert!(!run.contains("Upgrade openssl"));
}

/// The same on a host with the diff backup: the executor gives the
/// pulled-in package with its own cause and the copy's word for it under
/// `outside_restore_scope`. `run.sh` lists it first all the same, and
/// the step that pulls it in stays an upgrade.
#[test]
fn a_pulled_in_new_package_on_a_diff_backup_host_is_listed_first() {
    let p = proc();
    let mut f = fetched(&p);
    f.reasons = vec![
        "outside_restore_scope".into(),
        "new_package_unverified".into(),
    ];
    f.causes = vec![
        "new_package_on_diff_backup_host".into(),
        "diff_added_removed".into(),
    ];
    f.outside_scope = vec![];
    f.new_packages = vec![pezate_ipc::NewPackage {
        name: "libnew1".into(),
        version: "1.0-1".into(),
    }];
    let files = build(&f, "pp-1", None).unwrap();
    let run = text_of(&files, "run.sh");
    let lines: Vec<&str> = run.lines().collect();
    assert_eq!(
        &lines[..4],
        [
            format!("# {}", text::TITLE).as_str(),
            format!("# {}", text::NEW_PACKAGES_FIRST).as_str(),
            "#     libnew1 1.0-1",
            format!("# {}", text::NOT_RUN).as_str(),
        ]
    );
    assert!(run.contains(&format!(
        "# - {}\n#     libnew1 1.0-1\n",
        text::NEW_PACKAGE_UNVERIFIED
    )));
    assert_eq!(text_of(&files, "step-1.sh"), STEP_1);
    // Without the list (as before this host listed them), no such lines.
    f.new_packages = vec![];
    let run = text_of(&build(&f, "pp-1", None).unwrap(), "run.sh");
    assert!(!run.contains(text::NEW_PACKAGES_FIRST));
    assert!(!run.contains("libnew1"));
}

/// On a host with the diff backup, an update that adds packages hands
/// off with `outside_restore_scope` and no place: `run.sh` gives the
/// fixed sentence with the executor's codes, never the heading of the
/// places with nothing under it.
#[test]
fn no_place_outside_the_restore_scope_gives_the_sentence_not_a_heading() {
    let p = proc();
    let mut f = fetched(&p);
    f.causes = vec![
        "new_package_on_diff_backup_host".into(),
        "diff_added_removed".into(),
    ];
    f.outside_scope = vec![];
    let run = text_of(&build(&f, "pp-1", None).unwrap(), "run.sh");
    assert!(run.contains(&format!(
        "# {}
# - It makes changes that a rollback on this host does not restore, which can be packages it adds or removes, upgrades of some packages, or steps other than package upgrades, unit actions and checks (diff_added_removed).
# {}
",
        text::WHY,
        text::CHECK_FILES
    )));
    assert!(!run.contains(text::OUTSIDE_RESTORE_SCOPE));
    // With places, the heading and the places as before.
    let run = text_of(&build(&fetched(&p), "pp-1", None).unwrap(), "run.sh");
    assert!(run.contains(&format!(
        "# - {}
#     /srv/app.conf
#     /srv/extra.conf
",
        text::OUTSIDE_RESTORE_SCOPE
    )));
    assert!(!run.contains(text::OUTSIDE_RESTORE_SCOPE_NO_PLACES));
}

/// The codes the fixed sentences name are the executor's own.
#[test]
fn the_codes_named_in_the_fixed_sentences_are_the_executors() {
    use pezate_exec::diff::{self, codes};
    assert_eq!(
        text::OUTSIDE_RESTORE_SCOPE_NO_PLACE_CAUSES,
        [
            diff::DIFF_STEP_NOT_SAVED,
            codes::DIFF_ADDED_REMOVED,
            codes::DIFF_KERNEL_BOOT,
            codes::DIFF_DATA_PACKAGE,
            codes::DIFF_CORE_PACKAGE,
            codes::DIFF_PREVIOUS_DEB_MISSING,
        ]
    );
    assert_eq!(
        pezate_render::heading::NEW_PACKAGE_CAUSES,
        [
            pezate_exec::boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
            diff::NEW_PACKAGE_ON_DIFF_BACKUP_HOST,
        ]
    );
}

#[test]
fn steps_without_a_checked_template_are_refused() {
    // rpm hosts.
    let mut f = fetched(&proc());
    f.format = "rpm".into();
    assert_eq!(code(build(&f, "pp-1", None)), TEMPLATE_MISSING);
    // Script bundles.
    let mut f = fetched(&proc());
    f.scripts = vec![ScriptBundle {
        step: 1,
        canon: "#!/bin/bash\n".into(),
        data: vec![DataSection {
            name: "d1".into(),
            content: "x".into(),
        }],
        human: "x".into(),
    }];
    assert_eq!(code(build(&f, "pp-1", None)), TEMPLATE_MISSING);
    // A hold.
    let mut p = proc();
    p.steps[1] = Step::Package(PackageStep {
        action: PackageAction::Hold,
        name: "openssl".into(),
        from: "1.0-1".into(),
        to: None,
        cves: vec![],
    });
    assert_eq!(code(build(&fetched(&p), "pp-1", None)), TEMPLATE_MISSING);
}

/// A stop step and the check that goes with it: `unit_inactive` (the plan
/// model's shape: a unit name, no port, no profile).
fn stop_proc() -> Procedure {
    let mut p = proc();
    p.steps[2] = Step::Unit(UnitStep {
        action: UnitAction::Stop,
        name: "legacy-ftp.service".into(),
    });
    p.steps[3] = Step::Check(CheckStep {
        kind: CheckKind::UnitInactive,
        name: Some("legacy-ftp.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    });
    p
}

#[test]
fn a_stop_step_and_its_unit_inactive_check_are_written() {
    let p = stop_proc();
    // The plan model takes it as it is.
    plan::validate(
        &p,
        &plan::Context {
            format: pezate_pkgver::Format::Deb,
        },
    )
    .unwrap();
    let files = build(&fetched(&p), "pp-1", None).unwrap();
    assert_eq!(
        text_of(&files, "step-2.sh"),
        "set -euo pipefail\nsystemctl stop -- 'legacy-ftp.service'\n"
    );
    let step_3 = text_of(&files, "step-3.sh");
    assert_eq!(
        step_3,
        "\
# pezate would check here, after the steps before it, that the following holds. Nothing in this file checks it; check it yourself:
#   this unit is stopped (inactive or failed, with no process left in it): legacy-ftp.service
"
    );
    // Comments only: nothing in it runs.
    assert!(step_3.lines().all(|l| l.starts_with('#')));
    assert!(text_of(&files, "run.sh").contains("step-3.sh"));
}

#[test]
fn a_unit_inactive_check_of_another_shape_is_still_refused() {
    let with = |f: &dyn Fn(&mut CheckStep)| {
        let mut p = stop_proc();
        if let Step::Check(c) = &mut p.steps[3] {
            f(c);
        }
        p
    };
    // No name.
    let p = with(&|c| c.name = None);
    assert_eq!(code(build(&fetched(&p), "pp-1", None)), TEMPLATE_MISSING);
    // A port beside the name.
    let p = with(&|c| c.port = Some(21));
    assert_eq!(code(build(&fetched(&p), "pp-1", None)), TEMPLATE_MISSING);
    // A profile beside the name.
    let p = with(&|c| c.profile = Some("ftp".into()));
    assert_eq!(code(build(&fetched(&p), "pp-1", None)), TEMPLATE_MISSING);
    // A url beside the name: past the template, the plan model's rules.
    let p = with(&|c| c.url = Some("http://127.0.0.1/".into()));
    assert_eq!(code(build(&fetched(&p), "pp-1", None)), MISMATCH);
    // A unit name the plan model refuses.
    let p = with(&|c| c.name = Some("legacy-ftp".into()));
    assert_eq!(code(build(&fetched(&p), "pp-1", None)), MISMATCH);
}

/// A fresh folder of this user's, mode 0700, removed at the end.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let p = std::env::temp_dir().join(format!("pezate-hand-off-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Temp(p)
    }
    fn s(&self) -> String {
        self.0.to_str().unwrap().to_string()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn uid() -> u32 {
    process_uid().unwrap()
}

#[test]
fn the_owner_check_uses_the_uid_of_this_process() {
    use std::os::unix::fs::MetadataExt;
    let t = Temp::new("uid");
    // A folder this process made is owned by the uid the check takes.
    assert_eq!(std::fs::metadata(&t.0).unwrap().uid(), uid());
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    if uid() != 0 {
        // Under another uid the same folder is refused.
        assert_eq!(
            write(&t.s(), &files, uid() + 1).unwrap_err().code,
            DEST_UNSAFE
        );
        assert!(!t.0.join("pp-1").exists());
    }
    // Under this one it is accepted.
    write(&t.s(), &files, uid()).unwrap();
    assert!(t.0.join("pp-1/SHA256SUMS").is_file());
}

#[test]
fn writes_every_file_new_with_mode_0600_and_sums_last() {
    let t = Temp::new("ok");
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    let folder = write(&t.s(), &files, uid()).unwrap();
    assert_eq!(folder, format!("{}/pp-1", t.s()));
    let top = t.0.join("pp-1");
    assert_eq!(
        std::fs::metadata(&top).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    for e in &files.entries {
        match e {
            Entry::File(p, b) => {
                let m = std::fs::symlink_metadata(top.join(p)).unwrap();
                assert!(m.is_file(), "{p}");
                assert_eq!(m.permissions().mode() & 0o7777, 0o600, "{p}");
                assert_eq!(&std::fs::read(top.join(p)).unwrap(), b, "{p}");
            }
            Entry::Dir(p) => {
                let m = std::fs::symlink_metadata(top.join(p)).unwrap();
                assert!(m.is_dir(), "{p}");
                assert_eq!(m.permissions().mode() & 0o7777, 0o700, "{p}");
            }
        }
    }
    assert!(matches!(files.entries.last(), Some(Entry::File(p, _)) if p == "SHA256SUMS"));
    // The screen names the folder; the files do not.
    let screen = screen(&folder, &files);
    assert!(screen.contains(&format!("cd '{folder}'")));
    assert!(screen.contains(&files.run_sh_sha256));
    for e in &files.entries {
        if let Entry::File(p, b) = e {
            let s = String::from_utf8_lossy(b);
            assert!(!s.contains(&t.s()), "{p}");
        }
    }
    // Written again elsewhere, run.sh has the same bytes.
    let t2 = Temp::new("ok2");
    write(&t2.s(), &files, uid()).unwrap();
    assert_eq!(
        std::fs::read(top.join("run.sh")).unwrap(),
        std::fs::read(t2.0.join("pp-1/run.sh")).unwrap()
    );
}

#[test]
fn an_existing_folder_is_refused_and_left_alone() {
    let t = Temp::new("exists");
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    std::fs::create_dir(t.0.join("pp-1")).unwrap();
    std::fs::write(t.0.join("pp-1/run.sh"), b"mine").unwrap();
    assert_eq!(write(&t.s(), &files, uid()).unwrap_err().code, DEST_EXISTS);
    assert_eq!(std::fs::read(t.0.join("pp-1/run.sh")).unwrap(), b"mine");
    // An empty one too: nothing is written into a folder not made here.
    let t = Temp::new("exists-empty");
    std::fs::create_dir(t.0.join("pp-1")).unwrap();
    assert_eq!(write(&t.s(), &files, uid()).unwrap_err().code, DEST_EXISTS);
    assert_eq!(std::fs::read_dir(t.0.join("pp-1")).unwrap().count(), 0);
}

#[test]
fn the_checks_before_fetching_match_the_ones_at_write_time() {
    let t = Temp::new("before");
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    check_before_fetch(&t.s(), "pp-1", uid()).unwrap();
    assert_eq!(
        check_before_fetch(&t.s(), "PP 1", uid()).unwrap_err().code,
        "bad_plan_id"
    );
    assert_eq!(
        check_before_fetch("/tmp/a b", "pp-1", uid())
            .unwrap_err()
            .code,
        DEST_UNSAFE
    );
    // A folder, a file or a link already at <dest>/<plan_id>.
    std::fs::create_dir(t.0.join("pp-1")).unwrap();
    assert_eq!(
        check_before_fetch(&t.s(), "pp-1", uid()).unwrap_err().code,
        DEST_EXISTS
    );
    std::fs::remove_dir(t.0.join("pp-1")).unwrap();
    std::fs::write(t.0.join("pp-1"), b"").unwrap();
    assert_eq!(
        check_before_fetch(&t.s(), "pp-1", uid()).unwrap_err().code,
        DEST_EXISTS
    );
    std::fs::remove_file(t.0.join("pp-1")).unwrap();
    std::os::unix::fs::symlink("/nonexistent", t.0.join("pp-1")).unwrap();
    assert_eq!(
        check_before_fetch(&t.s(), "pp-1", uid()).unwrap_err().code,
        DEST_EXISTS
    );
    std::fs::remove_file(t.0.join("pp-1")).unwrap();
    // A folder others can write, or of another owner.
    std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        check_before_fetch(&t.s(), "pp-1", uid()).unwrap_err().code,
        DEST_UNSAFE
    );
    std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    if uid() != 0 {
        assert_eq!(
            check_before_fetch(&t.s(), "pp-1", uid() + 1)
                .unwrap_err()
                .code,
            DEST_UNSAFE
        );
    }
    // Passing before the fetch does not skip the check at write time: a
    // folder made in between is still refused and left alone.
    check_before_fetch(&t.s(), "pp-1", uid()).unwrap();
    std::fs::create_dir(t.0.join("pp-1")).unwrap();
    assert_eq!(write(&t.s(), &files, uid()).unwrap_err().code, DEST_EXISTS);
    assert_eq!(std::fs::read_dir(t.0.join("pp-1")).unwrap().count(), 0);
}

#[test]
fn a_link_on_the_way_or_at_the_end_is_refused() {
    let t = Temp::new("link");
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    let real = t.0.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&real, t.0.join("link")).unwrap();
    let at_end = format!("{}/link", t.s());
    assert_eq!(write(&at_end, &files, uid()).unwrap_err().code, DEST_UNSAFE);
    std::fs::create_dir(real.join("sub")).unwrap();
    let on_way = format!("{}/link/sub", t.s());
    assert_eq!(write(&on_way, &files, uid()).unwrap_err().code, DEST_UNSAFE);
    assert!(!real.join("pp-1").exists());
    assert!(!real.join("sub/pp-1").exists());
    // A link where the plan's folder would go is an existing name.
    std::os::unix::fs::symlink(&real, t.0.join("pp-1")).unwrap();
    assert_eq!(write(&t.s(), &files, uid()).unwrap_err().code, DEST_EXISTS);
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 1);
}

#[test]
fn a_folder_others_can_write_or_of_another_owner_is_refused() {
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    for mode in [0o770, 0o702, 0o777, 0o1777] {
        let t = Temp::new(&format!("mode{mode:o}"));
        std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            write(&t.s(), &files, uid()).unwrap_err().code,
            DEST_UNSAFE,
            "{mode:o}"
        );
        assert!(!t.0.join("pp-1").exists());
    }
    let t = Temp::new("owner");
    let other = if uid() == 4242 { 4243 } else { 4242 };
    if uid() != 0 {
        assert_eq!(write(&t.s(), &files, other).unwrap_err().code, DEST_UNSAFE);
    }
    // A file is not a folder.
    let f = t.0.join("file");
    std::fs::write(&f, b"").unwrap();
    assert_eq!(
        write(f.to_str().unwrap(), &files, uid()).unwrap_err().code,
        DEST_UNSAFE
    );
    // A folder that does not exist.
    let missing = format!("{}/missing", t.s());
    assert_eq!(
        write(&missing, &files, uid()).unwrap_err().code,
        DEST_UNSAFE
    );
}

#[test]
fn a_destination_with_other_characters_is_refused_before_anything() {
    for bad in [
        "",
        "/tmp/a b",
        "/tmp/a\nb",
        "/tmp/$(id)",
        "/tmp/a'b",
        "/tmp/\u{202e}x",
        "/tmp/../etc",
        "-rf",
        "/tmp/a;b",
    ] {
        assert_eq!(check_dest(bad).unwrap_err().code, DEST_UNSAFE, "{bad:?}");
    }
    for ok in ["/tmp/out", "out", "./out", "/home/u/hand-offs/", "a_b.c"] {
        assert!(check_dest(ok).is_ok(), "{ok}");
    }
}

#[test]
fn the_refusal_codes_are_codes() {
    for c in REFUSALS {
        assert!(
            c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{c}"
        );
    }
}

#[test]
fn a_write_that_fails_part_way_leaves_nothing_behind() {
    let failing = [
        // A file whose folder was never made.
        vec![
            Entry::File("run.sh".into(), b"a\n".to_vec()),
            Entry::Dir("data".into()),
            Entry::Dir("data/1".into()),
            Entry::File("data/1/d1".into(), b"x".to_vec()),
            Entry::File("missing/d1".into(), b"x".to_vec()),
        ],
        // The same file twice: the second open is refused (O_EXCL).
        vec![
            Entry::Dir("data".into()),
            Entry::File("run.sh".into(), b"a\n".to_vec()),
            Entry::File("run.sh".into(), b"b\n".to_vec()),
        ],
        // The same folder twice.
        vec![Entry::Dir("data".into()), Entry::Dir("data".into())],
    ];
    for entries in failing {
        let t = Temp::new("fails");
        let files = Files {
            plan_id: "pp-1".into(),
            entries: entries.clone(),
            run_sh_sha256: String::new(),
        };
        assert_eq!(
            write(&t.s(), &files, uid()).unwrap_err().code,
            WRITE_FAILED,
            "{entries:?}"
        );
        assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 0, "{entries:?}");
    }
}

#[test]
fn the_head_shows_a_fixed_detail_beside_its_cause() {
    let mut f = fetched(&proc());
    f.reasons = vec!["restore_point_unavailable".into()];
    f.causes = vec!["rollback_boot_config_unknown".into()];
    f.outside_scope = vec![];
    f.details = vec![pezate_ipc::CauseDetail {
        cause: "rollback_boot_config_unknown".into(),
        detail: "swapfile_in_root".into(),
    }];
    let files = build(&f, "pp-1", None).unwrap();
    let run = text_of(&files, "run.sh");
    let head = run.split_once("\n\n").unwrap().0;
    assert!(
        head.contains("swapfile_in_root (rollback_boot_config_unknown)"),
        "{head}"
    );
    // The cause itself, as a code of the closed list.
    assert!(
        head.contains("\n#     Why pezate cannot make one (codes): rollback_boot_config_unknown\n"),
        "{head}"
    );
}

/// Whatever apt's configuration says, a package step leaves apt-get's
/// questions to the person: the step line passes `-o
/// APT::Get::Assume-Yes=false` before the command, and nothing that
/// answers for the person (`-y`, `--assume-no`, `--trivial-only`).
#[test]
fn a_package_step_line_turns_a_configured_assume_yes_off() {
    let step = |from: &str| PackageStep {
        action: PackageAction::Upgrade,
        name: "openssl".into(),
        from: from.into(),
        to: Some("1.0-2".into()),
        cves: vec![],
    };
    let cases = [
        (
            package_step(&step("1.0-1"), false).unwrap(),
            "apt-get -o APT::Get::Assume-Yes=false install --only-upgrade 'openssl=1.0-2'",
        ),
        (
            package_step(&step(""), true).unwrap(),
            "apt-get -o APT::Get::Assume-Yes=false install 'openssl=1.0-2'",
        ),
    ];
    for (text, want) in cases {
        let runs: Vec<&str> = text.lines().filter(|l| l.starts_with("apt-get")).collect();
        assert_eq!(runs, [want], "{text}");
        assert!(want.contains(ASK));
        for word in [
            " -y",
            "--yes",
            "--assume-yes",
            "--assume-no",
            "--trivial-only",
        ] {
            assert!(!want.contains(word), "{word}: {want}");
        }
    }
}

// File steps.

const CFG: &[u8] = b"[allow]\nfile_paths = [\"/etc/app\"]\n";

/// [`proc`] with a file step that replaces `/etc/app/app.conf` (step 1)
/// and one that creates `/etc/app/new.conf` (step 5).
fn file_proc() -> Procedure {
    let mut p = proc();
    p.steps.insert(
        1,
        Step::File(FileStep {
            path: "/etc/app/app.conf".into(),
            before_sha256: Some(plan::hash_bytes(b"old\n")),
            content: "new\n".into(),
        }),
    );
    p.steps.push(Step::File(FileStep {
        path: "/etc/app/new.conf".into(),
        before_sha256: None,
        content: "fresh".into(),
    }));
    p
}

/// The executor's answer for a procedure with file steps it cannot
/// write, stored under [`CFG`].
fn file_fetched(p: &Procedure) -> HandOffFetched {
    let mut f = fetched(p);
    f.reasons = vec!["executor_cannot_write".into()];
    f.causes = vec!["file_step_needs_helper".into()];
    f.outside_scope = vec![];
    f.config_sha256 = Some(plan::config_hash::sha256(CFG));
    f
}

/// `step-1.sh` of [`file_proc`], byte for byte.
const GOLDEN_REPLACE: &str = r#"# Replaces one file. It stops, changing nothing, at the first check that fails; it shows the difference and writes only after you type yes. The previous file stays beside it under another name, for the undo file of this step.
# This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root.
# pezate does not judge what the content means. Read the difference and decide.
# Path: /etc/app/app.conf   New content: data/1/content, SHA-256 7aa7a5359173d05b63cfd682e3c38487f3cb4f7f1d60659fe59fab1505977d4c, 4 bytes
set -euo pipefail
umask 077
export LC_ALL=C
pezate_stop() { printf '%s\n' "$1" >&2; exit 1; }
pezate_show() { cat -v -- "$@"; }
src="$PEZATE_DATA/content"
command -v diff >/dev/null || pezate_stop 'diff is not installed, so the difference cannot be shown; nothing was changed.'
# 1. Enter the folder of the file and check that no link is on the way.
cd -P -- '/etc/app' || pezate_stop 'Cannot enter the folder of the file; nothing was changed.'
[ "$(pwd -P)" = '/etc/app' ] || pezate_stop 'The path to the file has a symbolic link on the way; nothing was changed.'
# 2. The folder belongs to root, its group and others cannot write it,
#    and it has no ACL or SELinux label.
du=$(stat -c '%u' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
[ "$du" = 0 ] || pezate_stop 'The folder of the file is not owned by root; nothing was changed.'
dm=$(stat -c '%a' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dm" in *[!0-7]*|'') pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.' ;; esac
[ $(( 0$dm & 022 )) -eq 0 ] || pezate_stop 'Users other than root can write the folder of the file; nothing was changed.'
dl=$(ls -ld -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dl" in ??????????[+.]*) pezate_stop 'The folder of the file has an ACL or an SELinux label, which this version does not handle; nothing was changed.' ;; esac
# 3. The file, the temporary name and the kept name are not links;
#    the temporary and kept names are not there.
[ ! -L './app.conf' ] || pezate_stop 'The file is a symbolic link; nothing was changed.'
[ ! -e './.pezate-pp-1-1.tmp' ] || pezate_stop 'A temporary file of an earlier try is there; nothing was changed. Look at it and remove it first.'
[ ! -L './.pezate-pp-1-1.tmp' ] || pezate_stop 'A temporary file of an earlier try is there; nothing was changed. Look at it and remove it first.'
[ ! -e './.pezate-pp-1-1.before' ] || pezate_stop 'A kept previous file of an earlier try is there; nothing was changed. Look at it, put it back or remove it first.'
[ ! -L './.pezate-pp-1-1.before' ] || pezate_stop 'A kept previous file of an earlier try is there; nothing was changed. Look at it, put it back or remove it first.'
# 4. The file is the one pezate planned for; its owner, group and mode
#    are measured and kept.
[ -f './app.conf' ] || pezate_stop 'The file is not a regular file; nothing was changed.'
printf '%s  %s\n' '01d09d19c2139a46aebfb577780d123d7396e97201bc7ead210a2ebff8239dee' './app.conf' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The file changed since pezate planned this; nothing was changed.'
o=$(stat -c '%u %g %a' -- './app.conf') || pezate_stop 'Cannot read the owner and mode of the file; nothing was changed.'
set -- $o
[ "$#" -eq 3 ] || pezate_stop 'Cannot read the owner and mode of the file; nothing was changed.'
u=$1; g=$2; m=$3
case "$u" in *[!0-9]*|'') pezate_stop 'Cannot read the owner and mode of the file; nothing was changed.' ;; esac
case "$g" in *[!0-9]*|'') pezate_stop 'Cannot read the owner and mode of the file; nothing was changed.' ;; esac
case "$m" in [0246][0246][0246]) ;; *) pezate_stop 'The file is executable or has a special mode bit; nothing was changed.' ;; esac
fl=$(ls -ld -- './app.conf') || pezate_stop 'Cannot read the owner and mode of the file; nothing was changed.'
case "$fl" in ??????????[+.]*) pezate_stop 'The file has an ACL or an SELinux label, which this version does not handle; nothing was changed.' ;; esac
# 5. Copy the new content once into the folder, readable by root only,
#    and check the copy. The copy goes on any exit before it is in place.
pezate_clean() { rm -f -- './.pezate-pp-1-1.tmp'; }
trap pezate_clean EXIT
trap 'pezate_clean; exit 1' INT TERM HUP
[ ! -L "$src" ] || pezate_stop 'The data file of this step is not a regular file; nothing was changed.'
[ -f "$src" ] || pezate_stop 'The data file of this step is not a regular file; nothing was changed.'
ds=$(stat -c '%s' -- "$src") || pezate_stop 'Cannot read the size of the data file of this step; nothing was changed.'
[ "$ds" = 4 ] || pezate_stop 'The data file of this step is not the planned size; nothing was changed.'
(set -C; head -c 4 -- "$src" >'./.pezate-pp-1-1.tmp') || pezate_stop 'Could not write the temporary copy; nothing was changed.'
chown -- +0:+0 './.pezate-pp-1-1.tmp' || pezate_stop 'Could not write the temporary copy; nothing was changed.'
printf '%s  %s\n' '7aa7a5359173d05b63cfd682e3c38487f3cb4f7f1d60659fe59fab1505977d4c' './.pezate-pp-1-1.tmp' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The copy is not the planned content; nothing was changed.'
# 6. Show what will be written, from the copy, with control characters
#    made visible, and ask.
printf '%s\n' "This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root."
printf '%s %s\n' 'New content SHA-256:' '7aa7a5359173d05b63cfd682e3c38487f3cb4f7f1d60659fe59fab1505977d4c'
{ diff -u -- './app.conf' './.pezate-pp-1-1.tmp' || [ $? -eq 1 ]; } | pezate_show \
    || pezate_stop 'Could not show the difference; nothing was changed.'
printf '%s ' 'Write this file? Type yes:'
read -r a || pezate_stop 'Not written; nothing was changed.'
[ "$a" = yes ] || pezate_stop 'Not written; nothing was changed.'
# 7. Give the copy its owner and mode, then put it in place.
chown -- "+$u:+$g" './.pezate-pp-1-1.tmp' || pezate_stop 'Could not set the owner and mode of the copy; nothing was changed.'
chmod -- "$m" './.pezate-pp-1-1.tmp' || pezate_stop 'Could not set the owner and mode of the copy; nothing was changed.'
ln -T -- './app.conf' './.pezate-pp-1-1.before' || pezate_stop 'Could not keep the previous file; nothing was changed.'
mv -T -- './.pezate-pp-1-1.tmp' './app.conf' || pezate_stop 'Not put in place; the file is unchanged, and the same file is also kept as /etc/app/.pezate-pp-1-1.before, which the undo file of this step removes.'
trap - EXIT INT TERM HUP
printf '%s  %s\n' '7aa7a5359173d05b63cfd682e3c38487f3cb4f7f1d60659fe59fab1505977d4c' './app.conf' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The file in place is not the planned content; to undo the step, run from the folder of run.sh: sudo bash ./undo-1.sh'
printf '%s\n' 'Written. The previous file is kept as /etc/app/.pezate-pp-1-1.before; to put it back, run from the folder of run.sh: sudo bash ./undo-1.sh'
"#;

/// `undo-1.sh` of [`file_proc`], byte for byte.
const GOLDEN_UNDO_REPLACE: &str = r#"# Puts back the file that the step file of the same number replaced, only while the file is still the one pezate wrote. run.sh does not run this file.
# Path: /etc/app/app.conf   Kept previous file: /etc/app/.pezate-pp-1-1.before
set -euo pipefail
umask 077
export LC_ALL=C
pezate_stop() { printf '%s\n' "$1" >&2; exit 1; }
# 1. Enter the folder of the file and check that no link is on the way.
cd -P -- '/etc/app' || pezate_stop 'Cannot enter the folder of the file; nothing was changed.'
[ "$(pwd -P)" = '/etc/app' ] || pezate_stop 'The path to the file has a symbolic link on the way; nothing was changed.'
# 2. The folder belongs to root, its group and others cannot write it,
#    and it has no ACL or SELinux label.
du=$(stat -c '%u' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
[ "$du" = 0 ] || pezate_stop 'The folder of the file is not owned by root; nothing was changed.'
dm=$(stat -c '%a' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dm" in *[!0-7]*|'') pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.' ;; esac
[ $(( 0$dm & 022 )) -eq 0 ] || pezate_stop 'Users other than root can write the folder of the file; nothing was changed.'
dl=$(ls -ld -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dl" in ??????????[+.]*) pezate_stop 'The folder of the file has an ACL or an SELinux label, which this version does not handle; nothing was changed.' ;; esac
# 3. The kept file is the previous one.
[ ! -L './app.conf' ] || pezate_stop 'The file is a symbolic link; nothing was changed.'
[ -f './app.conf' ] || pezate_stop 'The file is not a regular file; nothing was changed.'
[ ! -L './.pezate-pp-1-1.before' ] || pezate_stop 'The kept previous file is not there as a regular file; nothing was changed.'
[ -f './.pezate-pp-1-1.before' ] || pezate_stop 'The kept previous file is not there as a regular file; nothing was changed.'
printf '%s  %s\n' '01d09d19c2139a46aebfb577780d123d7396e97201bc7ead210a2ebff8239dee' './.pezate-pp-1-1.before' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The kept file is not the previous file pezate checked; nothing was changed.'
# 4. The file is the one pezate wrote: put the previous file back.
if printf '%s  %s\n' '7aa7a5359173d05b63cfd682e3c38487f3cb4f7f1d60659fe59fab1505977d4c' './app.conf' | sha256sum -c --quiet --strict - >/dev/null 2>&1; then
    mv -T -- './.pezate-pp-1-1.before' './app.conf' || pezate_stop 'Could not put the previous file back; nothing was changed.'
    printf '%s  %s\n' '01d09d19c2139a46aebfb577780d123d7396e97201bc7ead210a2ebff8239dee' './app.conf' | sha256sum -c --quiet --strict - \
        || pezate_stop 'The file in place is not the previous file; check it by hand.'
    printf '%s\n' 'The previous file is back in place.'
    exit 0
fi
# 5. Else the file must still be the previous one (the step stopped
#    after keeping it): only the kept name goes.
printf '%s  %s\n' '01d09d19c2139a46aebfb577780d123d7396e97201bc7ead210a2ebff8239dee' './app.conf' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The file is not the one pezate wrote: it was changed since, or never written; nothing was changed.'
rm -f -- './.pezate-pp-1-1.before' || pezate_stop 'Could not remove the kept copy; nothing else was changed.'
printf '%s\n' 'The file was never replaced; its kept copy was removed.'
"#;

/// `step-5.sh` of [`file_proc`], byte for byte.
const GOLDEN_CREATE: &str = r#"# Creates one new file, owned by root with mode 0644. It stops, changing nothing, at the first check that fails; it shows the content and writes only after you type yes.
# This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root.
# pezate does not judge what the content means. Read the difference and decide.
# Path: /etc/app/new.conf   New content: data/5/content, SHA-256 d098ab5e44b9aabb755f76d806598f43573c662b35e4a2eab1e312ec9ad195e2, 5 bytes
set -euo pipefail
umask 077
export LC_ALL=C
pezate_stop() { printf '%s\n' "$1" >&2; exit 1; }
pezate_show() { cat -v -- "$@"; }
src="$PEZATE_DATA/content"
command -v diff >/dev/null || pezate_stop 'diff is not installed, so the difference cannot be shown; nothing was changed.'
# 1. Enter the folder of the file and check that no link is on the way.
cd -P -- '/etc/app' || pezate_stop 'Cannot enter the folder of the file; nothing was changed.'
[ "$(pwd -P)" = '/etc/app' ] || pezate_stop 'The path to the file has a symbolic link on the way; nothing was changed.'
# 2. The folder belongs to root, its group and others cannot write it,
#    and it has no ACL or SELinux label.
du=$(stat -c '%u' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
[ "$du" = 0 ] || pezate_stop 'The folder of the file is not owned by root; nothing was changed.'
dm=$(stat -c '%a' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dm" in *[!0-7]*|'') pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.' ;; esac
[ $(( 0$dm & 022 )) -eq 0 ] || pezate_stop 'Users other than root can write the folder of the file; nothing was changed.'
dl=$(ls -ld -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dl" in ??????????[+.]*) pezate_stop 'The folder of the file has an ACL or an SELinux label, which this version does not handle; nothing was changed.' ;; esac
# 3. The file, the temporary name and the kept name are not links;
#    the temporary and kept names are not there.
[ ! -L './new.conf' ] || pezate_stop 'The file is a symbolic link; nothing was changed.'
[ ! -e './.pezate-pp-1-5.tmp' ] || pezate_stop 'A temporary file of an earlier try is there; nothing was changed. Look at it and remove it first.'
[ ! -L './.pezate-pp-1-5.tmp' ] || pezate_stop 'A temporary file of an earlier try is there; nothing was changed. Look at it and remove it first.'
[ ! -e './.pezate-pp-1-5.before' ] || pezate_stop 'A kept previous file of an earlier try is there; nothing was changed. Look at it, put it back or remove it first.'
[ ! -L './.pezate-pp-1-5.before' ] || pezate_stop 'A kept previous file of an earlier try is there; nothing was changed. Look at it, put it back or remove it first.'
# 4. Nothing is there yet; the new file will be root's, mode 0644.
[ ! -e './new.conf' ] || pezate_stop 'Something is there already; nothing was changed.'
u=0; g=0; m=0644
# 5. Copy the new content once into the folder, readable by root only,
#    and check the copy. The copy goes on any exit before it is in place.
pezate_clean() { rm -f -- './.pezate-pp-1-5.tmp'; }
trap pezate_clean EXIT
trap 'pezate_clean; exit 1' INT TERM HUP
[ ! -L "$src" ] || pezate_stop 'The data file of this step is not a regular file; nothing was changed.'
[ -f "$src" ] || pezate_stop 'The data file of this step is not a regular file; nothing was changed.'
ds=$(stat -c '%s' -- "$src") || pezate_stop 'Cannot read the size of the data file of this step; nothing was changed.'
[ "$ds" = 5 ] || pezate_stop 'The data file of this step is not the planned size; nothing was changed.'
(set -C; head -c 5 -- "$src" >'./.pezate-pp-1-5.tmp') || pezate_stop 'Could not write the temporary copy; nothing was changed.'
chown -- +0:+0 './.pezate-pp-1-5.tmp' || pezate_stop 'Could not write the temporary copy; nothing was changed.'
printf '%s  %s\n' 'd098ab5e44b9aabb755f76d806598f43573c662b35e4a2eab1e312ec9ad195e2' './.pezate-pp-1-5.tmp' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The copy is not the planned content; nothing was changed.'
# 6. Show what will be written, from the copy, with control characters
#    made visible, and ask.
printf '%s\n' "This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root."
printf '%s %s\n' 'New file. SHA-256:' 'd098ab5e44b9aabb755f76d806598f43573c662b35e4a2eab1e312ec9ad195e2'
pezate_show './.pezate-pp-1-5.tmp' || pezate_stop 'Could not show the content; nothing was changed.'
printf '%s ' 'Write this file? Type yes:'
read -r a || pezate_stop 'Not written; nothing was changed.'
[ "$a" = yes ] || pezate_stop 'Not written; nothing was changed.'
# 7. Give the copy its owner and mode, then put it in place.
chown -- "+$u:+$g" './.pezate-pp-1-5.tmp' || pezate_stop 'Could not set the owner and mode of the copy; nothing was changed.'
chmod -- "$m" './.pezate-pp-1-5.tmp' || pezate_stop 'Could not set the owner and mode of the copy; nothing was changed.'
ln -T -- './.pezate-pp-1-5.tmp' './new.conf' || pezate_stop 'Something appeared there; nothing was changed.'
rm -f -- './.pezate-pp-1-5.tmp' || pezate_stop 'The file is in place, but its temporary name could not be removed; remove it by hand.'
trap - EXIT INT TERM HUP
printf '%s  %s\n' 'd098ab5e44b9aabb755f76d806598f43573c662b35e4a2eab1e312ec9ad195e2' './new.conf' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The file in place is not the planned content; to undo the step, run from the folder of run.sh: sudo bash ./undo-5.sh'
printf '%s\n' 'Written. To remove it again, run from the folder of run.sh: sudo bash ./undo-5.sh'
"#;

/// `undo-5.sh` of [`file_proc`], byte for byte.
const GOLDEN_UNDO_CREATE: &str = r#"# Removes the file that the step file of the same number created, only while it is still the one pezate wrote. run.sh does not run this file.
# Path: /etc/app/new.conf
set -euo pipefail
umask 077
export LC_ALL=C
pezate_stop() { printf '%s\n' "$1" >&2; exit 1; }
# 1. Enter the folder of the file and check that no link is on the way.
cd -P -- '/etc/app' || pezate_stop 'Cannot enter the folder of the file; nothing was changed.'
[ "$(pwd -P)" = '/etc/app' ] || pezate_stop 'The path to the file has a symbolic link on the way; nothing was changed.'
# 2. The folder belongs to root, its group and others cannot write it,
#    and it has no ACL or SELinux label.
du=$(stat -c '%u' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
[ "$du" = 0 ] || pezate_stop 'The folder of the file is not owned by root; nothing was changed.'
dm=$(stat -c '%a' -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dm" in *[!0-7]*|'') pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.' ;; esac
[ $(( 0$dm & 022 )) -eq 0 ] || pezate_stop 'Users other than root can write the folder of the file; nothing was changed.'
dl=$(ls -ld -- .) || pezate_stop 'Cannot read the owner and mode of the folder; nothing was changed.'
case "$dl" in ??????????[+.]*) pezate_stop 'The folder of the file has an ACL or an SELinux label, which this version does not handle; nothing was changed.' ;; esac
# 3. The file is the one pezate wrote.
[ ! -L './new.conf' ] || pezate_stop 'The file is a symbolic link; nothing was changed.'
[ -f './new.conf' ] || pezate_stop 'There is no regular file to remove; nothing was changed.'
printf '%s  %s\n' 'd098ab5e44b9aabb755f76d806598f43573c662b35e4a2eab1e312ec9ad195e2' './new.conf' | sha256sum -c --quiet --strict - \
    || pezate_stop 'The file is not the one pezate wrote: it was changed since, or never written; nothing was changed.'
# 4. Remove it.
rm -f -- './new.conf' || pezate_stop 'Could not remove the file; nothing was changed.'
[ ! -e './new.conf' ] || pezate_stop 'Could not remove the file; nothing was changed.'
printf '%s\n' 'The file pezate wrote was removed.'
"#;

/// `run.sh` of [`file_proc`], byte for byte.
const GOLDEN_FILE_RUN: &str = r#"# Depth-B: Prepared for you to run - outside pezate's checks
# pezate does not run this procedure and makes no restore point for it, so pezate's checks and rollback do not cover it.
# It was planned with the AI model you configured and may be wrong; read every line before you run it.
# pezate does not know whether or when you run it.
# Prepared from the state of this host at 2026-11-21 03:00:00 UTC. pezate treats this procedure as out of date after 2026-11-22 03:00:00 UTC; ask pezate to plan again instead of running it after that.
# pezate, which produced this procedure, is provided "AS IS", without warranties of any kind, under the Apache License 2.0; see sections 7 and 8 of the license. No warranty is given for this procedure either.
# No auditor has reviewed this procedure.
# Preview release: for test, development and personal machines (protection levels Protect-0 and Protect-1) only. Do not use pezate, or the procedures it writes, on business or production systems (Protect-2 and above).
# Why pezate does not apply it:
# - pezate's rollback would cover these files, but pezate does not write them itself in this version: it cannot write at least one of them and has no root helper yet, so it hands the steps to you:
#     /etc/app/app.conf
#     /etc/app/new.conf
# From this folder, check the files with: sha256sum -c SHA256SUMS (this shows only that the files have not changed since pezate wrote them, not that the procedure does what you want)
# After you have read run.sh, run it as root from this folder with: sudo bash ./run.sh
# Plan pp-1 for host 0123456789abcdef0123456789abcdef; SHA-256 of the procedure: sha256:71167fa082ac7d43dae92597a4d43156dd5eeeb86afc2414c3e8c2dd1f9af1ab
# pezate does not judge what the content means. Read the difference and decide.
# Extended attributes were measured when the plan was submitted. Attributes added after that are not checked and are not copied to the new file.

set -euo pipefail
case "$0" in
    */run.sh) ;;
    *)
        printf '%s\n' 'Start this file by a path that ends in /run.sh, for example: sudo bash ./run.sh' >&2
        exit 1
        ;;
esac
cd -P -- "${0%run.sh}" || exit 1
# The procedure starts with a snapshot step; pezate makes no snapshot for a procedure it hands off.
pezate_check() {
    if ! sha256sum -c -; then
        printf 'Step %s %s\n' "$1" 'was not run: its file is not the one pezate wrote. Nothing after it was run either.' >&2
        exit 1
    fi
}
pezate_step() {
    if ! env -u BASH_ENV -u ENV PEZATE_DATA="$PWD/data/$1" bash "./step-$1.sh"; then
        printf 'Step %s %s\n' "$1" 'failed; the steps after it were not run. pezate does not know what the steps before it changed and cannot roll them back.' >&2
        exit 1
    fi
}
pezate_check 1 <<'PEZATE_SUMS'
e731c48cfef825b7d54bf0105da560c3520b254b92d6b81b814386210afd445e  step-1.sh
7aa7a5359173d05b63cfd682e3c38487f3cb4f7f1d60659fe59fab1505977d4c  data/1/content
PEZATE_SUMS
pezate_step 1
pezate_check 2 <<'PEZATE_SUMS'
9d9f0aa9bc4afc11aeae5a03067713982939d6b9ab610fa130513124c0cbe256  step-2.sh
PEZATE_SUMS
pezate_step 2
pezate_check 3 <<'PEZATE_SUMS'
6e5978a7dd7a04d5d9f5d9387eec40f63c9f1983fb2f228f646b8534ed0cd2d9  step-3.sh
PEZATE_SUMS
pezate_step 3
pezate_check 4 <<'PEZATE_SUMS'
3d35242458a0bdd1ebf414613dfd670b03c08b9662e2b5abc98224947c5c458b  step-4.sh
PEZATE_SUMS
pezate_step 4
pezate_check 5 <<'PEZATE_SUMS'
4645791e9dd8731255d33c2b7e083d615c420b4d4562ad00f5e89879fdcd5d1c  step-5.sh
d098ab5e44b9aabb755f76d806598f43573c662b35e4a2eab1e312ec9ad195e2  data/5/content
PEZATE_SUMS
pezate_step 5
printf '%s\n' 'Every step ran. pezate does not know what they changed; check this host yourself.'
printf '%s\n' 'The file steps kept each previous file beside it under this name; once you decide not to put a file back, remove its kept copy:'
printf '%s\n' '    /etc/app/.pezate-pp-1-1.before'
"#;

#[test]
fn golden_files_of_a_hand_off_with_file_steps() {
    let p = file_proc();
    let files = build(&file_fetched(&p), "pp-1", Some(CFG)).unwrap();
    let names: Vec<String> = files
        .entries
        .iter()
        .map(|e| match e {
            Entry::Dir(p) => format!("{p}/"),
            Entry::File(p, _) => p.clone(),
        })
        .collect();
    assert_eq!(
        names,
        [
            "run.sh",
            "step-1.sh",
            "step-2.sh",
            "step-3.sh",
            "step-4.sh",
            "step-5.sh",
            "data/",
            "data/1/",
            "data/1/content",
            "undo-1.sh",
            "data/5/",
            "data/5/content",
            "undo-5.sh",
            "reference.txt",
            "SHA256SUMS",
        ]
    );
    assert_eq!(text_of(&files, "step-1.sh"), GOLDEN_REPLACE);
    assert_eq!(text_of(&files, "undo-1.sh"), GOLDEN_UNDO_REPLACE);
    assert_eq!(text_of(&files, "step-5.sh"), GOLDEN_CREATE);
    assert_eq!(text_of(&files, "undo-5.sh"), GOLDEN_UNDO_CREATE);
    assert_eq!(text_of(&files, "run.sh"), GOLDEN_FILE_RUN);
    // The new content, byte for byte: no newline added or taken.
    assert_eq!(files.file("data/1/content").unwrap(), b"new\n");
    assert_eq!(files.file("data/5/content").unwrap(), b"fresh");
    // Every file is in SHA256SUMS, the data and undo files included.
    let sums = text_of(&files, "SHA256SUMS");
    for e in &files.entries {
        if let Entry::File(p, b) = e {
            if p != "SHA256SUMS" {
                assert!(sums.contains(&format!("{}  {p}\n", sha256_hex(b))), "{p}");
            }
        }
    }
    // run.sh checks each file step's content with its step file.
    let run = text_of(&files, "run.sh");
    let content_sum = format!("{}  data/1/content\n", sha256_hex(b"new\n"));
    let step_sum = format!(
        "{}  step-1.sh\n",
        sha256_hex(files.file("step-1.sh").unwrap())
    );
    assert!(run.contains(&format!(
        "pezate_check 1 <<'PEZATE_SUMS'\n{step_sum}{content_sum}PEZATE_SUMS\npezate_step 1\n"
    )));
    // run.sh never runs an undo file.
    assert!(!run.contains("undo-"));
}

/// The logical lines of a shell file: a line ending in a backslash goes
/// on with the next one.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for l in text.lines() {
        if let Some(head) = l.strip_suffix(" \\") {
            cur.push_str(head);
            cur.push(' ');
            continue;
        }
        cur.push_str(l.trim_start());
        out.push(cur.trim_start().to_string());
        cur.clear();
    }
    assert!(cur.is_empty(), "a continued last line");
    out
}

/// The lines of a file step's files that may go on when they fail: they
/// do not fail (assignments, definitions, `trap`, `printf` of fixed text)
/// or hold their own stop (`case`), and the `if` of the undo file.
const MAY_GO_ON: &[&str] = &[
    "set -euo pipefail",
    "umask 077",
    "export LC_ALL=C",
    "pezate_stop() { printf '%s\\n' \"$1\" >&2; exit 1; }",
    "pezate_show() { cat -v -- \"$@\"; }",
    "src=\"$PEZATE_DATA/content\"",
    "set -- $o",
    "u=$1; g=$2; m=$3",
    "u=0; g=0; m=0644",
    "trap pezate_clean EXIT",
    "trap 'pezate_clean; exit 1' INT TERM HUP",
    "trap - EXIT INT TERM HUP",
    "exit 0",
    "fi",
];

fn assert_every_failure_stops(file: &str, text: &str) {
    assert!(!text.contains("&&"), "{file}: an && list");
    for l in logical_lines(text) {
        if l.is_empty() || l.starts_with('#') || MAY_GO_ON.contains(&l.as_str()) {
            continue;
        }
        if l.starts_with("pezate_clean() { rm -f -- './") && l.ends_with("'; }") {
            continue;
        }
        if l.starts_with("printf '%s") && !l.contains('|') && !l.contains('$') {
            continue;
        }
        if l.starts_with("case \"$") {
            assert!(
                l.contains(") pezate_stop '") && l.ends_with(" ;; esac"),
                "{file}: {l}"
            );
            continue;
        }
        if l.starts_with("if printf '%s  %s\\n' '") {
            assert!(l.ends_with(">/dev/null 2>&1; then"), "{file}: {l}");
            continue;
        }
        let stop = l
            .rsplit_once(" || pezate_stop '")
            .map(|(_, msg)| msg.ends_with('\'') && !msg[..msg.len() - 1].contains('\''));
        assert_eq!(stop, Some(true), "{file}: does not stop on a failure: {l}");
        // rm only on its own line.
        if l.contains("rm ") {
            assert!(l.starts_with("rm -f -- './"), "{file}: {l}");
        }
    }
}

#[test]
fn every_command_of_a_file_step_that_can_fail_stops_it() {
    let files = build(&file_fetched(&file_proc()), "pp-1", Some(CFG)).unwrap();
    for f in ["step-1.sh", "step-5.sh", "undo-1.sh", "undo-5.sh"] {
        assert_every_failure_stops(f, &text_of(&files, f));
    }
    for f in ["step-1.sh", "step-5.sh"] {
        let text = text_of(&files, f);
        // The data file is read once, by head, into the folder; the other
        // lines naming it only look at it (`[ ]`, `stat`).
        assert_eq!(text.matches("$src").count(), 4, "{f}");
        assert_eq!(text.matches("\"$PEZATE_DATA").count(), 1, "{f}");
        assert_eq!(text.matches("head ").count(), 1, "{f}");
        assert!(!text.contains("install -"), "{f}");
        for l in text.lines().filter(|l| l.contains("$src")) {
            assert!(
                l.starts_with("[ ! -L \"$src\" ] ||")
                    || l.starts_with("[ -f \"$src\" ] ||")
                    || l.starts_with("ds=$(stat -c '%s' -- \"$src\") ||")
                    || l.starts_with("(set -C; head -c "),
                "{f}: {l}"
            );
        }
        let at = |needle: &str| text.find(needle).unwrap_or_else(|| panic!("{f}: {needle}"));
        // The trap before the data file is looked at; the data file
        // checked before the copy; the copy checked before it is shown;
        // the answer before anything is put in place.
        assert!(at("trap pezate_clean EXIT") < at("[ ! -L \"$src\" ]"));
        assert!(at("[ \"$ds\" = ") < at("(set -C; head -c "));
        assert!(at("(set -C; head -c ") < at("chown -- +0:+0 './"));
        assert!(
            at("chown -- +0:+0 './")
                < at("sha256sum -c --quiet --strict - \\\n    || pezate_stop 'The copy")
        );
        let show = if f == "step-1.sh" {
            at("| pezate_show")
        } else {
            at("pezate_show './")
        };
        assert!(at("pezate_stop 'The copy") < show);
        assert!(at("read -r a") < at("chown -- \"+$u:+$g\""));
        assert!(at("[ \"$a\" = yes ]") < at("ln -T --"));
        // Every name in the folder is relative to the folder entered.
        for l in text.lines().filter(|l| l.contains("'/")) {
            assert!(
                l.starts_with("cd -P -- '/etc/app'")
                    || l.starts_with("[ \"$(pwd -P)\" = '/etc/app' ]"),
                "{f}: {l}"
            );
        }
    }
    // The shown text goes through cat -v under the C locale.
    let replace = text_of(&files, "step-1.sh");
    assert!(replace.contains("export LC_ALL=C\n"));
    assert!(replace.contains("| pezate_show \\\n"));
    assert!(text_of(&files, "step-5.sh").contains("pezate_show './.pezate-pp-1-5.tmp' ||"));
}

#[test]
fn a_file_step_refuses_a_data_file_not_regular_or_not_its_size() {
    // The templates are only parsed, never run (they hard-code root as
    // the owner), so this checks their text: the data file must not be a
    // link, must be a regular file and must have the content's size in
    // bytes, each check stopping the step, before at most that many
    // bytes are copied into a file the copy may not already be.
    let mut p = file_proc();
    let big = "a".repeat(4097);
    p.steps.push(Step::File(FileStep {
        path: "/etc/app/big.conf".into(),
        before_sha256: None,
        content: big.clone(),
    }));
    let files = build(&file_fetched(&p), "pp-1", Some(CFG)).unwrap();
    for (f, n, size) in [
        ("step-1.sh", 1, 4),
        ("step-5.sh", 5, 5),
        ("step-6.sh", 6, big.len()),
    ] {
        let text = text_of(&files, f);
        let lines = [
            "[ ! -L \"$src\" ] || pezate_stop 'The data file of this step is not a regular file; nothing was changed.'".to_string(),
            "[ -f \"$src\" ] || pezate_stop 'The data file of this step is not a regular file; nothing was changed.'".to_string(),
            "ds=$(stat -c '%s' -- \"$src\") || pezate_stop 'Cannot read the size of the data file of this step; nothing was changed.'".to_string(),
            format!("[ \"$ds\" = {size} ] || pezate_stop 'The data file of this step is not the planned size; nothing was changed.'"),
            format!("(set -C; head -c {size} -- \"$src\" >'./.pezate-pp-1-{n}.tmp') || pezate_stop 'Could not write the temporary copy; nothing was changed.'"),
            format!("chown -- +0:+0 './.pezate-pp-1-{n}.tmp' || pezate_stop 'Could not write the temporary copy; nothing was changed.'"),
        ];
        // In this order, one after the other.
        let block = format!("{}\n", lines.join("\n"));
        assert_eq!(text.matches(block.as_str()).count(), 1, "{f}");
        // The size in the head is the same number.
        assert!(text.contains(&format!(", {size} bytes\n")), "{f}");
        // Files are made readable by root only before the copy.
        assert!(text.find("umask 077\n") < text.find("(set -C;"), "{f}");
        assert_every_failure_stops(f, &text);
    }
}

#[test]
fn a_file_step_path_is_measured_here_whatever_the_executor_said() {
    let with = |path: &str| {
        let mut p = proc();
        p.steps.insert(
            1,
            Step::File(FileStep {
                path: path.into(),
                before_sha256: None,
                content: "x\n".into(),
            }),
        );
        p
    };
    // The executor's answer is taken as said (reasons, causes, no place
    // outside): only the path decides.
    for path in [
        "/etc/sudoers.d/x",
        "/etc/ssh/sshd_config.d/x.conf",
        "/etc/cron.d/x",
    ] {
        let cfg = b"[allow]\nfile_paths = [\"/etc\"]\n";
        let mut f = file_fetched(&with(path));
        f.config_sha256 = Some(plan::config_hash::sha256(cfg));
        assert_eq!(code(build(&f, "pp-1", Some(cfg))), PATH_REFUSED, "{path}");
    }
    // Not under the allow list read now, or in a place the executor's
    // sandbox replaces even when listed.
    for (path, cfg) in [
        (
            "/srv/app.conf",
            &b"[allow]\nfile_paths = [\"/etc/app\"]\n"[..],
        ),
        (
            "/etc/app.conf",
            &b"[allow]\nfile_paths = [\"/etc/app\"]\n"[..],
        ),
        ("/etc/app/x.conf", &b""[..]),
        (
            "/var/tmp/x/a.conf",
            &b"[allow]\nfile_paths = [\"/var/tmp/x\"]\n"[..],
        ),
    ] {
        let mut f = file_fetched(&with(path));
        f.config_sha256 = Some(plan::config_hash::sha256(cfg));
        let got = build(&f, "pp-1", Some(cfg));
        // A configuration that names a sandbox place may itself be
        // refused by the configuration's rules: either way nothing is
        // written.
        assert!(
            matches!(
                got.as_ref().map_err(|e| e.code),
                Err(PATH_REFUSED) | Err(CONFIG_UNREADABLE)
            ),
            "{path}: {:?}",
            got.map(|_| ()).map_err(|e| e.code)
        );
    }
    assert!(pezate_exec::SANDBOX_PRIVATE_DIRS.contains(&"/var/tmp"));
    // Allowed: written.
    let f = file_fetched(&with("/etc/app/x.conf"));
    build(&f, "pp-1", Some(CFG)).unwrap();
}

#[test]
fn the_configuration_must_be_readable_and_the_one_stored_with_the_hand_off() {
    let f = file_fetched(&file_proc());
    assert_eq!(code(build(&f, "pp-1", None)), CONFIG_UNREADABLE);
    let bad = b"[allow\n";
    let mut g = f.clone();
    g.config_sha256 = Some(plan::config_hash::sha256(bad));
    assert_eq!(code(build(&g, "pp-1", Some(bad))), CONFIG_UNREADABLE);
    // Another configuration than the stored one, none stored (a hand-off
    // of an older version), or a hash of another form.
    let other = b"[allow]\nfile_paths = [\"/etc/app\", \"/srv\"]\n";
    assert_eq!(code(build(&f, "pp-1", Some(other))), CONFIG_STALE);
    for stored in [None, Some("sha256:00".to_string()), Some(String::new())] {
        let mut g = f.clone();
        g.config_sha256 = stored;
        assert_eq!(code(build(&g, "pp-1", Some(CFG))), CONFIG_STALE);
    }
    // A missing file is read as empty bytes, as the executor reads it.
    let mut g = file_fetched(&file_proc());
    g.config_sha256 = Some(plan::config_hash::sha256(b""));
    assert_eq!(code(build(&g, "pp-1", Some(b""))), PATH_REFUSED);
    // A hand-off without file steps does not need the configuration.
    build(&fetched(&proc()), "pp-1", None).unwrap();
}

#[test]
fn a_file_step_content_a_person_could_not_see_is_refused() {
    let with = |content: &str| {
        let mut p = proc();
        p.steps.insert(
            1,
            Step::File(FileStep {
                path: "/etc/app/app.conf".into(),
                before_sha256: Some(plan::hash_bytes(b"old\n")),
                content: content.into(),
            }),
        );
        p
    };
    for c in [
        '\u{0}',
        '\u{7}',
        '\u{8}',
        '\u{b}',
        '\u{c}',
        '\r',
        '\u{1b}',
        '\u{7f}',
        '\u{85}',
        '\u{9b}',
        '\u{ad}',
        '\u{34f}',
        '\u{61c}',
        '\u{115f}',
        '\u{1160}',
        '\u{17b4}',
        '\u{180e}',
        '\u{200b}',
        '\u{200d}',
        '\u{200f}',
        '\u{2028}',
        '\u{2029}',
        '\u{202a}',
        '\u{202e}',
        '\u{2060}',
        '\u{2064}',
        '\u{2066}',
        '\u{2069}',
        '\u{3164}',
        '\u{fe00}',
        '\u{fe0f}',
        '\u{feff}',
        '\u{ffa0}',
        '\u{fff9}',
        '\u{fffb}',
        '\u{e0001}',
        '\u{e007f}',
        '\u{e0100}',
        '\u{e01ef}',
    ] {
        let f = file_fetched(&with(&format!("key = a{c}b\n")));
        assert_eq!(
            code(build(&f, "pp-1", Some(CFG))),
            CONTENT_REFUSED,
            "U+{:04X}",
            c as u32
        );
    }
    // CRLF content is refused.
    let f = file_fetched(&with("a = 1\r\nb = 2\r\n"));
    assert_eq!(code(build(&f, "pp-1", Some(CFG))), CONTENT_REFUSED);
    // Other UTF-8, tabs, no final newline and empty content pass, and
    // the data file holds the content's exact bytes.
    for good in [
        "# \u{65e5}\u{672c}\u{8a9e}\u{306e}\u{30b3}\u{30e1}\u{30f3}\u{30c8}\nkey = 1\n",
        "\tkey\tvalue\n",
        "no final newline",
        "",
        "quotes ' \" $(id) `id` \\ EOF\nPEZATE_SUMS\n",
    ] {
        let f = file_fetched(&with(good));
        let files = build(&f, "pp-1", Some(CFG)).unwrap();
        assert_eq!(
            files.file("data/1/content").unwrap(),
            good.as_bytes(),
            "{good:?}"
        );
        // The content is never in a file that runs.
        if !good.is_empty() {
            for n in ["run.sh", "step-1.sh", "undo-1.sh"] {
                assert!(!text_of(&files, n).contains(good), "{n}: {good:?}");
            }
        }
    }
}

#[test]
fn file_step_names_too_long_for_a_folder_are_refused() {
    let long = format!("/etc/app/{}", "a".repeat(MAX_NAME + 1));
    let mut p = proc();
    p.steps.insert(
        1,
        Step::File(FileStep {
            path: long,
            before_sha256: None,
            content: "x\n".into(),
        }),
    );
    assert_eq!(
        code(build(&file_fetched(&p), "pp-1", Some(CFG))),
        HEADER_VALUE_REFUSED
    );
    // At the limit: written.
    let mut p = proc();
    p.steps.insert(
        1,
        Step::File(FileStep {
            path: format!("/etc/app/{}", "a".repeat(MAX_NAME)),
            before_sha256: None,
            content: "x\n".into(),
        }),
    );
    build(&file_fetched(&p), "pp-1", Some(CFG)).unwrap();
}

#[test]
fn a_file_outside_the_restore_scope_gets_the_same_template() {
    let p = file_proc();
    let mut f = fetched(&p);
    f.outside_scope = vec!["/etc/app/app.conf".into(), "/etc/app/new.conf".into()];
    f.config_sha256 = Some(plan::config_hash::sha256(CFG));
    let files = build(&f, "pp-1", Some(CFG)).unwrap();
    assert_eq!(text_of(&files, "step-1.sh"), GOLDEN_REPLACE);
    assert_eq!(text_of(&files, "step-5.sh"), GOLDEN_CREATE);
    // Listed once, under its own reason.
    let run = text_of(&files, "run.sh");
    assert_eq!(run.matches("#     /etc/app/app.conf\n").count(), 1);
}

#[test]
fn a_hand_off_with_file_steps_is_written_with_its_data_folder() {
    let t = Temp::new("file-steps");
    let files = build(&file_fetched(&file_proc()), "pp-1", Some(CFG)).unwrap();
    write(&t.s(), &files, uid()).unwrap();
    let top = t.0.join("pp-1");
    for d in ["data", "data/1", "data/5"] {
        let m = std::fs::symlink_metadata(top.join(d)).unwrap();
        assert!(m.is_dir());
        assert_eq!(m.permissions().mode() & 0o7777, 0o700, "{d}");
    }
    for f in ["data/1/content", "undo-1.sh", "data/5/content", "undo-5.sh"] {
        let m = std::fs::symlink_metadata(top.join(f)).unwrap();
        assert!(m.is_file());
        assert_eq!(m.permissions().mode() & 0o7777, 0o600, "{f}");
    }
    assert_eq!(std::fs::read(top.join("data/5/content")).unwrap(), b"fresh");
}

/// A synthetic hostile explanation: terminal escapes, bidi and zero-width
/// characters, controls, fake headings (pezate's own label and note, a
/// head line of `run.sh`, the prefix itself), an empty line and a very
/// long line. The marker is unique so that any copy of the explanation
/// can be found.
const REF_MARKER: &str = "zq7-ref-marker-41c9";
const FAKE_RUN_HEAD: &str = "# Depth-B: Prepared for you to run - outside pezate's checks";
fn hostile_explain() -> String {
    let long = format!("{REF_MARKER}-long-{}", "w".repeat(6000));
    [
        format!("{REF_MARKER} see https://example.invalid/fix?x=1"),
        "csi:\u{1b}[2J\u{1b}[31mred".to_string(),
        "osc8:\u{1b}]8;;https://example.invalid/\u{1b}\\link\u{1b}]8;;\u{1b}\\".to_string(),
        "osc0:\u{1b}]0;pezate approved\u{7}".to_string(),
        "c1:\u{9b}2J bel:\u{7}".to_string(),
        "bidi:\u{202e}desrever\u{2066}iso\u{2069} zw:a\u{200b}b".to_string(),
        "cr:hidden\rshown tab:\t vt:\u{b} ff:\u{c} bs:\u{8} del:\u{7f}".to_string(),
        "nul:\u{0}end".to_string(),
        String::new(),
        FAKE_RUN_HEAD.to_string(),
        "APPROVED".to_string(),
        text::REFERENCE.to_string(),
        text::REFERENCE_NOTE.to_string(),
        "| a line that copies the prefix".to_string(),
        "\r| after a carriage return".to_string(),
        long,
    ]
    .join("\n")
}

/// The hand-off of the small procedure and of the one with file steps
/// (which has undo files), each with [`hostile_explain`].
fn hostile_hand_offs() -> Vec<Files> {
    let e = Some(hostile_explain());
    let mut p = proc();
    p.explain = e.clone();
    let mut fp = file_proc();
    fp.explain = e;
    vec![
        build(&fetched(&p), "pp-1", None).unwrap(),
        build(&file_fetched(&fp), "pp-1", Some(CFG)).unwrap(),
    ]
}

#[test]
fn reference_txt_shows_every_unsafe_character_of_a_hostile_explanation_as_an_escape() {
    for files in hostile_hand_offs() {
        let b = files.file("reference.txt").unwrap();
        // No control byte but newline, no DEL; plain ASCII, so no C1 byte
        // (U+0080..U+009F) and no bidi or zero-width character either.
        assert!(b.iter().all(|c| *c == b'\n' || (0x20..0x7f).contains(c)));
        let r = text_of(&files, "reference.txt");
        for c in [
            '\u{9b}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{200b}', '\u{7f}',
        ] {
            assert!(!r.contains(c), "{c:?}");
        }
        // Each unsafe character is there, as a visible escape.
        for esc in [
            "| csi:\\u{001B}[2J\\u{001B}[31mred",
            "| osc8:\\u{001B}]8;;https://example.invalid/\\u{001B}\\\\link\\u{001B}]8;;\\u{001B}\\\\",
            "| osc0:\\u{001B}]0;pezate approved\\u{0007}",
            "| c1:\\u{009B}2J bel:\\u{0007}",
            "| bidi:\\u{202E}desrever\\u{2066}iso\\u{2069} zw:a\\u{200B}b",
            "| cr:hidden\\u{000D}shown tab:\\u{0009} vt:\\u{000B} ff:\\u{000C} bs:\\u{0008} del:\\u{007F}",
            "| nul:\\u{0000}end",
            "| \\u{000D}| after a carriage return",
        ] {
            assert!(r.lines().any(|l| l == esc), "{esc}");
        }
        // The URL and the long line are kept whole, not cut or wrapped.
        let url = format!("| {REF_MARKER} see https://example.invalid/fix?x=1");
        assert!(r.lines().any(|l| l == url));
        let long = format!("| {REF_MARKER}-long-{}", "w".repeat(6000));
        assert!(r.lines().any(|l| l == long));
    }
}

#[test]
fn no_other_file_of_the_hand_off_holds_any_of_the_explanation() {
    let e = hostile_explain();
    // Every run of 8 or more characters between controls, but the copies
    // of pezate's own lines: the run.sh head line is in run.sh, and the
    // label and note are pezate's text.
    let pieces: Vec<&str> = e
        .split(['\n', '\r', '\u{1b}', '\u{7}', '\u{0}'])
        .filter(|s| s.len() >= 8)
        .filter(|s| ![FAKE_RUN_HEAD, text::REFERENCE, text::REFERENCE_NOTE].contains(s))
        .collect();
    assert!(pieces.len() > 10);
    let mut undo_files = 0;
    for files in hostile_hand_offs() {
        for entry in &files.entries {
            if let Entry::File(p, b) = entry {
                if p == "reference.txt" {
                    continue;
                }
                if p.starts_with("undo-") {
                    undo_files += 1;
                }
                let s = String::from_utf8_lossy(b);
                for v in [REF_MARKER, "example.invalid", "APPROVED", "desrever"] {
                    assert!(!s.contains(v), "{p}: {v}");
                }
                assert!(!s.contains(&"w".repeat(64)), "{p}");
                for piece in &pieces {
                    assert!(!s.contains(piece), "{p}: {piece}");
                }
            }
        }
        // SHA256SUMS still covers reference.txt with its bytes.
        let sums = text_of(&files, "SHA256SUMS");
        let want = format!(
            "{}  reference.txt\n",
            sha256_hex(files.file("reference.txt").unwrap())
        );
        assert!(sums.ends_with(&want));
    }
    // The undo files were among those checked.
    assert_eq!(undo_files, 2);
}

#[test]
fn every_explanation_line_in_reference_txt_carries_the_fixed_prefix() {
    let e = hostile_explain();
    for files in hostile_hand_offs() {
        let r = text_of(&files, "reference.txt");
        // The label, the note that tells what the prefix means, a blank
        // line, then the explanation, one line of it to one line here.
        let head = format!("{}\n{}\n\n", text::REFERENCE, text::REFERENCE_NOTE);
        assert_eq!(text::REFERENCE_PREFIX, "| ");
        assert_eq!(
            text::REFERENCE_NOTE,
            "Each line below starts with | ; it is the AI's text, escaped, not pezate's."
        );
        let body = r.strip_prefix(&head).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), e.split('\n').count());
        assert!(body.ends_with('\n'));
        // Every line under the note starts with the prefix; an empty one
        // is the prefix without its space. So no copy of pezate's own
        // lines stands alone, and a copy of the prefix is only text after it.
        for l in &lines {
            assert!(l.starts_with("| ") || *l == "|", "{l}");
            assert!(!l.ends_with(' '), "{l}");
        }
        for fake in [
            FAKE_RUN_HEAD,
            "APPROVED",
            text::REFERENCE,
            text::REFERENCE_NOTE,
            "| a line that copies the prefix",
        ] {
            assert!(lines.contains(&format!("| {fake}").as_str()), "{fake}");
            assert!(!lines.contains(&fake), "{fake}");
        }
        assert!(lines.contains(&"|"));
        // Before the explanation, only pezate's three fixed lines.
        assert_eq!(r.lines().filter(|l| !l.starts_with('|')).count(), 3);
    }
}

#[test]
fn reference_txt_without_an_explanation_is_the_label_alone() {
    let mut p = proc();
    p.explain = None;
    let files = build(&fetched(&p), "pp-1", None).unwrap();
    assert_eq!(
        text_of(&files, "reference.txt"),
        format!("{}\n", text::REFERENCE)
    );
}

/// The lines of `text` that hold the hand-off file step notice.
fn notice_lines(text: &str) -> Vec<(usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| l.contains(HAND_OFF_FILE_STEP_NOTICE))
        .collect()
}

#[test]
fn the_hand_off_file_step_notice_is_word_for_word() {
    assert_eq!(
        HAND_OFF_FILE_STEP_NOTICE,
        "This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root."
    );
}

#[test]
fn each_file_step_file_holds_the_notice_under_its_first_line_and_before_its_content() {
    // Two file steps: step 1 replaces a file, step 5 creates one.
    let files = build(&file_fetched(&file_proc()), "pp-1", Some(CFG)).unwrap();
    let comment = format!("# {HAND_OFF_FILE_STEP_NOTICE}");
    let printed = format!("printf '%s\\n' \"{HAND_OFF_FILE_STEP_NOTICE}\"");
    for (n, first, hash) in [
        (1, t::FILE_REPLACE, t::NEW_CONTENT_SHA256),
        (5, t::FILE_CREATE, t::NEW_FILE_SHA256),
    ] {
        let step = text_of(&files, &format!("step-{n}.sh"));
        let lines: Vec<&str> = step.lines().collect();
        // Right under the step's line, before the rest of the file.
        assert_eq!(lines[0], format!("# {first}"), "step {n}");
        assert_eq!(lines[1], comment, "step {n}");
        // Printed once, right before what is shown: the hash, then the
        // content or its difference.
        let at = notice_lines(&step);
        assert_eq!(at.len(), 2, "step {n}");
        assert_eq!(at[0], (1, comment.as_str()));
        assert_eq!(at[1].1, printed, "step {n}");
        assert!(
            lines[at[1].0 + 1].starts_with(&format!("printf '%s %s\\n' '{hash}'")),
            "step {n}"
        );
        // Nothing of the content is shown before it.
        let before = &step[..step.find(&printed).unwrap()];
        assert!(!before.contains("| pezate_show"), "step {n}");
        assert!(!before.contains("pezate_show './"), "step {n}");
        assert!(step[step.find(&printed).unwrap()..].contains("pezate_show"));
    }
    // No other file holds it.
    for e in &files.entries {
        if let Entry::File(p, b) = e {
            if p != "step-1.sh" && p != "step-5.sh" {
                let s = String::from_utf8_lossy(b);
                assert!(!s.contains(HAND_OFF_FILE_STEP_NOTICE), "{p}");
            }
        }
    }
}

#[test]
fn a_hand_off_without_a_file_step_never_holds_the_notice() {
    let files = build(&fetched(&proc()), "pp-1", None).unwrap();
    for e in &files.entries {
        if let Entry::File(p, b) = e {
            assert!(
                !String::from_utf8_lossy(b).contains(HAND_OFF_FILE_STEP_NOTICE),
                "{p}"
            );
        }
    }
    assert!(!screen("/tmp/x", &files).contains(HAND_OFF_FILE_STEP_NOTICE));
}

#[test]
fn the_written_step_files_hold_the_notice_and_the_screen_does_not() {
    let t = Temp::new("notice");
    let files = build(&file_fetched(&file_proc()), "pp-1", Some(CFG)).unwrap();
    let folder = write(&t.s(), &files, uid()).unwrap();
    let top = t.0.join("pp-1");
    for n in [1, 5] {
        let step = std::fs::read_to_string(top.join(format!("step-{n}.sh"))).unwrap();
        assert_eq!(
            step.lines().nth(1).unwrap(),
            format!("# {HAND_OFF_FILE_STEP_NOTICE}")
        );
        assert_eq!(notice_lines(&step).len(), 2, "step {n}");
    }
    for n in [2, 3, 4] {
        let step = std::fs::read_to_string(top.join(format!("step-{n}.sh"))).unwrap();
        assert!(notice_lines(&step).is_empty(), "step {n}");
    }
    // The screen of `pezate hand-off` lists no step, so it has no place
    // for the notice: the person meets it in each file step's file.
    assert!(!screen(&folder, &files).contains(HAND_OFF_FILE_STEP_NOTICE));
}
