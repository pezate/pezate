// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `man/pezate.1` against the code. The page is the reference for the
//! arguments; this test keeps it in step with the lists the parser uses
//! ([`pezate_cli::COMMANDS`], [`pezate_cli::OPTIONS`]) and with
//! `pezate audit`, which has its own parser ([`pezate_cli::audit`]).

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

const FILE: &str = "pezate.1";
const PAGE: &str = include_str!("../../../man/pezate.1");

#[test]
fn page_is_plain_ascii() {
    assert_ascii(PAGE);
}

#[test]
fn th_matches_the_file_name_with_a_fixed_date() {
    assert_th(PAGE, FILE);
}

#[test]
fn page_has_the_required_sections() {
    assert_sections(
        PAGE,
        &[
            "NAME",
            "SYNOPSIS",
            "DESCRIPTION",
            "COMMANDS",
            "OPTIONS",
            "EXIT STATUS",
            "FILES",
            "SEE ALSO",
        ],
    );
}

/// The command name and the options in `pezate audit`'s usage text.
fn audit_usage() -> (String, BTreeSet<String>) {
    let rest = pezate_cli::audit::USAGE
        .strip_prefix("usage: pezate ")
        .unwrap();
    let name = rest.split_whitespace().next().unwrap().to_string();
    let options = rest
        .split(|c: char| c == '[' || c == ']' || c.is_whitespace())
        .filter(|w| w.starts_with("--"))
        .map(str::to_string)
        .collect();
    (name, options)
}

/// The command name and the options in `pezate dashboard`'s usage text,
/// which has its own parser too.
fn dashboard_usage() -> (String, BTreeSet<String>) {
    let rest = pezate_cli::dashboard::USAGE
        .strip_prefix("usage: pezate ")
        .unwrap();
    let name = rest.split_whitespace().next().unwrap().to_string();
    let options: BTreeSet<String> = rest
        .split(|c: char| c == '[' || c == ']' || c.is_whitespace())
        .filter(|w| w.starts_with("--"))
        .map(str::to_string)
        .collect();
    let parsed: BTreeSet<String> = pezate_cli::dashboard::OPTIONS
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(options, parsed, "dashboard usage and parser");
    (name, options)
}

/// The commands of the code: the main parser's, `audit` and
/// `dashboard`.
fn code_commands() -> BTreeSet<String> {
    let mut code: BTreeSet<String> = pezate_cli::COMMANDS.iter().map(|s| s.to_string()).collect();
    code.insert(audit_usage().0);
    code.insert(dashboard_usage().0);
    code
}

/// The options of the code: the main parser's, `audit`'s,
/// `dashboard`'s, and `--version`, which `main` takes alone before the
/// parser.
fn code_options() -> BTreeSet<String> {
    let mut code: BTreeSet<String> = pezate_cli::OPTIONS.iter().map(|s| s.to_string()).collect();
    code.extend(audit_usage().1);
    code.extend(dashboard_usage().1);
    code.insert("--version".to_string());
    code
}

#[test]
fn version_is_documented_with_its_output_form() {
    let options = plain(&section(PAGE, "OPTIONS").join(" "));
    assert!(tags(&section(PAGE, "OPTIONS")).contains(&"--version".to_string()));
    // The two forms of the line, with the parts named as the page names them.
    let commit = "0123456789ab";
    let with = pezate_cli::version_line("VERSION", Some(commit))
        .replace("VERSION", "version")
        .replace(commit, "commit");
    assert_eq!(with, "pezate version (preview, commit)");
    assert!(options.contains(&with), "{with}");
    let alone = pezate_cli::version_line("VERSION", None).replace("VERSION", "version");
    assert!(options.contains(&alone), "{alone}");
    let synopsis = plain(&section(PAGE, "SYNOPSIS").join("\n"));
    assert!(synopsis.contains("pezate --version"));
}

#[test]
fn every_command_is_documented_and_every_documented_command_exists() {
    let code = code_commands();
    let page: BTreeSet<String> = tags(&section(PAGE, "COMMANDS")).into_iter().collect();
    assert_eq!(page, code, "COMMANDS section");
    // Each form of the synopsis names a command of the code, and each
    // command has a form.
    let mut synopsis = BTreeSet::new();
    for line in section(PAGE, "SYNOPSIS") {
        if let Some(rest) = line.strip_prefix(".B pezate ") {
            synopsis.insert(plain(rest).split_whitespace().next().unwrap().to_string());
        }
    }
    assert_eq!(synopsis, code, "SYNOPSIS");
}

#[test]
fn every_option_is_documented_and_every_documented_option_exists() {
    let code = code_options();
    let page: BTreeSet<String> = tags(&section(PAGE, "OPTIONS")).into_iter().collect();
    assert_eq!(page, code, "OPTIONS section");
    // Other programs' options, quoted where the page says what to run:
    // the diff backup helper's restore by hand, and dpkg's own check
    // after a refusal with dpkg_interrupted, and its repair of updates
    // it has not finished, and the setup program's way to sign an
    // automatic-approval policy.
    const OTHER_PROGRAMS: &[&str] = &["--by-hand", "--audit", "--configure", "--auto-policy"];
    let used: BTreeSet<String> = long_options(&body_without_notes(PAGE))
        .into_iter()
        .filter(|o| !OTHER_PROGRAMS.contains(&o.as_str()))
        .collect();
    assert!(
        used.is_subset(&code),
        "not in the code: {:?}",
        used.difference(&code).collect::<Vec<_>>()
    );
}

#[test]
fn files_name_the_paths_of_the_code() {
    let files = plain(&section(PAGE, "FILES").join("\n"));
    for path in [
        pezate_ipc::ADMIN_SOCKET,
        pezate_cli::status::collector::STATUS_PATH,
        pezate_cli::integrity::STATUS_PATH,
        pezate_cli::integrity::FACTS_PATH,
        pezate_cli::audit::LOG_DIR,
        "/etc/pezate/pezate.toml",
        "/etc/pezate/signers.d/",
        "/etc/pezate/notify.d/",
        "/usr/bin/ssh-keygen",
    ] {
        assert!(files.contains(path), "{path}");
    }
    let env = plain(&section(PAGE, "ENVIRONMENT").join("\n"));
    assert!(env.contains(pezate_cli::status::collector::PATH_ENV));
    assert!(env.contains(pezate_cli::integrity::STATUS_PATH_ENV));
    assert!(env.contains(pezate_cli::integrity::FACTS_PATH_ENV));
    // The fixed line of `pezate integrity` is quoted as it is printed.
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    assert!(commands.contains(pezate_render::heading::PACKAGE_CHECK_HINT));
}

#[test]
fn the_fixed_refusal_codes_are_listed() {
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    assert!(exit.contains(pezate_exec::ROLLBACK_CANCEL_NOT_SUPPORTED));
    for (code, _) in pezate_render::heading::ROLLBACK_REFUSALS {
        assert!(exit.contains(code), "{code}");
    }
}

#[test]
fn the_default_key_refusals_and_paths_are_listed() {
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    for (code, text) in pezate_cli::default_key::REFUSALS {
        assert!(
            exit.contains(&format!(".TP\n.B {code}\n{text}\n")),
            "{code}"
        );
    }
    // The refusals of the file checks of the default key name only the
    // fix of the files, never another key.
    for code in [
        pezate_cli::default_key::LINK,
        pezate_cli::default_key::NOT_FILE,
        pezate_cli::default_key::WRONG_OWNER,
        pezate_cli::default_key::OPEN_TO_OTHERS,
        pezate_cli::default_key::DIR_UNTRUSTED,
    ] {
        let at = exit.find(&format!(".TP\n.B {code}\n")).expect(code);
        let line = exit[at..].lines().nth(2).unwrap_or("");
        assert!(!line.contains("or pass --key"), "{code}");
    }
    let files = plain(&section(PAGE, "FILES").join("\n"));
    let options = plain(&section(PAGE, "OPTIONS").join("\n"));
    for rel in [
        pezate_config::approval_key::PRIVATE,
        pezate_config::approval_key::PUBLIC,
    ] {
        let path = format!("~/{rel}");
        assert!(files.contains(&path), "{path}");
        assert!(options.contains(&path), "{path}");
    }
    assert!(options.contains(pezate_cli::default_key::DEFAULT_SIGNERS));
}

#[test]
fn the_dashboard_lines_are_listed() {
    let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let commands = words(&plain(&section(PAGE, "COMMANDS").join(" ")));
    // The small-terminal line has the size in it; the man page shows
    // the fixed words around it.
    let small = pezate_cli::dashboard::SMALL_LINE;
    let tail = small.split_once("rows;").map(|(_, t)| t.trim()).unwrap();
    for line in [
        "The terminal is",
        tail,
        pezate_cli::dashboard::NO_SIZE_LINE,
        "== Plans ==",
        "== Waiting for approval ==",
        "(not current)",
    ] {
        assert!(commands.contains(line), "{line}");
    }
    let options = words(&plain(&section(PAGE, "OPTIONS").join(" ")));
    assert!(options.contains(&format!(
        "from {} to {}",
        pezate_cli::dashboard::INTERVAL_MIN,
        pezate_cli::dashboard::INTERVAL_MAX
    )));
    assert!(options.contains(&format!(
        "the default is {}",
        pezate_cli::dashboard::INTERVAL_DEFAULT
    )));
}

#[test]
fn the_setup_entry_lines_and_statuses_are_listed() {
    use pezate_cli::setup;
    let commands = plain(&section(PAGE, "COMMANDS").join("\n"));
    for line in [setup::ALREADY_DONE_LINE, setup::NOT_A_TERMINAL_LINE]
        .iter()
        .chain(setup::NOTICE.iter())
    {
        assert!(commands.contains(line), "{line}");
    }
    let shown = setup::not_started_line("CODE");
    let (head, tail) = shown.split_once("CODE").unwrap();
    assert!(
        commands.contains(head) && commands.contains(tail),
        "{shown}"
    );
    for code in setup::STOP_CODES.iter().chain(setup::LANGS) {
        assert!(commands.contains(code), "{code}");
    }
    assert!(commands.contains(&format!("{} -k -- {}", setup::SUDO, setup::SETUP_ROOT)));
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    for (n, word) in [
        (setup::EXIT_SETUP_NEEDED, "setup_needed"),
        (setup::EXIT_SETUP_ALREADY_DONE, "setup_already_done"),
    ] {
        assert!(
            exit.contains(&format!(".TP\n.B {n}\n.BR {word} :")),
            "{n} {word}"
        );
    }
    let files = plain(&section(PAGE, "FILES").join("\n"));
    assert!(files.contains(setup::MARKER));
}

#[test]
fn every_status_warning_is_listed_with_its_sentence() {
    use pezate_render::heading as h;
    let warnings = plain(&section(PAGE, "STATUS WARNINGS").join(" "));
    // The sentences are wrapped on the page: compare by words.
    let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let page = words(&warnings);
    for (code, text) in h::STATUS_WARNINGS.iter().chain(h::COLLECTOR_WARNINGS) {
        assert!(page.contains(&format!("{code} {}", words(text))), "{code}");
    }
    for code in pezate_cli::status::collector::ALL {
        assert!(
            h::COLLECTOR_WARNINGS.iter().any(|(c, _)| c == code),
            "{code}"
        );
    }
}

#[test]
fn the_audit_path_warning_is_listed_with_its_sentence() {
    use pezate_cli::status::audit_path as ap;
    let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let warnings = words(&plain(&section(PAGE, "STATUS WARNINGS").join(" ")));
    assert!(
        warnings.contains(&format!(
            ".B {} {}",
            ap::FAILED_CODE,
            words(ap::FAILED_TEXT)
        )),
        "{}",
        ap::FAILED_CODE
    );
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    for w in [ap::UNIT, "audit_path", "Warning: audit_path_failed: "]
        .iter()
        .chain(ap::LOAD_STATES)
    {
        assert!(commands.contains(w), "{w}");
    }
}

#[test]
fn the_runner_host_id_reasons_are_listed_under_untrusted() {
    use pezate_exec_host::runner_host_id as rh;
    let warnings = section(PAGE, "STATUS WARNINGS");
    let start = warnings
        .iter()
        .position(|l| *l == ".B runner_host_id_untrusted")
        .expect("entry");
    let end = warnings[start + 1..]
        .iter()
        .position(|l| l.starts_with(".TP"))
        .map_or(warnings.len(), |n| start + 1 + n);
    let entry = plain(&warnings[start + 1..end].join(" "));
    assert!(entry.contains("runner_host_id_reason"));
    for code in rh::ALL {
        // Every reason but missing, which has its own warning.
        assert_eq!(entry.contains(code), rh::untrusted(code), "{code}");
    }
}

#[test]
fn the_protection_level_lines_and_refusal_are_listed() {
    use pezate_render::heading as h;
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    assert!(commands.contains(h::PROTECTION_LEVEL_NOT_APPLIED));
    for (_, value) in h::PROTECTION_LEVEL_VALUES {
        assert!(commands.contains(value), "{value}");
    }
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    assert!(exit.contains(pezate_exec::PROTECTION_LEVEL_NOT_PREVIEW));
}

#[test]
fn the_executor_refusals_are_listed() {
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    for code in [
        pezate_exec::HOLD_NOT_SUPPORTED,
        pezate_exec::PACKAGE_NOT_ALLOWED,
        pezate_exec::FIXED_OP_NOT_YET_EXECUTABLE,
        pezate_exec::FILE_STEP_NEEDS_HELPER,
        pezate_exec::STOP_OF_PROTECTED_UNIT,
        pezate_exec::SNAPSHOT_MISSING,
        pezate_exec::ANOTHER_PLAN_ACTIVE,
        pezate_exec::ROLLBACK_LIMIT_REACHED,
        pezate_exec::HOST_BLOCKED,
        "level_b_unsupported",
        "second_signer_must_differ",
        "duplicate_health_check",
        "too_many_health_checks",
    ] {
        assert!(exit.contains(code), "{code}");
    }
    assert!(exit.contains(&format!(
        ".B too_many_health_checks\n(it has more than {} health checks)",
        pezate_plan_model::MAX_HEALTH_CHECKS
    )));
    assert!(exit.contains(&format!(
        "after {} manual rollbacks in 24 hours",
        pezate_exec::MAX_MANUAL_ROLLBACKS_PER_DAY
    )));
    let units = plain(&section(PAGE, "UNITS NOT STOPPED").join(" "));
    assert!(units.contains(pezate_exec::STOP_OF_PROTECTED_UNIT));
}

/// The state `superseded`: its refusals, its warnings and the fixed
/// sentences, word for word.
#[test]
fn the_superseded_state_its_refusals_and_sentences_are_listed() {
    use pezate_render::heading as h;
    let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let exit = words(&plain(&section(PAGE, "EXIT STATUS").join(" ")));
    for code in [
        pezate_exec::PLAN_SUPERSEDED,
        pezate_exec::PACKAGE_IN_APPROVED_PLAN,
        pezate_exec::PACKAGE_IN_REVIEWED_PLAN,
        pezate_exec::TOO_MANY_SUPERSEDED,
    ] {
        assert!(exit.contains(code), "{code}");
    }
    assert!(exit.contains(&format!(
        "more than {} waiting procedures in 24 hours",
        pezate_exec::MAX_SUPERSEDED_PER_DAY
    )));
    let commands = words(&plain(&section(PAGE, "COMMANDS").join(" ")));
    // A sentence with an id in it is written on the page in parts, the
    // id between them: every part is there, word for word.
    let parts = |sentence: &str| -> Vec<String> {
        sentence
            .split("pp-1")
            .map(|part| words(part.trim_matches(|c| c == ' ' || c == '.')))
            .filter(|part| !part.is_empty())
            .collect()
    };
    for sentence in [
        pezate_ipc::plan_superseded_detail("pp-1").unwrap(),
        h::supersedes_line("pp-1"),
    ] {
        for part in parts(&sentence) {
            assert!(commands.contains(&part), "{part}");
        }
    }
    for field in [
        "superseded_by=",
        "superseded_by: ",
        "supersedes: ",
        "superseded (by ",
        "superseded_by_plan_hash",
        "was_shown",
    ] {
        assert!(commands.contains(field), "{field}");
    }
    let warnings = words(&plain(&section(PAGE, "STATUS WARNINGS").join(" ")));
    for part in parts(&h::package_in_reviewed_plan("pp-1")) {
        assert!(warnings.contains(&part), "{part}");
    }
    assert!(warnings.contains("held_for_review"));
    let options = words(&plain(&section(PAGE, "OPTIONS").join(" ")));
    for name in pezate_cli::list::STATE_NAMES {
        assert!(options.contains(name), "{name}");
    }
}

#[test]
fn the_dpkg_refusal_sentences_are_shown_word_for_word() {
    use pezate_render::heading as h;
    let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let exit = words(&plain(&section(PAGE, "EXIT STATUS").join(" ")));
    for text in [
        h::DPKG_INTERRUPTED_REFUSED,
        h::DPKG_UPDATES_UNREADABLE_REFUSED,
    ] {
        assert!(exit.contains(&words(text)), "{text}");
    }
    assert!(exit.contains(pezate_cli::status::DPKG_UPDATES_UNREADABLE));
    assert!(exit.contains(pezate_exec::DPKG_INTERRUPTED));
}

/// The source of `pezate-unit-policy`, which holds
/// `PROTECTED_STOP_UNITS`. This crate does not depend on it, so the list
/// is read from the source text; [`code_protected_stop_units`] checks the
/// reading against the executor's own predicate.
const UNIT_POLICY_SRC: &str = include_str!("../../pezate-unit-policy/src/lib.rs");

/// The group headings of the protected units in `UNITS NOT STOPPED`, in
/// page order. The last group is pezate's own units, which begin at
/// [`FIRST_OWN_UNIT`] in the code's list.
const PROTECTED_GROUPS: [&str; 5] = [
    "Remote and console access, and VPNs:",
    "The network:",
    "Firewalls:",
    "Cloud agents:",
    "pezate's own units, and what it relies on:",
];

/// The first entry of pezate's own units in `PROTECTED_STOP_UNITS`.
const FIRST_OWN_UNIT: &str = "pezated-exec.service";

/// `PROTECTED_STOP_UNITS`, in code order, read from the source: every
/// string literal on a non-comment line between the `pub const` line and
/// the closing `];`. Each entry is checked to be a protected stop for
/// `pezate_exec::stops_protected_unit`, so a misreading fails here.
fn code_protected_stop_units() -> Vec<String> {
    let start = "pub const PROTECTED_STOP_UNITS: &[&str] = &[\n";
    let at = UNIT_POLICY_SRC.find(start).expect("PROTECTED_STOP_UNITS") + start.len();
    let body = &UNIT_POLICY_SRC[at..];
    let body = &body[..body.find("\n];").expect("end of PROTECTED_STOP_UNITS")];
    let mut out = Vec::new();
    for line in body.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let entry = line
            .strip_prefix('"')
            .and_then(|l| l.strip_suffix("\","))
            .unwrap_or_else(|| panic!("unexpected line in PROTECTED_STOP_UNITS: {line}"));
        assert!(!entry.contains('"'), "{line}");
        out.push(entry.to_string());
    }
    assert!(!out.is_empty());
    // The predicate is not true of everything.
    assert!(!is_protected_stop("nginx.service"));
    for e in &out {
        assert!(is_protected_stop(e), "{e} is not a protected stop");
    }
    out
}

/// Whether the executor refuses a stop of `entry`; a template entry
/// `name@*.type` is tried as the instance `name@x.type`.
fn is_protected_stop(entry: &str) -> bool {
    let step = pezate_plan_model::UnitStep {
        action: pezate_plan_model::UnitAction::Stop,
        name: entry.replace("@*.", "@x."),
    };
    pezate_exec::stops_protected_unit(&step)
}

/// The groups of protected units on the page: each heading of
/// [`PROTECTED_GROUPS`] followed by `.RS`, `.PP`, one comma-separated
/// line and `.RE`.
fn page_protected_groups() -> Vec<Vec<String>> {
    let lines = section(PAGE, "UNITS NOT STOPPED");
    PROTECTED_GROUPS
        .iter()
        .map(|heading| {
            let i = lines
                .iter()
                .position(|l| l == heading)
                .unwrap_or_else(|| panic!("no group {heading}"));
            assert_eq!(&lines[i + 1..i + 3], [".RS", ".PP"], "{heading}");
            assert_eq!(lines[i + 4], ".RE", "{heading}");
            plain(lines[i + 3])
                .split(',')
                .map(|u| u.trim().to_string())
                .collect()
        })
        .collect()
}

#[test]
fn the_protected_units_are_the_ones_of_the_code() {
    let code = code_protected_stop_units();
    let groups = page_protected_groups();
    let page: Vec<String> = groups.concat();
    for u in &page {
        assert!(is_protected_stop(u), "listed but not protected: {u}");
    }
    let code_set: BTreeSet<&String> = code.iter().collect();
    let page_set: BTreeSet<&String> = page.iter().collect();
    assert_eq!(code_set.len(), code.len(), "a repeat in the code");
    assert_eq!(page_set.len(), page.len(), "a repeat on the page");
    let missing: Vec<_> = code_set.difference(&page_set).collect();
    let extra: Vec<_> = page_set.difference(&code_set).collect();
    assert!(
        missing.is_empty(),
        "in the code, not on the page: {missing:?}"
    );
    assert!(extra.is_empty(), "on the page, not in the code: {extra:?}");

    // pezate's own units: the code's list from FIRST_OWN_UNIT on.
    let own_at = code.iter().position(|u| u == FIRST_OWN_UNIT).unwrap();
    let code_own: BTreeSet<&String> = code[own_at..].iter().collect();
    let page_own: BTreeSet<&String> = groups.last().unwrap().iter().collect();
    let missing: Vec<_> = code_own.difference(&page_own).collect();
    let extra: Vec<_> = page_own.difference(&code_own).collect();
    assert!(
        missing.is_empty(),
        "own units missing from the page: {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "own units on the page, not in the code: {extra:?}"
    );
}

/// The units pezate ships, as entries of the protected list: each file
/// name in `packaging/systemd`, a template `name@.type` written
/// `name@*.type`.
fn shipped_unit_entries() -> BTreeSet<String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).expect("packaging/systemd") {
        let name = entry.expect("entry").file_name();
        let name = name.to_str().expect("ASCII unit name").to_string();
        out.insert(name.replace("@.", "@*."));
    }
    assert!(out.len() >= 16, "only {} units found", out.len());
    out
}

/// pezate's own group on the page names exactly the units pezate ships
/// (every `pezate`/`pezated` entry), so a unit file added, renamed or
/// removed in `packaging/systemd` without the page fails here. The rest
/// of the group is what pezate relies on, which has no shipped file.
#[test]
fn pezates_own_units_on_the_page_are_the_shipped_ones() {
    let groups = page_protected_groups();
    let page_own: BTreeSet<String> = groups
        .last()
        .unwrap()
        .iter()
        .filter(|u| u.starts_with("pezate"))
        .cloned()
        .collect();
    let shipped = shipped_unit_entries();
    let missing: Vec<_> = shipped.difference(&page_own).collect();
    let extra: Vec<_> = page_own.difference(&shipped).collect();
    assert!(
        missing.is_empty(),
        "shipped in packaging/systemd, not on the page: {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "on the page, not shipped in packaging/systemd: {extra:?}"
    );
    // pezate's units come only in its own group.
    for group in &groups[..groups.len() - 1] {
        for u in group {
            assert!(!u.starts_with("pezate"), "{u} outside pezate's own group");
        }
    }
}

#[test]
fn the_hand_off_reasons_and_refusals_are_listed() {
    let hand_offs = plain(&section(PAGE, "HAND\\-OFFS").join(" "));
    for code in [
        pezate_ipc::hand_off::OUTSIDE_RESTORE_SCOPE,
        pezate_ipc::hand_off::EXECUTOR_CANNOT_WRITE,
        pezate_ipc::hand_off::RESTORE_POINT_UNAVAILABLE,
        pezate_ipc::hand_off::NEW_PACKAGE_UNVERIFIED,
        pezate_exec::boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
        pezate_exec::diff::NEW_PACKAGE_ON_DIFF_BACKUP_HOST,
    ] {
        assert!(hand_offs.contains(code), "{code}");
    }
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    for code in pezate_cli::hand_off::REFUSALS {
        assert!(commands.contains(code), "{code}");
    }
    // The step file of each file step: the notice, word for word.
    assert!(
        commands.contains(pezate_render::heading::HAND_OFF_FILE_STEP_NOTICE),
        "hand-off file step"
    );
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    assert!(exit.contains(pezate_ipc::hand_off::EXECUTOR_CANNOT_WRITE));
    assert!(exit.contains(pezate_exec::HAS_XATTR));
    assert!(exit.contains(pezate_exec::HAS_SELINUX_LABEL));
}

#[test]
fn the_boot_check_lines_and_codes_are_listed() {
    use pezate_exec::boot;
    use pezate_render::heading as h;
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    assert!(commands.contains(h::BOOT_NOT_ROLLED_BACK), "show");
    assert!(commands.contains(h::FILE_STEP_NOTICE), "show file step");
    assert!(commands.contains(&format!("{}:", h::ROLLBACK_LINE)));
    for t in [
        h::ROLLBACK_NOT_CHECKED,
        h::ROLLBACK_NOT_ELIGIBLE,
        h::ROLLBACK_NOT_ELIGIBLE_END,
        h::ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK,
        h::ROLLED_BACK_FIX,
    ] {
        assert!(commands.contains(t), "{t}");
    }
    // A host whose / is not the top-level subvolume (after a rollback):
    // the warning, and the two fixed lines under a refused procedure.
    let code = pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING;
    assert!(
        commands.contains(&format!(
            "{}: {code}: {}",
            h::WARNING,
            h::HOST_ROLLED_BACK_HINT
        )),
        "{code}"
    );
    let refusal = h::boot_refusal(
        boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        Some(boot::NEXT_UPDATE_PINS),
        None,
        None,
    )
    .unwrap();
    let (first, second) = refusal.split_once('\n').unwrap();
    assert!(first.starts_with(h::ROLLED_BACK_REFUSAL));
    assert_eq!(second, h::ROLLED_BACK_FIX);
    assert!(commands.contains(first), "{first}");
    assert!(commands.contains(boot::NEXT_UPDATE_PINS));
    assert!(commands.contains(boot::ROLLBACK_KERNEL_MISMATCH));
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    for code in [
        boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        boot::BOOT_OUTSIDE_SNAPSHOT,
        boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
    ] {
        assert!(exit.contains(code), "{code}");
    }
    for detail in boot::SWAP_DETAILS {
        assert!(exit.contains(detail), "{detail}");
    }
    for detail in [
        "force_partuuid",
        "grub_d_unknown",
        "grub_d_not_measured",
        "grub_d_custom_not_measured",
        "grubenv_not_measured",
        "loader_info_not_measured",
        "release_not_measured",
    ] {
        assert!(boot::UNKNOWN_DETAILS.contains(&detail), "{detail}");
        assert!(exit.contains(detail), "{detail}");
    }
    assert!(commands.contains(pezate_exec::ROLLBACK_UNVERIFIED));
    assert!(pezate_exec::PLACEMENT_DETAILS.contains(&boot::FSTAB_AUTOMOUNT));
    assert!(commands.contains(boot::FSTAB_AUTOMOUNT));
    for code in [
        pezate_exec::STATE_INSIDE_SNAPSHOT,
        pezate_exec::STATE_LOCATION_UNKNOWN,
    ] {
        assert!(commands.contains(code), "{code}");
    }
}

#[test]
fn the_audit_log_space_line_and_its_codes_are_listed() {
    use pezate_render::heading as h;
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    assert!(commands.contains(h::AUDIT_LOG_SPACE_HINT));
    assert!(commands.contains(&format!("{}: low (log_space_low): ", h::AUDIT_LOG_SPACE)));
    for code in [
        "log_space_recovered",
        "log_space_unreadable",
        "front_missing",
        "rotation_gap",
    ] {
        assert!(commands.contains(code), "{code}");
    }
}

#[test]
fn the_running_kernel_line_and_codes_are_listed() {
    use pezate_render::heading as h;
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    let code = pezate_ipc::warning::RUNNING_KERNEL_OLDER;
    assert!(
        commands.contains(&format!(
            "{}: {code}: {}",
            h::WARNING,
            h::RUNNING_KERNEL_OLDER_HINT
        )),
        "{code}"
    );
    // The planner's codes (`pezated_plan::kernel`, not a dependency here).
    for code in ["running_kernel_unknown", "running_kernel_fix_not_installed"] {
        assert!(commands.contains(code), "{code}");
    }
}

#[test]
fn the_restore_backend_line_and_codes_are_listed() {
    use pezate_render::heading as h;
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    let code = pezate_ipc::warning::BACKEND_NONE_NOT_READY;
    assert!(
        commands.contains(&format!(
            "{}: {code}: {}",
            h::WARNING,
            h::BACKEND_NONE_NOT_READY_HINT
        )),
        "{code}"
    );
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    for code in [
        pezate_exec::RESTORE_BACKEND_CHANGED_SINCE_APPROVAL,
        pezate_exec::BACKEND_NONE_NOT_READY,
    ] {
        assert!(exit.contains(code), "{code}");
    }
    // The configuration's code (`pezate_config::REPLACED_KEY`, not a
    // dependency here).
    let files = plain(&section(PAGE, "FILES").join("\n"));
    assert!(files.contains("replaced_key"));
    assert!(files.contains("allow_without_snapshot"));
}

#[test]
fn audit_options_of_the_usage_are_the_ones_its_parser_takes() {
    use pezate_cli::audit::parse_args;
    let (_, options) = audit_usage();
    assert!(!options.is_empty());
    for o in &options {
        // Known: refused for a missing value at most, not as unknown.
        let r = parse_args(std::iter::once(o.clone()));
        assert_ne!(r.err(), Some("unknown option"), "{o}");
    }
    assert_eq!(
        parse_args(std::iter::once("--no-such-option".to_string())).err(),
        Some("unknown option")
    );
}

#[test]
fn audit_section_quotes_the_fixed_lines_of_the_code() {
    use pezate_cli::audit;
    let commands = plain(&section(PAGE, "COMMANDS").join(" "));
    assert!(commands.contains(audit::NOTICE), "notice");
    assert!(commands.contains(audit::SCHEMA), "schema");
    for c in [
        audit::Consistency::Ok,
        audit::Consistency::Incomplete,
        audit::Consistency::Broken,
    ] {
        assert!(commands.contains(c.as_str()), "{}", c.as_str());
    }
    // The screen without an anchor, made without reading any file (the
    // owners are not known, so nothing is opened).
    let r = audit::report(
        std::path::Path::new("/nonexistent"),
        Err("exec_user_unknown"),
        audit::ExecutorFacts::unavailable(),
        None,
        None,
    );
    let screen = audit::human(&r);
    let line = "Not anchored outside this host.";
    assert!(screen.contains(line));
    assert!(commands.contains(line));
}

#[test]
fn audit_exit_status_is_listed_with_the_values_of_the_code() {
    use pezate_cli::audit::Consistency;
    let exit = section(PAGE, "EXIT STATUS");
    let at = exit
        .iter()
        .position(|l| *l == ".B pezate audit")
        .expect("a paragraph for pezate audit");
    let page: Vec<String> = tags(&exit[at..])
        .into_iter()
        .take_while(|t| t.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    let mut code: Vec<String> = [
        Consistency::Ok,
        Consistency::Incomplete,
        Consistency::Broken,
    ]
    .iter()
    .map(|c| c.exit_code().to_string())
    .collect();
    // A wrong argument.
    code.push("1".to_string());
    code.sort();
    let mut sorted = page.clone();
    sorted.sort();
    assert_eq!(sorted, code, "EXIT STATUS of pezate audit");
}

#[test]
fn audit_wrong_argument_exits_1_with_its_usage() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_pezate"))
        .args(["audit", "--no-such-option"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains(pezate_cli::audit::USAGE), "{err}");
}

/// The source of the planner's record of the last request. This crate
/// does not depend on `pezated-plan`, so its codes are read from the
/// source text.
const LAST_REQUEST_SRC: &str = include_str!("../../pezated-plan/src/last_request.rs");

/// The value of `pub const name: &str = "...";` in `src`.
fn str_const(src: &str, name: &str) -> String {
    let start = format!("pub const {name}: &str = \"");
    let at = src.find(&start).unwrap_or_else(|| panic!("no {name}")) + start.len();
    let rest = &src[at..];
    rest[..rest.find("\";").unwrap_or_else(|| panic!("end of {name}"))].to_string()
}

/// The `last_request` reasons of the code: every `CALL_*` constant, and
/// the two codes of a record that cannot be used, which `decide` passes
/// on as the reason (`Previous::Unusable(code) => Decision::Call(code)`).
fn code_last_request_reasons() -> BTreeSet<String> {
    assert!(LAST_REQUEST_SRC.contains("Previous::Unusable(code) => Decision::Call(code)"));
    let mut out = BTreeSet::new();
    for line in LAST_REQUEST_SRC.lines() {
        if let Some(rest) = line.strip_prefix("pub const CALL_") {
            let name = format!("CALL_{}", rest.split(':').next().unwrap());
            out.insert(str_const(LAST_REQUEST_SRC, &name));
        }
    }
    assert!(out.len() >= 7, "{out:?}");
    for name in ["AI_LAST_REQUEST_MISSING", "AI_LAST_REQUEST_BAD"] {
        out.insert(str_const(LAST_REQUEST_SRC, name));
    }
    out
}

#[test]
fn the_last_request_reasons_are_the_ones_of_the_code() {
    let lines = section(PAGE, "PLANNER MESSAGES");
    let at = lines
        .iter()
        .position(|l| *l == ".BR last_request ,")
        .expect("the list of last_request reasons");
    let rest = &lines[at..];
    let end = rest
        .iter()
        .position(|l| *l == ".PP")
        .expect("end of the list");
    let page: BTreeSet<String> = tags(&rest[..end]).into_iter().collect();
    assert_eq!(page, code_last_request_reasons());
}

/// The planner's source of its submission's refusal lines. This crate
/// does not depend on `pezated-plan`.
const PLAN_DELIVER_SRC: &str = include_str!("../../pezated-plan/src/deliver.rs");

#[test]
fn the_planners_full_queue_line_and_exit_status_are_listed() {
    let code = str_const(PLAN_DELIVER_SRC, "TOO_MANY_PENDING");
    assert_eq!(code, "too_many_pending");
    let line = str_const(PLAN_DELIVER_SRC, "TOO_MANY_PENDING_LINE");
    assert!(line.contains(&format!("({code})")), "{line}");
    let lines = section(PAGE, "PLANNER MESSAGES");
    assert!(lines.contains(&line.as_str()), "{line}");
    let text = plain(&lines.join(" "));
    assert!(text.contains("and exits 0, so .B pezated-plan.service is not marked failed"));
    // The executor's own list of refusals names the same code.
    let exit = plain(&section(PAGE, "EXIT STATUS").join("\n"));
    assert!(exit.contains(&code), "{code}");
}

/// The executor's source that logs `state_upgraded`, and its event
/// names. This crate does not depend on `pezated-exec`.
const EXEC_SERVER_SRC: &str = include_str!("../../pezated-exec/src/server.rs");
const EXEC_EVENT_KIND_SRC: &str = include_str!("../../pezated-exec/src/event_kind.rs");

#[test]
fn the_state_upgraded_event_and_its_fields_are_listed() {
    let event = str_const(EXEC_EVENT_KIND_SRC, "STATE_UPGRADED");
    assert!(EXEC_SERVER_SRC.contains("crate::event_kind::STATE_UPGRADED"));
    let files = plain(&section(PAGE, "FILES").join(" "));
    assert!(files.contains(&event), "{event}");
    assert!(files.contains(pezate_exec::PLAN_WORDS_RENAMED));
    for field in [
        "from",
        "reset",
        "reset_count",
        "set_aside_reason",
        "set_aside",
        "set_aside_count",
        "set_aside_invalidated_count",
        "hand_offs_dropped_count",
    ] {
        assert!(
            EXEC_SERVER_SRC.contains(&format!("\"{field}\":")),
            "{field} is not logged"
        );
        assert!(files.contains(field), "{field}");
    }
}

/// The executor's thinning of refusal lines: how many other codes one
/// line carries (`MAX_CARRIED` there).
const EXEC_THIN_SRC: &str = include_str!("../../pezated-exec/src/thin.rs");

#[test]
fn the_codes_carried_in_one_refusal_line_are_the_bound_of_the_code() {
    let start = "pub const MAX_CARRIED: usize = ";
    let at = EXEC_THIN_SRC.find(start).expect("MAX_CARRIED") + start.len();
    let rest = &EXEC_THIN_SRC[at..];
    let max: usize = rest[..rest.find(';').expect("end of MAX_CARRIED")]
        .parse()
        .expect("a number");
    assert!(EXEC_SERVER_SRC.contains("\"suppressed_untracked_by_code\""));
    let words = plain(PAGE).split_whitespace().collect::<Vec<_>>().join(" ");
    // Once for `request_refused`, once for `check`.
    assert_eq!(
        words
            .matches(&format!("at most {max} codes in one line"))
            .count(),
        2,
        "{max}"
    );
    assert_eq!(words.matches("suppressed_untracked_by_code").count(), 2);
}

// --- page helpers (the same in both crates' tests/man.rs) ---

/// Every byte printable ASCII or a newline: no tab, no other control
/// character, nothing outside ASCII (so no invisible character either).
fn assert_ascii(page: &str) {
    for (n, line) in page.split('\n').enumerate() {
        for b in line.bytes() {
            assert!((0x20..0x7f).contains(&b), "line {}: byte {b:#04x}", n + 1);
        }
    }
    assert!(page.ends_with('\n'));
}

/// The arguments of a request line, with roff's double quotes.
fn roff_args(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut started) = (false, false);
    for c in rest.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            ' ' if !quoted => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            _ => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

/// `.TH`: the name and section match the file name, and the date is a
/// literal `YYYY-MM-DD`, not a string or register filled at build time.
fn assert_th(page: &str, file: &str) {
    let th: Vec<&str> = page.lines().filter(|l| l.starts_with(".TH ")).collect();
    assert_eq!(th.len(), 1, "one .TH");
    let args = roff_args(&th[0][4..]);
    let (stem, section) = file.rsplit_once('.').unwrap();
    assert!(args[0].eq_ignore_ascii_case(stem), "{args:?}");
    assert_eq!(args[1], section);
    let date = args[2].as_bytes();
    assert_eq!(date.len(), 10, "{}", args[2]);
    for (i, b) in date.iter().enumerate() {
        if i == 4 || i == 7 {
            assert_eq!(*b, b'-', "{}", args[2]);
        } else {
            assert!(b.is_ascii_digit(), "{}", args[2]);
        }
    }
}

/// The `status` line of a unit whose check passed without its process
/// list is quoted with the CLI's label and the IPC's word, and the JSON
/// key is named.
#[test]
fn processes_not_read_line_is_the_codes_label_and_word() {
    let commands = plain(&section(PAGE, "COMMANDS").join("\n"));
    let line = format!(
        "{} ({}): unit ...",
        pezate_render::heading::PROCESSES_NOT_READ,
        pezate_ipc::processes_read::NOT_LOADED
    );
    assert!(commands.contains(&line), "{line}");
    for w in pezate_ipc::processes_read::ALL {
        assert!(commands.contains(&format!("\n.RB ( {w} ),")), "{w}");
    }
    assert!(commands.contains("\n.B processes_read\n"));
}

/// The lines `status` prints for what a failed rollback switch may have
/// left are on the page with their two sentences word for word, and the
/// JSON keys and the closed words are named.
#[test]
fn the_left_behind_lines_and_sentences_are_listed() {
    use pezate_render::heading as h;
    let commands = plain(&section(PAGE, "COMMANDS").join("\n"));
    let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let page = words(&commands);
    for text in [h::LEFT_BEHIND_HINT, h::LEFT_BEHIND_UNREAD_HINT] {
        assert!(page.contains(&words(text)), "{text}");
    }
    assert!(page.contains(&format!("\"{}: \" numbers", h::LEFT_BEHIND)));
    assert!(page.contains(&format!("{} (too_many)", h::LEFT_BEHIND_MORE)));
    for w in ["list_failed", "timeout"] {
        assert!(
            page.contains(&format!("{} ({w})", h::LEFT_BEHIND_UNKNOWN)),
            "{w}"
        );
    }
    for w in pezate_ipc::LEFT_BEHIND_REASONS {
        assert!(page.contains(w), "{w}");
    }
    for key in ["left_behind", "left_behind_unread"] {
        assert!(commands.contains(&format!("\n.B {key}\n")), "{key}");
    }
}

/// roff's escapes taken out: `\-` is `-`, font changes are dropped.
fn plain(s: &str) -> String {
    s.replace("\\-", "-")
        .replace("\\fB", "")
        .replace("\\fI", "")
        .replace("\\fR", "")
        .replace("\\fP", "")
}

/// `lines` with each font request (`.B`, `.I` and the alternating
/// `.BI`, `.BR`, `.IB`, `.IR`, `.RB`, `.RI`) replaced by the text it
/// prints: `.B` and `.I` put a space between their arguments, the
/// alternating ones none (groff_man(7)). Other lines are kept.
fn rendered(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .map(|l| match l.split_once(' ') {
            Some((".B" | ".I", rest)) => roff_args(rest).join(" "),
            Some((".BI" | ".BR" | ".IB" | ".IR" | ".RB" | ".RI", rest)) => roff_args(rest).concat(),
            _ => (*l).to_string(),
        })
        .collect()
}

/// The lines of the section `.SH name`.
fn section<'a>(page: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in page.lines() {
        if let Some(h) = line.strip_prefix(".SH ") {
            inside = roff_args(h).join(" ") == name;
        } else if inside {
            out.push(line);
        }
    }
    assert!(!out.is_empty(), "no section {name}");
    out
}

/// The first word of each `.TP` tag in `lines`.
fn tags(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for w in lines.windows(2) {
        if w[0] == ".TP" {
            let tag = w[1];
            let rest = match tag.split_once(' ') {
                Some((m, r)) if m.starts_with('.') => r,
                _ => tag,
            };
            let first = roff_args(rest).into_iter().next().unwrap_or_default();
            let word = plain(&first);
            out.push(word.split_whitespace().next().unwrap_or("").to_string());
        }
    }
    out
}

/// Every `--option` in `lines`, after the escapes are taken out.
fn long_options(lines: &[&str]) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for line in lines.iter().filter(|l| !l.starts_with(".\\\"")) {
        let text = plain(line);
        let b = text.as_bytes();
        let mut i = 0;
        while let Some(at) = text[i..].find("--") {
            let start = i + at;
            let mut end = start + 2;
            while end < b.len() && (b[end].is_ascii_lowercase() || b[end] == b'-') {
                end += 1;
            }
            let before_ok = start == 0 || !b[start - 1].is_ascii_alphanumeric();
            if before_ok && end > start + 2 {
                out.insert(text[start..end].trim_end_matches('-').to_string());
            }
            i = end.max(start + 2);
        }
    }
    out
}

/// The sections every page has.
fn assert_sections(page: &str, wanted: &[&str]) {
    for s in wanted {
        let _ = section(page, s);
    }
}

/// Everything but the comment lines and the NOTES section (which may
/// name what is not implemented yet).
fn body_without_notes(page: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut notes = false;
    for line in page.lines() {
        if let Some(h) = line.strip_prefix(".SH ") {
            notes = h == "NOTES";
        }
        if !notes && !line.starts_with(".\\\"") {
            out.push(line);
        }
    }
    out
}

/// The expiry of a procedure is documented where `status <plan_id>`,
/// its JSON and `pezate list` show it.
#[test]
fn the_plan_expiry_is_documented() {
    let commands = plain(&rendered(&section(PAGE, "COMMANDS")).join("\n"));
    for w in ["Expires at: time", "expires_at", "EXPIRES"] {
        assert!(commands.contains(w), "{w}");
    }
    // The header as the page writes it, two escaped spaces apart.
    let header = pezate_cli::list::HEADER.join("\\ \\ ");
    assert!(PAGE.contains(&format!(".BR {header} ,")), "{header}");
    // The column shows the time only while it still matters.
    let read = commands.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        read.contains(
            "EXPIRES is shown only for plans that can still be approved or applied; \
             --json always has the value."
        ),
        "{read}"
    );
    assert!(!read.contains("expires_at), in every state"), "{read}");
}

/// The lines of the timers' next starts are documented as printed,
/// with their JSON keys, the timers and the property read.
#[test]
fn the_next_start_lines_are_documented() {
    use pezate_cli::status::units;
    let commands = plain(&rendered(&section(PAGE, "COMMANDS")).join("\n"));
    for t in [units::NEXT_FETCH, units::NEXT_SCAN] {
        let t = t.replace("{time}", "time");
        assert!(commands.contains(&t), "{t}");
    }
    for w in [
        "next_fetch",
        "next_scan",
        units::FETCH_TIMER,
        units::SCAN_TIMER,
        "NextElapseUSecRealtime",
        units::BUSCTL,
    ] {
        assert!(commands.contains(w), "{w}");
    }
}

/// The restore method and the count of CVE ids that `status` takes from
/// the executor's answer are documented as printed, with their JSON keys
/// and every word of the method.
#[test]
fn the_restore_method_and_the_cve_count_are_documented() {
    let commands = plain(&rendered(&section(PAGE, "COMMANDS")).join("\n"));
    let read = commands.split_whitespace().collect::<Vec<_>>().join(" ");
    for w in [
        "Restore method: word, one of snapper, none or diff-backup:",
        "the same word is restore_backend, or null when there is no such line.",
        "never reads it from the configuration file",
        "each plan also has cves_claimed:",
        "CVEs the plan says it fixes: n after the Expires at: line",
        "null from an older executor",
    ] {
        assert!(read.contains(w), "{w}\n{read}");
    }
    let listed = read
        .split("Restore method: word, one of ")
        .nth(1)
        .and_then(|t| t.split(':').next())
        .unwrap_or_default();
    let words: Vec<&str> = listed
        .split([' ', ','])
        .filter(|w| !w.is_empty() && *w != "or")
        .collect();
    assert_eq!(words, pezate_ipc::RESTORE_BACKENDS);
}
