// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! packaging/install_pezate.sh, the script that adds pezate's signed apt
//! repository and installs the package: its form (functions only, one
//! call on the last line), its downloads, its one sudo call, the files it
//! writes, and, with fake commands on PATH, where it stops. Nothing here
//! runs sudo, apt-get or the network, or touches /etc.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const GET: &str = include_str!("../../../packaging/install_pezate.sh");
const INSTALL_MD: &str = include_str!("../../../INSTALL.md");

const FPR: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
const OTHER_FPR: &str = "89ABCDEF0123456789ABCDEF0123456789ABCDEF";
const REPO: &str = "https://repo.example.invalid/packages";
const KEY_URL: &str = "https://repo.example.invalid/packages/pezate.gpg";
/// The published targets the release workflow fills in for now
/// (PEZATE_PUBLISHED_TARGETS in release.yml).
const PUBLISHED: &str = "ubuntu24.04";
const ALL_TARGETS: &str = "deb12 deb13 ubuntu24.04 ubuntu26.04";

const KEYRING: &str = "/etc/apt/keyrings/pezate.gpg";
const SOURCES: &str = "/etc/apt/sources.list.d/pezate.sources";
const PREFS: &str = "/etc/apt/preferences.d/pezate";

/// The second and third lines of the next steps, after
/// `pezate <version> is installed.`
const NEXT_RUN: &str = "Next: run pezate in a terminal as your normal user. It sets pezate up \
                        and tells you if anything is left for you to do.";
const NEXT_DETAILS: &str = "Details (configure by hand, upgrades, removal): pezate help";

/// [`NEXT_RUN`] as the script prints it: wrapped at 72 columns.
const NEXT_RUN_SHOWN: &str =
    "Next: run pezate in a terminal as your normal user. It sets pezate up\n\
                              and tells you if anything is left for you to do.";

/// Non-empty lines that are not comments, trimmed.
fn sh_code(src: &str) -> Vec<&str> {
    src.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// A line with the text between double quotes removed (what is only
/// printed), for finding commands.
fn unquoted(line: &str) -> String {
    let mut out = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for c in line.chars() {
        if escaped {
            escaped = false;
            if !in_quote {
                out.push(c);
            }
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => in_quote = !in_quote,
            _ if !in_quote => out.push(c),
            _ => {}
        }
    }
    out
}

/// The script as the release workflow fills it in.
fn filled() -> String {
    GET.replace("@PEZATE_VERSION@", "0.5.0")
        .replace("@PEZATE_KEY_FINGERPRINT@", FPR)
        .replace("@PEZATE_REPO_URL@", REPO)
        .replace("@PEZATE_KEY_URL@", KEY_URL)
        .replace("@PEZATE_PUBLISHED_TARGETS@", PUBLISHED)
}

/// The text of the root script (between `root_sh='` and the closing
/// quote).
fn root_sh() -> &'static str {
    let start = GET.find("root_sh='").expect("root_sh") + "root_sh='".len();
    let len = GET[start..].find('\'').expect("end of root_sh");
    &GET[start..start + len]
}

/// The body of function `name`: the lines after `name() {` up to the
/// first `}` in column 0.
fn function(name: &str) -> Vec<&'static str> {
    let head = format!("{name}() {{");
    let mut lines = GET.lines().skip_while(|l| *l != head);
    assert_eq!(lines.next(), Some(head.as_str()), "{name}");
    lines
        .take_while(|l| *l != "}")
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The whole script is functions; the last line is the only call, so a
/// download that stops part way runs nothing.
#[test]
fn install_pezate_is_functions_and_one_call_on_the_last_line() {
    let lines: Vec<&str> = GET.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.first(), Some(&"#!/bin/sh"));
    assert_eq!(lines.last(), Some(&r#"main "$@""#));
    assert!(GET.ends_with("main \"$@\"\n"));
    assert_eq!(GET.lines().filter(|l| *l == r#"main "$@""#).count(), 1);
    // In column 0 only comments, function heads, closing braces and the
    // last line. Everything else is indented inside a function.
    for l in &lines[..lines.len() - 1] {
        let head = l
            .split_once("() {")
            .is_some_and(|(n, _)| n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        assert!(
            l.starts_with(' ') || l.starts_with('#') || *l == "}" || head,
            "top-level line: {l}"
        );
    }
    // set -eu, then the steps in this order.
    assert_eq!(
        function("main"),
        [
            "set -eu",
            "umask 022",
            "release_values",
            "fixed_paths",
            "check_release_values",
            "refuse_root",
            r#"parse_args "$@""#,
            "check_system",
            "make_work_dir",
            "download_key",
            "check_key",
            "stage_files",
            "confirm",
            "guard_staged",
            "run_as_root",
            "next_steps",
        ]
    );
    // No pipefail (dash refuses it) and no shell tricks.
    for l in sh_code(GET) {
        let u = unquoted(l);
        assert!(!u.contains("pipefail"), "{l}");
        for w in u.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
            for bad in ["eval", "exec", "source", "wget"] {
                assert_ne!(w, bad, "{l}");
            }
        }
    }
}

/// The script parses as POSIX sh (dash, the /bin/sh of Ubuntu), and
/// with bash, which the install line pipes it to.
#[test]
fn install_pezate_parses_with_dash_sh_and_bash() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/install_pezate.sh");
    for shell in ["dash", "sh", "bash"] {
        let Ok(out) = Command::new(shell).arg("-n").arg(&path).output() else {
            continue;
        };
        assert!(
            out.status.success(),
            "{shell} -n: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(GET.is_ascii());
}

/// The four release values are placeholders, and a copy with any of
/// them unfilled refuses to run. No real fingerprint or URL is in the
/// template.
#[test]
fn install_pezate_refuses_unfilled_release_values() {
    assert_eq!(
        function("release_values"),
        [
            "version='@PEZATE_VERSION@'",
            "key_fpr='@PEZATE_KEY_FINGERPRINT@'",
            "repo_url='@PEZATE_REPO_URL@'",
            "key_url='@PEZATE_KEY_URL@'",
            "published='@PEZATE_PUBLISHED_TARGETS@'",
        ]
    );
    // Each placeholder appears exactly once, so filling it in changes
    // nothing else.
    for p in [
        "@PEZATE_VERSION@",
        "@PEZATE_KEY_FINGERPRINT@",
        "@PEZATE_REPO_URL@",
        "@PEZATE_KEY_URL@",
        "@PEZATE_PUBLISHED_TARGETS@",
    ] {
        assert_eq!(GET.matches(p).count(), 1, "{p}");
    }
    let check = function("check_release_values");
    assert!(check
        .contains(&r#"for v in "$version" "$key_fpr" "$repo_url" "$key_url" "$published"; do"#));
    assert!(check.iter().any(|l| l.starts_with("*@*) die \"")));
    assert!(check.contains(&r#"[ ${#key_fpr} -eq 40 ] || die "the key fingerprint in this script is not 40 hex digits: $key_fpr""#));
    assert!(!GET.contains("https://pezate.github.io"));
}

/// Every download is HTTPS only (also after a redirect), TLS 1.2 or
/// later, and fails on an HTTP error; the key is the only download.
#[test]
fn install_pezate_downloads_only_the_key_over_https() {
    let curls: Vec<&str> = sh_code(GET)
        .into_iter()
        .filter(|l| unquoted(l).split_whitespace().any(|w| w == "curl"))
        .collect();
    let calls: Vec<&&str> = curls.iter().filter(|l| l.starts_with("curl ")).collect();
    assert_eq!(calls.len(), 1, "{curls:?}");
    for l in &calls {
        assert!(l.contains("--proto '=https' --tlsv1.2 -fsSL"), "{l}");
        assert!(l.contains(r#"-o "$work/key.download" "$key_url""#), "{l}");
    }
    // The other mention is the check that curl is there.
    assert_eq!(curls.len(), 2, "{curls:?}");
    assert!(curls.contains(&"for t in curl gpg sudo cmp tr; do"));
    // The usage text shows the same flags.
    for l in GET
        .lines()
        .filter(|l| l.starts_with('#') && l.contains("curl --"))
    {
        assert!(l.contains("--proto '=https' --tlsv1.2 -fsSL"), "{l}");
    }
}

/// apt trusts the repository through its own keyring file only: no
/// trusted=yes, no apt-key, no trusted.gpg.d, and the source names the
/// keyring the root script places.
#[test]
fn install_pezate_uses_signed_by_and_never_global_trust() {
    for bad in [
        "trusted=yes",
        "Trusted: yes",
        "apt-key",
        "trusted.gpg.d",
        "allow-insecure",
        "allow-unauthenticated",
        "AllowInsecure",
    ] {
        assert!(!GET.contains(bad), "{bad}");
    }
    assert_eq!(
        function("fixed_paths"),
        [
            &format!("keyring={KEYRING}"),
            &format!("sources={SOURCES}"),
            &format!("prefs={PREFS}"),
        ]
    );
    let src = function("write_sources");
    for want in [
        r#"say "Types: deb""#,
        r#"say "URIs: $repo_url""#,
        r#"say "Suites: $suite""#,
        r#"say "Components: main""#,
        r#"say "Architectures: amd64""#,
        r#"say "Signed-By: $keyring""#,
    ] {
        assert!(src.contains(&want), "{want}");
    }
    // The root script writes the same three paths, 0644 root:root.
    let root = root_sh();
    for p in [KEYRING, SOURCES, PREFS] {
        assert_eq!(
            root.lines()
                .filter(|l| l.trim_start().starts_with("place ") && l.ends_with(p))
                .count(),
            1,
            "{p}"
        );
    }
    assert!(root.contains(r#"/usr/bin/install -m 0644 -o root -g root "$1" "$2""#));
}

/// The pin: from the repository's host only the package pezate; every
/// other package from it gets -1.
#[test]
fn install_pezate_pins_every_other_package_to_minus_one() {
    let prefs = function("write_prefs");
    let records: Vec<&str> = prefs
        .into_iter()
        .filter(|l| l.starts_with("say \"P"))
        .collect();
    assert_eq!(
        records,
        [
            r#"say "Package: pezate""#,
            r#"say "Pin: origin \"$repo_host\"""#,
            r#"say "Pin-Priority: 500""#,
            r#"say "Package: *""#,
            r#"say "Pin: origin \"$repo_host\"""#,
            r#"say "Pin-Priority: -1""#,
        ]
    );
}

/// Root exactly once: one sudo, of /bin/sh -c with the fixed root
/// script, no -E and no environment; and never as root itself.
#[test]
fn install_pezate_uses_sudo_once_and_refuses_root() {
    let sudo: Vec<&str> = sh_code(GET)
        .into_iter()
        .filter(|l| {
            let u = unquoted(l);
            let u = u.trim_start_matches("if ").trim_start_matches("! ");
            u.starts_with("sudo ")
                || [
                    "$(sudo",
                    "`sudo",
                    "| sudo",
                    "; sudo",
                    "&& sudo",
                    "|| sudo",
                    "then sudo",
                ]
                .iter()
                .any(|p| u.contains(p))
        })
        .collect();
    assert_eq!(
        sudo,
        [
            r#"sudo /bin/sh -c "$root_sh" install-pezate-root "$work/pezate.gpg" "$work/pezate.sources" "$work/pezate.prefs" "$key_fpr" "$repo_url" "$assume_yes" "$suite" <"$in" || rc=$?"#
        ]
    );
    for bad in [
        "sudo -",
        "--preserve-env",
        "sudo env",
        "sudo sh",
        "sudo bash",
        "| sh",
        "| bash",
    ] {
        assert!(
            !sh_code(GET).iter().any(|l| unquoted(l).contains(bad)),
            "{bad}"
        );
    }
    assert_eq!(
        function("refuse_root"),
        [
            r#"if [ "$(id -u)" -eq 0 ]; then"#,
            r#"die "do not run this as root or with sudo (no '| sudo sh'). Run it as your normal user; it asks for sudo once.""#,
            "fi",
        ]
    );
    // Inside the root script every program has an absolute path.
    // The first word of each command, after a separator or keyword.
    for l in root_sh().lines().map(str::trim) {
        let mut cmds = vec![l];
        for sep in [";", "&&", "||", "{"] {
            cmds = cmds.iter().flat_map(|c| c.split(sep)).collect();
        }
        for c in cmds {
            let mut words = c.split_whitespace().peekable();
            while words
                .peek()
                .is_some_and(|w| ["if", "!", "then", "else", "do"].contains(w))
            {
                words.next();
            }
            if let Some(w) = words.next() {
                assert!(
                    ![
                        "apt-get", "install", "rm", "cmp", "sh", "cp", "gpg", "mktemp", "mkdir",
                        "tr"
                    ]
                    .contains(&w),
                    "{w} without a path: {l}"
                );
            }
        }
    }
    assert!(root_sh().contains("/usr/bin/apt-get install -y pezate || exit 5"));
}

/// apt-get update must succeed with --error-on=any and the repository's
/// release file must be there; otherwise the files placed are removed
/// and apt-get install does not run. The script never configures or
/// starts anything itself.
#[test]
fn install_pezate_installs_only_after_a_clean_update() {
    let root = root_sh();
    let update = root
        .find("/usr/bin/apt-get update --error-on=any &&")
        .expect("update");
    let undo = root[update..].find("undo\n").expect("undo") + update;
    let install = root.find("/usr/bin/apt-get install").expect("install");
    assert!(update < undo && undo < install);
    assert!(root.contains(r#"{ [ -f "${lists}_InRelease" ] || [ -f "${lists}_Release" ]; }; then"#));
    assert!(root.contains(r#"for f in $added; do /usr/bin/rm -f "$f"; done"#));
    assert!(root.contains(r#"added="$added $2""#));
    assert_eq!(root.matches("/usr/bin/apt-get ").count(), 3);
    for l in sh_code(GET) {
        let u = unquoted(l);
        for bad in ["systemctl", "pezate-config-apply", "usermod", "service "] {
            assert!(!u.contains(bad), "{l}");
        }
    }
}

/// The root script checks the staged files again in a directory of its
/// own, since another process of the same user could replace them
/// between guard_staged and sudo: the fingerprint is an argument of a
/// checked form, the key is read again with gpg --show-keys by the
/// rules of key_fingerprint, the source and the pin are written again
/// by root and compared byte for byte, and only the copies are placed.
#[test]
fn install_pezate_root_checks_the_staged_files_again() {
    let root = root_sh();
    let lines: Vec<&str> = root.lines().map(str::trim).collect();
    for want in [
        "fpr=$4",
        "url=$5",
        "yes=$6",
        r#"case "$fpr" in "" | *[!0-9A-F]*) exit 2 ;; esac"#,
        "[ ${#fpr} -eq 40 ] || exit 2",
        r#"case "$url" in https://?*) ;; *) exit 2 ;; esac"#,
        r#"case "${url#https://}" in *[!0-9A-Za-z./_-]* | */ | /*) exit 2 ;; esac"#,
        r#"case "$yes" in yes | no) ;; *) exit 2 ;; esac"#,
        "rtmp=$(/usr/bin/mktemp -d /run/install-pezate-root.XXXXXXXXXX)",
        r#"finish() { /usr/bin/rm -rf "$rtmp"; }"#,
        "trap finish EXIT",
        r#"/usr/bin/cp "$1" "$rtmp/pezate.gpg""#,
        r#"/usr/bin/cp "$2" "$rtmp/staged.sources""#,
        r#"/usr/bin/cp "$3" "$rtmp/staged.prefs""#,
        r#"/usr/bin/mkdir -m 0700 "$rtmp/gnupg""#,
        r#"/usr/bin/gpg --batch --no-autostart --homedir "$rtmp/gnupg" --show-keys --with-colons "$rtmp/pezate.gpg" >"$rtmp/colons" 2>/dev/null || changed "the repository key""#,
        "sub | sec | ssb | crt | crs) changed \"the repository key\" ;;",
        r#"[ "$n" -eq 1 ] || changed "the repository key""#,
        r#"case "$validity" in - | o | q | "") ;; *) changed "the repository key" ;; esac"#,
        r#"[ "$got" = "$fpr" ] || changed "the repository key""#,
        r#"/usr/bin/cmp -s "$rtmp/staged.sources" "$rtmp/pezate.sources" || changed "the apt source""#,
        r#"/usr/bin/cmp -s "$rtmp/staged.prefs" "$rtmp/pezate.prefs" || changed "the pin""#,
        "exit 3",
    ] {
        assert!(lines.contains(&want), "{want}");
    }
    // The checks come before anything is placed, and only root's own
    // copies are placed.
    let gpg = root.find("/usr/bin/gpg ").unwrap();
    let cmp = root
        .find(r#"/usr/bin/cmp -s "$rtmp/staged.prefs""#)
        .unwrap();
    let first_install = root.find("/usr/bin/install ").unwrap();
    let first_place = root.find("\n    place ").unwrap();
    assert!(gpg < cmp && cmp < first_install && cmp < first_place);
    let places: Vec<&&str> = lines.iter().filter(|l| l.starts_with("place ")).collect();
    assert_eq!(places.len(), 3);
    for l in places {
        assert!(l.starts_with(r#"place "$rtmp/pezate."#), "{l}");
    }
    // The staged paths ($1-$3 of the root script) are read only by the
    // copy and the file check before it.
    let mut uses = 0;
    for l in lines.iter().take_while(|l| !l.starts_with("place()")) {
        for a in [r#""$1""#, r#""$2""#, r#""$3""#] {
            uses += l.matches(a).count();
        }
    }
    assert_eq!(uses, 6);
}

/// The question is asked on /dev/tty (under curl | bash standard input is
/// the script); -y skips it; without a terminal and without -y it stops.
#[test]
fn install_pezate_asks_on_the_terminal_unless_yes() {
    assert!(function("parse_args").contains(&"-y | --yes) assume_yes=yes ;;"));
    let ask = function("confirm");
    // A read that fails stops; it is never turned into an empty answer.
    assert!(ask.contains(
        &r#"IFS= read -r answer </dev/tty || die "stopped (no answer was read); nothing was changed""#
    ));
    assert!(!ask.iter().any(|l| l.contains("|| answer=")));
    assert!(ask.contains(&"printf 'Continue? [Y/n] ' >/dev/tty"));
    assert!(ask.contains(&"'' | y | Y | yes | YES | Yes) ;;"));
    assert!(ask.contains(&r#"*) die "stopped; nothing was changed" ;;"#));
    // The question is asked once (no loop), after the plan is shown.
    assert_eq!(ask.iter().filter(|l| l.contains("read ")).count(), 1);
    assert!(!ask
        .iter()
        .any(|l| l.starts_with("while ") || l.starts_with("until ")));
    let plan = ask
        .iter()
        .position(|l| l.contains("will run, once, as root (sudo):"))
        .unwrap();
    let question = ask
        .iter()
        .position(|l| l.starts_with("printf 'Continue?"))
        .unwrap();
    assert!(plan < question);
    // The terminal is the only place an answer is read from.
    assert_eq!(GET.matches("read -r answer").count(), 1);
    assert!(ask
        .iter()
        .any(|l| l.starts_with("have_tty || die \"no terminal (/dev/tty)")));
    assert!(!GET.contains("read -r answer\n"));
    assert_eq!(function("have_tty"), ["(: </dev/tty) 2>/dev/null"]);
}

/// The private directory: mktemp -d, 0700, removed on exit.
#[test]
fn install_pezate_works_in_a_private_directory() {
    let work = function("make_work_dir");
    assert!(work.contains(&r#"work=$(mktemp -d "$tmp_parent/install-pezate.XXXXXXXXXX")"#));
    assert!(work.contains(&"trap cleanup EXIT"));
    assert!(work.contains(&r#"chmod 0700 "$work""#));
    assert_eq!(function("cleanup"), [r#"rm -rf "$work""#]);
    // gpg never sees the user's keyring.
    for l in sh_code(GET).into_iter().filter(|l| l.starts_with("gpg ")) {
        assert!(
            l.starts_with(r#"gpg --homedir "$gnupg_home" --batch --no-autostart "#),
            "{l}"
        );
    }
}

// Behaviour, with fake commands on PATH.

struct Fake {
    dir: PathBuf,
}

impl Fake {
    fn new(name: &str) -> Fake {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("pezate-get-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["bin", "home", "tmp", "got"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::set_permissions(dir.join("tmp"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let fake = Fake { dir };
        let log = fake.dir.join("log");
        let got = fake.dir.join("got");
        // curl writes FAKE_KEY into the file after -o.
        fake.tool(
            "curl",
            &format!(
                "echo curl >> '{}'\n\
                 while [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n\
                 cp \"$FAKE_KEY\" \"$out\"",
                log.display()
            ),
        );
        // gpg --show-keys prints the file, which holds colon records.
        fake.tool(
            "gpg",
            "for a; do last=$a; done\n\
             case \" $* \" in *' --show-keys '*) cat \"$last\" ;; *) exit 2 ;; esac",
        );
        // sudo records its arguments and the staged files. Then, as
        // another process of the same user could, it may replace the
        // content of a staged file (FAKE_SWAP_KEY, FAKE_SWAP_SOURCES),
        // and with FAKE_ROOT it runs the root script (of a script
        // rewritten by `hermetic`), else nothing.
        fake.tool(
            "sudo",
            &format!(
                "echo sudo >> '{log}'\n\
                 printf '%s\\0' \"$@\" > '{got}/args'\n\
                 cp \"$5\" '{got}/pezate.gpg'; cp \"$6\" '{got}/pezate.sources'; cp \"$7\" '{got}/pezate.prefs'\n\
                 [ -z \"${{FAKE_SWAP_KEY:-}}\" ] || cp \"$FAKE_SWAP_KEY\" \"$5\"\n\
                 [ -z \"${{FAKE_SWAP_SOURCES:-}}\" ] || cp \"$FAKE_SWAP_SOURCES\" \"$6\"\n\
                 if [ -n \"${{FAKE_ROOT:-}}\" ]; then shift 2; sh -c \"$@\"; exit $?; fi\n\
                 exit \"${{FAKE_SUDO_EXIT:-0}}\"",
                log = log.display(),
                got = got.display()
            ),
        );
        // apt-get update succeeds and leaves the InRelease file named
        // in FAKE_LISTS when that is set; install succeeds then too.
        fake.tool(
            "apt-get",
            &format!(
                "echo \"apt-get $1\" >> '{}'\n\
                 [ -n \"${{FAKE_LISTS:-}}\" ] || exit 1\n\
                 [ \"$1\" != update ] || : > \"$FAKE_LISTS\"",
                log.display()
            ),
        );
        fake.tool(
            "dpkg",
            "[ \"$1\" = --print-architecture ] && echo amd64 && exit 0; exit 1",
        );
        fake.tool("dpkg-query", "exit 1");
        fake
    }

    fn tool(&self, name: &str, body: &str) {
        let p = self.dir.join("bin").join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn key(&self, colons: &str) -> PathBuf {
        let p = self.dir.join("key");
        std::fs::write(&p, colons).unwrap();
        p
    }

    /// Runs `script` as `sh -s -- <args>` with the script on standard
    /// input, as under curl | sh, in a new session (setsid) so that it
    /// has no terminal.
    fn run(&self, script: &str, args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String) {
        self.run_with("sh", script, args, env)
    }

    /// The same as `run`, with `shell` (sh or bash) reading the script.
    fn run_with(
        &self,
        shell: &str,
        script: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> (Option<i32>, String) {
        use std::io::Write;
        let mut cmd = Command::new("setsid");
        cmd.args([shell, "-s", "--"])
            .args(args)
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.dir.join("bin").display()),
            )
            .env("HOME", self.dir.join("home"))
            .env("TMPDIR", self.dir.join("tmp"))
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        // The private directory is always removed.
        assert_eq!(
            std::fs::read_dir(self.dir.join("tmp")).unwrap().count(),
            0,
            "private directory left"
        );
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }

    /// The filled script with every root path moved under this
    /// directory, and install without -o/-g, so that its root script
    /// can run here as the user: /etc/apt, /var/lib/apt/lists, the
    /// root's temporary directory under /run, and gpg and apt-get
    /// (the fakes).
    fn hermetic(&self) -> String {
        let t = self.dir.display().to_string();
        for d in [
            "etc/apt/sources.list.d",
            "etc/apt/preferences.d",
            "lists",
            "roottmp",
        ] {
            std::fs::create_dir_all(self.dir.join(d)).unwrap();
        }
        let mut s = filled();
        for (from, to) in [
            ("/etc/apt/", format!("{t}/etc/apt/")),
            ("/var/lib/apt/lists/", format!("{t}/lists/")),
            (
                "/run/install-pezate-root.",
                format!("{t}/roottmp/install-pezate-root."),
            ),
            ("/usr/bin/gpg ", format!("{t}/bin/gpg ")),
            ("/usr/bin/apt-get ", format!("{t}/bin/apt-get ")),
            (" -o root -g root", String::new()),
        ] {
            assert!(root_sh().contains(from), "{from}");
            s = s.replace(from, &to);
        }
        // Every root path of the root script is one of those moved.
        let orig = root_sh();
        for (all, moved) in [
            ("/etc/", "/etc/apt/"),
            ("/run/", "/run/install-pezate-root."),
            ("/var/", "/var/lib/apt/lists/"),
            (" -o ", " -o root -g root"),
        ] {
            assert_eq!(
                orig.matches(all).count(),
                orig.matches(moved).count(),
                "{all}"
            );
        }
        for bad in ["/usr/bin/gpg", "/usr/bin/apt-get", " -o root"] {
            assert!(!s.contains(bad), "{bad}");
        }
        s
    }

    /// The regular files under the hermetic /etc/apt.
    fn placed(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut dirs = vec![self.dir.join("etc/apt")];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else {
                    out.push(p);
                }
            }
        }
        out.sort();
        out
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    /// Runs the script's functions: the body without the last line is
    /// sourced (it only defines functions), then `call` runs.
    fn call(&self, call: &str, env: &[(&str, &str)]) -> (Option<i32>, String) {
        self.call_body(&filled(), call, env)
    }

    /// The same as `call`, with `script` in place of the filled script.
    fn call_body(&self, script: &str, call: &str, env: &[(&str, &str)]) -> (Option<i32>, String) {
        let body = script.replace("\nmain \"$@\"\n", "\n");
        let body_path = self.dir.join("body.sh");
        std::fs::write(&body_path, body).unwrap();
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(format!(
                "set -eu; . '{}'; release_values; fixed_paths; check_release_values; {call}",
                body_path.display()
            ))
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.dir.join("bin").display()),
            )
            .env("LC_ALL", "C")
            .env("T", &self.dir)
            .stdin(Stdio::null());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// True when a whole run can get past the system checks here: Ubuntu
/// 24.04 with systemd, not root, setsid present, and none of the three
/// files exists on this host (the run would compare against them).
fn whole_run_possible() -> bool {
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let uid = Command::new("id").arg("-u").output();
    os.lines().any(|l| l == "ID=ubuntu")
        && os.lines().any(|l| l == r#"VERSION_ID="24.04""#)
        && Path::new("/run/systemd/system").is_dir()
        && uid.is_ok_and(|o| o.stdout != b"0\n")
        && Command::new("setsid").arg("true").status().is_ok()
        && [KEYRING, SOURCES, PREFS]
            .iter()
            .all(|p| std::fs::symlink_metadata(p).is_err())
}

fn one_key(fpr: &str) -> String {
    format!(
        "pub:-:255:22:89ABCDEF01234567:1700000000:::-:::scSC:::::ed25519:::0:\n\
         fpr:::::::::{fpr}:\n\
         uid:-::::1700000000::0000::Test <t@example.invalid>::::::::::0:\n"
    )
}

/// The template, run as it is, refuses before it downloads anything.
#[test]
fn install_pezate_template_refuses_to_run() {
    let fake = Fake::new("template");
    let key = fake.key(&one_key(FPR));
    let (code, out) = fake.run(GET, &["-y"], &[("FAKE_KEY", key.to_str().unwrap())]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("this copy has unfilled release values"),
        "{out}"
    );
    assert_eq!(fake.log(), "");
    // One value left unfilled is enough.
    for partly in [
        filled().replace(REPO, "@PEZATE_REPO_URL@"),
        filled().replace(
            &format!("published='{PUBLISHED}'"),
            "published='@PEZATE_PUBLISHED_TARGETS@'",
        ),
    ] {
        let (code, out) = fake.run(&partly, &["-y"], &[("FAKE_KEY", key.to_str().unwrap())]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains("unfilled release values"), "{out}");
        assert_eq!(fake.log(), "");
    }
}

/// A key file whose key is not the one written in the script, or that
/// holds a second primary key, a subkey or a revoked key, stops the run
/// after the download and before sudo.
#[test]
fn install_pezate_stops_on_a_wrong_key_before_sudo() {
    if !whole_run_possible() {
        return;
    }
    let script = filled();
    let cases = [
        (one_key(OTHER_FPR), "but this script expects"),
        (
            format!("{}{}", one_key(FPR), one_key(OTHER_FPR)),
            "holds 2 primary keys",
        ),
        (
            format!("{}{}", one_key(OTHER_FPR), one_key(FPR)),
            "holds 2 primary keys",
        ),
        (
            format!(
                "{}sub:-:255:22:0000000000000000:1700000000::::::s:::::ed25519::\nfpr:::::::::{OTHER_FPR}:\n",
                one_key(FPR)
            ),
            "holds a 'sub' record",
        ),
        (one_key(FPR).replacen("pub:-:", "pub:r:", 1), "not usable"),
        (String::new(), "the downloaded key file is empty"),
        (
            "uid:-::::1700000000::0000::Test::::::::::0:\n".to_string(),
            "holds 0 primary keys",
        ),
    ];
    for (colons, want) in cases {
        let fake = Fake::new("wrongkey");
        let key = fake.key(&colons);
        let (code, out) = fake.run(&script, &["-y"], &[("FAKE_KEY", key.to_str().unwrap())]);
        assert_eq!(code, Some(1), "{want}: {out}");
        assert!(out.contains(want), "{want}: {out}");
        assert_eq!(fake.log(), "curl\n", "{want}");
    }
}

/// Without -y and without a terminal it stops before sudo.
#[test]
fn install_pezate_without_a_terminal_needs_yes() {
    if !whole_run_possible() {
        return;
    }
    let fake = Fake::new("notty");
    let key = fake.key(&one_key(FPR));
    let (code, out) = fake.run(&filled(), &[], &[("FAKE_KEY", key.to_str().unwrap())]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("no terminal (/dev/tty)"), "{out}");
    assert!(out.contains("install_pezate.sh (script version 0.5.0)\nwill run, once, as root"));
    assert_eq!(fake.log(), "curl\n");
}

/// The answers to "Continue? [Y/n]", with a file in place of the
/// terminal for the answer and another for the question: Enter alone
/// and y go on; n, no, any other text and the end of input (a read that
/// fails) stop, and so does an answer cut off before its newline. With
/// no terminal to open it stops whatever standard input holds, and -y
/// asks nothing.
#[test]
fn install_pezate_goes_on_at_enter_and_stops_at_n_and_at_no_answer() {
    let fake = Fake::new("ask");
    let t = fake.dir.display().to_string();
    let script = filled();
    assert_eq!(script.matches("</dev/tty").count(), 2);
    assert_eq!(script.matches(">/dev/tty").count(), 1);
    let script = script
        .replace("</dev/tty", &format!("<{t}/tty.in"))
        .replace(">/dev/tty", &format!(">>{t}/tty.out"));
    let call = "repo_host=repo.example.invalid; suite=noble; assume_yes=${YES:-no}; \
                confirm; echo WENT-ON";
    let ask = |answer: Option<&str>, yes: &str| {
        let _ = std::fs::remove_file(fake.dir.join("tty.in"));
        let _ = std::fs::remove_file(fake.dir.join("tty.out"));
        if let Some(a) = answer {
            std::fs::write(fake.dir.join("tty.in"), a).unwrap();
        }
        let (code, out) = fake.call_body(&script, call, &[("YES", yes)]);
        let asked = std::fs::read_to_string(fake.dir.join("tty.out")).unwrap_or_default();
        (code, out, asked)
    };
    for go in ["\n", "y\n", "Y\n", "yes\n"] {
        let (code, out, asked) = ask(Some(go), "no");
        assert_eq!(code, Some(0), "{go:?}: {out}");
        assert!(out.ends_with("WENT-ON\n"), "{go:?}: {out}");
        assert_eq!(asked, "Continue? [Y/n] ", "{go:?}");
        // The plan is shown before the question.
        assert!(out.contains("will run, once, as root (sudo):"), "{out}");
        assert!(out.contains("5. apt-get install pezate"), "{out}");
    }
    for stop in ["n\n", "N\n", "no\n", "maybe\n", " \n", "yy\n"] {
        let (code, out, asked) = ask(Some(stop), "no");
        assert_eq!(code, Some(1), "{stop:?}: {out}");
        assert!(out.contains("stopped"), "{stop:?}: {out}");
        assert!(out.contains("nothing was changed"), "{stop:?}: {out}");
        assert!(!out.contains("WENT-ON"), "{stop:?}: {out}");
        assert_eq!(asked, "Continue? [Y/n] ", "{stop:?}");
    }
    // The end of input, and a y cut off before its newline: no answer.
    for none in ["", "y"] {
        let (code, out, _) = ask(Some(none), "no");
        assert_eq!(code, Some(1), "{none:?}: {out}");
        assert!(
            out.contains("stopped (no answer was read); nothing was changed"),
            "{none:?}: {out}"
        );
        assert!(!out.contains("WENT-ON"), "{none:?}: {out}");
    }
    // No terminal: it stops before the question.
    let (code, out, asked) = ask(None, "no");
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("no terminal (/dev/tty)"), "{out}");
    assert!(!out.contains("WENT-ON") && asked.is_empty(), "{out}");
    // -y: nothing is asked and nothing is read.
    let (code, out, asked) = ask(None, "yes");
    assert_eq!(code, Some(0), "{out}");
    assert!(out.ends_with("WENT-ON\n") && asked.is_empty(), "{out}");
}

/// With the right key and -y: one sudo of /bin/sh -c with the fixed
/// script, the staged files as written, and the next steps. apt-get is
/// never run outside sudo.
#[test]
fn install_pezate_passes_the_staged_files_to_one_sudo() {
    if !whole_run_possible() {
        return;
    }
    let fake = Fake::new("ok");
    let key = fake.key(&one_key(FPR));
    let (code, out) = fake.run(&filled(), &["-y"], &[("FAKE_KEY", key.to_str().unwrap())]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(fake.log(), "curl\nsudo\n");
    assert!(
        out.contains(&format!("The key's fingerprint is {FPR}")),
        "{out}"
    );
    // The next steps are exactly three paragraphs at the end, under
    // their heading: the version installed, the guided setup, and pezate
    // help for the rest.
    let tail = &out[out.rfind(" is installed.\n").unwrap()..];
    assert!(
        tail.ends_with(&format!(
            " is installed.\n\n{NEXT_RUN_SHOWN}\n\n{NEXT_DETAILS}\n"
        )),
        "{out}"
    );
    assert!(out.contains("\n\n== Next steps ==\n\npezate "), "{out}");
    // The fake dpkg-query gives no version: no empty word in its place.
    assert!(out.contains("\npezate is installed.\n"), "{out}");
    // sudo and apt-get print nothing here: one empty line between the
    // two headings, never two in a row anywhere.
    assert!(
        out.contains("\n== Installing ==\n\n== Next steps ==\n"),
        "{out}"
    );
    assert!(!out.contains("\n\n\n"), "{out}");
    let start = out[..out.rfind(" is installed.\n").unwrap()]
        .rfind('\n')
        .map_or(0, |i| i + 1);
    assert!(out[start..].starts_with("pezate "), "{out}");
    for bad in [
        "pezate-config-apply",
        "usermod",
        "signers.d",
        "sudo rm ",
        "apt purge",
    ] {
        assert!(!out[start..].contains(bad), "{bad}: {out}");
    }
    let got = fake.dir.join("got");
    let args = std::fs::read_to_string(got.join("args")).unwrap();
    let args: Vec<&str> = args.strip_suffix('\0').unwrap().split('\0').collect();
    assert_eq!(args.len(), 11, "{args:?}");
    assert_eq!(args[2], root_sh());
    assert_eq!(&args[..2], ["/bin/sh", "-c"]);
    assert!(args[2].starts_with("set -eu"));
    assert_eq!(args[3], "install-pezate-root");
    assert!(args[4].ends_with("/pezate.gpg") && args[4].starts_with('/'));
    assert_eq!(&args[7..9], [FPR, REPO]);
    // yes|no, then the suite of this system (Ubuntu 24.04).
    assert_eq!(&args[9..], ["yes", "noble"]);
    // A non-armored key is kept byte for byte.
    assert_eq!(
        std::fs::read(got.join("pezate.gpg")).unwrap(),
        one_key(FPR).as_bytes()
    );
    assert_eq!(
        std::fs::read_to_string(got.join("pezate.sources")).unwrap(),
        format!(
            "# Added by install_pezate.sh: the pezate preview repository.\n\
             # Remove this file, {KEYRING} and {PREFS} to remove it.\n\
             Types: deb\nURIs: {REPO}\nSuites: noble\nComponents: main\n\
             Architectures: amd64\nSigned-By: {KEYRING}\n"
        )
    );
    assert_eq!(
        std::fs::read_to_string(got.join("pezate.prefs")).unwrap(),
        "Explanation: Added by install_pezate.sh. From the pezate repository only the\n\
         Explanation: package pezate may be installed; any other package from it is refused.\n\
         Package: pezate\nPin: origin \"repo.example.invalid\"\nPin-Priority: 500\n\n\
         Explanation: Every other package from the pezate repository.\n\
         Package: *\nPin: origin \"repo.example.invalid\"\nPin-Priority: -1\n"
    );
    // The update error from the root script: the user is told the files
    // were removed and nothing was installed.
    let (code, out) = fake.run(
        &filled(),
        &["-y"],
        &[("FAKE_KEY", key.to_str().unwrap()), ("FAKE_SUDO_EXIT", "4")],
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("were removed again and nothing was installed"),
        "{out}"
    );
    assert!(!out.contains(NEXT_RUN_SHOWN), "{out}");
}

/// The install line pipes the script to bash: the same run under bash
/// as under sh, one sudo with the same fixed root script and the same
/// staged files. Skipped when bash is not installed.
#[test]
fn install_pezate_runs_the_same_under_bash() {
    if !whole_run_possible() || Command::new("bash").arg("-c").arg(":").status().is_err() {
        return;
    }
    let fake = Fake::new("ok-bash");
    let key = fake.key(&one_key(FPR));
    let (code, out) = fake.run_with(
        "bash",
        &filled(),
        &["-y"],
        &[("FAKE_KEY", key.to_str().unwrap())],
    );
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(fake.log(), "curl\nsudo\n");
    assert!(
        out.contains(&format!("The key's fingerprint is {FPR}")),
        "{out}"
    );
    assert!(
        out.contains(&format!(" is installed.\n\n{NEXT_RUN_SHOWN}\n")),
        "{out}"
    );
    let got = fake.dir.join("got");
    let args = std::fs::read_to_string(got.join("args")).unwrap();
    let args: Vec<&str> = args.strip_suffix('\0').unwrap().split('\0').collect();
    assert_eq!(args.len(), 11, "{args:?}");
    assert_eq!(&args[..2], ["/bin/sh", "-c"]);
    assert_eq!(args[2], root_sh());
    assert_eq!(args[3], "install-pezate-root");
    assert_eq!(&args[7..9], [FPR, REPO]);
    // yes|no, then the suite of this system (Ubuntu 24.04).
    assert_eq!(&args[9..], ["yes", "noble"]);
    assert_eq!(
        std::fs::read(got.join("pezate.gpg")).unwrap(),
        one_key(FPR).as_bytes()
    );
}

/// The root part runs here on a hermetic copy of the script. With the
/// staged files as checked, it places root's copies 0644 and installs;
/// when a staged file is replaced after guard_staged and before the
/// root part (the key by another key or by a key with a subkey, the
/// source by one with other content) it exits 3 and places nothing; an
/// update error removes what it placed. Its own directory is always
/// removed.
#[test]
fn install_pezate_root_part_refuses_files_swapped_after_the_check() {
    if !whole_run_possible() {
        return;
    }
    let roottmp_empty = |fake: &Fake| {
        assert_eq!(
            std::fs::read_dir(fake.dir.join("roottmp")).unwrap().count(),
            0,
            "root directory left"
        );
    };
    // As checked: placed and installed.
    let fake = Fake::new("rootok");
    let script = fake.hermetic();
    let key = fake.key(&one_key(FPR));
    let lists = fake
        .dir
        .join("lists/repo.example.invalid_packages_dists_noble_InRelease");
    let env = [
        ("FAKE_KEY", key.to_str().unwrap()),
        ("FAKE_ROOT", "1"),
        ("FAKE_LISTS", lists.to_str().unwrap()),
    ];
    let (code, out) = fake.run(&script, &["-y"], &env);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        fake.log(),
        "curl\nsudo\napt-get update\napt-get install\n",
        "{out}"
    );
    let placed = fake.placed();
    assert_eq!(placed.len(), 3, "{placed:?}");
    let etc = fake.dir.join("etc/apt");
    let got = fake.dir.join("got");
    for (dest, staged) in [
        ("keyrings/pezate.gpg", "pezate.gpg"),
        ("sources.list.d/pezate.sources", "pezate.sources"),
        ("preferences.d/pezate", "pezate.prefs"),
    ] {
        assert_eq!(
            std::fs::read(etc.join(dest)).unwrap(),
            std::fs::read(got.join(staged)).unwrap(),
            "{dest}"
        );
        let mode = std::fs::metadata(etc.join(dest))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o644, "{dest}");
    }
    roottmp_empty(&fake);

    // An update error: placed files removed, nothing installed.
    let fake = Fake::new("rootupdate");
    let script = fake.hermetic();
    let key = fake.key(&one_key(FPR));
    let (code, out) = fake.run(
        &script,
        &["-y"],
        &[("FAKE_KEY", key.to_str().unwrap()), ("FAKE_ROOT", "1")],
    );
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("were removed again"), "{out}");
    assert_eq!(fake.log(), "curl\nsudo\napt-get update\n");
    assert_eq!(fake.placed(), Vec::<PathBuf>::new());
    roottmp_empty(&fake);

    // Swapped after the check: exit 3, nothing placed, no apt-get.
    let swaps = [
        ("FAKE_SWAP_KEY", one_key(OTHER_FPR), "the repository key"),
        (
            "FAKE_SWAP_KEY",
            format!(
                "{}sub:-:255:22:0000000000000000:1700000000::::::s:::::ed25519::\nfpr:::::::::{OTHER_FPR}:\n",
                one_key(FPR)
            ),
            "the repository key",
        ),
        (
            "FAKE_SWAP_KEY",
            format!("{}{}", one_key(FPR), one_key(OTHER_FPR)),
            "the repository key",
        ),
        (
            "FAKE_SWAP_KEY",
            one_key(FPR).replacen("pub:-:", "pub:r:", 1),
            "the repository key",
        ),
        (
            "FAKE_SWAP_SOURCES",
            "Types: deb\nTrusted: yes\n".to_string(),
            "the apt source",
        ),
    ];
    for (var, content, what) in swaps {
        let fake = Fake::new("rootswap");
        let script = fake.hermetic();
        let key = fake.key(&one_key(FPR));
        let swap = fake.dir.join("swap");
        std::fs::write(&swap, &content).unwrap();
        let lists = fake
            .dir
            .join("lists/repo.example.invalid_packages_dists_noble_InRelease");
        let (code, out) = fake.run(
            &script,
            &["-y"],
            &[
                ("FAKE_KEY", key.to_str().unwrap()),
                ("FAKE_ROOT", "1"),
                ("FAKE_LISTS", lists.to_str().unwrap()),
                (var, swap.to_str().unwrap()),
            ],
        );
        assert_eq!(code, Some(1), "{what}: {out}");
        assert!(
            out.contains(&format!(
                "{what} changed between the check and sudo; nothing was placed"
            )),
            "{what}: {out}"
        );
        assert!(
            out.contains("a file changed between the check and sudo; nothing was installed"),
            "{what}: {out}"
        );
        assert_eq!(fake.log(), "curl\nsudo\n", "{what}");
        assert_eq!(fake.placed(), Vec::<PathBuf>::new(), "{what}");
        assert!(!fake.dir.join("etc/apt/keyrings").exists(), "{what}");
        roottmp_empty(&fake);
    }
}

/// A re-run: a file that is there with the same content is kept; with
/// other content, or as a symbolic link, the script stops.
#[test]
fn install_pezate_never_replaces_an_existing_file() {
    let fake = Fake::new("existing");
    let d = &fake.dir;
    std::fs::write(d.join("staged"), "Types: deb\n").unwrap();
    std::fs::write(d.join("same"), "Types: deb\n").unwrap();
    std::fs::write(d.join("other"), "Types: deb\nTrusted: yes\n").unwrap();
    std::os::unix::fs::symlink(d.join("same"), d.join("link")).unwrap();
    let check = |dest: &str| fake.call(&format!(r#"check_existing "$T/staged" "$T/{dest}""#), &[]);
    let (code, out) = check("same");
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("already there with the same content; kept"),
        "{out}"
    );
    let (code, out) = check("absent");
    assert_eq!((code, out.as_str()), (Some(0), ""));
    let (code, out) = check("other");
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("exists with other content"), "{out}");
    let (code, out) = check("link");
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("is a symbolic link"), "{out}");
    // Sourcing the body runs nothing by itself.
    let (code, out) = fake.call("true", &[]);
    assert_eq!((code, out.as_str()), (Some(0), ""));
    assert_eq!(fake.log(), "");
}

/// The release values are checked for their form, and the apt list
/// name is derived from the repository URL.
#[test]
fn install_pezate_checks_the_form_of_the_release_values() {
    let fake = Fake::new("values");
    let (code, out) = fake.call(r#"printf '%s %s\n' "$repo_host" "$list_prefix""#, &[]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        out,
        "repo.example.invalid /var/lib/apt/lists/repo.example.invalid_packages_dists_\n"
    );
    let body = filled();
    const PUB_LINE: &str = "published='ubuntu24.04'";
    assert_eq!(body.matches(PUB_LINE).count(), 1);
    for (from, to) in [
        (FPR, "0123"),
        (FPR, "0123456789abcdef0123456789abcdef01234567"),
        (REPO, "http://repo.example.invalid/packages"),
        (REPO, "https://repo.example.invalid/packages/"),
        (REPO, "https://repo.example.invalid:8443/packages"),
        (REPO, "https://repo.example.invalid/pack ages"),
        (KEY_URL, "https://user@repo.example.invalid/key"),
        (PUB_LINE, "published=''"),
        (PUB_LINE, "published=' '"),
        (PUB_LINE, "published='ubuntu24.04 '"),
        (PUB_LINE, "published=' ubuntu24.04'"),
        (PUB_LINE, "published='deb12  ubuntu24.04'"),
        (PUB_LINE, "published='ubuntu24.04 ubuntu24.04'"),
        (PUB_LINE, "published='ubuntu22.04'"),
        (PUB_LINE, "published='Ubuntu24.04'"),
        (PUB_LINE, "published='deb12,ubuntu24.04'"),
        (PUB_LINE, "published='*'"),
        (PUB_LINE, "published='ubuntu24.04;deb12'"),
    ] {
        let script = body.replacen(from, to, 1);
        let mut cmd = Command::new("sh");
        let out = cmd
            .arg("-s")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                c.stdin.take().unwrap().write_all(script.as_bytes())?;
                c.wait_with_output()
            })
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{to}");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("install_pezate.sh: "),
            "{to}"
        );
        assert!(out.stdout.is_empty(), "{to}");
    }
}

/// The suite comes from os-release(5): Debian 12 and 13, Ubuntu 24.04
/// and 26.04 each have theirs (the suites of packaging/build-apt-repo.py),
/// and any other ID or VERSION_ID gives none, which check_system refuses.
/// The root script checks the suite it is given against the same four
/// and exits 2 on anything else, before it touches a file.
#[test]
fn install_pezate_picks_the_suite_of_the_release() {
    let fake = Fake::new("suite");
    for (id, version, want) in [
        ("debian", "12", "bookworm"),
        ("debian", "13", "trixie"),
        ("ubuntu", "24.04", "noble"),
        ("ubuntu", "26.04", "resolute"),
        ("debian", "11", ""),
        ("debian", "14", ""),
        ("debian", "", ""),
        ("debian", "12.1", ""),
        ("ubuntu", "22.04", ""),
        ("ubuntu", "24.10", ""),
        ("ubuntu", "24.04 LTS", ""),
        ("Ubuntu", "24.04", ""),
        ("Debian", "12", ""),
        ("linuxmint", "22", ""),
        ("raspbian", "12", ""),
        ("", "", ""),
    ] {
        let (code, out) = fake.call(
            &format!(
                r#"suite=x; target=x; suite_for_os '{id}' '{version}'; printf '[%s] [%s]\n' "$suite" "$target""#
            ),
            &[],
        );
        assert_eq!(code, Some(0), "{id} {version}: {out}");
        let target = match want {
            "bookworm" => "deb12",
            "trixie" => "deb13",
            "noble" => "ubuntu24.04",
            "resolute" => "ubuntu26.04",
            _ => "",
        };
        assert_eq!(out, format!("[{want}] [{target}]\n"), "{id} {version}");
    }
    let check = function("check_system");
    let at = |l: &str| {
        check
            .iter()
            .position(|x| *x == l)
            .unwrap_or_else(|| panic!("{l}"))
    };
    let pick = at(r#"suite_for_os "$os_id" "$os_version""#);
    assert_eq!(check[pick + 1], r#"[ -n "$suite" ] ||"#);
    assert!(check[pick + 2].starts_with(
        r#"die "this preview supports Debian 12, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 only;"#
    ));
    // Right after the release is known, and before anything else, the
    // published targets are checked.
    assert_eq!(check[pick + 3], "check_published");
    assert!(pick < at(r#"command -v dpkg >/dev/null || die "dpkg not found""#));
    // The root script: a suite other than the four exits 2.
    for bad in [
        "sid", "", "Noble", "noble ", "noble;id", "../noble", "jammy",
    ] {
        let o = Command::new("/bin/sh")
            .arg("-c")
            .arg(root_sh())
            .args([
                "install-pezate-root",
                "/nonexistent/a",
                "/nonexistent/b",
                "/nonexistent/c",
                FPR,
                REPO,
                "yes",
                bad,
            ])
            .env_clear()
            .env("PATH", "/nonexistent")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2), "{bad:?}");
        assert!(o.stdout.is_empty() && o.stderr.is_empty(), "{bad:?}");
    }
    let root = root_sh();
    let at = |p: &str| root.find(p).unwrap_or_else(|| panic!("{p}"));
    assert!(
        at(r#"case "$suite" in bookworm | trixie | noble | resolute) ;; *) exit 2 ;; esac"#)
            < at("rtmp=$(")
    );
}

/// The published targets: a release whose target is not in the list
/// the release workflow filled in stops with one fixed sentence that
/// names the published releases, and a target in it goes on. The check
/// itself only reads variables and calls die.
#[test]
fn install_pezate_check_published_names_the_published_releases() {
    let fake = Fake::new("published");
    for (published, target, want) in [
        ("ubuntu24.04", "ubuntu24.04", None),
        (ALL_TARGETS, "deb12", None),
        (ALL_TARGETS, "ubuntu26.04", None),
        ("deb13 ubuntu24.04", "deb13", None),
        (
            "ubuntu24.04",
            "deb12",
            Some("this release is published for Ubuntu 24.04 only; this system is Debian 12 (ID=debian VERSION_ID=12), for which this release has no package. Nothing was changed."),
        ),
        (
            "ubuntu24.04",
            "ubuntu26.04",
            Some("this release is published for Ubuntu 24.04 only; this system is Ubuntu 26.04"),
        ),
        (
            "deb12 ubuntu24.04",
            "deb13",
            Some("this release is published for Debian 12 and Ubuntu 24.04 only; this system is Debian 13"),
        ),
        (
            "deb12 deb13 ubuntu24.04",
            "ubuntu26.04",
            Some("this release is published for Debian 12, Debian 13 and Ubuntu 24.04 only;"),
        ),
    ] {
        let (code, out) = fake.call(
            &format!(
                "published='{published}'; check_release_values; target={target}; \
                 os_id=debian; os_version=12; check_published; echo past"
            ),
            &[],
        );
        match want {
            None => assert_eq!((code, out.as_str()), (Some(0), "past\n"), "{published} {target}"),
            Some(w) => {
                assert_eq!(code, Some(1), "{published} {target}: {out}");
                assert!(out.starts_with("install_pezate.sh: "), "{out}");
                assert!(out.contains(w), "{published} {target}: {out}");
                assert!(!out.contains("past"), "{out}");
            }
        }
    }
    // Only tests on variables, a count, the names and die: no command
    // that reads or writes a file.
    let body = function("check_published");
    for l in &body {
        let u = unquoted(l);
        for w in u.split(|c: char| c.is_whitespace() || c == ';' || c == '(' || c == ')') {
            for bad in [
                "curl", "gpg", "sudo", "mktemp", "cp", "install", "rm", "mkdir", ">",
            ] {
                assert_ne!(w, bad, "{l}");
            }
        }
    }
    assert!(body
        .iter()
        .any(|l| l.starts_with("die \"this release is published for $names only; ")));
    assert_eq!(fake.log(), "");
}

/// The whole filled script, as the release workflow fills it now
/// (published targets "ubuntu24.04"), run with a stand-in os-release
/// for each of the four supported releases: on Debian 12, Debian 13 and
/// Ubuntu 26.04 it exits 1 with the published-only sentence before any
/// download, sudo or apt-get, and leaves the hermetic /etc/apt empty;
/// on Ubuntu 24.04 it goes on to the end (with the stand-ins of the
/// root part). os-release and /run/systemd/system are pointed into the
/// test's directory, so this runs on any host as a normal user.
#[test]
fn install_pezate_refuses_unpublished_releases_before_touching_apt() {
    let uid = Command::new("id").arg("-u").output();
    if !uid.is_ok_and(|o| o.stdout != b"0\n")
        || Command::new("setsid").arg("true").status().is_err()
        || !Path::new("/usr/bin/cmp").exists()
    {
        return;
    }
    for (id, version, target, suite) in [
        ("debian", "12", "deb12", "bookworm"),
        ("debian", "13", "deb13", "trixie"),
        ("ubuntu", "\"24.04\"", "ubuntu24.04", "noble"),
        ("ubuntu", "\"26.04\"", "ubuntu26.04", "resolute"),
    ] {
        let fake = Fake::new(&format!("unpub-{target}"));
        let mut script = fake.hermetic();
        let os = fake.dir.join("os-release");
        std::fs::write(
            &os,
            format!("PRETTY_NAME=\"test\"\nID={id}\nVERSION_ID={version}\n"),
        )
        .unwrap();
        let systemd = fake.dir.join("systemd-system");
        std::fs::create_dir(&systemd).unwrap();
        for (from, to) in [
            (
                "    osfile=/etc/os-release\n",
                format!("    osfile={}\n", os.display()),
            ),
            (
                "    [ -d /run/systemd/system ] || die",
                format!("    [ -d {} ] || die", systemd.display()),
            ),
        ] {
            assert_eq!(script.matches(from).count(), 1, "{from}");
            script = script.replace(from, &to);
        }
        let key = fake.key(&one_key(FPR));
        let lists = fake.dir.join(format!(
            "lists/repo.example.invalid_packages_dists_{suite}_InRelease"
        ));
        let (code, out) = fake.run(
            &script,
            &["-y"],
            &[
                ("FAKE_KEY", key.to_str().unwrap()),
                ("FAKE_ROOT", "1"),
                ("FAKE_LISTS", lists.to_str().unwrap()),
            ],
        );
        if target == PUBLISHED {
            assert_eq!(code, Some(0), "{target}: {out}");
            assert!(!out.contains("published for"), "{target}: {out}");
            assert_eq!(
                fake.log(),
                "curl\nsudo\napt-get update\napt-get install\n",
                "{target}"
            );
            assert_eq!(fake.placed().len(), 3, "{target}");
        } else {
            assert_eq!(code, Some(1), "{target}: {out}");
            assert!(
                out.contains("this release is published for Ubuntu 24.04 only;"),
                "{target}: {out}"
            );
            assert!(out.contains("Nothing was changed."), "{target}: {out}");
            // Nothing ran: no curl, no sudo, no apt-get, and nothing under
            // the hermetic /etc/apt or the apt lists.
            assert_eq!(fake.log(), "", "{target}");
            assert_eq!(fake.placed(), Vec::<PathBuf>::new(), "{target}");
            assert!(!fake.dir.join("etc/apt/keyrings").exists(), "{target}");
            assert_eq!(
                std::fs::read_dir(fake.dir.join("lists")).unwrap().count(),
                0,
                "{target}"
            );
            assert_eq!(out.lines().count(), 1, "{target}: {out}");
        }
    }
}

const FILL: &str = include_str!("../../../packaging/fill-install-script.sh");
const RELEASE_YML: &str = include_str!("../../../.github/workflows/release.yml");

/// A directory of its own for one fill test, removed at the end.
struct FillDir {
    dir: PathBuf,
}

impl FillDir {
    fn new(name: &str) -> FillDir {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("pezate-fill-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        FillDir { dir }
    }

    /// Runs fill-install-script.sh on the template with these five
    /// values, writing out.sh here.
    fn run(&self, values: [&str; 5]) -> (Option<i32>, String) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let out = Command::new("sh")
            .arg(root.join("packaging/fill-install-script.sh"))
            .args(values)
            .arg(root.join("packaging/install_pezate.sh"))
            .arg(self.dir.join("out.sh"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn entries(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

impl Drop for FillDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The fill script is POSIX sh, ASCII, and uses sed with a delimiter
/// that the checked values cannot hold.
#[test]
fn fill_install_script_parses_and_uses_a_safe_delimiter() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/fill-install-script.sh");
    for shell in ["dash", "sh", "bash"] {
        let Ok(out) = Command::new(shell).arg("-n").arg(&path).output() else {
            continue;
        };
        assert!(out.status.success(), "{shell} -n");
    }
    assert!(FILL.is_ascii());
    assert!(FILL.starts_with("#!/bin/sh\n"));
    assert!(sh_code(FILL).contains(&"set -eu"));
    for p in [
        "@PEZATE_VERSION@",
        "@PEZATE_KEY_FINGERPRINT@",
        "@PEZATE_REPO_URL@",
        "@PEZATE_KEY_URL@",
        "@PEZATE_PUBLISHED_TARGETS@",
    ] {
        assert!(FILL.contains(&format!("-e \"s#{p}#$")), "{p}");
    }
    // Written beside the output first, then moved.
    assert!(FILL.contains(r#"mv -f "$tmp" "$output""#));
}

/// Good values give a file with every placeholder filled that parses
/// with sh -n, and nothing else is left in the directory.
#[test]
fn fill_install_script_fills_every_value() {
    let d = FillDir::new("good");
    let (code, err) = d.run(["0.5.0", FPR, REPO, KEY_URL, PUBLISHED]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(d.entries(), ["out.sh"]);
    let out = d.dir.join("out.sh");
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(!text.contains("@PEZATE_"));
    assert_eq!(text, filled());
    // The list is written with single spaces, in the order given.
    for (given, written) in [
        (ALL_TARGETS, ALL_TARGETS),
        ("  deb13\tubuntu24.04  ", "deb13 ubuntu24.04"),
        ("ubuntu26.04 deb12", "ubuntu26.04 deb12"),
    ] {
        let d = FillDir::new("list");
        let (code, err) = d.run(["0.5.0", FPR, REPO, KEY_URL, given]);
        assert_eq!(code, Some(0), "{given:?}: {err}");
        let text = std::fs::read_to_string(d.dir.join("out.sh")).unwrap();
        assert!(
            text.contains(&format!("\n    published='{written}'\n")),
            "{given:?}"
        );
    }
    let check = Command::new("sh").arg("-n").arg(&out).status().unwrap();
    assert!(check.success());
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
}

/// Each kind of bad value is refused before anything is written: no
/// output file, no temporary file, and an existing output is kept.
#[test]
fn fill_install_script_refuses_bad_values() {
    let lower = FPR.to_ascii_lowercase();
    let short = &FPR[..39];
    let spaced = format!("{} {}", &FPR[..20], &FPR[20..39]);
    let mut cases: Vec<[&str; 5]> = vec![
        ["0.5.0", &lower, REPO, KEY_URL, PUBLISHED],
        ["0.5.0", short, REPO, KEY_URL, PUBLISHED],
        ["0.5.0", &spaced, REPO, KEY_URL, PUBLISHED],
        [
            "0.5.0",
            FPR,
            "http://repo.example.invalid/packages",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            REPO,
            "http://repo.example.invalid/packages/pezate.gpg",
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/pack'ages",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            REPO,
            "https://repo.example.invalid/\"pezate.gpg",
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/a#b",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/a&b",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/a|b",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/a\\b",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/$x",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/`x`",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/a b",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/a\nb",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid/packages/",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            "https://repo.example.invalid:8443/packages",
            KEY_URL,
            PUBLISHED,
        ],
        [
            "0.5.0",
            FPR,
            REPO,
            "https://user@repo.example.invalid/pezate.gpg",
            PUBLISHED,
        ],
        ["v0.5.0", FPR, REPO, KEY_URL, PUBLISHED],
        ["0.5", FPR, REPO, KEY_URL, PUBLISHED],
        ["0.5.0-rc1", FPR, REPO, KEY_URL, PUBLISHED],
        ["0.5.0~1", FPR, REPO, KEY_URL, PUBLISHED],
        ["0.5.0\n", FPR, REPO, KEY_URL, PUBLISHED],
        ["", FPR, REPO, KEY_URL, PUBLISHED],
    ];
    // The published targets: the rules of the stage step of release.yml.
    for bad in [
        "",
        " ",
        "\t",
        "deb11",
        "ubuntu22.04",
        "Ubuntu24.04",
        "ubuntu24.04 ubuntu24.04",
        "deb12 ubuntu24.04 deb12",
        "deb12,ubuntu24.04",
        "ubuntu24.04;deb12",
        "*",
        "ubuntu24.04\ndeb12",
        "ubuntu24.04#",
        "@PEZATE_PUBLISHED_TARGETS@",
    ] {
        cases.push(["0.5.0", FPR, REPO, KEY_URL, bad]);
    }
    for values in &cases {
        let d = FillDir::new("bad");
        let (code, err) = d.run(*values);
        assert_eq!(code, Some(2), "{values:?}: {err}");
        assert!(
            err.starts_with("fill-install-script.sh: "),
            "{values:?}: {err}"
        );
        assert!(d.entries().is_empty(), "{values:?}: {:?}", d.entries());
    }
    // An output that is already there stays as it was.
    let d = FillDir::new("keep");
    std::fs::write(d.dir.join("out.sh"), "old\n").unwrap();
    let (code, _) = d.run(["0.5.0", &lower, REPO, KEY_URL, PUBLISHED]);
    assert_eq!(code, Some(2));
    assert_eq!(d.entries(), ["out.sh"]);
    assert_eq!(
        std::fs::read_to_string(d.dir.join("out.sh")).unwrap(),
        "old\n"
    );
}

/// The release workflow checks the committed
/// packaging/release-key.fingerprint right after the tag and before
/// the first install or build (missing, not one line of 40 characters
/// 0-9 A-F, or not also in SECURITY.md stops it), fills
/// install_pezate.sh with that fingerprint, and attaches the filled
/// script next to the .debs, listed in SHA256SUMS. No fingerprint is
/// written into the workflow itself.
#[test]
fn release_workflow_fills_and_uploads_install_pezate() {
    let text: String = RELEASE_YML
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    let pos = |needle: &str| -> usize {
        text.find(needle)
            .unwrap_or_else(|| panic!("release.yml: no {needle}"))
    };
    // The fingerprint check: its own step, after the tag check and
    // before anything is installed or built.
    let check = pos("- name: Check the repository key fingerprint");
    assert!(pos("- name: Check the tag") < check);
    assert!(check < pos("- name: Install build dependencies"));
    assert!(check < pos("- name: Build A"));
    let step_end = check + 1 + text[check + 1..].find("- name:").unwrap();
    let step = &text[check..step_end];
    assert!(step.contains("f=packaging/release-key.fingerprint"));
    assert!(step.contains(r#"git ls-files --error-unmatch "$f""#));
    assert!(step.contains(r#"[ ! -s "$f" ]"#));
    assert!(step.contains(r#"[ "$(wc -l < "$f")" -ne 1 ]"#));
    let format = step
        .find(r#"grep -Eqx '[0-9A-F]{40}' "$f""#)
        .expect("format check");
    let security = step
        .find(r#"grep -Fq -- "$fpr" SECURITY.md"#)
        .expect("SECURITY.md check");
    assert!(format < security);
    assert!(step.contains("must also appear in SECURITY.md"));
    // The fill step only reads the checked file.
    assert_eq!(text.matches("packaging/release-key.fingerprint").count(), 2);
    assert!(text.contains("fpr=$(cat packaging/release-key.fingerprint)"));
    let fill = pos("sh packaging/fill-install-script.sh \"${TAG#v}\" \"$fpr\" \"$PEZATE_REPO_URL\" \"$PEZATE_KEY_URL\" \\\n            \"$PEZATE_PUBLISHED_TARGETS\" \\\n            packaging/install_pezate.sh ");
    assert!(pos("cmp \"$a\" \"$b\"") < fill);
    assert!(fill < pos("> SHA256SUMS"));
    assert!(text.contains("packaging/install_pezate.sh \"$RUNNER_TEMP/install/install_pezate.sh\""));
    assert!(text
        .contains("sha256sum -- pezate_*.deb pezate_*.spdx.json install_pezate.sh > SHA256SUMS"));
    assert!(
        pos("cp \"$RUNNER_TEMP/install/install_pezate.sh\" \"$HOME/pezate-artifact/\"")
            < pos("uses: actions/upload-artifact@")
    );
    assert!(text.contains("PEZATE_REPO_URL: \"https://"));
    assert!(text.contains("PEZATE_KEY_URL: \"https://"));
    // No fingerprint in the workflow: no run of 40 hex digits other
    // than the pinned action commits and the digest of the container
    // image (sha256, 64 hex digits).
    for l in text
        .lines()
        .filter(|l| !l.contains("uses:") && !l.trim().starts_with("image: debian:bookworm@sha256:"))
    {
        let hex = l
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|w| w.len() >= 40);
        assert!(!hex, "release.yml: {l}");
    }
}

/// Fails when this test binary was built from another checkout that
/// shared the target directory: cargo judges freshness by file times, so
/// it can run a binary built elsewhere, which then reads that checkout's
/// files (or none, once it is removed).
#[test]
fn test_binary_was_built_from_this_checkout() {
    if let Ok(now) = std::env::var("CARGO_MANIFEST_DIR") {
        assert_eq!(
            now,
            env!("CARGO_MANIFEST_DIR"),
            "stale test binary from another checkout; rebuild with a target directory of its own"
        );
    }
}

/// The next steps are three fixed lines: the version installed, the
/// guided setup (which applies the configuration, registers the approval
/// key and adds the person to the group), and `pezate help` for
/// configuring by hand, upgrades and removal. INSTALL.md has those
/// sections and lines too.
#[test]
fn install_pezate_next_steps_run_the_guided_setup() {
    let next = &GET[GET.find("next_steps() {").unwrap()..];
    let next = &next[..next.find("\n}\n").unwrap()];
    let said: Vec<&str> = next
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("say "))
        .collect();
    // The same words as the one sentence, broken once.
    assert_eq!(NEXT_RUN_SHOWN.replace('\n', " "), NEXT_RUN);
    assert_eq!(
        said,
        [
            "say \"\"",
            "say \"== Next steps ==\"",
            "say \"\"",
            "say \"pezate $now is installed.\"",
            "say \"pezate is installed.\"",
            "say \"\"",
            &format!("say \"{}\"", NEXT_RUN_SHOWN.split('\n').next().unwrap()),
            &format!("say \"{}\"", NEXT_RUN_SHOWN.split('\n').nth(1).unwrap()),
            "say \"\"",
            &format!("say \"{NEXT_DETAILS}\""),
        ]
    );
    for bad in [
        "sudo pezate-config-apply",
        "usermod",
        "Register the SSH public key",
        "id -nG",
    ] {
        assert!(!next.contains(bad), "{bad}");
    }
    assert!(INSTALL_MD.contains("\n## After installing\n"));
    assert!(INSTALL_MD.contains("\n## Configure by hand\n"));
    let after = &INSTALL_MD[INSTALL_MD.find("\n## After installing\n").unwrap()..];
    let after = &after[..after.find("\n## Configure by hand\n").unwrap()];
    for line in [
        "sudo apt update && sudo apt upgrade",
        "sudo apt purge pezate",
        &format!("sudo rm {SOURCES} {PREFS} {KEYRING}"),
    ] {
        assert!(after.contains(line), "{line}");
    }
}
