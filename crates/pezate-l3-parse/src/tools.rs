// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Fixed tables of names: the tools a script may run, the builtins that are
//! refused in command position, and the variables that may be exported.

/// The external tools a script may run by name, sorted.
///
/// This step keeps the table small. A tool is left out when one of its
/// options can run another program or a shell string (for example `sed`
/// with `e`, `awk` with `system()`, `find -exec`, `xargs`, `env`, `sort
/// --compress-program`, `install --strip-program`, `tar --to-command`,
/// `rpm --eval`), when it is an interpreter or a shell, when it reaches the
/// network. `test` and `[` are read by the parser itself (step 4). Every
/// tool here has a rule (step 6, the private `rules` module): a positive
/// list of options, verbs and operand shapes, so that hook and
/// configuration options (`apt-get -o DPkg::Pre-Invoke=...`, `dpkg
/// --pre-invoke=...`, `dnf --setopt=...`, `systemctl --root=...`) and
/// everything else not listed are refused.
pub const TOOLS: &[&str] = &[
    "apt",
    "apt-get",
    "cat",
    "chgrp",
    "chmod",
    "chown",
    "cmp",
    "cp",
    "cut",
    "dnf",
    "dpkg",
    "false",
    "grep",
    "head",
    "id",
    "ln",
    "ls",
    "mkdir",
    "mv",
    "readlink",
    "realpath",
    "rm",
    "rmdir",
    "sha256sum",
    "sleep",
    "stat",
    "systemctl",
    "tail",
    "tee",
    "touch",
    "tr",
    "true",
    "uniq",
    "wc",
];

/// Tools of [`TOOLS`] whose operands (unit names, package names, verbs)
/// are commonly written after the options without `--`, sorted. For these
/// only, an argument before `--` may be one variable alone, if every
/// assignment of that variable in the script is a literal that does not
/// start with `-` (so the value can never carry an option). For every other
/// tool a value known only at run time must come after `--`.
pub const OPERANDS_WITHOUT_END_OF_OPTIONS: &[&str] = &["apt", "apt-get", "dnf", "systemctl"];

/// Builtins refused in command position (and only there: `systemctl enable
/// nginx` is fine). `set`, `declare`, `echo`, `printf`, `bash -c` and
/// `sh -c` have their own rules.
pub const FORBIDDEN_COMMANDS: &[&str] = &[
    ".", "alias", "builtin", "command", "enable", "eval", "exec", "shopt", "source", "trap",
];

/// The variables that `export` may set, each with a fixed value rule.
pub const EXPORT_NAMES: &[&str] = &["DEBIAN_FRONTEND", "LANG", "LC_ALL", "TZ"];

/// Names whose assignment is refused: they change how the shell or the
/// tools it starts behave. Other names outside `[a-z][a-z0-9_]*` are
/// unsupported rather than refused.
pub(crate) const DANGEROUS_NAMES: &[&str] = &[
    "ALL_PROXY",
    "BASHOPTS",
    "BASH_ENV",
    "CDPATH",
    "ENV",
    "FTP_PROXY",
    "FUNCNEST",
    "GCONV_PATH",
    "GLOBIGNORE",
    "HISTFILE",
    "HOME",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "IFS",
    "LOCPATH",
    "NLSPATH",
    "NO_PROXY",
    "OPTARG",
    "OPTIND",
    "PATH",
    "POSIXLY_CORRECT",
    "PROMPT_COMMAND",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "SHELL",
    "SHELLOPTS",
    "TMOUT",
    "TMPDIR",
    "all_proxy",
    "ftp_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

/// Prefixes of refused names (`LD_PRELOAD`, `BASH_XTRACEFD`, ...).
pub(crate) const DANGEROUS_PREFIXES: &[&str] = &["LD_", "BASH"];

/// The words that start a compound command (step 3). `function` has its
/// own reason.
pub(crate) const COMPOUND_WORDS: &[&str] = &["case", "for", "if", "until", "while"];

/// Other reserved words, not accepted in command position.
pub(crate) const RESERVED_WORDS: &[&str] = &[
    "coproc", "do", "done", "elif", "else", "esac", "fi", "in", "select", "then", "time",
];

/// The bash builtins (bash 5.2, `enable -a` and `help`), sorted. A function
/// must not be named like one of them, nor like a tool of [`TOOLS`] or a
/// reserved word.
pub(crate) const BUILTINS: &[&str] = &[
    "alias",
    "bg",
    "bind",
    "break",
    "builtin",
    "caller",
    "cd",
    "command",
    "compgen",
    "complete",
    "compopt",
    "continue",
    "declare",
    "dirs",
    "disown",
    "echo",
    "enable",
    "eval",
    "exec",
    "exit",
    "export",
    "false",
    "fc",
    "fg",
    "getopts",
    "hash",
    "help",
    "history",
    "jobs",
    "kill",
    "let",
    "local",
    "logout",
    "mapfile",
    "popd",
    "printf",
    "pushd",
    "pwd",
    "read",
    "readarray",
    "readonly",
    "return",
    "set",
    "shift",
    "shopt",
    "source",
    "suspend",
    "test",
    "times",
    "trap",
    "true",
    "type",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "wait",
];

/// Commands outside the tool table that a reader of the procedure would
/// still take for the real program, sorted: shells, interpreters, privilege
/// tools and the tools left out of [`TOOLS`] on purpose. A function must not
/// be named like one of them either (`sudo() { ...; }` would make
/// `sudo apt-get ...` read as something it is not). This crate's choice.
pub(crate) const SHADOW_NAMES: &[&str] = &[
    "awk",
    "bash",
    "busybox",
    "curl",
    "dash",
    "doas",
    "env",
    "find",
    "install",
    "ksh",
    "nc",
    "perl",
    "pkexec",
    "python",
    "python3",
    "rpm",
    "ruby",
    "runuser",
    "sed",
    "setsid",
    "sh",
    "ssh",
    "su",
    "sudo",
    "systemd-run",
    "tar",
    "timeout",
    "wget",
    "xargs",
    "zsh",
];

/// Whether a function name would hide a command, a builtin or a reserved
/// word.
pub(crate) fn shadows(name: &str) -> bool {
    TOOLS.contains(&name)
        || BUILTINS.contains(&name)
        || SHADOW_NAMES.contains(&name)
        || FORBIDDEN_COMMANDS.contains(&name)
        || COMPOUND_WORDS.contains(&name)
        || RESERVED_WORDS.contains(&name)
        || name == "function"
}

pub(crate) fn is_dangerous(name: &str) -> bool {
    DANGEROUS_NAMES.contains(&name) || DANGEROUS_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// The value rule for an exported name.
pub(crate) fn export_value_ok(name: &str, value: &str) -> bool {
    match name {
        "DEBIAN_FRONTEND" => value == "noninteractive",
        "LANG" | "LC_ALL" => value == "C" || value == "C.UTF-8" || is_locale(value),
        "TZ" => value == "UTC" || is_area_city(value),
        _ => false,
    }
}

/// `[a-z]{2}_[A-Z]{2}.UTF-8`
fn is_locale(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 11
        && b.get(..2)
            .is_some_and(|s| s.iter().all(u8::is_ascii_lowercase))
        && b.get(2) == Some(&b'_')
        && b.get(3..5)
            .is_some_and(|s| s.iter().all(u8::is_ascii_uppercase))
        && b.get(5..) == Some(b".UTF-8")
}

/// `[A-Za-z_]+/[A-Za-z_]+`
fn is_area_city(v: &str) -> bool {
    let part = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_');
    v.split_once('/')
        .is_some_and(|(area, city)| part(area) && part(city))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn tables_are_sorted_and_disjoint() {
        for t in [
            TOOLS,
            OPERANDS_WITHOUT_END_OF_OPTIONS,
            FORBIDDEN_COMMANDS,
            EXPORT_NAMES,
            DANGEROUS_NAMES,
            BUILTINS,
            SHADOW_NAMES,
        ] {
            assert!(t.windows(2).all(|w| w[0] < w[1]), "{t:?}");
        }
        for t in OPERANDS_WITHOUT_END_OF_OPTIONS {
            assert!(TOOLS.contains(t), "{t}");
        }
        for t in TOOLS {
            assert!(!FORBIDDEN_COMMANDS.contains(t));
            assert!(!COMPOUND_WORDS.contains(t) && !RESERVED_WORDS.contains(t));
        }
        for n in EXPORT_NAMES {
            assert!(!is_dangerous(n));
        }
        for n in FORBIDDEN_COMMANDS.iter().filter(|n| **n != ".") {
            assert!(BUILTINS.contains(n), "{n}");
        }
        for n in [
            "echo", "printf", "set", "test", "true", "false", "exit", "local",
        ] {
            assert!(shadows(n), "{n}");
        }
        assert!(!shadows("restart_app"));
    }

    #[test]
    fn export_values() {
        assert!(export_value_ok("DEBIAN_FRONTEND", "noninteractive"));
        assert!(!export_value_ok("DEBIAN_FRONTEND", "dialog"));
        for ok in ["C", "C.UTF-8", "en_US.UTF-8", "ja_JP.UTF-8"] {
            assert!(export_value_ok("LANG", ok), "{ok}");
            assert!(export_value_ok("LC_ALL", ok), "{ok}");
        }
        for bad in [
            "",
            "POSIX",
            "en_US",
            "en_US.utf8",
            "EN_us.UTF-8",
            "en_US.UTF-8x",
            "c",
        ] {
            assert!(!export_value_ok("LANG", bad), "{bad}");
        }
        for ok in ["UTC", "Asia/Tokyo", "America/New_York"] {
            assert!(export_value_ok("TZ", ok), "{ok}");
        }
        for bad in [
            "",
            "utc",
            "Asia/",
            "/Tokyo",
            "America/Argentina/Salta",
            "Etc/GMT+9",
            ":/x",
        ] {
            assert!(!export_value_ok("TZ", bad), "{bad}");
        }
        assert!(!export_value_ok("PATH", "/bin"));
    }
}
