// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Per-tool rules: for every tool of [`crate::TOOLS`], the options, verbs
//! and operands that are accepted. Everything is a positive list; anything
//! else is refused.
//!
//! - An option is accepted only in a spelling listed for the tool. Long
//!   options are matched exactly, so an abbreviation (`--roo` for `--root`,
//!   which getopt and argparse would accept) is refused as well.
//! - Short options without an argument may be clustered (`-rf`) only for
//!   tools that use getopt; for apt, apt-get, dpkg and dnf each option
//!   stands alone.
//! - An option with an argument takes it as the next word (short options,
//!   `head -n 5`) or after `=` (long options, `--mode=0755`), never joined
//!   (`-n5`) and never in a cluster. The argument is one literal of a fixed
//!   shape.
//! - Tools with verbs (apt, apt-get, dnf, systemctl) take a literal verb from
//!   a fixed list as their first operand; dpkg takes exactly one action
//!   option from a fixed list. Each verb fixes how many operands follow and
//!   their shape.
//! - Operands that name a package or a unit are literals of a fixed shape,
//!   or one variable alone whose every assignment is such a literal
//!   (checked once the whole script is read). File operands may be any
//!   value; the extraction ([`crate::effects`]) flags the ones that are not
//!   absolute literals.
//!
//! The parser applies these rules to every tool command, and the
//! extraction reads the operands through the same classification.

use crate::ast::{Arg, Part, Value};
use crate::Reason;

/// The shape an operand or an option argument must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Shape {
    /// Any value, known only at run time included (file names, patterns,
    /// data).
    Any,
    /// One literal, any text.
    Literal,
    /// `^[0-9]{1,18}$`
    Int,
    /// `^\+?[0-9]{1,18}$` (`tail -n +5`).
    TailCount,
    /// A file mode without setuid, setgid or sticky bits (see [`mode_ok`]).
    Mode,
    /// `user`, `user:group` or `:group`, each a name or a number.
    Owner,
    /// A group name or number.
    Group,
    /// A Debian package name, optionally `=version` (see [`deb_package_ok`]).
    DebPackage,
    /// An RPM package name or `name-version-release` (see
    /// [`rpm_package_ok`]).
    RpmPackage,
    /// A systemd unit name (see [`unit_ok`]), for verbs that only query.
    Unit,
    /// A unit name for a verb that may start the unit (`start`,
    /// `restart`, `reload`, ...): not a refused unit and not a
    /// never-start unit (see [`unit_may_start`]).
    UnitStart,
    /// A unit name for a verb that stops it (`stop`): not a
    /// refused unit, not a target and not a protected-stop unit (see
    /// [`unit_may_stop`]).
    UnitStop,
    /// `Name` or `Name,Name,...` for `systemctl show --property=`.
    Properties,
    /// `^[0-9]{1,6}(\.[0-9]{1,3})?[smh]?$` for `sleep`.
    Duration,
    /// `lt le eq ne ge gt` for `dpkg --compare-versions`.
    VersionOp,
    /// An advisory id for `dnf --advisory=`.
    Advisory,
    /// `CVE-YYYY-NNNN` for `dnf --cve=`.
    Cve,
    /// A `cut` list: `[0-9,-]`, 1 to 64 characters.
    FieldList,
    /// Exactly one character (`cut -d`).
    Char,
}

impl Shape {
    /// Whether one variable alone may stand here, its literal assignments
    /// checked against the shape once the whole script is read.
    pub(crate) const fn defers(self) -> bool {
        matches!(
            self,
            Shape::DebPackage
                | Shape::RpmPackage
                | Shape::Unit
                | Shape::UnitStart
                | Shape::UnitStop
        )
    }

    /// Whether the verb this operand belongs to changes the state of the
    /// unit: a value known only at run time is then refused outright.
    pub(crate) const fn changes_unit(self) -> bool {
        matches!(self, Shape::UnitStart | Shape::UnitStop)
    }

    /// Whether a literal has this shape.
    pub(crate) fn lit_ok(self, s: &str) -> bool {
        match self {
            Shape::Any | Shape::Literal => true,
            Shape::Int => digits(s, 1, 18),
            Shape::TailCount => digits(s.strip_prefix('+').unwrap_or(s), 1, 18),
            Shape::Mode => mode_ok(s),
            Shape::Owner => owner_ok(s),
            Shape::Group => account_ok(s),
            Shape::DebPackage => deb_package_ok(s),
            Shape::RpmPackage => rpm_package_ok(s),
            Shape::Unit => unit_ok(s),
            Shape::UnitStart => unit_ok(s) && unit_may_start(s),
            Shape::UnitStop => unit_ok(s) && unit_may_stop(s),
            Shape::Properties => {
                s.len() <= 256
                    && s.split(',').all(|p| {
                        p.bytes().next().is_some_and(|c| c.is_ascii_uppercase())
                            && p.bytes().all(|c| c.is_ascii_alphanumeric())
                    })
            }
            Shape::Duration => duration_ok(s),
            Shape::VersionOp => matches!(s, "lt" | "le" | "eq" | "ne" | "ge" | "gt"),
            Shape::Advisory => {
                (1..=64).contains(&s.len())
                    && s.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
                    && s.bytes().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, b':' | b'.' | b'_' | b'-')
                    })
            }
            Shape::Cve => s.strip_prefix("CVE-").is_some_and(|r| {
                r.split_once('-')
                    .is_some_and(|(y, n)| digits(y, 4, 4) && digits(n, 4, 8))
            }),
            Shape::FieldList => {
                (1..=64).contains(&s.len())
                    && s.bytes()
                        .all(|c| c.is_ascii_digit() || c == b',' || c == b'-')
            }
            Shape::Char => s.len() == 1,
        }
    }

    /// Whether a value known only at run time may stand here (a literal is
    /// still checked): file names and the like, and the `sleep` duration,
    /// which arithmetic often computes.
    pub(crate) const fn dynamic_ok(self) -> bool {
        matches!(self, Shape::Any | Shape::Duration)
    }

    /// The reason when a value does not have this shape.
    pub(crate) const fn reason(self) -> Reason {
        match self {
            Shape::Mode => Reason::ToolMode,
            _ => Reason::ToolOperand,
        }
    }

    /// The reason when the literal `s` does not have this shape: a
    /// well-formed unit name that the verb may not touch gets its own
    /// reason.
    pub(crate) fn lit_reason(self, s: &str) -> Reason {
        if self.changes_unit() && unit_ok(s) {
            Reason::ToolUnitRefused
        } else {
            self.reason()
        }
    }
}

fn digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit())
}

/// A file mode, for `chmod` and `mkdir -m`.
///
/// - Numeric: three octal digits, or four with a leading `0`. A first digit
///   of 1 to 7 (sticky, setgid, setuid) is refused; so are fewer than three
///   or more than four digits.
/// - Symbolic: clauses joined by `,`, each `[ugoa]*` followed by one or
///   more `[-+=][rwxX]*`. The permissions `s` and `t`, and copying
///   permissions from another class (`g=u`), are refused.
pub(crate) fn mode_ok(s: &str) -> bool {
    if s.bytes().next().is_some_and(|c| c.is_ascii_digit()) {
        let b = s.as_bytes();
        return (b.len() == 3 || (b.len() == 4 && b.first() == Some(&b'0')))
            && b.iter().all(|c| (b'0'..=b'7').contains(c));
    }
    !s.is_empty()
        && s.split(',').all(|clause| {
            let ops = clause.trim_start_matches(['u', 'g', 'o', 'a']);
            let mut saw_op = false;
            for c in ops.bytes() {
                match c {
                    b'+' | b'-' | b'=' => saw_op = true,
                    b'r' | b'w' | b'x' | b'X' if saw_op => {}
                    _ => return false,
                }
            }
            saw_op
        })
}

/// A user or group: `[a-z_][a-z0-9_-]{0,31}` or `[0-9]{1,10}`.
fn account_ok(s: &str) -> bool {
    if s.bytes().next().is_some_and(|c| c.is_ascii_digit()) {
        return digits(s, 1, 10);
    }
    (1..=32).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// `user`, `user:group` or `:group`.
fn owner_ok(s: &str) -> bool {
    match s.split_once(':') {
        None => account_ok(s),
        Some(("", group)) => account_ok(group),
        Some((user, group)) => account_ok(user) && account_ok(group),
    }
}

/// A Debian package name (policy 5.6.1: lowercase letters, digits, `+`,
/// `-`, `.`, at least two characters, starting with a letter or digit),
/// not ending with `-` (which apt reads as "remove"), optionally followed
/// by `=version`, the version starting with a digit and made of
/// `[A-Za-z0-9.+~:-]`. Architecture qualifiers (`:amd64`), release
/// selectors (`/bookworm`), file names, patterns and globs are refused.
pub(crate) fn deb_package_ok(s: &str) -> bool {
    let (name, version) = match s.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (s, None),
    };
    let name_ok = (2..=128).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !name.ends_with('-')
        && name.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.')
        });
    let version_ok = version.is_none_or(|v| {
        (1..=128).contains(&v.len())
            && v.bytes().next().is_some_and(|c| c.is_ascii_digit())
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~' | b':' | b'-'))
    });
    name_ok && version_ok
}

/// An RPM package name, or `name-version-release`, or with `.arch`:
/// `[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}`. Epochs (`:`), file names and
/// provides (`/`), groups (`@`), URLs and globs are refused.
pub(crate) fn rpm_package_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'+' | b'-'))
}

/// A systemd unit name: `[A-Za-z0-9][A-Za-z0-9:_.@-]{0,254}`. Paths (which
/// `enable` would link and `status` would map to a unit), escapes (`\x2d`)
/// and patterns are refused.
pub(crate) fn unit_ok(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'@' | b'-'))
}

/// Whether a verb that may start a unit may be applied to `unit`: not a
/// refused unit (`pezate_unit_policy::is_refused_unit`) and not a
/// never-start unit (`pezate_unit_policy::is_never_start_unit`:
/// `debug-shell.service`, emergency and rescue, any `*.target`).
pub(crate) fn unit_may_start(unit: &str) -> bool {
    !pezate_unit_policy::is_refused_unit(unit) && !pezate_unit_policy::is_never_start_unit(unit)
}

/// Whether a verb that stops a unit (`stop`) may be applied to `unit`:
/// not a refused unit, not a
/// target (stopping a target can pull down every unit bound to it; this
/// crate's choice), and not a protected-stop unit
/// (`pezate_unit_policy::is_protected_stop_unit`: remote and console
/// entry, the network, the firewall and the like, the same list the
/// planner, the executor's two checks and the D-Bus layer use).
pub(crate) fn unit_may_stop(unit: &str) -> bool {
    !pezate_unit_policy::is_refused_unit(unit)
        && !pezate_unit_policy::is_target(unit)
        && !pezate_unit_policy::is_protected_stop_unit(unit)
}

/// `^[0-9]{1,6}(\.[0-9]{1,3})?[smh]?$`. `infinity` is refused.
fn duration_ok(s: &str) -> bool {
    let s = s.strip_suffix(['s', 'm', 'h']).unwrap_or(s);
    match s.split_once('.') {
        Some((a, b)) => digits(a, 1, 6) && digits(b, 1, 3),
        None => digits(s, 1, 6),
    }
}

/// What the operands of a command do, for the extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Nothing the extraction lists (data, patterns, names).
    Read,
    /// Every operand after the leading ones is a file that is read (or
    /// whose metadata or listing is read). For `grep`, the first operand
    /// is the pattern unless `-e` gives it. A lone `-` is standard input.
    ReadFiles,
    /// Every operand after the leading ones is written (created, changed
    /// or removed).
    Write,
    /// The last operand is written (`cp`).
    CopyTo,
    /// Every operand is written: the sources are removed, the last is
    /// created (`mv`).
    Move,
    /// The last operand is a link that is created (`ln`).
    LinkName,
    /// Every operand is a package.
    Package,
    /// Every operand is a unit.
    Unit,
}

/// What a package or unit verb without operands means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Empty {
    /// Nothing is listed.
    Nothing,
    /// The verb applies to everything (`apt-get update`).
    All,
    /// As [`Empty::All`], and every installed package may change
    /// (`apt-get upgrade`): flagged.
    AllPackages,
}

/// The operands of a command or of a verb.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Operands {
    /// The shapes of the first operands (a mode, an owner, a pattern).
    pub(crate) lead: &'static [Shape],
    /// The shape of the operands after the leading ones.
    pub(crate) rest: Shape,
    /// The least number of operands, leading ones included.
    pub(crate) min: usize,
    /// The greatest number of operands, leading ones included.
    pub(crate) max: usize,
    /// What the operands after the leading ones are.
    pub(crate) role: Role,
    /// What the command means with no operand of [`Operands::role`].
    pub(crate) empty: Empty,
}

const MANY: usize = usize::MAX;

const fn ops(min: usize, max: usize, rest: Shape, role: Role) -> Operands {
    Operands {
        lead: &[],
        rest,
        min,
        max,
        role,
        empty: Empty::Nothing,
    }
}

const fn ops_lead(lead: &'static [Shape], min: usize, rest: Shape, role: Role) -> Operands {
    Operands {
        lead,
        rest,
        min,
        max: MANY,
        role,
        empty: Empty::Nothing,
    }
}

const fn ops_empty(min: usize, max: usize, rest: Shape, role: Role, empty: Empty) -> Operands {
    Operands {
        lead: &[],
        rest,
        min,
        max,
        role,
        empty,
    }
}

/// A verb (the first operand) or, for dpkg, an action option.
#[derive(Debug)]
pub(crate) struct Verb {
    /// How it is written.
    pub(crate) spell: &'static str,
    /// The name listed by the extraction.
    pub(crate) name: &'static str,
    /// The operands after it.
    pub(crate) ops: Operands,
}

const fn verb(spell: &'static str, ops: Operands) -> Verb {
    Verb {
        spell,
        name: spell,
        ops,
    }
}

const fn action(spell: &'static str, name: &'static str, ops: Operands) -> Verb {
    Verb { spell, name, ops }
}

/// How a tool is called.
#[derive(Debug)]
pub(crate) enum Form {
    /// Options and operands, no verb.
    Plain(Operands),
    /// The first operand is a verb from the list.
    Verbs(&'static [Verb]),
    /// Exactly one option of the list is the action (dpkg).
    Actions(&'static [Verb]),
}

/// The rule for one tool.
#[derive(Debug)]
pub(crate) struct ToolRule {
    /// The tool, as in [`crate::TOOLS`].
    pub(crate) name: &'static str,
    /// Options without an argument, in every accepted spelling.
    pub(crate) flags: &'static [&'static str],
    /// Whether the one-letter options of [`ToolRule::flags`] may be
    /// clustered (`-rf`).
    pub(crate) cluster: bool,
    /// Options whose argument is the next word.
    pub(crate) next_arg: &'static [(&'static str, Shape)],
    /// Long options written `--name=value`.
    pub(crate) eq_arg: &'static [(&'static str, Shape)],
    /// One of these options must be given (empty: none is required).
    pub(crate) requires: &'static [&'static str],
    /// The options that make the written operands whole trees (`-R`).
    pub(crate) tree: &'static [&'static str],
    /// The verbs or operands.
    pub(crate) form: Form,
}

const APT_FLAGS: &[&str] = &[
    "--assume-yes",
    "--dry-run",
    "--no-install-recommends",
    "--only-upgrade",
    "--quiet",
    "--simulate",
    "--yes",
    "-q",
    "-qq",
    "-s",
    "-y",
];

const APT_VERBS: &[Verb] = &[
    verb("install", ops(1, MANY, Shape::DebPackage, Role::Package)),
    verb(
        "update",
        ops_empty(0, 0, Shape::DebPackage, Role::Package, Empty::All),
    ),
    verb(
        "upgrade",
        ops_empty(0, 0, Shape::DebPackage, Role::Package, Empty::AllPackages),
    ),
];

const CHOWN_FLAGS: &[&str] = &[
    "--changes",
    "--no-dereference",
    "--preserve-root",
    "--quiet",
    "--recursive",
    "--silent",
    "--verbose",
    "-R",
    "-c",
    "-f",
    "-h",
    "-v",
];

/// systemctl verbs that only query units.
const SYSTEMCTL_UNIT_VERBS: Operands = ops(1, MANY, Shape::Unit, Role::Unit);
/// systemctl verbs that may start units (see [`unit_may_start`]).
const SYSTEMCTL_START_VERBS: Operands = ops(1, MANY, Shape::UnitStart, Role::Unit);
/// systemctl verbs that stop units (see [`unit_may_stop`]).
const SYSTEMCTL_STOP_VERBS: Operands = ops(1, MANY, Shape::UnitStop, Role::Unit);

/// systemctl verbs that change unit files, which units are enabled, or
/// the state of the service manager itself, as the systemctl(1) manual
/// describes them. A script never runs them: the service manager is not
/// reachable where scripts run, and enabling or disabling a unit is not a
/// script step for now. They are refused with
/// [`Reason::SystemctlVerbRefused`], wherever the verb stands among the
/// options, so that the planner learns why. Any other verb that is not in
/// the rule of systemctl is refused with [`Reason::ToolVerb`]. Sorted.
pub(crate) const SYSTEMCTL_REFUSED_VERBS: &[&str] = &[
    "add-requires",
    "add-wants",
    "bind",
    "clean",
    "daemon-reexec",
    "daemon-reload",
    "default",
    "disable",
    "edit",
    "emergency",
    "enable",
    "exit",
    "freeze",
    "halt",
    "hibernate",
    "hybrid-sleep",
    "import-environment",
    "isolate",
    "kexec",
    "kill",
    "link",
    "log-level",
    "log-target",
    "mask",
    "mount-image",
    "poweroff",
    "preset",
    "preset-all",
    "reboot",
    "reenable",
    "rescue",
    "reset-failed",
    "revert",
    "service-log-level",
    "service-log-target",
    "service-watchdogs",
    "set-default",
    "set-environment",
    "set-property",
    "sleep",
    "soft-reboot",
    "suspend",
    "suspend-then-hibernate",
    "switch-root",
    "thaw",
    "unmask",
    "unset-environment",
];

/// The first value among the arguments of a systemctl command, if it is one
/// of [`SYSTEMCTL_REFUSED_VERBS`]: the index of the argument.
///
/// No option of the rule of systemctl takes its argument as the next word,
/// so the first value is the verb. An option outside the rule that would
/// take the next word (`-H host`) makes the first value something else; the
/// command is then refused for that option, so this check only ever
/// refuses more.
fn systemctl_refused_verb(args: &[Arg]) -> Option<usize> {
    let (i, v) = args.iter().enumerate().find_map(|(i, a)| match a {
        Arg::Value(v) => Some((i, v)),
        _ => None,
    })?;
    only_lit(v)
        .filter(|t| SYSTEMCTL_REFUSED_VERBS.contains(t))
        .map(|_| i)
}

/// The rules, sorted by tool name, one for every tool of [`crate::TOOLS`].
pub(crate) const RULES: &[ToolRule] = &[
    ToolRule {
        name: "apt",
        flags: APT_FLAGS,
        cluster: false,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Verbs(APT_VERBS),
    },
    ToolRule {
        name: "apt-get",
        flags: APT_FLAGS,
        cluster: false,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Verbs(APT_VERBS),
    },
    ToolRule {
        name: "cat",
        flags: &["-A", "-E", "-T", "-n", "-s"],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "chgrp",
        flags: CHOWN_FLAGS,
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &["--recursive", "-R"],
        form: Form::Plain(ops_lead(&[Shape::Group], 2, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "chmod",
        flags: &[
            "--changes",
            "--preserve-root",
            "--quiet",
            "--recursive",
            "--silent",
            "--verbose",
            "-R",
            "-c",
            "-f",
            "-v",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &["--recursive", "-R"],
        form: Form::Plain(ops_lead(&[Shape::Mode], 2, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "chown",
        flags: CHOWN_FLAGS,
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &["--recursive", "-R"],
        form: Form::Plain(ops_lead(&[Shape::Owner], 2, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "cmp",
        flags: &["--quiet", "--silent", "-b", "-l", "-s"],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, 2, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "cp",
        flags: &[
            "--archive",
            "--force",
            "--no-clobber",
            "--no-target-directory",
            "--recursive",
            "--verbose",
            "-P",
            "-R",
            "-T",
            "-a",
            "-d",
            "-f",
            "-n",
            "-p",
            "-r",
            "-v",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &["--archive", "--recursive", "-R", "-a", "-r"],
        form: Form::Plain(ops(2, 2, Shape::Any, Role::CopyTo)),
    },
    ToolRule {
        name: "cut",
        flags: &["--only-delimited", "-s"],
        cluster: false,
        next_arg: &[
            ("-b", Shape::FieldList),
            ("-c", Shape::FieldList),
            ("-d", Shape::Char),
            ("-f", Shape::FieldList),
        ],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "dnf",
        flags: &[
            "--assumeyes",
            "--quiet",
            "--refresh",
            "--security",
            "-q",
            "-y",
        ],
        cluster: false,
        next_arg: &[],
        eq_arg: &[("--advisory", Shape::Advisory), ("--cve", Shape::Cve)],
        requires: &[],
        tree: &[],
        form: Form::Verbs(&[
            verb(
                "check-update",
                ops(0, MANY, Shape::RpmPackage, Role::Package),
            ),
            verb("install", ops(1, MANY, Shape::RpmPackage, Role::Package)),
            verb(
                "makecache",
                ops_empty(0, 0, Shape::RpmPackage, Role::Package, Empty::All),
            ),
            verb(
                "upgrade",
                ops_empty(
                    0,
                    MANY,
                    Shape::RpmPackage,
                    Role::Package,
                    Empty::AllPackages,
                ),
            ),
        ]),
    },
    ToolRule {
        name: "dpkg",
        flags: &[],
        cluster: false,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Actions(&[
            action(
                "--compare-versions",
                "compare-versions",
                Operands {
                    lead: &[Shape::Any, Shape::VersionOp, Shape::Any],
                    rest: Shape::Any,
                    min: 3,
                    max: 3,
                    role: Role::Read,
                    empty: Empty::Nothing,
                },
            ),
            action(
                "--list",
                "list",
                ops(0, MANY, Shape::DebPackage, Role::Package),
            ),
            action(
                "--listfiles",
                "listfiles",
                ops(1, MANY, Shape::DebPackage, Role::Package),
            ),
            action(
                "--print-architecture",
                "print-architecture",
                ops(0, 0, Shape::Any, Role::Read),
            ),
            action("--search", "search", ops(1, MANY, Shape::Any, Role::Read)),
            action(
                "--status",
                "status",
                ops(1, MANY, Shape::DebPackage, Role::Package),
            ),
            action(
                "-L",
                "listfiles",
                ops(1, MANY, Shape::DebPackage, Role::Package),
            ),
            action("-S", "search", ops(1, MANY, Shape::Any, Role::Read)),
            action("-l", "list", ops(0, MANY, Shape::DebPackage, Role::Package)),
            action(
                "-s",
                "status",
                ops(1, MANY, Shape::DebPackage, Role::Package),
            ),
        ]),
    },
    ToolRule {
        name: "false",
        flags: &[],
        cluster: false,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::Read)),
    },
    ToolRule {
        name: "grep",
        flags: &[
            "--count",
            "--extended-regexp",
            "--files-with-matches",
            "--fixed-strings",
            "--ignore-case",
            "--invert-match",
            "--line-number",
            "--line-regexp",
            "--no-filename",
            "--no-messages",
            "--quiet",
            "--silent",
            "--with-filename",
            "--word-regexp",
            "-E",
            "-F",
            "-H",
            "-c",
            "-h",
            "-i",
            "-l",
            "-n",
            "-q",
            "-s",
            "-v",
            "-w",
            "-x",
        ],
        cluster: true,
        next_arg: &[("-e", Shape::Literal), ("-m", Shape::Int)],
        eq_arg: &[("--max-count", Shape::Int)],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "head",
        flags: &["--quiet", "--silent", "-q"],
        cluster: true,
        next_arg: &[("-c", Shape::Int), ("-n", Shape::Int)],
        eq_arg: &[("--bytes", Shape::Int), ("--lines", Shape::Int)],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "id",
        flags: &[
            "--group", "--groups", "--name", "--user", "-G", "-g", "-n", "-u",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, 1, Shape::Literal, Role::Read)),
    },
    ToolRule {
        name: "ln",
        flags: &[
            "--force",
            "--no-dereference",
            "--no-target-directory",
            "--symbolic",
            "--verbose",
            "-T",
            "-f",
            "-n",
            "-s",
            "-v",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &["-s", "--symbolic"],
        tree: &[],
        form: Form::Plain(ops(2, 2, Shape::Any, Role::LinkName)),
    },
    ToolRule {
        name: "ls",
        flags: &["-1", "-A", "-a", "-d", "-h", "-l", "-n"],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "mkdir",
        flags: &["--parents", "--verbose", "-p", "-v"],
        cluster: true,
        next_arg: &[("-m", Shape::Mode)],
        eq_arg: &[("--mode", Shape::Mode)],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, MANY, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "mv",
        flags: &[
            "--force",
            "--no-clobber",
            "--no-target-directory",
            "--verbose",
            "-T",
            "-f",
            "-n",
            "-v",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(2, 2, Shape::Any, Role::Move)),
    },
    ToolRule {
        name: "readlink",
        flags: &[
            "--canonicalize",
            "--canonicalize-existing",
            "--canonicalize-missing",
            "--no-newline",
            "--quiet",
            "--silent",
            "-e",
            "-f",
            "-m",
            "-n",
            "-q",
            "-s",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "realpath",
        flags: &[
            "--canonicalize-existing",
            "--canonicalize-missing",
            "--no-symlinks",
            "--quiet",
            "--strip",
            "-e",
            "-m",
            "-q",
            "-s",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "rm",
        flags: &[
            "--dir",
            "--force",
            "--one-file-system",
            "--preserve-root",
            "--recursive",
            "--verbose",
            "-R",
            "-d",
            "-f",
            "-r",
            "-v",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &["--recursive", "-R", "-r"],
        form: Form::Plain(ops(1, MANY, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "rmdir",
        flags: &["--ignore-fail-on-non-empty", "--verbose", "-v"],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, MANY, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "sha256sum",
        flags: &[
            "--binary", "--check", "--quiet", "--status", "--strict", "--text", "--warn", "-b",
            "-c", "-t", "-w",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "sleep",
        flags: &[],
        cluster: false,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(Operands {
            lead: &[Shape::Duration],
            rest: Shape::Duration,
            min: 1,
            max: 1,
            role: Role::Read,
            empty: Empty::Nothing,
        }),
    },
    ToolRule {
        name: "stat",
        flags: &["--dereference", "--terse", "-L", "-t"],
        cluster: true,
        next_arg: &[("-c", Shape::Literal)],
        eq_arg: &[("--format", Shape::Literal)],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "systemctl",
        flags: &[
            "--no-ask-password",
            "--no-pager",
            "--now",
            "--quiet",
            "--value",
            "-q",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[("--property", Shape::Properties)],
        requires: &[],
        tree: &[],
        form: Form::Verbs(&[
            verb("is-active", SYSTEMCTL_UNIT_VERBS),
            verb("is-enabled", SYSTEMCTL_UNIT_VERBS),
            verb("is-failed", SYSTEMCTL_UNIT_VERBS),
            verb("reload", SYSTEMCTL_START_VERBS),
            verb("reload-or-restart", SYSTEMCTL_START_VERBS),
            verb("restart", SYSTEMCTL_START_VERBS),
            verb("show", SYSTEMCTL_UNIT_VERBS),
            verb("start", SYSTEMCTL_START_VERBS),
            verb("status", SYSTEMCTL_UNIT_VERBS),
            verb("stop", SYSTEMCTL_STOP_VERBS),
            verb("try-reload-or-restart", SYSTEMCTL_START_VERBS),
            verb("try-restart", SYSTEMCTL_START_VERBS),
        ]),
    },
    ToolRule {
        name: "tail",
        flags: &["--quiet", "--silent", "-q"],
        cluster: true,
        next_arg: &[("-c", Shape::TailCount), ("-n", Shape::TailCount)],
        eq_arg: &[("--bytes", Shape::TailCount), ("--lines", Shape::TailCount)],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "tee",
        flags: &["--append", "-a"],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "touch",
        flags: &["--no-create", "-a", "-c", "-m"],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, MANY, Shape::Any, Role::Write)),
    },
    ToolRule {
        name: "tr",
        flags: &[
            "--complement",
            "--delete",
            "--squeeze-repeats",
            "-C",
            "-c",
            "-d",
            "-s",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(1, 2, Shape::Literal, Role::Read)),
    },
    ToolRule {
        name: "true",
        flags: &[],
        cluster: false,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::Read)),
    },
    ToolRule {
        name: "uniq",
        flags: &[
            "--count",
            "--ignore-case",
            "--repeated",
            "--unique",
            "-c",
            "-d",
            "-i",
            "-u",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, 1, Shape::Any, Role::ReadFiles)),
    },
    ToolRule {
        name: "wc",
        flags: &[
            "--bytes", "--chars", "--lines", "--words", "-c", "-l", "-m", "-w",
        ],
        cluster: true,
        next_arg: &[],
        eq_arg: &[],
        requires: &[],
        tree: &[],
        form: Form::Plain(ops(0, MANY, Shape::Any, Role::ReadFiles)),
    },
];

/// The rule for a tool.
pub(crate) fn rule(name: &str) -> Option<&'static ToolRule> {
    RULES.iter().find(|r| r.name == name)
}

/// A tool command read through its rule.
#[derive(Debug)]
pub(crate) struct Invocation<'a> {
    /// The verb or the dpkg action.
    pub(crate) verb: Option<&'static Verb>,
    /// The accepted options, clusters split, in the spelling of the table.
    pub(crate) flags: Vec<&'static str>,
    /// The operands: the index of the argument, the value, its shape.
    pub(crate) operands: Vec<(usize, &'a Value, Shape)>,
    /// The operand rule in force (of the verb, or of the tool).
    pub(crate) ops: Operands,
    /// See [`ToolRule::tree`].
    pub(crate) tree: &'static [&'static str],
}

impl Invocation<'_> {
    /// Whether one of these options was given.
    pub(crate) fn has(&self, any: &[&str]) -> bool {
        self.flags.iter().any(|f| any.contains(f))
    }

    /// The operands that have [`Operands::role`], after the leading ones.
    pub(crate) fn role_operands(&self) -> impl Iterator<Item = &Value> {
        self.operands
            .iter()
            .skip(self.ops.lead.len())
            .map(|(_, v, _)| *v)
    }
}

/// Why a tool command was turned away, and at which argument (`None`: the
/// command as a whole).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ToolError {
    pub(crate) reason: Reason,
    pub(crate) arg: Option<usize>,
}

fn fail<T>(reason: Reason, arg: Option<usize>) -> Result<T, ToolError> {
    Err(ToolError { reason, arg })
}

/// The one literal of a value, if it is exactly one literal.
fn only_lit(v: &Value) -> Option<&str> {
    match v.parts.as_slice() {
        [Part::Lit(s)] => Some(s),
        _ => None,
    }
}

/// The reason for an option argument that does not fit its shape.
const fn value_reason(shape: Shape) -> Reason {
    match shape {
        Shape::Mode => Reason::ToolMode,
        _ => Reason::ToolOptionValue,
    }
}

/// Checks an operand against its shape.
fn check_operand(v: &Value, shape: Shape, idx: usize) -> Result<(), ToolError> {
    match v.parts.as_slice() {
        [Part::Lit(s)] if shape.lit_ok(s) => Ok(()),
        [Part::Lit(s)] => fail(shape.lit_reason(s), Some(idx)),
        [Part::Var(_)] if shape.defers() => Ok(()),
        _ if shape.dynamic_ok() => Ok(()),
        _ => fail(shape.reason(), Some(idx)),
    }
}

/// Reads the arguments of a tool command through the tool's rule.
pub(crate) fn classify<'a>(name: &str, args: &'a [Arg]) -> Result<Invocation<'a>, ToolError> {
    let Some(rule) = rule(name) else {
        return fail(Reason::UnknownCommand, None);
    };
    if name == "systemctl" {
        if let Some(i) = systemctl_refused_verb(args) {
            return fail(Reason::SystemctlVerbRefused, Some(i));
        }
    }
    let mut flags: Vec<&'static str> = Vec::new();
    let mut values: Vec<(usize, &'a Value)> = Vec::new();
    let mut action: Option<&'static Verb> = None;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        match arg {
            Arg::EndOfFlags => {}
            Arg::Value(v) => values.push((i, v)),
            Arg::Flag(f) => {
                if let Form::Actions(acts) = &rule.form {
                    if let Some(a) = acts.iter().find(|a| a.spell == f) {
                        if action.is_some() {
                            return fail(Reason::ToolVerb, Some(i));
                        }
                        action = Some(a);
                        i += 1;
                        continue;
                    }
                }
                if let Some(s) = rule.flags.iter().find(|s| **s == f) {
                    flags.push(s);
                } else if let Some((s, shape)) = rule.next_arg.iter().find(|(s, _)| *s == f) {
                    match args.get(i + 1) {
                        Some(Arg::Value(v)) if only_lit(v).is_some_and(|t| shape.lit_ok(t)) => {
                            flags.push(s);
                            i += 1;
                        }
                        Some(_) => return fail(value_reason(*shape), Some(i + 1)),
                        None => return fail(value_reason(*shape), Some(i)),
                    }
                } else if rule.cluster && f.len() > 2 && !f.starts_with("--") {
                    for c in f.bytes().skip(1) {
                        let one = rule
                            .flags
                            .iter()
                            .find(|s| s.len() == 2 && s.as_bytes().get(1) == Some(&c));
                        match one {
                            Some(s) => flags.push(s),
                            None => return fail(Reason::ToolOption, Some(i)),
                        }
                    }
                } else {
                    return fail(Reason::ToolOption, Some(i));
                }
            }
            Arg::FlagValue(f, v) => {
                let Some((s, shape)) = rule.eq_arg.iter().find(|(s, _)| *s == f) else {
                    return fail(Reason::ToolOption, Some(i));
                };
                if !only_lit(v).is_some_and(|t| shape.lit_ok(t)) {
                    return fail(value_reason(*shape), Some(i));
                }
                flags.push(s);
            }
        }
        i += 1;
    }
    if !rule.requires.is_empty() && !flags.iter().any(|f| rule.requires.contains(f)) {
        return fail(Reason::ToolOptionMissing, None);
    }
    let (verb, ops, operands) = match &rule.form {
        Form::Plain(ops) => (None, *ops, values.as_slice()),
        Form::Actions(_) => {
            let Some(a) = action else {
                return fail(Reason::ToolVerb, None);
            };
            (Some(a), a.ops, values.as_slice())
        }
        Form::Verbs(verbs) => {
            let Some(((idx, v), rest)) = values.split_first() else {
                return fail(Reason::ToolVerb, None);
            };
            let found = only_lit(v).and_then(|t| verbs.iter().find(|vb| vb.spell == t));
            let Some(vb) = found else {
                return fail(Reason::ToolVerb, Some(*idx));
            };
            (Some(vb), vb.ops, rest)
        }
    };
    if operands.len() < ops.min {
        return fail(Reason::ToolOperand, None);
    }
    if operands.len() > ops.max {
        let idx = operands.get(ops.max).map(|(k, _)| *k);
        return fail(Reason::ToolOperand, idx);
    }
    let mut out = Vec::with_capacity(operands.len());
    for (k, (idx, v)) in operands.iter().enumerate() {
        let shape = ops.lead.get(k).copied().unwrap_or(ops.rest);
        check_operand(v, shape, *idx)?;
        out.push((*idx, *v, shape));
    }
    Ok(Invocation {
        verb,
        flags,
        operands: out,
        ops,
        tree: rule.tree,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::TOOLS;

    #[test]
    fn every_tool_has_exactly_one_rule() {
        let names: Vec<&str> = RULES.iter().map(|r| r.name).collect();
        assert_eq!(names, TOOLS, "one rule per tool, in the order of TOOLS");
        for t in TOOLS {
            assert!(rule(t).is_some(), "{t}");
        }
    }

    #[test]
    fn tables_are_sorted_and_well_formed() {
        for r in RULES {
            assert!(r.flags.windows(2).all(|w| w[0] < w[1]), "{}", r.name);
            for f in r.flags.iter().chain(r.requires) {
                assert!(crate::parser::is_flag(f), "{}: {f}", r.name);
            }
            for (f, _) in r.next_arg {
                assert!(f.len() == 2 && crate::parser::is_flag(f), "{}: {f}", r.name);
                assert!(!r.flags.contains(f), "{}: {f}", r.name);
            }
            for (f, _) in r.eq_arg {
                assert!(f.starts_with("--") && crate::parser::is_flag(f));
            }
            for f in r.requires.iter().chain(r.tree) {
                assert!(r.flags.contains(f), "{}: {f}", r.name);
            }
            match &r.form {
                Form::Plain(o) => assert!(o.min <= o.max && o.lead.len() <= o.max),
                Form::Verbs(vs) | Form::Actions(vs) => {
                    assert!(!vs.is_empty());
                    assert!(vs.windows(2).all(|w| w[0].spell < w[1].spell), "{}", r.name);
                    for v in vs.iter() {
                        assert!(v.ops.min <= v.ops.max);
                    }
                }
            }
        }
    }

    #[test]
    fn step6_reasons_are_appended_with_stable_codes() {
        use crate::Kind;
        let codes = [
            (Reason::ToolOption, "tool_option"),
            (Reason::ToolOptionValue, "tool_option_value"),
            (Reason::ToolOptionMissing, "tool_option_missing"),
            (Reason::ToolVerb, "tool_verb"),
            (Reason::ToolOperand, "tool_operand"),
            (Reason::ToolMode, "tool_mode"),
            (Reason::ToolUnitRefused, "tool_unit_refused"),
        ];
        let all = Reason::ALL;
        let at = |r: Reason| all.iter().position(|x| *x == r).unwrap();
        let first = at(Reason::OuterAssignment) + 1;
        for (k, (r, code)) in codes.iter().enumerate() {
            assert_eq!(r.code(), *code);
            assert_eq!(r.kind(), Kind::Refused);
            assert_eq!(at(*r), first + k, "{code}");
        }
        // The step 5 codes follow.
        assert_eq!(at(Reason::ToolUnitRefused) + 1, at(Reason::HeredocCommand));
    }

    #[test]
    fn the_review_list_is_refused() {
        // Each of these must be
        // turned away, here directly through the rules.
        let refused = |src: &str| crate::parse(src.as_bytes()).map(|_| ()).unwrap_err().reason;
        for src in [
            "apt-get -o x=y install -y app\n",
            "apt-get --option=x=y install -y app\n",
            "apt-get -c /tmp/c install -y app\n",
            "apt-get --config-file=/tmp/c install -y app\n",
            "apt -o x=y upgrade\n",
            "dpkg --pre-invoke=true -s app\n",
            "dpkg --post-invoke=true -s app\n",
            "dpkg --force-depends -s app\n",
            "dpkg --root=/tmp/r -s app\n",
            "dpkg --admindir=/tmp/d -s app\n",
            "dpkg --instdir=/tmp/i -s app\n",
            "dnf --setopt=x=y install app\n",
            "dnf -c /tmp/c install app\n",
            "dnf --config=/tmp/c install app\n",
            "dnf --installroot=/tmp/r install app\n",
            "dnf --repofrompath=x install app\n",
            "dnf --nogpgcheck install app\n",
            "systemctl --root=/tmp/r restart app\n",
        ] {
            assert_eq!(refused(src), Reason::ToolOption, "{src:?}");
        }
        for verb in [
            "edit",
            "set-environment",
            "import-environment",
            "link",
            "set-property",
            "mask",
            "unmask",
            "kill",
            "isolate",
            "reboot",
            "daemon-reexec",
            "revert",
            "preset",
        ] {
            let src = format!("systemctl {verb} app\n");
            assert_eq!(refused(&src), Reason::SystemctlVerbRefused, "{src:?}");
        }
        for verb in ["cat", "list-dependencies", "frobnicate"] {
            let src = format!("systemctl {verb} app\n");
            assert_eq!(refused(&src), Reason::ToolVerb, "{src:?}");
        }
        for mode in [
            "u+s", "g+s", "ug+s", "+s", "o+t", "4755", "2755", "6755", "1777", "04755",
        ] {
            let src = format!("chmod -- {mode} /a\n");
            assert_eq!(refused(&src), Reason::ToolMode, "{src:?}");
            let src = format!("mkdir -m {mode} /a\n");
            assert_eq!(refused(&src), Reason::ToolMode, "{src:?}");
        }
    }

    #[test]
    fn systemctl_reason_is_appended_with_a_stable_code() {
        use crate::Kind;
        let r = Reason::SystemctlVerbRefused;
        assert_eq!(r.code(), "systemctl_verb_refused");
        assert_eq!(r.kind(), Kind::Refused);
        assert_eq!(Reason::from_code("systemctl_verb_refused"), Some(r));
        let all = Reason::ALL;
        let at = |r: Reason| all.iter().position(|x| *x == r).unwrap();
        assert_eq!(at(Reason::DataPathUnchecked) + 1, at(r));
        // The codes added later follow it.
        assert_eq!(at(r) + 1, at(Reason::WriteToProtectedPath));
        assert_eq!(
            at(Reason::WritePathUnbounded) + 1,
            at(Reason::WritePathRunTime)
        );
        assert_eq!(
            at(Reason::WritePathRunTime) + 1,
            at(Reason::WritePathRelative)
        );
        assert_eq!(
            at(Reason::WritePathRelative) + 1,
            at(Reason::ResolvedValuesTooLarge)
        );
        assert_eq!(at(Reason::ResolvedValuesTooLarge), all.len() - 1);
    }

    #[test]
    fn systemctl_refused_verbs_are_sorted_and_not_in_the_rule() {
        assert!(SYSTEMCTL_REFUSED_VERBS.windows(2).all(|w| w[0] < w[1]));
        let Some(Form::Verbs(verbs)) = rule("systemctl").map(|r| &r.form) else {
            panic!("systemctl has verbs");
        };
        for v in verbs.iter() {
            assert!(!SYSTEMCTL_REFUSED_VERBS.contains(&v.spell), "{}", v.spell);
        }
    }

    #[test]
    fn systemctl_write_verbs_are_refused() {
        let refused = |src: &str| crate::parse(src.as_bytes()).map(|_| ()).unwrap_err();
        for verb in SYSTEMCTL_REFUSED_VERBS {
            for src in [
                format!("systemctl {verb}\n"),
                format!("systemctl {verb} app.service\n"),
                format!("systemctl '{verb}' app.service\n"),
                format!("systemctl -- {verb} app.service\n"),
                // Accepted options before the verb.
                format!("systemctl --now {verb} app.service\n"),
                format!("systemctl -q {verb} app.service\n"),
                format!("systemctl --quiet --no-pager {verb} app.service\n"),
                format!("systemctl -q --no-ask-password {verb}\n"),
                // Options outside the rule, before and after the verb.
                format!("systemctl --user {verb} app.service\n"),
                format!("systemctl --system {verb} app.service\n"),
                format!("systemctl --force {verb} app.service\n"),
                format!("systemctl --runtime {verb} app.service\n"),
                format!("systemctl --root=/tmp/r {verb} app.service\n"),
                format!("systemctl -f {verb} app.service\n"),
                format!("systemctl {verb} --now app.service\n"),
                format!("systemctl {verb} --runtime app.service\n"),
                // In a compound command.
                format!("if true; then systemctl {verb} app.service; fi\n"),
                format!("f() {{ systemctl -q {verb} app.service; }}\n"),
            ] {
                let e = refused(&src);
                assert_eq!(e.reason, Reason::SystemctlVerbRefused, "{src:?}");
                assert_eq!(e.code(), "systemctl_verb_refused", "{src:?}");
            }
        }
        // An option outside the rule that would take the next word hides
        // the verb from the check; the command is refused for the option.
        for src in [
            "systemctl -H host enable app.service\n",
            "systemctl -M machine mask app.service\n",
            "systemctl --host host daemon-reload\n",
        ] {
            assert_eq!(refused(src).reason, Reason::ToolOption, "{src:?}");
        }
        // A verb known only at run time is not a literal verb.
        for src in [
            "v=enable\nsystemctl \"$v\" app.service\n",
            "systemctl \"$(cat -- /a)\" app.service\n",
        ] {
            assert!(crate::parse(src.as_bytes()).is_err(), "{src:?}");
        }
    }

    #[test]
    fn systemctl_unit_verbs_still_pass() {
        for src in [
            "systemctl start app.service\n",
            "systemctl stop app.service\n",
            "systemctl restart app.service\n",
            "systemctl reload app.service\n",
            "systemctl try-restart app.service\n",
            "systemctl reload-or-restart app.service\n",
            "systemctl try-reload-or-restart app.service\n",
            "systemctl status app.service\n",
            "systemctl is-active app.service\n",
            "systemctl is-enabled app.service\n",
            "systemctl is-failed app.service\n",
            "systemctl show --property=ActiveState app.service\n",
            "systemctl -q --no-pager restart app.service\n",
            "systemctl --now restart app.service\n",
            "systemctl -- restart app.service\n",
            // A unit named like a refused verb is only a unit.
            "systemctl restart enable\n",
            "systemctl status mask.service\n",
        ] {
            assert!(crate::parse(src.as_bytes()).is_ok(), "{src:?}");
        }
    }

    #[test]
    fn modes() {
        for ok in [
            "644",
            "755",
            "0644",
            "0755",
            "0700",
            "u+x",
            "a-w",
            "go-rwx",
            "u=rw,go=r",
            "+x",
            "=",
            "-x",
            "u+X",
        ] {
            assert!(mode_ok(ok), "{ok}");
        }
        for bad in [
            "4755", "2755", "6755", "1777", "7777", "u+s", "g+s", "+s", "o+t", "+t", "u=rwxs",
            "g=u", "a+rwxs", "75", "07555", "0758", "", ",", "u+x,", "u", "ug", "u+x,g",
        ] {
            assert!(!mode_ok(bad), "{bad}");
        }
    }

    #[test]
    fn shapes() {
        for ok in [
            "nginx",
            "g++",
            "libssl3",
            "app=1.2.3-1",
            "app=1:2.0~rc1+dfsg-2",
        ] {
            assert!(deb_package_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "a",
            "Nginx",
            "nginx-",
            "./x.deb",
            "/tmp/x.deb",
            "nginx/bookworm",
            "nginx:amd64",
            "nginx*",
            "?name(x)",
            "~nnginx",
            "app=",
            "app=x1",
            "-nginx",
        ] {
            assert!(!deb_package_ok(bad), "{bad}");
        }
        for ok in [
            "openssl",
            "openssl-3.0.7-27.el9",
            "kernel-core.x86_64",
            "python3.11",
        ] {
            assert!(rpm_package_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "-x",
            "@core",
            "/usr/bin/x",
            "openssl-1:3.0",
            "https://x/y.rpm",
            "a*",
        ] {
            assert!(!rpm_package_ok(bad), "{bad}");
        }
        for ok in [
            "nginx",
            "nginx.service",
            "getty@tty1.service",
            "app-worker.timer",
        ] {
            assert!(unit_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "/etc/x.service",
            "-x",
            "a b",
            "x\\x2d.service",
            "ngin*",
            "../x",
        ] {
            assert!(!unit_ok(bad), "{bad}");
        }
        for ok in ["root", "app:app", ":app", "0:0", "www-data"] {
            assert!(owner_ok(ok), "{ok}");
        }
        for bad in ["", ":", "app.app", "App", "a:b:c", "app:"] {
            assert!(!owner_ok(bad), "{bad}");
        }
        for ok in ["1", "0.5", "10s", "2m", "1h"] {
            assert!(duration_ok(ok), "{ok}");
        }
        for bad in ["", "infinity", "1d", "1.", ".5", "1234567"] {
            assert!(!duration_ok(bad), "{bad}");
        }
        assert!(Shape::Cve.lit_ok("CVE-2024-12345"));
        assert!(!Shape::Cve.lit_ok("CVE-24-1"));
        assert!(Shape::Properties.lit_ok("ActiveState,SubState"));
        assert!(!Shape::Properties.lit_ok("ActiveState,"));
        assert!(Shape::TailCount.lit_ok("+5") && !Shape::Int.lit_ok("+5"));
    }
}
