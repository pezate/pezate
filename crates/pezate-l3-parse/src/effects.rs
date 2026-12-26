// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The extraction: what a parsed script touches, for the
//! planner and the approval screen to compare with the step's list of
//! what it does (it must match exactly).
//!
//! [`effects`] is a pure function of the tree. It never looks at the host:
//! whether a path exists, which package owns it, or whether a unit is
//! installed is for the parts that read the host.
//!
//! # Values
//!
//! A value is listed as the literal it is ([`ValRef::Lit`]), which is an
//! entry of the value table of the canonical form, when it is one literal.
//! A value made of variables is resolved through the script: a variable
//! every assignment of which (anywhere in the script, `for` words
//! included) is a literal, or is made only of literals and such variables,
//! can only hold one of finitely many strings, and each of them is listed.
//! Positional parameters, `$?`, `$#`, `"$@"`, command substitutions and
//! arithmetic make a value [`ValRef::Dynamic`]: known only at run time, and
//! flagged. A value with more than [`MAX_RESOLVED`] possible strings, or
//! with more than [`MAX_RESOLVED_BYTES`] bytes of them, is dynamic too:
//! joining a variable with itself again and again (`b="$a$a"`,
//! `c="$b$b"`, ...) doubles the length at every step, and the bound
//! keeps what the extraction holds small whatever the script. Written,
//! such a value is [`Reason::WritePathUnbounded`]; read, it is flagged
//! as any dynamic one.
//! All the variables of a script together may hold 1 MiB of strings;
//! a script over that is refused as a whole
//! ([`Reason::ResolvedValuesTooLarge`]), so that it cannot shed the
//! flags of its reads and packages by making its values dynamic.
//! The work of finding what the variables hold is bounded as well
//! (16 MiB of strings built): a script over it (one that builds the
//! same long strings hundreds of times) has no variable resolved, and
//! every value with a variable is dynamic.
//!
//! A dynamic value may still be known in part: the literals the script
//! assigns to its variables and passes to its functions are its
//! candidates (see the private `candidates` module). They are not
//! listed, but where the value is written each of them is judged as a
//! literal would be (see "Every other write" below), and a value whose
//! candidates cannot all be listed may not be written
//! ([`Reason::WritePathUnbounded`]).
//!
//! # Paths written
//!
//! The targets of `>`, `>>`, `2>` and `2>>`, and the operands that the rule
//! of a tool marks as written ([`crate::rules`]): every operand of `rm`,
//! `rmdir`, `mkdir`, `touch`, `tee`, the files of `chmod`, `chown` and
//! `chgrp`, the destination of `cp`, both operands of `mv`, and the link
//! that `ln -s` creates. A path counts as known only when it is an
//! absolute literal; a path with `.` components or `//` is listed and
//! flagged, a dynamic one is listed as [`ValRef::Dynamic`] and flagged.
//! A relative path is refused, and so is one with `..` (see below).
//!
//! # Links
//!
//! `ln -s TARGET LINK` is listed as a [`Link`]: where the link is made
//! (also listed as a write) and where it points. A later write through
//! the link lands on the target, so the target gets the same flags as a
//! written path. Where a write really lands is for the trial run to show.
//!
//! # Paths read
//!
//! The files of `cat`, `head`, `tail`, `grep` (after the pattern), `cmp`,
//! `cut`, `uniq`, `wc`, `sha256sum`, `stat`, `ls`, `readlink` and
//! `realpath`, the target of `<`, and the sources of `cp` and `mv`. A
//! read of one of [`SENSITIVE_READS`] (or, for `cp -r`, `cp -a` and
//! `mv`, of a directory above one) is flagged [`Flag::SensitiveRead`]:
//! the output of a procedure may reach the planner's AI or a log. A
//! dynamic read path is flagged [`Flag::DynamicRead`].
//!
//! # Data sections
//!
//! A command that reads a data section (a here-document) lists it in
//! [`Effects::reads_data`]. Its writes are listed as usual (the files of
//! `tee`, the `>` or `>>` target of `cat`); each of them is also a
//! [`DataWrite`], and the script is flagged [`Flag::DataToFile`]. The
//! content of a section is never looked at here: it is data, and the
//! approval screen shows it as such.
//!
//! Where it lands is checked: a file that is
//! not an absolute path known before the run is
//! [`Reason::DataPathUnchecked`], a path of [`DATA_REFUSED_PATHS`] is
//! [`Reason::DataToCodePath`], one with a `..` component is
//! [`Reason::WritePathDotDot`], and a path of [`DATA_FLAGGED_PATHS`] is
//! flagged [`Flag::DataToCodePath`]. The destination of `cp`, `mv` and
//! `ln -s` (and, when it may be a directory, the entry the source would
//! get inside it) is checked against both lists the same way; a source
//! whose final name is not known as text may not go into a directory in,
//! inside or above a listed path ([`Reason::DataPathUnchecked`]). What
//! `ln -s` points to is checked too, and must be an absolute path: a
//! relative target would name another place once the link is moved or
//! copied to another directory ([`Reason::DataPathUnchecked`]). The
//! parser applies the same code, so a script it accepts passes here.
//!
//! # Every other write
//!
//! The same two lists judge every other write whose path is a literal:
//! the target of `>`, `>>`, `2>` and `2>>` of any command (a function
//! call, `exit` and `return` included), the operands of `tee`,
//! `chmod`, `chown`, `chgrp`, `touch`, `mkdir`, `rm` and `rmdir`, and
//! the source of `mv`. A path of [`DATA_REFUSED_PATHS`] is
//! [`Reason::WriteToProtectedPath`]; a recursive write (`rm -r`,
//! `chmod -R`, ...) of a directory above one is
//! [`Reason::WriteAboveProtectedPath`]; a path of
//! [`DATA_FLAGGED_PATHS`] (or, for a recursive write, a directory above
//! one) is flagged [`Flag::WriteToCodePath`]. The source of `mv` is
//! judged as a recursive write: a directory moves with
//! everything below it, and once it is moved away another tree can be
//! put under its name, so moving a directory that holds a protected
//! path replaces that path as surely as writing it. It is still listed
//! with [`Scope::Exact`], and does not set [`Flag::RecursiveWrite`].
//! `chmod`, `chown`
//! and `chgrp` are judged the same way without `-R`: who owns a
//! directory, and who may write to it, decides who may rename and
//! replace what is in it (chmod(1), chown(1) and chgrp(1); POSIX, the
//! rename() function), so the mode or owner of a directory above a
//! protected path may not be changed either
//! ([`Reason::WriteAboveProtectedPath`]), and above a path of
//! [`DATA_FLAGGED_PATHS`] the change is flagged. They are still listed
//! with [`Scope::Exact`]. The path is resolved by
//! text first, so `/etc/x/../sudoers` is `/etc/sudoers`. A write that a
//! data section or the landing rule above has judged keeps the codes of
//! that rule. A path known only at run time is flagged as before;
//! where it lands is for the trial run to show. A relative path is
//! refused ([`Reason::WritePathRelative`], or
//! [`Reason::DataPathUnchecked`] for the destination of a copy, a move
//! or a link): where it lands depends on the working directory of the
//! run, which the script does not say, and run from `/` the relative
//! `etc/sudoers` is a protected path that the lists, which name
//! absolute paths, do not match. A candidate or a known head that is
//! relative is refused the same way. Only the empty string passes,
//! listed and flagged [`Flag::RelativePath`]: it names no file from any
//! directory (POSIX, 4.13 Pathname Resolution), and a variable often
//! holds it before it is set.
//! Of a path known only at run time, every candidate is judged by the
//! same rules first: an argument passed to the function that writes
//! `"$1"`, a literal assigned to a variable that is also set from a
//! command, each of more than [`MAX_RESOLVED`] loop words. A path with
//! a part read at run time (a command substitution, arithmetic, `$?`,
//! `$#`) is also judged by what the script says it starts with:
//! `"/etc/sudoers.d/$name"` is in a protected path whatever `name`
//! holds, and `"/etc/sudo$name"` may be one, so both are
//! [`Reason::WriteToProtectedPath`]; under a recursive write, a move or
//! a change of mode or owner, `"/etc/$name"` is
//! [`Reason::WriteAboveProtectedPath`]. A path that passes these and
//! may hold text read at run time is, for a write of that path alone,
//! flagged [`Flag::DynamicPath`], and where it lands is for the trial
//! run and the runner to show. For a write that reaches below it
//! (`rm -r`, `chmod -R`, `chown -R`, `chgrp -R`, the source of `mv`)
//! and for a change of mode or owner it is refused
//! ([`Reason::WritePathRunTime`]), whether nothing is written before
//! the part read at run time (`"$name"`) or a harmless directory is
//! (`"/srv/app/releases/$name"`): the text read at run time may hold
//! `..` components, which lead out of the directory written before it
//! (POSIX, 4.13 Pathname Resolution), so that directory does not say
//! where such a write lands. A positional parameter that only ever
//! gets arguments written in the script holds no such text and is
//! judged on each of them.
//!
//! # `..` and the two doors around the lists
//!
//! The shell and the tools resolve `..` from where the path before it
//! really is, links followed, not by text: with `/var/run` a link to
//! `/run` (file-hierarchy(7); the Filesystem Hierarchy Standard 3.0,
//! 5.13), `/var/run/../etc` is `/etc`, and the text says `/var/etc`.
//! So a path that is written, and what a link points to, may not have
//! a `..` component at all, once the lists have been asked about the
//! text: [`Reason::WritePathDotDot`], for a write judged here and for
//! a data section, a copy, a move destination, a link and its target
//! alike. For the same reason the lists
//! name pezate's run-time directory under `/var/run` as well as under
//! `/run`. And `/proc` is on the refused list whole: `/proc/self/root`,
//! `/proc/N/cwd` and `/proc/N/fd` (proc(5)) are other names for any
//! path, and the rest of it sets the kernel.
//!
//! Which targets a redirection has, and that it is opened before the
//! command runs whatever the command is, is taken from the REDIRECTION
//! section of the bash manual page and from POSIX (Shell Command
//! Language, 2.7 Redirection); which operands the tools write is taken
//! from their manual pages.
//!
//! `/dev/null` as the target of a redirection (the `> /dev/null` that
//! `tee` needs) writes nothing and is not listed.
//!
//! The text form keeps its version `level-b-effects/1` with the `link`,
//! `read`, `data` and `data_write` lines added: it has not been released.

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;

use crate::ast::{
    AndOr, Command, FileRedir, FuncId, Part, Redirect, Script, SimpleCommand, Statement, TestStyle,
    Value, VarId,
};
use crate::candidates::Candidates;
use crate::data::{self, data_name, NULL_DEVICE};
use crate::rules::{self, Empty, Role, Shape};
use crate::Reason;

/// The version of the text form written by [`Effects::to_text`].
pub const EFFECTS_VERSION: &str = "level-b-effects/1";

/// The most strings a value may resolve to before it counts as dynamic.
pub const MAX_RESOLVED: usize = 64;

/// The most bytes the strings a value resolves to may have in all
/// before it counts as dynamic (64 KiB, the size of the largest input).
/// A script reaches it only by joining variables with each other
/// (`b="$a$a"`, `c="$b$b"`, ...), where every step can double the
/// length.
pub const MAX_RESOLVED_BYTES: usize = 64 * 1024;

/// The most bytes the resolved strings of all the variables of a script
/// may have together (1 MiB). Over it the script is refused as a whole
/// ([`Reason::ResolvedValuesTooLarge`]). Counting its values as
/// dynamic instead would take the flags of what it reads and installs
/// ([`Flag::SensitiveRead`], [`Flag::VersionPinned`]) away with the
/// strings, and a script could be made that large for it.
const MAX_RESOLVED_TOTAL_BYTES: usize = 16 * MAX_RESOLVED_BYTES;

/// The most work spent on finding what the variables of a script may
/// hold (16 MiB, counted in bytes): one for each time an assignment is
/// looked at and for each part of its value, and the bytes of every
/// string built or copied for it. Over it the script is turned away
/// ([`Reason::ResolvedValuesTooLarge`]), as over
/// [`MAX_RESOLVED_TOTAL_BYTES`]: making its values unknown would drop
/// what the known values had shown.
/// Building every string the
/// variables may hold within [`MAX_RESOLVED_TOTAL_BYTES`] takes a few
/// times that many bytes;
/// only a script that builds the same long strings again and again
/// (the same assignment many times, or variables set from each other
/// in a loop) comes near this one.
const MAX_RESOLVE_WORK_BYTES: usize = 16 * MAX_RESOLVED_TOTAL_BYTES;

/// A data section of the procedure bundle, by number: `DataId(0)` is `d1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DataId(pub usize);

/// A value as the extraction knows it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValRef {
    /// A literal: an entry of the value table, or a string the value can
    /// only resolve to.
    Lit(String),
    /// Every package: a verb given no operand (`apt-get update`,
    /// `apt-get upgrade`).
    All,
    /// Known only at run time.
    Dynamic,
}

/// How much of a written path may change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// The path itself.
    Exact,
    /// The path, or, if it is an existing directory, a new entry directly
    /// inside it: the destination of `cp`, `mv` and `ln` without `-T`.
    OrInside,
    /// The path and everything below it: `rm -r`, `cp -r` and `-a`,
    /// `chmod -R`, `chown -R`, `chgrp -R`.
    Tree,
}

impl Scope {
    /// The stable name used in the text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Scope::Exact => "exact",
            Scope::OrInside => "or-inside",
            Scope::Tree => "tree",
        }
    }
}

/// A path that is written: created, truncated, appended to, changed in
/// mode or owner, moved or removed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathWrite {
    /// The path.
    pub path: ValRef,
    /// The tool (`cp`, `rm`, ...) or the redirection (`>`, `>>`, `2>`,
    /// `2>>`) that writes it.
    pub by: String,
    /// How much may change.
    pub scope: Scope,
}

/// A symbolic link that is created (`ln -s TARGET LINK`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Link {
    /// Where the link is made (the `LINK` operand; also listed as a
    /// write).
    pub at: ValRef,
    /// Where it points (the `TARGET` operand, as written: an absolute
    /// path).
    pub target: ValRef,
}

/// A path that is read: its content, its metadata or its listing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathRead {
    /// The path.
    pub path: ValRef,
    /// The tool (`cat`, `cp`, ...) or the redirection (`<`) that reads it.
    pub by: String,
}

/// A file that receives the content of a data section.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DataWrite {
    /// The data section.
    pub data: DataId,
    /// The tool (`tee`) or the redirection (`>`, `>>`) that writes it.
    pub by: String,
    /// The file.
    pub path: ValRef,
}

/// Paths whose reading is flagged [`Flag::SensitiveRead`]: secrets of the
/// host and of its users, and pezate's own configuration, state and keys.
/// A read of the path or of anything below it matches. A `*` inside a
/// component matches any run of characters in that component; a leading
/// `**/` matches any number of components, so `**/.ssh` is every `.ssh`
/// directory, relative paths included. The other entries match absolute
/// paths only (a relative path is flagged on its own when written, and
/// its directory is not known here). Paths are compared after `.`, `..`
/// and `//` are resolved by text.
pub const SENSITIVE_READS: &[&str] = &[
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh/*_key",
    "**/.ssh",
    "/root",
    "/home",
    "/var/lib/pezate*",
    "/etc/pezate",
    "/run/pezate*",
    "/var/run/pezate*",
];

/// Paths where a data section (a here-document) may never be written, nor
/// a `cp`, `mv` or `ln -s` destination land, because the system reads
/// what is there as code or as a security policy: a data section there
/// would be a free script of the root executor. `/var/run` is a link to
/// `/run`, so pezate's directory there is listed under both names.
/// `/proc` is listed because its entries are other names for any path
/// (`/proc/self/root`, `/proc/N/cwd`, `/proc/N/fd`) or set the kernel.
/// Refused as [`Reason::DataToCodePath`]. Same form and matching as
/// [`SENSITIVE_READS`]: the path or anything below it.
pub const DATA_REFUSED_PATHS: &[&str] = &[
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ld.so.preload",
    "/etc/pam.d",
    "**/.ssh",
    "/etc/polkit-1",
    "/usr/share/polkit-1",
    "/etc/pezate",
    "/var/lib/pezate*",
    "/run/pezate*",
    "/var/run/pezate*",
    "/proc",
];

/// Paths where a data section is accepted but flagged
/// [`Flag::DataToCodePath`], a strong flag for the approval screen to
/// show prominently: jobs, units, shell start-up files, package sources
/// and configuration, init scripts, the local command directories, the
/// library path, module options and device rules. Same form and matching
/// as [`SENSITIVE_READS`].
pub const DATA_FLAGGED_PATHS: &[&str] = &[
    "/etc/cron*",
    "/var/spool/cron",
    "/etc/systemd",
    "/usr/lib/systemd",
    "/lib/systemd",
    "/run/systemd",
    "/var/run/systemd",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/apt/apt.conf.d",
    "/etc/apt/sources.list",
    "/etc/apt/sources.list.d",
    "/etc/dnf",
    "/etc/yum.repos.d",
    "/etc/init.d",
    "/etc/rc.local",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/etc/ld.so.conf.d",
    "/etc/modprobe.d",
    "/etc/udev/rules.d",
];

/// A verb applied to a package or a unit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    /// The verb (`install`, `upgrade`, `restart`, `status`, ...). For
    /// `apt-get install --only-upgrade` it is `upgrade`.
    pub verb: String,
    /// The package or unit.
    pub target: ValRef,
}

/// Facts that the approval screen and the planner weigh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Flag {
    /// A `for`, `while` or `until` loop.
    Loop,
    /// A command substitution.
    Substitution,
    /// A written path known only at run time.
    DynamicPath,
    /// A written path that is not absolute. A relative path that is
    /// written is refused ([`Reason::WritePathRelative`],
    /// [`Reason::DataPathUnchecked`]); what is left for this flag is
    /// the empty string, which names no file.
    RelativePath,
    /// A written path with `.` or `..` components or `//`.
    PathNotNormal,
    /// A unit known only at run time.
    DynamicUnit,
    /// A package known only at run time.
    DynamicPackage,
    /// A write that reaches a whole tree ([`Scope::Tree`]).
    RecursiveWrite,
    /// Every installed package may change (`apt-get upgrade`, `dnf
    /// upgrade` without operands).
    AllPackages,
    /// A read of a path of [`SENSITIVE_READS`] (or, by a recursive copy or
    /// a move, of a directory above one).
    SensitiveRead,
    /// A read path known only at run time.
    DynamicRead,
    /// A package installed or upgraded at a given version (`app=1.2-1`
    /// for apt, `name-version-release` for dnf): the version may be lower
    /// than the installed one.
    VersionPinned,
    /// The content of a data section (a here-document) is written to a
    /// file; see [`Effects::data_writes`] for which.
    DataToFile,
    /// A strong flag: a data section is written to a path of
    /// [`DATA_FLAGGED_PATHS`], where the system reads it as code or as
    /// configuration that runs code. The approval screen shows it
    /// prominently.
    DataToCodePath,
    /// A strong flag: a redirection or a tool (`tee`, `chmod`, `chown`,
    /// `chgrp`, `touch`, `mkdir`, `rm`, `rmdir`, the source of `mv`)
    /// writes to a path of [`DATA_FLAGGED_PATHS`] (or, recursively, by
    /// a move or by a change of mode or owner, to a directory above
    /// one), without a data section. The approval screen shows it
    /// prominently.
    WriteToCodePath,
}

impl Flag {
    /// The stable snake_case code.
    pub const fn code(self) -> &'static str {
        match self {
            Flag::Loop => "loop",
            Flag::Substitution => "substitution",
            Flag::DynamicPath => "dynamic_path",
            Flag::RelativePath => "relative_path",
            Flag::PathNotNormal => "path_not_normal",
            Flag::DynamicUnit => "dynamic_unit",
            Flag::DynamicPackage => "dynamic_package",
            Flag::RecursiveWrite => "recursive_write",
            Flag::AllPackages => "all_packages",
            Flag::SensitiveRead => "sensitive_read",
            Flag::DynamicRead => "dynamic_read",
            Flag::VersionPinned => "version_pinned",
            Flag::DataToFile => "data_to_file",
            Flag::DataToCodePath => "data_to_code_path",
            Flag::WriteToCodePath => "write_to_code_path",
        }
    }
}

/// What a script touches. Every list is sorted and has no duplicates, so
/// the same tree always gives the same value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effects {
    /// The external tools run, in functions and substitutions too.
    pub tools: Vec<String>,
    /// The builtins used: `exit`, `return`, `export`, `local`, `test`,
    /// `[`, `[[` and `((`.
    pub builtins: Vec<String>,
    /// The paths written.
    pub writes: Vec<PathWrite>,
    /// The symbolic links created.
    pub links: Vec<Link>,
    /// The paths read.
    pub reads: Vec<PathRead>,
    /// The data sections read.
    pub reads_data: Vec<DataId>,
    /// The files that receive the content of a data section.
    pub data_writes: Vec<DataWrite>,
    /// The units and their verbs (from `systemctl`).
    pub units: Vec<Target>,
    /// The packages and their verbs (from `apt`, `apt-get`, `dnf`,
    /// `dpkg`).
    pub packages: Vec<Target>,
    /// The flags.
    pub flags: Vec<Flag>,
}

impl Effects {
    /// A fixed text form, one fact per line, for golden files and logs:
    ///
    /// ```text
    /// # pezate level-b-effects/1
    /// tool cp
    /// builtin exit
    /// write or-inside cp "/etc/app.conf.bak"
    /// write exact > dynamic
    /// write or-inside ln "/tmp/x"
    /// link "/tmp/x" "/etc/app.conf"
    /// read cat "/etc/app.conf"
    /// read < dynamic
    /// data d1
    /// data_write d1 tee "/etc/app/app.conf"
    /// unit restart "app.service"
    /// package install "app=1.2.3-1"
    /// flag dynamic_path
    /// ```
    ///
    /// Literals are written in double quotes with `"` and `\` escaped by a
    /// backslash (they hold no other special characters: the input is
    /// printable ASCII and tabs, and a tab is written `\t`).
    pub fn to_text(&self) -> String {
        let mut out = format!("# pezate {EFFECTS_VERSION}\n");
        for t in &self.tools {
            let _ = writeln!(out, "tool {t}");
        }
        for b in &self.builtins {
            let _ = writeln!(out, "builtin {b}");
        }
        for w in &self.writes {
            let _ = writeln!(
                out,
                "write {} {} {}",
                w.scope.as_str(),
                w.by,
                val_text(&w.path)
            );
        }
        for l in &self.links {
            let _ = writeln!(out, "link {} {}", val_text(&l.at), val_text(&l.target));
        }
        for r in &self.reads {
            let _ = writeln!(out, "read {} {}", r.by, val_text(&r.path));
        }
        for d in &self.reads_data {
            let _ = writeln!(out, "data {}", data_name(*d));
        }
        for w in &self.data_writes {
            let _ = writeln!(
                out,
                "data_write {} {} {}",
                data_name(w.data),
                w.by,
                val_text(&w.path)
            );
        }
        for u in &self.units {
            let _ = writeln!(out, "unit {} {}", u.verb, val_text(&u.target));
        }
        for p in &self.packages {
            let _ = writeln!(out, "package {} {}", p.verb, val_text(&p.target));
        }
        for f in &self.flags {
            let _ = writeln!(out, "flag {}", f.code());
        }
        out
    }
}

fn val_text(v: &ValRef) -> String {
    match v {
        ValRef::Lit(s) => {
            let mut out = String::from("\"");
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\t' => out.push_str("\\t"),
                    c => out.push(c),
                }
            }
            out.push('"');
            out
        }
        ValRef::All => "all".to_string(),
        ValRef::Dynamic => "dynamic".to_string(),
    }
}

/// Extracts what a parsed script touches.
///
/// The tree must be one that [`crate::parse`] or [`crate::parse_canon`]
/// returned (or equal to one): a tool command that breaks its rule, or
/// data or a copy that lands where the rules forbid, gives the reason
/// instead, so that a tree built by hand cannot slip past the rules.
pub fn effects(script: &Script) -> Result<Effects, Reason> {
    let mut x = Extract::new(script)?;
    for (i, f) in script.functions.iter().enumerate() {
        x.ctx = Some(FuncId(i));
        x.stmts(&f.body)?;
    }
    x.ctx = None;
    x.stmts(&script.body)?;
    Ok(Effects {
        tools: x.tools.into_iter().collect(),
        builtins: x.builtins.into_iter().map(str::to_string).collect(),
        writes: x.writes.into_iter().collect(),
        links: x.links.into_iter().collect(),
        reads: x.reads.into_iter().collect(),
        reads_data: x.reads_data.into_iter().collect(),
        data_writes: x.data_writes.into_iter().collect(),
        units: x.units.into_iter().collect(),
        packages: x.packages.into_iter().collect(),
        flags: x.flags.into_iter().collect(),
    })
}

/// For the parser: applies the rules on where data, copies and every
/// other write land, which need every assignment of the script, to the
/// given commands of it (the same code as [`effects`]). A tool command,
/// `exit` and `return` are judged whole; of a command of `systemctl` or
/// of a package tool, and of any other command (a function call, given
/// under the name of the function), only the redirections are: what the
/// extraction says about a unit or a package known only at run time
/// stays with the extraction. Each command comes with the function it
/// stands in (`None` outside any), which says what its positional
/// parameters may be. The first command that breaks the rules gives its
/// index and the reason; a script turned away as a whole (see
/// [`Reason::ResolvedValuesTooLarge`]) gives no index.
pub(crate) fn landing_rule<'c>(
    script: &Script,
    commands: impl IntoIterator<Item = (&'c SimpleCommand, Option<FuncId>)>,
) -> Result<(), (Option<usize>, Reason)> {
    let mut x = Extract::new(script).map_err(|r| (None, r))?;
    for (k, (c, ctx)) in commands.into_iter().enumerate() {
        x.ctx = ctx;
        let whole = matches!(c.name.as_str(), "exit" | "return")
            || rules::classify(&c.name, &c.args)
                .is_ok_and(|inv| !matches!(inv.ops.role, Role::Unit | Role::Package));
        if whole {
            x.simple(c)
        } else {
            x.redirects(&c.redirects, false)
        }
        .map_err(|r| (Some(k), r))?;
    }
    Ok(())
}

/// Whether a path is `/dev/null`, which a redirection writes nothing to.
fn is_null(p: &ValRef) -> bool {
    matches!(p, ValRef::Lit(s) if s == NULL_DEVICE)
}

/// The possible strings of a variable: `None` when unknown.
type Strings = Option<BTreeSet<String>>;

struct Extract<'a> {
    script: &'a Script,
    resolved: Vec<Strings>,
    /// The function whose body is being read, if any.
    ctx: Option<FuncId>,
    /// Built when the first value known only at run time is written.
    candidates: Option<Candidates>,
    tools: BTreeSet<String>,
    builtins: BTreeSet<&'static str>,
    writes: BTreeSet<PathWrite>,
    links: BTreeSet<Link>,
    reads: BTreeSet<PathRead>,
    reads_data: BTreeSet<DataId>,
    data_writes: BTreeSet<DataWrite>,
    units: BTreeSet<Target>,
    packages: BTreeSet<Target>,
    flags: BTreeSet<Flag>,
}

/// Every assignment in a list of statements: (variable, value).
fn assignments<'s>(stmts: &'s [Statement], out: &mut Vec<(VarId, Assigned<'s>)>) {
    for s in stmts {
        match s {
            Statement::List(a) => and_or_assignments(a, out),
            Statement::If(i) => {
                for (cond, body) in &i.arms {
                    for a in cond {
                        and_or_assignments(a, out);
                    }
                    assignments(body, out);
                }
                if let Some(body) = &i.otherwise {
                    assignments(body, out);
                }
            }
            Statement::Case(c) => {
                for arm in &c.arms {
                    assignments(&arm.body, out);
                }
            }
            Statement::For(f) => {
                for v in &f.items {
                    out.push((f.var, Assigned::Value(v)));
                }
                assignments(&f.body, out);
            }
            Statement::While(w) => {
                for a in &w.cond {
                    and_or_assignments(a, out);
                }
                assignments(&w.body, out);
            }
        }
    }
}

/// A value assigned to a variable.
enum Assigned<'s> {
    Value(&'s Value),
    Lit(&'s str),
}

fn and_or_assignments<'s>(a: &'s AndOr, out: &mut Vec<(VarId, Assigned<'s>)>) {
    for p in std::iter::once(&a.first).chain(a.rest.iter().map(|(_, p)| p)) {
        for c in &p.commands {
            match c {
                Command::Assign(list) | Command::Local(list) => {
                    for asg in list {
                        out.push((asg.var, Assigned::Value(&asg.value)));
                        for part in &asg.value.parts {
                            if let Part::Subst(s) = part {
                                for inner in &s.body {
                                    and_or_assignments(inner, out);
                                }
                            }
                        }
                    }
                }
                Command::Export(list) => {
                    for e in list {
                        out.push((e.var, Assigned::Lit(&e.value)));
                    }
                }
                Command::Simple(_) | Command::Call(_) | Command::Test(_) | Command::Arith(_) => {}
            }
        }
    }
}

/// The bytes of a set of strings.
fn total_bytes(set: &BTreeSet<String>) -> usize {
    set.iter().map(String::len).sum()
}

/// The strings a value may be, given what is known of the variables, or
/// `None` when it may be something known only at run time, or more than
/// [`MAX_RESOLVED`] strings or [`MAX_RESOLVED_BYTES`] bytes of them. The
/// bounds are checked before a string is built, so that no step holds
/// more than the bound. The bytes built are added to `work`, with one
/// for each part.
fn resolve_value(v: &Value, vars: &[Strings], work: &mut usize) -> Strings {
    let mut acc: BTreeSet<String> = BTreeSet::from([String::new()]);
    for part in &v.parts {
        *work = work.saturating_add(1);
        let one;
        let choices: &BTreeSet<String> = match part {
            Part::Lit(s) => {
                one = BTreeSet::from([s.clone()]);
                &one
            }
            Part::Var(id) => vars.get(id.0)?.as_ref()?,
            Part::Status
            | Part::Positional(_)
            | Part::Count
            | Part::AllArgs
            | Part::Subst(_)
            | Part::Arith(_) => return None,
        };
        if acc.len().saturating_mul(choices.len()) > MAX_RESOLVED {
            return None;
        }
        let mut next = BTreeSet::new();
        let mut bytes = 0usize;
        for a in &acc {
            for c in choices {
                bytes = bytes.saturating_add(a.len() + c.len());
                if bytes > MAX_RESOLVED_BYTES {
                    *work = work.saturating_add(bytes);
                    return None;
                }
                next.insert(format!("{a}{c}"));
            }
        }
        *work = work.saturating_add(bytes);
        acc = next;
    }
    Some(acc)
}

impl<'a> Extract<'a> {
    fn new(script: &'a Script) -> Result<Extract<'a>, Reason> {
        let mut x = Extract {
            script,
            resolved: Vec::new(),
            ctx: None,
            candidates: None,
            tools: BTreeSet::new(),
            builtins: BTreeSet::new(),
            writes: BTreeSet::new(),
            links: BTreeSet::new(),
            reads: BTreeSet::new(),
            reads_data: BTreeSet::new(),
            data_writes: BTreeSet::new(),
            units: BTreeSet::new(),
            packages: BTreeSet::new(),
            flags: BTreeSet::new(),
        };
        x.resolve_vars()?;
        Ok(x)
    }

    /// The least fixed point of "a variable may hold what any of its
    /// assignments may give", capped at [`MAX_RESOLVED`] strings and
    /// [`MAX_RESOLVED_BYTES`] bytes: a variable that may hold more, or
    /// anything known only at run time, is `None`. When finding what
    /// they hold takes more work than [`MAX_RESOLVE_WORK_BYTES`], or
    /// the variables together hold more than [`MAX_RESOLVED_TOTAL_BYTES`]
    /// at any point, the script is turned away
    /// ([`Reason::ResolvedValuesTooLarge`]).
    ///
    /// Every assignment is looked at once, in the order of the script,
    /// and again each time a variable its value reads has changed. A
    /// variable changes at most [`MAX_RESOLVED`] + 1 times (a string
    /// more each time, then `None` for good), so this ends; the bound
    /// on the work keeps it short.
    fn resolve_vars(&mut self) -> Result<(), Reason> {
        let mut list = Vec::new();
        for f in &self.script.functions {
            assignments(&f.body, &mut list);
        }
        assignments(&self.script.body, &mut list);
        let n = self.script.vars.len();
        let mut vars: Vec<Strings> = vec![Some(BTreeSet::new()); n];
        // By variable: the assignments whose value reads it.
        let mut readers: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (k, (_, value)) in list.iter().enumerate() {
            let Assigned::Value(v) = value else {
                continue;
            };
            for part in &v.parts {
                if let Part::Var(id) = part {
                    if let Some(r) = readers.get_mut(id.0) {
                        if r.last() != Some(&k) {
                            r.push(k);
                        }
                    }
                }
            }
        }
        let mut queue: VecDeque<usize> = (0..list.len()).collect();
        let mut queued = vec![true; list.len()];
        // The bytes held by all the sets, and the work done so far.
        let mut held = 0usize;
        let mut work = 0usize;
        while let Some(k) = queue.pop_front() {
            if let Some(q) = queued.get_mut(k) {
                *q = false;
            }
            let Some((id, value)) = list.get(k) else {
                continue;
            };
            let Some(Some(current)) = vars.get(id.0) else {
                continue;
            };
            work = work.saturating_add(1);
            let got = match value {
                Assigned::Lit(s) => {
                    work = work.saturating_add(s.len());
                    Some(BTreeSet::from([(*s).to_string()]))
                }
                Assigned::Value(v) => resolve_value(v, &vars, &mut work),
            };
            let new = got.and_then(|g| {
                // The copy of the set as it is.
                work = work.saturating_add(total_bytes(current));
                let mut all = current.clone();
                all.extend(g);
                (all.len() <= MAX_RESOLVED && total_bytes(&all) <= MAX_RESOLVED_BYTES)
                    .then_some(all)
            });
            if work > MAX_RESOLVE_WORK_BYTES {
                return Err(Reason::ResolvedValuesTooLarge);
            }
            if new.as_ref() == Some(current) {
                continue;
            }
            held = held
                .saturating_sub(total_bytes(current))
                .saturating_add(new.as_ref().map_or(0, total_bytes));
            if let Some(slot) = vars.get_mut(id.0) {
                *slot = new;
            }
            if held > MAX_RESOLVED_TOTAL_BYTES {
                return Err(Reason::ResolvedValuesTooLarge);
            }
            for r in readers.get(id.0).into_iter().flatten() {
                if let Some(q) = queued.get_mut(*r) {
                    if !*q {
                        *q = true;
                        queue.push_back(*r);
                    }
                }
            }
        }
        // A variable never assigned is not readable (the parser checks
        // that); count it as unknown all the same.
        for v in &mut vars {
            if v.as_ref().is_some_and(BTreeSet::is_empty) {
                *v = None;
            }
        }
        self.resolved = vars;
        Ok(())
    }

    fn values(&self, v: &Value) -> Vec<ValRef> {
        match resolve_value(v, &self.resolved, &mut 0) {
            Some(set) if !set.is_empty() => set.into_iter().map(ValRef::Lit).collect(),
            _ => vec![ValRef::Dynamic],
        }
    }

    /// A write that the data rule or the landing rule has judged already:
    /// listed and flagged, not judged again.
    fn write(&mut self, v: &Value, by: &str, scope: Scope) {
        let paths = self.values(v);
        self.write_paths(paths, by, scope);
    }

    /// Any other write: every path it may resolve to is judged by
    /// [`Self::guard`] first, then listed and flagged.
    fn guarded_write(&mut self, v: &Value, by: &str, scope: Scope) -> Result<(), Reason> {
        let paths = self.values(v);
        self.judge_candidates(v, &paths, by, scope)?;
        self.guarded_write_paths(paths, by, scope)
    }

    /// The source of `mv`: judged as a write of the whole tree (the
    /// directory leaves with everything below it), and listed as a
    /// write of the path itself, which is what `mv` changes there. It
    /// does not set [`Flag::RecursiveWrite`]: that flag is for the
    /// options that make a tool descend (`-r`, `-R`), and a flag that
    /// every move sets would no longer be read.
    fn moved_away(&mut self, v: &Value, by: &str) -> Result<(), Reason> {
        let paths = self.values(v);
        self.judge_candidates(v, &paths, by, Scope::Tree)?;
        for path in &paths {
            self.guard(path, true)?;
        }
        self.write_paths(paths, by, Scope::Exact);
        Ok(())
    }

    /// For a written value known only at run time: judges every
    /// candidate of it (see [`crate::candidates`]) by [`Self::guard`],
    /// as if it were written as a literal. The candidates are not
    /// listed as writes: the value stays dynamic, and flagged. A value
    /// whose candidates cannot all be listed is
    /// [`Reason::WritePathUnbounded`].
    fn judge_candidates(
        &mut self,
        v: &Value,
        paths: &[ValRef],
        by: &str,
        scope: Scope,
    ) -> Result<(), Reason> {
        if !paths.contains(&ValRef::Dynamic) {
            return Ok(());
        }
        let script = self.script;
        let ctx = self.ctx;
        let candidates = self
            .candidates
            .get_or_insert_with(|| Candidates::new(script));
        let listed = candidates.of(v, ctx);
        let heads = candidates.heads(v, ctx);
        let Some(set) = listed else {
            return Err(Reason::WritePathUnbounded);
        };
        let above = scope == Scope::Tree || changes_mode_or_owner(by);
        for c in set {
            self.guard(&ValRef::Lit(c), above)?;
        }
        // What the value may read at run time: judged by how it starts.
        if let Some(heads) = heads {
            if let Some(heads) = &heads {
                for h in heads {
                    self.guard_head(h, above)?;
                }
            }
            if above {
                // The text read at run time may hold `..`: no start
                // says where a write that reaches below lands.
                return Err(Reason::WritePathRunTime);
            }
            if heads.is_none() {
                return Err(Reason::WritePathUnbounded);
            }
        }
        Ok(())
    }

    /// Judges what a written value read at run time is known to start
    /// with (see [`crate::candidates`]): `head`, followed by anything.
    /// The head is split at its last `/` into the directory it names
    /// and the start of the next name. A directory in a path of
    /// [`DATA_REFUSED_PATHS`] is refused, and so is a start that a
    /// listed path may complete (`/etc/sudo` followed by anything may
    /// be `/etc/sudoers`); with `above`, a directory above a listed
    /// path as well. The same on [`DATA_FLAGGED_PATHS`] is flagged. A
    /// `..` in the directory is refused as in a literal.
    ///
    /// A head that passes is not the last word. With `above` (a
    /// recursive write, the source of a move, a change of mode or
    /// owner) the caller refuses the value whatever its heads are
    /// ([`Reason::WritePathRunTime`]): what follows a head may hold
    /// `..` and leave the directory the head names, and such a write
    /// reaches everything below wherever it lands. The heads are still
    /// judged first, so that a head in or above a listed path keeps
    /// the code that names it.
    ///
    /// What follows the head is not known before the run. A head that
    /// is only above a listed path (`/etc/` followed by a name read at
    /// run time) is therefore left, for a write that is not recursive,
    /// to the flag [`Flag::DynamicPath`], as a value with nothing known
    /// is: it names no listed path, and where the write lands is for
    /// the trial run and the runner to show.
    fn guard_head(&mut self, head: &str, above: bool) -> Result<(), Reason> {
        if head.is_empty() {
            // Nothing is known of where the write lands.
            return Ok(());
        }
        if !head.starts_with('/') {
            // Relative whatever follows.
            return Err(Reason::WritePathRelative);
        }
        let (dir, start) = head.rsplit_once('/').unwrap_or(("", head));
        let dir = if dir.is_empty() { "/" } else { dir };
        if head_in(DATA_REFUSED_PATHS, dir, start, false) {
            return Err(Reason::WriteToProtectedPath);
        }
        if above && path_in(DATA_REFUSED_PATHS, dir, true) {
            return Err(Reason::WriteAboveProtectedPath);
        }
        if has_dot_dot(dir) {
            return Err(Reason::WritePathDotDot);
        }
        if head_in(DATA_FLAGGED_PATHS, dir, start, above) {
            self.flags.insert(Flag::WriteToCodePath);
        }
        Ok(())
    }

    fn guarded_write_paths(
        &mut self,
        paths: Vec<ValRef>,
        by: &str,
        scope: Scope,
    ) -> Result<(), Reason> {
        let above = scope == Scope::Tree || changes_mode_or_owner(by);
        for path in &paths {
            self.guard(path, above)?;
        }
        self.write_paths(paths, by, scope);
        Ok(())
    }

    /// Judges one written path that no data section and no landing rule
    /// has judged (see the module documentation): a literal in a path of
    /// [`DATA_REFUSED_PATHS`] is refused, with `above` a literal above
    /// one too; a literal in (with `above`, or above) a path of
    /// [`DATA_FLAGGED_PATHS`] is flagged. `above` is set for a write
    /// that reaches a whole tree ([`Scope::Tree`]) and for a change of
    /// mode or owner. The path is resolved by
    /// text. An entry starting with `**/` (`.ssh`) may lie below any
    /// directory, so it is not counted as below a recursive write. A
    /// literal that passes the lists but has a `..` component is
    /// refused: where it lands is not what the text says. So is a
    /// relative literal ([`Reason::WritePathRelative`]): where it lands
    /// depends on the working directory of the run, and the lists name
    /// absolute paths. The empty string is let through: it names no
    /// file from any directory (POSIX, 4.13 Pathname Resolution: a
    /// null pathname is not resolved), and a variable often holds it
    /// before it is set (`local file=''`). A value known
    /// only at run time is not judged here, but its candidates are
    /// ([`Self::judge_candidates`]).
    fn guard(&mut self, path: &ValRef, above: bool) -> Result<(), Reason> {
        let ValRef::Lit(p) = path else {
            return Ok(());
        };
        if path_in(DATA_REFUSED_PATHS, p, false) {
            return Err(Reason::WriteToProtectedPath);
        }
        if above && path_in(DATA_REFUSED_PATHS, p, true) {
            return Err(Reason::WriteAboveProtectedPath);
        }
        if has_dot_dot(p) {
            return Err(Reason::WritePathDotDot);
        }
        if !p.starts_with('/') && !p.is_empty() {
            return Err(Reason::WritePathRelative);
        }
        if path_in(DATA_FLAGGED_PATHS, p, above) {
            self.flags.insert(Flag::WriteToCodePath);
        }
        Ok(())
    }

    fn write_paths(&mut self, paths: Vec<ValRef>, by: &str, scope: Scope) {
        if scope == Scope::Tree {
            self.flags.insert(Flag::RecursiveWrite);
        }
        for path in paths {
            self.path_flags(&path);
            self.writes.insert(PathWrite {
                path,
                by: by.to_string(),
                scope,
            });
        }
    }

    /// The flags of a written path (and of a link target).
    fn path_flags(&mut self, path: &ValRef) {
        match path {
            ValRef::Lit(p) if !p.starts_with('/') => {
                self.flags.insert(Flag::RelativePath);
            }
            ValRef::Lit(p) if !path_is_normal(p) => {
                self.flags.insert(Flag::PathNotNormal);
            }
            ValRef::Lit(_) | ValRef::All => {}
            ValRef::Dynamic => {
                self.flags.insert(Flag::DynamicPath);
            }
        }
    }

    /// A link at `at` pointing to `target`.
    fn link(&mut self, target: &Value, at: &Value) {
        let targets = self.values(target);
        for t in &targets {
            self.path_flags(t);
        }
        for a in self.values(at) {
            for t in &targets {
                self.links.insert(Link {
                    at: a.clone(),
                    target: t.clone(),
                });
            }
        }
    }

    /// A path read. `tree`: everything below it is read too (`cp -r`,
    /// `mv`).
    fn read(&mut self, v: &Value, by: &str, tree: bool) {
        for path in self.values(v) {
            match &path {
                ValRef::Lit(p) if p == "-" => continue,
                ValRef::Lit(p) if sensitive_read(p, tree) => {
                    self.flags.insert(Flag::SensitiveRead);
                }
                ValRef::Lit(_) | ValRef::All => {}
                ValRef::Dynamic => {
                    self.flags.insert(Flag::DynamicRead);
                }
            }
            self.reads.insert(PathRead {
                path,
                by: by.to_string(),
            });
        }
    }

    /// Checks a unit operand of a verb that changes the state of the
    /// unit against the shared unit policy, for every string the value
    /// may resolve to. A value known only at run time is refused for such
    /// a verb.
    fn check_unit(&self, v: &Value, shape: Shape) -> Result<(), Reason> {
        if !shape.changes_unit() {
            return Ok(());
        }
        for u in self.values(v) {
            match &u {
                ValRef::Lit(s) if shape.lit_ok(s) => {}
                ValRef::Lit(s) => return Err(shape.lit_reason(s)),
                ValRef::All | ValRef::Dynamic => return Err(Reason::ToolUnitRefused),
            }
        }
        Ok(())
    }

    /// Flags a package given with a version.
    fn check_pinned(&mut self, v: &Value, shape: Shape) {
        for p in self.values(v) {
            if let ValRef::Lit(s) = &p {
                let pinned = match shape {
                    Shape::DebPackage => s.contains('='),
                    Shape::RpmPackage => rpm_has_version(s),
                    _ => false,
                };
                if pinned {
                    self.flags.insert(Flag::VersionPinned);
                }
            }
        }
    }

    fn target(&mut self, unit: bool, verb: &str, v: Option<&Value>) {
        let targets = match v {
            Some(v) => self.values(v),
            None => vec![ValRef::All],
        };
        for t in targets {
            if t == ValRef::Dynamic {
                self.flags.insert(if unit {
                    Flag::DynamicUnit
                } else {
                    Flag::DynamicPackage
                });
            }
            let entry = Target {
                verb: verb.to_string(),
                target: t,
            };
            if unit {
                self.units.insert(entry);
            } else {
                self.packages.insert(entry);
            }
        }
    }

    fn stmts(&mut self, stmts: &[Statement]) -> Result<(), Reason> {
        for s in stmts {
            match s {
                Statement::List(a) => self.and_or(a)?,
                Statement::If(i) => {
                    for (cond, body) in &i.arms {
                        for a in cond {
                            self.and_or(a)?;
                        }
                        self.stmts(body)?;
                    }
                    if let Some(body) = &i.otherwise {
                        self.stmts(body)?;
                    }
                }
                Statement::Case(c) => {
                    for arm in &c.arms {
                        self.stmts(&arm.body)?;
                    }
                }
                Statement::For(f) => {
                    self.flags.insert(Flag::Loop);
                    self.stmts(&f.body)?;
                }
                Statement::While(w) => {
                    self.flags.insert(Flag::Loop);
                    for a in &w.cond {
                        self.and_or(a)?;
                    }
                    self.stmts(&w.body)?;
                }
            }
        }
        Ok(())
    }

    fn and_or(&mut self, a: &AndOr) -> Result<(), Reason> {
        for p in std::iter::once(&a.first).chain(a.rest.iter().map(|(_, p)| p)) {
            let feeds = p.commands.iter().any(|c| match c {
                Command::Simple(s) => data::data_ids(&s.redirects).next().is_some(),
                Command::Call(c) => data::data_ids(&c.redirects).next().is_some(),
                _ => false,
            });
            if feeds && p.commands.len() > 1 {
                return Err(Reason::HeredocTarget);
            }
            for c in &p.commands {
                self.command(c)?;
            }
        }
        Ok(())
    }

    fn command(&mut self, c: &Command) -> Result<(), Reason> {
        match c {
            Command::Assign(list) | Command::Local(list) => {
                if matches!(c, Command::Local(_)) {
                    self.builtins.insert("local");
                }
                for asg in list {
                    for part in &asg.value.parts {
                        if let Part::Subst(s) = part {
                            self.flags.insert(Flag::Substitution);
                            for inner in &s.body {
                                self.and_or(inner)?;
                            }
                        }
                    }
                }
            }
            Command::Export(_) => {
                self.builtins.insert("export");
            }
            Command::Simple(s) => self.simple(s)?,
            Command::Call(call) => {
                if data::data_ids(&call.redirects).next().is_some() {
                    return Err(Reason::HeredocTarget);
                }
                self.redirects(&call.redirects, false)?;
            }
            Command::Test(t) => {
                self.builtins.insert(match t.style {
                    TestStyle::DoubleBracket => "[[",
                    TestStyle::Bracket => "[",
                    TestStyle::Builtin => "test",
                });
            }
            Command::Arith(_) => {
                self.builtins.insert("((");
            }
        }
        Ok(())
    }

    /// The redirections of one command. Every written target is judged
    /// by [`Self::guard`]; with `data` (the command reads a data
    /// section) the `>` and `>>` targets are left to
    /// [`Self::data_writes`], which judges them with the codes of the
    /// data rule.
    fn redirects(&mut self, redirects: &[Redirect], data: bool) -> Result<(), Reason> {
        for r in redirects {
            match r {
                Redirect::File { op, target } => {
                    if *op == FileRedir::In {
                        self.read(target, op.as_str(), false);
                    } else {
                        let all = self.values(target);
                        let judged = data && matches!(op, FileRedir::Out | FileRedir::Append);
                        if !judged {
                            self.judge_candidates(target, &all, op.as_str(), Scope::Exact)?;
                        }
                        let paths: Vec<ValRef> = all.into_iter().filter(|p| !is_null(p)).collect();
                        if judged {
                            self.write_paths(paths, op.as_str(), Scope::Exact);
                        } else {
                            self.guarded_write_paths(paths, op.as_str(), Scope::Exact)?;
                        }
                    }
                }
                Redirect::Data(id) => {
                    self.reads_data.insert(*id);
                }
                Redirect::ErrToOut | Redirect::OutToErr => {}
            }
        }
        Ok(())
    }

    /// The files that receive a data section: the files of `tee` and the
    /// `>` and `>>` targets, `/dev/null` left out. The data rule has
    /// passed. Checks where the data lands (see the module documentation).
    fn data_writes(&mut self, s: &SimpleCommand, files: &[&Value]) -> Result<(), Reason> {
        let Some(id) = data::data_ids(&s.redirects).next() else {
            return Ok(());
        };
        self.flags.insert(Flag::DataToFile);
        let mut targets: Vec<(&str, &Value)> = Vec::new();
        if s.name == "tee" {
            targets.extend(files.iter().map(|v| ("tee", *v)));
        }
        for r in &s.redirects {
            if let Redirect::File { op, target } = r {
                if matches!(op, FileRedir::Out | FileRedir::Append) {
                    targets.push((op.as_str(), target));
                }
            }
        }
        for (by, v) in targets {
            for path in self.values(v) {
                if is_null(&path) {
                    continue;
                }
                match &path {
                    ValRef::Lit(p) if p.starts_with('/') => {
                        if path_in(DATA_REFUSED_PATHS, p, false) {
                            return Err(Reason::DataToCodePath);
                        }
                        if has_dot_dot(p) {
                            return Err(Reason::WritePathDotDot);
                        }
                        if path_in(DATA_FLAGGED_PATHS, p, false) {
                            self.flags.insert(Flag::DataToCodePath);
                        }
                    }
                    ValRef::Lit(_) | ValRef::All | ValRef::Dynamic => {
                        return Err(Reason::DataPathUnchecked);
                    }
                }
                self.data_writes.insert(DataWrite {
                    data: id,
                    by: by.to_string(),
                    path,
                });
            }
        }
        Ok(())
    }

    /// Checks where `cp`, `mv` or `ln -s` lands (see the module
    /// documentation): the destination, and, unless `-T` makes it exact,
    /// the entry `DEST/NAME` that the source (or link target) `.../NAME`
    /// gets when the destination is a directory. A landing path of
    /// [`DATA_REFUSED_PATHS`] is refused, one of [`DATA_FLAGGED_PATHS`]
    /// flagged. `tree`: what lands is a whole tree (`cp -r`, `cp -a`,
    /// `mv`), so a landing path above a listed one counts as well.
    ///
    /// When the final name of the source is not known as text (a value
    /// known only at run time, or a path ending in `.` or `..`, or `/`),
    /// the destination directory may not be near a listed path
    /// ([`dir_near_code`]): [`Reason::DataPathUnchecked`]. So is a
    /// destination (for `ln -s`, the link path) known only at run time: it
    /// cannot be checked. Nor can a relative one: where it lands
    /// depends on the working directory of the run. A destination with
    /// a `..` component is [`Reason::WritePathDotDot`].
    fn landing_rule(
        &mut self,
        source: &Value,
        dest: &Value,
        tree: bool,
        exact: bool,
    ) -> Result<(), Reason> {
        let sources = self.values(source);
        for d in self.values(dest) {
            let ValRef::Lit(d) = &d else {
                return Err(Reason::DataPathUnchecked);
            };
            let mut landing = vec![(d.clone(), tree && exact)];
            if !exact {
                for src in &sources {
                    match final_name(src) {
                        Some(name) => landing.push((format!("{d}/{name}"), tree)),
                        None if dir_near_code(d, tree) => {
                            return Err(Reason::DataPathUnchecked);
                        }
                        None => {}
                    }
                }
            }
            for (p, below) in &landing {
                self.code_path(p, *below)?;
            }
            if has_dot_dot(d) {
                return Err(Reason::WritePathDotDot);
            }
            if !d.starts_with('/') {
                return Err(Reason::DataPathUnchecked);
            }
        }
        Ok(())
    }

    /// Refuses a path of [`DATA_REFUSED_PATHS`] and flags one of
    /// [`DATA_FLAGGED_PATHS`] (with `tree`, a path above one counts).
    fn code_path(&mut self, p: &str, tree: bool) -> Result<(), Reason> {
        if path_in(DATA_REFUSED_PATHS, p, tree) {
            return Err(Reason::DataToCodePath);
        }
        if path_in(DATA_FLAGGED_PATHS, p, tree) {
            self.flags.insert(Flag::DataToCodePath);
        }
        Ok(())
    }

    /// `ln -s TARGET LINK`: where the link lands ([`Self::landing_rule`])
    /// and where it points. The target must be an absolute path known
    /// before the run ([`Reason::DataPathUnchecked`] otherwise). A
    /// relative target names a place only together with the directory
    /// the link is in, and a link does not stay there: `mv` and `cp -a`
    /// (mv(1), cp(1); POSIX rename() and symlink()) carry it, target
    /// text unchanged, to a directory where the same text names another
    /// place. An absolute target names the same place wherever the link
    /// goes, so it is judged once, here: a target in (or above) a path
    /// of [`DATA_REFUSED_PATHS`] is refused, one of
    /// [`DATA_FLAGGED_PATHS`] flagged, since a later write through the
    /// link lands there. A target with a `..` component (the lists are
    /// asked about the text first) is [`Reason::WritePathDotDot`]. A
    /// link that already exists on the host is the executor's concern
    /// (it opens with `O_NOFOLLOW`), not this one.
    fn link_rule(&mut self, target: &Value, at: &Value, exact: bool) -> Result<(), Reason> {
        self.landing_rule(target, at, false, exact)?;
        for t in self.values(target) {
            let ValRef::Lit(t) = &t else {
                return Err(Reason::DataPathUnchecked);
            };
            if !t.starts_with('/') {
                return Err(Reason::DataPathUnchecked);
            }
            self.code_path(t, true)?;
            if has_dot_dot(t) {
                return Err(Reason::WritePathDotDot);
            }
        }
        Ok(())
    }

    fn simple(&mut self, s: &SimpleCommand) -> Result<(), Reason> {
        data::feed_rule(&s.name, &s.args, &s.redirects)?;
        let feeds = data::data_ids(&s.redirects).next().is_some();
        self.redirects(&s.redirects, feeds)?;
        match s.name.as_str() {
            "exit" => {
                self.builtins.insert("exit");
                return Ok(());
            }
            "return" => {
                self.builtins.insert("return");
                return Ok(());
            }
            _ => {}
        }
        let inv = rules::classify(&s.name, &s.args).map_err(|e| e.reason)?;
        self.tools.insert(s.name.clone());
        let by = s.name.as_str();
        let recursive = inv.has(inv.tree);
        let no_target_dir = inv.has(&["-T", "--no-target-directory"]);
        let last_scope = if recursive {
            Scope::Tree
        } else if no_target_dir {
            Scope::Exact
        } else {
            Scope::OrInside
        };
        let operands: Vec<&Value> = inv.role_operands().collect();
        self.data_writes(s, &operands)?;
        let verb_name = inv.verb.map_or("", |v| v.name);
        match inv.ops.role {
            Role::Read => {}
            Role::ReadFiles => {
                // grep: the first operand is the pattern, unless -e gave it.
                let skip = usize::from(by == "grep" && !inv.has(&["-e"]));
                for v in operands.iter().skip(skip) {
                    self.read(v, by, false);
                }
            }
            Role::Write => {
                let scope = if recursive { Scope::Tree } else { Scope::Exact };
                // The files of a `tee` that reads a data section have
                // been judged by `data_writes`, with the codes of the
                // data rule.
                let judged = feeds && by == "tee";
                for v in operands {
                    if judged {
                        self.write(v, by, scope);
                    } else {
                        self.guarded_write(v, by, scope)?;
                    }
                }
            }
            Role::CopyTo => {
                if let Some((last, sources)) = operands.split_last() {
                    for v in sources {
                        self.landing_rule(v, last, recursive, no_target_dir)?;
                        self.read(v, by, recursive);
                    }
                    self.write(last, by, last_scope);
                }
            }
            Role::LinkName => {
                if let Some((last, targets)) = operands.split_last() {
                    for t in targets {
                        self.link_rule(t, last, no_target_dir)?;
                        self.link(t, last);
                    }
                    self.write(last, by, last_scope);
                }
            }
            Role::Move => {
                if let Some((last, sources)) = operands.split_last() {
                    for v in sources {
                        self.landing_rule(v, last, true, no_target_dir)?;
                        self.read(v, by, true);
                        // The source leaves its place with everything
                        // below it: judged as a recursive write.
                        self.moved_away(v, by)?;
                    }
                    self.write(last, by, last_scope);
                }
            }
            Role::Package | Role::Unit => {
                let unit = inv.ops.role == Role::Unit;
                let verb = if verb_name == "install" && inv.has(&["--only-upgrade"]) {
                    "upgrade"
                } else {
                    verb_name
                };
                for (_, v, shape) in inv.operands.iter().skip(inv.ops.lead.len()) {
                    if unit {
                        self.check_unit(v, *shape)?;
                    } else if verb == "install" || verb == "upgrade" {
                        self.check_pinned(v, *shape);
                    }
                }
                if operands.is_empty() {
                    match inv.ops.empty {
                        Empty::Nothing => {}
                        Empty::All => self.target(unit, verb, None),
                        Empty::AllPackages => {
                            self.flags.insert(Flag::AllPackages);
                            self.target(unit, verb, None);
                        }
                    }
                }
                for v in &operands {
                    self.target(unit, verb, Some(v));
                }
            }
        }
        Ok(())
    }
}

/// Whether an RPM package operand carries a version: `name-version` or
/// `name-version-release` (with or without `.arch`), recognised by a last
/// `-` part that starts with a digit. A name like `python3-libs` does
/// not; a rare name ending in `-<digit>...` is flagged too, which only
/// errs towards showing the flag.
fn rpm_has_version(s: &str) -> bool {
    s.rsplit_once('-')
        .is_some_and(|(name, v)| !name.is_empty() && v.starts_with(|c: char| c.is_ascii_digit()))
}

/// The components of a path after `.`, `..` and empty components are
/// resolved by text (`..` above the root stays at the root; a leading
/// `..` of a relative path is kept), and whether the path is absolute.
fn lexical_components(p: &str) -> (bool, Vec<&str>) {
    let absolute = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !absolute {
                    out.push("..");
                }
            }
            c => out.push(c),
        }
    }
    (absolute, out)
}

/// Whether one path component matches one pattern component of
/// [`SENSITIVE_READS`], [`DATA_REFUSED_PATHS`] or [`DATA_FLAGGED_PATHS`]
/// (at most one `*`).
fn component_matches(pat: &str, c: &str) -> bool {
    match pat.split_once('*') {
        None => pat == c,
        Some((pre, post)) => {
            c.len() >= pre.len() + post.len() && c.starts_with(pre) && c.ends_with(post)
        }
    }
}

/// Whether the pattern matches the path or a directory above it (the
/// path is at or below what the pattern names).
fn at_or_below(pat: &[&str], path: &[&str]) -> bool {
    match pat.split_first() {
        None => true,
        Some((&"**", rest)) => {
            (0..=path.len()).any(|k| at_or_below(rest, path.get(k..).unwrap_or_default()))
        }
        Some((p, rest)) => path
            .split_first()
            .is_some_and(|(c, more)| component_matches(p, c) && at_or_below(rest, more)),
    }
}

/// Whether `p`, read (and, with `tree`, everything below it), reads one
/// of [`SENSITIVE_READS`].
fn sensitive_read(p: &str, tree: bool) -> bool {
    path_in(SENSITIVE_READS, p, tree)
}

/// Whether `p` (and, with `tree`, everything below it) reaches an entry
/// of `list`: `p` is at or below an entry, or, with `tree`, an anchored
/// entry lies below `p`. `p` is resolved by text first.
fn path_in(list: &[&str], p: &str, tree: bool) -> bool {
    let (absolute, path) = lexical_components(p);
    list.iter().any(|entry| {
        let (anchored, pat) = match entry.strip_prefix('/') {
            Some(rest) => (true, rest.split('/').collect::<Vec<_>>()),
            None => (false, entry.split('/').collect::<Vec<_>>()),
        };
        if anchored && !absolute {
            return false;
        }
        if at_or_below(&pat, &path) {
            return true;
        }
        // A recursive read (or write) of a directory above a listed path.
        // Not for `**` entries, which may lie below any directory.
        anchored
            && tree
            && path.len() < pat.len()
            && pat.iter().zip(&path).all(|(p, c)| component_matches(p, c))
    })
}

/// Whether a name that starts with `start` may match one pattern
/// component (at most one `*`): one of the two is the start of the
/// other, the pattern taken up to its `*`.
fn may_complete(pat: &str, start: &str) -> bool {
    match pat.split_once('*') {
        None => pat.starts_with(start),
        Some((pre, _)) => pre.starts_with(start) || start.starts_with(pre),
    }
}

/// Whether a path that is the directory `dir`, then a name that starts
/// with `start`, then anything, names an entry of `list`: `dir` is at
/// or below an entry (with `tree`, or above one), or `start` is not
/// empty and may complete the last component of an entry whose
/// components before it match `dir` (for an entry starting with `**/`,
/// match the end of `dir`). `dir` is resolved by text first.
fn head_in(list: &[&str], dir: &str, start: &str, tree: bool) -> bool {
    if path_in(list, dir, tree) {
        return true;
    }
    if start.is_empty() {
        return false;
    }
    let (_, path) = lexical_components(dir);
    list.iter().any(|entry| {
        let (anywhere, rest) = match entry.strip_prefix("**/") {
            Some(rest) => (true, rest),
            None => (false, entry.strip_prefix('/').unwrap_or(entry)),
        };
        let pat: Vec<&str> = rest.split('/').collect();
        let Some((last, before)) = pat.split_last() else {
            return false;
        };
        let at = match path.len().checked_sub(before.len()) {
            Some(at) if anywhere || at == 0 => at,
            _ => return false,
        };
        may_complete(last, start)
            && before
                .iter()
                .zip(path.get(at..).unwrap_or_default())
                .all(|(p, c)| component_matches(p, c))
    })
}

/// The final name of a copied, moved or linked path as text: its last
/// component, trailing `/` ignored. `None` when it is not known: a value
/// known only at run time, `/`, or a last component `.` or `..` (`cp -r
/// SRC/. DEST` copies the content of `SRC` into `DEST` itself).
fn final_name(v: &ValRef) -> Option<&str> {
    let ValRef::Lit(s) = v else { return None };
    let name = s.trim_end_matches('/').rsplit('/').next()?;
    (!name.is_empty() && name != "." && name != "..").then_some(name)
}

/// Whether something of unknown name put into the directory `d` could
/// land on a listed path: `d` is a path of [`DATA_REFUSED_PATHS`] or
/// [`DATA_FLAGGED_PATHS`], lies inside one, or lies above one at any
/// level (`/`, `/etc`, `/usr/share`, `/var/lib`, `/etc/systemd`, ...). An
/// entry starting with `**/` (`.ssh`) may lie below any directory, so
/// with `tree` (a whole tree lands) every directory counts.
fn dir_near_code(d: &str, tree: bool) -> bool {
    [DATA_REFUSED_PATHS, DATA_FLAGGED_PATHS]
        .iter()
        .any(|list| path_in(list, d, true) || (tree && list.iter().any(|e| e.starts_with("**/"))))
}

/// Whether the tool changes the mode, the owner or the group of its
/// operands: a directory above a listed path counts for it even
/// without `-R`.
fn changes_mode_or_owner(by: &str) -> bool {
    matches!(by, "chmod" | "chown" | "chgrp")
}

/// Whether a path has a `..` component.
fn has_dot_dot(p: &str) -> bool {
    p.split('/').any(|c| c == "..")
}

/// No empty, `.` or `..` component (an absolute path starts with one empty
/// component, and a trailing `/` gives one more, which is fine).
fn path_is_normal(p: &str) -> bool {
    let inner = p.strip_prefix('/').unwrap_or(p);
    let inner = inner.strip_suffix('/').unwrap_or(inner);
    inner.is_empty()
        || inner
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::ast::{Arg, Part};
    use crate::{parse, parse_canon, write_canon};

    fn fx(src: &str) -> Effects {
        let tree = parse(src.as_bytes()).unwrap_or_else(|e| panic!("{src}: {e}"));
        let e = effects(&tree).unwrap();
        // The canonical form gives the same effects.
        let c = write_canon(&tree);
        let again = parse_canon(c.text.as_bytes(), &c.data).unwrap();
        assert_eq!(effects(&again).unwrap(), e, "{src}");
        e
    }

    fn lit(s: &str) -> ValRef {
        ValRef::Lit(s.to_string())
    }

    #[test]
    fn redirects_and_writes() {
        let e = fx("cat /etc/a > /tmp/b 2>> /var/log/c < /etc/d\nrm -rf -- /srv/old\n");
        assert_eq!(e.tools, ["cat", "rm"]);
        let paths: Vec<(&ValRef, &str, Scope)> = e
            .writes
            .iter()
            .map(|w| (&w.path, w.by.as_str(), w.scope))
            .collect();
        assert_eq!(
            paths,
            [
                (&lit("/srv/old"), "rm", Scope::Tree),
                (&lit("/tmp/b"), ">", Scope::Exact),
                (&lit("/var/log/c"), "2>>", Scope::Exact),
            ]
        );
        assert_eq!(e.flags, [Flag::RecursiveWrite]);
    }

    #[test]
    fn copy_move_link() {
        let e = fx("cp -p /a /b\ncp -T /c /d\nmv /e /f\nln -sfT /g /h\nln -s /i /j\n");
        let w: Vec<String> = e
            .writes
            .iter()
            .map(|w| format!("{} {} {:?}", w.by, w.scope.as_str(), w.path))
            .collect();
        assert_eq!(
            w,
            [
                "cp or-inside Lit(\"/b\")",
                "cp exact Lit(\"/d\")",
                "mv exact Lit(\"/e\")",
                "mv or-inside Lit(\"/f\")",
                "ln exact Lit(\"/h\")",
                "ln or-inside Lit(\"/j\")",
            ]
        );
    }

    #[test]
    fn variables_resolve_to_their_literals() {
        let e = fx(concat!(
            "dir=/srv/app\n",
            "for u in a.service b.service; do\n  systemctl restart \"$u\"\ndone\n",
            "rm -f -- \"$dir/x\"\n",
            "pkg=app\napt-get install -y \"$pkg\"\n",
        ));
        assert_eq!(e.writes[0].path, lit("/srv/app/x"));
        assert_eq!(
            e.units,
            [
                Target {
                    verb: "restart".into(),
                    target: lit("a.service")
                },
                Target {
                    verb: "restart".into(),
                    target: lit("b.service")
                },
            ]
        );
        assert_eq!(e.packages[0].target, lit("app"));
        assert_eq!(e.flags, [Flag::Loop]);
    }

    #[test]
    fn runtime_values_are_dynamic_and_flagged() {
        let e = fx(concat!(
            "v=\"$(cat /etc/x)\"\n",
            "rm -f -- \"$v\"\n",
            "f() {\n  local p=\"$1\"\n  touch -- \"$p\"\n}\n",
            "f /a\n",
        ));
        assert!(e.writes.iter().all(|w| w.path == ValRef::Dynamic));
        assert_eq!(e.builtins, ["local"]);
        assert_eq!(e.flags, [Flag::Substitution, Flag::DynamicPath]);
    }

    #[test]
    fn growing_values_become_dynamic() {
        let e = fx("p=/a\nwhile true; do\n  p=\"$p/a\"\n  cat -- \"$p\"\ndone\n");
        assert_eq!(e.reads[0].path, ValRef::Dynamic);
        let e = fx("p=/a\nq=\"$p\"\np=\"$q\"\ntouch -- \"$p\"\n");
        assert_eq!(e.writes[0].path, lit("/a"));
    }

    #[test]
    fn odd_paths_are_flagged_and_relative_ones_refused() {
        let e = fx("touch /b/./c\ntouch /d//e\ntouch /f/\n");
        assert_eq!(e.flags, [Flag::PathNotNormal]);
        let tree = parse(b"touch /a\n").unwrap();
        assert!(effects(&tree).unwrap().flags.is_empty());
        assert_eq!(
            parse(b"touch a\n").unwrap_err().reason,
            Reason::WritePathRelative
        );
        assert!(path_is_normal("/"));
        assert!(path_is_normal("/etc/x/"));
        assert!(!path_is_normal("/etc/./x"));
        assert!(!path_is_normal("/etc/.."));
    }

    #[test]
    fn packages_and_units() {
        let e = fx(concat!(
            "apt-get update\napt-get upgrade -y\n",
            "apt-get install -y --only-upgrade openssl\n",
            "dnf upgrade -y --security\ndpkg -s openssl\n",
            "systemctl restart app.service\nsystemctl status app.service\n",
        ));
        let p: Vec<String> = e
            .packages
            .iter()
            .map(|t| format!("{} {:?}", t.verb, t.target))
            .collect();
        assert_eq!(
            p,
            [
                "status Lit(\"openssl\")",
                "update All",
                "upgrade Lit(\"openssl\")",
                "upgrade All",
            ]
        );
        let u: Vec<String> = e
            .units
            .iter()
            .map(|t| format!("{} {:?}", t.verb, t.target))
            .collect();
        assert_eq!(
            u,
            [
                "restart Lit(\"app.service\")",
                "status Lit(\"app.service\")",
            ]
        );
        assert_eq!(e.flags, [Flag::AllPackages]);
    }

    #[test]
    fn hand_built_tree_breaking_a_rule_is_refused() {
        let mut tree = parse(b"apt-get install -y app\n").unwrap();
        if let Statement::List(a) = &mut tree.body[0] {
            if let Command::Simple(s) = &mut a.first.commands[0] {
                s.args.push(Arg::Flag("-o".into()));
            }
        }
        assert_eq!(effects(&tree), Err(Reason::ToolOption));
    }

    #[test]
    fn links_record_where_they_point() {
        let e = fx("t=/etc/shadow\nln -s -- \"$t\" /tmp/x\nln -s /srv/rel /tmp/y\n");
        assert_eq!(
            e.links,
            [
                Link {
                    at: lit("/tmp/x"),
                    target: lit("/etc/shadow")
                },
                Link {
                    at: lit("/tmp/y"),
                    target: lit("/srv/rel")
                },
            ]
        );
        assert!(e.writes.iter().all(|w| w.by == "ln"));
        assert!(e.flags.is_empty());
        let e = fx("ln -sT /a/./b /tmp/z\n");
        assert_eq!(e.flags, [Flag::PathNotNormal]);
        assert!(e.to_text().contains("link \"/tmp/z\" \"/a/./b\"\n"));
    }

    #[test]
    fn reads_are_listed() {
        let e = fx("grep -q x /a /b\ngrep -e x /c\ncat - < /d\ncp /e /f\nmv /g /h\n");
        let r: Vec<String> = e
            .reads
            .iter()
            .map(|r| format!("{} {:?}", r.by, r.path))
            .collect();
        assert_eq!(
            r,
            [
                "grep Lit(\"/a\")",
                "grep Lit(\"/b\")",
                "grep Lit(\"/c\")",
                "< Lit(\"/d\")",
                "cp Lit(\"/e\")",
                "mv Lit(\"/g\")",
            ]
        );
        // The source of a move is listed as the path itself.
        assert!(e.flags.is_empty());
        let e = fx("v=\"$(id -u)\"\ncat -- \"$v\"\n");
        assert_eq!(e.flags, [Flag::Substitution, Flag::DynamicRead]);
    }

    #[test]
    fn sensitive_reads() {
        for p in [
            "/etc/shadow",
            "/etc/shadow-",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/app",
            "/etc/ssh/ssh_host_rsa_key",
            "/root",
            "/root/.bash_history",
            "/home/u/x",
            "/home/u/.ssh/id_ed25519",
            ".ssh/authorized_keys",
            "a/.ssh",
            "/srv/deploy/.ssh/id_rsa",
            "/var/lib/pezate",
            "/var/lib/pezated-exec/state",
            "/etc/pezate/pezate.toml",
            "/run/pezate/sock",
            "/run/pezated-exec.sock",
            "/etc//shadow",
            "/etc/./shadow",
            "/tmp/../etc/shadow",
            "/../etc/shadow",
        ] {
            assert!(sensitive_read(p, false), "{p}");
        }
        for p in [
            "/etc/passwd",
            "/etc/shadowx",
            "/etc/ssh/ssh_host_rsa_key.pub",
            "/etc/ssh/sshd_config",
            "/etc/ssh",
            "/rootfs",
            "/homes",
            "/etc/pezatex",
            "/var/lib",
            "/",
            "etc/shadow",
            "shadow",
            "/root/../etc/hosts",
            "a/.sshx",
        ] {
            assert!(!sensitive_read(p, false), "{p}");
        }
        // A recursive read of a directory above a secret.
        for p in ["/", "/etc", "/etc/ssh", "/var", "/var/lib", "/run"] {
            assert!(sensitive_read(p, true), "{p}");
        }
        for p in ["/etc/app", "/srv/app", "/var/log", "etc"] {
            assert!(!sensitive_read(p, true), "{p}");
        }
    }

    #[test]
    fn code_path_lists() {
        let refused = |p: &str| path_in(DATA_REFUSED_PATHS, p, false);
        let flagged = |p: &str| path_in(DATA_FLAGGED_PATHS, p, false);
        for p in [
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/etc/sudoers.d/app",
            "/etc/ld.so.preload",
            "/etc/pam.d/common-auth",
            "/root/.ssh/authorized_keys",
            "/home/u/.ssh/authorized_keys2",
            "/srv/deploy/.ssh/rc",
            ".ssh/authorized_keys",
            "/etc/polkit-1/rules.d/10-x.rules",
            "/usr/share/polkit-1/actions/x.policy",
            "/etc/pezate",
            "/etc/pezate/pezate.toml",
            "/var/lib/pezate/x",
            "/var/lib/pezated-exec/x",
            "/run/pezate/sock",
            "/run/pezated-exec.sock",
            "/etc//sudoers.d/./x",
            "/etc/app/../pam.d/x",
            "/../etc/ld.so.preload",
        ] {
            assert!(refused(p), "{p}");
            assert!(!flagged(p), "{p}");
        }
        for p in [
            "/etc/sudoersx",
            "/etc/sudoers.dpkg-old",
            "/etc/ld.so.preload.bak",
            "/etc/ld.so.conf",
            "/etc/pam.conf",
            "/etc/ssh/sshd_config",
            "/home/u/.sshx/a",
            "/usr/share/polkit-1x",
            "/etc/pezatex",
            "/var/lib/app",
            "/run/app",
            "/etc",
            "/",
            "etc/sudoers",
            "/etc/pam.d/../app.conf",
        ] {
            assert!(!refused(p), "{p}");
        }
        for p in [
            "/etc/crontab",
            "/etc/cron.d/x",
            "/etc/cron.hourly/x",
            "/var/spool/cron/crontabs/root",
            "/etc/systemd/system/x.service",
            "/usr/lib/systemd/system/x.service",
            "/lib/systemd/system/x.service",
            "/run/systemd/system/x.service",
            "/etc/profile",
            "/etc/profile.d/x.sh",
            "/etc/bash.bashrc",
            "/etc/environment",
            "/etc/apt/apt.conf.d/99x",
            "/etc/apt/sources.list",
            "/etc/apt/sources.list.d/x.list",
            "/etc/dnf/dnf.conf",
            "/etc/yum.repos.d/x.repo",
            "/etc/init.d/x",
            "/etc/rc.local",
            "/usr/local/bin/x",
            "/usr/local/sbin/x",
            "/etc/ld.so.conf.d/x.conf",
            "/etc/modprobe.d/x.conf",
            "/etc/udev/rules.d/99-x.rules",
            "/etc/./cron.d//x",
        ] {
            assert!(flagged(p), "{p}");
            assert!(!refused(p), "{p}");
        }
        for p in [
            "/etc/app/app.conf",
            "/etc/systemd-x",
            "/usr/local/lib/x",
            "/usr/local/share/x",
            "/etc/apt/preferences.d/x",
            "/etc/udev/hwdb.d/x",
            "/var/spool/cronx",
            "/etc/profilex",
            "etc/crontab",
            "/etc",
        ] {
            assert!(!flagged(p), "{p}");
        }
        // With `tree`, a directory above a refused path matches.
        for p in ["/", "/etc", "/var/lib", "/run", "/usr/share"] {
            assert!(path_in(DATA_REFUSED_PATHS, p, true), "{p}");
        }
        for p in ["/srv", "/var/lib/app", "/usr/share/doc", "/home/u"] {
            assert!(!path_in(DATA_REFUSED_PATHS, p, true), "{p}");
        }
        // Every entry is absolute or starts with `**/`, has no empty, `.`
        // or `..` component and at most one `*` per component, as the
        // matcher expects.
        for list in [SENSITIVE_READS, DATA_REFUSED_PATHS, DATA_FLAGGED_PATHS] {
            for e in list {
                let rest = e
                    .strip_prefix('/')
                    .or_else(|| e.strip_prefix("**/"))
                    .unwrap();
                for c in rest.split('/') {
                    assert!(!c.is_empty() && c != "." && c != ".." && c != "**", "{e}");
                    assert!(c.matches('*').count() <= 1, "{e}");
                }
            }
        }
    }

    #[test]
    fn final_names_and_directories_near_listed_paths() {
        let paths = [
            lit("/a/b"),
            lit("/a/b/"),
            lit("b"),
            lit("/"),
            lit("/a/."),
            lit("/a/.."),
            ValRef::Dynamic,
        ];
        let names: Vec<Option<&str>> = paths.iter().map(final_name).collect();
        assert_eq!(
            names,
            [Some("b"), Some("b"), Some("b"), None, None, None, None]
        );
        for d in [
            "/",
            "/etc",
            "/usr",
            "/usr/share",
            "/usr/lib",
            "/var/lib",
            "/var/spool",
            "/run",
            "/etc/systemd",
            "/etc/systemd/system",
            "/etc/sudoers.d",
            "/etc/apt",
            "/usr/local",
            "/root/.ssh",
            "/srv/u/.ssh/x",
        ] {
            assert!(dir_near_code(d, false), "{d}");
        }
        for d in ["/srv", "/srv/app", "/var/backups", "/opt/app", "/usr/bin"] {
            assert!(!dir_near_code(d, false), "{d}");
            // A whole tree of unknown name may hold a .ssh anywhere.
            assert!(dir_near_code(d, true), "{d}");
        }
    }

    #[test]
    fn dev_null_is_not_listed_as_a_write() {
        let e = fx("cat -- /etc/a > /dev/null 2>> /dev/null\nrm -f -- /dev/null\n");
        let w: Vec<String> = e
            .writes
            .iter()
            .map(|w| format!("{} {:?}", w.by, w.path))
            .collect();
        // A tool writing it is still listed; a redirection is not.
        assert_eq!(w, ["rm Lit(\"/dev/null\")"]);
    }

    #[test]
    fn version_pins() {
        assert_eq!(
            fx("apt-get install -y 'app=1.2-1'\n").flags,
            [Flag::VersionPinned]
        );
        assert_eq!(
            fx("dnf upgrade -y app-1.2-3.el9\n").flags,
            [Flag::VersionPinned]
        );
        assert!(fx("dpkg -s 'app=1.2-1'\n").flags.is_empty());
        assert!(fx("dnf install -y python3-libs app\n").flags.is_empty());
        assert!(rpm_has_version("openssl-3.0.7"));
        assert!(rpm_has_version("kernel-core-5.14.0-1.el9.x86_64"));
        assert!(!rpm_has_version("kernel-core.x86_64"));
        assert!(!rpm_has_version("python3-libs"));
    }

    #[test]
    fn unit_policy_reaches_resolved_values() {
        for src in [
            "u=app.service\nu=dbus.service\nsystemctl restart \"$u\"\n",
            "for u in a.service rescue.target; do\n  systemctl start \"$u\"\ndone\n",
            "systemctl restart debug-shell.service\n",
            "systemctl stop basic.target\n",
        ] {
            let e = parse(src.as_bytes()).unwrap_err();
            assert_eq!(e.reason, Reason::ToolUnitRefused, "{src}");
        }
        // A hand-built tree that slips a refused unit past the parser is
        // still refused by the extraction.
        let mut tree = parse(b"u=app.service\nsystemctl restart \"$u\"\n").unwrap();
        if let Statement::List(a) = &mut tree.body[0] {
            if let Command::Assign(list) = &mut a.first.commands[0] {
                list[0].value.parts = vec![Part::Lit("auditd.service".into())];
            }
        }
        assert_eq!(effects(&tree), Err(Reason::ToolUnitRefused));
        // Queries of refused units, and stopping the debug shell, are fine.
        let e = fx(concat!(
            "systemctl status systemd-journald.service dbus.socket\n",
            "systemctl is-active rescue.target\n",
            "systemctl stop debug-shell.service\n",
        ));
        assert_eq!(e.units.len(), 4);
    }

    #[test]
    fn a_protected_unit_is_never_stopped() {
        // stop of a protected-stop
        // unit, spelled directly, through a variable, in a loop, or as a
        // bare or template-instance name, are refused with the fixed code.
        for src in [
            "systemctl stop ssh.service\n",
            "systemctl stop sshd\n",
            "systemctl --no-pager stop app.service nftables.service\n",
            "systemctl stop firewalld.service\n",
            "systemctl stop ssh.socket\n",
            "systemctl stop 'getty@tty1.service'\n",
            "u=NetworkManager.service\nsystemctl stop \"$u\"\n",
            "for u in app.service ufw.service; do\n  systemctl stop \"$u\"\ndone\n",
        ] {
            let e = parse(src.as_bytes()).unwrap_err();
            assert_eq!(e.reason, Reason::ToolUnitRefused, "{src}");
            assert_eq!(e.reason.code(), "tool_unit_refused", "{src}");
        }
        // Every entry of the shared list, templates given an instance
        // (quoted: `@` is not a bare character here).
        for entry in pezate_unit_policy::PROTECTED_STOP_UNITS {
            let unit = entry.replace(pezate_unit_policy::PROTECTED_TEMPLATE_MARK, "@x.");
            let src = format!("systemctl stop '{unit}'\n");
            let e = parse(src.as_bytes()).unwrap_err();
            assert_eq!(e.reason, Reason::ToolUnitRefused, "{src}");
        }
        // A hand-built tree that slips a protected unit past the parser is
        // still refused by the extraction.
        let mut tree = parse(b"u=app.service\nsystemctl stop \"$u\"\n").unwrap();
        if let Statement::List(a) = &mut tree.body[0] {
            if let Command::Assign(list) = &mut a.first.commands[0] {
                list[0].value.parts = vec![Part::Lit("sshd.service".into())];
            }
        }
        assert_eq!(effects(&tree), Err(Reason::ToolUnitRefused));
        // A normal stop still works, and a protected unit may still be
        // restarted, reloaded or queried.
        let e = fx(concat!(
            "systemctl stop app.service\n",
            "systemctl -q stop app-worker.service\n",
            "systemctl restart sshd.service\n",
            "systemctl reload nftables.service\n",
            "systemctl is-active ssh.service\n",
        ));
        let u: Vec<String> = e
            .units
            .iter()
            .map(|t| format!("{} {:?}", t.verb, t.target))
            .collect();
        assert_eq!(
            u,
            [
                "is-active Lit(\"ssh.service\")",
                "reload Lit(\"nftables.service\")",
                "restart Lit(\"sshd.service\")",
                "stop Lit(\"app-worker.service\")",
                "stop Lit(\"app.service\")",
            ]
        );
    }

    #[test]
    fn a_dynamic_unit_is_refused_for_a_state_change() {
        // More than MAX_RESOLVED values make the unit dynamic.
        let items: Vec<String> = (0..=MAX_RESOLVED)
            .map(|k| format!("u{k}.service"))
            .collect();
        let src = format!(
            "for u in {}; do\n  systemctl restart \"$u\"\ndone\n",
            items.join(" ")
        );
        let tree = parse(src.as_bytes()).unwrap();
        assert_eq!(effects(&tree), Err(Reason::ToolUnitRefused));
        let src = src.replace("restart", "status");
        let e = fx(&src);
        assert!(e.flags.contains(&Flag::DynamicUnit));
    }

    #[test]
    fn text_form() {
        let e = fx("x='a\"b'\ntouch -- \"/t/$x\"\nexit 0\n");
        assert_eq!(
            e.to_text(),
            "# pezate level-b-effects/1\ntool touch\nbuiltin exit\nwrite exact touch \"/t/a\\\"b\"\n"
        );
    }
}
