// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A narrow, rule-based reader for the bash procedures that the planner's AI
//! writes (the "human version" of an Level-B step).
//!
//! The goal is to read such a script without any AI, turn away every form
//! that could let text or data become code while it runs, and (in later
//! steps) write the script out again in one canonical form, which is the
//! only version that is signed, audited and run. The original bytes are never
//! run. This crate also extracts what a script touches, for the planner and
//! the approval screen.
//!
//! Turned-away input gets a [`Rejection`] with a stable [`Reason`] code of one
//! of two kinds: [`Kind::Refused`] (the rules forbid it) and
//! [`Kind::Unsupported`] (this version does not accept it yet; the model can
//! rewrite around it). The grammar accepted here is deliberately narrower
//! than bash: when a form is not clearly understood, it is turned away.
//!
//! The pieces so far: the character check ([`check_chars`]), the lexer
//! ([`lex`]), the parser ([`parse`]) for simple commands, assignments,
//! lists, pipelines, redirections, `if`, `case`, `for`, `while`, `until`
//! and functions, the writer of the canonical form `level-b-canon/1`
//! ([`write_canon`]) and its strict reader ([`parse_canon`]), and (step 4)
//! command substitution as the right side of an assignment, the tests
//! `[[ ]]`, `[ ]` and `test`, and arithmetic `$(( ))` and `(( ))` over
//! variables that only ever hold integers.
//!
//! Step 6: every tool command is checked against the rule of its tool (a
//! positive list of options, verbs and operand shapes; see the private
//! `rules` module and [`TOOLS`]), and [`effects`] extracts what a parsed
//! script touches: tools, paths written and read, links created, units
//! and packages with their verbs, and flags. systemctl verbs that change a
//! unit are checked against the shared unit policy
//! (`pezate-unit-policy`, the same list the configuration uses).
//!
//! Step 5: a here-document with a single-quoted delimiter (`<<'EOF'`) is
//! accepted as the input of `tee` writing files, or of `cat` writing to a
//! file. Its body leaves the script and becomes a data section `d1`,
//! `d2`, ... ([`DataSection`], [`Script::data`]), a separate file of the
//! signed bundle, which the canonical form reads as
//! `< "${PEZATE_DATA}/d1"`; see the private `data` module. [`write_canon`]
//! returns the canonical text with the data sections ([`Canon`]), and
//! [`parse_canon`] takes both. `tee` must discard its standard output
//! with `> /dev/null`. Data may not be written where the system reads it
//! as code or security policy ([`DATA_REFUSED_PATHS`]; `cp`, `mv` and
//! `ln -s` may not land there either), and is strongly flagged where it
//! configures what runs ([`DATA_FLAGGED_PATHS`]).
//!
//! Every other write is judged by the same two lists: a redirection
//! (`>`, `>>`, `2>`, `2>>`) or a tool that writes its operands (`tee`,
//! `chmod`, `chown`, `chgrp`, `touch`, `mkdir`, `rm`, `rmdir`) may not
//! write to a path of [`DATA_REFUSED_PATHS`]
//! ([`Reason::WriteToProtectedPath`]; recursively above one,
//! [`Reason::WriteAboveProtectedPath`]), and is strongly flagged on a
//! path of [`DATA_FLAGGED_PATHS`] ([`Flag::WriteToCodePath`]). The
//! source of `mv` is judged as a recursive write: a protected path, or
//! a directory above one, may not be moved away (it is listed as a
//! write of the path itself). Nor may the mode,
//! owner or group of a directory above one be changed, with or without
//! `-R`.
//!
//! A path that is written, and what a link points to, may not have a
//! `..` component ([`Reason::WritePathDotDot`]): `..` is
//! resolved on the host from where the path before it really is, not by
//! text.
//! A path that is written must be absolute
//! ([`Reason::WritePathRelative`], or [`Reason::DataPathUnchecked`] for
//! data, copies and links): where a relative one lands depends on the
//! working directory of the run.
//! What `ln -s` points to must be an absolute path
//! ([`Reason::DataPathUnchecked`]): a link can be moved or copied to
//! another directory, where a relative target names another place.
//!
//! A written path known only at run time (a positional parameter of a
//! function, a variable that is also set from a command, a variable
//! with more than [`MAX_RESOLVED`] strings or [`MAX_RESOLVED_BYTES`]
//! bytes of them) is still judged on every
//! string the script itself may give it: the arguments of the calls,
//! the literals assigned, the loop words. When those cannot all be
//! listed the write is turned away ([`Reason::WritePathUnbounded`]).
//! A written path with a part read at run time (a command substitution,
//! arithmetic) is also judged by what the script says it starts with:
//! `"/etc/sudoers.d/$name"` is refused whatever `name` holds.
//! A recursive write, the source of `mv` and a change of mode or owner
//! may not take a path with a part read at run time, whatever is
//! written before that part ([`Reason::WritePathRunTime`]): the part
//! may hold `..`.
//! A script whose variables may hold more than 1 MiB of strings
//! together is refused as a whole
//! ([`Reason::ResolvedValuesTooLarge`]).
//!
//! A value known only at run time (a variable, a positional parameter,
//! `"$@"`) may not stand before `--` in the arguments of a tool, where it
//! could carry an option; see [`OPERANDS_WITHOUT_END_OF_OPTIONS`] for the
//! one narrow exception.
//!
//! # Who may link this crate
//!
//! The planner, the CLI (approval screen and re-derivation check) and the
//! auditor link it. **The runner and the executor (`pezated-exec`) must never
//! link it**: they only compare the hash of the signed canonical bytes and
//! must not contain a shell parser that could disagree with the one used at
//! review time. The crate has no third-party dependencies (only the
//! dependency-free workspace crate `pezate-unit-policy`) and never looks at
//! the host; every function is pure.

mod ast;
mod candidates;
mod canon;
mod chars;
mod data;
mod effects;
mod lexer;
mod parser;
mod reason;
mod rules;
mod tools;

pub use ast::{
    AndOr, Arg, ArithExpr, ArithOp, Assignment, Call, Case, CaseArm, Command, Connector, Export,
    FileRedir, For, FuncId, Function, If, IntOp, Part, Pattern, Pipeline, Redirect, Script,
    SimpleCommand, Statement, StrOp, Substitution, Test, TestExpr, TestStyle, UnaryTest, Value,
    VarId, While,
};
pub use canon::{parse_canon, write_canon, Canon, CANON_HEADER, CANON_VERSION};
pub use chars::check_chars;
pub use data::{data_name, DataSection, DATA_VARIABLE, MAX_DATA_BYTES, MAX_DATA_SECTIONS};
pub use effects::{
    effects, DataId, DataWrite, Effects, Flag, Link, PathRead, PathWrite, Scope, Target, ValRef,
    DATA_FLAGGED_PATHS, DATA_REFUSED_PATHS, EFFECTS_VERSION, MAX_RESOLVED, MAX_RESOLVED_BYTES,
    SENSITIVE_READS,
};
pub use lexer::{
    lex, ArithToken, ArithTokenKind, DqPart, HereDoc, Op, Param, Redir, Token, TokenKind, Word,
    WordPart,
};
pub use parser::parse;
pub use reason::{Kind, Pos, Reason, Rejection};
pub use tools::{EXPORT_NAMES, FORBIDDEN_COMMANDS, OPERANDS_WITHOUT_END_OF_OPTIONS, TOOLS};

/// Upper bound for the whole input, in bytes (64 KiB).
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Upper bound for one line, in bytes, not counting the newline. 4096 is
/// this crate's choice.
pub const MAX_LINE_BYTES: usize = 4096;
/// Upper bound for nesting (16). The parser counts one level
/// for each compound command, function body, command substitution, and
/// group or negation inside a test or an arithmetic expression, all
/// together. The lexer, which reads command substitutions before the parser
/// sees them, also stops at this many nested substitutions on its own.
pub const MAX_DEPTH: usize = 16;
/// Upper bound for the number of words (65536).
pub const MAX_WORDS: usize = 65_536;
/// Upper bound for the number of distinct values in the value table
/// (4096).
pub const MAX_VALUES: usize = 4096;
/// Upper bound for the number of functions (64).
pub const MAX_FUNCTIONS: usize = 64;
/// Upper bound for a variable name, in bytes. This crate's choice.
pub const MAX_NAME_BYTES: usize = 64;
/// Upper bound for a here-document delimiter, in bytes. This crate's choice.
pub const MAX_HEREDOC_DELIMITER_BYTES: usize = 32;

/// The limits in force. Only tests lower them; callers always get the
/// constants above.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) max_input: usize,
    pub(crate) max_line: usize,
    pub(crate) max_depth: usize,
    pub(crate) max_words: usize,
    pub(crate) max_values: usize,
    pub(crate) max_functions: usize,
    pub(crate) max_data_sections: usize,
    pub(crate) max_data_bytes: usize,
}

impl Limits {
    pub(crate) const DEFAULT: Limits = Limits {
        max_input: MAX_INPUT_BYTES,
        max_line: MAX_LINE_BYTES,
        max_depth: MAX_DEPTH,
        max_words: MAX_WORDS,
        max_values: MAX_VALUES,
        max_functions: MAX_FUNCTIONS,
        max_data_sections: MAX_DATA_SECTIONS,
        max_data_bytes: MAX_DATA_BYTES,
    };
}

/// Maps byte offsets to lines and columns.
pub(crate) struct Lines {
    starts: Vec<usize>,
}

impl Lines {
    pub(crate) fn new(src: &[u8]) -> Lines {
        let mut starts = vec![0];
        for (i, b) in src.iter().enumerate() {
            if *b == b'\n' {
                starts.push(i + 1);
            }
        }
        Lines { starts }
    }

    pub(crate) fn pos(&self, offset: usize) -> Pos {
        // The index of the last line start at or before `offset`.
        let idx = self.starts.partition_point(|s| *s <= offset).max(1) - 1;
        let start = self.starts.get(idx).copied().unwrap_or(0);
        Pos {
            offset,
            line: idx + 1,
            column: offset - start + 1,
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_compound;
#[cfg(test)]
mod tests_parse;
#[cfg(test)]
mod tests_step4;
#[cfg(test)]
mod tests_step5;
#[cfg(test)]
mod tests_writes;
