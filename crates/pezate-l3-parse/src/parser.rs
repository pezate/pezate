// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The parser: tokens to the tree of [`crate::ast`].
//!
//! Step 2: simple commands, assignments, `export`, `exit`,
//! sequences (`;` and newline), `&&`, `||`, `!`, pipelines and the
//! redirections the lexer accepts (to files only, the target being a
//! value). `set -euo pipefail` is accepted and dropped at the top level.
//!
//! Step 3: `if`/`elif`/`else`, `case` with literal patterns and a final
//! `*)`, `for NAME in WORD...`, `while` and `until`, and functions
//! `name() { ...; }` defined once at the top level, with `local`, `return`
//! and the positional parameters inside them. Compound commands stand
//! alone as statements; their nesting is limited by [`crate::MAX_DEPTH`].
//!
//! Step 4: `"$(...)"` as the whole right side of an assignment or `local`
//! (quoted or not: bash does not split it there; anywhere else it is
//! unsupported, unquoted as in step 2 and quoted with its own code). Its
//! body holds and-or lists of simple commands, calls and assignments, and
//! what it assigns does not count after it. The tests `[[ ]]`, `[ ]` and
//! `test` with a fixed set of operators, and arithmetic `$(( ))` (in the
//! same places as `$(...)`) and `(( ))`. One [`crate::MAX_DEPTH`] counts compound commands,
//! function bodies, substitutions, and groups and negations in tests and
//! arithmetic.
//!
//! # Variables that are read
//!
//! A variable may be read only where the script has surely assigned it
//! (so that nothing is ever read from the environment). The rule is
//! conservative and does not look at values:
//!
//! - assignments in a pipeline of two or more commands, or in a pipeline
//!   after `&&` or `||`, do not count outside it;
//! - after `if` and `case`, only what every branch assigns counts (and
//!   nothing, for a missing `else` or `*)`, beyond the conditions);
//! - what a loop body assigns does not count after the loop, nor does the
//!   `for` variable;
//! - a function body starts with nothing assigned. A variable it reads
//!   before assigning it is a need of the function; every call outside
//!   functions checks that the needs of the function, and of all functions
//!   it calls, are assigned at that point.
//!
//! # Values that reach arithmetic or options
//!
//! Two rules look at every assignment of a variable in the whole script
//! (not at the flow, so a later assignment counts as much as an earlier
//! one), and are judged once the script is read:
//!
//! - a variable may be used in arithmetic (`$(( ))`, `(( ))` and the
//!   integer operands of tests, which `[[ ]]` evaluates as arithmetic) only
//!   if every assignment of it is an integer literal, an arithmetic result,
//!   `$?`, `$#`, or a copy of such a variable. Anything else (a parameter,
//!   a command substitution, a non-integer literal) is refused: there, data
//!   would become code;
//! - before `--` in the arguments of a tool, a value known only at run time
//!   is refused, since it could start with `-` and carry an option. A value
//!   that starts with a literal, `$?` or `$#` is fine. For the tools of
//!   [`crate::OPERANDS_WITHOUT_END_OF_OPTIONS`] only, one variable alone is
//!   fine if every assignment of it is a literal that does not start with
//!   `-`. Calls of the script's functions, `exit` and `return` are not
//!   checked: a function's parameters are checked where it passes them on.
//!
//! Inside a function, only variables that the function surely declared
//! `local` may be assigned (plain assignments and `for` variables), so that
//! a function never changes a variable of its caller.
//!
//! # Functions
//!
//! A function is defined at the top level, once, before any call outside
//! functions (a function body may call a function defined later). Its
//! name matches `^[a-z][a-z0-9_]{0,31}$` and is not a tool, builtin,
//! reserved word or one of [`crate::tools`]'s other command names. The
//! calls between functions must not form a cycle.
//!
//! Step 5: a here-document `<<'EOF'` is read as a [`Redirect::Data`],
//! its body kept once per distinct content in [`Script::data`], only as the
//! one input of `tee FILE...` or `cat > FILE` (the private `data` module
//! has the rule). Names starting with `PEZATE_` may not be assigned or
//! read.
//!
//! The same parser reads the canonical form (see [`crate::parse_canon`]) in
//! [`Mode::Canon`], where the `readonly vN='...'` lines of the value table
//! are accepted before the first statement or function, `"${vN}"`
//! reads the value, and `< "${PEZATE_DATA}/dN"` reads a data section.

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{
    self, AndOr, Arg, ArithExpr, ArithOp, Assignment, Call, Case, CaseArm, Command, Connector,
    Export, FileRedir, For, FuncId, Function, If, IntOp, Part, Pattern, Pipeline, Redirect, Script,
    SimpleCommand, Statement, StrOp, Substitution, Test, TestExpr, TestStyle, UnaryTest, Value,
    VarId, While,
};
use crate::data::{self, DataSection};
use crate::effects::{self, DataId};
use crate::lexer::{
    self, ArithToken, ArithTokenKind, DqPart, Op, Param, Redir, Token, TokenKind, Word, WordPart,
};
use crate::rules::{self, Shape};
use crate::tools;
use crate::{Limits, Lines, Pos, Reason, Rejection};

/// Which grammar the parser applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// The human version, written by the model.
    Human,
    /// The canonical form, as printed by the writer.
    Canon,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Options {
    pub(crate) limits: Limits,
    pub(crate) mode: Mode,
    /// Canonical mode: the number of data sections given, so that a
    /// reference to `dN` beyond them is [`Reason::DataReference`].
    pub(crate) data_given: usize,
}

impl Options {
    pub(crate) const HUMAN: Options = Options {
        limits: Limits::DEFAULT,
        mode: Mode::Human,
        data_given: 0,
    };
}

/// Parses the human version of a script.
///
/// The input is checked and lexed first ([`crate::lex`]), then parsed. The
/// first problem is returned. A parsed script can be written in the
/// canonical form with [`crate::write_canon`].
pub fn parse(input: &[u8]) -> Result<Script, Rejection> {
    parse_with(input, &Options::HUMAN)
}

pub(crate) fn parse_with(input: &[u8], opts: &Options) -> Result<Script, Rejection> {
    let tokens = lexer::lex_with(input, &opts.limits)?;
    let eof = Lines::new(input).pos(input.len());
    let parser = Parser {
        defined_somewhere: prescan(&tokens),
        toks: &tokens,
        i: 0,
        eof,
        opts: *opts,
        vars: Vec::new(),
        var_ids: BTreeMap::new(),
        values: BTreeSet::new(),
        readonly: BTreeMap::new(),
        body_started: false,
        known: Known::default(),
        depth: 0,
        func: None,
        func_ids: BTreeMap::new(),
        func_names: Vec::new(),
        defs: Vec::new(),
        def_order: Vec::new(),
        closures: BTreeMap::new(),
        subst: 0,
        origins: Vec::new(),
        checks: Vec::new(),
        lits: Vec::new(),
        data: Vec::new(),
        data_index: BTreeMap::new(),
        landings: Vec::new(),
    };
    parser.script()
}

/// The names written as `name ()` anywhere at the top level of the token
/// list, so that a call before the definition can be told from an unknown
/// command.
fn prescan(toks: &[Token]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for w in toks.windows(3) {
        if let [Token {
            kind: TokenKind::Word(word),
            ..
        }, Token {
            kind: TokenKind::Op(Op::LParen),
            ..
        }, Token {
            kind: TokenKind::Op(Op::RParen),
            ..
        }] = w
        {
            if let Some(name) = word.as_bare() {
                out.insert(name.to_string());
            }
        }
    }
    out
}

/// What a command turned out to be.
enum Cmd {
    Real(Command),
    /// `set -euo pipefail`: dropped.
    SetStrict,
    /// `readonly vN='...'` in the canonical value table: dropped.
    ValueDef,
}

/// What a pipeline or an and-or list turned out to be.
enum Stmt<T> {
    Real(T),
    /// A dropped command that must stand alone, with where it was.
    Special(Reason, Pos),
}

/// Where a list of statements is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    /// The top level: function definitions and `set -euo pipefail` are
    /// accepted here only.
    Top,
    /// The body of a compound command or a function.
    Body,
    /// A condition: lists of simple commands only.
    Cond,
}

/// What ends a list of statements (it is not consumed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The end of the input.
    Eof,
    /// One of these reserved words, unquoted, in command position.
    Words(&'static [&'static str]),
    /// `}`
    Brace,
    /// `;;` or `esac`
    Arm,
}

/// The variables surely assigned at the current point, with an undo log
/// so that branches and subshells can be taken back cheaply.
#[derive(Debug, Default)]
struct Known {
    set: Vec<bool>,
    log: Vec<VarId>,
}

impl Known {
    fn contains(&self, id: VarId) -> bool {
        self.set.get(id.0).copied().unwrap_or(false)
    }

    fn insert(&mut self, id: VarId) {
        if self.contains(id) {
            return;
        }
        if self.set.len() <= id.0 {
            self.set.resize(id.0 + 1, false);
        }
        if let Some(slot) = self.set.get_mut(id.0) {
            *slot = true;
        }
        self.log.push(id);
    }

    fn mark(&self) -> usize {
        self.log.len()
    }

    /// The variables added since `mark`.
    fn since(&self, mark: usize) -> BTreeSet<VarId> {
        self.log
            .get(mark..)
            .unwrap_or_default()
            .iter()
            .copied()
            .collect()
    }

    /// Takes back the variables added since `mark` and returns them.
    fn undo(&mut self, mark: usize) -> BTreeSet<VarId> {
        let mut out = BTreeSet::new();
        while self.log.len() > mark {
            let Some(id) = self.log.pop() else { break };
            if let Some(slot) = self.set.get_mut(id.0) {
                *slot = false;
            }
            out.insert(id);
        }
        out
    }
}

/// Where an assigned value came from, for the checks that look at every
/// assignment of a variable (see [`Parser::run_checks`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Src {
    /// A literal integer (`^-?(0|[1-9][0-9]{0,17})$`).
    Int { nonneg: bool },
    /// Another literal.
    Lit { dash: bool },
    /// An arithmetic result.
    Arith,
    /// `$?` or `$#` alone.
    Status,
    /// A copy of another variable, `"${y}"` alone.
    Copy(VarId),
    /// Anything else: a positional parameter, `"$@"`, a command
    /// substitution, a value made of several parts. (`read` is not accepted
    /// yet; when it is, what it reads is this too.)
    Other,
}

/// A use of a variable that can only be judged once every assignment of
/// it has been seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    /// A bare name in arithmetic, or an integer operand of a test: every
    /// assignment must be an integer, an arithmetic result or a copy of
    /// such a variable.
    Arith,
    /// `$name` in arithmetic: refused as [`Check::Arith`] would, and
    /// otherwise unsupported (written without `$`).
    ArithDollar,
    /// One variable alone before `--`, for a tool of
    /// [`tools::OPERANDS_WITHOUT_END_OF_OPTIONS`]: every assignment must
    /// be a literal that does not start with `-`.
    LiteralOperand,
    /// One variable alone as a package or unit operand (step 6): every
    /// assignment must be a literal of the shape.
    Operand(Shape),
}

/// How the arguments before `--` of a command are checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operands {
    /// `exit`, `return` and calls of the script's functions: their
    /// arguments are statuses or positional parameters, not options of a
    /// tool (a function that passes them on is checked where it does).
    Exempt,
    /// A tool: no value known only at run time before `--`.
    Strict,
    /// A tool of [`tools::OPERANDS_WITHOUT_END_OF_OPTIONS`]: as `Strict`,
    /// but one variable alone may stand before `--` if it is only ever
    /// assigned literals that do not start with `-`.
    LiteralVars,
}

fn src_of(v: &Value) -> Src {
    match v.parts.as_slice() {
        [Part::Lit(s)] if is_int_lit(s) => Src::Int {
            nonneg: !s.starts_with('-'),
        },
        [Part::Lit(s)] => Src::Lit {
            dash: s.starts_with('-'),
        },
        [Part::Var(id)] => Src::Copy(*id),
        [Part::Status | Part::Count] => Src::Status,
        [Part::Arith(_)] => Src::Arith,
        _ => Src::Other,
    }
}

/// `^-?(0|[1-9][0-9]{0,17})$`
fn is_int_lit(s: &str) -> bool {
    let d = s.strip_prefix('-').unwrap_or(s);
    !d.is_empty()
        && d.len() <= 18
        && d.bytes().all(|c| c.is_ascii_digit())
        && (d == "0" || !d.starts_with('0'))
        && s != "-0"
}

/// Whether a literal that is not a plain integer looks like a number with
/// a base, a prefix or a leading zero (`16#ff`, `0x1f`, `010`).
fn looks_based(s: &str) -> bool {
    let d = s.strip_prefix('-').unwrap_or(s);
    d.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && d.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'#' | b'_' | b'@'))
}

/// Every unary operator of bash's `[[ ]]` (bash manual, CONDITIONAL
/// EXPRESSIONS), not only those of [`UnaryTest`]. Bash reads one of these,
/// written as an unquoted word, as the operator wherever an operand could
/// start: `[[ -x == 'b' ]]` is `-x` applied to `==`, then a syntax error.
const BASH_UNARY_TESTS: &[&str] = &[
    "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-p", "-r", "-s", "-t", "-u", "-w", "-x",
    "-O", "-G", "-L", "-S", "-N", "-o", "-v", "-R", "-z", "-n",
];

fn unary_test(s: &str) -> Option<UnaryTest> {
    UnaryTest::ALL.iter().copied().find(|t| t.as_str() == s)
}

fn int_op(s: &str) -> Option<IntOp> {
    IntOp::ALL.iter().copied().find(|t| t.as_str() == s)
}

fn str_op(s: &str) -> Option<StrOp> {
    match s {
        "==" => Some(StrOp::Eq),
        "!=" => Some(StrOp::Ne),
        _ => None,
    }
}

/// The right side of an assignment when it is exactly one `$(...)` or
/// `$((...))`, quoted or not.
enum Rhs<'t> {
    Subst(&'t [Token]),
    Arith(&'t [ArithToken]),
}

fn rhs_expansion(w: &Word) -> Option<Rhs<'_>> {
    let [WordPart::Bare(first), part] = w.parts.as_slice() else {
        return None;
    };
    if !first
        .split_once('=')
        .is_some_and(|(_, after)| after.is_empty())
    {
        return None;
    }
    match part {
        WordPart::CommandSubst(t) => Some(Rhs::Subst(t)),
        WordPart::Arith(a) => Some(Rhs::Arith(a)),
        WordPart::DoubleQuoted(dq) => match dq.as_slice() {
            [DqPart::CommandSubst(t)] => Some(Rhs::Subst(t)),
            [DqPart::Arith(a)] => Some(Rhs::Arith(a)),
            _ => None,
        },
        _ => None,
    }
}

/// The function whose body is being parsed.
struct FuncCtx {
    id: FuncId,
    name: String,
    /// Variables read before the body assigns them.
    needs: BTreeSet<VarId>,
    /// The functions it calls, with the first call's position.
    calls: BTreeMap<FuncId, Pos>,
}

/// A defined function.
struct FuncDef {
    body: Vec<Statement>,
    needs: BTreeSet<VarId>,
    calls: BTreeMap<FuncId, Pos>,
}

struct Parser<'t> {
    toks: &'t [Token],
    i: usize,
    eof: Pos,
    opts: Options,
    vars: Vec<String>,
    var_ids: BTreeMap<String, VarId>,
    /// The distinct literal values seen, for the value limit.
    values: BTreeSet<String>,
    /// Canonical mode: the value table, by name.
    readonly: BTreeMap<String, String>,
    body_started: bool,
    known: Known,
    /// The nesting of compound commands (a function body counts).
    depth: usize,
    func: Option<FuncCtx>,
    /// Function ids, given out at the first mention (call or definition).
    func_ids: BTreeMap<String, FuncId>,
    func_names: Vec<String>,
    /// By id: the definition, once parsed.
    defs: Vec<Option<FuncDef>>,
    /// The ids in order of definition.
    def_order: Vec<FuncId>,
    /// See [`prescan`].
    defined_somewhere: BTreeSet<String>,
    /// The needs of a function and of everything it calls, once computed.
    closures: BTreeMap<FuncId, Vec<VarId>>,
    /// The nesting of command substitutions being parsed.
    subst: usize,
    /// By variable id: where every assignment of it came from.
    origins: Vec<Vec<Src>>,
    /// Uses judged at the end, in the order they were met.
    checks: Vec<(Check, VarId, Pos)>,
    /// By variable id: the literals assigned to it (whole values only).
    lits: Vec<BTreeSet<String>>,
    /// Human mode: the distinct here-document bodies, by id in order of
    /// reading (renumbered at the end).
    data: Vec<DataSection>,
    /// Human mode: body to id.
    data_index: BTreeMap<String, DataId>,
    /// Every tool command, and every `exit`, `return` and function call
    /// with a redirection that writes: where its writes land is judged
    /// at the end, once every assignment is known (see
    /// [`crate::effects`]).
    landings: Vec<(SimpleCommand, Option<FuncId>, Pos)>,
}

fn is_separator(kind: Option<&TokenKind>) -> bool {
    matches!(
        kind,
        None | Some(
            TokenKind::Newline | TokenKind::Op(Op::Semi | Op::AndAnd | Op::OrOr | Op::Pipe)
        )
    )
}

/// Whether the token ends a simple command: a separator, or `;;` (which
/// the statement list then accepts only in a `case` arm).
fn ends_command(kind: Option<&TokenKind>) -> bool {
    is_separator(kind) || matches!(kind, Some(TokenKind::Op(Op::DoubleSemi)))
}

fn is_ident(s: &str) -> bool {
    let b = s.as_bytes();
    b.first()
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// The names a script may give its own variables: `[a-z][a-z0-9_]*`.
fn is_var_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// The names a script may give its functions: `^[a-z][a-z0-9_]{0,31}$`.
/// No outside rule gives a pattern; this is the crate's default.
fn is_func_name(s: &str) -> bool {
    s.len() <= 32 && is_var_name(s)
}

/// The names of the canonical value table: `v` and a number without a
/// leading zero.
fn is_value_name(s: &str) -> bool {
    s.strip_prefix('v').is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 9
            && !n.starts_with('0')
            && n.bytes().all(|c| c.is_ascii_digit())
    })
}

/// An option written as a word: `^--?[A-Za-z0-9][A-Za-z0-9-]{0,31}$`.
pub(crate) fn is_flag(s: &str) -> bool {
    let rest = s.strip_prefix("--").or_else(|| s.strip_prefix('-'));
    rest.is_some_and(|r| {
        r.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && r.len() <= 32
            && r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

/// The text of a word whose parts are all literal (unquoted, single-quoted
/// or double-quoted text with no expansion).
fn literal_text(w: &Word) -> Option<String> {
    let mut out = String::new();
    for p in &w.parts {
        match p {
            WordPart::Bare(s) | WordPart::SingleQuoted(s) => out.push_str(s),
            WordPart::DoubleQuoted(dq) => {
                for d in dq {
                    match d {
                        DqPart::Lit(s) => out.push_str(s),
                        DqPart::Param(_) | DqPart::CommandSubst(_) | DqPart::Arith(_) => {
                            return None
                        }
                    }
                }
            }
            WordPart::Param(_) | WordPart::CommandSubst(_) | WordPart::Arith(_) => return None,
        }
    }
    Some(out)
}

/// Whether the name part of a declaration argument (up to the first `=`, or
/// the whole word) contains an expansion.
fn name_is_dynamic(w: &Word) -> bool {
    for p in &w.parts {
        match p {
            WordPart::Bare(s) | WordPart::SingleQuoted(s) => {
                if s.contains('=') {
                    return false;
                }
            }
            WordPart::DoubleQuoted(dq) => {
                for d in dq {
                    match d {
                        DqPart::Lit(s) => {
                            if s.contains('=') {
                                return false;
                            }
                        }
                        DqPart::Param(_) | DqPart::CommandSubst(_) | DqPart::Arith(_) => {
                            return true
                        }
                    }
                }
            }
            WordPart::Param(_) | WordPart::CommandSubst(_) | WordPart::Arith(_) => return true,
        }
    }
    false
}

/// `-c`, `-ec`, `-xc`, ...: a short option cluster that contains `c`.
fn is_shell_c(s: &str) -> bool {
    s.strip_prefix('-')
        .is_some_and(|r| r.contains('c') && r.bytes().all(|c| c.is_ascii_alphabetic()))
}

/// Whether the word is exactly `"$@"` (or `"${@}"`): one double-quoted part
/// holding only that expansion. Anything next to it, even `''`, changes
/// what bash makes of it when there are no arguments.
fn is_all_args_word(parts: &[WordPart]) -> bool {
    matches!(parts, [WordPart::DoubleQuoted(dq)] if matches!(dq.as_slice(), [DqPart::Param(Param::AllArgs)]))
}

enum AssignShape<'w> {
    /// `name=` and the parts of the value.
    Assign(&'w str, Vec<WordPart>),
    /// `name+=`.
    Append,
    /// Not an assignment.
    No,
}

/// Splits `name=value` (an unquoted `name=` at the start of the word).
fn assign_shape(w: &Word) -> AssignShape<'_> {
    let Some((WordPart::Bare(first), rest)) = w.parts.split_first() else {
        return AssignShape::No;
    };
    let Some((name, after)) = first.split_once('=') else {
        return AssignShape::No;
    };
    if name.strip_suffix('+').is_some_and(is_ident) {
        return AssignShape::Append;
    }
    if !is_ident(name) {
        return AssignShape::No;
    }
    let mut parts = Vec::with_capacity(rest.len() + 1);
    if !after.is_empty() {
        parts.push(WordPart::Bare(after.to_string()));
    }
    parts.extend(rest.iter().cloned());
    AssignShape::Assign(name, parts)
}

/// Keeps the variables that are in every one of `paths`.
fn intersection(paths: Vec<BTreeSet<VarId>>) -> BTreeSet<VarId> {
    let mut it = paths.into_iter();
    let Some(mut acc) = it.next() else {
        return BTreeSet::new();
    };
    for p in it {
        acc.retain(|id| p.contains(id));
    }
    acc
}

impl<'t> Parser<'t> {
    fn kind(&self) -> Option<&TokenKind> {
        self.toks.get(self.i).map(|t| &t.kind)
    }

    fn kind_at(&self, k: usize) -> Option<&TokenKind> {
        self.toks.get(self.i + k).map(|t| &t.kind)
    }

    fn pos(&self) -> Pos {
        self.toks.get(self.i).map_or(self.eof, |t| t.pos)
    }

    /// The current token, when it is one unquoted literal word.
    fn bare(&self) -> Option<&str> {
        match self.kind() {
            Some(TokenKind::Word(w)) => w.as_bare(),
            _ => None,
        }
    }

    fn err<T>(&self, reason: Reason, pos: Pos) -> Result<T, Rejection> {
        Err(Rejection { reason, pos })
    }

    fn canon(&self) -> bool {
        self.opts.mode == Mode::Canon
    }

    fn skip_newlines(&mut self) {
        while matches!(self.kind(), Some(TokenKind::Newline)) {
            self.i += 1;
        }
    }

    fn script(mut self) -> Result<Script, Rejection> {
        let mut body = self.stmts(Ctx::Top, End::Eof)?;
        self.run_checks()?;
        let landings = std::mem::take(&mut self.landings);
        // Every call in a function body names a function defined by now.
        for id in &self.def_order {
            let Some(Some(def)) = self.defs.get(id.0) else {
                continue;
            };
            for (callee, pos) in &def.calls {
                if !matches!(self.defs.get(callee.0), Some(Some(_))) {
                    return self.err(Reason::UnknownCommand, *pos);
                }
            }
        }
        // Function ids in order of definition.
        let mut new_id = BTreeMap::new();
        let mut functions = Vec::with_capacity(self.def_order.len());
        for (k, id) in self.def_order.iter().enumerate() {
            new_id.insert(*id, FuncId(k));
            let def = self.defs.get_mut(id.0).and_then(Option::take);
            functions.push(Function {
                name: self.func_names.get(id.0).cloned().unwrap_or_default(),
                body: def.map(|d| d.body).unwrap_or_default(),
            });
        }
        let mut var = |_: &mut VarId| {};
        let mut func = |id: &mut FuncId| {
            if let Some(n) = new_id.get(id) {
                *id = *n;
            }
        };
        let mut data = |_: &mut DataId| {};
        let mut ids = ast::Ids {
            var: &mut var,
            func: &mut func,
            data: &mut data,
        };
        for f in &mut functions {
            ast::walk_ids_mut(&mut f.body, &mut ids);
        }
        ast::walk_ids_mut(&mut body, &mut ids);
        let mut script = Script {
            vars: self.vars,
            functions,
            body,
            data: Vec::new(),
        };
        // Data sections in the order of first reference in the canonical
        // text (functions first), so that `d1`, `d2`, ... are as written.
        let old = self.data;
        let mut order: BTreeMap<DataId, DataId> = BTreeMap::new();
        let mut sections: Vec<DataSection> = Vec::with_capacity(old.len());
        ast::walk_data_mut(&mut script, &mut |id: &mut DataId| {
            let new = match order.get(id) {
                Some(new) => *new,
                None => {
                    let new = DataId(sections.len());
                    order.insert(*id, new);
                    let bytes = old.get(id.0).map(|d| d.bytes.clone()).unwrap_or_default();
                    sections.push(DataSection { id: new, bytes });
                    new
                }
            };
            *id = new;
        });
        script.data = sections;
        // Where data, copies and every other write land.
        // Each with the function it stands in, by its final id.
        let judged = landings
            .iter()
            .map(|(c, f, _)| (c, f.and_then(|id| new_id.get(&id).copied())));
        if let Err((k, reason)) = effects::landing_rule(&script, judged) {
            // A reason about the script as a whole is given at its start.
            let pos = match k {
                Some(k) => landings.get(k).map_or(self.eof, |(_, _, p)| *p),
                None => Pos {
                    offset: 0,
                    line: 1,
                    column: 1,
                },
            };
            return Err(Rejection { reason, pos });
        }
        Ok(script)
    }

    fn at_end(&self, end: End) -> bool {
        match end {
            End::Eof => self.kind().is_none(),
            End::Words(words) => self.bare().is_some_and(|b| words.contains(&b)),
            End::Brace => matches!(self.kind(), Some(TokenKind::Op(Op::RBrace))),
            End::Arm => {
                matches!(self.kind(), Some(TokenKind::Op(Op::DoubleSemi)))
                    || self.bare() == Some("esac")
            }
        }
    }

    /// Parses statements up to `end` (not consumed).
    fn stmts(&mut self, ctx: Ctx, end: End) -> Result<Vec<Statement>, Rejection> {
        let mut out = Vec::new();
        loop {
            self.skip_newlines();
            if self.at_end(end) {
                return Ok(out);
            }
            if self.kind().is_none() {
                return self.err(Reason::SyntaxError, self.eof);
            }
            if let Some(s) = self.statement(ctx)? {
                out.push(s);
            }
            match self.kind() {
                None => {}
                Some(TokenKind::Newline | TokenKind::Op(Op::Semi)) => self.i += 1,
                Some(TokenKind::Op(Op::DoubleSemi)) if end == End::Arm => {}
                Some(_) => return self.err(Reason::SyntaxError, self.pos()),
            }
        }
    }

    /// A non-empty body up to `end`.
    fn body(&mut self, end: End) -> Result<Vec<Statement>, Rejection> {
        let list = self.stmts(Ctx::Body, end)?;
        if list.is_empty() {
            return self.err(Reason::SyntaxError, self.pos());
        }
        Ok(list)
    }

    /// A non-empty condition up to one of `words`.
    fn cond(&mut self, words: &'static [&'static str]) -> Result<Vec<AndOr>, Rejection> {
        let list = self.stmts(Ctx::Cond, End::Words(words))?;
        if list.is_empty() {
            return self.err(Reason::SyntaxError, self.pos());
        }
        let mut out = Vec::with_capacity(list.len());
        for s in list {
            match s {
                Statement::List(a) => out.push(a),
                _ => return self.err(Reason::CompoundPlacement, self.pos()),
            }
        }
        Ok(out)
    }

    fn expect_word(&mut self, word: &str) -> Result<(), Rejection> {
        if self.bare() != Some(word) {
            return self.err(Reason::SyntaxError, self.pos());
        }
        self.i += 1;
        Ok(())
    }

    /// After a compound command or a function definition: it must stand
    /// alone.
    fn after_compound(&self) -> Result<(), Rejection> {
        match self.kind() {
            Some(
                TokenKind::Redir(_)
                | TokenKind::HereDoc(_)
                | TokenKind::Op(Op::Pipe | Op::AndAnd | Op::OrOr),
            ) => self.err(Reason::CompoundPlacement, self.pos()),
            _ => Ok(()),
        }
    }

    fn enter(&mut self, pos: Pos) -> Result<(), Rejection> {
        if self.depth + 1 > self.opts.limits.max_depth {
            return self.err(Reason::TooDeep, pos);
        }
        self.depth += 1;
        Ok(())
    }

    /// Parses one statement. `None` for what is not kept in the body: a
    /// dropped command, or a function definition (kept apart).
    fn statement(&mut self, ctx: Ctx) -> Result<Option<Statement>, Rejection> {
        let pos = self.pos();
        if let Some(TokenKind::Word(w)) = self.kind() {
            let bare = w.as_bare();
            if bare == Some("function") {
                return self.err(Reason::FunctionKeyword, pos);
            }
            if let Some(k) = bare.filter(|b| tools::COMPOUND_WORDS.contains(b)) {
                if ctx == Ctx::Cond {
                    return self.err(Reason::CompoundPlacement, pos);
                }
                let k = k.to_string();
                self.enter(pos)?;
                let s = match k.as_str() {
                    "if" => self.if_cmd()?,
                    "case" => self.case_cmd()?,
                    "for" => self.for_cmd()?,
                    _ => self.while_cmd(k == "until")?,
                };
                self.depth -= 1;
                self.after_compound()?;
                self.body_started = true;
                return Ok(Some(s));
            }
            if matches!(self.kind_at(1), Some(TokenKind::Op(Op::LParen))) {
                self.function_def(ctx, pos)?;
                self.after_compound()?;
                self.body_started = true;
                return Ok(None);
            }
        }
        match self.and_or()? {
            Stmt::Real(a) => {
                self.body_started = true;
                Ok(Some(Statement::List(a)))
            }
            Stmt::Special(_, _) if ctx == Ctx::Top => Ok(None),
            Stmt::Special(reason, pos) => self.err(reason, pos),
        }
    }

    /// Sets the variables that every path assigned since `mark`.
    fn join(&mut self, mark: usize, paths: Vec<BTreeSet<VarId>>) {
        self.known.undo(mark);
        for id in intersection(paths) {
            self.known.insert(id);
        }
    }

    fn if_cmd(&mut self) -> Result<Statement, Rejection> {
        self.i += 1;
        let m0 = self.known.mark();
        let mut arms = Vec::new();
        let mut paths = Vec::new();
        let otherwise = loop {
            let cond = self.cond(&["then"])?;
            self.expect_word("then")?;
            let mc = self.known.mark();
            let body = self.body(End::Words(&["elif", "else", "fi"]))?;
            let mut path = self.known.undo(mc);
            path.extend(self.known.since(m0));
            paths.push(path);
            arms.push((cond, body));
            match self.bare() {
                Some("elif") => self.i += 1,
                Some("else") => {
                    self.i += 1;
                    let mc = self.known.mark();
                    let body = self.body(End::Words(&["fi"]))?;
                    let mut path = self.known.undo(mc);
                    path.extend(self.known.since(m0));
                    paths.push(path);
                    self.expect_word("fi")?;
                    break Some(body);
                }
                _ => {
                    self.expect_word("fi")?;
                    paths.push(self.known.since(m0));
                    break None;
                }
            }
        };
        self.join(m0, paths);
        Ok(Statement::If(If { arms, otherwise }))
    }

    fn case_cmd(&mut self) -> Result<Statement, Rejection> {
        self.i += 1;
        let Some(Token {
            kind: TokenKind::Word(w),
            pos,
        }) = self.toks.get(self.i)
        else {
            return self.err(Reason::SyntaxError, self.pos());
        };
        self.i += 1;
        let word = self.value(&w.parts, *pos)?;
        self.expect_word("in")?;
        let m0 = self.known.mark();
        let mut arms = Vec::new();
        let mut paths = Vec::new();
        let mut has_default = false;
        loop {
            self.skip_newlines();
            if self.bare() == Some("esac") {
                self.i += 1;
                break;
            }
            let arm_pos = self.pos();
            if has_default || matches!(self.kind(), Some(TokenKind::Op(Op::LParen))) {
                return self.err(Reason::CasePattern, arm_pos);
            }
            let mut patterns = Vec::new();
            loop {
                let pos = self.pos();
                let toks = self.toks;
                let pattern = match toks.get(self.i).map(|t| &t.kind) {
                    Some(TokenKind::Word(w)) => {
                        // In the canonical form a pattern is a reference to
                        // the value table, `"${vN}"`.
                        let text = match literal_text(w) {
                            Some(s) => Some(s),
                            None if self.canon() => {
                                match self.build_value(&w.parts, pos)?.parts.as_slice() {
                                    [Part::Lit(s)] => Some(s.clone()),
                                    _ => None,
                                }
                            }
                            None => None,
                        };
                        let Some(s) = text else {
                            return self.err(Reason::CasePattern, pos);
                        };
                        let v = Value {
                            parts: vec![Part::Lit(s.clone())],
                        };
                        self.register(&v, pos)?;
                        Pattern::Lit(s)
                    }
                    Some(TokenKind::Op(Op::Star)) => Pattern::Default,
                    None => return self.err(Reason::SyntaxError, self.eof),
                    Some(_) => return self.err(Reason::SyntaxError, pos),
                };
                self.i += 1;
                patterns.push(pattern);
                match self.kind() {
                    Some(TokenKind::Op(Op::Pipe)) => self.i += 1,
                    Some(TokenKind::Op(Op::RParen)) => {
                        self.i += 1;
                        break;
                    }
                    _ => return self.err(Reason::SyntaxError, self.pos()),
                }
            }
            if patterns.contains(&Pattern::Default) {
                if patterns.len() > 1 {
                    return self.err(Reason::CasePattern, arm_pos);
                }
                has_default = true;
            }
            let mc = self.known.mark();
            let body = self.stmts(Ctx::Body, End::Arm)?;
            paths.push(self.known.undo(mc));
            arms.push(CaseArm { patterns, body });
            match self.kind() {
                Some(TokenKind::Op(Op::DoubleSemi)) => self.i += 1,
                _ => {
                    // `esac` after the last arm, without `;;`.
                    self.expect_word("esac")?;
                    break;
                }
            }
        }
        if !has_default {
            paths.push(BTreeSet::new());
        }
        self.join(m0, paths);
        Ok(Statement::Case(Case { word, arms }))
    }

    fn for_cmd(&mut self) -> Result<Statement, Rejection> {
        self.i += 1;
        let pos = self.pos();
        let name = match self.kind() {
            Some(TokenKind::Word(w)) => match w.as_bare() {
                Some(n) => n.to_string(),
                None => return self.err(Reason::VariableName, pos),
            },
            _ => return self.err(Reason::SyntaxError, pos),
        };
        let var = self.bind_name(&name, pos)?;
        self.i += 1;
        match self.kind() {
            Some(TokenKind::Word(w)) if w.as_bare() == Some("in") => self.i += 1,
            Some(TokenKind::Newline | TokenKind::Op(Op::Semi)) => {
                return self.err(Reason::ForWithoutIn, pos)
            }
            Some(TokenKind::Word(w)) if w.as_bare() == Some("do") => {
                return self.err(Reason::ForWithoutIn, pos)
            }
            _ => return self.err(Reason::SyntaxError, self.pos()),
        }
        // In a function, the loop variable must be a local of it.
        if self.func.is_some() && self.subst == 0 && !self.known.contains(var) {
            return self.err(Reason::OuterAssignment, pos);
        }
        let mut items = Vec::new();
        loop {
            let Some(t) = self.toks.get(self.i) else {
                return self.err(Reason::SyntaxError, self.eof);
            };
            match &t.kind {
                TokenKind::Newline | TokenKind::Op(Op::Semi) => {
                    self.i += 1;
                    break;
                }
                TokenKind::Word(w) => {
                    self.i += 1;
                    let v = self.build_value(&w.parts, t.pos)?;
                    self.register(&v, t.pos)?;
                    self.add_origin(var, src_of(&v));
                    self.add_lit(var, &v);
                    items.push(v);
                }
                k => return self.err(self.stray(k), t.pos),
            }
        }
        self.skip_newlines();
        self.expect_word("do")?;
        let m0 = self.known.mark();
        self.known.insert(var);
        let body = self.body(End::Words(&["done"]))?;
        self.expect_word("done")?;
        self.known.undo(m0);
        Ok(Statement::For(For { var, items, body }))
    }

    fn while_cmd(&mut self, until: bool) -> Result<Statement, Rejection> {
        self.i += 1;
        let cond = self.cond(&["do"])?;
        self.expect_word("do")?;
        let m0 = self.known.mark();
        let body = self.body(End::Words(&["done"]))?;
        self.expect_word("done")?;
        self.known.undo(m0);
        Ok(Statement::While(While { until, cond, body }))
    }

    fn func_id(&mut self, name: &str) -> FuncId {
        if let Some(id) = self.func_ids.get(name) {
            return *id;
        }
        let id = FuncId(self.func_names.len());
        self.func_names.push(name.to_string());
        self.defs.push(None);
        self.func_ids.insert(name.to_string(), id);
        id
    }

    fn is_defined(&self, id: FuncId) -> bool {
        matches!(self.defs.get(id.0), Some(Some(_)))
    }

    /// `name() { ...; }` at `self.i` (on the name).
    fn function_def(&mut self, ctx: Ctx, pos: Pos) -> Result<(), Rejection> {
        if !matches!(self.kind_at(2), Some(TokenKind::Op(Op::RParen))) {
            let at = self.toks.get(self.i + 2).map_or(self.eof, |t| t.pos);
            return self.err(Reason::SyntaxError, at);
        }
        if ctx != Ctx::Top {
            return self.err(Reason::NestedFunction, pos);
        }
        let Some(name) = self.bare() else {
            return self.err(Reason::FunctionName, pos);
        };
        if !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return self.err(Reason::BadFunctionName, pos);
        }
        if tools::shadows(name) {
            return self.err(Reason::FunctionShadows, pos);
        }
        if !is_func_name(name) {
            return self.err(Reason::FunctionName, pos);
        }
        let name = name.to_string();
        if self.def_order.len() >= self.opts.limits.max_functions {
            return self.err(Reason::TooManyFunctions, pos);
        }
        let id = self.func_id(&name);
        if self.is_defined(id) {
            return self.err(Reason::FunctionRedefined, pos);
        }
        self.i += 3;
        self.skip_newlines();
        if !matches!(self.kind(), Some(TokenKind::Op(Op::LBrace))) {
            return self.err(Reason::FunctionBody, self.pos());
        }
        self.i += 1;
        self.enter(pos)?;
        let outer = std::mem::take(&mut self.known);
        self.func = Some(FuncCtx {
            id,
            name,
            needs: BTreeSet::new(),
            calls: BTreeMap::new(),
        });
        let body = self.body(End::Brace)?;
        self.i += 1;
        self.depth -= 1;
        self.known = outer;
        let Some(ctx) = self.func.take() else {
            return self.err(Reason::SyntaxError, pos);
        };
        // A cycle through this function closes here, if anywhere: every
        // other function on it is defined already.
        let mut back: Option<Pos> = None;
        for (callee, at) in &ctx.calls {
            if self.reaches(*callee, ctx.id) && back.is_none_or(|b| at.offset < b.offset) {
                back = Some(*at);
            }
        }
        if let Some(at) = back {
            return self.err(Reason::Recursion, at);
        }
        if let Some(slot) = self.defs.get_mut(id.0) {
            *slot = Some(FuncDef {
                body,
                needs: ctx.needs,
                calls: ctx.calls,
            });
        }
        self.def_order.push(id);
        Ok(())
    }

    /// Whether `target` can be reached from `from` through the calls of the
    /// defined functions.
    fn reaches(&self, from: FuncId, target: FuncId) -> bool {
        let mut seen = BTreeSet::new();
        let mut stack = vec![from];
        while let Some(f) = stack.pop() {
            if f == target {
                return true;
            }
            if !seen.insert(f) {
                continue;
            }
            if let Some(Some(def)) = self.defs.get(f.0) {
                stack.extend(def.calls.keys().copied());
            }
        }
        false
    }

    /// The needs of `id` and of every function it reaches, which must all be
    /// defined.
    fn closure(&self, id: FuncId, pos: Pos) -> Result<Vec<VarId>, Rejection> {
        let mut seen = BTreeSet::new();
        let mut needs = BTreeSet::new();
        let mut stack = vec![id];
        while let Some(f) = stack.pop() {
            if !seen.insert(f) {
                continue;
            }
            let Some(Some(def)) = self.defs.get(f.0) else {
                return self.err(Reason::FunctionAfterUse, pos);
            };
            needs.extend(def.needs.iter().copied());
            stack.extend(def.calls.keys().copied());
        }
        Ok(needs.into_iter().collect())
    }

    /// A call outside functions: everything it reaches is defined, and all
    /// their needs are assigned here.
    fn check_call(&mut self, id: FuncId, pos: Pos) -> Result<(), Rejection> {
        let computed = match self.closures.get(&id) {
            Some(_) => None,
            None => Some(self.closure(id, pos)?),
        };
        if let Some(c) = computed {
            self.closures.insert(id, c);
        }
        let ok = self
            .closures
            .get(&id)
            .is_some_and(|c| c.iter().all(|v| self.known.contains(*v)));
        if !ok {
            return self.err(Reason::UnknownVariable, pos);
        }
        Ok(())
    }

    fn and_or(&mut self) -> Result<Stmt<AndOr>, Rejection> {
        let first = self.pipeline()?;
        let mut rest = Vec::new();
        loop {
            let conn = match self.kind() {
                Some(TokenKind::Op(Op::AndAnd)) => Connector::And,
                Some(TokenKind::Op(Op::OrOr)) => Connector::Or,
                _ => break,
            };
            self.i += 1;
            self.skip_newlines();
            // A pipeline after `&&` or `||` may not run: what it assigns
            // does not count after it.
            let m = self.known.mark();
            let p = self.pipeline()?;
            self.known.undo(m);
            rest.push((conn, p));
        }
        let mut real = Vec::with_capacity(rest.len());
        let first = match first {
            Stmt::Real(p) => p,
            Stmt::Special(reason, pos) if rest.is_empty() => return Ok(Stmt::Special(reason, pos)),
            Stmt::Special(reason, pos) => return self.err(reason, pos),
        };
        for (conn, p) in rest {
            match p {
                Stmt::Real(p) => real.push((conn, p)),
                Stmt::Special(reason, pos) => return self.err(reason, pos),
            }
        }
        Ok(Stmt::Real(AndOr { first, rest: real }))
    }

    fn pipeline(&mut self) -> Result<Stmt<Pipeline>, Rejection> {
        let start = self.pos();
        let negated = matches!(self.kind(), Some(TokenKind::Op(Op::Bang)));
        if negated {
            self.i += 1;
        }
        let m = self.known.mark();
        let mut cmds = vec![self.command()?];
        while matches!(self.kind(), Some(TokenKind::Op(Op::Pipe))) {
            // Every command of a longer pipeline runs in a subshell.
            if cmds.len() == 1 {
                self.known.undo(m);
            }
            self.i += 1;
            self.skip_newlines();
            let m = self.known.mark();
            cmds.push(self.command()?);
            self.known.undo(m);
        }
        // A command that reads a data section stands alone in its
        // pipeline, so that nothing passes the body on.
        if cmds.len() > 1 && cmds.iter().any(|(c, _)| reads_data(c)) {
            return self.err(Reason::HeredocTarget, start);
        }
        let alone = cmds.len() == 1 && !negated;
        let mut commands = Vec::with_capacity(cmds.len());
        for (cmd, pos) in cmds {
            let reason = match cmd {
                Cmd::Real(c) => {
                    commands.push(c);
                    continue;
                }
                Cmd::SetStrict => Reason::SetOptions,
                Cmd::ValueDef => Reason::NotCanonical,
            };
            if alone {
                return Ok(Stmt::Special(reason, pos));
            }
            return self.err(reason, if negated { start } else { pos });
        }
        Ok(Stmt::Real(Pipeline { negated, commands }))
    }

    /// Parses one command, with the position of its first token.
    fn command(&mut self) -> Result<(Cmd, Pos), Rejection> {
        let pos = self.pos();
        let Some(kind) = self.kind() else {
            return self.err(Reason::SyntaxError, pos);
        };
        match kind {
            TokenKind::Word(_) => {}
            TokenKind::Op(Op::DoubleLBracket) => return Ok((self.double_test()?, pos)),
            TokenKind::Arith(_) => return Ok((self.arith_command(pos)?, pos)),
            TokenKind::Op(op) => {
                let reason = match op {
                    Op::LParen | Op::LBrace => Reason::CommandGroup,
                    Op::DoubleLBracket => Reason::SyntaxError,
                    Op::Bang | Op::RBrace | Op::DoubleRBracket => Reason::ReservedWord,
                    Op::Star => Reason::Glob,
                    Op::AndAnd | Op::OrOr | Op::Pipe | Op::Semi | Op::DoubleSemi | Op::RParen => {
                        Reason::SyntaxError
                    }
                };
                return self.err(reason, pos);
            }
            TokenKind::Redir(_) => return self.err(Reason::RedirectPlacement, pos),
            TokenKind::HereDoc(_) => return self.err(Reason::HeredocTarget, pos),
            TokenKind::Newline => return self.err(Reason::SyntaxError, pos),
        }

        // Leading assignments.
        let mut assigns: Vec<(&'t Word, Pos)> = Vec::new();
        while let Some(Token {
            kind: TokenKind::Word(w),
            pos: wpos,
        }) = self.toks.get(self.i)
        {
            match assign_shape(w) {
                AssignShape::Assign(..) => {
                    assigns.push((w, *wpos));
                    self.i += 1;
                }
                AssignShape::Append => return self.err(Reason::AppendAssignment, *wpos),
                AssignShape::No => break,
            }
        }

        let Some(Token {
            kind: TokenKind::Word(cmd),
            pos: cmd_pos,
        }) = self.toks.get(self.i)
        else {
            // Assignments only.
            match self.kind() {
                k if ends_command(k) => {}
                Some(TokenKind::Redir(_)) => {
                    return self.err(Reason::RedirectPlacement, self.pos())
                }
                Some(TokenKind::HereDoc(_)) => return self.err(Reason::HeredocTarget, self.pos()),
                Some(TokenKind::Op(
                    Op::Bang | Op::LBrace | Op::RBrace | Op::DoubleLBracket | Op::DoubleRBracket,
                )) => return self.err(Reason::ReservedWord, self.pos()),
                Some(TokenKind::Op(Op::Star)) => return self.err(Reason::Glob, self.pos()),
                Some(_) | None => return self.err(Reason::SyntaxError, self.pos()),
            }
            let mut list = Vec::with_capacity(assigns.len());
            for (w, wpos) in assigns {
                list.push(self.assignment(w, wpos, false)?);
            }
            return Ok((Cmd::Real(Command::Assign(list)), pos));
        };
        let cmd_pos = *cmd_pos;
        self.i += 1;
        // A here-document is never given to anything that could read it as
        // code: only tools of the table (and the script's functions, which
        // the data rule then turns away as unsupported) get past here.
        if self.heredoc_ahead() {
            let known = cmd.as_bare().is_some_and(|n| {
                tools::TOOLS.contains(&n)
                    || self.defined_somewhere.contains(n)
                    || self.func_ids.contains_key(n)
            });
            if !known {
                return self.err(Reason::HeredocCommand, cmd_pos);
            }
        }
        let cmd = self.command_word(cmd, cmd_pos, !assigns.is_empty())?;
        Ok((cmd, pos))
    }

    /// Whether a here-document follows before the end of the command.
    fn heredoc_ahead(&self) -> bool {
        for t in self.toks.get(self.i..).unwrap_or_default() {
            match &t.kind {
                TokenKind::HereDoc(_) => return true,
                k if ends_command(Some(k)) => return false,
                _ => {}
            }
        }
        false
    }

    /// The literal words up to the end of the command, for the checks on
    /// `bash -c` and declarations.
    fn arg_words(&self) -> Vec<&Word> {
        let mut out = Vec::new();
        for t in self.toks.get(self.i..).unwrap_or_default() {
            match &t.kind {
                TokenKind::Word(w) => out.push(w),
                k if ends_command(Some(k)) => break,
                _ => {}
            }
        }
        out
    }

    /// Parses a command after its name (already consumed).
    fn command_word(&mut self, cmd: &Word, pos: Pos, prefixed: bool) -> Result<Cmd, Rejection> {
        if matches!(self.kind(), Some(TokenKind::Op(Op::LParen))) {
            // `name() ...` that is not a statement of its own.
            return self.err(Reason::CompoundPlacement, pos);
        }
        let text = literal_text(cmd);
        if let Some(text) = &text {
            let base = text.rsplit('/').next().unwrap_or(text);
            if tools::FORBIDDEN_COMMANDS.contains(&base) {
                return self.err(Reason::ForbiddenCommand, pos);
            }
            if base == "echo" || base == "printf" {
                return self.err(Reason::PrintCommand, pos);
            }
            if base == "set" {
                return self.set_command(cmd, pos, prefixed);
            }
            if base == "bash" || base == "sh" {
                let shell_string = self
                    .arg_words()
                    .iter()
                    .any(|w| literal_text(w).is_none_or(|t| is_shell_c(&t)));
                if shell_string {
                    return self.err(Reason::ShellString, pos);
                }
            }
            let declares = matches!(
                base,
                "declare" | "typeset" | "readonly" | "local" | "export"
            );
            if declares && self.arg_words().iter().any(|w| name_is_dynamic(w)) {
                let reason = if base == "export" {
                    Reason::ExportName
                } else {
                    Reason::DynamicDeclaration
                };
                return self.err(reason, pos);
            }
        }
        let Some(name) = cmd.as_bare() else {
            return self.err(Reason::CommandName, pos);
        };
        if prefixed {
            return self.err(Reason::PrefixAssignment, pos);
        }
        if name == "function" {
            return self.err(Reason::FunctionKeyword, pos);
        }
        if tools::COMPOUND_WORDS.contains(&name) {
            return self.err(Reason::CompoundPlacement, pos);
        }
        if tools::RESERVED_WORDS.contains(&name) {
            return self.err(Reason::ReservedWord, pos);
        }
        let in_function = self.func.is_some();
        if self.subst > 0 && matches!(name, "local" | "export" | "exit" | "return") {
            return self.err(Reason::SubstitutionCommand, pos);
        }
        match name {
            "declare" | "typeset" => self.err(Reason::Declaration, pos),
            "readonly" if self.canon() => self.value_def(pos),
            "readonly" => self.err(Reason::Declaration, pos),
            "local" if in_function => self.local(pos),
            "return" if in_function => {
                let (c, _) = self.simple(name, Operands::Exempt)?;
                self.feed_rule(&c, pos)?;
                if !status_args_ok(&c.args) {
                    return self.err(Reason::ReturnStatus, pos);
                }
                self.note_redirect_writes(&c, pos);
                Ok(Cmd::Real(Command::Simple(c)))
            }
            "local" | "return" => self.err(Reason::OutsideFunction, pos),
            "export" => self.export(pos),
            "[" => self.bracket_test(TestStyle::Bracket, pos),
            "test" => self.bracket_test(TestStyle::Builtin, pos),
            "exit" => {
                let (c, _) = self.simple(name, Operands::Exempt)?;
                self.feed_rule(&c, pos)?;
                if !status_args_ok(&c.args) {
                    return self.err(Reason::ExitStatus, pos);
                }
                self.note_redirect_writes(&c, pos);
                Ok(Cmd::Real(Command::Simple(c)))
            }
            t if tools::TOOLS.contains(&t) => {
                let rule = if tools::OPERANDS_WITHOUT_END_OF_OPTIONS.contains(&t) {
                    Operands::LiteralVars
                } else {
                    Operands::Strict
                };
                let (c, arg_pos) = self.simple(name, rule)?;
                self.tool_rule(&c, &arg_pos, pos)?;
                self.feed_rule(&c, pos)?;
                let ctx = self.func.as_ref().map(|f| f.id);
                self.landings.push((c.clone(), ctx, pos));
                Ok(Cmd::Real(Command::Simple(c)))
            }
            _ => self.call(name, pos),
        }
    }

    /// A call of a function of the script, or an unknown command.
    fn call(&mut self, name: &str, pos: Pos) -> Result<Cmd, Rejection> {
        if self.func.as_ref().is_some_and(|f| f.name == name) {
            return self.err(Reason::Recursion, pos);
        }
        let defined = self
            .func_ids
            .get(name)
            .is_some_and(|id| self.is_defined(*id));
        if !defined && !self.defined_somewhere.contains(name) {
            return self.err(Reason::UnknownCommand, pos);
        }
        let id = self.func_id(name);
        match &mut self.func {
            Some(f) => {
                f.calls.entry(id).or_insert(pos);
            }
            None => self.check_call(id, pos)?,
        }
        let (c, _) = self.simple(name, Operands::Exempt)?;
        if data::data_ids(&c.redirects).next().is_some() {
            return self.err(Reason::HeredocTarget, pos);
        }
        self.note_redirect_writes(&c, pos);
        Ok(Cmd::Real(Command::Call(Call {
            func: id,
            args: c.args,
            redirects: c.redirects,
        })))
    }

    /// Keeps a command that is not a tool (`exit`, `return`, a function
    /// call) for the judgement of where its redirections write, when it
    /// has one that writes.
    fn note_redirect_writes(&mut self, c: &SimpleCommand, pos: Pos) {
        let writes = c
            .redirects
            .iter()
            .any(|r| matches!(r, Redirect::File { op, .. } if *op != FileRedir::In));
        if writes {
            let ctx = self.func.as_ref().map(|f| f.id);
            self.landings.push((c.clone(), ctx, pos));
        }
    }

    /// `set`: exactly `set -euo pipefail`, nothing else.
    fn set_command(&mut self, cmd: &Word, pos: Pos, prefixed: bool) -> Result<Cmd, Rejection> {
        let bare = |k: Option<&TokenKind>, want: &str| matches!(k, Some(TokenKind::Word(w)) if w.as_bare() == Some(want));
        let a = self.toks.get(self.i).map(|t| &t.kind);
        let b = self.toks.get(self.i + 1).map(|t| &t.kind);
        let c = self.toks.get(self.i + 2).map(|t| &t.kind);
        if prefixed
            || cmd.as_bare() != Some("set")
            || !bare(a, "-euo")
            || !bare(b, "pipefail")
            || !is_separator(c)
        {
            return self.err(Reason::SetOptions, pos);
        }
        self.i += 2;
        Ok(Cmd::SetStrict)
    }

    /// Canonical mode: `readonly vN='...'` in the value table.
    fn value_def(&mut self, pos: Pos) -> Result<Cmd, Rejection> {
        let Some(Token {
            kind: TokenKind::Word(w),
            ..
        }) = self.toks.get(self.i)
        else {
            return self.err(Reason::NotCanonical, pos);
        };
        if self.body_started || !is_separator(self.toks.get(self.i + 1).map(|t| &t.kind)) {
            return self.err(Reason::NotCanonical, pos);
        }
        let AssignShape::Assign(name, parts) = assign_shape(w) else {
            return self.err(Reason::NotCanonical, pos);
        };
        if !is_value_name(name) || self.readonly.contains_key(name) {
            return self.err(Reason::NotCanonical, pos);
        }
        let Some(value) = literal_text(&Word { parts }) else {
            return self.err(Reason::NotCanonical, pos);
        };
        self.readonly.insert(name.to_string(), value);
        self.i += 1;
        Ok(Cmd::ValueDef)
    }

    fn local(&mut self, pos: Pos) -> Result<Cmd, Rejection> {
        let mut list = Vec::new();
        while let Some(t) = self.toks.get(self.i) {
            match &t.kind {
                TokenKind::Word(w) => {
                    if !matches!(assign_shape(w), AssignShape::Assign(..)) {
                        return self.err(Reason::Declaration, t.pos);
                    }
                    self.i += 1;
                    list.push(self.assignment(w, t.pos, true)?);
                }
                k if ends_command(Some(k)) => break,
                k => return self.err(self.stray(k), t.pos),
            }
        }
        if list.is_empty() {
            return self.err(Reason::Declaration, pos);
        }
        Ok(Cmd::Real(Command::Local(list)))
    }

    fn export(&mut self, pos: Pos) -> Result<Cmd, Rejection> {
        let mut list = Vec::new();
        while let Some(t) = self.toks.get(self.i) {
            match &t.kind {
                TokenKind::Word(w) => {
                    let AssignShape::Assign(name, parts) = assign_shape(w) else {
                        return self.err(Reason::ExportName, t.pos);
                    };
                    if !tools::EXPORT_NAMES.contains(&name) {
                        return self.err(Reason::ExportName, t.pos);
                    }
                    self.i += 1;
                    let value = self.value(&parts, t.pos)?;
                    let lit = match value.parts.as_slice() {
                        [Part::Lit(s)] if tools::export_value_ok(name, s) => s.clone(),
                        _ => return self.err(Reason::ExportValue, t.pos),
                    };
                    let var = self.var_id(name);
                    self.add_origin(var, Src::Lit { dash: false });
                    self.add_lit(var, &value);
                    self.known.insert(var);
                    list.push(Export { var, value: lit });
                }
                k if ends_command(Some(k)) => break,
                k => return self.err(self.stray(k), t.pos),
            }
        }
        if list.is_empty() {
            return self.err(Reason::ExportName, pos);
        }
        Ok(Cmd::Real(Command::Export(list)))
    }

    /// The reason for a token that cannot follow a declaration, `export` or
    /// a `for` word.
    fn stray(&self, k: &TokenKind) -> Reason {
        match k {
            TokenKind::Redir(_) => Reason::RedirectPlacement,
            TokenKind::HereDoc(_) => Reason::HeredocTarget,
            TokenKind::Op(
                Op::Bang | Op::LBrace | Op::RBrace | Op::DoubleLBracket | Op::DoubleRBracket,
            ) => Reason::ReservedWord,
            TokenKind::Op(Op::Star) => Reason::Glob,
            _ => Reason::SyntaxError,
        }
    }

    /// Records a whole literal assigned to a variable.
    fn add_lit(&mut self, var: VarId, value: &Value) {
        if let [Part::Lit(s)] = value.parts.as_slice() {
            if self.lits.len() <= var.0 {
                self.lits.resize(var.0 + 1, BTreeSet::new());
            }
            if let Some(set) = self.lits.get_mut(var.0) {
                set.insert(s.clone());
            }
        }
    }

    fn add_origin(&mut self, var: VarId, src: Src) {
        if self.origins.len() <= var.0 {
            self.origins.resize(var.0 + 1, Vec::new());
        }
        if let Some(list) = self.origins.get_mut(var.0) {
            if !list.contains(&src) {
                list.push(src);
            }
        }
    }

    /// Checks a name that is about to be assigned (an assignment, `local`
    /// or a `for` variable) and gives its id. The name is not marked as
    /// assigned.
    fn bind_name(&mut self, name: &str, pos: Pos) -> Result<VarId, Rejection> {
        if name.len() > crate::MAX_NAME_BYTES {
            return self.err(Reason::NameTooLong, pos);
        }
        if data::is_reserved(name) {
            return self.err(Reason::DataVariable, pos);
        }
        if tools::is_dangerous(name) {
            return self.err(Reason::DangerousAssignment, pos);
        }
        if self.canon() && self.readonly.contains_key(name) {
            return self.err(Reason::NotCanonical, pos);
        }
        if !is_var_name(name) {
            return self.err(Reason::VariableName, pos);
        }
        // The id is given out before the value is read, so that ids follow
        // the order of the canonical text (name, then value).
        Ok(self.var_id(name))
    }

    /// `name=value` (or, with `local`, the word after `local`). The value
    /// may be exactly one `$(...)` or `$((...))`, quoted or not (bash does
    /// not split the right side of an assignment).
    ///
    /// Inside a function (and outside a command substitution, which runs
    /// in a subshell), a plain assignment must be to a variable the
    /// function surely declared `local` before.
    fn assignment(&mut self, w: &'t Word, pos: Pos, local: bool) -> Result<Assignment, Rejection> {
        let AssignShape::Assign(name, parts) = assign_shape(w) else {
            return self.err(Reason::SyntaxError, pos);
        };
        let var = self.bind_name(name, pos)?;
        if !local && self.func.is_some() && self.subst == 0 && !self.known.contains(var) {
            return self.err(Reason::OuterAssignment, pos);
        }
        // The value is read before the name is bound: `x="${x}"` reads an
        // unassigned variable.
        let value = match rhs_expansion(w) {
            Some(Rhs::Subst(toks)) => Value {
                parts: vec![Part::Subst(self.substitution(toks, pos)?)],
            },
            Some(Rhs::Arith(toks)) => Value {
                parts: vec![Part::Arith(self.arith_expr(toks, pos)?)],
            },
            None => self.value(&parts, pos)?,
        };
        self.add_origin(var, src_of(&value));
        self.add_lit(var, &value);
        self.known.insert(var);
        Ok(Assignment { var, value })
    }

    /// The body of `$(...)`: and-or lists of simple commands, calls and
    /// assignments. What it assigns does not count after it (a subshell).
    fn substitution(&mut self, toks: &'t [Token], pos: Pos) -> Result<Substitution, Rejection> {
        self.enter(pos)?;
        let saved = (self.toks, self.i, self.eof);
        self.toks = toks;
        self.i = 0;
        self.eof = pos;
        self.subst += 1;
        let mark = self.known.mark();
        let mut body = Vec::new();
        loop {
            self.skip_newlines();
            if self.kind().is_none() {
                break;
            }
            if let Some(TokenKind::Word(w)) = self.kind() {
                let compound = w
                    .as_bare()
                    .is_some_and(|b| b == "function" || tools::COMPOUND_WORDS.contains(&b));
                if compound || matches!(self.kind_at(1), Some(TokenKind::Op(Op::LParen))) {
                    return self.err(Reason::SubstitutionCommand, self.pos());
                }
            }
            match self.and_or()? {
                Stmt::Real(a) => body.push(a),
                Stmt::Special(reason, at) => return self.err(reason, at),
            }
            match self.kind() {
                None => {}
                Some(TokenKind::Newline | TokenKind::Op(Op::Semi)) => self.i += 1,
                Some(_) => return self.err(Reason::SyntaxError, self.pos()),
            }
        }
        if body.is_empty() {
            return self.err(Reason::SyntaxError, pos);
        }
        self.known.undo(mark);
        self.subst -= 1;
        (self.toks, self.i, self.eof) = saved;
        self.depth -= 1;
        Ok(Substitution { body })
    }

    // ---- arithmetic ----

    /// `(( ... ))` in command position (at `self.i`).
    fn arith_command(&mut self, pos: Pos) -> Result<Cmd, Rejection> {
        let toks = self.toks;
        let Some(Token {
            kind: TokenKind::Arith(a),
            ..
        }) = toks.get(self.i)
        else {
            return self.err(Reason::SyntaxError, pos);
        };
        self.i += 1;
        let e = self.arith_expr(a, pos)?;
        self.after_test()?;
        Ok(Cmd::Real(Command::Arith(e)))
    }

    fn arith_expr(&mut self, toks: &[ArithToken], pos: Pos) -> Result<ArithExpr, Rejection> {
        let mut k = 0;
        let e = self.arith_level(toks, &mut k, 0, pos)?;
        if let Some(t) = toks.get(k) {
            return self.err(Reason::SyntaxError, t.pos);
        }
        Ok(e)
    }

    /// Binary operators of `level` and stronger, left-associative.
    fn arith_level(
        &mut self,
        toks: &[ArithToken],
        k: &mut usize,
        level: usize,
        pos: Pos,
    ) -> Result<ArithExpr, Rejection> {
        if level > 3 {
            return self.arith_unary(toks, k, pos);
        }
        let mut left = self.arith_level(toks, k, level + 1, pos)?;
        while let Some(ArithToken {
            kind: ArithTokenKind::Op(op),
            ..
        }) = toks.get(*k)
        {
            if op.level() != level {
                break;
            }
            let op = *op;
            *k += 1;
            let right = self.arith_level(toks, k, level + 1, pos)?;
            left = ArithExpr::Binary(Box::new(left), op, Box::new(right));
        }
        Ok(left)
    }

    /// One sign, at most, before an operand.
    fn arith_unary(
        &mut self,
        toks: &[ArithToken],
        k: &mut usize,
        pos: Pos,
    ) -> Result<ArithExpr, Rejection> {
        if let Some(ArithToken {
            kind: ArithTokenKind::Op(op @ (ArithOp::Add | ArithOp::Sub)),
            ..
        }) = toks.get(*k)
        {
            let op = *op;
            *k += 1;
            if let Some(ArithToken {
                kind: ArithTokenKind::Op(_),
                pos: at,
            }) = toks.get(*k)
            {
                return self.err(Reason::ArithOperator, *at);
            }
            let e = self.arith_primary(toks, k, pos)?;
            return Ok(ArithExpr::Unary(op, Box::new(e)));
        }
        self.arith_primary(toks, k, pos)
    }

    fn arith_primary(
        &mut self,
        toks: &[ArithToken],
        k: &mut usize,
        pos: Pos,
    ) -> Result<ArithExpr, Rejection> {
        let Some(t) = toks.get(*k) else {
            return self.err(Reason::SyntaxError, pos);
        };
        *k += 1;
        match &t.kind {
            ArithTokenKind::Num(n) => Ok(ArithExpr::Num(n.clone())),
            ArithTokenKind::Name(n) => {
                let id = self.arith_var(n, t.pos)?;
                self.checks.push((Check::Arith, id, t.pos));
                Ok(ArithExpr::Var(id))
            }
            ArithTokenKind::Param(Param::Named(n)) => {
                let id = self.arith_var(n, t.pos)?;
                self.checks.push((Check::ArithDollar, id, t.pos));
                Ok(ArithExpr::Var(id))
            }
            ArithTokenKind::Param(Param::Positional(_) | Param::AllArgs) => {
                self.err(Reason::ArithData, t.pos)
            }
            ArithTokenKind::Param(Param::Status | Param::Count) => {
                self.err(Reason::ArithOperand, t.pos)
            }
            ArithTokenKind::LParen => {
                self.enter(t.pos)?;
                let e = self.arith_level(toks, k, 0, pos)?;
                match toks.get(*k) {
                    Some(ArithToken {
                        kind: ArithTokenKind::RParen,
                        ..
                    }) => *k += 1,
                    Some(other) => return self.err(Reason::SyntaxError, other.pos),
                    None => return self.err(Reason::SyntaxError, pos),
                }
                self.depth -= 1;
                Ok(ArithExpr::Group(Box::new(e)))
            }
            ArithTokenKind::Op(_) | ArithTokenKind::RParen => self.err(Reason::SyntaxError, t.pos),
        }
    }

    fn arith_var(&mut self, name: &str, pos: Pos) -> Result<VarId, Rejection> {
        match self.param(&Param::Named(name.to_string()), pos)? {
            Part::Var(id) => Ok(id),
            // Canonical mode: a name of the value table.
            _ => self.err(Reason::NotCanonical, pos),
        }
    }

    // ---- tests ----

    /// After `]]`, `]`, the last test word or `))`: the command ends.
    fn after_test(&self) -> Result<(), Rejection> {
        match self.kind() {
            k if ends_command(k) => Ok(()),
            Some(TokenKind::Redir(_)) => self.err(Reason::RedirectPlacement, self.pos()),
            Some(TokenKind::HereDoc(_)) => self.err(Reason::HeredocCommand, self.pos()),
            _ => self.err(Reason::SyntaxError, self.pos()),
        }
    }

    /// `[[ ... ]]` at `self.i` (on `[[`).
    fn double_test(&mut self) -> Result<Cmd, Rejection> {
        self.i += 1;
        let expr = self.test_or()?;
        match self.kind() {
            Some(TokenKind::Op(Op::DoubleRBracket)) => self.i += 1,
            Some(TokenKind::Word(_)) => return self.err(Reason::TestOperator, self.pos()),
            _ => return self.err(Reason::SyntaxError, self.pos()),
        }
        self.after_test()?;
        Ok(Cmd::Real(Command::Test(Test {
            style: TestStyle::DoubleBracket,
            expr,
        })))
    }

    fn test_or(&mut self) -> Result<TestExpr, Rejection> {
        let mut left = self.test_and()?;
        while matches!(self.kind(), Some(TokenKind::Op(Op::OrOr))) {
            self.i += 1;
            let right = self.test_and()?;
            left = TestExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn test_and(&mut self) -> Result<TestExpr, Rejection> {
        let mut left = self.test_not()?;
        while matches!(self.kind(), Some(TokenKind::Op(Op::AndAnd))) {
            self.i += 1;
            let right = self.test_not()?;
            left = TestExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn test_not(&mut self) -> Result<TestExpr, Rejection> {
        if !matches!(self.kind(), Some(TokenKind::Op(Op::Bang))) {
            return self.test_primary();
        }
        self.enter(self.pos())?;
        self.i += 1;
        let e = self.test_not()?;
        self.depth -= 1;
        Ok(TestExpr::Not(Box::new(e)))
    }

    fn test_primary(&mut self) -> Result<TestExpr, Rejection> {
        let toks = self.toks;
        let pos = self.pos();
        match toks.get(self.i) {
            Some(Token {
                kind: TokenKind::Op(Op::LParen),
                ..
            }) => {
                self.enter(pos)?;
                self.i += 1;
                let e = self.test_or()?;
                match self.kind() {
                    Some(TokenKind::Op(Op::RParen)) => self.i += 1,
                    Some(TokenKind::Word(_)) => return self.err(Reason::TestOperator, self.pos()),
                    _ => return self.err(Reason::SyntaxError, self.pos()),
                }
                self.depth -= 1;
                Ok(TestExpr::Group(Box::new(e)))
            }
            Some(
                first @ Token {
                    kind: TokenKind::Word(w),
                    ..
                },
            ) => {
                if let Some(op) = w.as_bare().and_then(unary_test) {
                    let Some(operand) = toks.get(self.i + 1) else {
                        return self.err(Reason::SyntaxError, self.eof);
                    };
                    self.i += 2;
                    return self.test_unary(op, operand);
                }
                let (Some(op), Some(right)) = (toks.get(self.i + 1), toks.get(self.i + 2)) else {
                    let at = toks.get(self.i + 1).map_or(self.eof, |t| t.pos);
                    return self.err(Reason::TestOperator, at);
                };
                let e = self.test_binary(first, op, right, true)?;
                self.i += 3;
                Ok(e)
            }
            Some(Token {
                kind: TokenKind::Op(Op::Star),
                ..
            }) => self.err(Reason::TestPattern, pos),
            _ => self.err(Reason::SyntaxError, pos),
        }
    }

    /// `[ ... ]` or `test ...`, after the command name: one primary,
    /// optionally after `!`, with no `( )`, `-a` or `-o`.
    fn bracket_test(&mut self, style: TestStyle, pos: Pos) -> Result<Cmd, Rejection> {
        let toks = self.toks;
        let start = self.i;
        let mut end = start;
        while let Some(t) = toks.get(end) {
            match &t.kind {
                k if ends_command(Some(k)) => break,
                TokenKind::Redir(_) => {
                    // After the closing `]` it is a redirection; before, bash
                    // would also read it as one, where `<` or `>` was meant.
                    let closed = end > start
                        && matches!(toks.get(end - 1).map(|t| &t.kind),
                            Some(TokenKind::Word(w)) if w.as_bare() == Some("]"));
                    let reason = if closed && style == TestStyle::Bracket {
                        Reason::RedirectPlacement
                    } else {
                        Reason::TestOperator
                    };
                    return self.err(reason, t.pos);
                }
                TokenKind::HereDoc(_) => return self.err(Reason::HeredocCommand, t.pos),
                _ => end += 1,
            }
        }
        let mut items = toks.get(start..end).unwrap_or_default();
        if style == TestStyle::Bracket {
            match items.split_last() {
                Some((
                    Token {
                        kind: TokenKind::Word(w),
                        ..
                    },
                    rest,
                )) if w.as_bare() == Some("]") => items = rest,
                _ => {
                    let at = toks.get(end).map_or(self.eof, |t| t.pos);
                    return self.err(Reason::SyntaxError, at);
                }
            }
        }
        self.i = end;
        let (negated, items) = match items.split_first() {
            Some((
                Token {
                    kind: TokenKind::Op(Op::Bang),
                    ..
                },
                rest,
            )) => (true, rest),
            _ => (false, items),
        };
        let expr = match items {
            [op @ Token {
                kind: TokenKind::Word(w),
                ..
            }, operand] => match w.as_bare().and_then(unary_test) {
                Some(u) => self.test_unary(u, operand)?,
                None => return self.err(Reason::TestOperator, op.pos),
            },
            [left, op, right] => self.test_binary(left, op, right, false)?,
            [] => return self.err(Reason::SyntaxError, pos),
            [first, ..] => return self.err(Reason::TestOperator, first.pos),
        };
        let expr = if negated {
            TestExpr::Not(Box::new(expr))
        } else {
            expr
        };
        Ok(Cmd::Real(Command::Test(Test { style, expr })))
    }

    fn test_unary(&mut self, op: UnaryTest, operand: &Token) -> Result<TestExpr, Rejection> {
        let TokenKind::Word(w) = &operand.kind else {
            return self.err(Reason::TestOperator, operand.pos);
        };
        let v = self.value(&w.parts, operand.pos)?;
        Ok(TestExpr::Unary(op, v))
    }

    /// A binary test. `double` is `[[ ]]`, where bash reads an unquoted
    /// left operand that spells a unary operator as that operator; `[` and
    /// `test` with three arguments take the middle one as the binary
    /// operator first, so there the same word is a plain operand.
    fn test_binary(
        &mut self,
        left: &Token,
        op: &Token,
        right: &Token,
        double: bool,
    ) -> Result<TestExpr, Rejection> {
        let TokenKind::Word(lw) = &left.kind else {
            return self.err(Reason::TestOperator, left.pos);
        };
        if double && lw.as_bare().is_some_and(|b| BASH_UNARY_TESTS.contains(&b)) {
            return self.err(Reason::TestOperator, left.pos);
        }
        let opw = match &op.kind {
            TokenKind::Word(w) => w.as_bare(),
            _ => None,
        };
        let sop = opw.and_then(str_op);
        let iop = opw.and_then(int_op);
        if sop.is_none() && iop.is_none() {
            return self.err(Reason::TestOperator, op.pos);
        }
        let TokenKind::Word(rw) = &right.kind else {
            let reason = match right.kind {
                TokenKind::Op(Op::Star) => Reason::TestPattern,
                _ => Reason::TestOperator,
            };
            return self.err(reason, right.pos);
        };
        if let Some(sop) = sop {
            let l = self.value(&lw.parts, left.pos)?;
            // A pattern would be matched if any part were unquoted.
            let unquoted = rw
                .parts
                .iter()
                .any(|p| !matches!(p, WordPart::SingleQuoted(_) | WordPart::DoubleQuoted(_)));
            if unquoted {
                return self.err(Reason::TestPattern, right.pos);
            }
            let r = self.value(&rw.parts, right.pos)?;
            return Ok(TestExpr::Str(l, sop, r));
        }
        let l = self.int_operand(lw, left.pos)?;
        let r = self.int_operand(rw, right.pos)?;
        match iop {
            Some(iop) => Ok(TestExpr::Int(l, iop, r)),
            None => self.err(Reason::TestOperator, op.pos),
        }
    }

    /// An operand of `-eq` and the like. `[[ ]]` evaluates it as
    /// arithmetic, so it gets the arithmetic rule; `test` and `[` get the
    /// same rule.
    fn int_operand(&mut self, w: &Word, pos: Pos) -> Result<Value, Rejection> {
        let v = self.value(&w.parts, pos)?;
        match v.parts.as_slice() {
            [Part::Lit(s)] if is_int_lit(s) => {}
            [Part::Lit(s)] if looks_based(s) => return self.err(Reason::ArithBase, pos),
            [Part::Var(id)] => self.checks.push((Check::Arith, *id, pos)),
            [Part::Status | Part::Count] => {}
            _ => return self.err(Reason::ArithData, pos),
        }
        Ok(v)
    }

    /// Judges the uses that depend on every assignment of a variable.
    fn run_checks(&self) -> Result<(), Rejection> {
        let n = self.vars.len();
        // Whether every assignment of the variable is an integer or an
        // arithmetic result, through copies: the greatest fixed point.
        let mut arith_ok = vec![true; n];
        loop {
            let mut changed = false;
            for v in 0..n {
                if !arith_ok.get(v).copied().unwrap_or(false) {
                    continue;
                }
                let srcs = self.origins.get(v).map(Vec::as_slice).unwrap_or_default();
                let ok = srcs.iter().all(|s| match s {
                    Src::Int { .. } | Src::Arith | Src::Status => true,
                    Src::Copy(u) => arith_ok.get(u.0).copied().unwrap_or(false),
                    Src::Lit { .. } | Src::Other => false,
                });
                if !ok {
                    if let Some(slot) = arith_ok.get_mut(v) {
                        *slot = false;
                    }
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        for (check, id, pos) in &self.checks {
            let arith = arith_ok.get(id.0).copied().unwrap_or(false);
            let reason = match check {
                Check::Arith if arith => continue,
                Check::Arith => Reason::ArithData,
                Check::ArithDollar if arith => Reason::ArithOperand,
                Check::ArithDollar => Reason::ArithData,
                Check::LiteralOperand => {
                    let srcs = self
                        .origins
                        .get(id.0)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    let literal = srcs
                        .iter()
                        .all(|s| matches!(s, Src::Int { nonneg: true } | Src::Lit { dash: false }));
                    if literal {
                        continue;
                    }
                    Reason::RuntimeValueBeforeOptions
                }
                Check::Operand(shape) => {
                    let srcs = self
                        .origins
                        .get(id.0)
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    let literal = srcs
                        .iter()
                        .all(|s| matches!(s, Src::Int { nonneg: true } | Src::Lit { dash: false }));
                    let lits = self.lits.get(id.0);
                    let shaped =
                        lits.is_some_and(|l| !l.is_empty() && l.iter().all(|s| shape.lit_ok(s)));
                    if literal && shaped {
                        continue;
                    }
                    // A literal value that is a well-formed unit the verb
                    // may not touch gives its own reason.
                    let bad = lits.and_then(|l| l.iter().find(|s| !shape.lit_ok(s)));
                    match bad {
                        Some(s) if literal => shape.lit_reason(s),
                        _ => shape.reason(),
                    }
                }
            };
            return self.err(reason, *pos);
        }
        Ok(())
    }

    fn var_id(&mut self, name: &str) -> VarId {
        if let Some(id) = self.var_ids.get(name) {
            return *id;
        }
        let id = VarId(self.vars.len());
        self.vars.push(name.to_string());
        self.var_ids.insert(name.to_string(), id);
        id
    }

    /// Parses the arguments and redirections of a command from the table
    /// (or of a call).
    fn simple(
        &mut self,
        name: &str,
        rule: Operands,
    ) -> Result<(SimpleCommand, Vec<Pos>), Rejection> {
        let mut args = Vec::new();
        let mut arg_pos = Vec::new();
        let mut redirects = Vec::new();
        let mut end_of_flags = false;
        while let Some(t) = self.toks.get(self.i) {
            match &t.kind {
                k if ends_command(Some(k)) => break,
                TokenKind::Op(Op::LParen | Op::RParen) => {
                    return self.err(Reason::SyntaxError, t.pos)
                }
                TokenKind::Op(Op::Star) => return self.err(Reason::Glob, t.pos),
                TokenKind::Op(_) => return self.err(Reason::ReservedWord, t.pos),
                TokenKind::HereDoc(h) => {
                    if self.canon() {
                        return self.err(Reason::NotCanonical, t.pos);
                    }
                    self.i += 1;
                    let id = self.data_section(&h.body, t.pos)?;
                    redirects.push(Redirect::Data(id));
                }
                TokenKind::Arith(_) => return self.err(Reason::SyntaxError, t.pos),
                TokenKind::Redir(r) => {
                    self.i += 1;
                    let r = self.redirect(*r)?;
                    redirects.push(r);
                }
                TokenKind::Word(w) => {
                    self.i += 1;
                    let a = self.arg(w, t.pos, &mut end_of_flags, rule)?;
                    args.push(a);
                    arg_pos.push(t.pos);
                }
                TokenKind::Newline => break,
            }
        }
        Ok((
            SimpleCommand {
                name: name.to_string(),
                args,
                redirects,
            },
            arg_pos,
        ))
    }

    /// Applies the rule of the tool (see [`crate::rules`]) to a parsed tool
    /// command. A package or unit operand that is one variable alone is
    /// judged once every assignment of the variable is known.
    fn tool_rule(&mut self, c: &SimpleCommand, arg_pos: &[Pos], pos: Pos) -> Result<(), Rejection> {
        let inv = match rules::classify(&c.name, &c.args) {
            Ok(inv) => inv,
            Err(e) => {
                let at = e.arg.and_then(|k| arg_pos.get(k).copied()).unwrap_or(pos);
                return self.err(e.reason, at);
            }
        };
        for (idx, v, shape) in &inv.operands {
            if let ([Part::Var(id)], true) = (v.parts.as_slice(), shape.defers()) {
                let at = arg_pos.get(*idx).copied().unwrap_or(pos);
                self.checks.push((Check::Operand(*shape), *id, at));
            }
        }
        Ok(())
    }

    /// Classifies one argument. Before `--`, a literal that starts with
    /// `-` is an option and is written as a word, however it was quoted
    /// (`'-y'` is `-y` to the tool): `--`, a flag, or `flag=value` with the
    /// value going to the table. Any other argument starting with `-` before
    /// `--` is turned away, so that no option hides in the value table.
    /// A lone `-` is a value. `"$@"` is accepted here, alone.
    ///
    /// Before `--`, a value that is known only at run time is refused for
    /// a tool (see [`Operands`]): it could start with `-` and be read as an
    /// option. A value that starts with a literal (which then does not
    /// start with `-`), `$?` or `$#` cannot.
    fn arg(
        &mut self,
        w: &Word,
        pos: Pos,
        end_of_flags: &mut bool,
        rule: Operands,
    ) -> Result<Arg, Rejection> {
        let value = self.build_value(&w.parts, pos)?;
        let arg = match value.parts.split_first() {
            Some((Part::Lit(t), rest)) if !*end_of_flags && t.starts_with('-') && t != "-" => {
                if rest.is_empty() && t == "--" {
                    *end_of_flags = true;
                    Arg::EndOfFlags
                } else if rest.is_empty() && is_flag(t) {
                    Arg::Flag(t.clone())
                } else {
                    match t.split_once('=') {
                        Some((flag, after)) if is_flag(flag) => {
                            let mut parts = Vec::with_capacity(rest.len() + 1);
                            if !after.is_empty() || rest.is_empty() {
                                parts.push(Part::Lit(after.to_string()));
                            }
                            parts.extend(rest.iter().cloned());
                            Arg::FlagValue(flag.to_string(), Value { parts })
                        }
                        _ => return self.err(Reason::OptionShape, pos),
                    }
                }
            }
            Some((Part::Lit(t), rest)) if !*end_of_flags && t == "-" && !rest.is_empty() => {
                return self.err(Reason::OptionShape, pos)
            }
            _ => Arg::Value(value),
        };
        if let (Arg::Value(v), false) = (&arg, *end_of_flags) {
            match (rule, v.parts.as_slice()) {
                (Operands::Exempt, _)
                | (_, [] | [Part::Lit(_) | Part::Status | Part::Count, ..]) => {}
                (Operands::LiteralVars, [Part::Var(id)]) => {
                    self.checks.push((Check::LiteralOperand, *id, pos));
                }
                _ => return self.err(Reason::RuntimeValueBeforeOptions, pos),
            }
        }
        if let Arg::FlagValue(_, v) | Arg::Value(v) = &arg {
            self.register(v, pos)?;
        }
        Ok(arg)
    }

    fn redirect(&mut self, r: Redir) -> Result<Redirect, Rejection> {
        let op = match r {
            Redir::ErrToOut => return Ok(Redirect::ErrToOut),
            Redir::OutToErr => return Ok(Redirect::OutToErr),
            Redir::Out => FileRedir::Out,
            Redir::Append => FileRedir::Append,
            Redir::In => FileRedir::In,
            Redir::ErrOut => FileRedir::ErrOut,
            Redir::ErrAppend => FileRedir::ErrAppend,
        };
        let Some(Token {
            kind: TokenKind::Word(w),
            pos,
        }) = self.toks.get(self.i)
        else {
            return self.err(Reason::SyntaxError, self.pos());
        };
        self.i += 1;
        if op == FileRedir::In && self.canon() {
            if let Some(id) = self.data_ref(w, *pos)? {
                return Ok(Redirect::Data(id));
            }
        }
        let target = self.value(&w.parts, *pos)?;
        Ok(Redirect::File { op, target })
    }

    /// Canonical mode: the data reference `"${PEZATE_DATA}/dN"`, exactly.
    fn data_ref(&self, w: &Word, pos: Pos) -> Result<Option<DataId>, Rejection> {
        let [WordPart::DoubleQuoted(dq)] = w.parts.as_slice() else {
            return Ok(None);
        };
        let [DqPart::Param(Param::Named(name)), DqPart::Lit(rest)] = dq.as_slice() else {
            return Ok(None);
        };
        if name != data::DATA_VARIABLE {
            return Ok(None);
        }
        let Some(id) = data::parse_ref(rest) else {
            return self.err(Reason::NotCanonical, pos);
        };
        if id.0 >= self.opts.data_given {
            return self.err(Reason::DataReference, pos);
        }
        Ok(Some(id))
    }

    /// Human mode: the id of a here-document body, a new data section for
    /// a new content. Checks the size and the count of the sections.
    fn data_section(&mut self, body: &str, pos: Pos) -> Result<DataId, Rejection> {
        if let Some(id) = self.data_index.get(body) {
            return Ok(*id);
        }
        if body.len() > self.opts.limits.max_data_bytes {
            return self.err(Reason::DataSectionTooLarge, pos);
        }
        if self.data.len() >= self.opts.limits.max_data_sections {
            return self.err(Reason::TooManyDataSections, pos);
        }
        let id = DataId(self.data.len());
        self.data.push(DataSection {
            id,
            bytes: body.as_bytes().to_vec(),
        });
        self.data_index.insert(body.to_string(), id);
        Ok(id)
    }

    /// Applies the data rule (the private `data` module) to a command.
    fn feed_rule(&self, c: &SimpleCommand, pos: Pos) -> Result<(), Rejection> {
        data::feed_rule(&c.name, &c.args, &c.redirects).or_else(|r| self.err(r, pos))
    }

    /// Turns word parts into a value and counts its literals. `"$@"` is not
    /// accepted here.
    fn value(&mut self, parts: &[WordPart], pos: Pos) -> Result<Value, Rejection> {
        let v = self.build_value(parts, pos)?;
        if v.parts.contains(&Part::AllArgs) {
            return self.err(Reason::AllArgsWord, pos);
        }
        self.register(&v, pos)?;
        Ok(v)
    }

    /// Turns word parts into a value: literals merged, variables resolved.
    /// `"$@"` comes out only as a whole word.
    fn build_value(&mut self, parts: &[WordPart], pos: Pos) -> Result<Value, Rejection> {
        let mut out = Vec::new();
        let mut lit = String::new();
        for p in parts {
            match p {
                WordPart::Bare(s) | WordPart::SingleQuoted(s) => lit.push_str(s),
                WordPart::DoubleQuoted(dq) => {
                    for d in dq {
                        match d {
                            DqPart::Lit(s) => lit.push_str(s),
                            DqPart::Param(param) => {
                                if *param == Param::AllArgs
                                    && self.func.is_some()
                                    && !is_all_args_word(parts)
                                {
                                    return self.err(Reason::AllArgsWord, pos);
                                }
                                match self.param(param, pos)? {
                                    Part::Lit(s) => lit.push_str(&s),
                                    other => {
                                        if !lit.is_empty() {
                                            out.push(Part::Lit(std::mem::take(&mut lit)));
                                        }
                                        out.push(other);
                                    }
                                }
                            }
                            DqPart::CommandSubst(_) | DqPart::Arith(_) => {
                                return self.err(Reason::ExpansionPlacement, pos)
                            }
                        }
                    }
                }
                WordPart::Param(_) | WordPart::CommandSubst(_) | WordPart::Arith(_) => {
                    return self.err(Reason::UnquotedExpansion, pos)
                }
            }
        }
        if !lit.is_empty() || out.is_empty() {
            out.push(Part::Lit(lit));
        }
        Ok(Value { parts: out })
    }

    /// Counts the distinct literals of a value against the value limit.
    fn register(&mut self, v: &Value, pos: Pos) -> Result<(), Rejection> {
        for p in &v.parts {
            if let Part::Lit(s) = p {
                if !self.values.contains(s) {
                    if self.values.len() >= self.opts.limits.max_values {
                        return self.err(Reason::TooManyValues, pos);
                    }
                    self.values.insert(s.clone());
                }
            }
        }
        Ok(())
    }

    fn param(&mut self, p: &Param, pos: Pos) -> Result<Part, Rejection> {
        let in_function = self.func.is_some();
        match p {
            Param::Named(name) => {
                if data::is_reserved(name) {
                    return self.err(Reason::DataVariable, pos);
                }
                if self.canon() {
                    if let Some(v) = self.readonly.get(name) {
                        return Ok(Part::Lit(v.clone()));
                    }
                }
                if let Some(id) = self.var_ids.get(name) {
                    if self.known.contains(*id) {
                        return Ok(Part::Var(*id));
                    }
                }
                // In a function, a variable not assigned yet is a need,
                // checked at every call outside functions. Only names the
                // script can assign qualify.
                let assignable = is_var_name(name) || tools::EXPORT_NAMES.contains(&name.as_str());
                if in_function && assignable {
                    let id = self.var_id(name);
                    if let Some(f) = &mut self.func {
                        f.needs.insert(id);
                    }
                    return Ok(Part::Var(id));
                }
                self.err(Reason::UnknownVariable, pos)
            }
            Param::Status => Ok(Part::Status),
            Param::Positional(d) if in_function => Ok(Part::Positional(*d)),
            Param::Count if in_function => Ok(Part::Count),
            Param::AllArgs if in_function => Ok(Part::AllArgs),
            Param::Positional(_) | Param::Count | Param::AllArgs => {
                self.err(Reason::OutsideFunction, pos)
            }
        }
    }
}

/// Whether a command reads a data section.
fn reads_data(c: &Cmd) -> bool {
    let redirects = match c {
        Cmd::Real(Command::Simple(s)) => &s.redirects,
        Cmd::Real(Command::Call(c)) => &c.redirects,
        _ => return false,
    };
    data::data_ids(redirects).next().is_some()
}

/// `exit` or `return`: no argument, `0` to `255`, or `"$?"`.
fn status_args_ok(args: &[Arg]) -> bool {
    match args {
        [] => true,
        [Arg::Value(v)] => match v.parts.as_slice() {
            [Part::Status] => true,
            [Part::Lit(s)] => {
                !s.is_empty()
                    && s.len() <= 3
                    && s.bytes().all(|c| c.is_ascii_digit())
                    && s.parse::<u16>().is_ok_and(|n| n <= 255)
            }
            _ => false,
        },
        _ => false,
    }
}
