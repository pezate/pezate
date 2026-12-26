// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The tree that the parser builds and the canonical writer prints.
//!
//! Variables are held by number ([`VarId`]), not by name; the names live in
//! [`Script::vars`] only, for messages and the review screen. Literal text is
//! held inline as [`Part::Lit`]; the writer moves every literal into the
//! value table. Command names, options (`-f`, `--force`) and `--` are kept as
//! words, because they are what a reader needs to see.
//!
//! The tree is built so that two scripts with the same meaning in this
//! grammar have the same tree: adjacent literal parts are merged, empty
//! literal parts are dropped (a word that is empty as a whole is one empty
//! literal), comments are gone, and `set -euo pipefail` is not in the tree
//! (the canonical header always carries it).
//!
//! Functions are held by number ([`FuncId`]) in order of definition; they
//! are written as `f1`, `f2`, ... in the canonical form.
//!
//! Here-document bodies are held in [`Script::data`], once per distinct
//! body, and referred to by [`Redirect::Data`].
//!
//! Parentheses in tests and arithmetic are kept as [`TestExpr::Group`] and
//! [`ArithExpr::Group`], so the writer prints exactly the groups of the
//! input and no others.

use crate::data::DataSection;
use crate::effects::DataId;

/// A variable, by number. The number indexes [`Script::vars`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarId(pub usize);

/// A function, by number: its place in the order of definition. The number
/// indexes [`Script::functions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FuncId(pub usize);

/// A whole script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    /// Variable names, indexed by [`VarId`]. After [`parse`](crate::parse)
    /// these are the names of the input; after
    /// [`parse_canon`](crate::parse_canon) or [`Script::renumbered`] they
    /// are the canonical names (`v1`, `v2`, ... and the exported names,
    /// which keep their names).
    pub vars: Vec<String>,
    /// The functions, in order of definition, indexed by [`FuncId`]. The
    /// canonical form writes them after the value table and before the body.
    pub functions: Vec<Function>,
    /// The statements of the main body, in order.
    pub body: Vec<Statement>,
    /// The data sections (here-document bodies), indexed by
    /// [`DataId`]: `data[k].id == DataId(k)`. Distinct contents, numbered
    /// in the order of first reference in the canonical text (functions
    /// first, then the body), so `d1`, `d2`, ... as written.
    pub data: Vec<DataSection>,
}

/// `name() { ...; }`, defined once, at the top level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    /// After [`parse`](crate::parse) the name of the input; after
    /// [`parse_canon`](crate::parse_canon) or [`Script::renumbered`] the
    /// canonical name (`f1`, `f2`, ...).
    pub name: String,
    /// The body; never empty.
    pub body: Vec<Statement>,
}

/// One statement: a list on one line, or a compound command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// An and-or list of simple commands.
    List(AndOr),
    /// `if ...; then ...; elif ...; then ...; else ...; fi`
    If(If),
    /// `case WORD in pat) ...;; esac`
    Case(Case),
    /// `for NAME in WORD...; do ...; done`
    For(For),
    /// `while LIST; do ...; done` and `until LIST; do ...; done`
    While(While),
}

/// `if`, its `elif` arms and its `else`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct If {
    /// The `if` arm and the `elif` arms, in order: a condition (never
    /// empty) and a body (never empty).
    pub arms: Vec<(Vec<AndOr>, Vec<Statement>)>,
    /// The `else` body, if any; never empty.
    pub otherwise: Option<Vec<Statement>>,
}

/// `case`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// The word that is matched.
    pub word: Value,
    /// The arms, in order.
    pub arms: Vec<CaseArm>,
}

/// One arm of a `case`: `pat | pat) ...;;`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseArm {
    /// The patterns; never empty. [`Pattern::Default`] is alone and only in
    /// the last arm.
    pub patterns: Vec<Pattern>,
    /// The body; may be empty.
    pub body: Vec<Statement>,
}

/// A `case` pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    /// A literal, matched as is (written quoted, so no character is special).
    Lit(String),
    /// The default `*`.
    Default,
}

/// `for NAME in WORD...; do ...; done`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct For {
    /// The loop variable.
    pub var: VarId,
    /// The words; each is one value, or `"$@"` alone.
    pub items: Vec<Value>,
    /// The body; never empty.
    pub body: Vec<Statement>,
}

/// `while` and `until`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct While {
    /// `until` rather than `while`.
    pub until: bool,
    /// The condition; never empty.
    pub cond: Vec<AndOr>,
    /// The body; never empty.
    pub body: Vec<Statement>,
}

/// Pipelines joined by `&&` and `||`, evaluated left to right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndOr {
    /// The first pipeline.
    pub first: Pipeline,
    /// The following pipelines, each with the operator before it.
    pub rest: Vec<(Connector, Pipeline)>,
}

/// `&&` or `||`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connector {
    /// `&&`
    And,
    /// `||`
    Or,
}

/// Commands joined by `|`, optionally negated with `!`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pipeline {
    /// Whether the pipeline starts with `!`.
    pub negated: bool,
    /// The commands; never empty.
    pub commands: Vec<Command>,
}

/// One command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// One or more assignments with no command: `a=x b=y`.
    Assign(Vec<Assignment>),
    /// `local a=x ...`. Only inside a function.
    Local(Vec<Assignment>),
    /// `export NAME=value ...`, for the fixed list of names and values.
    Export(Vec<Export>),
    /// A command from the tool table, `exit`, or `return` (in a function).
    Simple(SimpleCommand),
    /// A call of a function of the script.
    Call(Call),
    /// `[[ ... ]]`, `[ ... ]` or `test ...`.
    Test(Test),
    /// `(( ... ))`.
    Arith(ArithExpr),
}

/// A test command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Test {
    /// How it is written.
    pub style: TestStyle,
    /// The expression. For [`TestStyle::Bracket`] and [`TestStyle::Builtin`]
    /// it is one primary, optionally under one [`TestExpr::Not`].
    pub expr: TestExpr,
}

/// The three spellings of a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestStyle {
    /// `[[ ... ]]`
    DoubleBracket,
    /// `[ ... ]`
    Bracket,
    /// `test ...`
    Builtin,
}

/// A test expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestExpr {
    /// `-f VALUE` and the other unary tests.
    Unary(UnaryTest, Value),
    /// `VALUE == VALUE` or `VALUE != VALUE`. The right side was quoted in
    /// the input, so it is compared as a string, never as a pattern.
    Str(Value, StrOp, Value),
    /// `VALUE -eq VALUE` and the other integer comparisons. Each operand is
    /// an integer literal, `$?`, `$#`, or a variable that is only ever
    /// assigned integers or arithmetic results.
    Int(Value, IntOp, Value),
    /// `! EXPR`
    Not(Box<TestExpr>),
    /// `EXPR && EXPR` (`[[ ]]` only)
    And(Box<TestExpr>, Box<TestExpr>),
    /// `EXPR || EXPR` (`[[ ]]` only)
    Or(Box<TestExpr>, Box<TestExpr>),
    /// `( EXPR )` (`[[ ]]` only), kept as written.
    Group(Box<TestExpr>),
}

/// The unary tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryTest {
    /// `-z`
    Empty,
    /// `-n`
    NonEmpty,
    /// `-e`
    Exists,
    /// `-f`
    File,
    /// `-d`
    Dir,
    /// `-r`
    Readable,
    /// `-s`
    NonEmptyFile,
    /// `-L`
    Symlink,
}

impl UnaryTest {
    /// Every unary test.
    pub const ALL: &'static [UnaryTest] = &[
        UnaryTest::Empty,
        UnaryTest::NonEmpty,
        UnaryTest::Exists,
        UnaryTest::File,
        UnaryTest::Dir,
        UnaryTest::Readable,
        UnaryTest::NonEmptyFile,
        UnaryTest::Symlink,
    ];

    /// The operator as written.
    pub const fn as_str(self) -> &'static str {
        match self {
            UnaryTest::Empty => "-z",
            UnaryTest::NonEmpty => "-n",
            UnaryTest::Exists => "-e",
            UnaryTest::File => "-f",
            UnaryTest::Dir => "-d",
            UnaryTest::Readable => "-r",
            UnaryTest::NonEmptyFile => "-s",
            UnaryTest::Symlink => "-L",
        }
    }
}

/// The string comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
}

impl StrOp {
    /// The operator as written.
    pub const fn as_str(self) -> &'static str {
        match self {
            StrOp::Eq => "==",
            StrOp::Ne => "!=",
        }
    }
}

/// The integer comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntOp {
    /// `-eq`
    Eq,
    /// `-ne`
    Ne,
    /// `-lt`
    Lt,
    /// `-le`
    Le,
    /// `-gt`
    Gt,
    /// `-ge`
    Ge,
}

impl IntOp {
    /// Every integer comparison.
    pub const ALL: &'static [IntOp] = &[
        IntOp::Eq,
        IntOp::Ne,
        IntOp::Lt,
        IntOp::Le,
        IntOp::Gt,
        IntOp::Ge,
    ];

    /// The operator as written.
    pub const fn as_str(self) -> &'static str {
        match self {
            IntOp::Eq => "-eq",
            IntOp::Ne => "-ne",
            IntOp::Lt => "-lt",
            IntOp::Le => "-le",
            IntOp::Gt => "-gt",
            IntOp::Ge => "-ge",
        }
    }
}

/// An arithmetic expression, inside `$(( ))` or `(( ))`.
///
/// Numbers stay inline (they are digits only and cannot carry text);
/// variables are written as bare names, which bash evaluates as variables.
/// Every variable used here is only ever assigned integer literals,
/// arithmetic results, `$?`, `$#` or copies of such variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArithExpr {
    /// A decimal number: `0` or `[1-9][0-9]{0,17}`.
    Num(String),
    /// A variable.
    Var(VarId),
    /// `-EXPR` or `+EXPR`. The operand is never itself a sign.
    Unary(ArithOp, Box<ArithExpr>),
    /// `EXPR OP EXPR`, left-associative.
    Binary(Box<ArithExpr>, ArithOp, Box<ArithExpr>),
    /// `(EXPR)`, kept as written.
    Group(Box<ArithExpr>),
}

/// The arithmetic operators. Only [`ArithOp::Add`] and [`ArithOp::Sub`]
/// are also signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArithOp {
    /// `+`
    Add,
    /// `-`
    Sub,
    /// `*`
    Mul,
    /// `/`
    Div,
    /// `%`
    Rem,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `==`
    Eq,
    /// `!=`
    Ne,
}

impl ArithOp {
    /// The operator as written.
    pub const fn as_str(self) -> &'static str {
        match self {
            ArithOp::Add => "+",
            ArithOp::Sub => "-",
            ArithOp::Mul => "*",
            ArithOp::Div => "/",
            ArithOp::Rem => "%",
            ArithOp::Lt => "<",
            ArithOp::Le => "<=",
            ArithOp::Gt => ">",
            ArithOp::Ge => ">=",
            ArithOp::Eq => "==",
            ArithOp::Ne => "!=",
        }
    }

    /// The binding strength of the binary operator, from 0 (weakest).
    pub(crate) const fn level(self) -> usize {
        match self {
            ArithOp::Eq | ArithOp::Ne => 0,
            ArithOp::Lt | ArithOp::Le | ArithOp::Gt | ArithOp::Ge => 1,
            ArithOp::Add | ArithOp::Sub => 2,
            ArithOp::Mul | ArithOp::Div | ArithOp::Rem => 3,
        }
    }
}

/// `$(...)`: and-or lists of simple commands, function calls and
/// assignments, run in a subshell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Substitution {
    /// The lists, in order; never empty.
    pub body: Vec<AndOr>,
}

/// A call of a function, with its arguments and redirections. The
/// arguments follow the same rules as those of a [`SimpleCommand`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The function.
    pub func: FuncId,
    /// The arguments, in order.
    pub args: Vec<Arg>,
    /// The redirections, in order.
    pub redirects: Vec<Redirect>,
}

/// `name=value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The variable.
    pub var: VarId,
    /// The value.
    pub value: Value,
}

/// `export NAME=value`. The value is always literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// The variable. Its name is one of [`EXPORT_NAMES`](crate::EXPORT_NAMES)
    /// and is kept in the canonical form.
    pub var: VarId,
    /// The literal value, checked against the rule for the name.
    pub value: String,
}

/// A command name with its arguments and redirections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleCommand {
    /// The command name, one of [`TOOLS`](crate::TOOLS), `exit` or `return`.
    pub name: String,
    /// The arguments, in order.
    pub args: Vec<Arg>,
    /// The redirections, in order. The canonical form writes them after
    /// the arguments; their order among themselves is kept.
    pub redirects: Vec<Redirect>,
}

/// One argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    /// An option written as a word, matching `^--?[A-Za-z0-9][A-Za-z0-9-]{0,31}$`.
    /// Only before `--`.
    Flag(String),
    /// `--name=value`: the option part (as for [`Arg::Flag`]) is a word,
    /// the value goes to the value table. Only before `--`.
    FlagValue(String, Value),
    /// The first unquoted `--`. Every argument after it is an [`Arg::Value`].
    EndOfFlags,
    /// Any other argument.
    Value(Value),
}

/// A word that is data: literal text and quoted variables.
///
/// The parts are never empty, no two [`Part::Lit`] are adjacent, and a
/// [`Part::Lit`] is empty only when it is the only part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// The parts, in order.
    pub parts: Vec<Part>,
}

/// A part of a [`Value`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Literal text. It never contains a newline.
    Lit(String),
    /// A variable, always written quoted.
    Var(VarId),
    /// `$?`
    Status,
    /// `$1` to `$9`, inside a function only.
    Positional(u8),
    /// `$#`, inside a function only.
    Count,
    /// `"$@"`, inside a function only, and only as a whole argument or
    /// `for` word.
    AllArgs,
    /// `"$(...)"`, only as the whole value of an assignment.
    Subst(Substitution),
    /// `"$((...))"`, only as the whole value of an assignment.
    Arith(ArithExpr),
}

/// A redirection. The targets are files, given as values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redirect {
    /// A redirection to or from a file.
    File {
        /// Which one.
        op: FileRedir,
        /// The file.
        target: Value,
    },
    /// `2>&1`
    ErrToOut,
    /// `>&2`
    OutToErr,
    /// The standard input from a data section: `<<'EOF'` in the human
    /// version, `< "${PEZATE_DATA}/dN"` in the canonical form. Only as the
    /// one input of `tee FILE...` or `cat > FILE` (see the private `data`
    /// module).
    Data(DataId),
}

/// The redirections that take a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRedir {
    /// `>`
    Out,
    /// `>>`
    Append,
    /// `<`
    In,
    /// `2>`
    ErrOut,
    /// `2>>`
    ErrAppend,
}

impl FileRedir {
    /// The operator as written in the canonical form.
    pub const fn as_str(self) -> &'static str {
        match self {
            FileRedir::Out => ">",
            FileRedir::Append => ">>",
            FileRedir::In => "<",
            FileRedir::ErrOut => "2>",
            FileRedir::ErrAppend => "2>>",
        }
    }
}

type VarFn<'a> = &'a mut dyn FnMut(&mut VarId);
type FuncFn<'a> = &'a mut dyn FnMut(&mut FuncId);
type DataFn<'a> = &'a mut dyn FnMut(&mut DataId);

/// The callbacks of [`walk_ids_mut`].
pub(crate) struct Ids<'a> {
    pub(crate) var: VarFn<'a>,
    pub(crate) func: FuncFn<'a>,
    pub(crate) data: DataFn<'a>,
}

fn walk_arith_mut(e: &mut ArithExpr, var: VarFn<'_>) {
    match e {
        ArithExpr::Num(_) => {}
        ArithExpr::Var(id) => var(id),
        ArithExpr::Unary(_, x) | ArithExpr::Group(x) => walk_arith_mut(x, var),
        ArithExpr::Binary(a, _, b) => {
            walk_arith_mut(a, var);
            walk_arith_mut(b, var);
        }
    }
}

fn walk_value_mut(v: &mut Value, ids: &mut Ids<'_>) {
    for p in &mut v.parts {
        match p {
            Part::Var(id) => (ids.var)(id),
            Part::Subst(s) => {
                for a in &mut s.body {
                    walk_and_or_mut(a, ids);
                }
            }
            Part::Arith(e) => walk_arith_mut(e, ids.var),
            Part::Lit(_) | Part::Status | Part::Positional(_) | Part::Count | Part::AllArgs => {}
        }
    }
}

fn walk_test_mut(e: &mut TestExpr, ids: &mut Ids<'_>) {
    match e {
        TestExpr::Unary(_, v) => walk_value_mut(v, ids),
        TestExpr::Str(a, _, b) | TestExpr::Int(a, _, b) => {
            walk_value_mut(a, ids);
            walk_value_mut(b, ids);
        }
        TestExpr::Not(x) | TestExpr::Group(x) => walk_test_mut(x, ids),
        TestExpr::And(a, b) | TestExpr::Or(a, b) => {
            walk_test_mut(a, ids);
            walk_test_mut(b, ids);
        }
    }
}

fn walk_args_mut(args: &mut [Arg], redirects: &mut [Redirect], ids: &mut Ids<'_>) {
    for a in args {
        if let Arg::FlagValue(_, v) | Arg::Value(v) = a {
            walk_value_mut(v, ids);
        }
    }
    for r in redirects {
        match r {
            Redirect::File { target, .. } => walk_value_mut(target, ids),
            Redirect::Data(id) => (ids.data)(id),
            Redirect::ErrToOut | Redirect::OutToErr => {}
        }
    }
}

fn walk_and_or_mut(a: &mut AndOr, ids: &mut Ids<'_>) {
    let rest = a.rest.iter_mut().map(|(_, p)| p);
    for p in std::iter::once(&mut a.first).chain(rest) {
        for c in &mut p.commands {
            match c {
                Command::Assign(list) | Command::Local(list) => {
                    for a in list {
                        (ids.var)(&mut a.var);
                        walk_value_mut(&mut a.value, ids);
                    }
                }
                Command::Export(list) => {
                    for e in list {
                        (ids.var)(&mut e.var);
                    }
                }
                Command::Simple(s) => walk_args_mut(&mut s.args, &mut s.redirects, ids),
                Command::Call(c) => {
                    (ids.func)(&mut c.func);
                    walk_args_mut(&mut c.args, &mut c.redirects, ids);
                }
                Command::Test(t) => walk_test_mut(&mut t.expr, ids),
                Command::Arith(e) => walk_arith_mut(e, ids.var),
            }
        }
    }
}

/// Calls `ids.var` on every variable id, `ids.func` on every function id
/// and `ids.data` on every data section id in `stmts`, in place, in the
/// order of the canonical text.
pub(crate) fn walk_ids_mut(stmts: &mut [Statement], ids: &mut Ids<'_>) {
    for s in stmts {
        match s {
            Statement::List(a) => walk_and_or_mut(a, ids),
            Statement::If(i) => {
                for (cond, body) in &mut i.arms {
                    for a in cond {
                        walk_and_or_mut(a, ids);
                    }
                    walk_ids_mut(body, ids);
                }
                if let Some(body) = &mut i.otherwise {
                    walk_ids_mut(body, ids);
                }
            }
            Statement::Case(c) => {
                walk_value_mut(&mut c.word, ids);
                for arm in &mut c.arms {
                    walk_ids_mut(&mut arm.body, ids);
                }
            }
            Statement::For(f) => {
                (ids.var)(&mut f.var);
                for v in &mut f.items {
                    walk_value_mut(v, ids);
                }
                walk_ids_mut(&mut f.body, ids);
            }
            Statement::While(w) => {
                for a in &mut w.cond {
                    walk_and_or_mut(a, ids);
                }
                walk_ids_mut(&mut w.body, ids);
            }
        }
    }
}

/// Calls `data` on every data section id of the functions and then the
/// body, in the order of the canonical text.
pub(crate) fn walk_data_mut(script: &mut Script, data: &mut dyn FnMut(&mut DataId)) {
    let mut var = |_: &mut VarId| {};
    let mut func = |_: &mut FuncId| {};
    let mut ids = Ids {
        var: &mut var,
        func: &mut func,
        data,
    };
    for f in &mut script.functions {
        walk_ids_mut(&mut f.body, &mut ids);
    }
    walk_ids_mut(&mut script.body, &mut ids);
}
