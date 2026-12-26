// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The canonical form `level-b-canon/1`: the writer, and the strict reader.
//!
//! The form, byte for byte:
//!
//! ```text
//! #!/bin/bash
//! # pezate level-b-canon/1
//! set -euo pipefail
//! readonly v2='/opt/app'
//! readonly v3='/notice'
//! v1="${v2}"
//! cp -- "${v1}${v3}" "${v2}"
//! ```
//!
//! - The first three lines are a fixed header. The comment is the only one.
//! - Then the value table: every distinct literal, as `readonly vN='...'`,
//!   in increasing `N`. A single quote inside a value is written `'"'"'`
//!   (close, a double-quoted quote, open again); nothing else is escaped.
//! - Then the functions, in order of definition, named `f1`, `f2`, ...:
//!   `f1() {`, the body indented by two spaces, and `}`.
//! - Then the main body. A list (an and-or list of simple commands) is one
//!   line. Words are separated by one space. Command names, options and
//!   `--` are words; every other argument, every assigned value, every
//!   redirection target, every `for` word, `case` word and `case` pattern
//!   is one double-quoted run of `${vN}`, `${name}`, `${?}`, `${1}` to
//!   `${9}`, `${#}` and `${@}` (the last one alone). Redirections come after
//!   the arguments, in their original order.
//! - A command substitution is the whole value of an assignment, written
//!   `vN="$(LIST; LIST)"`, its and-or lists joined by `; `. Arithmetic is
//!   `vN="$(( EXPR ))"` and the command `(( EXPR ))`: binary operators with
//!   one space on each side, a sign right before its operand, `(EXPR)`
//!   without inner spaces, numbers inline (not in the value table) and
//!   variables as bare names (`v1 + 1`).
//! - Tests: `[[ EXPR ]]`, `[ EXPR ]` and `test EXPR`, one space between
//!   all their words: `-f "${v1}"`, `"${v1}" == "${v2}"`, `"${v1}" -eq
//!   "${v2}"`, `! EXPR`, `EXPR && EXPR`, `EXPR || EXPR`, `( EXPR )`.
//!   Operators are words; operands, integer literals included, are values.
//! - Compound commands take several lines, each nested level indented by
//!   two more spaces:
//!
//!   ```text
//!   if C1; C2; then          while C; do           for v1 in "${v2}"; do
//!     BODY                     BODY                  BODY
//!   elif C; then             done                  done
//!     BODY
//!   else                     case "${v1}" in
//!     BODY                     "${v2}" | "${v3}")
//!   fi                           BODY
//!                                ;;
//!                              *)
//!                                ;;
//!                            esac
//!   ```
//!
//!   A condition is its lists joined by `; ` on the `if`, `elif`, `while`
//!   or `until` line. Every `case` arm ends with `;;` on a line of its own.
//! - Variables and values share one numbering, `v1`, `v2`, ..., in the
//!   order of first appearance in the functions and then the body (the
//!   value table is not an appearance). Exported variables (`LANG` and the
//!   like) keep their names.
//! - The file ends with a newline. There are no blank lines, no trailing
//!   blanks and no tabs outside values.
//! - A here-document is not in the text. Its body is a data section, a
//!   separate file `d1`, `d2`, ... (see the private `data` module), and the
//!   command reads it with ` < "${PEZATE_DATA}/dN"`, written among its
//!   redirections in their original order. Sections are numbered in the
//!   order of first reference; equal bodies share one section.

use std::collections::BTreeMap;

use crate::ast::{
    self, AndOr, Arg, ArithExpr, Assignment, Case, Command, Connector, For, FuncId, If, Part,
    Pattern, Pipeline, Redirect, Script, Statement, TestExpr, TestStyle, Value, VarId, While,
};
use crate::data::{self, DataSection};
use crate::effects::DataId;
use crate::parser::{self, Mode, Options};
use crate::{chars, tools, Lines, Reason, Rejection};

/// A script in the canonical form: the text and its data sections. Both
/// are signed; the runner gets the sections as the files `d1`, `d2`, ...
/// of the directory it passes as `PEZATE_DATA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canon {
    /// The canonical script.
    pub text: String,
    /// The data sections, in order: `data[k].id == DataId(k)`.
    pub data: Vec<DataSection>,
}

/// The version of the canonical form written by [`write_canon`].
pub const CANON_VERSION: &str = "level-b-canon/1";

/// The fixed first lines of every canonical script.
pub const CANON_HEADER: &str = "#!/bin/bash\n# pezate level-b-canon/1\nset -euo pipefail\n";

/// The canonical names, given out in the order the writer meets them: one
/// counter for values and variables.
struct Numbering<'a> {
    script: &'a Script,
    /// Old variable id to (new id, canonical name).
    vars: BTreeMap<VarId, (VarId, String)>,
    /// New variable names, by new id.
    names: Vec<String>,
    /// Value to its number.
    values: BTreeMap<String, usize>,
    /// The values in increasing number.
    table: Vec<(usize, String)>,
    next: usize,
    /// Old data id to new data id.
    data_ids: BTreeMap<DataId, DataId>,
    /// Content to new data id, so that equal bodies share one section.
    data_by_content: BTreeMap<Vec<u8>, DataId>,
    /// The new data sections, in order.
    data: Vec<DataSection>,
}

impl<'a> Numbering<'a> {
    fn new(script: &'a Script) -> Numbering<'a> {
        Numbering {
            script,
            vars: BTreeMap::new(),
            names: Vec::new(),
            values: BTreeMap::new(),
            table: Vec::new(),
            next: 0,
            data_ids: BTreeMap::new(),
            data_by_content: BTreeMap::new(),
            data: Vec::new(),
        }
    }

    /// The new number of a data section, given out at its first reference.
    /// An id with no section in the tree (only a tree built by hand) reads
    /// as an empty section.
    fn data(&mut self, id: DataId) -> DataId {
        if let Some(new) = self.data_ids.get(&id) {
            return *new;
        }
        let bytes = self
            .script
            .data
            .get(id.0)
            .map(|d| d.bytes.clone())
            .unwrap_or_default();
        let new = match self.data_by_content.get(&bytes) {
            Some(new) => *new,
            None => {
                let new = DataId(self.data.len());
                self.data_by_content.insert(bytes.clone(), new);
                self.data.push(DataSection { id: new, bytes });
                new
            }
        };
        self.data_ids.insert(id, new);
        new
    }

    fn var(&mut self, id: VarId) -> String {
        if let Some((_, name)) = self.vars.get(&id) {
            return name.clone();
        }
        let old = self.script.vars.get(id.0).map_or("", String::as_str);
        let name = if tools::EXPORT_NAMES.contains(&old) {
            old.to_string()
        } else {
            self.next += 1;
            format!("v{}", self.next)
        };
        let new = VarId(self.names.len());
        self.names.push(name.clone());
        self.vars.insert(id, (new, name.clone()));
        name
    }

    fn value(&mut self, s: &str) -> usize {
        if let Some(n) = self.values.get(s) {
            return *n;
        }
        self.next += 1;
        self.values.insert(s.to_string(), self.next);
        self.table.push((self.next, s.to_string()));
        self.next
    }
}

/// Writes `s` in single quotes, with `'` as `'"'"'`.
fn single_quote(out: &mut String, s: &str) {
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
}

/// The canonical name of a function.
fn func_name(id: FuncId) -> String {
    format!("f{}", id.0 + 1)
}

/// Writes the functions and the main body, numbering as it goes.
struct Writer<'a> {
    out: String,
    n: Numbering<'a>,
}

impl<'a> Writer<'a> {
    fn run(script: &'a Script) -> Writer<'a> {
        let mut w = Writer {
            out: String::new(),
            n: Numbering::new(script),
        };
        for (k, f) in script.functions.iter().enumerate() {
            w.out.push_str(&func_name(FuncId(k)));
            w.out.push_str("() {\n");
            w.stmts(&f.body, 2);
            w.out.push_str("}\n");
        }
        w.stmts(&script.body, 0);
        w
    }

    fn value(&mut self, v: &Value) {
        self.out.push('"');
        for p in &v.parts {
            match p {
                Part::Lit(s) => {
                    let num = self.n.value(s);
                    self.out.push_str("${v");
                    self.out.push_str(&num.to_string());
                    self.out.push('}');
                }
                Part::Var(id) => {
                    let name = self.n.var(*id);
                    self.out.push_str("${");
                    self.out.push_str(&name);
                    self.out.push('}');
                }
                Part::Status => self.out.push_str("${?}"),
                Part::Positional(d) => {
                    self.out.push_str("${");
                    self.out.push_str(&d.to_string());
                    self.out.push('}');
                }
                Part::Count => self.out.push_str("${#}"),
                Part::AllArgs => self.out.push_str("${@}"),
                Part::Subst(s) => {
                    self.out.push_str("$(");
                    self.cond(&s.body);
                    self.out.push(')');
                }
                Part::Arith(e) => {
                    self.out.push_str("$(( ");
                    self.arith(e);
                    self.out.push_str(" ))");
                }
            }
        }
        self.out.push('"');
    }

    fn arith(&mut self, e: &ArithExpr) {
        match e {
            ArithExpr::Num(n) => self.out.push_str(n),
            ArithExpr::Var(id) => {
                let name = self.n.var(*id);
                self.out.push_str(&name);
            }
            ArithExpr::Unary(op, x) => {
                self.out.push_str(op.as_str());
                self.arith(x);
            }
            ArithExpr::Binary(a, op, b) => {
                self.arith(a);
                self.out.push(' ');
                self.out.push_str(op.as_str());
                self.out.push(' ');
                self.arith(b);
            }
            ArithExpr::Group(x) => {
                self.out.push('(');
                self.arith(x);
                self.out.push(')');
            }
        }
    }

    fn test(&mut self, e: &TestExpr) {
        match e {
            TestExpr::Unary(op, v) => {
                self.out.push_str(op.as_str());
                self.out.push(' ');
                self.value(v);
            }
            TestExpr::Str(a, op, b) => {
                self.value(a);
                self.out.push(' ');
                self.out.push_str(op.as_str());
                self.out.push(' ');
                self.value(b);
            }
            TestExpr::Int(a, op, b) => {
                self.value(a);
                self.out.push(' ');
                self.out.push_str(op.as_str());
                self.out.push(' ');
                self.value(b);
            }
            TestExpr::Not(x) => {
                self.out.push_str("! ");
                self.test(x);
            }
            TestExpr::And(a, b) => {
                self.test(a);
                self.out.push_str(" && ");
                self.test(b);
            }
            TestExpr::Or(a, b) => {
                self.test(a);
                self.out.push_str(" || ");
                self.test(b);
            }
            TestExpr::Group(x) => {
                self.out.push_str("( ");
                self.test(x);
                self.out.push_str(" )");
            }
        }
    }

    fn assignments(&mut self, list: &[Assignment]) {
        for (k, a) in list.iter().enumerate() {
            if k > 0 {
                self.out.push(' ');
            }
            let name = self.n.var(a.var);
            self.out.push_str(&name);
            self.out.push('=');
            self.value(&a.value);
        }
    }

    fn command(&mut self, name: &str, args: &[Arg], redirects: &[Redirect]) {
        self.out.push_str(name);
        for a in args {
            self.out.push(' ');
            match a {
                Arg::Flag(f) => self.out.push_str(f),
                Arg::FlagValue(f, v) => {
                    self.out.push_str(f);
                    self.out.push('=');
                    self.value(v);
                }
                Arg::EndOfFlags => self.out.push_str("--"),
                Arg::Value(v) => self.value(v),
            }
        }
        for r in redirects {
            self.out.push(' ');
            match r {
                Redirect::File { op, target } => {
                    self.out.push_str(op.as_str());
                    self.out.push(' ');
                    self.value(target);
                }
                Redirect::ErrToOut => self.out.push_str("2>&1"),
                Redirect::OutToErr => self.out.push_str(">&2"),
                Redirect::Data(id) => {
                    let new = self.n.data(*id);
                    self.out.push_str("< \"${");
                    self.out.push_str(data::DATA_VARIABLE);
                    self.out.push_str("}/");
                    self.out.push_str(&data::data_name(new));
                    self.out.push('"');
                }
            }
        }
    }

    fn pipeline(&mut self, p: &Pipeline) {
        if p.negated {
            self.out.push_str("! ");
        }
        for (k, c) in p.commands.iter().enumerate() {
            if k > 0 {
                self.out.push_str(" | ");
            }
            match c {
                Command::Assign(list) => self.assignments(list),
                Command::Local(list) => {
                    self.out.push_str("local ");
                    self.assignments(list);
                }
                Command::Export(list) => {
                    self.out.push_str("export");
                    for e in list {
                        self.out.push(' ');
                        let name = self.n.var(e.var);
                        self.out.push_str(&name);
                        let num = self.n.value(&e.value);
                        self.out.push_str("=\"${v");
                        self.out.push_str(&num.to_string());
                        self.out.push_str("}\"");
                    }
                }
                Command::Simple(s) => self.command(&s.name, &s.args, &s.redirects),
                Command::Call(c) => self.command(&func_name(c.func), &c.args, &c.redirects),
                Command::Test(t) => {
                    match t.style {
                        TestStyle::DoubleBracket => self.out.push_str("[[ "),
                        TestStyle::Bracket => self.out.push_str("[ "),
                        TestStyle::Builtin => self.out.push_str("test "),
                    }
                    self.test(&t.expr);
                    match t.style {
                        TestStyle::DoubleBracket => self.out.push_str(" ]]"),
                        TestStyle::Bracket => self.out.push_str(" ]"),
                        TestStyle::Builtin => {}
                    }
                }
                Command::Arith(e) => {
                    self.out.push_str("(( ");
                    self.arith(e);
                    self.out.push_str(" ))");
                }
            }
        }
    }

    fn and_or(&mut self, a: &AndOr) {
        self.pipeline(&a.first);
        for (conn, p) in &a.rest {
            self.out.push_str(match conn {
                Connector::And => " && ",
                Connector::Or => " || ",
            });
            self.pipeline(p);
        }
    }

    fn cond(&mut self, list: &[AndOr]) {
        for (k, a) in list.iter().enumerate() {
            if k > 0 {
                self.out.push_str("; ");
            }
            self.and_or(a);
        }
    }

    fn indent(&mut self, n: usize) {
        for _ in 0..n {
            self.out.push(' ');
        }
    }

    fn stmts(&mut self, list: &[Statement], ind: usize) {
        for s in list {
            self.indent(ind);
            match s {
                Statement::List(a) => {
                    self.and_or(a);
                    self.out.push('\n');
                }
                Statement::If(If { arms, otherwise }) => {
                    for (k, (cond, body)) in arms.iter().enumerate() {
                        if k > 0 {
                            self.indent(ind);
                            self.out.push_str("elif ");
                        } else {
                            self.out.push_str("if ");
                        }
                        self.cond(cond);
                        self.out.push_str("; then\n");
                        self.stmts(body, ind + 2);
                    }
                    if let Some(body) = otherwise {
                        self.indent(ind);
                        self.out.push_str("else\n");
                        self.stmts(body, ind + 2);
                    }
                    self.indent(ind);
                    self.out.push_str("fi\n");
                }
                Statement::Case(Case { word, arms }) => {
                    self.out.push_str("case ");
                    self.value(word);
                    self.out.push_str(" in\n");
                    for arm in arms {
                        self.indent(ind + 2);
                        for (k, p) in arm.patterns.iter().enumerate() {
                            if k > 0 {
                                self.out.push_str(" | ");
                            }
                            match p {
                                Pattern::Lit(s) => {
                                    let num = self.n.value(s);
                                    self.out.push_str("\"${v");
                                    self.out.push_str(&num.to_string());
                                    self.out.push_str("}\"");
                                }
                                Pattern::Default => self.out.push('*'),
                            }
                        }
                        self.out.push_str(")\n");
                        self.stmts(&arm.body, ind + 4);
                        self.indent(ind + 4);
                        self.out.push_str(";;\n");
                    }
                    self.indent(ind);
                    self.out.push_str("esac\n");
                }
                Statement::For(For { var, items, body }) => {
                    let name = self.n.var(*var);
                    self.out.push_str("for ");
                    self.out.push_str(&name);
                    self.out.push_str(" in");
                    for v in items {
                        self.out.push(' ');
                        self.value(v);
                    }
                    self.out.push_str("; do\n");
                    self.stmts(body, ind + 2);
                    self.indent(ind);
                    self.out.push_str("done\n");
                }
                Statement::While(While { until, cond, body }) => {
                    self.out.push_str(if *until { "until " } else { "while " });
                    self.cond(cond);
                    self.out.push_str("; do\n");
                    self.stmts(body, ind + 2);
                    self.indent(ind);
                    self.out.push_str("done\n");
                }
            }
        }
    }
}

/// Writes a parsed script in the canonical form `level-b-canon/1`: the text
/// and its data sections.
///
/// The output depends only on the tree, so the same input always gives the
/// same bytes. Values never contain a newline (the lexer turns those away),
/// so every value fits on its line of the value table.
pub fn write_canon(script: &Script) -> Canon {
    let w = Writer::run(script);
    Canon {
        text: text_of(&w),
        data: w.n.data,
    }
}

fn text_of(w: &Writer<'_>) -> String {
    let mut out = String::from(CANON_HEADER);
    for (num, value) in &w.n.table {
        out.push_str("readonly v");
        out.push_str(&num.to_string());
        out.push('=');
        single_quote(&mut out, value);
        out.push('\n');
    }
    out.push_str(&w.out);
    out
}

impl Script {
    /// The same tree with the variables renumbered and renamed as the
    /// canonical form names them (ids in order of first appearance in the
    /// canonical text, names `vN` or the exported name), and the functions
    /// named `f1`, `f2`, ...
    ///
    /// For every accepted input `h`, with `c = write_canon(&parse(h)?)`,
    /// `parse_canon(c.text.as_bytes(), &c.data)? == parse(h)?.renumbered()`.
    pub fn renumbered(&self) -> Script {
        let w = Writer::run(self);
        let map = &w.n.vars;
        let mut out = self.clone();
        let mut var = |id: &mut VarId| {
            if let Some((new, _)) = map.get(id) {
                *id = *new;
            }
        };
        let mut func = |_: &mut FuncId| {};
        let data_map = &w.n.data_ids;
        let mut data = |id: &mut DataId| {
            if let Some(new) = data_map.get(id) {
                *id = *new;
            }
        };
        let mut ids = ast::Ids {
            var: &mut var,
            func: &mut func,
            data: &mut data,
        };
        for f in &mut out.functions {
            ast::walk_ids_mut(&mut f.body, &mut ids);
        }
        ast::walk_ids_mut(&mut out.body, &mut ids);
        for (k, f) in out.functions.iter_mut().enumerate() {
            f.name = func_name(FuncId(k));
        }
        out.vars = w.n.names.clone();
        out.data = w.n.data.clone();
        out
    }
}

/// Reads a script that must already be in the canonical form `level-b-canon/1`,
/// with its data sections.
///
/// This is the strict grammar: the input must start with [`CANON_HEADER`],
/// define its values only in the value table, and be exactly what
/// [`write_canon`] writes for the tree it parses to, data sections
/// included. Anything else is [`Reason::NotCanonical`] (or the lexer's or
/// parser's own reason). The auditor uses this to check a canonical script
/// it was handed, and the round-trip tests use it on every output of the
/// writer.
///
/// The data sections are checked first, each on its own: at most
/// [`crate::MAX_DATA_SECTIONS`], numbered `d1`, `d2`, ... in order
/// ([`Reason::DataDuplicate`] for a number given twice), each at most
/// [`crate::MAX_DATA_BYTES`] and passing the character check of the
/// script (a position then counts within the section), and no two with
/// the same content ([`Reason::DataDuplicate`]). Then the script: every
/// reference `< "${PEZATE_DATA}/dN"` must name a given section
/// ([`Reason::DataReference`]), and every section must be referenced
/// ([`Reason::DataUnreferenced`], at the end of the script).
pub fn parse_canon(input: &[u8], data: &[DataSection]) -> Result<Script, Rejection> {
    parse_canon_with(input, data, &crate::Limits::DEFAULT)
}

pub(crate) fn parse_canon_with(
    input: &[u8],
    data: &[DataSection],
    limits: &crate::Limits,
) -> Result<Script, Rejection> {
    chars::check_with(input, limits)?;
    let lines = Lines::new(input);
    let not_canonical = |offset: usize| Rejection {
        reason: Reason::NotCanonical,
        pos: lines.pos(offset),
    };
    let at_end = |reason: Reason| Rejection {
        reason,
        pos: data::end_pos(input),
    };
    if data.len() > limits.max_data_sections {
        return Err(at_end(Reason::TooManyDataSections));
    }
    let mut seen = BTreeMap::new();
    for (k, d) in data.iter().enumerate() {
        if d.id != DataId(k) {
            let repeated = data.iter().take(k).any(|e| e.id == d.id);
            return Err(at_end(if repeated {
                Reason::DataDuplicate
            } else {
                Reason::NotCanonical
            }));
        }
        data::check_section(&d.bytes, limits)?;
        if seen.insert(d.bytes.as_slice(), d.id).is_some() {
            return Err(at_end(Reason::DataDuplicate));
        }
    }
    let header = CANON_HEADER.as_bytes();
    if !input.starts_with(header) {
        return Err(not_canonical(common_prefix(input, header)));
    }
    let opts = Options {
        limits: *limits,
        mode: Mode::Canon,
        data_given: data.len(),
    };
    let mut script = parser::parse_with(input, &opts)?;
    let mut referenced = vec![false; data.len()];
    ast::walk_data_mut(&mut script, &mut |id: &mut DataId| {
        if let Some(slot) = referenced.get_mut(id.0) {
            *slot = true;
        }
    });
    if referenced.iter().any(|r| !r) {
        return Err(at_end(Reason::DataUnreferenced));
    }
    script.data = data.to_vec();
    let again = write_canon(&script);
    if again.text.as_bytes() != input {
        return Err(not_canonical(common_prefix(input, again.text.as_bytes())));
    }
    if again.data != data {
        return Err(at_end(Reason::NotCanonical));
    }
    Ok(script)
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}
