// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A small, test-only walker over the parsed tree: what bash should do
//! with the script when every tool is a fake command.
//!
//! The fakes are fixed (see [`status_for`] and [`fake_output`]), so the
//! walker can follow every branch, loop and `$?` the way bash does, and
//! predict the exact sequence of fake calls (argv, stdin, the exported
//! environment, exit status), what bash prints, and which files the
//! redirections leave behind. Anything it does not model gives
//! [`Stop::Unsupported`]; such a case is then only compared between the
//! original and the canonical script.
//!
//! It also records every path a redirection opens, so the caller can make
//! sure, before bash runs, that nothing outside the temporary folder of the
//! case is ever opened by bash itself.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use pezate_l3_parse::{
    AndOr, Arg, ArithExpr, ArithOp, Assignment, Call, Case, Command, Connector, DataId, For, If,
    IntOp, Part, Pattern, Pipeline, Redirect, Script, SimpleCommand, Statement, StrOp, Test,
    TestExpr, TestStyle, UnaryTest, Value, VarId, While,
};

/// The variables a fake reports from its environment, in this order: the
/// names `export` may set.
pub const ENV_NAMES: &[&str] = &["DEBIAN_FRONTEND", "LANG", "LC_ALL", "TZ"];

/// The environment bash starts with, of [`ENV_NAMES`].
pub const BASE_ENV: &[(&str, &str)] = &[("LANG", "C")];

/// How the fakes answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Every fake succeeds (`false` fails).
    Ok,
    /// Each fake fails on its 1st, 3rd, ... call and succeeds on its 2nd,
    /// 4th, ... call, counted per command name (`true` and `false` keep
    /// their meaning). This reaches `else` branches, the bodies of
    /// `while ! cmd` loops and the early exits of `set -e`.
    Alternate,
}

impl Mode {
    pub const ALL: [Mode; 2] = [Mode::Ok, Mode::Alternate];

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Ok => "ok",
            Mode::Alternate => "alternate",
        }
    }

    pub fn from_str(s: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.as_str() == s)
    }
}

/// The exit status of the `k`-th call (from 0) of the fake `name`.
pub fn status_for(mode: Mode, name: &str, k: u64) -> i32 {
    match (name, mode) {
        ("true", _) => 0,
        ("false", _) => 1,
        (_, Mode::Ok) => 0,
        (_, Mode::Alternate) => i32::from(k % 2 == 0),
    }
}

/// What the fake `name` writes to its standard output and error.
pub fn fake_output(name: &str) -> (Vec<u8>, Vec<u8>) {
    (
        format!("out:{name}\n").into_bytes(),
        format!("err:{name}\n").into_bytes(),
    )
}

/// One call of a fake command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rec {
    /// The command name (the base name of argv\[0\]) and the arguments.
    pub argv: Vec<Vec<u8>>,
    /// The values of [`ENV_NAMES`] that are set, in that order.
    pub env: Vec<(String, String)>,
    /// Everything the fake read on its standard input.
    pub stdin: Vec<u8>,
    /// The exit status it returned.
    pub status: i32,
}

/// What the walker predicts for one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub records: Vec<Rec>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: i32,
    /// Regular files under the case folder at the end, by path.
    pub files: BTreeMap<PathBuf, Vec<u8>>,
    /// Data sections a fake read, with the name of that fake.
    pub data_used: BTreeSet<(usize, String)>,
}

/// What must exist before the run: folders that redirections write into,
/// and files that redirections read from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Setup {
    pub dirs: BTreeSet<PathBuf>,
    pub files: BTreeMap<PathBuf, Vec<u8>>,
}

#[derive(Debug)]
pub enum Stop {
    Exit(i32),
    Return(i32),
    Unsupported(String),
}

type R<T> = Result<T, Stop>;

fn unsupported<T>(why: impl Into<String>) -> R<T> {
    Err(Stop::Unsupported(why.into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Sink {
    Stream(usize),
    File(PathBuf),
    Null,
}

#[derive(Debug, Clone)]
struct Ctx {
    fd0: usize,
    fd1: Sink,
    fd2: Sink,
    ignore_e: bool,
}

/// The part of the shell state a subshell copies.
#[derive(Debug, Clone)]
struct Shell {
    vars: BTreeMap<VarId, String>,
    positional: Vec<String>,
    status: i32,
    env: BTreeMap<String, String>,
    /// One frame per active function call: the variables made local in it,
    /// with their value before.
    frames: Vec<Vec<(VarId, Option<String>)>>,
}

struct Walker<'a> {
    script: &'a Script,
    mode: Mode,
    /// The folder of the case: every path a redirection opens must be in it.
    case_dir: &'a Path,
    /// The working directory (inside `case_dir`).
    work: &'a Path,
    /// `true` in the first pass, which finds what to create beforehand.
    collect: bool,
    setup: Setup,
    shell: Shell,
    records: Vec<Rec>,
    streams: Vec<Vec<u8>>,
    inputs: Vec<(Vec<u8>, Option<usize>)>,
    files: BTreeMap<PathBuf, Vec<u8>>,
    dirs: BTreeSet<PathBuf>,
    counters: BTreeMap<String, u64>,
    data_used: BTreeSet<(usize, String)>,
    steps: usize,
}

const MAX_STEPS: usize = 20_000;

/// The text of a file that the setup creates for a redirection to read.
pub fn input_file_text(case_dir: &Path, path: &Path) -> Vec<u8> {
    let rel = path.strip_prefix(case_dir).unwrap_or(path);
    format!("input file {}\n", rel.display()).into_bytes()
}

/// First pass: run with every needed folder and input file created on the
/// fly, and return what was needed.
pub fn collect_setup(script: &Script, mode: Mode, case_dir: &Path, work: &Path) -> R<Setup> {
    let mut w = Walker::new(script, mode, case_dir, work, true, &Setup::default());
    w.run()?;
    Ok(w.setup)
}

/// Second pass: predict the run, given what was created beforehand.
pub fn predict(
    script: &Script,
    mode: Mode,
    case_dir: &Path,
    work: &Path,
    setup: &Setup,
) -> R<Outcome> {
    let mut w = Walker::new(script, mode, case_dir, work, false, setup);
    let status = w.run()?;
    Ok(Outcome {
        records: w.records,
        stdout: w.streams.first().cloned().unwrap_or_default(),
        stderr: w.streams.get(1).cloned().unwrap_or_default(),
        status,
        files: w.files,
        data_used: w.data_used,
    })
}

/// Every folder from `case_dir` down to `dir`, both included.
pub fn with_parents(case_dir: &Path, dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut d = dir.to_path_buf();
    while d.starts_with(case_dir) {
        out.push(d.clone());
        if !d.pop() {
            break;
        }
    }
    out
}

impl<'a> Walker<'a> {
    fn new(
        script: &'a Script,
        mode: Mode,
        case_dir: &'a Path,
        work: &'a Path,
        collect: bool,
        setup: &Setup,
    ) -> Walker<'a> {
        let mut dirs = BTreeSet::new();
        for d in setup.dirs.iter().chain([&work.to_path_buf()]) {
            dirs.extend(with_parents(case_dir, d));
        }
        for f in setup.files.keys() {
            if let Some(p) = f.parent() {
                dirs.extend(with_parents(case_dir, p));
            }
        }
        Walker {
            script,
            mode,
            case_dir,
            work,
            collect,
            setup: Setup::default(),
            shell: Shell {
                vars: BTreeMap::new(),
                positional: Vec::new(),
                status: 0,
                env: BASE_ENV
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                frames: Vec::new(),
            },
            records: Vec::new(),
            // Bash's standard output and error.
            streams: vec![Vec::new(), Vec::new()],
            // Bash's standard input is /dev/null.
            inputs: vec![(Vec::new(), None)],
            files: setup.files.clone(),
            dirs,
            counters: BTreeMap::new(),
            data_used: BTreeSet::new(),
            steps: 0,
        }
    }

    fn run(&mut self) -> R<i32> {
        let ctx = Ctx {
            fd0: 0,
            fd1: Sink::Stream(0),
            fd2: Sink::Stream(1),
            ignore_e: false,
        };
        match self.stmts(&self.script.body, &ctx) {
            Ok(()) => Ok(self.shell.status),
            Err(Stop::Exit(n)) => Ok(n),
            Err(Stop::Return(_)) => unsupported("return outside a function"),
            Err(e) => Err(e),
        }
    }

    fn tick(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return unsupported("does not stop under the fakes");
        }
        Ok(())
    }

    // ---- statements ----

    fn stmts(&mut self, list: &[Statement], ctx: &Ctx) -> R<()> {
        for s in list {
            self.stmt(s, ctx)?;
        }
        Ok(())
    }

    fn stmt(&mut self, s: &Statement, ctx: &Ctx) -> R<()> {
        self.tick()?;
        match s {
            Statement::List(a) => {
                let (status, may_exit) = self.and_or(a, ctx)?;
                if may_exit && status != 0 && !ctx.ignore_e {
                    return Err(Stop::Exit(status));
                }
            }
            Statement::If(If { arms, otherwise }) => {
                for (cond, body) in arms {
                    if self.cond(cond, ctx)? == 0 {
                        return self.stmts(body, ctx);
                    }
                }
                match otherwise {
                    Some(body) => self.stmts(body, ctx)?,
                    None => self.shell.status = 0,
                }
            }
            Statement::Case(Case { word, arms }) => {
                let w = self.expand(word, ctx)?;
                for arm in arms {
                    let hit = arm.patterns.iter().any(|p| match p {
                        Pattern::Lit(s) => *s == w,
                        Pattern::Default => true,
                    });
                    if hit {
                        // `$?` in the arm is still the status before the
                        // `case`; only an empty arm gives 0.
                        if arm.body.is_empty() {
                            self.shell.status = 0;
                        }
                        return self.stmts(&arm.body, ctx);
                    }
                }
                self.shell.status = 0;
            }
            Statement::For(For { var, items, body }) => {
                let mut words = Vec::new();
                for v in items {
                    words.extend(self.expand_words(v, ctx)?);
                }
                let mut status = 0;
                for w in words {
                    self.tick()?;
                    self.shell.vars.insert(*var, w);
                    self.stmts(body, ctx)?;
                    status = self.shell.status;
                }
                self.shell.status = status;
            }
            Statement::While(While { until, cond, body }) => {
                let mut status = 0;
                loop {
                    self.tick()?;
                    let c = self.cond(cond, ctx)?;
                    if (c == 0) == *until {
                        break;
                    }
                    self.stmts(body, ctx)?;
                    status = self.shell.status;
                }
                self.shell.status = status;
            }
        }
        Ok(())
    }

    /// A condition list: `set -e` does not apply in it.
    fn cond(&mut self, list: &[AndOr], ctx: &Ctx) -> R<i32> {
        let c = Ctx {
            ignore_e: true,
            ..ctx.clone()
        };
        let mut status = 0;
        for a in list {
            status = self.and_or(a, &c)?.0;
        }
        Ok(status)
    }

    /// Returns the status and whether `set -e` may act on it (the last
    /// pipeline ran and is not negated).
    fn and_or(&mut self, a: &AndOr, ctx: &Ctx) -> R<(i32, bool)> {
        let n = a.rest.len();
        // Every pipeline but the last one runs with `set -e` off.
        let inner = Ctx {
            ignore_e: ctx.ignore_e || n > 0,
            ..ctx.clone()
        };
        let first_ctx = if n == 0 { ctx } else { &inner };
        let mut status = self.pipeline(&a.first, first_ctx)?;
        let mut last_ran = n == 0 && !a.first.negated;
        for (k, (conn, p)) in a.rest.iter().enumerate() {
            let run = match conn {
                Connector::And => status == 0,
                Connector::Or => status != 0,
            };
            if !run {
                last_ran = false;
                continue;
            }
            let is_last = k + 1 == n;
            let c = if is_last { ctx } else { &inner };
            status = self.pipeline(p, c)?;
            last_ran = is_last && !p.negated;
        }
        self.shell.status = status;
        Ok((status, last_ran))
    }

    fn pipeline(&mut self, p: &Pipeline, ctx: &Ctx) -> R<i32> {
        let mut status = if p.commands.len() == 1 {
            let ignore = Ctx {
                ignore_e: ctx.ignore_e || p.negated,
                ..ctx.clone()
            };
            self.command(&p.commands[0], &ignore)?
        } else {
            let mut input = ctx.fd0;
            let mut statuses = Vec::new();
            let n = p.commands.len();
            for (k, c) in p.commands.iter().enumerate() {
                let last = k + 1 == n;
                if (!last && writes_stdout(c)) || (k > 0 && reads_stdin(c)) {
                    // The members would no longer wait for each other, and
                    // the order of their log lines would not be fixed.
                    return unsupported("a pipeline member with its own stdin or stdout");
                }
                let out = if last {
                    ctx.fd1.clone()
                } else {
                    self.streams.push(Vec::new());
                    Sink::Stream(self.streams.len() - 1)
                };
                let sub = Ctx {
                    fd0: input,
                    fd1: out.clone(),
                    fd2: ctx.fd2.clone(),
                    ignore_e: ctx.ignore_e || p.negated,
                };
                let saved = self.shell.clone();
                let r = self.command(c, &sub);
                self.shell = saved;
                let st = match r {
                    Ok(s) => s,
                    Err(Stop::Exit(s) | Stop::Return(s)) => s,
                    Err(e) => return Err(e),
                };
                statuses.push(st);
                if let Sink::Stream(i) = out {
                    if !last {
                        let bytes = std::mem::take(&mut self.streams[i]);
                        self.inputs.push((bytes, None));
                        input = self.inputs.len() - 1;
                    }
                }
            }
            statuses
                .iter()
                .rev()
                .copied()
                .find(|s| *s != 0)
                .unwrap_or(0)
        };
        if p.negated {
            status = i32::from(status == 0);
        }
        self.shell.status = status;
        Ok(status)
    }

    fn command(&mut self, c: &Command, ctx: &Ctx) -> R<i32> {
        self.tick()?;
        match c {
            Command::Assign(list) => self.assign(list, false, ctx),
            Command::Local(list) => {
                self.assign(list, true, ctx)?;
                Ok(0)
            }
            Command::Export(list) => {
                for e in list {
                    let name = self.var_name(e.var)?;
                    self.shell.vars.insert(e.var, e.value.clone());
                    self.shell.env.insert(name, e.value.clone());
                }
                Ok(0)
            }
            Command::Simple(s) => self.simple(s, ctx),
            Command::Call(c) => self.call(c, ctx),
            Command::Test(t) => self.test(t, ctx),
            Command::Arith(e) => {
                let v = self.arith(e)?;
                Ok(i32::from(v == 0))
            }
        }
    }

    fn var_name(&self, id: VarId) -> R<String> {
        match self.script.vars.get(id.0) {
            Some(n) => Ok(n.clone()),
            None => unsupported("variable without a name"),
        }
    }

    fn assign(&mut self, list: &[Assignment], local: bool, ctx: &Ctx) -> R<i32> {
        let mut status = 0;
        for a in list {
            let (v, st) = self.expand_with_status(&a.value, ctx)?;
            if let Some(st) = st {
                status = st;
            }
            if local {
                let Some(frame) = self.shell.frames.last_mut() else {
                    return unsupported("local outside a function");
                };
                if !frame.iter().any(|(id, _)| *id == a.var) {
                    let old = self.shell.vars.get(&a.var).cloned();
                    frame.push((a.var, old));
                }
            }
            self.shell.vars.insert(a.var, v);
        }
        Ok(status)
    }

    fn simple(&mut self, s: &SimpleCommand, ctx: &Ctx) -> R<i32> {
        match s.name.as_str() {
            "exit" | "return" => {
                let status = match s.args.as_slice() {
                    [] => self.shell.status,
                    [Arg::Value(v)] => {
                        let t = self.expand(v, ctx)?;
                        match t.parse::<i64>() {
                            Ok(n) => (n & 255) as i32,
                            Err(_) => return unsupported("exit status is not a number"),
                        }
                    }
                    _ => return unsupported("exit or return with options"),
                };
                if s.name == "exit" {
                    Err(Stop::Exit(status))
                } else {
                    Err(Stop::Return(status))
                }
            }
            name => {
                let mut argv = vec![name.to_string()];
                argv.extend(self.args(&s.args, ctx)?);
                let c = self.redirect(&s.redirects, ctx)?;
                Ok(self.fake(argv, &c))
            }
        }
    }

    fn args(&mut self, args: &[Arg], ctx: &Ctx) -> R<Vec<String>> {
        let mut out = Vec::new();
        for a in args {
            match a {
                Arg::Flag(f) => out.push(f.clone()),
                Arg::FlagValue(f, v) => {
                    let v = self.expand(v, ctx)?;
                    out.push(format!("{f}={v}"));
                }
                Arg::EndOfFlags => out.push("--".to_string()),
                Arg::Value(v) => out.extend(self.expand_words(v, ctx)?),
            }
        }
        Ok(out)
    }

    fn call(&mut self, c: &Call, ctx: &Ctx) -> R<i32> {
        let Some(func) = self.script.functions.get(c.func.0) else {
            return unsupported("call of an unknown function");
        };
        let args = self.args(&c.args, ctx)?;
        let inner = self.redirect(&c.redirects, ctx)?;
        let saved = std::mem::replace(&mut self.shell.positional, args);
        self.shell.frames.push(Vec::new());
        let r = self.stmts(&func.body, &inner);
        if let Some(frame) = self.shell.frames.pop() {
            for (id, old) in frame.into_iter().rev() {
                match old {
                    Some(v) => self.shell.vars.insert(id, v),
                    None => self.shell.vars.remove(&id),
                };
            }
        }
        self.shell.positional = saved;
        let status = match r {
            Ok(()) => self.shell.status,
            Err(Stop::Return(n)) => n,
            Err(e) => return Err(e),
        };
        self.shell.status = status;
        Ok(status)
    }

    fn test(&mut self, t: &Test, ctx: &Ctx) -> R<i32> {
        match t.style {
            TestStyle::DoubleBracket => {
                let ok = self.test_expr(&t.expr, ctx)?;
                Ok(i32::from(!ok))
            }
            TestStyle::Bracket | TestStyle::Builtin => {
                // Shadowed by a fake: only the arguments count.
                let mut argv = vec![if t.style == TestStyle::Bracket {
                    "[".to_string()
                } else {
                    "test".to_string()
                }];
                self.test_words(&t.expr, ctx, &mut argv)?;
                if t.style == TestStyle::Bracket {
                    argv.push("]".to_string());
                }
                Ok(self.fake(argv, ctx))
            }
        }
    }

    fn test_words(&mut self, e: &TestExpr, ctx: &Ctx, out: &mut Vec<String>) -> R<()> {
        match e {
            TestExpr::Unary(op, v) => {
                out.push(op.as_str().to_string());
                out.push(self.expand(v, ctx)?);
            }
            TestExpr::Str(a, op, b) => {
                out.push(self.expand(a, ctx)?);
                out.push(op.as_str().to_string());
                out.push(self.expand(b, ctx)?);
            }
            TestExpr::Int(a, op, b) => {
                out.push(self.expand(a, ctx)?);
                out.push(op.as_str().to_string());
                out.push(self.expand(b, ctx)?);
            }
            TestExpr::Not(x) => {
                out.push("!".to_string());
                self.test_words(x, ctx, out)?;
            }
            TestExpr::Group(x) => {
                out.push("(".to_string());
                self.test_words(x, ctx, out)?;
                out.push(")".to_string());
            }
            TestExpr::And(..) | TestExpr::Or(..) => {
                return unsupported("&& or || inside [ ] or test");
            }
        }
        Ok(())
    }

    fn test_expr(&mut self, e: &TestExpr, ctx: &Ctx) -> R<bool> {
        Ok(match e {
            TestExpr::Unary(op, v) => {
                let s = self.expand(v, ctx)?;
                match op {
                    UnaryTest::Empty => s.is_empty(),
                    UnaryTest::NonEmpty => !s.is_empty(),
                    _ => {
                        let p = self.path(&s)?;
                        let Some(p) = p else {
                            return unsupported("file test on /dev/null");
                        };
                        let is_dir = self.dirs.contains(&p);
                        let file = self.files.get(&p);
                        match op {
                            UnaryTest::Exists | UnaryTest::Readable => is_dir || file.is_some(),
                            UnaryTest::File => file.is_some(),
                            UnaryTest::Dir => is_dir,
                            // A folder has a size above zero.
                            UnaryTest::NonEmptyFile => {
                                is_dir || file.is_some_and(|f| !f.is_empty())
                            }
                            UnaryTest::Symlink => false,
                            UnaryTest::Empty | UnaryTest::NonEmpty => false,
                        }
                    }
                }
            }
            TestExpr::Str(a, op, b) => {
                let a = self.expand(a, ctx)?;
                let b = self.expand(b, ctx)?;
                match op {
                    StrOp::Eq => a == b,
                    StrOp::Ne => a != b,
                }
            }
            TestExpr::Int(a, op, b) => {
                let a = int(&self.expand(a, ctx)?)?;
                let b = int(&self.expand(b, ctx)?)?;
                match op {
                    IntOp::Eq => a == b,
                    IntOp::Ne => a != b,
                    IntOp::Lt => a < b,
                    IntOp::Le => a <= b,
                    IntOp::Gt => a > b,
                    IntOp::Ge => a >= b,
                }
            }
            TestExpr::Not(x) => !self.test_expr(x, ctx)?,
            TestExpr::And(a, b) => self.test_expr(a, ctx)? && self.test_expr(b, ctx)?,
            TestExpr::Or(a, b) => self.test_expr(a, ctx)? || self.test_expr(b, ctx)?,
            TestExpr::Group(x) => self.test_expr(x, ctx)?,
        })
    }

    fn arith(&mut self, e: &ArithExpr) -> R<i64> {
        Ok(match e {
            ArithExpr::Num(n) => {
                if n.len() > 1 && n.starts_with('0') {
                    return unsupported("octal number");
                }
                int(n)?
            }
            ArithExpr::Var(id) => match self.shell.vars.get(id) {
                Some(v) if v.is_empty() => 0,
                Some(v) => int(v)?,
                None => return unsupported("unset variable in arithmetic"),
            },
            ArithExpr::Unary(op, x) => {
                let x = self.arith(x)?;
                match op {
                    ArithOp::Sub => x.wrapping_neg(),
                    ArithOp::Add => x,
                    _ => return unsupported("unary operator"),
                }
            }
            ArithExpr::Group(x) => self.arith(x)?,
            ArithExpr::Binary(a, op, b) => {
                let a = self.arith(a)?;
                let b = self.arith(b)?;
                match op {
                    ArithOp::Add => a.wrapping_add(b),
                    ArithOp::Sub => a.wrapping_sub(b),
                    ArithOp::Mul => a.wrapping_mul(b),
                    ArithOp::Div | ArithOp::Rem if b == 0 => {
                        return unsupported("division by zero")
                    }
                    ArithOp::Div => a.wrapping_div(b),
                    ArithOp::Rem => a.wrapping_rem(b),
                    ArithOp::Lt => i64::from(a < b),
                    ArithOp::Le => i64::from(a <= b),
                    ArithOp::Gt => i64::from(a > b),
                    ArithOp::Ge => i64::from(a >= b),
                    ArithOp::Eq => i64::from(a == b),
                    ArithOp::Ne => i64::from(a != b),
                }
            }
        })
    }

    // ---- words ----

    fn expand_words(&mut self, v: &Value, ctx: &Ctx) -> R<Vec<String>> {
        if let [Part::AllArgs] = v.parts.as_slice() {
            return Ok(self.shell.positional.clone());
        }
        Ok(vec![self.expand(v, ctx)?])
    }

    fn expand(&mut self, v: &Value, ctx: &Ctx) -> R<String> {
        Ok(self.expand_with_status(v, ctx)?.0)
    }

    /// The value, and the status of its last command substitution.
    fn expand_with_status(&mut self, v: &Value, ctx: &Ctx) -> R<(String, Option<i32>)> {
        let mut out = String::new();
        let mut status = None;
        for p in &v.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Var(id) => match self.shell.vars.get(id) {
                    Some(s) => out.push_str(s),
                    None => return unsupported("read of an unset variable"),
                },
                Part::Status => out.push_str(&self.shell.status.to_string()),
                Part::Positional(d) => {
                    match self.shell.positional.get(usize::from(*d).wrapping_sub(1)) {
                        Some(s) => out.push_str(s),
                        None => return unsupported("unset positional parameter"),
                    }
                }
                Part::Count => out.push_str(&self.shell.positional.len().to_string()),
                Part::AllArgs => return unsupported("\"$@\" inside a longer word"),
                Part::Arith(e) => {
                    let n = self.arith(e)?;
                    out.push_str(&n.to_string());
                }
                Part::Subst(s) => {
                    self.streams.push(Vec::new());
                    let idx = self.streams.len() - 1;
                    let sub = Ctx {
                        fd0: ctx.fd0,
                        fd1: Sink::Stream(idx),
                        fd2: ctx.fd2.clone(),
                        // Bash clears `set -e` in command substitutions.
                        ignore_e: true,
                    };
                    let saved = self.shell.clone();
                    let mut st = 0;
                    let mut r = Ok(());
                    for a in &s.body {
                        match self.and_or(a, &sub) {
                            Ok((x, _)) => st = x,
                            Err(e) => {
                                r = Err(e);
                                break;
                            }
                        }
                    }
                    self.shell = saved;
                    match r {
                        Ok(()) => {}
                        Err(Stop::Exit(n) | Stop::Return(n)) => st = n,
                        Err(e) => return Err(e),
                    }
                    let mut bytes = std::mem::take(&mut self.streams[idx]);
                    while bytes.last() == Some(&b'\n') {
                        bytes.pop();
                    }
                    match String::from_utf8(bytes) {
                        Ok(s) => out.push_str(&s),
                        Err(_) => return unsupported("non-UTF-8 substitution output"),
                    }
                    self.shell.status = st;
                    status = Some(st);
                }
            }
        }
        Ok((out, status))
    }

    // ---- redirections and paths ----

    /// The path a word names, resolved against the working directory;
    /// `None` for /dev/null. Paths outside the case folder are refused.
    fn path(&self, s: &str) -> R<Option<PathBuf>> {
        if s == "/dev/null" {
            return Ok(None);
        }
        if s.is_empty() {
            return unsupported("empty path");
        }
        let p = Path::new(s);
        if p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return unsupported(format!("path with . or ..: {s}"));
        }
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.work.join(p)
        };
        if !full.starts_with(self.case_dir) {
            return unsupported(format!("path outside the case folder: {s}"));
        }
        Ok(Some(full))
    }

    fn redirect(&mut self, list: &[Redirect], ctx: &Ctx) -> R<Ctx> {
        let mut c = ctx.clone();
        for r in list {
            match r {
                Redirect::ErrToOut => c.fd2 = c.fd1.clone(),
                Redirect::OutToErr => c.fd1 = c.fd2.clone(),
                Redirect::Data(DataId(id)) => {
                    let Some(d) = self.script.data.iter().find(|d| d.id.0 == *id) else {
                        return unsupported("unknown data section");
                    };
                    self.inputs.push((d.bytes.clone(), Some(*id)));
                    c.fd0 = self.inputs.len() - 1;
                }
                Redirect::File { op, target } => {
                    let t = self.expand(target, ctx)?;
                    let p = self.path(&t)?;
                    use pezate_l3_parse::FileRedir as F;
                    match op {
                        F::In => {
                            let bytes = match &p {
                                None => Vec::new(),
                                Some(p) => self.read_file(p)?,
                            };
                            self.inputs.push((bytes, None));
                            c.fd0 = self.inputs.len() - 1;
                        }
                        F::Out | F::Append | F::ErrOut | F::ErrAppend => {
                            let sink = match p {
                                None => Sink::Null,
                                Some(p) => {
                                    self.open_write(&p, matches!(op, F::Out | F::ErrOut))?;
                                    Sink::File(p)
                                }
                            };
                            if matches!(op, F::Out | F::Append) {
                                c.fd1 = sink;
                            } else {
                                c.fd2 = sink;
                            }
                        }
                    }
                }
            }
        }
        Ok(c)
    }

    fn read_file(&mut self, p: &Path) -> R<Vec<u8>> {
        if let Some(b) = self.files.get(p) {
            return Ok(b.clone());
        }
        if !self.collect {
            return unsupported("input file missing");
        }
        if self.dirs.contains(p) {
            return unsupported("input from a folder");
        }
        let text = input_file_text(self.case_dir, p);
        self.files.insert(p.to_path_buf(), text.clone());
        self.setup.files.insert(p.to_path_buf(), text.clone());
        if let Some(parent) = p.parent() {
            self.dirs.extend(with_parents(self.case_dir, parent));
        }
        Ok(text)
    }

    fn open_write(&mut self, p: &Path, truncate: bool) -> R<()> {
        if self.dirs.contains(p) {
            return unsupported("output to a folder");
        }
        let Some(parent) = p.parent() else {
            return unsupported("output to the root");
        };
        if !self.dirs.contains(parent) {
            if !self.collect {
                return unsupported("output folder missing");
            }
            self.setup.dirs.insert(parent.to_path_buf());
            self.dirs.extend(with_parents(self.case_dir, parent));
        }
        let f = self.files.entry(p.to_path_buf()).or_default();
        if truncate {
            f.clear();
        }
        Ok(())
    }

    fn write(&mut self, sink: &Sink, bytes: &[u8]) {
        match sink {
            Sink::Stream(i) => {
                if let Some(s) = self.streams.get_mut(*i) {
                    s.extend_from_slice(bytes);
                }
            }
            Sink::File(p) => self
                .files
                .entry(p.clone())
                .or_default()
                .extend_from_slice(bytes),
            Sink::Null => {}
        }
    }

    /// One call of a fake command.
    fn fake(&mut self, argv: Vec<String>, ctx: &Ctx) -> i32 {
        let name = argv.first().cloned().unwrap_or_default();
        let k = self.counters.entry(name.clone()).or_insert(0);
        let status = status_for(self.mode, &name, *k);
        *k += 1;
        let (stdin, origin) = match self.inputs.get_mut(ctx.fd0) {
            Some((b, o)) => (std::mem::take(b), *o),
            None => (Vec::new(), None),
        };
        if let Some(id) = origin {
            self.data_used.insert((id, name.clone()));
        }
        let env = ENV_NAMES
            .iter()
            .filter_map(|n| self.shell.env.get(*n).map(|v| (n.to_string(), v.clone())))
            .collect();
        self.records.push(Rec {
            argv: argv.into_iter().map(String::into_bytes).collect(),
            env,
            stdin,
            status,
        });
        let (out, err) = fake_output(&name);
        self.write(&ctx.fd1.clone(), &out);
        self.write(&ctx.fd2.clone(), &err);
        self.shell.status = status;
        status
    }
}

fn int(s: &str) -> R<i64> {
    match s.parse::<i64>() {
        Ok(n) => Ok(n),
        Err(_) => unsupported(format!("not an integer: {s}")),
    }
}

fn redirects_of(c: &Command) -> &[Redirect] {
    match c {
        Command::Simple(s) => &s.redirects,
        Command::Call(c) => &c.redirects,
        _ => &[],
    }
}

fn writes_stdout(c: &Command) -> bool {
    redirects_of(c).iter().any(|r| {
        matches!(
            r,
            Redirect::OutToErr
                | Redirect::File {
                    op: pezate_l3_parse::FileRedir::Out | pezate_l3_parse::FileRedir::Append,
                    ..
                }
        )
    })
}

fn reads_stdin(c: &Command) -> bool {
    redirects_of(c).iter().any(|r| {
        matches!(
            r,
            Redirect::Data(_)
                | Redirect::File {
                    op: pezate_l3_parse::FileRedir::In,
                    ..
                }
        )
    })
}

/// Whether any command of the script redirects to or from a file.
pub fn has_file_redirect(script: &Script) -> bool {
    fn stmts(list: &[Statement]) -> bool {
        list.iter().any(|s| match s {
            Statement::List(a) => and_or(a),
            Statement::If(i) => {
                i.arms.iter().any(|(c, b)| c.iter().any(and_or) || stmts(b))
                    || i.otherwise.as_deref().is_some_and(stmts)
            }
            Statement::Case(c) => value(&c.word) || c.arms.iter().any(|a| stmts(&a.body)),
            Statement::For(f) => f.items.iter().any(value) || stmts(&f.body),
            Statement::While(w) => w.cond.iter().any(and_or) || stmts(&w.body),
        })
    }
    fn and_or(a: &AndOr) -> bool {
        std::iter::once(&a.first)
            .chain(a.rest.iter().map(|(_, p)| p))
            .flat_map(|p| &p.commands)
            .any(|c| {
                redirects_of(c)
                    .iter()
                    .any(|r| matches!(r, Redirect::File { .. }))
                    || match c {
                        Command::Assign(l) | Command::Local(l) => l.iter().any(|a| value(&a.value)),
                        Command::Simple(s) => s.args.iter().any(arg),
                        Command::Call(c) => c.args.iter().any(arg),
                        _ => false,
                    }
            })
    }
    fn arg(a: &Arg) -> bool {
        matches!(a, Arg::Value(v) | Arg::FlagValue(_, v) if value(v))
    }
    fn value(v: &Value) -> bool {
        v.parts
            .iter()
            .any(|p| matches!(p, Part::Subst(s) if s.body.iter().any(and_or)))
    }
    script.functions.iter().any(|f| stmts(&f.body)) || stmts(&script.body)
}
