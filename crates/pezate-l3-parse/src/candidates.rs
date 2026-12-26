// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The strings a value known only at run time is known to take.
//!
//! The extraction lists a value as its literals only when it can hold
//! nothing else, and at most [`crate::MAX_RESOLVED`] of them. A value
//! outside that (a positional parameter of a function, a variable that is
//! also assigned something read at run time, a variable with more
//! strings than that) is listed as known only at run time. Some of what
//! it may hold is still written in the script: these are its
//! candidates, and every one of them is judged where the value is
//! written.
//!
//! The candidates of a variable are what its assignments (`for` words
//! and `export` included) give when every part of the assigned value is
//! a literal, a variable or a positional parameter with candidates of
//! its own; an assignment with a part read at run time (a command
//! substitution, arithmetic, `$?`, `$#`) gives none. The candidates of
//! the positional parameter `$N` of a function are the candidates of
//! the argument `N` of every call of it. `"$@"` is every argument of
//! every call; a call that passes `"$@"` on passes them at any position
//! from there. A missing argument gives no candidate: the canonical
//! script runs with `set -u`, so reading it ends the run.
//!
//! The sets are the least ones that satisfy this, with two bounds: at
//! most [`MAX_CANDIDATES`] strings and [`MAX_CANDIDATE_BYTES`] bytes in
//! all for one value. A value over a bound, and a value that depends on
//! itself (`p="$p/x"` from a literal start, which has no end), cannot be
//! listed, nor can anything built from one. When the sets of a script
//! together hold more than [`MAX_CANDIDATE_TOTAL_BYTES`], none of them
//! can be listed (many variables that each join long ones). No script reaches the bounds
//! by listing literals alone: it holds at most [`crate::MAX_VALUES`]
//! distinct values in [`crate::MAX_INPUT_BYTES`] bytes. Only products do
//! (`"$a/$b"` over two long lists).
//!
//! # What a value read at run time starts with
//!
//! A value with a part read at run time, or with a variable or a
//! positional parameter that may hold such a value, is open: it may
//! hold strings that are not among its candidates. Of those strings the
//! script still fixes how they start: everything written before the
//! first part read at run time. `"/etc/app/$(cmd)"` starts with
//! `/etc/app/`, and so does `"$d/$n"` when `d` only ever holds
//! `/etc/app` and `n` is read at run time. These are the heads of the
//! value ([`Candidates::heads`]), and where the value is written each
//! of them is judged too. The empty head says that nothing is known.
//! Every head is kept, also one that starts with another: a shorter
//! head is not judged more strictly than a longer one (`/etc/` and the
//! empty head pass where `/etc/sudoers.d/` is refused), so it does not
//! stand for it.
//!
//! The heads are the least sets that satisfy this, with the same two
//! bounds for one value, and with [`MAX_HEAD_WORK_BYTES`] for all the
//! strings built while looking for them: a variable that puts text
//! before its own open value (`p="x$p"`) has no last head. Over a
//! bound the heads cannot be listed.
//!
//! That positional parameters are set from the arguments of the call
//! and restored after it, and what `"$@"` expands to, is taken from the
//! bash manual page (FUNCTIONS, Special Parameters) and POSIX (Shell
//! Command Language, 2.9.5 Function Definition Command, 2.5.2 Special
//! Parameters).

use std::collections::BTreeSet;

use crate::ast::{AndOr, Arg, Call, Command, FuncId, Part, Script, Statement, Value};

/// The most candidates one value may have before it cannot be listed.
pub(crate) const MAX_CANDIDATES: usize = 4096;
/// The most bytes the candidates of one value may have in all.
pub(crate) const MAX_CANDIDATE_BYTES: usize = 64 * 1024;

/// The most bytes the candidates of all the variables and positional
/// parameters of one script may have together. Over it none of them can
/// be listed.
pub(crate) const MAX_CANDIDATE_TOTAL_BYTES: usize = 16 * MAX_CANDIDATE_BYTES;
/// The most bytes of strings built while looking for the heads of the
/// open values of one script, before none of them can be listed.
pub(crate) const MAX_HEAD_WORK_BYTES: usize = 64 * MAX_CANDIDATE_BYTES;

/// The nodes of one function: every argument, then `$1` to `$9`.
const SLOTS: usize = 10;

/// The candidates of a value: `None` when they cannot be listed.
pub(crate) type Listed = Option<BTreeSet<String>>;

/// Something that gives a node candidates.
enum Source<'s> {
    /// A literal.
    Lit(&'s str),
    /// A value, read in the function it stands in (or outside any).
    Value(&'s Value, Option<FuncId>),
    /// `--name=value` passed to a function: one word.
    Option(&'s str, &'s Value, Option<FuncId>),
}

/// What a value needs before its candidates are known.
enum Needs {
    /// These nodes (none: it is a literal).
    Nodes(Vec<usize>),
    /// A part read at run time: no candidates.
    Unknown,
    /// A form whose strings cannot be listed (`"$@"` inside a word).
    Unlistable,
}

/// The candidates of every variable and every positional parameter of a
/// script.
pub(crate) struct Candidates {
    vars: usize,
    funcs: usize,
    /// By node: the variables, then [`SLOTS`] nodes for each function.
    sets: Vec<Listed>,
    /// By node: whether it may hold a string read at run time.
    open: Vec<bool>,
    /// By node: what such strings start with (see the module
    /// documentation); `None` when that cannot be listed.
    heads: Vec<Listed>,
}

/// Every string of `a` followed by every string of `b`, within the
/// bounds for one value. The bytes built are added to `work`.
fn cross(a: &BTreeSet<String>, b: &BTreeSet<String>, work: &mut usize) -> Listed {
    if a.len().saturating_mul(b.len()) > MAX_CANDIDATES {
        *work = work.saturating_add(MAX_CANDIDATE_BYTES);
        return None;
    }
    let mut next = BTreeSet::new();
    let mut bytes = 0usize;
    for x in a {
        for y in b {
            bytes = bytes.saturating_add(x.len() + y.len());
            if bytes > MAX_CANDIDATE_BYTES {
                *work = work.saturating_add(bytes);
                return None;
            }
            next.insert(format!("{x}{y}"));
        }
    }
    *work = work.saturating_add(bytes).saturating_add(1);
    Some(next)
}

/// The heads, all of them, or `None` when they are over a bound. No
/// head is dropped for another one that it starts with: each is judged
/// on its own, and the shorter one may pass where the longer one does
/// not.
fn bounded_heads(heads: BTreeSet<String>) -> Listed {
    let bytes = heads
        .iter()
        .fold(0usize, |sum, h| sum.saturating_add(h.len()));
    (heads.len() <= MAX_CANDIDATES && bytes <= MAX_CANDIDATE_BYTES).then_some(heads)
}

struct Builder<'s> {
    vars: usize,
    funcs: usize,
    sources: Vec<(usize, Source<'s>)>,
}

impl<'s> Builder<'s> {
    fn stmts(&mut self, stmts: &'s [Statement], ctx: Option<FuncId>) {
        for s in stmts {
            match s {
                Statement::List(a) => self.and_or(a, ctx),
                Statement::If(i) => {
                    for (cond, body) in &i.arms {
                        for a in cond {
                            self.and_or(a, ctx);
                        }
                        self.stmts(body, ctx);
                    }
                    if let Some(body) = &i.otherwise {
                        self.stmts(body, ctx);
                    }
                }
                Statement::Case(c) => {
                    for arm in &c.arms {
                        self.stmts(&arm.body, ctx);
                    }
                }
                Statement::For(f) => {
                    for v in &f.items {
                        self.sources.push((f.var.0, Source::Value(v, ctx)));
                    }
                    self.stmts(&f.body, ctx);
                }
                Statement::While(w) => {
                    for a in &w.cond {
                        self.and_or(a, ctx);
                    }
                    self.stmts(&w.body, ctx);
                }
            }
        }
    }

    fn and_or(&mut self, a: &'s AndOr, ctx: Option<FuncId>) {
        for p in std::iter::once(&a.first).chain(a.rest.iter().map(|(_, p)| p)) {
            for c in &p.commands {
                match c {
                    Command::Assign(list) | Command::Local(list) => {
                        for asg in list {
                            self.sources
                                .push((asg.var.0, Source::Value(&asg.value, ctx)));
                            for part in &asg.value.parts {
                                if let Part::Subst(s) = part {
                                    for inner in &s.body {
                                        self.and_or(inner, ctx);
                                    }
                                }
                            }
                        }
                    }
                    Command::Export(list) => {
                        for e in list {
                            self.sources.push((e.var.0, Source::Lit(&e.value)));
                        }
                    }
                    Command::Call(call) => self.call(call, ctx),
                    Command::Simple(_) | Command::Test(_) | Command::Arith(_) => {}
                }
            }
        }
    }

    /// The arguments of one call, given to the nodes of the function
    /// called.
    fn call(&mut self, call: &'s Call, ctx: Option<FuncId>) {
        if call.func.0 >= self.funcs {
            return;
        }
        let base = self.vars + call.func.0 * SLOTS;
        // Set once `"$@"` is passed on: from there the position of an
        // argument is not known.
        let mut spread_from: Option<usize> = None;
        for (k, arg) in call.args.iter().enumerate() {
            if let Arg::Value(v) = arg {
                if v.parts == [Part::AllArgs] && spread_from.is_none() {
                    spread_from = Some(k);
                }
            }
            let slots = match spread_from {
                None => k + 1..(k + 2).min(SLOTS),
                Some(from) => from + 1..SLOTS,
            };
            for slot in std::iter::once(0).chain(slots) {
                let source = match arg {
                    Arg::Flag(f) => Source::Lit(f),
                    Arg::FlagValue(f, v) => Source::Option(f, v, ctx),
                    Arg::EndOfFlags => Source::Lit("--"),
                    Arg::Value(v) => Source::Value(v, ctx),
                };
                self.sources.push((base + slot, source));
            }
        }
    }
}

impl Candidates {
    pub(crate) fn new(script: &Script) -> Candidates {
        let mut b = Builder {
            vars: script.vars.len(),
            funcs: script.functions.len(),
            sources: Vec::new(),
        };
        for (i, f) in script.functions.iter().enumerate() {
            b.stmts(&f.body, Some(FuncId(i)));
        }
        b.stmts(&script.body, None);
        let nodes = b.vars + b.funcs * SLOTS;
        let mut c = Candidates {
            vars: b.vars,
            funcs: b.funcs,
            sets: vec![None; nodes],
            open: vec![false; nodes],
            heads: vec![Some(BTreeSet::new()); nodes],
        };
        let sources: Vec<(usize, Source<'_>)> =
            b.sources.into_iter().filter(|(n, _)| *n < nodes).collect();

        // What every source needs. A source with a part read at run
        // time gives nothing and is dropped; one that cannot be listed
        // makes its node unlistable.
        let mut unlistable = vec![false; nodes];
        let mut needs: Vec<Option<Vec<usize>>> = Vec::with_capacity(sources.len());
        for (node, source) in &sources {
            let n = match source {
                Source::Lit(_) => Needs::Nodes(Vec::new()),
                Source::Value(v, ctx) | Source::Option(_, v, ctx) => c.needs(v, *ctx),
            };
            needs.push(match n {
                Needs::Nodes(mut list) => {
                    list.sort_unstable();
                    list.dedup();
                    Some(list)
                }
                Needs::Unknown => None,
                Needs::Unlistable => {
                    if let Some(u) = unlistable.get_mut(*node) {
                        *u = true;
                    }
                    None
                }
            });
        }
        let mut users: Vec<Vec<usize>> = vec![Vec::new(); nodes];
        for (s, list) in needs.iter().enumerate() {
            for n in list.iter().flatten() {
                if let Some(u) = users.get_mut(*n) {
                    u.push(s);
                }
            }
        }

        // Which nodes have a candidate at all: the least set such that
        // a node has one when a source of it needs only nodes that
        // have one. A source that needs a node without candidates gives
        // nothing (`p="$(cmd)"` then `p="$p/x"`), and is not live.
        let mut missing: Vec<usize> = needs
            .iter()
            .map(|n| n.as_ref().map_or(usize::MAX, Vec::len))
            .collect();
        let mut has = unlistable.clone();
        let mut queue: Vec<usize> = (0..nodes)
            .filter(|n| has.get(*n).copied().unwrap_or(false))
            .collect();
        for (s, (node, _)) in sources.iter().enumerate() {
            if missing.get(s) == Some(&0) && has.get(*node) == Some(&false) {
                if let Some(h) = has.get_mut(*node) {
                    *h = true;
                }
                queue.push(*node);
            }
        }
        while let Some(n) = queue.pop() {
            for s in users.get(n).into_iter().flatten() {
                let Some(m) = missing.get_mut(*s) else {
                    continue;
                };
                *m = m.saturating_sub(1);
                if *m > 0 {
                    continue;
                }
                let Some((node, _)) = sources.get(*s) else {
                    continue;
                };
                if has.get(*node) == Some(&false) {
                    if let Some(h) = has.get_mut(*node) {
                        *h = true;
                    }
                    queue.push(*node);
                }
            }
        }
        let live: Vec<bool> = missing.iter().map(|m| *m == 0).collect();

        // The sets, each node after the nodes its live sources need. A
        // node never reached depends on itself (or on such a node) and
        // stays unlistable.
        let mut by_node: Vec<Vec<usize>> = vec![Vec::new(); nodes];
        let mut waits = vec![0usize; nodes];
        for (s, (node, _)) in sources.iter().enumerate() {
            if live.get(s) != Some(&true) {
                continue;
            }
            if let Some(list) = by_node.get_mut(*node) {
                list.push(s);
            }
            if let (Some(w), Some(Some(list))) = (waits.get_mut(*node), needs.get(s)) {
                *w += list.len();
            }
        }
        let mut queue: Vec<usize> = (0..nodes).filter(|n| waits.get(*n) == Some(&0)).collect();
        // The bytes held by all the sets. A set is final once it is
        // made, so whether the sum passes the bound does not depend on
        // the order.
        let mut held = 0usize;
        while let Some(n) = queue.pop() {
            let set = if unlistable.get(n) == Some(&true) {
                None
            } else {
                c.union(
                    by_node
                        .get(n)
                        .into_iter()
                        .flatten()
                        .filter_map(|s| sources.get(*s)),
                )
            };
            held = held.saturating_add(set.as_ref().map_or(0, |s| s.iter().map(String::len).sum()));
            if held > MAX_CANDIDATE_TOTAL_BYTES {
                c.sets = vec![None; nodes];
                break;
            }
            if let Some(slot) = c.sets.get_mut(n) {
                *slot = set;
            }
            for s in users.get(n).into_iter().flatten() {
                if live.get(*s) != Some(&true) {
                    continue;
                }
                let Some((node, _)) = sources.get(*s) else {
                    continue;
                };
                if let Some(w) = waits.get_mut(*node) {
                    // Each need of a live source is counted once in
                    // `waits` and met once here.
                    let before = *w;
                    *w = before.saturating_sub(1);
                    if before == 1 {
                        queue.push(*node);
                    }
                }
            }
        }
        c.find_heads(&sources);
        c
    }

    /// Fills in which nodes are open and what their open strings start
    /// with (see the module documentation).
    fn find_heads(&mut self, sources: &[(usize, Source<'_>)]) {
        let nodes = self.sets.len();
        // Which sources read something at run time themselves, and
        // which nodes every source reads.
        let mut direct = vec![false; sources.len()];
        let mut reads: Vec<Vec<usize>> = vec![Vec::new(); sources.len()];
        for (s, (_, source)) in sources.iter().enumerate() {
            let (Source::Value(v, ctx) | Source::Option(_, v, ctx)) = source else {
                continue;
            };
            for part in &v.parts {
                if matches!(part, Part::Lit(_)) {
                    continue;
                }
                match self.part_node(part, *ctx) {
                    Some(n) => {
                        if let Some(r) = reads.get_mut(s) {
                            r.push(n);
                        }
                    }
                    None => {
                        if let Some(d) = direct.get_mut(s) {
                            *d = true;
                        }
                    }
                }
            }
        }
        // A node is open when a source of it reads something at run
        // time or reads an open node: the least such set.
        let mut readers: Vec<Vec<usize>> = vec![Vec::new(); nodes];
        for (s, list) in reads.iter().enumerate() {
            for n in list {
                if let Some(r) = readers.get_mut(*n) {
                    r.push(s);
                }
            }
        }
        let mut open_source = direct;
        let mut queue: Vec<usize> = Vec::new();
        for (s, (node, _)) in sources.iter().enumerate() {
            if open_source.get(s) == Some(&true) && self.open.get(*node) == Some(&false) {
                if let Some(o) = self.open.get_mut(*node) {
                    *o = true;
                }
                queue.push(*node);
            }
        }
        while let Some(n) = queue.pop() {
            for s in readers.get(n).into_iter().flatten() {
                if let Some(o) = open_source.get_mut(*s) {
                    *o = true;
                }
                let Some((node, _)) = sources.get(*s) else {
                    continue;
                };
                if self.open.get(*node) == Some(&false) {
                    if let Some(o) = self.open.get_mut(*node) {
                        *o = true;
                    }
                    queue.push(*node);
                }
            }
        }
        // The heads: rounds over the open sources until nothing grows.
        // A set only grows (or becomes unlistable, and stays so), and
        // the work is bounded, so this ends.
        let mut work = 0usize;
        loop {
            let mut changed = false;
            for (s, (node, source)) in sources.iter().enumerate() {
                if open_source.get(s) != Some(&true) {
                    continue;
                }
                let Some(Some(current)) = self.heads.get(*node) else {
                    continue;
                };
                let got = match source {
                    Source::Lit(_) => continue,
                    Source::Value(v, ctx) => self.value_heads("", v, *ctx, &mut work),
                    Source::Option(f, v, ctx) => {
                        self.value_heads(&format!("{f}="), v, *ctx, &mut work)
                    }
                };
                let new = got.and_then(|g| {
                    let mut all = current.clone();
                    all.extend(g);
                    bounded_heads(all)
                });
                if new.as_ref() != Some(current) {
                    if let Some(slot) = self.heads.get_mut(*node) {
                        *slot = new;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
            if work > MAX_HEAD_WORK_BYTES {
                for (n, open) in self.open.iter().enumerate() {
                    if let (true, Some(slot)) = (*open, self.heads.get_mut(n)) {
                        *slot = None;
                    }
                }
                break;
            }
        }
    }

    /// What the strings of a value that are read at run time start
    /// with, each after `prefix`: the text before the first part read
    /// at run time, for every choice of the parts before it. Empty when
    /// the value holds only its candidates; `None` when they cannot be
    /// listed.
    fn value_heads(
        &self,
        prefix: &str,
        v: &Value,
        ctx: Option<FuncId>,
        work: &mut usize,
    ) -> Listed {
        if v.parts.len() > 1 && v.parts.contains(&Part::AllArgs) {
            return None;
        }
        // The strings the parts read so far may give, none of them read
        // at run time.
        let mut closed: BTreeSet<String> = BTreeSet::from([prefix.to_string()]);
        let mut heads: BTreeSet<String> = BTreeSet::new();
        for part in &v.parts {
            if closed.is_empty() {
                break;
            }
            let one;
            let (choices, node) = match part {
                Part::Lit(s) => {
                    one = BTreeSet::from([s.clone()]);
                    (&one, None)
                }
                other => match self.part_node(other, ctx) {
                    Some(n) => (self.sets.get(n)?.as_ref()?, Some(n)),
                    None => {
                        // Read at run time: what follows is not known.
                        heads.extend(std::mem::take(&mut closed));
                        break;
                    }
                },
            };
            if let Some(n) = node.filter(|n| self.open.get(*n) == Some(&true)) {
                let of_node = self.heads.get(n)?.as_ref()?;
                heads.extend(cross(&closed, of_node, work)?);
            }
            closed = cross(&closed, choices, work)?;
        }
        bounded_heads(heads)
    }

    /// For a value that stands in the function `ctx` (or outside any):
    /// `None` when it holds only its candidates ([`Self::of`]);
    /// otherwise what the strings it may read at run time start with
    /// (the empty string: nothing is known), or `Some(None)` when that
    /// cannot be listed.
    pub(crate) fn heads(&self, v: &Value, ctx: Option<FuncId>) -> Option<Listed> {
        let open = v.parts.iter().any(|part| match part {
            Part::Lit(_) => false,
            other => self
                .part_node(other, ctx)
                .is_none_or(|n| self.open.get(n) != Some(&false)),
        });
        open.then(|| self.value_heads("", v, ctx, &mut 0))
    }

    /// The candidates of a value that stands in the function `ctx` (or
    /// outside any): empty when it has a part read at run time, `None`
    /// when they cannot be listed.
    pub(crate) fn of(&self, v: &Value, ctx: Option<FuncId>) -> Listed {
        match self.needs(v, ctx) {
            Needs::Nodes(_) => self.product("", v, ctx),
            Needs::Unknown => Some(BTreeSet::new()),
            Needs::Unlistable => None,
        }
    }

    /// The node of `$n` (`0`: of every argument) of a function.
    fn param(&self, ctx: Option<FuncId>, n: usize) -> Option<usize> {
        let f = ctx?.0;
        (f < self.funcs && n < SLOTS).then_some(self.vars + f * SLOTS + n)
    }

    fn part_node(&self, part: &Part, ctx: Option<FuncId>) -> Option<usize> {
        match part {
            Part::Var(id) => (id.0 < self.vars).then_some(id.0),
            Part::Positional(n) => self.param(ctx, usize::from(*n)).filter(|_| *n > 0),
            Part::AllArgs => self.param(ctx, 0),
            Part::Lit(_) | Part::Status | Part::Count | Part::Subst(_) | Part::Arith(_) => None,
        }
    }

    fn needs(&self, v: &Value, ctx: Option<FuncId>) -> Needs {
        if v.parts.len() > 1 && v.parts.contains(&Part::AllArgs) {
            return Needs::Unlistable;
        }
        let mut nodes = Vec::new();
        for part in &v.parts {
            if matches!(part, Part::Lit(_)) {
                continue;
            }
            match self.part_node(part, ctx) {
                Some(n) => nodes.push(n),
                None => return Needs::Unknown,
            }
        }
        Needs::Nodes(nodes)
    }

    /// Every string `prefix` followed by one choice for each part.
    fn product(&self, prefix: &str, v: &Value, ctx: Option<FuncId>) -> Listed {
        let mut acc: BTreeSet<String> = BTreeSet::from([prefix.to_string()]);
        for part in &v.parts {
            let one;
            let choices: &BTreeSet<String> = match part {
                Part::Lit(s) => {
                    one = BTreeSet::from([s.clone()]);
                    &one
                }
                other => {
                    let node = self.part_node(other, ctx)?;
                    self.sets.get(node)?.as_ref()?
                }
            };
            if acc.len().saturating_mul(choices.len()) > MAX_CANDIDATES {
                return None;
            }
            let mut next = BTreeSet::new();
            let mut bytes = 0usize;
            for a in &acc {
                for c in choices {
                    bytes = bytes.saturating_add(a.len() + c.len());
                    if bytes > MAX_CANDIDATE_BYTES {
                        return None;
                    }
                    next.insert(format!("{a}{c}"));
                }
            }
            acc = next;
        }
        Some(acc)
    }

    /// The candidates the sources give together.
    fn union<'s, 'v: 's>(&self, sources: impl Iterator<Item = &'s (usize, Source<'v>)>) -> Listed {
        let mut all: BTreeSet<String> = BTreeSet::new();
        let mut bytes = 0usize;
        for (_, source) in sources {
            let set = match source {
                Source::Lit(s) => BTreeSet::from([(*s).to_string()]),
                Source::Value(v, ctx) => self.product("", v, *ctx)?,
                Source::Option(f, v, ctx) => self.product(&format!("{f}="), v, *ctx)?,
            };
            for s in set {
                let len = s.len();
                if all.insert(s) {
                    bytes = bytes.saturating_add(len);
                    if all.len() > MAX_CANDIDATES || bytes > MAX_CANDIDATE_BYTES {
                        return None;
                    }
                }
            }
        }
        Some(all)
    }
}
