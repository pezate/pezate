// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Generative and mutation tests, without dependencies.
//!
//! A small deterministic generator (splitmix64) makes inputs of several
//! kinds: random bytes, random ASCII, soups of shell tokens, mutations of
//! the accepted and refused corpus files (byte flips, inserted and deleted
//! tokens, duplicated and deleted lines, truncation), scripts built from a
//! small grammar over lines the parser accepts on their own, and deep
//! nesting up to and past [`MAX_DEPTH`]. For each input the properties are:
//!
//! 1. **No panic, bounded time.** [`parse`] returns, without a panic,
//!    within [`TIME_LIMIT`].
//! 2. **Round trip.** If the input is accepted, the canonical output is
//!    accepted by [`parse_canon`], writes back to the same bytes (a fixed
//!    point), parses to the renumbered tree, and has the same effects.
//! 3. **The strict reader refuses changed canon.** A canonical text or its
//!    data sections, changed by one byte or one token, is either refused
//!    by [`parse_canon`] or accepted only if the writer gives back exactly
//!    the changed text and sections.
//! 4. **Decisions are stable.** Blanks at the end of a line are not part of
//!    any token (outside here-document bodies, which are left alone, and
//!    the `#!/bin/bash` line, which must match exactly): adding them keeps
//!    the decision, the reason code and the canonical output.
//! 5. **Monotone safety.** An accepted script, with a refused construct
//!    added before or after it (`eval`, a backquote, `| sh`, `&`, `source`,
//!    a subshell around it), is refused.
//!
//! The run is deterministic. `L3_PARSE_FUZZ_SEED` sets the seed (decimal or
//! `0x` hex) and `L3_PARSE_FUZZ_ITERS` the number of inputs. On a failure
//! the test shrinks the input (dropping lines, then words, then bytes, while
//! the failure holds) and prints the seed, the case number and the smallest
//! input it found.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::hash::{Hash, Hasher};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::{Duration, Instant};

use pezate_l3_parse::{
    effects, lex, parse, parse_canon, write_canon, Canon, DataSection, MAX_DEPTH, MAX_INPUT_BYTES,
    MAX_LINE_BYTES,
};

/// The default seed: fixed, so that a plain `cargo test` is repeatable.
const DEFAULT_SEED: u64 = 0x1_3a7e_5eed;
/// The default number of generated inputs.
const DEFAULT_ITERS: u64 = 1500;
/// The longest one parse may take (debug build, a loaded machine). The
/// input is capped at [`MAX_INPUT_BYTES`], so anything near this is a
/// blow-up, not a slow machine.
const TIME_LIMIT: Duration = Duration::from_secs(5);

// ---- the generator ----

/// splitmix64 (Steele, Lea, Flood 2014): small, fast, good enough here.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (`n > 0`).
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// True with probability `1 / n`.
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }

    fn pick_ref<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

fn env_u64(name: &str) -> Option<u64> {
    let s = std::env::var(name).ok()?;
    let s = s.trim();
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Shell tokens to insert and delete.
const TOKENS: &[&str] = &[
    "$",
    "(",
    ")",
    "{",
    "}",
    ";",
    "|",
    "&",
    "<",
    ">",
    "\"",
    "'",
    "\\",
    "#",
    "\n",
    "\t",
    "--",
    "-",
    " ",
    "$(",
    "$((",
    "))",
    "((",
    "${",
    "`",
    "<<",
    "<<'EOF'",
    "EOF\n",
    "&&",
    "||",
    ";;",
    "=",
    "[[",
    "]]",
    "[",
    "]",
    "!",
    "*",
    "?",
    "~",
    "$@",
    "$#",
    "$?",
    "$1",
    "2>",
    ">>",
    "<(",
    "eval",
    "if",
    "then",
    "fi",
    "do",
    "done",
    "case",
    "esac",
    "in",
    "for",
    "while",
    "function",
    "local",
    "return",
    "export",
    "readonly",
    "sh",
    "/dev/null",
    "${PEZATE_DATA}",
    "$'",
    ":",
    ",",
    "+",
    "=~",
    "-eq",
];

/// Pieces of the canonical form, for changing it (property 3).
const CANON_TOKENS: &[&str] = &[
    "\"${v1}\"",
    "${v2}",
    "v1",
    "v9",
    "readonly v1='x'\n",
    "  ",
    " ",
    "\n",
    "; ",
    " -- ",
    " < \"${PEZATE_DATA}/d1\"",
    " < \"${PEZATE_DATA}/d2\"",
    "f1",
    "local ",
    "'\"'\"'",
];

/// Literal words for the grammar.
const WORDS: &[&str] = &[
    "/opt/app",
    "/etc/app/app.conf",
    "/tmp/app.old",
    "/var/backups/app",
    "nginx",
    "x",
    "'a b'",
    "\"a b\"",
    "'it'\"'\"'s'",
    "\"$dir\"",
    "\"${dir}/sub\"",
    "''",
    "\"\"",
    "'$x'",
    "\"\\$x\"",
    "'#'",
    "-",
    "--",
    "007",
    "a=b",
];

/// Refused constructs for property 5: (before, after) the script.
const WRAPPERS: &[(&str, &str)] = &[
    ("eval true\n", ""),
    ("", "eval true\n"),
    ("", "x=`true`\n"),
    ("x=`true`\n", ""),
    ("", "true | sh\n"),
    ("", "cat -- /etc/app/app.conf | sh\n"),
    ("", "true &\n"),
    ("", "source /etc/app/env\n"),
    ("", ". /etc/app/env\n"),
    ("(\n", ")\n"),
    ("", "exec true\n"),
    ("", "bash -c true\n"),
];

struct Corpus {
    /// Accepted and refused corpus inputs.
    files: Vec<Vec<u8>>,
    /// The accepted ones.
    accepted: Vec<Vec<u8>>,
    /// Lines of the accepted corpus that the parser accepts on their own.
    atoms: Vec<String>,
    /// The simple commands among them.
    conds: Vec<String>,
}

fn load_corpus() -> Corpus {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut files = Vec::new();
    let mut accepted = Vec::new();
    for dir in ["accepted", "refused"] {
        let mut paths: Vec<_> = fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "sh"))
            .collect();
        paths.sort();
        for p in paths {
            let bytes = fs::read(&p).unwrap();
            if dir == "accepted" {
                accepted.push(bytes.clone());
            }
            files.push(bytes);
        }
    }
    let mut atoms: Vec<String> = Vec::new();
    for f in &accepted {
        for line in String::from_utf8_lossy(f).lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || atoms.iter().any(|a| a == line) {
                continue;
            }
            if parse(line.as_bytes()).is_ok() {
                atoms.push(line.to_string());
            }
        }
    }
    assert!(atoms.len() >= 20, "too few atoms: {}", atoms.len());
    // Simple commands: no compound, no assignment, no `set`, no `export`,
    // no function call, accepted inside a command substitution.
    let conds: Vec<String> = atoms
        .iter()
        .filter(|a| {
            let first = a.split(' ').next().unwrap_or("");
            !first.contains('=')
                && !first.contains('(')
                && ![
                    "if", "for", "while", "until", "case", "set", "export", "local", "return",
                    "exit", "fi", "done", "esac", "}", "{",
                ]
                .contains(&first)
                && parse(format!("x=\"$({a})\"").as_bytes()).is_ok()
        })
        .cloned()
        .collect();
    assert!(
        conds.len() >= 10,
        "too few simple commands: {}",
        conds.len()
    );
    Corpus {
        files,
        accepted,
        atoms,
        conds,
    }
}

fn random_bytes(rng: &mut Rng) -> Vec<u8> {
    let n = rng.below(256);
    (0..n).map(|_| rng.next() as u8).collect()
}

fn random_ascii(rng: &mut Rng) -> Vec<u8> {
    let n = rng.below(300);
    (0..n)
        .map(|_| match rng.below(20) {
            0 => b'\n',
            1 => b'\t',
            2 => b' ',
            _ => 0x20 + rng.below(0x5f) as u8,
        })
        .collect()
}

fn token_soup(rng: &mut Rng, c: &Corpus) -> Vec<u8> {
    let mut s = String::new();
    for _ in 0..rng.below(40) {
        match rng.below(4) {
            0 => s.push_str(rng.pick(TOKENS)),
            1 => s.push_str(rng.pick(WORDS)),
            2 => s.push_str(rng.pick_ref(&c.atoms).as_str()),
            _ => s.push(' '),
        }
    }
    s.into_bytes()
}

/// The line spans of a text: (start, end including the newline).
fn line_spans(s: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, b) in s.iter().enumerate() {
        if *b == b'\n' {
            out.push((start, i + 1));
            start = i + 1;
        }
    }
    if start < s.len() {
        out.push((start, s.len()));
    }
    out
}

/// One random change: a byte, a token, a line, or a cut.
fn mutate(rng: &mut Rng, s: &mut Vec<u8>) {
    match rng.below(9) {
        0 if !s.is_empty() => {
            let i = rng.below(s.len());
            s[i] ^= 1 << rng.below(8);
        }
        1 if !s.is_empty() => {
            let i = rng.below(s.len());
            s[i] = 0x20 + rng.below(0x5f) as u8;
        }
        2 => {
            let i = rng.below(s.len() + 1);
            let t = rng.pick(TOKENS).as_bytes();
            s.splice(i..i, t.iter().copied());
        }
        3 => {
            // Delete one occurrence of a token.
            let t = rng.pick(TOKENS).as_bytes();
            let hits: Vec<usize> = (0..s.len()).filter(|&i| s[i..].starts_with(t)).collect();
            if !hits.is_empty() {
                let i = rng.pick(&hits);
                s.drain(i..i + t.len());
            }
        }
        4 => {
            let lines = line_spans(s);
            if !lines.is_empty() {
                let (a, b) = rng.pick(&lines);
                let line = s[a..b].to_vec();
                let (at, _) = rng.pick(&lines);
                s.splice(at..at, line);
            }
        }
        5 => {
            let lines = line_spans(s);
            if !lines.is_empty() {
                let (a, b) = rng.pick(&lines);
                s.drain(a..b);
            }
        }
        6 => {
            let n = rng.below(s.len() + 1);
            s.truncate(n);
        }
        7 if !s.is_empty() => {
            let i = rng.below(s.len());
            s.remove(i);
        }
        _ => {
            // Swap two lines.
            let lines = line_spans(s);
            if lines.len() >= 2 {
                let x = rng.below(lines.len());
                let y = rng.below(lines.len());
                let mut parts: Vec<Vec<u8>> =
                    lines.iter().map(|(a, b)| s[*a..*b].to_vec()).collect();
                parts.swap(x, y);
                *s = parts.concat();
            }
        }
    }
}

/// Where the grammar is writing.
#[derive(Clone, Copy)]
struct Ctx {
    /// Nesting left to use.
    depth: usize,
    indent: usize,
    /// Inside a function body: positional parameters are allowed and
    /// assignments are `local`.
    in_func: bool,
}

impl Ctx {
    fn inner(self, extra: usize) -> Ctx {
        Ctx {
            depth: self.depth - 1,
            indent: self.indent + extra,
            ..self
        }
    }
}

/// The variables the grammar assigns at the top of every script.
const PRELUDE: &str = "dir=/opt/app\nx=a\nsrc=/etc/app/app.conf\nname=nginx\nn=0\n";

/// A word: a literal, or a variable of [`PRELUDE`], or (in a function) a
/// positional parameter.
fn gen_word(rng: &mut Rng, ctx: Ctx) -> &'static str {
    if ctx.in_func && rng.one_in(3) {
        rng.pick(&["\"$1\"", "\"$#\"", "\"${1}x\"", "\"$?\""])
    } else {
        rng.pick(WORDS)
    }
}

/// A script from a small grammar over the accepted corpus lines.
fn gen_script(rng: &mut Rng, c: &Corpus, ctx: Ctx, out: &mut String) {
    // Few statements when deep, so that nesting past the limit stays
    // under the size cap.
    let n = if ctx.depth > 3 { 1 } else { 1 + rng.below(4) };
    for _ in 0..n {
        gen_stmt(rng, c, ctx, out);
    }
}

fn gen_stmt(rng: &mut Rng, c: &Corpus, ctx: Ctx, out: &mut String) {
    let pad = " ".repeat(ctx.indent);
    let choice = if ctx.depth == 0 {
        rng.below(5)
    } else if ctx.depth > 3 {
        rng.pick(&[5, 7, 8])
    } else {
        rng.below(13)
    };
    let local = if ctx.in_func { "local " } else { "" };
    match choice {
        // A function may assign only its locals: no corpus lines there.
        0 | 1 if ctx.in_func => {
            let _ = writeln!(out, "{pad}{}", rng.pick_ref(&c.conds));
        }
        0 | 1 => {
            let _ = writeln!(out, "{pad}{}", rng.pick_ref(&c.atoms));
        }
        2 => {
            let name = rng.pick(&["dir", "x", "src", "name"]);
            let _ = writeln!(out, "{pad}{local}{name}={}", gen_word(rng, ctx));
        }
        3 => {
            let _ = writeln!(
                out,
                "{pad}{} {} {}",
                rng.pick_ref(&c.conds),
                rng.pick(&["&&", "||", "|"]),
                rng.pick_ref(&c.conds)
            );
        }
        4 => {
            let _ = writeln!(
                out,
                "{pad}tee -- /etc/app/f{}.conf > /dev/null <<'EOF'\nk=v {}\n$(id) `x` \"'\nEOF",
                rng.below(3),
                rng.below(3)
            );
        }
        5 | 6 => {
            let _ = writeln!(out, "{pad}if {}; then", rng.pick_ref(&c.conds));
            gen_script(rng, c, ctx.inner(2), out);
            if ctx.depth <= 3 && rng.one_in(2) {
                let _ = writeln!(out, "{pad}else");
                gen_script(rng, c, ctx.inner(2), out);
            }
            let _ = writeln!(out, "{pad}fi");
        }
        7 => {
            if ctx.in_func {
                let _ = writeln!(out, "{pad}local f=''");
            }
            let _ = writeln!(
                out,
                "{pad}for f in {} {}; do",
                gen_word(rng, ctx),
                gen_word(rng, ctx)
            );
            gen_script(rng, c, ctx.inner(2), out);
            let _ = writeln!(out, "{pad}done");
        }
        8 => {
            let _ = writeln!(
                out,
                "{pad}{} {}; do",
                rng.pick(&["while", "until"]),
                rng.pick_ref(&c.conds)
            );
            gen_script(rng, c, ctx.inner(2), out);
            let _ = writeln!(out, "{pad}done");
        }
        9 => {
            let _ = writeln!(out, "{pad}case {} in", gen_word(rng, ctx));
            let _ = writeln!(out, "{pad}  a|'b c')");
            gen_script(rng, c, ctx.inner(4), out);
            let _ = writeln!(out, "{pad}    ;;");
            let _ = writeln!(out, "{pad}  *)");
            gen_script(rng, c, ctx.inner(4), out);
            let _ = writeln!(out, "{pad}    ;;");
            let _ = writeln!(out, "{pad}esac");
        }
        10 if ctx.indent == 0 => {
            let k = rng.below(4);
            let _ = writeln!(out, "do_step{k}() {{");
            let body = Ctx {
                in_func: true,
                ..ctx.inner(2)
            };
            gen_script(rng, c, body, out);
            let _ = writeln!(out, "}}");
            if rng.one_in(2) {
                let _ = writeln!(out, "do_step{k} {}", rng.pick(WORDS));
            }
        }
        11 => {
            let _ = writeln!(
                out,
                "{pad}{local}n=$(( (n + {}) * 2 ))\n{pad}(( n > 1 )) || true",
                rng.below(10)
            );
        }
        _ => {
            let _ = writeln!(out, "{pad}{local}x=\"$({})\"", rng.pick_ref(&c.conds));
        }
    }
}

/// Deep nesting of one construct, up to and well past the limit.
fn deep(rng: &mut Rng) -> Vec<u8> {
    let n = match rng.below(4) {
        0 => MAX_DEPTH + rng.below(3) - 1,
        1 => rng.below(2 * MAX_DEPTH + 4),
        2 => rng.below(400),
        _ => 1000 + rng.below(9000),
    };
    let r = |s: &str, k: usize| s.repeat(k);
    let s = match rng.below(10) {
        0 => format!("x=\"{}true{}\"\n", r("$(", n), r(")", n)),
        1 => format!("{}true\n{}", r("if true; then\n", n), r("fi\n", n)),
        2 => format!("x=$(( {}1{} ))\n", r("(", n), r(")", n)),
        3 => format!("[[ {}x == y{} ]]\n", r("( ", n), r(" )", n)),
        4 => format!("{}true\n{}", r("for a in b; do\n", n), r("done\n", n)),
        5 => format!("{}true\n{}", r("while false; do\n", n), r("done\n", n)),
        6 => format!("[[ {}-f x ]]\n", r("! ", n)),
        7 => format!("(( {}1 ))\n", r("-", n)),
        8 => format!("{}true\n{}", r("case x in x)\n", n), r(";;\nesac\n", n)),
        _ => format!("{}true{}\n", r("{ ", n), r("; }", n)),
    };
    let mut s = s.into_bytes();
    // Sometimes leave the nesting unclosed or cut.
    if rng.one_in(4) {
        let k = rng.below(s.len() + 1);
        s.truncate(k);
    }
    s
}

/// One input of a random kind.
fn gen_input(rng: &mut Rng, c: &Corpus) -> Vec<u8> {
    match rng.below(12) {
        0 => random_bytes(rng),
        1 => random_ascii(rng),
        2 => token_soup(rng, c),
        3..=5 => {
            let mut s = rng.pick_ref(&c.files).clone();
            for _ in 0..1 + rng.below(4) {
                mutate(rng, &mut s);
            }
            s
        }
        6..=8 => {
            let mut s = String::from(PRELUDE);
            let depth = if rng.one_in(8) { MAX_DEPTH + 2 } else { 3 };
            let ctx = Ctx {
                depth,
                indent: 0,
                in_func: false,
            };
            gen_script(rng, c, ctx, &mut s);
            let mut s = s.into_bytes();
            if rng.one_in(3) {
                mutate(rng, &mut s);
            }
            s
        }
        9 => deep(rng),
        10 => {
            // Lines of several accepted files.
            let mut s = Vec::new();
            for _ in 0..1 + rng.below(8) {
                let f = rng.pick_ref(&c.accepted);
                let lines = line_spans(f);
                let (a, b) = rng.pick(&lines);
                s.extend_from_slice(&f[a..b]);
            }
            s
        }
        _ => rng.pick_ref(&c.accepted).clone(),
    }
}

// ---- the properties ----

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

/// Runs `f`, turning a panic into an error and checking the time.
fn guarded<T>(what: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    let start = Instant::now();
    let out = catch_unwind(AssertUnwindSafe(f)).map_err(|_| format!("{what}: panicked"))?;
    let took = start.elapsed();
    if took > TIME_LIMIT {
        return Err(format!("{what}: took {took:?}"));
    }
    Ok(out)
}

/// Property 3: one change to a canonical text or its sections.
fn changed_canon(rng: &mut Rng, c: &Canon) -> (Vec<u8>, Vec<DataSection>) {
    let mut text = c.text.clone().into_bytes();
    let mut data = c.data.clone();
    match rng.below(7) {
        0 => {
            let i = rng.below(text.len());
            text[i] = 0x20 + rng.below(0x5f) as u8;
        }
        // Any of the input mutations: lines, cuts, bytes, tokens.
        1 => mutate(rng, &mut text),
        6 => {
            let i = rng.below(text.len() + 1);
            let t = rng.pick(CANON_TOKENS).as_bytes();
            text.splice(i..i, t.iter().copied());
        }
        2 => {
            let i = rng.below(text.len() + 1);
            let t = rng.pick(TOKENS).as_bytes();
            text.splice(i..i, t.iter().copied());
        }
        3 => {
            let t = rng.pick(TOKENS).as_bytes();
            let hits: Vec<usize> = (0..text.len())
                .filter(|&i| text[i..].starts_with(t))
                .collect();
            if hits.is_empty() {
                text.pop();
            } else {
                let i = rng.pick(&hits);
                text.drain(i..i + t.len());
            }
        }
        4 if !data.is_empty() => {
            let k = rng.below(data.len());
            let d = &mut data[k].bytes;
            match rng.below(3) {
                0 if !d.is_empty() => {
                    let i = rng.below(d.len());
                    d[i] = 0x20 + rng.below(0x5f) as u8;
                }
                1 => d.push(b'\n'),
                _ => {
                    d.pop();
                }
            }
        }
        _ => {
            // Drop, repeat or swap a section.
            match rng.below(3) {
                0 if !data.is_empty() => {
                    data.pop();
                }
                1 if data.len() >= 2 => data.swap(0, 1),
                _ => {
                    let id = pezate_l3_parse::DataId(data.len());
                    let bytes = data.first().map_or(b"x\n".to_vec(), |d| d.bytes.clone());
                    data.push(DataSection { id, bytes });
                }
            }
        }
    }
    (text, data)
}

/// Every property for one input. `case_seed` drives the changes of
/// property 3 and the blanks of property 4, so that the check is a pure
/// function of (input, seed) and the input can be shrunk.
fn check(input: &[u8], case_seed: u64, stats: &mut Stats) -> Result<(), String> {
    let mut rng = Rng(case_seed);
    // 1. No panic, bounded time.
    let parsed = guarded("parse", || parse(input))?;
    let _ = guarded("lex", || lex(input))?;
    // The strict reader on the same bytes: no panic either, and whatever
    // it accepts is exactly what the writer writes.
    if let Ok(s) = guarded("parse_canon (raw)", || parse_canon(input, &[]))? {
        let w = write_canon(&s);
        if w.text.as_bytes() != input || !w.data.is_empty() {
            return Err("strict reader accepted raw input the writer would not write".into());
        }
    }
    let tree = match parsed {
        Ok(t) => t,
        Err(e) => {
            stats.refused += 1;
            if e.pos.offset > input.len() {
                return Err(format!("rejection offset {} out of range", e.pos.offset));
            }
            stable(input, &mut rng, Err(e.reason.code()))?;
            return Ok(());
        }
    };
    stats.accepted += 1;

    // 2. Round trip.
    let c = guarded("write_canon", || write_canon(&tree))?;
    let mut h = DefaultHasher::new();
    (&c.text, &c.data).hash(&mut h);
    stats.distinct.insert(h.finish());
    let again = guarded("parse_canon", || parse_canon(c.text.as_bytes(), &c.data))?
        .map_err(|e| format!("canonical output refused: {e}\ncanon:\n{}", c.text))?;
    let c2 = write_canon(&again);
    if c2 != c {
        return Err(format!(
            "canon is not a fixed point\nfirst:\n{}\nsecond:\n{}",
            c.text, c2.text
        ));
    }
    if again != tree.renumbered() {
        return Err("tree changed through the canonical form".into());
    }
    let fx = guarded("effects", || effects(&tree))?;
    let fx2 = guarded("effects", || effects(&again))?;
    if fx != fx2 {
        return Err(format!("effects changed: {fx:?} vs {fx2:?}"));
    }

    // 3. The strict reader refuses changed canon.
    for _ in 0..3 {
        let (text, data) = changed_canon(&mut rng, &c);
        if text == c.text.as_bytes() && data == c.data {
            continue;
        }
        stats.canon_changes += 1;
        let got = guarded("parse_canon (changed)", || parse_canon(&text, &data))?;
        if let Ok(s) = got {
            stats.canon_changes_accepted += 1;
            let w = write_canon(&s);
            if w.text.as_bytes() != text.as_slice() || w.data != data {
                return Err(format!(
                    "strict reader accepted a text the writer would not write\nchanged:\n{}\nwriter:\n{}",
                    show(&text),
                    w.text
                ));
            }
            let fx3 = guarded("effects (changed)", || effects(&s))?;
            let _ = fx3;
        }
    }

    // 4. Decisions are stable.
    stable(input, &mut rng, Ok(c.text.clone()))?;

    // 5. Monotone safety.
    for (before, after) in WRAPPERS {
        let mut w = before.as_bytes().to_vec();
        w.extend_from_slice(input);
        if !w.ends_with(b"\n") {
            w.push(b'\n');
        }
        w.extend_from_slice(after.as_bytes());
        let got = guarded("parse (wrapped)", || parse(&w))?;
        if let Ok(t) = got {
            return Err(format!(
                "accepted with a refused construct around it ({before:?}, {after:?}):\n{}",
                write_canon(&t).text
            ));
        }
    }
    Ok(())
}

/// Property 4: blanks at the end of lines change nothing. Only for inputs
/// that lex and have no here-document (whose body keeps its blanks).
fn stable(input: &[u8], rng: &mut Rng, want: Result<String, &'static str>) -> Result<(), String> {
    if lex(input).is_err() || input.windows(2).any(|w| w == b"<<") {
        return Ok(());
    }
    let mut out = Vec::with_capacity(input.len() + 16);
    for (a, b) in line_spans(input) {
        let line = &input[a..b];
        let (body, nl) = match line.strip_suffix(b"\n") {
            Some(x) => (x, true),
            None => (line, false),
        };
        out.extend_from_slice(body);
        // The first line `#!/bin/bash` must be exactly that (an exact
        // match on purpose: anything else is `shebang`), so it keeps its
        // bytes.
        let shebang = a == 0 && body.starts_with(b"#!");
        if !shebang && body.len() + 2 < MAX_LINE_BYTES && rng.one_in(2) {
            out.extend_from_slice(rng.pick(&[&b" "[..], &b"\t"[..], &b" \t "[..], &b"  "[..]]));
        }
        if nl {
            out.push(b'\n');
        }
    }
    if out.len() > MAX_INPUT_BYTES || out == input {
        return Ok(());
    }
    let got = guarded("parse (blanks)", || parse(&out))?;
    let got = got
        .map(|t| write_canon(&t).text)
        .map_err(|e| e.reason.code());
    if got != want {
        return Err(format!(
            "trailing blanks changed the decision: {:?} became {:?}\nwith blanks:\n{}",
            want.map(|_| "accepted"),
            got.map(|_| "accepted"),
            show(&out)
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Stats {
    accepted: u64,
    /// Hashes of the distinct canonical outputs.
    distinct: BTreeSet<u64>,
    refused: u64,
    canon_changes: u64,
    canon_changes_accepted: u64,
}

// ---- shrinking ----

/// Makes `input` smaller while `fails` holds: drops lines, then words
/// (runs of non-blank bytes), then single bytes, until nothing helps.
fn shrink(mut input: Vec<u8>, fails: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
    loop {
        let before = input.len();
        // Lines.
        let mut i = 0;
        while i < line_spans(&input).len() {
            let (a, b) = line_spans(&input)[i];
            let mut t = input.clone();
            t.drain(a..b);
            if fails(&t) {
                input = t;
            } else {
                i += 1;
            }
        }
        // Words.
        let mut i = 0;
        loop {
            let words: Vec<(usize, usize)> = words(&input);
            if i >= words.len() {
                break;
            }
            let (a, b) = words[i];
            let mut t = input.clone();
            t.drain(a..b);
            if fails(&t) {
                input = t;
            } else {
                i += 1;
            }
        }
        // Bytes, for small inputs.
        if input.len() <= 400 {
            let mut i = 0;
            while i < input.len() {
                let mut t = input.clone();
                t.remove(i);
                if fails(&t) {
                    input = t;
                } else {
                    i += 1;
                }
            }
        }
        if input.len() == before {
            return input;
        }
    }
}

fn words(s: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, b) in s.iter().enumerate() {
        let blank = matches!(b, b' ' | b'\t' | b'\n');
        match (start, blank) {
            (None, false) => start = Some(i),
            (Some(a), true) => {
                out.push((a, i));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(a) = start {
        out.push((a, s.len()));
    }
    out
}

// ---- the test ----

#[test]
fn generated_inputs_keep_the_properties() {
    let seed = env_u64("L3_PARSE_FUZZ_SEED").unwrap_or(DEFAULT_SEED);
    let iters = env_u64("L3_PARSE_FUZZ_ITERS").unwrap_or(DEFAULT_ITERS);
    let corpus = load_corpus();
    let mut rng = Rng(seed);
    let mut stats = Stats::default();
    let start = Instant::now();
    let mut slowest = Duration::ZERO;
    for case in 0..iters {
        let input = gen_input(&mut rng, &corpus);
        let case_seed = rng.next();
        let t = Instant::now();
        let result = check(&input, case_seed, &mut stats);
        slowest = slowest.max(t.elapsed());
        if let Err(first) = result {
            let fails = |s: &[u8]| check(s, case_seed, &mut Stats::default()).is_err();
            let small = shrink(input.clone(), &fails);
            let why = check(&small, case_seed, &mut Stats::default())
                .err()
                .unwrap_or_default();
            panic!(
                "property failed: seed {seed:#x}, case {case}, case seed {case_seed:#x}\n\
                 first error: {first}\n\
                 smallest input ({} bytes): \"{}\"\n\
                 its error: {why}\n\
                 rerun: L3_PARSE_FUZZ_SEED={seed:#x} L3_PARSE_FUZZ_ITERS={}",
                small.len(),
                show(&small),
                case + 1
            );
        }
    }
    eprintln!(
        "generative: seed {seed:#x}, {iters} inputs in {:?} (slowest {slowest:?}): \
         {} accepted ({} distinct canonical outputs), {} refused; {} canon changes, {} of them accepted (and rewritten exactly)",
        start.elapsed(),
        stats.accepted,
        stats.distinct.len(),
        stats.refused,
        stats.canon_changes,
        stats.canon_changes_accepted
    );
    // The generator must reach both sides, or the round-trip properties
    // test nothing.
    assert!(stats.accepted * 20 >= iters, "too few accepted inputs");
    assert!(stats.refused * 4 >= iters, "too few refused inputs");
}

/// Inputs at the size cap, and deep nesting far past the depth limit at
/// that size: refused (or accepted) in bounded time, without a stack
/// overflow.
#[test]
fn inputs_at_the_caps_finish() {
    let n = MAX_INPUT_BYTES;
    let mut cases: Vec<Vec<u8>> = vec![
        "$(".repeat(n / 2).into_bytes(),
        format!("x={}", "$(".repeat(n / 2 - 2)).into_bytes(),
        format!("x=$(( {}", "(".repeat(n - 10)).into_bytes(),
        format!("(( {}", "(".repeat(n - 10)).into_bytes(),
        format!("[[ {}", "( ".repeat(n / 2 - 4)).into_bytes(),
        format!("[[ {}", "! ".repeat(n / 2 - 4)).into_bytes(),
        format!("(( {}1 ))", "-".repeat(n - 10)).into_bytes(),
        "{ ".repeat(n / 2).into_bytes(),
        "( ".repeat(n / 2).into_bytes(),
        "if true; then\n".repeat(n / 14).into_bytes(),
        "true | ".repeat(n / 7).into_bytes(),
        "true && ".repeat(n / 8).into_bytes(),
        "\"".repeat(n).into_bytes(),
        "'".repeat(n).into_bytes(),
        "x=\"$(\"".repeat(n / 6).into_bytes(),
        "f() { ".repeat(n / 6).into_bytes(),
    ];
    let nested = cases.len();
    // Long lines, just under the line cap.
    let mut long = String::new();
    while long.len() + MAX_LINE_BYTES < n {
        long.push_str("true ");
        long.push_str(&"a".repeat(MAX_LINE_BYTES - 6));
        long.push('\n');
    }
    cases.push(long.into_bytes());
    for (k, input) in cases.iter().enumerate() {
        assert!(input.len() <= n, "case {k} is over the cap");
        let start = Instant::now();
        let got = catch_unwind(AssertUnwindSafe(|| parse(input)))
            .unwrap_or_else(|_| panic!("case {k}: panicked"));
        let took = start.elapsed();
        assert!(took < TIME_LIMIT, "case {k}: took {took:?}");
        if let Err(e) = &got {
            assert!(e.pos.offset <= input.len(), "case {k}");
        }
        // Deeper than the limit, or not closed: never accepted.
        if let (true, Ok(t)) = (k < nested, &got) {
            panic!(
                "case {k}: accepted, canon:\n{}",
                write_canon(t).text.chars().take(400).collect::<String>()
            );
        }
    }
}
