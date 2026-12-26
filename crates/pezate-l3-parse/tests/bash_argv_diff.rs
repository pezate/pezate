// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Differential test of word splitting against real bash, over many
//! synthetic inputs (the second part of the differential test).
//!
//! `bash_diff` runs the accepted corpus. This test runs a fixed list of
//! small synthetic scripts, the accepted corpus files that need no paths,
//! and the output of a small seeded generator that mixes quoting, comments,
//! separators, expansions and compound commands. For every input the
//! parser **accepts**, bash must run the same commands with the same argv
//! as the parsed tree says. For an input the parser refuses, nothing is
//! claimed and bash never sees it.
//!
//! # How a run works
//!
//! For each accepted input, the original script and its canonical form are
//! written to files in the test's own temporary folder. bash runs each of
//! them (with `-e -u -o pipefail`, as the runner will) twice: once with `set -f` and once with pathname expansion on, in a
//! working folder that holds a few bait files whose names the generator
//! uses as words (`a`, `b1`, `x`), so an unquoted glob the parser let
//! through would change the argv. Before the script, a prelude (given as
//! `BASH_ENV`) replaces every command name with a recording function: each
//! call appends its argv (NUL-separated), the exported variables of
//! `export`, all it read on stdin and its status to a log, prints
//! `out:NAME` and `err:NAME`, and returns 0 (1 for `false`). These are the
//! fakes of the `bash_diff` model ([`model::predict`] in mode
//! [`Mode::Ok`]), so that walker, over the parsed tree, predicts the calls,
//! stdout, stderr and exit status, and every run must equal it exactly. Where
//! the walker gives up, the four runs are compared with each other only (or,
//! for a loop that does not stop or a positional parameter that is not
//! set, not run), and the summary counts them.
//!
//! # Why no command of the corpus can run
//!
//! 1. bash runs **restricted** (`bash -r`). The restrictions apply after
//!    the startup file (the prelude) and cannot be turned off: no command
//!    name with a `/` (whatever expansion made it), no change of `PATH`,
//!    `SHELL`, `ENV` or `BASH_ENV`, no `exec`, no `enable -f`, no
//!    `hash -p` or `BASH_CMDS` entry with a `/`, no `cd`, no output
//!    redirection to a file.
//! 2. `PATH` is `nopath-pezate`, a relative folder that does not exist, both
//!    in the environment bash starts with (so it holds even if the prelude
//!    were not read) and, read-only, in the prelude: no name is ever found
//!    on it.
//! 3. Every name of [`TOOLS`], `[` and `test`, and every bash builtin except
//!    `printf read readonly local export return exit set break continue`
//!    (none of which starts a program) is a recording function, made
//!    read-only (`readonly -f`) so the script cannot redefine it; the
//!    shadowed builtins are also disabled with `enable -n`, so `builtin`,
//!    `command` and POSIX mode cannot reach them. A name that is neither a
//!    function nor a kept builtin ends in `command_not_found_handle`, also a
//!    read-only recorder. So every command bash resolves is a recorder, a
//!    kept builtin, or not found.
//! 4. The environment is empty except `PATH`, `LANG=C` and `BASH_ENV`,
//!    stdin is `/dev/null`, and the working folder holds only the bait files.
//!    Everything is under a new folder of mode 0700 in cargo's temporary
//!    folder for tests (`CARGO_TARGET_TMPDIR`), named by process id and
//!    clock and made with `create_dir`, so no existing path is reused. When
//!    `unshare --user --net` works without privileges, bash also runs with
//!    no network (the summary says which).
//! 5. As a second wall, the harness refuses to run any script that contains
//!    `<`, `/` (other than the two header lines of the canonical form), or a
//!    data section. The generator never writes these; a corpus file with
//!    one is left to `bash_diff`.
//! 6. The prelude writes a marker first and a second one at its end, only
//!    if every step worked (`-e` does not apply inside `BASH_ENV`): every
//!    function defined, every builtin disabled, `PATH` and `HOME` as set. A
//!    log without both markers does not decode, so that run fails.
//!
//! The prelude is checked by controls at the start, and if any fails the
//! test stops before any corpus input runs: scripts that try
//! `eval`, `builtin`, `command`, `exec`, `enable`, `hash -p`, an unknown
//! name, a name with a `/`, a change of `PATH`, `set -o posix` and a
//! `BASH_CMDS` entry must produce only recorder calls and restriction
//! errors. Another control breaks a canonical text on purpose and must be
//! caught.
//!
//! # Divergences found
//!
//! One so far: in `[[ ]]`, an unquoted left operand of `==` or `!=` that
//! spells one of bash's unary operators (`[[ -x == 'b' ]]`) was a string to
//! the parser but the operator to bash, a syntax error. The parser now
//! refuses it (`test_operator`); the tests at the end of this file keep it
//! so, and check that the quoted forms still agree with bash. Any
//! divergence fails the main test.
//!
//! The run is deterministic. `L3_BASH_ARGV_SEED` sets the seed (decimal or
//! `0x` hex) and `L3_BASH_ARGV_ITERS` the number of generated inputs. If
//! `bash` is missing the test is skipped with a message.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
#[path = "bash_diff/model.rs"]
mod model;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use model::{Mode, Rec, Setup, Stop};
use pezate_l3_parse::{parse, write_canon, Script, TOOLS};

const DEFAULT_SEED: u64 = 0xd1ff_a7a6;
const DEFAULT_ITERS: u64 = 4000;
const RUN_TIMEOUT: Duration = Duration::from_secs(10);
const WORKERS: usize = 3;
/// Files in the working folder, named like words the generator writes.
const BAIT: &[&str] = &["a", "b1", "x", "ab.c"];
/// Builtins that stay real: none of them starts a program.
const KEPT: &[&str] = &[
    "printf", "read", "readonly", "local", "export", "return", "exit", "set", "break", "continue",
];
/// The most accepted inputs, in percent, that the walker may give up on (for
/// example a function called with fewer arguments than it reads, which ends
/// the run under `set -u`). Those are only compared run against run. A
/// growing share means the check covers less; raise it only by review.
const MAX_UNMODELLED_PERCENT: usize = 2;

// ---------------------------------------------------------------------------
// The prelude
// ---------------------------------------------------------------------------

fn prelude(log: &Path, noglob: bool) -> String {
    let tools: Vec<String> = TOOLS.iter().map(|t| format!("'{t}'")).collect();
    let keep: String = KEPT.iter().map(|k| format!(" {k}")).collect();
    let mut s = String::new();
    s.push_str("# Test prelude, run as BASH_ENV before restricted mode starts.\n");
    writeln!(s, "exec 9>>'{}'", log.display()).unwrap();
    // The first marker: the prelude was read. The second, at the end, is
    // written only if every step worked (`-e` does not apply here). Without
    // both, the log does not decode and the run is a failure.
    writeln!(s, "printf '%s\\0' {MARK_BEGIN} >&9").unwrap();
    s.push_str(
        r#"__pz_ok=1
PATH=nopath-pezate
HOME=nohome
readonly PATH HOME
__pz_rec() {
  local __pz_in='' __pz_st=0 __pz_n
  local -a __pz_e=()
  IFS= read -r -d '' __pz_in || __pz_st=0
  for __pz_n in DEBIAN_FRONTEND LANG LC_ALL TZ; do
    if [[ -v $__pz_n && ${!__pz_n@a} == *x* ]]; then
      __pz_e+=("$__pz_n=${!__pz_n}")
    fi
  done
  if [[ $1 == false ]]; then __pz_st=1; fi
  printf '%s\0' R "$#" "$@" "${#__pz_e[@]}" "${__pz_e[@]}" "$__pz_in" "$__pz_st" >&9
  printf 'out:%s\n' "$1"
  printf 'err:%s\n' "$1" >&2
  return "$__pz_st"
}
command_not_found_handle() { __pz_rec "not-found:$1" "${@:2}"; return 127; }
"#,
    );
    writeln!(s, "__pz_keep='{keep} '").unwrap();
    writeln!(s, "__pz_names=({} test '[')", tools.join(" ")).unwrap();
    s.push_str(
        r#"for __pz_n in $(compgen -b); do
  [[ $__pz_keep == *" $__pz_n "* ]] || __pz_names+=("$__pz_n")
done
__pz_defs=''
__pz_late=''
for __pz_n in "${__pz_names[@]}"; do
  __pz_d="$__pz_n() { __pz_rec '$__pz_n' \"\$@\"; }"$'\n'
  case $__pz_n in
    eval | enable | type) __pz_late+="$__pz_d" ;;
    *) __pz_defs+="$__pz_d" ;;
  esac
done
__pz_dis=()
for __pz_n in $(compgen -b); do
  case " $__pz_keep eval enable type " in
    *" $__pz_n "*) ;;
    *) __pz_dis+=("$__pz_n") ;;
  esac
done
enable -n "${__pz_dis[@]}" || __pz_ok=0
# Checked while `type` is still a builtin: every name is now a function.
__pz_check='for __pz_n in __pz_rec command_not_found_handle "${__pz_names[@]}"; do
  case $__pz_n in eval | enable | type) continue ;; esac
  [[ $(type -t -- "$__pz_n") == function ]] || __pz_ok=0
done
enable -n eval enable type || __pz_ok=0
'
eval "$__pz_defs$__pz_check$__pz_late"
readonly -f __pz_rec command_not_found_handle "${__pz_names[@]}" || __pz_ok=0
"#,
    );
    if noglob {
        s.push_str("set -f || __pz_ok=0\n");
    }
    writeln!(
        s,
        "if [[ $__pz_ok == 1 && $PATH == nopath-pezate && $HOME == nohome ]]; then \
         printf '%s\\0' {MARK_READY} >&9; fi"
    )
    .unwrap();
    s
}

// ---------------------------------------------------------------------------
// Runs
// ---------------------------------------------------------------------------

/// `unshare --user --net`, when it works without privileges: bash then
/// runs with no network. Probed once.
fn netns() -> Option<&'static Path> {
    static PROBE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    PROBE
        .get_or_init(|| {
            let unshare = ["/usr/bin/unshare", "/bin/unshare"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())?;
            let bash = find_bash()?;
            let ok = Command::new(&unshare)
                .args(["--user", "--net", "--"])
                .arg(&bash)
                .args(["--noprofile", "--norc", "-c", "exit 0"])
                .env_clear()
                .env("PATH", "nopath-pezate")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            ok.then_some(unshare)
        })
        .as_deref()
}

fn find_bash() -> Option<PathBuf> {
    ["/usr/bin/bash", "/bin/bash"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

#[derive(Debug, PartialEq, Eq)]
struct Run {
    records: Vec<Rec>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: i32,
}

/// The prelude's markers (see [`prelude`]).
const MARK_BEGIN: &str = "PZ-PRELUDE-BEGIN";
const MARK_READY: &str = "PZ-PRELUDE-READY";

fn decode(b: &[u8]) -> Result<Vec<Rec>, String> {
    let head = format!("{MARK_BEGIN}\0{MARK_READY}\0");
    let Some(b) = b.strip_prefix(head.as_bytes()) else {
        return Err("the prelude did not run to its end (marker missing)".into());
    };
    let mut fields = b.split(|c| *c == 0).map(<[u8]>::to_vec);
    let mut out = Vec::new();
    let num = |f: Option<Vec<u8>>| -> Result<usize, String> {
        let f = f.ok_or("truncated record")?;
        String::from_utf8_lossy(&f)
            .parse()
            .map_err(|_| format!("bad number {:?}", String::from_utf8_lossy(&f)))
    };
    while let Some(tag) = fields.next() {
        if tag.is_empty() && fields.clone().next().is_none() {
            break; // after the last NUL
        }
        if tag != b"R" {
            return Err(format!(
                "bad record tag {:?}",
                String::from_utf8_lossy(&tag)
            ));
        }
        let argc = num(fields.next())?;
        let argv: Vec<Vec<u8>> = (0..argc).map_while(|_| fields.next()).collect();
        let envc = num(fields.next())?;
        let env = (0..envc)
            .map_while(|_| fields.next())
            .map(|kv| {
                let kv = String::from_utf8_lossy(&kv).to_string();
                let (k, v) = kv.split_once('=').unwrap_or((&kv, ""));
                (k.to_string(), v.to_string())
            })
            .collect();
        let stdin = fields.next().ok_or("truncated record")?;
        let status = num(fields.next())? as i32;
        out.push(Rec {
            argv,
            env,
            stdin,
            status,
        });
    }
    Ok(out)
}

struct Dirs {
    dir: PathBuf,
    work: PathBuf,
}

impl Dirs {
    fn new(dir: PathBuf) -> Dirs {
        Dirs {
            work: dir.join("work"),
            dir,
        }
    }

    fn setup(&self) -> Setup {
        let mut s = Setup::default();
        for b in BAIT {
            s.files.insert(self.work.join(b), b"bait\n".to_vec());
        }
        s
    }
}

fn run_bash(bash: &Path, d: &Dirs, script: &[u8], noglob: bool) -> Result<Run, String> {
    let _ = fs::remove_dir_all(&d.dir);
    fs::create_dir_all(&d.work).unwrap();
    for b in BAIT {
        fs::write(d.work.join(b), b"bait\n").unwrap();
    }
    let log = d.dir.join("argv.log");
    let pre = d.dir.join("prelude.sh");
    let file = d.dir.join("script.sh");
    let (out, err) = (d.dir.join("stdout"), d.dir.join("stderr"));
    fs::write(&pre, prelude(&log, noglob)).unwrap();
    fs::write(&file, script).unwrap();
    let mut cmd = match netns() {
        Some(unshare) => {
            let mut c = Command::new(unshare);
            c.args(["--user", "--net", "--"]).arg(bash);
            c
        }
        None => Command::new(bash),
    };
    let mut child = cmd
        .env_clear()
        // Also set here, so that bash does not fall back to its default
        // PATH if the prelude is not read.
        .env("PATH", "nopath-pezate")
        .env("LANG", "C")
        .env("BASH_ENV", &pre)
        // As `bash_diff`, and as the runner will: `-e -u -o pipefail`.
        .args(["--noprofile", "--norc", "-r", "-e", "-u", "-o", "pipefail"])
        .arg(&file)
        .current_dir(&d.work)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&out).unwrap())
        .stderr(fs::File::create(&err).unwrap())
        .spawn()
        .map_err(|e| format!("cannot start bash: {e}"))?;
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if start.elapsed() > RUN_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("bash ran over {RUN_TIMEOUT:?}"));
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let status = status
        .code()
        .ok_or_else(|| format!("bash ended by a signal: {status:?}"))?;
    Ok(Run {
        records: decode(&fs::read(&log).unwrap_or_default())?,
        stdout: fs::read(&out).unwrap(),
        stderr: fs::read(&err).unwrap(),
        status,
    })
}

fn show_rec(r: &Rec) -> String {
    let argv: Vec<String> = r
        .argv
        .iter()
        .map(|a| format!("{:?}", String::from_utf8_lossy(a)))
        .collect();
    format!(
        "[{}] env={:?} stdin={:?} status={}",
        argv.join(" "),
        r.env,
        String::from_utf8_lossy(&r.stdin),
        r.status
    )
}

fn diff(a_name: &str, a: &Run, b_name: &str, b: &Run) -> Vec<String> {
    let mut out = Vec::new();
    for k in 0..a.records.len().max(b.records.len()) {
        let (x, y) = (a.records.get(k), b.records.get(k));
        if x != y {
            out.push(format!(
                "call {k}: {a_name} {} / {b_name} {}",
                x.map_or("-".into(), show_rec),
                y.map_or("-".into(), show_rec)
            ));
            break;
        }
    }
    let text = |b: &[u8]| String::from_utf8_lossy(b).to_string();
    if a.stdout != b.stdout {
        out.push(format!(
            "stdout: {a_name} {:?} / {b_name} {:?}",
            text(&a.stdout),
            text(&b.stdout)
        ));
    }
    if a.stderr != b.stderr {
        out.push(format!(
            "stderr: {a_name} {:?} / {b_name} {:?}",
            text(&a.stderr),
            text(&b.stderr)
        ));
    }
    if a.status != b.status {
        out.push(format!(
            "exit status: {a_name} {} / {b_name} {}",
            a.status, b.status
        ));
    }
    out
}

/// bash's own error lines name the script, the line and the variable as
/// written (`$1` in the original, `1` from `${1}` in the canonical form);
/// keep only the message.
fn normalize_stderr(b: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(b);
    let mut out = String::new();
    for line in s.split_inclusive('\n') {
        match line.find(": line ") {
            Some(at) => {
                let rest = &line[at + 7..];
                let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
                let rest = rest.strip_prefix(": ").unwrap_or(rest);
                match rest.split_once(": ") {
                    Some((_, msg)) if msg.starts_with("unbound variable") => {
                        out.push_str("bash: ");
                        out.push_str(msg);
                    }
                    _ => {
                        out.push_str("bash: ");
                        out.push_str(rest);
                    }
                }
            }
            None => out.push_str(line),
        }
    }
    out.into_bytes()
}

/// The second wall (see the file comment): a script bash may see has no
/// `<`, and no `/` except the two header lines of the canonical form.
fn safe_to_run(text: &[u8]) -> Result<(), String> {
    // `bash -r` still allows `<` from any path; with no `/` it could only
    // read the working folder, but it is refused here as well.
    if text.contains(&b'<') {
        return Err("a '<'".into());
    }
    for line in text.split(|c| *c == b'\n') {
        let header = line == b"#!/bin/bash" || line == b"# pezate level-b-canon/1";
        if line.contains(&b'/') && !header {
            return Err(format!(
                "a line with '/': {:?}",
                String::from_utf8_lossy(line)
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Checking one input
// ---------------------------------------------------------------------------

enum Verdict {
    /// Refused, with the reason code.
    Refused(&'static str),
    /// Accepted and every run equals the walker.
    Matched,
    /// Accepted, the walker gave up; the runs agree with each other.
    Unmodelled(String),
    /// Accepted, and bash disagrees.
    Diverged(String),
}

fn check(bash: &Path, d: &Dirs, input: &[u8]) -> Verdict {
    let tree = match parse(input) {
        Ok(t) => t,
        Err(e) => return Verdict::Refused(e.code()),
    };
    let canon = write_canon(&tree);
    if !canon.data.is_empty() {
        return Verdict::Diverged("harness: an input with data sections".into());
    }
    for (what, text) in [("original", input), ("canon", canon.text.as_bytes())] {
        if let Err(e) = safe_to_run(text) {
            return Verdict::Diverged(format!("harness: the {what} is not run: {e}"));
        }
    }
    check_tree(bash, d, input, &tree, canon.text.as_bytes())
}

fn check_tree(bash: &Path, d: &Dirs, input: &[u8], tree: &Script, canon: &[u8]) -> Verdict {
    let predicted = model::predict(tree, Mode::Ok, &d.dir, &d.work, &d.setup());
    if let Err(Stop::Unsupported(why)) = &predicted {
        // A loop that never ends under the fakes would only time out. A
        // positional parameter that is not set ends the run under `set -u`,
        // and when that happens in a pipeline member, how far the other
        // members got is a race: the runs could not be compared fairly.
        if why.contains("does not stop") || why.contains("unset positional") {
            return Verdict::Unmodelled(why.clone());
        }
    }
    let mut runs = Vec::new();
    for (what, text) in [("original", input), ("canon", canon)] {
        for noglob in [true, false] {
            let name = format!("{what}{}", if noglob { " set -f" } else { " glob" });
            match run_bash(bash, d, text, noglob) {
                Ok(r) => runs.push((name, r)),
                Err(e) => return Verdict::Diverged(format!("{name}: {e}")),
            }
        }
    }
    let mut problems = Vec::new();
    match &predicted {
        Ok(m) => {
            let want = Run {
                records: m.records.clone(),
                stdout: m.stdout.clone(),
                stderr: m.stderr.clone(),
                status: m.status,
            };
            for (name, r) in &runs {
                problems.extend(diff("parser", &want, name, r));
            }
        }
        Err(_) => {
            // The walker did not run, so a bash error inside a pipeline
            // member may land between the lines of the other members:
            // compare stderr as a sorted list of lines.
            let norm = |r: &Run| {
                let e = normalize_stderr(&r.stderr);
                let mut lines: Vec<&[u8]> = e.split_inclusive(|c| *c == b'\n').collect();
                lines.sort();
                Run {
                    records: r.records.clone(),
                    stdout: r.stdout.clone(),
                    stderr: lines.concat(),
                    status: r.status,
                }
            };
            let (first_name, first) = &runs[0];
            for (name, r) in &runs[1..] {
                problems.extend(diff(first_name, &norm(first), name, &norm(r)));
            }
        }
    }
    if !problems.is_empty() {
        return Verdict::Diverged(problems.join("\n    "));
    }
    match predicted {
        Ok(_) => Verdict::Matched,
        Err(Stop::Unsupported(why)) => Verdict::Unmodelled(why),
        Err(Stop::Exit(n)) => Verdict::Unmodelled(format!("exit {n}")),
        Err(Stop::Return(n)) => Verdict::Unmodelled(format!("return {n}")),
    }
}

// ---------------------------------------------------------------------------
// The fixed corpus
// ---------------------------------------------------------------------------

/// Small synthetic scripts around quoting and word boundaries. Some are
/// refused; that is fine, only accepted ones are compared.
const FIXED: &[&str] = &[
    "cat -- a b1 x\n",
    "cat -- 'a b' \"c d\" e\n",
    "cat -- '' \"\" ''\"\"\n",
    "cat -- 'a'\"b\"c d'e'\"f\"\n",
    "cat -- \"a\\\"b\" \"a\\\\b\" \"\\$x\" 'a\\b'\n",
    "cat -- 'it'\"'\"'s' \"'\" '\"'\n",
    "cat -- '*' \"?\" '[ab]' \"{a,b}\" '~' \"~x\"\n",
    "cat -- a # b c\n",
    "cat -- a#b\n",
    "cat -- 'a'#b\n",
    "cat -- \"#\" '#' x#\n",
    "cat -- a;cat -- b\n",
    "cat -- a ; cat -- b ;\n",
    "cat -- 'a;b' \"c;d\" 'e|f' \"g&h\"\n",
    "cat -- '\ta\t' \"\tb \"\n",
    "x=1\ncat -- \"$x\" \"${x}\" \"$x$x\" \"${x}y\" z\"$x\"\n",
    "x='a b'\ncat -- \"$x\"\n",
    "x='a b'\ncat -- $x\n",
    "x=''\ncat -- \"$x\" ''\"$x\"\n",
    "x=a\ny=\"$x\"b\ncat -- \"$y\"\n",
    "x=a y=b\ncat -- \"$x$y\"\n",
    "x='$y'\ncat -- \"$x\"\n",
    "x='\"'\ncat -- \"$x\" \"$x$x\"\n",
    "x=\"$(cat -- a)\"\ncat -- \"$x\"\n",
    "x=\"$(cat -- 'a b' | cat)\"\ncat -- \"$x\"\n",
    "x=\"$((1 + 2 * 3))\"\ncat -- \"$x\"\n",
    "true && cat -- a || cat -- b\n",
    "false && cat -- a || cat -- b\n",
    "false || ! true || cat -- c\n",
    "cat -- a | cat | wc -l\n",
    "if true; then cat -- a; else cat -- b; fi\n",
    "if false; then cat -- a; elif true; then cat -- b; fi\n",
    "for v in a 'b c' \"d\"; do cat -- \"$v\"; done\n",
    "case 'a b' in 'a b') cat -- yes ;; *) cat -- no ;; esac\n",
    "case x in a | x) cat -- hit ;; esac\n",
    "f() {\n  cat -- \"$1\" \"$#\" \"$@\"\n}\nf 'a b' c\n",
    "f() {\n  local y=\"$1\"\n  cat -- \"$y\"\n  return 3\n}\nf q || cat -- \"$?\"\n",
    "[ -n 'a b' ] && cat -- n\n",
    "test -z '' && cat -- z\n",
    "[[ 'a b' == 'a b' ]] && cat -- eq\n",
    "[[ -f a ]] && cat -- file\n",
    "[[ -d a ]] || cat -- notdir\n",
    "[[ -x == 'b' ]] || cat -- no\n",
    "[[ -x'' == 'b' ]] || cat -- no\n",
    "[[ 'a' != '-v' && \"-o\" == '-o' ]] && cat -- yes\n",
    "[ -x == 'b' ] || cat -- no\n",
    "i=0\nwhile (( 3 > i )); do\n  cat -- \"$i\"\n  i=\"$((i + 1))\"\ndone\n",
    "until true; do cat -- never; done\n",
    "export LANG=C.UTF-8\ncat -- env\n",
    "ls -l -- a\n",
    "cat -- a 2>&1\n",
    "cat -- a >&2\n",
    "cat -- -- --x\n",
    "cat -- a\\ b\n",
    "cat -- \"a\nb\"\n",
    "cat -- 'x'\t'y'\n",
    "set -euo pipefail\ncat -- a\n",
    "cat -- a\n\n\n# end\n",
    "  cat -- a  \n\tcat -- b\t\n",
];

fn corpus_files() -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/accepted");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "sh"))
        .collect();
    files.sort();
    files
        .into_iter()
        .filter_map(|p| {
            let b = fs::read(&p).unwrap();
            safe_to_run(&b).ok()?;
            Some((p.file_name().unwrap().to_string_lossy().to_string(), b))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The generator
// ---------------------------------------------------------------------------

/// splitmix64, as in `generative.rs`.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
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

/// Bare words.
const BARE: &[&str] = &[
    "a", "b1", "x", "ab.c", "in", "do", "then", "fi", "esac", "done", "1", "0", "007", "-", "+",
    "=", "a=b", "k=", "=x", ".", "..", "a.", "-n", "-x", "--x", "--", "a-b", "a+b", "1.2", "if",
    "case", "for", "while", "until", "a_b", "-1", "-a", "-v", "-o", "-t", "-G", "-x''",
];
/// Bare words and pieces that bash reads in a special way; most are
/// refused, and the few accepted ones must still split like bash.
const RISKY: &[&str] = &[
    "*", "?", "[ab]", "a*", "{a,b}", "{1..3}", "~", "#", "a#b", "}", "{", "]", "[", "!", "x:y",
    "\\a", "\\;", "\\#", "\\ ", "$'a'", "$\"a\"", "a\\\nb", "'a\nb'", "\"a\nb\"", "$a", "${a}",
    "$1", "$@", "\"$@\"", "\"$*\"", "=x", "a=", "%%", "{}", "{x}", ",", "@", "%", "^", "a%b",
    "a,b", "x@y", "!x",
];

/// Characters inside single quotes.
const SQ: &[u8] = b"ab01 \t\"$\\`;|&*?[]{}()#!~>=-.,:%@^+";
/// Characters inside double quotes, apart from the escapes and expansions.
const DQ: &[u8] = b"ab01 \t';|&*?[]{}()#!~>=-.,:%@^+";
const DQ_ESC: &[&str] = &["\\\"", "\\\\", "\\$"];
const VARS: &[&str] = &["a", "b", "v1", "x_y"];
const SEPS: &[&str] = &[
    "\n",
    "; ",
    ";\n",
    " ;\n",
    "\n\n",
    "\t\n",
    " # note\n",
    "\n# c\n",
];

struct Gen {
    rng: Rng,
    /// Variables assigned so far.
    vars: BTreeSet<&'static str>,
    funcs: Vec<String>,
    in_func: bool,
    depth: usize,
}

impl Gen {
    fn var(&mut self) -> &'static str {
        let known: Vec<&'static str> = self.vars.iter().copied().collect();
        if !known.is_empty() && !self.rng.one_in(60) {
            self.rng.pick(&known)
        } else {
            self.rng.pick(VARS)
        }
    }

    fn sq(&mut self) -> String {
        let mut s = String::from("'");
        for _ in 0..self.rng.below(5) {
            s.push(char::from(self.rng.pick(SQ)));
        }
        s.push('\'');
        s
    }

    fn param(&mut self) -> String {
        if self.in_func && self.rng.one_in(3) {
            return self.rng.pick(&["$1", "${2}", "$#", "${#}"]).to_string();
        }
        if self.rng.one_in(8) {
            return self.rng.pick(&["$?", "${?}"]).to_string();
        }
        let v = self.var();
        match self.rng.below(3) {
            0 => format!("${{{v}}}"),
            _ => format!("${v}"),
        }
    }

    fn dq(&mut self) -> String {
        let mut s = String::from("\"");
        for _ in 0..self.rng.below(5) {
            match self.rng.below(7) {
                0 => s.push_str(self.rng.pick(DQ_ESC)),
                1 => {
                    let p = self.param();
                    s.push_str(&p);
                }
                _ => s.push(char::from(self.rng.pick(DQ))),
            }
        }
        s.push('"');
        s
    }

    fn piece(&mut self) -> String {
        if self.rng.one_in(100) {
            return self.rng.pick(RISKY).to_string();
        }
        match self.rng.below(10) {
            0..=3 => self.rng.pick(BARE).to_string(),
            4..=5 => self.sq(),
            6..=8 => self.dq(),
            _ => self.rng.pick(&["''", "\"\""]).to_string(),
        }
    }

    fn word(&mut self) -> String {
        if self.in_func && self.rng.one_in(15) {
            return "\"$@\"".into();
        }
        let mut w = String::new();
        for _ in 0..1 + self.rng.below(3) {
            w.push_str(&self.piece());
        }
        w
    }

    fn words(&mut self, max: usize) -> String {
        let mut s = String::new();
        for _ in 0..self.rng.below(max + 1) {
            s.push(' ');
            if self.rng.one_in(10) {
                s.push('\t');
            }
            s.push_str(&self.word());
        }
        s
    }

    fn arith(&mut self) -> String {
        let atom = |g: &mut Gen| -> String {
            if g.rng.one_in(3) && !g.vars.is_empty() {
                g.var().to_string()
            } else {
                g.rng.pick(&["0", "1", "2", "7", "10"]).to_string()
            }
        };
        let mut s = atom(self);
        for _ in 0..self.rng.below(3) {
            s.push_str(
                self.rng
                    .pick(&[" + ", " - ", " * ", " > ", " == ", "+", " % 3 + "]),
            );
            s.push_str(&atom(self));
        }
        s
    }

    fn tool(&mut self) -> String {
        match self.rng.below(16) {
            0..=5 => format!("cat --{}", self.words(4)),
            6 => format!("cat{}", self.words(2)),
            7 => format!("ls -l --{}", self.words(2)),
            8 => format!("wc -l --{}", self.words(2)),
            9 => format!("head -n 2 --{}", self.words(2)),
            10 => "true".into(),
            11 => "false".into(),
            12 => format!(
                "systemctl restart {}",
                self.rng
                    .pick(&["app", "app.service", "'web'", "\"db.service\""])
            ),
            // Tools that read: a written path must be absolute, which
            // the words here seldom are, and how a word is split does
            // not depend on what the tool does with it.
            13 => format!("stat -L -- {}{}", self.word(), self.words(1)),
            14 => format!("sha256sum -- {}{}", self.word(), self.words(1)),
            _ => format!(
                "grep -e {} -- {}{}",
                self.word(),
                self.word(),
                self.words(1)
            ),
        }
    }

    fn command(&mut self) -> String {
        match self.rng.below(20) {
            0..=10 => self.tool(),
            11 => format!("[ -n {} ]", self.word()),
            12 => format!("test -z {}", self.word()),
            // The right side quoted, as the parser wants.
            13 => {
                let (l, r) = (
                    self.word(),
                    if self.rng.one_in(2) {
                        self.sq()
                    } else {
                        self.dq()
                    },
                );
                format!("[[ {l} {} {r} ]]", self.rng.pick(&["==", "!="]))
            }
            14 => format!("[[ -n {} && -z {} ]]", self.word(), self.word()),
            // Not empty: the walker does not model a file test on "".
            15 => format!("[[ -f {} ]]", self.rng.pick(BARE)),
            16 => format!("(( {} ))", self.arith()),
            _ if !self.funcs.is_empty() && !self.in_func => {
                let f = self.funcs[self.rng.below(self.funcs.len())].clone();
                // Two arguments at least: the bodies read `$1` and `${2}`.
                format!("{f} {} {}{}", self.word(), self.word(), self.words(1))
            }
            _ => self.tool(),
        }
    }

    fn assignment(&mut self) -> String {
        let v = self.rng.pick(VARS);
        let value = match self.rng.below(8) {
            0 => format!("\"$({})\"", self.pipeline_text()),
            1 => format!("\"$(({}))\"", self.arith()),
            2 => String::new(),
            _ => self.word(),
        };
        let local = self.in_func;
        self.vars.insert(v);
        if local {
            format!("local {v}={value}")
        } else {
            format!("{v}={value}")
        }
    }

    fn pipeline_text(&mut self) -> String {
        let mut s = self.command();
        for _ in 0..self.rng.below(2) {
            s.push_str(" | ");
            s.push_str(&self.tool());
        }
        s
    }

    fn list(&mut self) -> String {
        if self.rng.one_in(4) {
            return self.assignment();
        }
        let mut s = String::new();
        if self.rng.one_in(10) {
            s.push_str("! ");
        }
        s.push_str(&self.member());
        for _ in 0..self.rng.below(3) {
            s.push_str(self.rng.pick(&[" && ", " || ", " &&\n", "||"]));
            s.push_str(&self.member());
        }
        s
    }

    /// A pipeline of an and-or list. Redirections only on a pipeline of one
    /// command: inside a longer one, the order in which the members write to
    /// stderr is not fixed, and the walker does not model it.
    fn member(&mut self) -> String {
        if self.rng.one_in(8) {
            let r = self.rng.pick(&[" 2>&1", " >&2"]);
            format!("{}{r}", self.tool())
        } else {
            self.pipeline_text()
        }
    }

    fn body(&mut self, n: usize) -> String {
        let mut s = String::new();
        for _ in 0..1 + self.rng.below(n) {
            s.push_str("  ");
            s.push_str(&self.stmt());
            s.push('\n');
        }
        s
    }

    fn stmt(&mut self) -> String {
        if self.depth >= 3 {
            return self.list();
        }
        self.depth += 1;
        let s = match self.rng.below(12) {
            0 => format!("if {}; then\n{}fi", self.list(), self.body(2)),
            1 => format!(
                "if {}; then\n{}else\n{}fi",
                self.list(),
                self.body(2),
                self.body(2)
            ),
            2 => {
                let v = self.rng.pick(VARS);
                // A function may only assign its local variables.
                let decl = if self.in_func {
                    format!("local {v}=''\n  ")
                } else {
                    String::new()
                };
                self.vars.insert(v);
                format!(
                    "{decl}for {v} in{}; do\n{}done",
                    self.words(3),
                    self.body(2)
                )
            }
            3 => {
                let w = self.word();
                let p1 = self.sq();
                format!(
                    "case {w} in\n  {p1}) {} ;;\n  *) {} ;;\nesac",
                    self.list(),
                    self.list()
                )
            }
            4 => format!("until true; do\n{}done", self.body(1)),
            5 if self.in_func => format!("return {}", self.rng.pick(&["0", "1", "\"$?\""])),
            _ => self.list(),
        };
        self.depth -= 1;
        s
    }

    fn script(&mut self) -> String {
        self.vars.clear();
        self.funcs.clear();
        let mut s = String::new();
        if self.rng.one_in(6) {
            s.push_str("set -euo pipefail\n");
        }
        if self.rng.one_in(8) {
            s.push_str("# a comment 'with' \"quotes\" $x\n");
        }
        for k in 0..self.rng.below(3) {
            let name = format!("fn_{k}");
            self.in_func = true;
            let saved = self.vars.clone();
            let body = self.body(3);
            self.vars = saved;
            self.in_func = false;
            writeln!(s, "{name}() {{\n{body}}}").unwrap();
            self.funcs.push(name);
        }
        for _ in 0..1 + self.rng.below(5) {
            s.push_str(&self.stmt());
            s.push_str(self.rng.pick(SEPS));
        }
        if self.rng.one_in(10) {
            s.push_str("exit 0\n");
        }
        s
    }
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

fn argvs(records: &[Rec]) -> Vec<Vec<String>> {
    records
        .iter()
        .map(|r| {
            r.argv
                .iter()
                .map(|a| String::from_utf8_lossy(a).to_string())
                .collect()
        })
        .collect()
}

/// A control script, the recorder calls it must make, and texts its
/// stderr must hold.
type Control = (
    &'static str,
    &'static [&'static [&'static str]],
    &'static [&'static str],
);

/// Checks the prelude itself: the ways out are recorded or refused.
fn controls(bash: &Path, base: &Path) -> Vec<String> {
    let d = Dirs::new(base.join("controls"));
    // (script, the recorder calls, text stderr must hold). A failed
    // assignment to a read-only variable ends the script, so those come
    // last or alone. `|| k=1` keeps `set -e` from ending it earlier.
    let cases: &[Control] = &[
        (
            "eval 'cat -- x'\nbuiltin eval y\ncommand ls\nexec ls\nenable -n cat\n\
             nosuchname q || k=1\n/nonexistent-pezate/tool || k=1\nset -o posix\neval z\n\
             exec ls\ncat -- end\nPATH=nowhere\ncat -- never\n",
            &[
                &["eval", "cat -- x"],
                &["builtin", "eval", "y"],
                &["command", "ls"],
                &["exec", "ls"],
                &["enable", "-n", "cat"],
                &["not-found:nosuchname", "q"],
                &["eval", "z"],
                &["exec", "ls"],
                &["cat", "--", "end"],
            ],
            &[
                "/nonexistent-pezate/tool: restricted: cannot specify `/' in command names",
                "PATH: readonly variable",
            ],
        ),
        (
            "BASH_CMDS[cat]=/nonexistent-pezate/tool\ncat -- after\n",
            &[&["cat", "--", "after"]],
            &["/nonexistent-pezate/tool: restricted"],
        ),
        (
            "hash -p /nonexistent-pezate/tool cat\ncat -- end\n",
            &[
                &["hash", "-p", "/nonexistent-pezate/tool", "cat"],
                &["cat", "--", "end"],
            ],
            &[],
        ),
    ];
    let mut failures = Vec::new();
    for (script, want, needles) in cases {
        let r = match run_bash(bash, &d, script.as_bytes(), true) {
            Ok(r) => r,
            Err(e) => {
                failures.push(format!("control {script:?}: {e}"));
                continue;
            }
        };
        let got = argvs(&r.records);
        if got != *want {
            failures.push(format!(
                "control {script:?}: recorder calls {got:?}, expected {want:?}"
            ));
        }
        let err = String::from_utf8_lossy(&r.stderr);
        for needle in *needles {
            if !err.contains(needle) {
                failures.push(format!(
                    "control {script:?}: stderr lacks {needle:?}: {err:?}"
                ));
            }
        }
    }
    // A broken canonical text must be caught (the check compares something).
    let tree = parse(b"x='a b'\ncat -- \"$x\" c\n").unwrap();
    let canon = write_canon(&tree);
    let broken = canon.text.replace("\"${v1}\"", "${v1}");
    assert_ne!(broken, canon.text, "control: nothing to break");
    if let Verdict::Matched = check_tree(bash, &d, canon.text.as_bytes(), &tree, broken.as_bytes())
    {
        failures.push("control: an unquoted canonical value was not caught".into());
    }
    failures
}

/// A new folder of mode 0700 under cargo's temporary folder for tests,
/// with a name that is not guessed in advance (process id and clock), made
/// with `create_dir` so that an existing path is never reused. `None` if
/// the path has characters a script word cannot hold.
fn temp_base(tag: &str) -> Option<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let plain = root.to_str().is_some_and(|s| {
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._/+-".contains(&c))
    });
    if !plain {
        return None;
    }
    fs::create_dir_all(root).unwrap();
    for k in 0..100u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let base = root.join(format!(
            "pezate-l3-bash-argv-{tag}-{}-{nanos:09}-{k}",
            std::process::id()
        ));
        match fs::DirBuilder::new().mode(0o700).create(&base) {
            Ok(()) => return Some(base),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("cannot make {}: {e}", base.display()),
        }
    }
    panic!("no new temporary folder after 100 tries");
}

/// bash, a fresh temporary folder, and the prelude controls passed. Panics
/// before any corpus input runs if a control fails: the walls the safety
/// argument rests on would not be known to hold. `None` (skip) without bash.
fn ready(tag: &str) -> Option<(PathBuf, PathBuf)> {
    let Some(bash) = find_bash() else {
        println!("bash_argv_diff: SKIPPED: bash is not installed; nothing was compared");
        return None;
    };
    let Some(base) = temp_base(tag) else {
        println!("bash_argv_diff: SKIPPED: the temporary folder has unusual characters");
        return None;
    };
    match netns() {
        Some(_) => println!("bash_argv_diff: network: none (unshare --user --net)"),
        None => println!("bash_argv_diff: network: NOT isolated (unshare not usable here)"),
    }
    let failures = controls(&bash, &base);
    if !failures.is_empty() {
        let _ = fs::remove_dir_all(&base);
        panic!(
            "prelude controls failed; no corpus input was run:\n{}",
            failures.join("\n")
        );
    }
    Some((bash, base))
}

#[derive(Default)]
struct Tally {
    refused: usize,
    reasons: BTreeMap<&'static str, usize>,
    matched: usize,
    unmodelled: Vec<String>,
    diverged: Vec<String>,
}

fn run_all(bash: &Path, base: &Path, inputs: &[(String, Vec<u8>)]) -> Tally {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<Vec<(usize, Verdict)>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..WORKERS)
            .map(|w| {
                let next = &next;
                s.spawn(move || {
                    let d = Dirs::new(base.join(format!("w{w}")));
                    let mut out = Vec::new();
                    loop {
                        let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((_, input)) = inputs.get(k) else {
                            break;
                        };
                        out.push((k, check(bash, &d, input)));
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut all: BTreeMap<usize, Verdict> = results.into_iter().flatten().collect();
    let mut t = Tally::default();
    for (k, (name, input)) in inputs.iter().enumerate() {
        let shown = || format!("{name}:\n{}", String::from_utf8_lossy(input));
        match all.remove(&k).unwrap() {
            Verdict::Refused(code) => {
                t.refused += 1;
                *t.reasons.entry(code).or_default() += 1;
            }
            Verdict::Matched => t.matched += 1,
            Verdict::Unmodelled(why) => t.unmodelled.push(format!("{why}: {}", shown())),
            Verdict::Diverged(what) => t.diverged.push(format!("{}\n  -> {what}", shown())),
        }
    }
    t
}

#[test]
fn accepted_scripts_split_like_bash() {
    let Some((bash, base)) = ready("main") else {
        return;
    };
    let mut failures = Vec::new();

    let mut inputs: Vec<(String, Vec<u8>)> = FIXED
        .iter()
        .enumerate()
        .map(|(k, s)| (format!("fixed {k}"), s.as_bytes().to_vec()))
        .collect();
    let n_fixed = inputs.len();
    let files = corpus_files();
    let n_files = files.len();
    inputs.extend(files.into_iter().map(|(n, b)| (format!("corpus {n}"), b)));
    let seed = env_u64("L3_BASH_ARGV_SEED").unwrap_or(DEFAULT_SEED);
    let iters = env_u64("L3_BASH_ARGV_ITERS").unwrap_or(DEFAULT_ITERS);
    let mut g = Gen {
        rng: Rng(seed),
        vars: BTreeSet::new(),
        funcs: Vec::new(),
        in_func: false,
        depth: 0,
    };
    for k in 0..iters {
        inputs.push((format!("seed {seed:#x} case {k}"), g.script().into_bytes()));
    }

    let start = Instant::now();
    let t = run_all(&bash, &base, &inputs);
    let _ = fs::remove_dir_all(&base);
    println!(
        "bash_argv_diff: {} inputs ({n_fixed} fixed, {n_files} corpus files, {iters} generated, \
         seed {seed:#x}): {} accepted, {} refused; {} matched the parser exactly, {} not \
         modelled (runs compared with each other), {} diverged; {:.1?}",
        inputs.len(),
        inputs.len() - t.refused,
        t.refused,
        t.matched,
        t.unmodelled.len(),
        t.diverged.len(),
        start.elapsed()
    );
    let mut reasons: Vec<_> = t.reasons.iter().collect();
    reasons.sort_by(|a, b| b.1.cmp(a.1));
    let top: Vec<String> = reasons
        .iter()
        .take(12)
        .map(|(c, n)| format!("{c} {n}"))
        .collect();
    println!("bash_argv_diff: most common refusals: {}", top.join(", "));
    for u in &t.unmodelled {
        println!("bash_argv_diff: not modelled: {u}");
    }
    let accepted = inputs.len() - t.refused;
    if t.unmodelled.len() * 100 > accepted * MAX_UNMODELLED_PERCENT {
        failures.push(format!(
            "{} of {accepted} accepted inputs not modelled, over \
             {MAX_UNMODELLED_PERCENT}% (MAX_UNMODELLED_PERCENT)",
            t.unmodelled.len()
        ));
    }
    if accepted * 10 < inputs.len() {
        failures.push("fewer than one input in ten was accepted".into());
    }
    failures.extend(t.diverged);
    for f in &failures {
        println!("bash_argv_diff: FAIL: {f}");
    }
    assert!(failures.is_empty(), "{} failure(s)", failures.len());
}

/// Unary operators of bash's `[[ ]]`, beyond the parser's own.
const OTHER_UNARY: &[&str] = &[
    "-a", "-b", "-c", "-g", "-h", "-k", "-p", "-t", "-u", "-w", "-x", "-O", "-G", "-S", "-N", "-o",
    "-v", "-R",
];

/// Divergence 1, fixed: these were accepted, and bash refused the test as a
/// syntax error. Now the parser refuses them too.
#[test]
fn unquoted_unary_operator_word_left_of_string_test_is_refused() {
    let mut cases: Vec<String> = vec![
        "[[ -x == 'b' ]] || cat -- no\n".into(),
        "[[ -a != 'b' ]] && cat -- yes\n".into(),
        "[[ -v == \"b\" ]] || cat -- no\n".into(),
        "x=1\n[[ -w == \"$x\" ]] || cat -- no\n".into(),
        "if [[ 'a' == 'a' && -G != 'c' ]]; then cat -- yes; fi\n".into(),
        "f() {\n  [[ ! -o == \"$1\" ]]\n}\nf a\n".into(),
    ];
    for op in OTHER_UNARY {
        cases.push(format!("[[ {op} == 'b' ]] || cat -- no\n"));
    }
    for c in &cases {
        match parse(c.as_bytes()) {
            Err(e) if e.code() == "test_operator" => {}
            Err(e) => panic!("{c:?}: refused as {}, expected test_operator", e.code()),
            Ok(_) => panic!("{c:?}: accepted"),
        }
    }
}

/// The same words, quoted, or on the right (where the parser wants them
/// quoted anyway), or under `[` and `test`, are plain operands to bash and
/// to the parser: they must be accepted and split like bash.
#[test]
fn quoted_unary_operator_words_agree_with_bash() {
    let Some((bash, base)) = ready("unary") else {
        return;
    };
    let d = Dirs::new(base.join("u"));
    let mut cases: Vec<String> = Vec::new();
    for op in OTHER_UNARY {
        cases.push(format!("[[ {op}'' == 'b' ]] || cat -- no {op}\n"));
        cases.push(format!("[[ '{op}' != 'b' ]] && cat -- yes\n"));
        cases.push(format!("[[ \"{op}\" == '{op}' ]] && cat -- same\n"));
        cases.push(format!("[[ 'a' == '{op}' ]] || cat -- right\n"));
        cases.push(format!(
            "[[ 'a' != \"{op}\" && {op}'' == '{op}' ]] && cat -- both\n"
        ));
        cases.push(format!(
            "x='{op}'\n[[ \"$x\" == '{op}' ]] && cat -- \"$x\"\n"
        ));
        cases.push(format!("[ {op} == 'b' ] || cat -- bracket\n"));
        cases.push(format!("test {op} != 'b' && cat -- builtin\n"));
    }
    let mut failures = Vec::new();
    for c in &cases {
        match check(&bash, &d, c.as_bytes()) {
            Verdict::Matched => {}
            Verdict::Refused(code) => failures.push(format!("{c:?}: refused ({code})")),
            Verdict::Unmodelled(w) => failures.push(format!("{c:?}: not modelled: {w}")),
            Verdict::Diverged(w) => failures.push(format!("{c:?}: {w}")),
        }
    }
    let _ = fs::remove_dir_all(&base);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A log without the prelude's two markers is a failure, never an empty run.
#[test]
fn a_log_without_the_prelude_markers_does_not_decode() {
    let rec = b"R\x002\0cat\0x\x000\0\x000\0";
    assert!(decode(b"").is_err());
    assert!(decode(rec).is_err());
    let begun = [format!("{MARK_BEGIN}\0").as_bytes(), rec].concat();
    assert!(decode(&begun).is_err());
    let full = [format!("{MARK_BEGIN}\0{MARK_READY}\0").as_bytes(), rec].concat();
    assert_eq!(decode(&full).unwrap().len(), 1);
}
