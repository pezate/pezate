// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The differential test against real bash.
//!
//! For every accepted corpus case with a canonical output, the original
//! script and its canonical form (with its data sections in a folder named
//! by `PEZATE_DATA`) are both run by bash, and must do the same thing:
//!
//! 1. **Original against canon.** Every tool is a fake command on `PATH`
//!    (this test binary, under the tool's name; `true`, `false`, `test` and
//!    `[` are shadowed too, with `enable -n` from `BASH_ENV`). Each fake
//!    appends one record to a log: its argv (NUL-separated), the exported
//!    variables `export` may set, everything it read on stdin, and its exit
//!    status. The logs, what bash printed, its exit status and the files the
//!    redirections left behind must be equal.
//! 2. **Against the model.** A small walker over the parsed tree
//!    (`bash_diff/model.rs`) predicts the same things; the runs must match
//!    it. The fakes are fixed, so the walker follows every branch: once with
//!    every fake succeeding, once with each fake failing on its odd calls
//!    (which reaches the `else` branches and the exits of `set -e`). Where
//!    the walker gives up, only (1) is compared, and the summary says why.
//! 3. **Here-documents.** The bytes `tee` or `cat` read must be exactly the
//!    data section. This follows from (2), and is also checked on its own.
//!
//! **Isolation.** Bash runs with an empty environment (as `env -i`) plus a
//! fixed one: `PATH` is the fake folder only; `HOME`, `TMPDIR` and
//! `PEZATE_DATA` are temporary folders; `LANG=C`. The working directory is
//! an empty temporary folder. Every absolute path in both scripts (outside
//! here-document bodies, except `/dev/null`) is moved under the temporary
//! folder of the case by one fixed prefix, the same way in both, so bash
//! itself never opens a real system path; the canonical form of the mapped
//! script must equal the golden canonical output once the prefix is taken
//! out again. When `bwrap` is on `PATH` and works without privileges, every
//! run is also inside bubblewrap: a new root with `/usr` read-only, the
//! temporary folder the only writable place, no network. Without it, a run
//! whose redirections the walker could not check to stay in the temporary
//! folder is skipped, and the summary says so; set
//! `PEZATE_BASH_DIFF_REQUIRE_BWRAP=1` to fail instead. If `bash` is missing,
//! the whole test is skipped with a message.
//!
//! Every run prints how many runs were skipped or compared without the
//! model, and the test fails when that is above `MAX_NOT_FULLY_CHECKED`
//! (a constant here, 0 today; not settable from the environment).
//!
//! This file is its own `main` (`harness = false`): the same binary is the
//! fake command.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "bash_diff/model.rs"]
mod model;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use model::{Mode, Outcome, Rec, Setup, Stop, ENV_NAMES};
use pezate_l3_parse::{parse, write_canon, Canon, Reason, TOOLS};

const ENV_LOG: &str = "PEZATE_DIFF_LOG";
const ENV_STATE: &str = "PEZATE_DIFF_STATE";
const ENV_MODE: &str = "PEZATE_DIFF_MODE";
const ENV_REQUIRE_BWRAP: &str = "PEZATE_BASH_DIFF_REQUIRE_BWRAP";

/// Builtins that are shadowed by fakes, so that they are traced.
const SHADOWED: &[&str] = &["true", "false", "test", "["];

const RUN_TIMEOUT: Duration = Duration::from_secs(20);

/// The most runs that may be skipped or compared without the model (the
/// walker gave up). Today's corpus has none. Raise it only here, by review,
/// never from the environment: a growing number means the check is quietly
/// covering less.
const MAX_NOT_FULLY_CHECKED: usize = 0;

fn main() {
    if let Some(log) = std::env::var_os(ENV_LOG) {
        fake(PathBuf::from(log));
    }
    // `cargo test -- --list` and filters are not used here.
    if std::env::args().any(|a| a == "--list") {
        return;
    }
    let failures = Harness::run();
    if failures > 0 {
        eprintln!("bash_diff: {failures} failure(s)");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// The fake command
// ---------------------------------------------------------------------------

fn put(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&u32::try_from(field.len()).unwrap().to_le_bytes());
    out.extend_from_slice(field);
}

fn encode(r: &Rec) -> Vec<u8> {
    let mut argv = Vec::new();
    for a in &r.argv {
        argv.extend_from_slice(a);
        argv.push(0);
    }
    let mut env = Vec::new();
    for (k, v) in &r.env {
        env.extend_from_slice(format!("{k}={v}").as_bytes());
        env.push(0);
    }
    let mut out = b"REC1".to_vec();
    put(&mut out, &argv);
    put(&mut out, &env);
    put(&mut out, &r.stdin);
    put(&mut out, r.status.to_string().as_bytes());
    out
}

fn decode(mut b: &[u8]) -> Result<Vec<Rec>, String> {
    fn take<'a>(b: &mut &'a [u8]) -> Result<&'a [u8], String> {
        if b.len() < 4 {
            return Err("truncated length".into());
        }
        let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if b.len() < 4 + n {
            return Err("truncated field".into());
        }
        let f = &b[4..4 + n];
        *b = &b[4 + n..];
        Ok(f)
    }
    let split = |f: &[u8]| -> Vec<Vec<u8>> {
        f.split(|c| *c == 0)
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>()
            .split_last()
            .map(|(_, init)| init.to_vec())
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    while !b.is_empty() {
        if !b.starts_with(b"REC1") {
            return Err("bad record start".into());
        }
        b = &b[4..];
        let argv = split(take(&mut b)?);
        let env = split(take(&mut b)?)
            .into_iter()
            .map(|kv| {
                let kv = String::from_utf8_lossy(&kv).to_string();
                let (k, v) = kv.split_once('=').unwrap_or((&kv, ""));
                (k.to_string(), v.to_string())
            })
            .collect();
        let stdin = take(&mut b)?.to_vec();
        let status = String::from_utf8_lossy(take(&mut b)?)
            .parse()
            .map_err(|_| "bad status".to_string())?;
        out.push(Rec {
            argv,
            env,
            stdin,
            status,
        });
    }
    Ok(out)
}

/// Runs as a fake command: read all of stdin first (so that the members
/// of a pipeline log in order), log one record in one write, print the
/// fixed output and exit with the fixed status.
fn fake(log: PathBuf) -> ! {
    let mut argv: Vec<Vec<u8>> = std::env::args_os().map(OsString::into_vec).collect();
    if let Some(first) = argv.first_mut() {
        let base = first.rsplit(|c| *c == b'/').next().unwrap_or(&[]).to_vec();
        *first = base;
    }
    let name = String::from_utf8_lossy(argv.first().map_or(&[][..], |v| v)).to_string();
    let mut stdin = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut stdin);
    let mode = std::env::var(ENV_MODE)
        .ok()
        .and_then(|m| Mode::from_str(&m))
        .unwrap_or(Mode::Ok);
    let state = PathBuf::from(std::env::var_os(ENV_STATE).unwrap_or_default());
    let hex: String = name.bytes().fold(String::new(), |mut s, b| {
        s.push_str(&format!("{b:02x}"));
        s
    });
    let counter = state.join(format!("count-{hex}"));
    let k: u64 = fs::read_to_string(&counter)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let _ = fs::write(&counter, (k + 1).to_string());
    let status = model::status_for(mode, &name, k);
    let env = ENV_NAMES
        .iter()
        .filter_map(|n| std::env::var(n).ok().map(|v| (n.to_string(), v)))
        .collect();
    let rec = encode(&Rec {
        argv,
        env,
        stdin,
        status,
    });
    if let Ok(mut f) = fs::OpenOptions::new().append(true).create(true).open(&log) {
        let _ = f.write_all(&rec);
    }
    let (out, err) = model::fake_output(&name);
    {
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(&out);
        let _ = o.flush();
    }
    let _ = std::io::stderr().lock().write_all(&err);
    std::process::exit(status);
}

// ---------------------------------------------------------------------------
// Path mapping
// ---------------------------------------------------------------------------

/// Characters after which a `/` starts a path.
fn starts_path_after(c: u8) -> bool {
    matches!(
        c,
        b' ' | b'\t' | b'=' | b'\'' | b'"' | b';' | b'|' | b'&' | b'(' | b'<' | b'>'
    )
}

fn ends_word(c: Option<&u8>) -> bool {
    match c {
        None => true,
        Some(c) => matches!(
            c,
            b' ' | b'\t' | b'\'' | b'"' | b';' | b'|' | b'&' | b')' | b'<' | b'>'
        ),
    }
}

/// Puts `prefix` before every absolute path of a script: a `/` at the start
/// of a line or after one of [`starts_path_after`], except `/dev/null` and
/// a first line `#!`. Here-document bodies (after `<<'DELIM'`) are copied
/// unchanged.
fn map_paths(src: &str, prefix: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<String> = Vec::new();
    for (n, line) in src.split_inclusive('\n').enumerate() {
        let text = line.strip_suffix('\n').unwrap_or(line);
        if let Some(delim) = pending.first() {
            if text == delim {
                pending.remove(0);
            }
            out.push_str(line);
            continue;
        }
        if n == 0 && text.starts_with("#!") {
            out.push_str(line);
            continue;
        }
        let b = line.as_bytes();
        for (i, c) in b.iter().enumerate() {
            if *c == b'/' && (i == 0 || starts_path_after(b[i - 1])) {
                let rest = &b[i..];
                let null = rest.starts_with(b"/dev/null") && ends_word(rest.get(9));
                if !null {
                    out.push_str(prefix);
                }
            }
            out.push(char::from(*c));
        }
        // Here-documents that start on this line.
        let mut rest = text;
        while let Some(at) = rest.find("<<'") {
            let after = &rest[at + 3..];
            match after.find('\'') {
                Some(end) => {
                    pending.push(after[..end].to_string());
                    rest = &after[end + 1..];
                }
                None => break,
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Sandbox and runs
// ---------------------------------------------------------------------------

enum Sandbox {
    Bwrap(PathBuf),
    None(String),
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn find_bash() -> Option<PathBuf> {
    ["/usr/bin/bash", "/bin/bash"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .or_else(|| find_in_path("bash"))
}

/// The bubblewrap arguments before the command: a new root with the system
/// read-only, `base` (the temporary folder) and the test binary at their own
/// paths, nothing else writable, every namespace new (no network).
fn bwrap_args(base: &Path, exe: &Path, work: &Path) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    let mut push = |s: &[&std::ffi::OsStr]| a.extend(s.iter().map(|x| x.to_os_string()));
    push(&[
        "--unshare-all".as_ref(),
        "--die-with-parent".as_ref(),
        "--new-session".as_ref(),
        "--ro-bind".as_ref(),
        "/usr".as_ref(),
        "/usr".as_ref(),
    ]);
    for top in ["/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"] {
        let p = Path::new(top);
        if let Ok(target) = fs::read_link(p) {
            push(&["--symlink".as_ref(), target.as_os_str(), p.as_os_str()]);
        } else if p.is_dir() {
            push(&["--ro-bind".as_ref(), p.as_os_str(), p.as_os_str()]);
        }
    }
    push(&[
        "--ro-bind-try".as_ref(),
        "/etc/ld.so.cache".as_ref(),
        "/etc/ld.so.cache".as_ref(),
        "--dev".as_ref(),
        "/dev".as_ref(),
        "--tmpfs".as_ref(),
        "/tmp".as_ref(),
        "--bind".as_ref(),
        base.as_os_str(),
        base.as_os_str(),
        "--ro-bind".as_ref(),
        exe.as_os_str(),
        exe.as_os_str(),
        "--chdir".as_ref(),
        work.as_os_str(),
        "--clearenv".as_ref(),
    ]);
    a
}

impl Sandbox {
    fn detect(bash: &Path, base: &Path, exe: &Path) -> Sandbox {
        let Some(bwrap) = find_in_path("bwrap") else {
            return Sandbox::None("bwrap not found on PATH".into());
        };
        let mut cmd = Command::new(&bwrap);
        cmd.env_clear()
            .args(bwrap_args(base, exe, base))
            .arg("--")
            .arg(bash)
            .args(["--noprofile", "--norc", "-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match cmd.output() {
            Ok(o) if o.status.success() => Sandbox::Bwrap(bwrap),
            Ok(o) => Sandbox::None(format!(
                "bwrap does not work without privileges here: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => Sandbox::None(format!("bwrap could not start: {e}")),
        }
    }

    fn is_bwrap(&self) -> bool {
        matches!(self, Sandbox::Bwrap(_))
    }
}

/// The folders and files of one case. Everything is under `dir`.
struct CaseDirs {
    dir: PathBuf,
    root: PathBuf,
    work: PathBuf,
    home: PathBuf,
    tmp: PathBuf,
    data: PathBuf,
    state: PathBuf,
    log: PathBuf,
    script: PathBuf,
    preamble: PathBuf,
    out: PathBuf,
    err: PathBuf,
}

impl CaseDirs {
    fn new(dir: PathBuf) -> CaseDirs {
        CaseDirs {
            root: dir.join("root"),
            work: dir.join("work"),
            home: dir.join("home"),
            tmp: dir.join("tmp"),
            data: dir.join("data"),
            state: dir.join("state"),
            log: dir.join("log"),
            script: dir.join("script.sh"),
            preamble: dir.join("preamble.sh"),
            out: dir.join("stdout"),
            err: dir.join("stderr"),
            dir,
        }
    }

    /// Empties the case folder and lays out one run.
    fn reset(&self, script: &[u8], canon: &Canon, setup: &Setup) {
        let _ = fs::remove_dir_all(&self.dir);
        for d in [
            &self.root,
            &self.work,
            &self.home,
            &self.tmp,
            &self.data,
            &self.state,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let shadow = format!("enable -n {}\n", SHADOWED.join(" "));
        fs::write(&self.preamble, shadow).unwrap();
        fs::write(&self.script, script).unwrap();
        for d in &canon.data {
            fs::write(self.data.join(d.name()), &d.bytes).unwrap();
        }
        for d in &setup.dirs {
            assert!(d.starts_with(&self.dir), "setup outside the case folder");
            fs::create_dir_all(d).unwrap();
        }
        for (f, bytes) in &setup.files {
            assert!(f.starts_with(&self.dir), "setup outside the case folder");
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, bytes).unwrap();
        }
    }
}

/// What one bash run did.
#[derive(Debug, PartialEq, Eq)]
struct Actual {
    records: Vec<Rec>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: i32,
    files: BTreeMap<PathBuf, Vec<u8>>,
}

fn walk_files(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd {
        let p = e.unwrap().path();
        let meta = fs::symlink_metadata(&p).unwrap();
        if meta.is_dir() {
            walk_files(&p, out);
        } else {
            // A symbolic link would show as its target text; none is made.
            out.insert(p.clone(), fs::read(&p).unwrap_or_default());
        }
    }
}

fn wait_with_timeout(child: &mut std::process::Child) -> Result<ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return Ok(s),
            Ok(None) if start.elapsed() > RUN_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("bash ran over {RUN_TIMEOUT:?}"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(2)),
            Err(e) => return Err(e.to_string()),
        }
    }
}

struct Env<'a> {
    bash: &'a Path,
    exe: &'a Path,
    base: &'a Path,
    fake_dir: &'a Path,
    sandbox: &'a Sandbox,
}

impl Env<'_> {
    fn run(&self, c: &CaseDirs, mode: Mode) -> Result<Actual, String> {
        let vars: Vec<(&str, OsString)> = vec![
            ("PATH", self.fake_dir.into()),
            ("HOME", c.home.clone().into()),
            ("LANG", "C".into()),
            ("TMPDIR", c.tmp.clone().into()),
            ("PEZATE_DATA", c.data.clone().into()),
            ("BASH_ENV", c.preamble.clone().into()),
            (ENV_LOG, c.log.clone().into()),
            (ENV_STATE, c.state.clone().into()),
            (ENV_MODE, mode.as_str().into()),
        ];
        let bash_args: Vec<OsString> = ["--noprofile", "--norc", "-e", "-u", "-o", "pipefail"]
            .iter()
            .map(OsString::from)
            .chain([c.script.clone().into()])
            .collect();
        let mut cmd = match self.sandbox {
            Sandbox::Bwrap(bwrap) => {
                let mut cmd = Command::new(bwrap);
                cmd.args(bwrap_args(self.base, self.exe, &c.work));
                for (k, v) in &vars {
                    cmd.arg("--setenv").arg(k).arg(v);
                }
                cmd.arg("--").arg(self.bash).args(&bash_args);
                cmd
            }
            Sandbox::None(_) => {
                let mut cmd = Command::new(self.bash);
                cmd.env_clear()
                    .args(&bash_args)
                    .envs(vars.iter().map(|(k, v)| (*k, v)));
                cmd
            }
        };
        if self.sandbox.is_bwrap() {
            // bwrap itself gets no environment; it sets the one of bash.
            cmd.env_clear();
        }
        cmd.current_dir(&c.work)
            .stdin(Stdio::null())
            .stdout(fs::File::create(&c.out).unwrap())
            .stderr(fs::File::create(&c.err).unwrap());
        let mut child = cmd.spawn().map_err(|e| format!("cannot start bash: {e}"))?;
        let status = wait_with_timeout(&mut child)?;
        let status = match status.code() {
            Some(n) => n,
            None => return Err(format!("bash ended by a signal: {status:?}")),
        };
        let mut files = BTreeMap::new();
        walk_files(&c.root, &mut files);
        walk_files(&c.work, &mut files);
        Ok(Actual {
            records: decode(&fs::read(&c.log).unwrap_or_default())?,
            stdout: fs::read(&c.out).unwrap(),
            stderr: fs::read(&c.err).unwrap(),
            status,
            files,
        })
    }
}

// ---------------------------------------------------------------------------
// Cases and comparison
// ---------------------------------------------------------------------------

struct Case {
    name: String,
    input: Vec<u8>,
}

fn corpus_cases() -> Vec<Case> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/accepted");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "sh"))
        .collect();
    files.sort();
    files
        .into_iter()
        .filter(|p| p.with_extension("canon").exists())
        .map(|p| Case {
            name: p.file_name().unwrap().to_string_lossy().to_string(),
            input: fs::read(&p).unwrap(),
        })
        .collect()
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

fn normalize_stderr(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let mut out = String::new();
    for line in s.split_inclusive('\n') {
        // "script.sh: line 12: ..." differs only in the line number.
        match line.find(": line ") {
            Some(at) => {
                let rest = &line[at + 7..];
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                out.push_str(&line[..at + 7]);
                out.push('N');
                out.push_str(&rest[digits..]);
            }
            None => out.push_str(line),
        }
    }
    out
}

/// What a run did, from bash or from the model.
struct View<'a> {
    records: &'a [Rec],
    stdout: &'a [u8],
    stderr: &'a [u8],
    status: i32,
    files: &'a BTreeMap<PathBuf, Vec<u8>>,
}

/// The differences between two runs, as lines; empty when equal.
fn diff(a_name: &str, a: View<'_>, b_name: &str, b: View<'_>, exact_stderr: bool) -> Vec<String> {
    let mut out = Vec::new();
    let n = a.records.len().max(b.records.len());
    for k in 0..n {
        let x = a.records.get(k);
        let y = b.records.get(k);
        if x != y {
            out.push(format!(
                "call {k}: {a_name} {} / {b_name} {}",
                x.map_or("-".into(), show_rec),
                y.map_or("-".into(), show_rec)
            ));
            break;
        }
    }
    if a.stdout != b.stdout {
        out.push(format!(
            "stdout: {a_name} {:?} / {b_name} {:?}",
            String::from_utf8_lossy(a.stdout),
            String::from_utf8_lossy(b.stdout)
        ));
    }
    let (ea, eb) = if exact_stderr {
        (
            String::from_utf8_lossy(a.stderr).to_string(),
            String::from_utf8_lossy(b.stderr).to_string(),
        )
    } else {
        (normalize_stderr(a.stderr), normalize_stderr(b.stderr))
    };
    if ea != eb {
        out.push(format!("stderr: {a_name} {ea:?} / {b_name} {eb:?}"));
    }
    if a.status != b.status {
        out.push(format!(
            "exit status: {a_name} {} / {b_name} {}",
            a.status, b.status
        ));
    }
    if a.files != b.files {
        let keys = |m: &BTreeMap<PathBuf, Vec<u8>>| -> Vec<String> {
            m.iter()
                .map(|(k, v)| format!("{}={:?}", k.display(), String::from_utf8_lossy(v)))
                .collect()
        };
        out.push(format!(
            "files: {a_name} {:?} / {b_name} {:?}",
            keys(a.files),
            keys(b.files)
        ));
    }
    out
}

fn actual_view(a: &Actual) -> View<'_> {
    View {
        records: &a.records,
        stdout: &a.stdout,
        stderr: &a.stderr,
        status: a.status,
        files: &a.files,
    }
}

fn model_view(m: &Outcome) -> View<'_> {
    View {
        records: &m.records,
        stdout: &m.stdout,
        stderr: &m.stderr,
        status: m.status,
        files: &m.files,
    }
}

#[derive(Default)]
struct Harness {
    failures: Vec<String>,
    /// (case, mode) compared with the model.
    with_model: usize,
    /// (case, mode, why) compared only original against canon.
    only_diff: Vec<String>,
    /// (case, mode, why) not run.
    skipped: Vec<String>,
    runs: usize,
    /// Fake calls logged over all runs.
    calls: usize,
}

fn stop_text(s: &Stop) -> String {
    match s {
        Stop::Unsupported(w) => w.clone(),
        Stop::Exit(n) => format!("exit {n}"),
        Stop::Return(n) => format!("return {n}"),
    }
}

impl Harness {
    fn run() -> usize {
        let Some(bash) = find_bash() else {
            println!("bash_diff: SKIPPED: bash is not installed; nothing was compared");
            return 0;
        };
        let base = std::env::temp_dir().join(format!("pezate-l3-bash-diff-{}", std::process::id()));
        let safe = base.to_str().is_some_and(|s| {
            s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._/+-".contains(&c))
        });
        if !safe {
            println!(
                "bash_diff: SKIPPED: the temporary folder {} has characters a script word \
                 cannot hold; set TMPDIR to a plain path",
                base.display()
            );
            return 0;
        }
        let exe = std::env::current_exe().unwrap();
        let _ = fs::remove_dir_all(&base);
        let fake_dir = base.join("fake");
        fs::create_dir_all(&fake_dir).unwrap();
        let names: std::collections::BTreeSet<&str> =
            TOOLS.iter().chain(SHADOWED).copied().collect();
        for name in names {
            std::os::unix::fs::symlink(&exe, fake_dir.join(name)).unwrap();
        }
        let sandbox = Sandbox::detect(&bash, &base, &exe);
        match &sandbox {
            Sandbox::Bwrap(p) => println!("bash_diff: sandbox: bubblewrap ({})", p.display()),
            Sandbox::None(why) => println!(
                "bash_diff: sandbox: NONE ({why}); runs whose redirections the model \
                 cannot keep inside the temporary folder are SKIPPED"
            ),
        }
        let mut h = Harness::default();
        if !sandbox.is_bwrap() && std::env::var_os(ENV_REQUIRE_BWRAP).is_some_and(|v| v == "1") {
            h.failures.push(format!(
                "{ENV_REQUIRE_BWRAP}=1, but bubblewrap cannot be used"
            ));
        }
        let env = Env {
            bash: &bash,
            exe: &exe,
            base: &base,
            fake_dir: &fake_dir,
            sandbox: &sandbox,
        };
        let cases = corpus_cases();
        for (k, case) in cases.iter().enumerate() {
            let dirs = CaseDirs::new(base.join(format!("c{k}")));
            h.case(&env, case, &dirs);
            h.syntax_check(&env, case, &dirs);
        }
        h.bash_facts(&env, &CaseDirs::new(base.join("facts")));
        h.controls(&env, &CaseDirs::new(base.join("controls")));
        let _ = fs::remove_dir_all(&base);

        println!(
            "bash_diff: {} cases, {} bash runs, {} fake calls; {} case/mode pairs matched \
             the model",
            cases.len(),
            h.runs,
            h.calls,
            h.with_model
        );
        let not_full = h.only_diff.len() + h.skipped.len();
        println!(
            "bash_diff: {not_full} run(s) skipped or not compared with the model \
             (maximum {MAX_NOT_FULLY_CHECKED})"
        );
        if not_full > MAX_NOT_FULLY_CHECKED {
            h.failures.push(format!(
                "{not_full} run(s) skipped or not compared with the model, over the \
                 maximum {MAX_NOT_FULLY_CHECKED} (MAX_NOT_FULLY_CHECKED in this file)"
            ));
        }
        for s in &h.only_diff {
            println!("bash_diff: original-vs-canon only: {s}");
        }
        for s in &h.skipped {
            println!("bash_diff: SKIPPED: {s}");
        }
        for f in &h.failures {
            println!("bash_diff: FAIL: {f}");
        }
        h.failures.len()
    }

    fn case(&mut self, env: &Env<'_>, case: &Case, dirs: &CaseDirs) {
        let name = &case.name;
        let tree = match parse(&case.input) {
            Ok(t) => t,
            Err(e) => {
                self.failures.push(format!("{name}: refused: {e}"));
                return;
            }
        };
        let golden = write_canon(&tree);
        let prefix = dirs.root.to_str().unwrap().to_string();
        let input = String::from_utf8(case.input.clone()).unwrap();
        let mapped = map_paths(&input, &prefix);
        let mapped_tree = match parse(mapped.as_bytes()) {
            Ok(t) => t,
            Err(e) => {
                self.skipped
                    .push(format!("{name}: the path-mapped script is refused: {e}"));
                return;
            }
        };
        let canon = write_canon(&mapped_tree);
        if canon.text.replace(&prefix, "") != golden.text || canon.data != golden.data {
            self.failures.push(format!(
                "{name}: the canonical form of the path-mapped script is not the golden one \
                 with the prefix"
            ));
            return;
        }

        // What to create beforehand: the union over both modes.
        let mut setup = Setup::default();
        for mode in Mode::ALL {
            if let Ok(s) = model::collect_setup(&mapped_tree, mode, &dirs.dir, &dirs.work) {
                setup.dirs.extend(s.dirs);
                setup.files.extend(s.files);
            }
        }
        let redirects = model::has_file_redirect(&mapped_tree);
        for mode in Mode::ALL {
            let what = format!("{name} [{}]", mode.as_str());
            let predicted = model::predict(&mapped_tree, mode, &dirs.dir, &dirs.work, &setup);
            if let Err(e) = &predicted {
                if redirects && !env.sandbox.is_bwrap() {
                    self.skipped.push(format!(
                        "{what}: redirects to files, and the model cannot follow it ({}), \
                         so it cannot be kept in the temporary folder without bubblewrap",
                        stop_text(e)
                    ));
                    continue;
                }
            }
            let orig = self.run_one(env, dirs, mapped.as_bytes(), &canon, &setup, mode);
            let can = self.run_one(env, dirs, canon.text.as_bytes(), &canon, &setup, mode);
            let (orig, can) = match (orig, can) {
                (Ok(o), Ok(c)) => (o, c),
                (Err(e), _) | (_, Err(e)) => {
                    self.failures.push(format!("{what}: {e}"));
                    continue;
                }
            };
            let d = diff(
                "original",
                actual_view(&orig),
                "canon",
                actual_view(&can),
                false,
            );
            if !d.is_empty() {
                self.failures.push(format!(
                    "{what}: bash runs differ:\n    {}",
                    d.join("\n    ")
                ));
                continue;
            }
            match predicted {
                Ok(m) => {
                    let d = diff("model", model_view(&m), "bash", actual_view(&can), true);
                    if !d.is_empty() {
                        self.failures.push(format!(
                            "{what}: bash differs from the model:\n    {}",
                            d.join("\n    ")
                        ));
                        continue;
                    }
                    self.check_data(&what, &m, &canon, &[&orig, &can]);
                    self.with_model += 1;
                }
                Err(e) => self.only_diff.push(format!("{what}: {}", stop_text(&e))),
            }
        }
    }

    fn run_one(
        &mut self,
        env: &Env<'_>,
        dirs: &CaseDirs,
        script: &[u8],
        canon: &Canon,
        setup: &Setup,
        mode: Mode,
    ) -> Result<Actual, String> {
        dirs.reset(script, canon, setup);
        self.runs += 1;
        let a = env.run(dirs, mode)?;
        self.calls += a.records.len();
        Ok(a)
    }

    /// (3): every data section a fake read reached `tee` or `cat` byte for
    /// byte, in both runs.
    fn check_data(&mut self, what: &str, m: &Outcome, canon: &Canon, runs: &[&Actual]) {
        for (id, tool) in &m.data_used {
            if tool != "tee" && tool != "cat" {
                self.failures.push(format!(
                    "{what}: data section read by {tool}, not tee or cat"
                ));
            }
            let Some(d) = canon.data.iter().find(|d| d.id.0 == *id) else {
                self.failures.push(format!("{what}: no data section {id}"));
                continue;
            };
            for r in runs {
                let hit = r.records.iter().any(|x| {
                    x.argv.first().is_some_and(|a| a == tool.as_bytes()) && x.stdin == d.bytes
                });
                if !hit {
                    self.failures.push(format!(
                        "{what}: {} did not reach {tool} byte for byte",
                        d.name()
                    ));
                }
            }
        }
    }

    /// `bash -n` on the original and on the golden canonical form.
    fn syntax_check(&mut self, env: &Env<'_>, case: &Case, dirs: &CaseDirs) {
        let Ok(tree) = parse(&case.input) else { return };
        let canon = write_canon(&tree);
        for (what, text) in [
            ("original", &case.input[..]),
            ("canon", canon.text.as_bytes()),
        ] {
            fs::create_dir_all(&dirs.dir).unwrap();
            let path = dirs.dir.join("syntax.sh");
            fs::write(&path, text).unwrap();
            let out = Command::new(env.bash)
                .env_clear()
                .args(["--noprofile", "--norc", "-n"])
                .arg(&path)
                .current_dir(&dirs.dir)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            if !out.status.success() || !out.stderr.is_empty() {
                self.failures.push(format!(
                    "{}: bash -n on the {what}: {}",
                    case.name,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
    }

    /// Runs a snippet with the fakes and returns the calls.
    fn probe(&mut self, env: &Env<'_>, dirs: &CaseDirs, script: &str) -> Vec<Rec> {
        let empty = Canon {
            text: String::new(),
            data: Vec::new(),
        };
        match self.run_one(
            env,
            dirs,
            script.as_bytes(),
            &empty,
            &Setup::default(),
            Mode::Ok,
        ) {
            Ok(a) => a.records,
            Err(e) => {
                self.failures.push(format!("probe {script:?}: {e}"));
                Vec::new()
            }
        }
    }

    /// Negative controls: a canonical text broken on purpose must be caught,
    /// so the comparison cannot pass by comparing nothing.
    fn controls(&mut self, env: &Env<'_>, dirs: &CaseDirs) {
        let src = "set -euo pipefail\nname='a b'\ncat -- \"$name\" x\nsystemctl restart app\n";
        let tree = parse(src.as_bytes()).unwrap();
        let canon = write_canon(&tree);
        let breaks: &[(&str, &str, &str)] = &[
            ("unquoted value", "cat -- \"${v1}\"", "cat -- ${v1}"),
            ("dropped command", "systemctl", "true || systemctl"),
            (
                "swapped operands",
                "\"${v1}\" \"${v3}\"",
                "\"${v3}\" \"${v1}\"",
            ),
        ];
        for (what, from, to) in breaks {
            if !canon.text.contains(from) {
                self.failures
                    .push(format!("control {what}: {from:?} not in {:?}", canon.text));
                continue;
            }
            let broken = canon.text.replacen(from, to, 1);
            let setup = Setup::default();
            let good = self.run_one(env, dirs, canon.text.as_bytes(), &canon, &setup, Mode::Ok);
            let bad = self.run_one(env, dirs, broken.as_bytes(), &canon, &setup, Mode::Ok);
            match (good, bad) {
                (Ok(g), Ok(b)) => {
                    if g.records.is_empty()
                        || diff("good", actual_view(&g), "broken", actual_view(&b), false)
                            .is_empty()
                    {
                        self.failures
                            .push(format!("control {what}: the broken canon was not caught"));
                    }
                }
                (Err(e), _) | (_, Err(e)) => self.failures.push(format!("control {what}: {e}")),
            }
        }
    }

    /// How bash reads forms that the parser turns away: refusing them is
    /// the safe side, and these runs show why.
    fn bash_facts(&mut self, env: &Env<'_>, dirs: &CaseDirs) {
        let argv = |recs: &[Rec]| -> Vec<Vec<String>> {
            recs.iter()
                .map(|r| {
                    r.argv
                        .iter()
                        .map(|a| String::from_utf8_lossy(a).to_string())
                        .collect()
                })
                .collect()
        };
        let facts: &[(&str, Reason, &[&[&str]])] = &[
            // `#` inside a bare word does not start a comment: one argument.
            ("cat a#b\n", Reason::BareChar, &[&["cat", "a#b"]]),
            // Nor right after a closing quote.
            ("cat 'a'#b\n", Reason::BareChar, &[&["cat", "a#b"]]),
        ];
        for (script, reason, want) in facts {
            match parse(script.as_bytes()) {
                Ok(_) => self
                    .failures
                    .push(format!("fact {script:?}: the parser accepts it")),
                Err(e) if e.reason != *reason => self.failures.push(format!(
                    "fact {script:?}: refused as {}, expected {}",
                    e.code(),
                    reason.code()
                )),
                Err(_) => {}
            }
            let got = argv(&self.probe(env, dirs, script));
            let want: Vec<Vec<String>> = want
                .iter()
                .map(|w| w.iter().map(|s| s.to_string()).collect())
                .collect();
            if got != want {
                self.failures.push(format!(
                    "fact {script:?}: bash ran {got:?}, expected {want:?}"
                ));
            }
        }
    }
}
