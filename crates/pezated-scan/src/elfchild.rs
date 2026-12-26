// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The ELF parser in a child process.
//!
//! A crafted file must not be able to harm the scanner's own process, or
//! its counts, while its ELF data is looked at. So every look at the
//! bytes of a candidate, [`elf::ranges_needed_in`] as well as
//! [`elf::parse_pieces`], runs in a child: the same binary started with
//! [`CHILD_ARG`] as its only argument.
//!
//! # The parent
//!
//! [`crate::elfread`] opens and checks the file and reads the ranges, at
//! most [`elf::MAX_READ`] bytes a round, charged to the run's budget. It
//! sends the bytes to the child on its stdin; the child needs no file
//! access at all. The child answers each request with one JSON line on
//! its stdout: more ranges to read, the facts, or a refusal. The parent
//! reads that line with a cap ([`MAX_LINE`]) and accepts it only in the
//! exact form the child writes (the keys of each object exactly the
//! expected ones, every value checked against the parser's own caps and
//! codes, and the line equal to its own canonical serialization, so a
//! duplicate key or an odd spelling is refused). The ranges the child
//! asks for must lie inside the file, in order, without overlap, within
//! [`elf::MAX_PIECES`] and [`elf::MAX_READ`].
//!
//! Each file has [`TIMEOUT`] of wall-clock time for its exchanges with
//! the child. A failure is a per-file code ([`codes`]); the child is
//! killed and waited for, the next file starts a new one, and the run
//! goes on. One child serves [`RECYCLE_AFTER`] files and is then
//! replaced. Its `RLIMIT_CPU` covers all of them, so a file whose child
//! died is tried once more in a new child
//! ([`crate::elfread::read_open`]): a crafted file that spends most of a
//! child's CPU time cannot make the next file fail.
//!
//! The child starts with an empty environment, `/` as its working
//! directory and stderr on `/dev/null`.
//!
//! # The child
//!
//! Before it reads its first request ([`child_main`]) the child sets
//! `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE` 0 (no core dump, and no
//! ptrace or `/proc/<pid>/mem` access by other processes of the same
//! user), checks that no descriptor above 2 is open (it
//! cannot close one without `unsafe`, so it refuses to run instead; the
//! parent opens everything with `O_CLOEXEC`), and lowers its limits:
//! `RLIMIT_AS` [`LIMIT_AS`], `RLIMIT_CPU` [`LIMIT_CPU`] seconds,
//! `RLIMIT_NOFILE` 3 (stdin, stdout and stderr only), and `RLIMIT_FSIZE`,
//! `RLIMIT_NPROC` and `RLIMIT_CORE` 0. A failure there ends the child
//! before it reads any data.
//!
//! TODO: a seccomp filter in the child. A BPF filter needs
//! `unsafe` or a new crate, so the child has none; the service unit's
//! `SystemCallFilter=` (packaging) covers the whole service, the child
//! with it.
//!
//! # The wire
//!
//! A request: the file size (`u64`), a final flag (`u8`: parse what is
//! given, ask for nothing more), the number of pieces (`u32`), then each
//! piece as its offset (`u64`), its length (`u64`) and its bytes. All
//! numbers little-endian.
//!
//! A reply, one line of compact JSON:
//!
//! - `{"want":[[offset,length],...]}`: read these ranges and send them;
//! - `{"parsed":{...}}`: the facts, byte strings in lowercase hex, and
//!   the embedded dependency lists ([`crate::deps`]) as checked ASCII
//!   text, each name and version checked again by the parent;
//! - `{"refused":"<code>"}`: a code of [`elf::codes::REFUSALS`].

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::deps::{self, Ecosystem, Embedded, Module, Role};
use crate::elf::{self, Class, ElfFacts, Endian, FileType};
use crate::elfread::codes;

/// The argument that makes the binary the ELF child.
pub const CHILD_ARG: &str = "--elf-child";
/// The program started as the child by default: the running binary.
pub const DEFAULT_EXE: &str = "/proc/self/exe";
/// The wall-clock time one file may spend in exchanges with the child.
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// The files one child serves before it is replaced.
pub const RECYCLE_AFTER: u32 = 64;
/// The longest reply line, without its newline: room for
/// [`elf::MAX_NEEDED`] names of [`elf::MAX_NEEDED_LEN`] bytes in hex,
/// and two lists of [`deps::MAX_MODULES`] modules.
pub const MAX_LINE: usize = 5 * 1024 * 1024;
/// The child's `RLIMIT_AS`.
pub const LIMIT_AS: u64 = 256 * 1024 * 1024;
/// The child's soft `RLIMIT_CPU`, in seconds (the hard limit is one more).
pub const LIMIT_CPU: u64 = 2;

/// How the parent starts and uses the child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The program to start ([`DEFAULT_EXE`]); tests that run the scan in
    /// their own process name the `pezated-scan` binary.
    pub exe: PathBuf,
    /// [`TIMEOUT`].
    pub timeout: Duration,
    /// [`RECYCLE_AFTER`].
    pub recycle_after: u32,
    /// A test behaviour of the child (`crash`, `hang`, `garbage`,
    /// `limits` or `one_file`: it serves one file and dies on the next,
    /// as a child whose CPU time a file has spent), passed as `--test-mode <mode>`. Debug builds only: a
    /// release build has neither this field nor the argument.
    #[cfg(debug_assertions)]
    pub test_mode: Option<String>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            exe: PathBuf::from(DEFAULT_EXE),
            timeout: TIMEOUT,
            recycle_after: RECYCLE_AFTER,
            #[cfg(debug_assertions)]
            test_mode: None,
        }
    }
}

/// A reply of the child, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Read these ranges and send them.
    Want(Vec<(u64, u64)>),
    /// The facts.
    Parsed(ElfFacts),
    /// A refusal code of [`elf::codes::REFUSALS`].
    Refused(&'static str),
}

enum Msg {
    Line(Vec<u8>),
    TooLong,
    Closed,
}

struct Live {
    child: Child,
    to: Sender<Vec<u8>>,
    from: Receiver<Msg>,
}

/// The parent's handle on the child: started when first needed, replaced
/// after a failure and every [`Config::recycle_after`] files, killed when
/// dropped.
pub struct ElfChild {
    config: Config,
    live: Option<Live>,
    served: u32,
    left: Duration,
}

impl ElfChild {
    /// A handle; no child is started yet.
    pub fn new(config: Config) -> ElfChild {
        let left = config.timeout;
        ElfChild {
            config,
            live: None,
            served: 0,
            left,
        }
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Change the configuration; the next file starts a new child.
    pub fn set_config(&mut self, config: Config) {
        self.stop();
        self.config = config;
    }

    /// Start a file: a fresh time budget, and a new child when this one
    /// has served its share.
    pub(crate) fn begin_file(&mut self) {
        if self.served >= self.config.recycle_after.max(1) {
            self.stop();
        }
        self.served = self.served.saturating_add(1);
        self.left = self.config.timeout;
    }

    /// Kill the child, if any, and wait for it.
    pub(crate) fn stop(&mut self) {
        if let Some(mut live) = self.live.take() {
            drop(live.to);
            let _ = live.child.kill();
            let _ = live.child.wait();
            // The reader and writer threads end when the pipes close.
        }
        self.served = 0;
    }

    fn spawn(&self) -> std::io::Result<Live> {
        let mut cmd = Command::new(&self.config.exe);
        cmd.arg(CHILD_ARG);
        #[cfg(debug_assertions)]
        if let Some(m) = &self.config.test_mode {
            cmd.arg("--test-mode").arg(m);
        }
        cmd.env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn()?;
        let pipes = (child.stdin.take(), child.stdout.take());
        let (Some(stdin), Some(stdout)) = pipes else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::other("no pipes"));
        };
        let (to, rx) = mpsc::channel::<Vec<u8>>();
        let (tx, from) = mpsc::channel::<Msg>();
        let w = std::thread::Builder::new()
            .name("elf-child-in".into())
            .spawn(move || writer(stdin, rx));
        let r = std::thread::Builder::new()
            .name("elf-child-out".into())
            .spawn(move || reader(stdout, tx));
        if w.is_err() || r.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::other("no threads"));
        }
        Ok(Live { child, to, from })
    }

    /// Send one request and wait for its reply within what is left of the
    /// file's time. On any failure the child is stopped.
    pub(crate) fn exchange(&mut self, request: Vec<u8>) -> Result<Reply, &'static str> {
        let r = self
            .exchange_line(request)
            .and_then(|line| decode_reply(&line).ok_or(codes::ELF_CHILD_BAD_OUTPUT));
        if r.is_err() {
            self.stop();
        }
        r
    }

    fn exchange_line(&mut self, request: Vec<u8>) -> Result<Vec<u8>, &'static str> {
        if self.live.is_none() {
            let live = self.spawn().map_err(|_| codes::ELF_CHILD_FAILED)?;
            self.live = Some(live);
        }
        let Some(live) = self.live.as_mut() else {
            return Err(codes::ELF_CHILD_FAILED);
        };
        let start = Instant::now();
        if live.to.send(request).is_err() {
            return Err(codes::ELF_CHILD_FAILED);
        }
        let got = live.from.recv_timeout(self.left);
        self.left = self.left.saturating_sub(start.elapsed());
        match got {
            Ok(Msg::Line(l)) => Ok(l),
            Ok(Msg::TooLong) => Err(codes::ELF_CHILD_BAD_OUTPUT),
            Ok(Msg::Closed) | Err(RecvTimeoutError::Disconnected) => Err(codes::ELF_CHILD_FAILED),
            Err(RecvTimeoutError::Timeout) => Err(codes::ELF_CHILD_TIMEOUT),
        }
    }
}

impl Drop for ElfChild {
    fn drop(&mut self) {
        self.stop();
    }
}

fn writer(mut stdin: ChildStdin, rx: Receiver<Vec<u8>>) {
    for msg in rx {
        if stdin.write_all(&msg).and_then(|()| stdin.flush()).is_err() {
            return;
        }
    }
}

fn reader(stdout: ChildStdout, tx: Sender<Msg>) {
    let mut r = BufReader::new(stdout);
    loop {
        let msg = read_line_capped(&mut r, MAX_LINE);
        let last = !matches!(msg, Msg::Line(_));
        if tx.send(msg).is_err() || last {
            return;
        }
    }
}

/// One line without its newline, at most `cap` bytes. A line cut by the
/// end of the stream is [`Msg::Closed`].
fn read_line_capped<R: BufRead>(r: &mut R, cap: usize) -> Msg {
    let mut line = Vec::new();
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Msg::Closed,
        };
        if buf.is_empty() {
            return Msg::Closed;
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (buf.len(), false),
        };
        if line.len().saturating_add(take) > cap {
            return Msg::TooLong;
        }
        line.extend_from_slice(&buf[..take]);
        r.consume(if done { take + 1 } else { take });
        if done {
            return Msg::Line(line);
        }
    }
}

/// A request for `pieces` of a file of `size` bytes.
pub(crate) fn encode_request(size: u64, last: bool, pieces: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let total: usize = pieces.iter().map(|(_, b)| b.len()).sum();
    let mut out = Vec::with_capacity(13 + pieces.len() * 16 + total);
    out.extend_from_slice(&size.to_le_bytes());
    out.push(u8::from(last));
    let n = u32::try_from(pieces.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_le_bytes());
    for (off, b) in pieces {
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(b.len() as u64).to_le_bytes());
        out.extend_from_slice(b);
    }
    out
}

/// A request as the child reads it.
struct Request {
    size: u64,
    last: bool,
    pieces: Vec<(u64, Vec<u8>)>,
}

enum ReadReq {
    Req(Request),
    End,
    Bad,
}

fn read_u64<R: Read>(r: &mut R) -> Option<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).ok()?;
    Some(u64::from_le_bytes(b))
}

fn read_request<R: Read>(r: &mut R) -> ReadReq {
    let mut first = [0u8; 8];
    let mut got = 0;
    while got < first.len() {
        match r.read(&mut first[got..]) {
            Ok(0) if got == 0 => return ReadReq::End,
            Ok(0) => return ReadReq::Bad,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return ReadReq::Bad,
        }
    }
    let size = u64::from_le_bytes(first);
    let mut flag = [0u8; 1];
    let mut count = [0u8; 4];
    if r.read_exact(&mut flag).is_err() || r.read_exact(&mut count).is_err() || flag[0] > 1 {
        return ReadReq::Bad;
    }
    let n = u32::from_le_bytes(count) as usize;
    if n > elf::MAX_PIECES {
        return ReadReq::Bad;
    }
    let mut pieces = Vec::with_capacity(n);
    let mut total: u64 = 0;
    for _ in 0..n {
        let (Some(off), Some(len)) = (read_u64(r), read_u64(r)) else {
            return ReadReq::Bad;
        };
        total = total.saturating_add(len);
        let Ok(len) = usize::try_from(len) else {
            return ReadReq::Bad;
        };
        if total > elf::MAX_READ {
            return ReadReq::Bad;
        }
        let mut b = vec![0u8; len];
        if r.read_exact(&mut b).is_err() {
            return ReadReq::Bad;
        }
        pieces.push((off, b));
    }
    ReadReq::Req(Request {
        size,
        last: flag[0] == 1,
        pieces,
    })
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(char::from(b"0123456789abcdef"[usize::from(x >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(x & 15)]));
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    b.chunks_exact(2)
        .map(|p| Some(nib(p[0])? << 4 | nib(p[1])?))
        .collect()
}

fn file_type_raw(t: FileType) -> u16 {
    match t {
        FileType::Rel => 1,
        FileType::Exec => 2,
        FileType::Dyn => 3,
        FileType::Core => 4,
        FileType::Other(v) => v,
    }
}

/// The reply line for `r`, without its newline.
pub(crate) fn encode_reply(r: &Reply) -> Vec<u8> {
    let v = match r {
        Reply::Want(w) => {
            json!({ "want": w.iter().map(|(o, l)| json!([o, l])).collect::<Vec<_>>() })
        }
        Reply::Refused(c) => json!({ "refused": c }),
        Reply::Parsed(f) => json!({ "parsed": {
            "class": match f.class { Class::Elf32 => "elf32", Class::Elf64 => "elf64" },
            "endian": match f.endian { Endian::Little => "little", Endian::Big => "big" },
            "machine": f.machine,
            "file_type": file_type_raw(f.file_type),
            "interp": f.interp.as_deref().map(hex),
            "build_id": f.build_id,
            "needed": f.needed.iter().map(|n| hex(n)).collect::<Vec<_>>(),
            "embedded": f.embedded.iter().map(embedded_json).collect::<Vec<_>>(),
            "truncated": f.truncated,
            "problems": f.problems,
        }}),
    };
    serde_json::to_vec(&v).unwrap_or_default()
}

fn embedded_json(e: &Embedded) -> Value {
    json!({
        "ecosystem": e.ecosystem.code(),
        "modules": e.modules.iter().map(|m| json!([m.name, m.version, m.role.code()])).collect::<Vec<_>>(),
        "problems": e.problems,
    })
}

fn decode_module(eco: Ecosystem, v: &Value) -> Option<Module> {
    let [name, version, role] = v.as_array()?.as_slice() else {
        return None;
    };
    let name = name.as_str()?;
    let role = Role::from_code(role.as_str()?)?;
    let version = version.as_str()?;
    if !eco.valid_name(name) || !deps::valid_version(eco, version) {
        return None;
    }
    Some(Module {
        name: name.to_string(),
        version: version.to_string(),
        role,
    })
}

fn decode_embedded(v: &Value) -> Option<Embedded> {
    let m = v.as_object()?;
    if !exact_keys(m, &["ecosystem", "modules", "problems"]) {
        return None;
    }
    let ecosystem = Ecosystem::from_code(m.get("ecosystem")?.as_str()?)?;
    let list = m.get("modules")?.as_array()?;
    if list.len() > deps::MAX_MODULES {
        return None;
    }
    let modules = list
        .iter()
        .map(|v| decode_module(ecosystem, v))
        .collect::<Option<Vec<_>>>()?;
    let mut problems: Vec<&'static str> = Vec::new();
    for p in m.get("problems")?.as_array()? {
        let p = p.as_str()?;
        let code = deps::codes::ALL.iter().find(|c| **c == p)?;
        if problems.contains(code) {
            return None;
        }
        problems.push(code);
    }
    Some(Embedded {
        ecosystem,
        modules,
        problems,
    })
}

fn exact_keys(m: &Map<String, Value>, keys: &[&str]) -> bool {
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

/// A byte string of a name: hex of 1..=`max` bytes without a NUL.
fn name(v: &Value, max: usize) -> Option<Vec<u8>> {
    let b = unhex(v.as_str()?)?;
    (!b.is_empty() && b.len() <= max && !b.contains(&0)).then_some(b)
}

fn decode_facts(v: &Value) -> Option<ElfFacts> {
    let m = v.as_object()?;
    let keys = [
        "class",
        "endian",
        "machine",
        "file_type",
        "interp",
        "build_id",
        "needed",
        "embedded",
        "truncated",
        "problems",
    ];
    if !exact_keys(m, &keys) {
        return None;
    }
    let class = match m.get("class")?.as_str()? {
        "elf32" => Class::Elf32,
        "elf64" => Class::Elf64,
        _ => return None,
    };
    let endian = match m.get("endian")?.as_str()? {
        "little" => Endian::Little,
        "big" => Endian::Big,
        _ => return None,
    };
    let machine = u16::try_from(m.get("machine")?.as_u64()?).ok()?;
    let file_type = FileType::from_raw(u16::try_from(m.get("file_type")?.as_u64()?).ok()?);
    let interp = match m.get("interp")? {
        Value::Null => None,
        v => Some(name(v, elf::MAX_INTERP)?),
    };
    let build_id = match m.get("build_id")? {
        Value::Null => None,
        Value::String(s) => {
            let n = unhex(s)?.len();
            if !(elf::BUILD_ID_MIN..=elf::BUILD_ID_MAX).contains(&n) {
                return None;
            }
            Some(s.clone())
        }
        _ => return None,
    };
    let list = m.get("needed")?.as_array()?;
    if list.len() > elf::MAX_NEEDED {
        return None;
    }
    let needed = list
        .iter()
        .map(|v| name(v, elf::MAX_NEEDED_LEN))
        .collect::<Option<Vec<_>>>()?;
    let elist = m.get("embedded")?.as_array()?;
    let embedded = elist
        .iter()
        .map(decode_embedded)
        .collect::<Option<Vec<_>>>()?;
    // At most one list, as the parser gives it.
    if embedded.len() > 1 {
        return None;
    }
    let truncated = m.get("truncated")?.as_bool()?;
    let mut problems: Vec<&'static str> = Vec::new();
    for p in m.get("problems")?.as_array()? {
        let p = p.as_str()?;
        let code = elf::codes::PROBLEMS.iter().find(|c| **c == p)?;
        if problems.contains(code) {
            return None;
        }
        problems.push(code);
    }
    Some(ElfFacts {
        class,
        endian,
        machine,
        machine_name: elf::machine_name(machine),
        file_type,
        interp,
        build_id,
        needed,
        embedded,
        truncated,
        problems,
    })
}

/// A reply line, checked strictly; `None` for anything else.
pub fn decode_reply(line: &[u8]) -> Option<Reply> {
    if line.len() > MAX_LINE {
        return None;
    }
    let v: Value = serde_json::from_slice(line).ok()?;
    // Only the exact form the child writes: no duplicate key, no space,
    // no other spelling of a number or a string.
    if serde_json::to_vec(&v).ok()? != line {
        return None;
    }
    let m = v.as_object()?;
    if m.len() != 1 {
        return None;
    }
    if let Some(w) = m.get("want") {
        let list = w.as_array()?;
        if list.len() > elf::MAX_PIECES {
            return None;
        }
        let mut out = Vec::with_capacity(list.len());
        for p in list {
            let p = p.as_array()?;
            let [o, l] = p.as_slice() else {
                return None;
            };
            out.push((o.as_u64()?, l.as_u64()?));
        }
        return Some(Reply::Want(out));
    }
    if let Some(c) = m.get("refused") {
        let c = c.as_str()?;
        return elf::codes::REFUSALS
            .iter()
            .find(|r| **r == c)
            .map(|r| Reply::Refused(r));
    }
    decode_facts(m.get("parsed")?).map(Reply::Parsed)
}

/// Whether `want` is a list of ranges the parent may read for a file of
/// `size` bytes: in order, not overlapping, not empty, inside the file,
/// within [`elf::MAX_PIECES`] and [`elf::MAX_READ`].
pub(crate) fn want_ok(want: &[(u64, u64)], size: u64) -> bool {
    if want.len() > elf::MAX_PIECES {
        return false;
    }
    let mut end = 0u64;
    let mut total = 0u64;
    for (i, &(off, len)) in want.iter().enumerate() {
        let Some(e) = off.checked_add(len) else {
            return false;
        };
        if len == 0 || e > size || (i > 0 && off < end) {
            return false;
        }
        end = e;
        total = total.saturating_add(len);
    }
    total <= elf::MAX_READ
}

/// The child's answer to one request.
fn answer(req: &Request) -> Reply {
    let refs: Vec<(u64, &[u8])> = req.pieces.iter().map(|(o, b)| (*o, b.as_slice())).collect();
    if !req.last {
        let sent: Vec<(u64, u64)> = req
            .pieces
            .iter()
            .map(|(o, b)| (*o, b.len() as u64))
            .collect();
        let want = elf::ranges_needed_in(&refs, req.size);
        if want != sent {
            return Reply::Want(want);
        }
    }
    match elf::parse_pieces(&refs) {
        Ok(f) => Reply::Parsed(f),
        Err(c) => Reply::Refused(c),
    }
}

fn lower(res: rustix::process::Resource, soft: u64, hard: u64) -> rustix::io::Result<()> {
    let now = rustix::process::getrlimit(res);
    let cap = |v: u64| now.maximum.map_or(v, |m| v.min(m));
    rustix::process::setrlimit(
        res,
        rustix::process::Rlimit {
            current: Some(cap(soft.min(hard))),
            maximum: Some(cap(hard)),
        },
    )
}

/// The descriptors open in this process, without the one used to list
/// them.
fn open_fds() -> Option<Vec<i32>> {
    use rustix::fs::{self as rfs, Mode, OFlags};
    let fd = rfs::open(
        "/proc/self/fd",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let me = fd.as_raw_fd();
    let mut dir = rfs::Dir::new(fd).ok()?;
    let mut out = Vec::new();
    while let Some(e) = dir.read() {
        let e = e.ok()?;
        let n = e.file_name().to_bytes();
        if n == b"." || n == b".." {
            continue;
        }
        let n: i32 = std::str::from_utf8(n).ok()?.parse().ok()?;
        if n != me {
            out.push(n);
        }
    }
    out.sort_unstable();
    Some(out)
}

/// Confine the child; the descriptors seen open, or `None` when the
/// child must not go on.
fn confine() -> Option<Vec<i32>> {
    use rustix::process::Resource;
    rustix::thread::set_no_new_privs(true).ok()?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).ok()?;
    let fds = open_fds()?;
    if fds.iter().any(|&f| f > 2) {
        return None;
    }
    lower(Resource::Core, 0, 0).ok()?;
    lower(Resource::As, LIMIT_AS, LIMIT_AS).ok()?;
    lower(Resource::Cpu, LIMIT_CPU, LIMIT_CPU + 1).ok()?;
    lower(Resource::Fsize, 0, 0).ok()?;
    lower(Resource::Nproc, 0, 0).ok()?;
    lower(Resource::Nofile, 3, 3).ok()?;
    Some(fds)
}

#[cfg(debug_assertions)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum TestMode {
    Crash,
    Hang,
    Garbage,
    Limits,
    OneFile,
}

#[cfg(debug_assertions)]
fn limits_line(fds: &[i32]) -> Vec<u8> {
    use rustix::process::{getrlimit, Resource};
    let pair = |r| {
        let l = getrlimit(r);
        json!([l.current, l.maximum])
    };
    let v = json!({ "limits": {
        "as": pair(Resource::As),
        "core": pair(Resource::Core),
        "cpu": pair(Resource::Cpu),
        "fsize": pair(Resource::Fsize),
        "nofile": pair(Resource::Nofile),
        "nproc": pair(Resource::Nproc),
        "no_new_privs": rustix::thread::no_new_privs().ok(),
        "dumpable": rustix::process::dumpable_behavior().ok().map(|d| d as i32),
        "fds": fds,
        "env": std::env::vars_os().count(),
        "cwd": std::env::current_dir().ok().map(|p| p.to_string_lossy().into_owned()),
    }});
    serde_json::to_vec(&v).unwrap_or_default()
}

/// The child's entry point; `args` are the arguments after
/// [`CHILD_ARG`]. A release build takes none.
pub fn child_main(args: &[OsString]) -> ExitCode {
    #[cfg(debug_assertions)]
    let mode = match args {
        [] => None,
        [k, m] if k == "--test-mode" => match m.to_str() {
            Some("crash") => Some(TestMode::Crash),
            Some("hang") => Some(TestMode::Hang),
            Some("garbage") => Some(TestMode::Garbage),
            Some("limits") => Some(TestMode::Limits),
            Some("one_file") => Some(TestMode::OneFile),
            _ => return ExitCode::from(2),
        },
        _ => return ExitCode::from(2),
    };
    #[cfg(not(debug_assertions))]
    if !args.is_empty() {
        return ExitCode::from(2);
    }
    let Some(_fds) = confine() else {
        return ExitCode::from(3);
    };
    let mut out = std::io::stdout().lock();
    #[cfg(debug_assertions)]
    if mode == Some(TestMode::Limits) {
        let mut l = limits_line(&_fds);
        l.push(b'\n');
        let _ = out.write_all(&l).and_then(|()| out.flush());
        return ExitCode::SUCCESS;
    }
    let mut input = std::io::stdin().lock();
    #[cfg(debug_assertions)]
    let mut files_done = 0u32;
    loop {
        let req = match read_request(&mut input) {
            ReadReq::Req(r) => r,
            ReadReq::End => return ExitCode::SUCCESS,
            ReadReq::Bad => return ExitCode::from(4),
        };
        #[cfg(debug_assertions)]
        match mode {
            Some(TestMode::Crash) => {
                #[allow(clippy::panic)]
                {
                    panic!("elf child test mode: crash");
                }
            }
            Some(TestMode::OneFile) if files_done > 0 => {
                #[allow(clippy::panic)]
                {
                    panic!("elf child test mode: one file");
                }
            }
            Some(TestMode::Hang) => loop {
                std::thread::sleep(Duration::from_secs(60));
            },
            Some(TestMode::Garbage) => {
                let _ = out
                    .write_all(b"{\"parsed\":42}\n")
                    .and_then(|()| out.flush());
                continue;
            }
            _ => {}
        }
        let reply = answer(&req);
        #[cfg(debug_assertions)]
        if !matches!(reply, Reply::Want(_)) {
            files_done = files_done.saturating_add(1);
        }
        let mut line = encode_reply(&reply);
        line.push(b'\n');
        if out.write_all(&line).and_then(|()| out.flush()).is_err() {
            return ExitCode::from(5);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn facts() -> ElfFacts {
        ElfFacts {
            class: Class::Elf64,
            endian: Endian::Little,
            machine: 62,
            machine_name: Some("x86_64"),
            file_type: FileType::Dyn,
            interp: Some(b"/lib/ld-test.so".to_vec()),
            build_id: Some("0011223344556677".into()),
            needed: vec![b"libone.so".to_vec(), b"lib\xfftwo".to_vec()],
            embedded: vec![Embedded {
                ecosystem: Ecosystem::CratesIo,
                modules: vec![
                    Module {
                        name: "made-up".into(),
                        version: "1.0.0".into(),
                        role: Role::CratesIo,
                    },
                    Module {
                        name: "forked".into(),
                        version: "2.0.0".into(),
                        role: Role::OtherSource,
                    },
                ],
                problems: vec![deps::codes::RUST_BAD_PACKAGE],
            }],
            truncated: true,
            problems: vec![elf::codes::BAD_NOTE],
        }
    }

    #[test]
    fn replies_round_trip() {
        for r in [
            Reply::Parsed(facts()),
            Reply::Refused(elf::codes::NOT_ELF),
            Reply::Want(vec![(0, 64), (100, 5)]),
            Reply::Want(Vec::new()),
        ] {
            assert_eq!(decode_reply(&encode_reply(&r)), Some(r));
        }
    }

    #[test]
    fn replies_are_strict() {
        let good = String::from_utf8(encode_reply(&Reply::Parsed(facts()))).unwrap();
        let bad = [
            "",
            "{}",
            "null",
            "{\"refused\":\"no_such_code\"}",
            "{\"refused\":\"not_elf\",\"want\":[]}",
            "{\"refused\":\"not_elf\",\"refused\":\"bad_class\"}",
            "{ \"refused\":\"not_elf\"}",
            "{\"want\":[[1]]}",
            "{\"want\":[[1,2,3]]}",
            "{\"want\":[[-1,2]]}",
            "{\"want\":[[1.0,2]]}",
            "{\"parsed\":42}",
        ];
        for b in bad {
            assert_eq!(decode_reply(b.as_bytes()), None, "{b}");
        }
        // Each change to a good line is refused.
        for (from, to) in [
            ("\"truncated\":true", "\"truncated\":true,\"extra\":1"),
            (",\"truncated\":true", ""),
            ("\"machine\":62", "\"machine\":70000"),
            ("\"file_type\":3", "\"file_type\":\"dyn\""),
            ("\"class\":\"elf64\"", "\"class\":\"elf65\""),
            ("\"bad_note\"", "\"bad_note\",\"bad_note\""),
            ("\"bad_note\"", "\"made_up\""),
            ("\"0011223344556677\"", "\"0011\""),
            ("\"0011223344556677\"", "\"00112233445566ZZ\""),
            ("\"6c69626f6e652e736f\"", "\"\""),
            ("\"6c69626f6e652e736f\"", "\"6c00\""),
            ("\"6c69626f6e652e736f\"", "\"6C69626F6E652E736F\""),
            ("\"made-up\"", "\"made up\""),
            ("\"made-up\"", "\"made\\u001bup\""),
            ("\"1.0.0\"", "\"v1.0.0\""),
            ("\"1.0.0\"", "\"1.0\""),
            ("\"1.0.0\"", "null"),
            ("\"crates_io\"", "\"main\""),
            ("\"other_source\"", "\"dep\""),
            ("\"rust_bad_package\"", "\"made_up\""),
            ("\"ecosystem\":\"crates.io\"", "\"ecosystem\":\"Go\""),
            ("\"ecosystem\":\"crates.io\"", "\"ecosystem\":\"npm\""),
            (
                "\"problems\":[\"rust_bad_package\"]}",
                "\"problems\":[\"rust_bad_package\"],\"extra_field\":null}",
            ),
        ] {
            assert!(good.contains(from), "{from}");
            let b = good.replacen(from, to, 1);
            assert_eq!(decode_reply(b.as_bytes()), None, "{b}");
        }
        let many = format!(
            "{{\"want\":[{}]}}",
            vec!["[0,1]"; elf::MAX_PIECES + 1].join(",")
        );
        assert_eq!(decode_reply(many.as_bytes()), None);
    }

    #[test]
    fn wanted_ranges_are_checked() {
        assert!(want_ok(&[], 0));
        assert!(want_ok(&[(0, 10), (10, 5)], 15));
        assert!(!want_ok(&[(0, 10), (9, 5)], 15));
        assert!(!want_ok(&[(10, 5), (0, 1)], 15));
        assert!(!want_ok(&[(0, 16)], 15));
        assert!(!want_ok(&[(3, 0)], 15));
        assert!(!want_ok(&[(u64::MAX, 2)], u64::MAX));
        assert!(!want_ok(&[(0, elf::MAX_READ + 1)], u64::MAX));
        let many: Vec<(u64, u64)> = (0..=elf::MAX_PIECES as u64).map(|i| (i, 1)).collect();
        assert!(!want_ok(&many, u64::MAX));
    }

    #[test]
    fn requests_round_trip_and_caps() {
        let pieces = vec![(0u64, b"abc".to_vec()), (10, b"de".to_vec())];
        let b = encode_request(99, true, &pieces);
        let ReadReq::Req(r) = read_request(&mut b.as_slice()) else {
            panic!("not read");
        };
        assert_eq!((r.size, r.last, r.pieces), (99, true, pieces));
        assert!(matches!(read_request(&mut &b""[..]), ReadReq::End));
        assert!(matches!(read_request(&mut &b[..5]), ReadReq::Bad));
        assert!(matches!(read_request(&mut &b[..b.len() - 1]), ReadReq::Bad));
        let mut big = Vec::new();
        big.extend_from_slice(&1u64.to_le_bytes());
        big.push(0);
        big.extend_from_slice(&1u32.to_le_bytes());
        big.extend_from_slice(&0u64.to_le_bytes());
        big.extend_from_slice(&(elf::MAX_READ + 1).to_le_bytes());
        assert!(matches!(read_request(&mut big.as_slice()), ReadReq::Bad));
    }

    #[test]
    fn lines_are_capped() {
        let mut r = &b"abc\ndefgh\nxy"[..];
        assert!(matches!(read_line_capped(&mut r, 4), Msg::Line(l) if l == b"abc"));
        assert!(matches!(read_line_capped(&mut r, 4), Msg::TooLong));
        let mut r = &b"xy"[..];
        assert!(matches!(read_line_capped(&mut r, 4), Msg::Closed));
    }

    #[test]
    fn defaults() {
        let c = Config::default();
        assert_eq!(c.timeout, Duration::from_secs(2));
        assert_eq!(c.exe, PathBuf::from("/proc/self/exe"));
    }
}
