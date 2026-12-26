// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What a checked new `.deb` holds: the paths of its data part and the
//! bytes it ships at the conffile paths, and the names in its control
//! part.
//!
//! The parts are read with dpkg-deb(1) only, with fixed arguments:
//! `dpkg-deb --fsys-tarfile <file>` and `dpkg-deb --ctrl-tarfile <file>`
//! (both write the part as an uncompressed tar archive to standard
//! output; deb(5) describes the parts). The file is the helper's own copy
//! in its root-only store, whose bytes matched a signed index. The
//! archive is read here as it streams, by a reader written from the
//! POSIX.1-2008 description of the ustar interchange format (pax(1))
//! and the GNU tar manual's description of its long-name header; no
//! source of dpkg or tar was read. Anything the reader does not know
//! fails the whole read, and the caller then treats the package as not
//! measurable.
//!
//! pax extended headers (typeflags `x` and `g`) are refused outright
//! (`tar_pax_refused`): a `path` in one would give the member a second
//! name besides its ustar or long name, and which of the two an
//! extractor uses is not something this reader may guess. The parts of
//! an ordinary `.deb` carry none.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// dpkg-deb, a constant.
pub const DPKG_DEB: &str = "/usr/bin/dpkg-deb";
/// The time limit of one dpkg-deb run.
pub const TIMEOUT: Duration = Duration::from_secs(120);
/// The whole environment of dpkg-deb (it may start a decompressor by
/// name).
pub const DPKG_DEB_ENV: &[(&str, &str)] = &[("PATH", "/usr/sbin:/usr/bin"), ("LC_ALL", "C")];
/// After a stop, how long the members of dpkg-deb's group have to be
/// gone.
pub const GONE_WAIT: Duration = Duration::from_secs(5);
/// The most bytes read from one part (4 GiB).
pub const MAX_PART: u64 = 4 * 1024 * 1024 * 1024;
/// The most entries in one part.
pub const MAX_ENTRIES: u64 = 500_000;
/// The largest long-name header read.
pub const MAX_META: u64 = 64 * 1024;
/// The largest control `triggers` file kept.
pub const MAX_TRIGGERS: u64 = 64 * 1024;

/// Which part of the `.deb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The data part (`--fsys-tarfile`).
    Data,
    /// The control part (`--ctrl-tarfile`).
    Control,
}

/// The kind of one archive entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file (type `0`, NUL or `7`).
    File,
    /// A directory.
    Dir,
    /// A hard link, a symbolic link, a device or a FIFO.
    Other,
}

/// What the reader tells about the archive.
pub trait Visitor {
    /// A new entry at `path` (absolute, normalised). Return true to get
    /// its bytes through [`Visitor::data`].
    fn entry(&mut self, path: &str, kind: Kind) -> bool;
    /// Bytes of the current entry.
    fn data(&mut self, chunk: &[u8]);
    /// The current entry is complete.
    fn end(&mut self) {}
}

/// Streams one part of a `.deb` into a visitor.
pub trait DebInspector {
    /// Read `part` of `deb` and feed it to `v` through a [`TarReader`].
    fn read(&self, deb: &Path, part: Part, v: &mut dyn Visitor) -> Result<(), &'static str>;
}

#[derive(Debug)]
enum Sink {
    Visitor,
    LongName,
    Skip,
}

#[derive(Debug)]
enum State {
    Header,
    Data { left: u64, pad: u64, sink: Sink },
    End,
}

/// A push reader of a tar stream (see the module documentation).
#[derive(Debug)]
pub struct TarReader {
    buf: Vec<u8>,
    state: State,
    meta: Vec<u8>,
    long_name: Option<String>,
    entries: u64,
}

impl Default for TarReader {
    fn default() -> TarReader {
        TarReader {
            buf: Vec::with_capacity(512),
            state: State::Header,
            meta: Vec::new(),
            long_name: None,
            entries: 0,
        }
    }
}

fn octal(field: &[u8]) -> Result<u64, &'static str> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        // Base-256: a first byte of exactly 0x80 (a positive number),
        // big-endian after it. A negative one (0xff) is refused.
        if field[0] != 0x80 {
            return Err("tar_number");
        }
        let mut v: u64 = 0;
        for b in &field[1..] {
            v = v
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(*b)))
                .ok_or("tar_size")?;
        }
        return Ok(v);
    }
    // Leading spaces, the octal digits, then only spaces and NULs: a
    // space or another byte between two digits is refused.
    let start = field.iter().take_while(|b| **b == b' ').count();
    let digits = field[start..]
        .iter()
        .take_while(|b| (b'0'..=b'7').contains(*b))
        .count();
    if field[start + digits..]
        .iter()
        .any(|b| *b != b' ' && *b != 0)
    {
        return Err("tar_number");
    }
    let mut v: u64 = 0;
    for b in &field[start..start + digits] {
        v = v
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or("tar_number")?;
    }
    Ok(v)
}

fn cstr(field: &[u8]) -> Result<String, &'static str> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec()).map_err(|_| "tar_name")
}

/// The path of an archive member as an absolute path: `./etc/x`,
/// `etc/x` and `/etc/x` are all `/etc/x`; `.` is `/`. A `..` component,
/// an empty name or a control character (NUL included) is refused.
pub fn normalise(name: &str) -> Result<String, &'static str> {
    if name.chars().any(char::is_control) {
        return Err("tar_name");
    }
    let mut parts = Vec::new();
    for c in name.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err("tar_dotdot"),
            c => parts.push(c),
        }
    }
    if parts.is_empty() && !name.starts_with('.') && !name.starts_with('/') {
        return Err("tar_name");
    }
    Ok(format!("/{}", parts.join("/")))
}

impl TarReader {
    /// Feed the next bytes of the stream.
    pub fn feed(&mut self, mut input: &[u8], v: &mut dyn Visitor) -> Result<(), &'static str> {
        while !input.is_empty() {
            match &mut self.state {
                State::End => {
                    // Only the zero padding of the last record may follow.
                    if input.iter().any(|b| *b != 0) {
                        return Err("tar_after_end");
                    }
                    return Ok(());
                }
                State::Header => {
                    let take = (512 - self.buf.len()).min(input.len());
                    self.buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if self.buf.len() == 512 {
                        let h = std::mem::take(&mut self.buf);
                        self.header(&h, v)?;
                    }
                }
                State::Data { left, pad, sink } => {
                    if *left > 0 {
                        let n = usize::try_from(*left)
                            .unwrap_or(usize::MAX)
                            .min(input.len());
                        let chunk = &input[..n];
                        match sink {
                            Sink::Visitor => v.data(chunk),
                            Sink::LongName => self.meta.extend_from_slice(chunk),
                            Sink::Skip => {}
                        }
                        *left -= n as u64;
                        input = &input[n..];
                        if *left == 0 {
                            self.end_data(v)?;
                        }
                    } else {
                        let n = usize::try_from(*pad).unwrap_or(usize::MAX).min(input.len());
                        *pad -= n as u64;
                        input = &input[n..];
                        if *pad == 0 {
                            self.state = State::Header;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn end_data(&mut self, v: &mut dyn Visitor) -> Result<(), &'static str> {
        let State::Data { pad, sink, .. } = &self.state else {
            return Ok(());
        };
        match sink {
            Sink::Visitor => v.end(),
            Sink::LongName => {
                let m = std::mem::take(&mut self.meta);
                self.long_name = Some(cstr(&m)?);
            }
            Sink::Skip => {}
        }
        self.state = if *pad == 0 {
            State::Header
        } else {
            State::Data {
                left: 0,
                pad: *pad,
                sink: Sink::Skip,
            }
        };
        Ok(())
    }

    fn header(&mut self, h: &[u8], v: &mut dyn Visitor) -> Result<(), &'static str> {
        if h.iter().all(|b| *b == 0) {
            if self.long_name.is_some() {
                return Err("tar_dangling_meta");
            }
            self.state = State::End;
            return Ok(());
        }
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    u64::from(b' ')
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if octal(&h[148..156])? != sum {
            return Err("tar_checksum");
        }
        let posix = &h[257..263] == b"ustar\0" && &h[263..265] == b"00";
        let gnu = &h[257..265] == b"ustar  \0";
        if !posix && !gnu {
            return Err("tar_format");
        }
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            return Err("tar_entries");
        }
        let size = octal(&h[124..136])?;
        let pad = (512 - size % 512) % 512;
        let flag = h[156];
        let sink = match flag {
            b'L' => {
                if size > MAX_META {
                    return Err("tar_meta_too_large");
                }
                Sink::LongName
            }
            // pax extended headers, local and global (see the module
            // documentation).
            b'x' | b'g' => return Err("tar_pax_refused"),
            b'K' => Sink::Skip,
            b'0' | 0 | b'7' | b'1' | b'2' | b'3' | b'4' | b'5' | b'6' => {
                let name = match self.long_name.take() {
                    Some(l) => l,
                    None => {
                        let base = cstr(&h[0..100])?;
                        let prefix = if posix {
                            cstr(&h[345..500])?
                        } else {
                            String::new()
                        };
                        if prefix.is_empty() {
                            base
                        } else {
                            format!("{prefix}/{base}")
                        }
                    }
                };
                let path = normalise(&name)?;
                // Only a regular file has bytes: any other member with a
                // size could hide bytes this reader skips but an
                // extractor reads as members (pax(1), ustar).
                if !matches!(flag, b'0' | 0 | b'7') && size != 0 {
                    return Err("tar_size_not_file");
                }
                let kind = match flag {
                    b'0' | 0 | b'7' => Kind::File,
                    b'5' => Kind::Dir,
                    _ => Kind::Other,
                };
                let wants = v.entry(&path, kind);
                if kind == Kind::File && wants {
                    Sink::Visitor
                } else {
                    Sink::Skip
                }
            }
            _ => return Err("tar_type"),
        };
        self.state = State::Data {
            left: size,
            pad,
            sink,
        };
        if size == 0 {
            self.end_data(v)?;
        }
        Ok(())
    }

    /// The stream ended: it must end between two members.
    pub fn finish(&self) -> Result<(), &'static str> {
        match self.state {
            State::End => Ok(()),
            State::Header if self.buf.is_empty() => {
                if self.long_name.is_some() {
                    Err("tar_dangling_meta")
                } else {
                    Ok(())
                }
            }
            _ => Err("tar_truncated"),
        }
    }
}

/// The real reader: dpkg-deb with fixed arguments (see the module
/// documentation), only [`DPKG_DEB_ENV`] in its environment, in a
/// process group of its own that a stop kills whole
/// ([`crate::child`]), `/` as the working directory,
/// standard input and standard error closed, the output read on its own
/// thread and every wait bounded by [`TIMEOUT`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemDeb;

impl DebInspector for SystemDeb {
    fn read(&self, deb: &Path, part: Part, v: &mut dyn Visitor) -> Result<(), &'static str> {
        let flag = match part {
            Part::Data => "--fsys-tarfile",
            Part::Control => "--ctrl-tarfile",
        };
        let deadline = Instant::now() + TIMEOUT;
        let mut child = Command::new(DPKG_DEB)
            .arg(flag)
            .arg(deb)
            .env_clear()
            .envs(DPKG_DEB_ENV.iter().copied())
            .process_group(0)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "dpkg_deb_spawn")?;
        let Some(mut out) = child.stdout.take() else {
            crate::child::stop_group(&mut child, Duration::ZERO, GONE_WAIT);
            return Err("dpkg_deb_io");
        };
        let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, ()>>(8);
        let reader = std::thread::Builder::new().spawn(move || {
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                match out.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => {
                        if tx.send(Ok(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        let _ = tx.send(Err(()));
                        return;
                    }
                }
            }
        });
        let stop = |child: &mut std::process::Child, w: &'static str| {
            crate::child::stop_group(child, Duration::ZERO, GONE_WAIT);
            Err(w)
        };
        if reader.is_err() {
            return stop(&mut child, "dpkg_deb_io");
        }
        let mut tar = TarReader::default();
        let mut total = 0u64;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(Ok(chunk)) => {
                    total += chunk.len() as u64;
                    if total > MAX_PART {
                        return stop(&mut child, "dpkg_deb_too_large");
                    }
                    if let Err(w) = tar.feed(&chunk, v) {
                        return stop(&mut child, w);
                    }
                }
                Ok(Err(())) => return stop(&mut child, "dpkg_deb_io"),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return stop(&mut child, "dpkg_deb_timeout")
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => return stop(&mut child, "dpkg_deb_timeout"),
            }
        };
        if crate::child::left_behind(&mut child, GONE_WAIT) {
            return Err("dpkg_deb_group_left");
        }
        if !status.success() {
            return Err("dpkg_deb_failed");
        }
        tar.finish()
    }
}

/// What the data part of a new `.deb` says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DataFacts {
    /// A path under a boot directory, a file the next boot loader update
    /// reads, an initramfs-tools directory or a path an initramfs file
    /// trigger watches.
    pub boot: bool,
    /// For each conffile path asked for: the SHA-256 of the regular file
    /// shipped there, or `None` when none is (or it is not a regular
    /// file). The last member of a path wins, as on extraction.
    pub shipped: BTreeMap<String, Option<String>>,
}

struct DataVisitor<'a> {
    wanted: &'a BTreeSet<String>,
    interest: &'a [String],
    facts: DataFacts,
    cur: Option<(String, Sha256)>,
}

impl Visitor for DataVisitor<'_> {
    fn entry(&mut self, path: &str, kind: Kind) -> bool {
        if pezate_plan_input::boot::path_class(path).is_some()
            || self
                .interest
                .iter()
                .any(|d| pezate_plan_input::boot::under(d, path))
        {
            self.facts.boot = true;
        }
        if self.wanted.contains(path) {
            self.facts.shipped.insert(path.to_string(), None);
            if kind == Kind::File {
                self.cur = Some((path.to_string(), Sha256::new()));
                return true;
            }
        }
        false
    }

    fn data(&mut self, chunk: &[u8]) {
        if let Some((_, h)) = &mut self.cur {
            h.update(chunk);
        }
    }

    fn end(&mut self) {
        if let Some((p, h)) = self.cur.take() {
            self.facts
                .shipped
                .insert(p, Some(crate::hex(&h.finalize())));
        }
    }
}

/// Read the data part of `deb`: the boot facts and the bytes shipped at
/// `wanted` (absolute conffile paths). `interest` are the paths the
/// installed initramfs builder's file triggers watch.
pub fn data_facts(
    insp: &dyn DebInspector,
    deb: &Path,
    wanted: &BTreeSet<String>,
    interest: &[String],
) -> Result<DataFacts, &'static str> {
    let mut v = DataVisitor {
        wanted,
        interest,
        facts: DataFacts::default(),
        cur: None,
    };
    for p in wanted {
        v.facts.shipped.insert(p.clone(), None);
    }
    insp.read(deb, Part::Data, &mut v)?;
    Ok(v.facts)
}

/// What the control part of a new `.deb` says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlFacts {
    /// The member names (`postinst`, `triggers`, ...), without the
    /// leading `/`.
    pub names: BTreeSet<String>,
    /// The `triggers` file, when there is one.
    pub triggers: Option<Vec<u8>>,
    /// `triggers` was larger than [`MAX_TRIGGERS`].
    pub triggers_too_large: bool,
}

struct ControlVisitor {
    facts: ControlFacts,
    in_triggers: bool,
}

impl Visitor for ControlVisitor {
    fn entry(&mut self, path: &str, kind: Kind) -> bool {
        let name = path.trim_start_matches('/');
        if kind != Kind::Dir && !name.is_empty() {
            self.facts.names.insert(name.to_string());
        }
        self.in_triggers = name == "triggers" && kind == Kind::File;
        if self.in_triggers {
            self.facts.triggers = Some(Vec::new());
        }
        self.in_triggers
    }

    fn data(&mut self, chunk: &[u8]) {
        if let Some(t) = &mut self.facts.triggers {
            if t.len() as u64 + chunk.len() as u64 > MAX_TRIGGERS {
                self.facts.triggers_too_large = true;
            } else {
                t.extend_from_slice(chunk);
            }
        }
    }
}

/// Read the control part of `deb`.
pub fn control_facts(insp: &dyn DebInspector, deb: &Path) -> Result<ControlFacts, &'static str> {
    let mut v = ControlVisitor {
        facts: ControlFacts::default(),
        in_triggers: false,
    };
    insp.read(deb, Part::Control, &mut v)?;
    Ok(v.facts)
}
