// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What `--from-setup` writes, as one value, and the review of it by
//! the draw-only role of the setup.
//!
//! # The check value
//!
//! Once every check passed and the person's answers of the root part
//! are in, the files this run writes are known: their paths and their
//! bytes ([`planned`]). One 32-byte value stands for all of them, [`H`]:
//!
//! ```text
//! H = SHA-256( "pezate-setup-h/1\n"
//!              number of files          4 bytes, big-endian
//!              for each file, in the byte order of its path:
//!                length of the path     4 bytes, big-endian
//!                the path
//!                kind                   1 byte: 1 content, 2 the AI key
//!                32 bytes               kind 1: SHA-256(content)
//!                                       kind 2: SHA-256("pezate-setup-key/1\n"
//!                                                       nonce, key) )
//! ```
//!
//! The AI key file is part of it by its content, but through a value
//! made with a nonce of 32 random bytes that only this process holds
//! ([`Nonce`]; new in each run, never sent, shown or logged). So [`H`]
//! changes when the key changes, the same key gives another [`H`] in
//! each run, and nobody who sees [`H`] can try keys against it.
//!
//! # What was looked at
//!
//! With [`H`], one more value is taken, [`seen`]: a hash over everything
//! under the configuration directory (each name, its type, mode, owner
//! and size, the content of each regular file, the target of each link;
//! `signers.d`, `ai.d` and the marker are among them) and the polkit
//! rules file in place. It starts with the nonce too, as the AI key
//! file in place is part of it. It never leaves this process.
//!
//! Just before the first write, with the terminal's signal characters
//! off, both are made again ([`Reviewed::recheck`]): the files to write
//! must give the same [`H`], and the directory and the rules file must
//! give the same [`seen`]. Otherwise nothing is written
//! (`config_changed_since_setup` with the detail [`CHANGED_DETAIL`]).
//! This holds in line form as well.
//!
//! # The draw-only role
//!
//! When the launcher left a draw-only role running
//! ([`super::SetupSystem::draw_role`], [`super::draw_role`]: its socket
//! was kept across the hand-off), the root part does not draw the
//! screen itself. It builds one
//! `pezate_review::Review` ([`build`]) from the same lines its own
//! screen has ([`screen_text`]; a test holds the two equal), the files
//! to write with their bytes (the AI key file by its path only) and
//! [`H`] as the check value, and sends it as a `REVW` frame, within
//! [`SEND_TIMEOUT`]. The key is in no row and in no frame. The role
//! only shows it: no question of the line form is asked there.

//! Then exactly one frame is read, within [`REVIEW_TIMEOUT`]
//! ([`exchange`]): `CNFM` whose payload is, byte for byte, the one
//! payload that answers this review (`pezate_review::frame::
//! confirm_payload`, which holds [`H`]), or `STOP` with a reason code.
//! Any other tag, a length over the tag's limit, a payload that is not
//! equal, the end of the stream or the time running out writes nothing.
//! Whatever was read, the role is stopped next ([`DrawRole::stop`]), and
//! only then does root touch the terminal again.
//!
//! A confirmation by the role is not the person's yes. The role is an
//! unprivileged program that held the terminal; it could have drawn
//! anything, hidden any line and sent the right bytes. So root then
//! prints its own last check on the cleared terminal ([`final_text`]):
//! its four lines ([`final_lines`]: the approval key's fingerprint, the
//! AI service's host, the protection level, the number of files and the
//! short form of [`H`]), then every line the line form asks on its own
//! ([`asked_items`]: each marked line of the diff, the protection
//! level's line, the marked lines outside `pezate.toml`), each with its
//! `[n/m]`, its mark and why it is asked, all from root's own values.
//! Right under them it asks once ([`final_check`]): only `y` or `yes`
//! writes. Enter alone, anything else, and what was typed before the
//! question is on the screen do not. A check that does not fit the
//! terminal is shown a page at a time, and the question comes only
//! after its last line.
//!
//! When the review cannot be built (a line that a row refuses, or too
//! much to send), or the setup's own proposal is to be asked first, the
//! role is stopped and the root screen is shown in line form, as
//! without a role.
//!
//! [`H`]: Manifest::h

use std::cell::Cell;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use pezate_config::Declaration;
use pezate_config_diff::Diff;
use pezate_review::frame;
use pezate_review::{CheckValue, QuestionKind, Refused, Review, Row};
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};

use super::{
    asked_alone, asked_count, change_line, diff_text, review_heading, Extras, KeyPlan, Secret,
    Terminal, Writes, DECLINED_LINE, DIFF_BACKUP_OFFER_RISK, KEY_LINE, KEY_REPLACE_LINE,
    QUIET_BEFORE_READ, SCREEN_HEADER, SETUP_PERSON_CHOSEN, UNCHANGED_LINE,
};
use crate::approver::{ApproverPlan, SignerPlan};
use crate::{Error, Paths};

/// The first bytes of what [`Manifest::h`] hashes.
pub const H_MAGIC: &[u8] = b"pezate-setup-h/1\n";
/// The first bytes of what stands for the AI key file in [`Manifest::h`].
pub const KEY_MAGIC: &[u8] = b"pezate-setup-key/1\n";
/// The first bytes of what [`seen`] hashes.
pub const SEEN_MAGIC: &[u8] = b"pezate-setup-seen/1\n";

/// How long the draw-only role has to take the whole `REVW` frame. A
/// role that reads nothing cannot hold root up longer than this.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the draw-only role has from the `REVW` frame to its answer.
/// The person reads the whole change in that time.
pub const REVIEW_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// The detail of `config_changed_since_setup` when the files to write,
/// the configuration directory or the polkit rules are not what they
/// were when the change was shown.
pub const CHANGED_DETAIL: &str = "since_review";
/// The detail of `declined` when the draw-only role stopped (the person
/// left, or the role could not show the review).
pub const ROLE_STOPPED: &str = "review_stopped";
/// The detail of `declined` when no answer came within
/// [`REVIEW_TIMEOUT`].
pub const ROLE_TIMEOUT: &str = "review_timeout";
/// The detail of `declined` when the role's socket ended or failed.
pub const ROLE_CLOSED: &str = "review_closed";
/// The detail of `declined` for a frame that is not `CNFM` or `STOP`,
/// is over its limit, or carries a reason that is not a code.
pub const ROLE_PROTOCOL: &str = "review_protocol";
/// The detail of `declined` for a `CNFM` that does not answer the
/// review sent (another check value, another question, any other byte).
pub const ROLE_MISMATCH: &str = "review_mismatch";
/// The detail of `terminal_unwritable` when the draw-only role could
/// not be stopped, or the terminal not put back after it: root asks
/// nothing on a terminal another process may still draw on.
pub const ROLE_NOT_STOPPED: &str = "draw_role_not_stopped";

/// The most entries [`seen`] walks under the configuration directory.
pub const SEEN_ENTRIES_MAX: usize = 4096;
/// The largest regular file whose content [`seen`] hashes; a larger
/// one counts by its size and its change times.
pub const SEEN_FILE_MAX: u64 = 4 * 1024 * 1024;
/// How many directories deep [`seen`] reads (the configuration
/// directory is 1); a directory below that counts by its change times.
pub const SEEN_DEPTH: usize = 3;

/// The 32 random bytes of one run. Wiped when dropped; never shown.
pub struct Nonce(Secret);

impl Nonce {
    /// From the system's random bytes ([`super::SetupSystem::review_nonce`]).
    pub fn new(bytes: [u8; 32]) -> Nonce {
        Nonce(Secret(bytes.to_vec()))
    }

    fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }
}

impl std::fmt::Debug for Nonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Nonce(not shown)")
    }
}

fn io() -> Error {
    Error::new("io")
}

/// SHA-256 of `parts` joined, as its 32 bytes.
fn sha256(parts: &[&[u8]]) -> Result<[u8; 32], Error> {
    let mut h = pezate_plan_model::StreamHash::new();
    for p in parts {
        h.update(p);
    }
    digest_bytes(&h.finish())
}

/// The 32 bytes of `sha256:<64 lower-case hex digits>`.
fn digest_bytes(text: &str) -> Result<[u8; 32], Error> {
    let hex = text.strip_prefix("sha256:").ok_or_else(io)?.as_bytes();
    if hex.len() != 64 {
        return Err(io());
    }
    let digit = |c: u8| -> Result<u8, Error> {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
            .ok_or_else(io)
    };
    let mut out = [0u8; 32];
    for (b, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        let (hi, lo) = match pair {
            [hi, lo] => (digit(*hi)?, digit(*lo)?),
            _ => return Err(io()),
        };
        *b = (hi << 4) | lo;
    }
    Ok(out)
}

fn len_be(n: usize) -> Result<[u8; 4], Error> {
    u32::try_from(n).map(u32::to_be_bytes).map_err(|_| io())
}

/// One file this run writes.
pub struct Planned<'a> {
    /// The full path.
    pub path: String,
    /// The bytes written.
    pub bytes: &'a [u8],
    /// What the file is, for the review.
    pub kind: FileKind,
}

/// What a file of [`Planned`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// Its bytes are shown in the review.
    Shown,
    /// The AI key: never shown, and in [`Manifest::h`] only through the
    /// nonce.
    Key,
    /// The copy of the current `pezate.toml`: bytes that are on this
    /// server already, named in the review and not listed.
    Copy,
}

/// The files `w` writes, in the order it writes them. `current` is the
/// `pezate.toml` in place (the copy written holds exactly these bytes).
pub(super) fn planned<'a>(w: &Writes<'a>, current: Option<&'a [u8]>) -> Vec<Planned<'a>> {
    let dir = w.paths.config_dir.trim_end_matches('/');
    let mut out = Vec::new();
    if let Some((key, _)) = w.key {
        out.push(Planned {
            path: format!(
                "{dir}/{}/{}",
                pezate_config::ai_key_file::AI_KEY_DIR,
                pezate_config::ai_key_file::AI_KEY_FILE
            ),
            bytes: key.bytes(),
            kind: FileKind::Key,
        });
    }
    if let Some(p) = w.approver.filter(|p| p.signer == SignerPlan::Place) {
        out.push(Planned {
            path: format!(
                "{dir}/{}/{}",
                w.spaths.signers_name,
                crate::approver::signer_file(&p.person.name)
            ),
            bytes: p.line.as_bytes(),
            kind: FileKind::Shown,
        });
    }
    if let Some(bytes) = w.config {
        if let Some(cur) = current {
            out.push(Planned {
                path: format!("{dir}/{}", w.spaths.before_setup_name),
                bytes: cur,
                kind: FileKind::Copy,
            });
        }
        out.push(Planned {
            path: format!("{dir}/{}", w.paths.config_name),
            bytes,
            kind: FileKind::Shown,
        });
    }
    // As the write pairs them: the rules, the applied record, and the
    // needrestart drop-in only when its directory was opened.
    let outputs = if w.prepared.needrestart_dir.is_some() {
        3
    } else {
        2
    };
    for o in w.prepared.outputs.iter().take(outputs) {
        out.push(Planned {
            path: o.path.clone(),
            bytes: o.content.as_bytes(),
            kind: FileKind::Shown,
        });
    }
    out
}

/// The files to write as one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    h: [u8; 32],
    files: usize,
}

impl Manifest {
    /// See the module documentation, "The check value". `Err` when two
    /// files have the same path (nothing is written twice).
    pub fn of(files: &[Planned<'_>], nonce: &Nonce) -> Result<Manifest, Error> {
        let mut order: Vec<&Planned<'_>> = files.iter().collect();
        order.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        if order.windows(2).any(|w| match w {
            [a, b] => a.path == b.path,
            _ => false,
        }) {
            return Err(io());
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(H_MAGIC);
        buf.extend_from_slice(&len_be(order.len())?);
        for f in order {
            buf.extend_from_slice(&len_be(f.path.len())?);
            buf.extend_from_slice(f.path.as_bytes());
            let digest = match f.kind {
                FileKind::Shown | FileKind::Copy => {
                    buf.push(1);
                    sha256(&[f.bytes])?
                }
                FileKind::Key => {
                    buf.push(2);
                    sha256(&[KEY_MAGIC, nonce.bytes(), f.bytes])?
                }
            };
            buf.extend_from_slice(&digest);
        }
        Ok(Manifest {
            h: sha256(&[&buf])?,
            files: files.len(),
        })
    }

    /// The check value.
    pub fn h(&self) -> &[u8; 32] {
        &self.h
    }

    /// How many files are written.
    pub fn files(&self) -> usize {
        self.files
    }

    /// The short form of the check value a person compares
    /// ([`check_code`]).
    pub fn code(&self) -> String {
        check_code(&self.h)
    }
}

/// How many hexadecimal digits [`check_code`] shows.
pub const CHECK_CODE_DIGITS: usize = 12;

/// The short form of a check value that a person compares by eye: its
/// first six bytes as twelve lower-case hexadecimal digits in three
/// groups of four, `xxxx-xxxx-xxxx`. Root puts it in the last row of
/// the review and prints it again in its own lines afterwards.
///
/// It only helps a person see that both texts speak of the same files.
/// It decides nothing: the answer is compared over all 32 bytes.
pub fn check_code(h: &[u8; 32]) -> String {
    let mut out = String::with_capacity(CHECK_CODE_DIGITS + 2);
    for (i, b) in h.iter().take(CHECK_CODE_DIGITS / 2).enumerate() {
        if i > 0 && i % 2 == 0 {
            out.push('-');
        }
        for nibble in [b >> 4, b & 0x0f] {
            out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    out
}

/// What [`seen`] is counting towards [`SEEN_ENTRIES_MAX`].
struct Walk<'a> {
    hash: pezate_plan_model::StreamHash,
    entries: usize,
    buf: &'a mut Secret,
}

impl Walk<'_> {
    fn field(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.hash.update(&len_be(bytes.len())?);
        self.hash.update(bytes);
        Ok(())
    }

    fn number(&mut self, n: u64) {
        self.hash.update(&n.to_be_bytes());
    }

    /// Everything in `dir`, in the byte order of the names.
    fn dir(&mut self, dir: &OwnedFd, depth: usize) -> Result<(), Error> {
        let mut names: Vec<Vec<u8>> = Vec::new();
        for entry in rfs::Dir::read_from(dir).map_err(|_| io())? {
            let entry = entry.map_err(|_| io())?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            names.push(name.to_vec());
        }
        names.sort_unstable();
        self.number(names.len() as u64);
        for name in names {
            self.entries += 1;
            if self.entries > SEEN_ENTRIES_MAX {
                return Err(Error::new("too_large"));
            }
            self.entry(dir, &name, depth)?;
        }
        Ok(())
    }

    fn entry(&mut self, dir: &OwnedFd, name: &[u8], depth: usize) -> Result<(), Error> {
        self.field(name)?;
        let st = match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            // Gone since the listing: it counts as that, by its name.
            Err(rustix::io::Errno::NOENT) => {
                self.hash.update(b"-");
                return Ok(());
            }
            Err(_) => return Err(io()),
        };
        self.number(u64::from(st.st_mode));
        self.number(u64::from(st.st_uid));
        self.number(u64::from(st.st_gid));
        let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        match FileType::from_raw_mode(st.st_mode) {
            FileType::RegularFile if size <= SEEN_FILE_MAX => {
                self.hash.update(b"f");
                self.number(size);
                self.content(dir, name, &st)
            }
            FileType::Directory if depth < SEEN_DEPTH => {
                self.hash.update(b"d");
                let sub = rfs::openat(
                    dir,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| io())?;
                self.dir(&sub, depth + 1)
            }
            FileType::Symlink => {
                self.hash.update(b"l");
                let target = rfs::readlinkat(dir, name, Vec::new()).map_err(|_| io())?;
                self.field(target.as_bytes())
            }
            // A large file, a directory below the depth read, or
            // anything else: by its size and its change times. Nothing
            // but a regular file or a directory is ever opened.
            _ => {
                self.hash.update(b"o");
                self.number(size);
                self.number(st.st_mtime as u64);
                self.number(st.st_mtime_nsec as u64);
                self.number(st.st_ctime as u64);
                self.number(st.st_ctime_nsec as u64);
                Ok(())
            }
        }
    }

    /// The content of the regular file `name`, which `st` describes.
    /// The file opened must be that same regular file (open(2) with
    /// `O_NOFOLLOW` and `O_NONBLOCK`, then fstat(2)).
    fn content(&mut self, dir: &OwnedFd, name: &[u8], st: &rfs::Stat) -> Result<(), Error> {
        let fd = rfs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| io())?;
        let again = rfs::fstat(&fd).map_err(|_| io())?;
        if FileType::from_raw_mode(again.st_mode) != FileType::RegularFile
            || again.st_dev != st.st_dev
            || again.st_ino != st.st_ino
        {
            // Replaced between the two looks: the next look differs too.
            self.hash.update(b"!");
            return Ok(());
        }
        let mut left = SEEN_FILE_MAX + 1;
        let mut read = 0u64;
        while left > 0 {
            let chunk = self.buf.0.as_mut_slice();
            match rustix::io::read(&fd, chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let n = n.min(chunk.len());
                    self.hash.update(chunk.get(..n).unwrap_or(&[]));
                    left = left.saturating_sub(n as u64);
                    read += n as u64;
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(_) => return Err(io()),
            }
        }
        self.number(read);
        Ok(())
    }
}

/// The hash of what the decision was made from: the nonce, everything
/// under the configuration directory `config_dir`, and the polkit rules
/// file in place (`rules`: its bytes, `None` when there is none). See
/// the module documentation, "What was looked at". The buffer the files
/// are read through is wiped (the AI key file in place passes through
/// it).
pub(crate) fn seen(
    config_dir: &OwnedFd,
    rules: Option<&[u8]>,
    nonce: &Nonce,
) -> Result<[u8; 32], Error> {
    let mut buf = Secret(vec![0; 8192]);
    let mut walk = Walk {
        hash: pezate_plan_model::StreamHash::new(),
        entries: 0,
        buf: &mut buf,
    };
    walk.hash.update(SEEN_MAGIC);
    walk.hash.update(nonce.bytes());
    walk.dir(config_dir, 1)?;
    match rules {
        Some(bytes) => {
            walk.hash.update(b"R");
            let digest = sha256(&[bytes])?;
            walk.hash.update(&digest);
        }
        None => walk.hash.update(b"r"),
    }
    digest_bytes(&walk.hash.finish())
}

/// What was shown, to be held against what is about to be written.
pub(super) struct Reviewed {
    nonce: Nonce,
    manifest: Manifest,
    seen: [u8; 32],
}

impl Reviewed {
    /// Take both values now, for the change `w` would write.
    pub(super) fn take(
        w: &Writes<'_>,
        current: Option<&[u8]>,
        paths: &Paths,
        nonce: Nonce,
    ) -> Result<Reviewed, Error> {
        let manifest = Manifest::of(&planned(w, current), &nonce)?;
        let rules = super::previous_rules(w.prepared, paths)?;
        let seen = seen(w.config_dir, rules.as_deref(), &nonce)?;
        Ok(Reviewed {
            nonce,
            manifest,
            seen,
        })
    }

    /// The files to write as one value.
    pub(super) fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Both values once more, just before the first write: `current`
    /// and `rules` are the `pezate.toml` and the polkit rules read for
    /// the write. Any difference writes nothing.
    pub(super) fn recheck(
        &self,
        w: &Writes<'_>,
        current: Option<&[u8]>,
        rules: Option<&[u8]>,
    ) -> Result<(), Error> {
        let changed = || Error {
            code: "config_changed_since_setup",
            detail: Some(CHANGED_DETAIL),
            field: None,
            profile: None,
        };
        let manifest = Manifest::of(&planned(w, current), &self.nonce)?;
        if manifest != self.manifest {
            return Err(changed());
        }
        if seen(w.config_dir, rules, &self.nonce)? != self.seen {
            return Err(changed());
        }
        Ok(())
    }
}

/// How a read from the draw-only role ended without the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadEnd {
    /// The role closed its end, or the read failed.
    Closed,
    /// The deadline passed.
    Timeout,
}

/// The draw-only role the launcher left running, as the root part uses
/// it: one socket, and the way to stop it.
pub trait DrawRole {
    /// Write all of `bytes` to the role, waiting until `deadline` at
    /// most. `Err` when it could not, or the role did not take them in
    /// time.
    fn send(&mut self, bytes: &[u8], deadline: Instant) -> Result<(), ()>;
    /// Fill `buf` from the role, waiting until `deadline` at most.
    fn read_exact(&mut self, buf: &mut [u8], deadline: Instant) -> Result<(), ReadEnd>;
    /// Stop the role and every process of its uid, wait for them, check
    /// in `/proc` that none is left, and put the terminal back as the
    /// launcher does after a role (the saved settings, typed-ahead
    /// input dropped, the fixed reset sequence with the screen
    /// cleared). `Err` when a process is left or the terminal could not
    /// be put back: root then asks nothing and writes nothing.
    fn stop(&mut self) -> Result<(), ()>;
}

/// The largest `STOP` payload read from the role (a reason code).
pub const STOP_MAX: usize = 64;
/// The tag of the role's `STOP` frame.
pub const STOP: [u8; 4] = *b"STOP";

fn declined(detail: &'static str) -> Error {
    Error {
        code: "declined",
        detail: Some(detail),
        field: None,
        profile: None,
    }
}

/// A stop reason code: `[a-z0-9_]{1,64}` (the launcher's rule).
fn reason_ok(r: &[u8]) -> bool {
    (1..=STOP_MAX).contains(&r.len())
        && r.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Send `review` and read the role's one answer (see the module
/// documentation). `Ok` only for the `CNFM` that answers exactly this
/// review. The role is not stopped here: the caller does that next,
/// whatever this returns.
pub fn exchange(role: &mut dyn DrawRole, review: &Review) -> Result<(), Error> {
    let payload = frame::encode_review(review);
    let mut out = Vec::with_capacity(8 + payload.len());
    frame::write_frame(&mut out, frame::REVIEW, &payload).map_err(|_| io())?;
    role.send(&out, Instant::now() + SEND_TIMEOUT)
        .map_err(|()| declined(ROLE_CLOSED))?;
    let deadline = Instant::now() + REVIEW_TIMEOUT;
    let end = |e: ReadEnd| match e {
        ReadEnd::Closed => declined(ROLE_CLOSED),
        ReadEnd::Timeout => declined(ROLE_TIMEOUT),
    };
    let mut header = [0u8; 8];
    role.read_exact(&mut header, deadline).map_err(end)?;
    let [a, b, c, d, w, x, y, z] = header;
    let (tag, len) = ([a, b, c, d], u32::from_be_bytes([w, x, y, z]));
    let max = if tag == frame::CONFIRM {
        frame::MAX_CONFIRM_BYTES
    } else if tag == STOP {
        STOP_MAX
    } else {
        return Err(declined(ROLE_PROTOCOL));
    };
    let len = usize::try_from(len).map_err(|_| declined(ROLE_PROTOCOL))?;
    if len > max {
        return Err(declined(ROLE_PROTOCOL));
    }
    let mut body = vec![0u8; len];
    role.read_exact(&mut body, deadline).map_err(end)?;
    if tag == STOP {
        return Err(declined(if reason_ok(&body) {
            ROLE_STOPPED
        } else {
            ROLE_PROTOCOL
        }));
    }
    // The one payload that answers this review: this question, this
    // check value, the last row shown, the answer yes. Compared whole.
    if body != frame::confirm_payload(review.question(), review.check()) {
        return Err(declined(ROLE_MISMATCH));
    }
    Ok(())
}

/// Stop `role` and let root's lines through again (`held`). An error
/// here means root asks nothing more and writes nothing.
pub(super) fn stop_role(mut role: Box<dyn DrawRole>, held: &Cell<bool>) -> Result<(), Error> {
    let stopped = role.stop();
    drop(role);
    held.set(false);
    stopped.map_err(|()| Error {
        code: "terminal_unwritable",
        detail: Some(ROLE_NOT_STOPPED),
        field: None,
        profile: None,
    })
}

/// Standard output while a draw-only role may hold the terminal: what
/// root prints is kept (at most [`HELD_MAX`] bytes; more is dropped)
/// until the role was stopped, then written in order before the next
/// line. So no line of root is drawn over by the role or lost on its
/// screen.
pub(crate) struct Held<'a> {
    inner: &'a mut dyn Write,
    held: &'a Cell<bool>,
    kept: Vec<u8>,
}

/// The most bytes [`Held`] keeps.
pub const HELD_MAX: usize = 64 * 1024;

impl<'a> Held<'a> {
    pub(crate) fn new(inner: &'a mut dyn Write, held: &'a Cell<bool>) -> Held<'a> {
        Held {
            inner,
            held,
            kept: Vec::new(),
        }
    }

    /// Write what was kept. Called once the role is gone.
    pub(crate) fn release(&mut self) -> std::io::Result<()> {
        if self.kept.is_empty() {
            return Ok(());
        }
        let kept = std::mem::take(&mut self.kept);
        self.inner.write_all(&kept)
    }
}

impl Write for Held<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.held.get() {
            if self.kept.len().saturating_add(buf.len()) <= HELD_MAX {
                self.kept.extend_from_slice(buf);
            }
            return Ok(buf.len());
        }
        self.release()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.held.get() {
            return Ok(());
        }
        self.release()?;
        self.inner.flush()
    }
}

/// The facts of root's last lines, each made by root from what it
/// checked and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The approval key's line: the fingerprint of the public key root
    /// writes (or found registered), made by root from the key's bytes.
    pub key: String,
    /// The AI service's host, or [`NONE_WORD`].
    pub host: String,
    /// The protection level's public name, or what stands for none.
    pub level: String,
    /// The number of files written.
    pub files: usize,
    /// The short form of the check value.
    pub code: String,
}

/// Shown for an approval key or an AI host that there is not.
pub const NONE_WORD: &str = "none";
/// The approval key's value when the frame named no person.
pub const KEY_BY_HAND: &str = "none (register one by hand afterwards)";
/// The protection level's value when none is declared.
pub const LEVEL_NOT_DECLARED: &str = "not declared (treated as Protect-2)";
/// The protection level's value when the line in place is not valid.
pub const LEVEL_NOT_VALID: &str = "not valid (treated as Protect-2)";

impl Facts {
    /// From what root checked: the approver's plan, the endpoint of the
    /// proposed `[ai]` as `pezate_config::ai::check` read it, the level
    /// the configuration will hold, and the files to write.
    pub fn new(
        approver: Option<&ApproverPlan>,
        endpoint: Option<&pezate_config::ai::Endpoint>,
        level: Declaration,
        manifest: &Manifest,
    ) -> Facts {
        let key = match approver {
            None => KEY_BY_HAND.to_string(),
            Some(p) => match &p.signer {
                SignerPlan::Place => p.fingerprint.clone(),
                SignerPlan::Already(_) => format!("{} (already registered)", p.fingerprint),
            },
        };
        let level = match level {
            Declaration::Declared(l) => l.public_name().to_string(),
            Declaration::NotDeclared => LEVEL_NOT_DECLARED.to_string(),
            Declaration::Invalid => LEVEL_NOT_VALID.to_string(),
        };
        Facts {
            key,
            host: endpoint.map_or_else(|| NONE_WORD.to_string(), |e| e.host.clone()),
            level,
            files: manifest.files(),
            code: manifest.code(),
        }
    }
}

/// The heading of root's last lines.
pub const FINAL_HEADING: &str = "== Final check (printed by pezate's root part) ==";
/// Above the lines that need the person's approval, in root's last
/// check and on the review screen. `{total}` is counted from root's own
/// lists ([`asked_items`]).
pub const LIST_HEADING: &str = "Changes that need your approval: {total}";
/// The one question root asks after the draw-only role, under the
/// lines of [`LIST_HEADING`]. Only `y` or `yes` writes.
pub const FINAL_PROMPT: &str =
    "Write all of this? Type y to write; Enter alone writes nothing [y/N]: ";
/// Written when root's last check does not fit the terminal, under each
/// page but the last. What is typed there only shows the next lines.
pub const MORE_LINE: &str =
    "-- {shown} of {all} lines. Enter: next lines (this does not write anything) --";
/// The rows root's last check counts with when it was not told the size
/// the terminal had before the draw-only role was started
/// ([`super::DRAW_SIZE_ENV`]): the fewest the role is started on
/// (`pezate_setup_root::draw::MIN_ROWS`). The role held the terminal
/// and could have set its size (`TIOCSWINSZ`) larger than it is, so
/// that root would not page: the size read now is taken only when it is
/// smaller.
pub const ROWS_UNKNOWN: usize = 24;
/// The columns counted with as [`ROWS_UNKNOWN`]
/// (`pezate_setup_root::draw::MIN_COLUMNS`). A terminal counted narrower
/// than it is only pages sooner.
pub const COLUMNS_UNKNOWN: usize = 80;
/// The fewest rows a page of root's last check counts with, whatever
/// the terminal says.
pub const ROWS_MIN: usize = 6;

/// The four lines under [`FINAL_HEADING`], above the lines of
/// [`LIST_HEADING`].
pub fn final_lines(f: &Facts) -> [String; 4] {
    [
        format!("Approval key:     {}", f.key),
        format!("AI destination:   {}", f.host),
        format!("Protection level: {}", f.level),
        format!(
            "Files to write:   {}   check code {} (as on the review screen)",
            f.files, f.code
        ),
    ]
}

/// [`LIST_HEADING`] with its number.
pub fn list_heading(total: usize) -> String {
    LIST_HEADING.replace("{total}", &total.to_string())
}

/// Every line the person approves on its own, each with its `[n/m]`,
/// its mark and why it is asked, one text each (its lines end with a
/// newline): the lines of the diff asked alone ([`asked_alone`]: each
/// marked line, and the protection level's line whatever its mark),
/// then the marked lines outside `pezate.toml` (`extra.marked`: the
/// approval key, the group, snapper, the restart). Made from root's own
/// values only, the same texts as the line form shows before each of
/// its questions; `m` is the number of these texts.
pub fn asked_items(d: &Diff, extra: &Extras) -> Vec<String> {
    let alone = asked_count(d);
    let total = alone + extra.marked.len();
    let mut out = Vec::with_capacity(total);
    for (i, c) in d.changes.iter().filter(|c| asked_alone(c)).enumerate() {
        let mut s = format!("[{}/{total}] {}\n", i + 1, change_line(c));
        if let Some(n) = c.note() {
            s.push_str(&format!("    {n}\n"));
        }
        if c.key == "snapshot.backend" {
            s.push_str(&format!("    {DIFF_BACKUP_OFFER_RISK}\n"));
        }
        let chosen = SETUP_PERSON_CHOSEN.contains(&c.key);
        if let (true, Some(n)) = (chosen, extra.level_note.as_deref()) {
            s.push_str(&format!("    {n}\n"));
        }
        out.push(s);
    }
    for (i, (line, notes)) in extra.marked.iter().enumerate() {
        let mut s = format!("[{}/{total}] {line}\n", alone + i + 1);
        for note in notes {
            s.push_str(&format!("    {note}\n"));
        }
        out.push(s);
    }
    out
}

/// The text of root's last check above its question: [`FINAL_HEADING`],
/// [`final_lines`], then [`list_heading`] and each of `items`
/// ([`asked_items`]) with an empty line between them. `Err` when a line
/// is not one a review row could carry (a character that is not safe
/// on a terminal, or the AI line prefix): root prints none of it then.
pub fn final_text(f: &Facts, items: &[String]) -> Result<String, Error> {
    let mut screen = format!("{FINAL_HEADING}\n\n");
    for line in final_lines(f) {
        screen.push_str(&line);
        screen.push('\n');
    }
    if !items.is_empty() {
        screen.push('\n');
        screen.push_str(&list_heading(items.len()));
        screen.push('\n');
        for item in items {
            screen.push('\n');
            screen.push_str(item);
        }
    }
    screen.push('\n');
    // Root's own values only, escaped where they were made; this is the
    // second check behind that, the same one a review row passes.
    for line in screen.split('\n') {
        if Row::data(line).is_err() {
            return Err(Error::new("terminal_unwritable"));
        }
    }
    Ok(screen)
}

/// The screen rows `line` (without a line end) takes on a terminal
/// `cols` wide, at least 1: as a terminal breaks it, at the last column,
/// a character two columns wide ([`pezate_i18n::width`]) going to the
/// next row whole when only one column is left. `typed` more columns
/// follow it (what is typed after a question).
pub fn screen_rows(line: &str, cols: usize, typed: usize) -> usize {
    let cols = cols.max(2);
    let mut rows = 1;
    let mut at = 0;
    let mut buf = [0u8; 4];
    let widths = line
        .chars()
        .map(|c| pezate_i18n::width(c.encode_utf8(&mut buf)))
        .chain(std::iter::repeat_n(1, typed));
    for w in widths {
        if at + w > cols {
            rows += 1;
            at = 0;
        }
        at += w;
    }
    rows
}

/// `line` cut where the terminal breaks it ([`screen_rows`]): one piece
/// for each screen row, the same characters in the same order.
fn screen_pieces(line: &str, cols: usize) -> Vec<&str> {
    let cols = cols.max(2);
    let mut out = Vec::new();
    let mut start = 0;
    let mut at = 0;
    let mut buf = [0u8; 4];
    for (i, c) in line.char_indices() {
        let w = pezate_i18n::width(c.encode_utf8(&mut buf));
        if at + w > cols {
            out.push(&line[start..i]);
            start = i;
            at = 0;
        }
        at += w;
    }
    out.push(&line[start..]);
    out
}

/// The screen rows `text` takes when written at the start of a row
/// (each of its lines by [`screen_rows`]; `typed` columns after its
/// last line).
fn text_rows(text: &str, cols: usize, typed: usize) -> usize {
    let lines: Vec<&str> = text.split('\n').collect();
    let last = lines.len() - 1;
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| screen_rows(l, cols, if i == last { typed } else { 0 }))
        .sum()
}

/// The terminal's size (columns, rows) root's last check counts with:
/// what it says now, but never more than `before` (the size before the
/// role was started; [`COLUMNS_UNKNOWN`] x [`ROWS_UNKNOWN`] when not
/// told), that size when it cannot tell, and at least [`ROWS_MIN`]
/// rows.
pub fn counted_size(term: &mut dyn Terminal, before: Option<(usize, usize)>) -> (usize, usize) {
    let (max_cols, max_rows) = before.unwrap_or((COLUMNS_UNKNOWN, ROWS_UNKNOWN));
    let cols = term.columns().map_or(max_cols, |c| c.min(max_cols));
    let rows = term
        .rows()
        .map_or(max_rows, |r| r.min(max_rows))
        .max(ROWS_MIN);
    (cols, rows)
}

/// Root's own last check and its one question, on the terminal the
/// stopped role gave back ([`final_text`] above [`FINAL_PROMPT`]).
///
/// The rows are counted as the terminal shows them: each line broken at
/// the terminal's width ([`screen_rows`], wide characters as two
/// columns), the line under a page and the question as they are written
/// (in the language and wrapped). The size counted is never more than
/// `before`, the size the terminal had before the role was started
/// ([`counted_size`]), whatever it says after the role.
///
/// When the text and the question do not fit those rows, it is
/// written one page at a time, each but the last followed by
/// [`MORE_LINE`], each page small enough that it stays on the screen
/// with the line under it or with the question: typed-ahead input is
/// dropped, and one line is read
/// and thrown away, whatever it is (a `y` there only shows the next
/// lines). So the question comes only after the last line was written,
/// and every line the person approves was on the screen right above or
/// before it. The end of input on a page writes nothing.
///
/// Then: typed-ahead input is dropped, the question is written and has
/// reached the terminal, what is typed in the first
/// [`QUIET_BEFORE_READ`] after that is dropped as well, and one line is
/// read. Only `y` or `yes` writes; Enter alone, any other answer, the
/// end of input and a terminal that is not one write nothing
/// (`declined`). It is asked once.
pub fn final_check(
    term: &mut dyn Terminal,
    f: &Facts,
    items: &[String],
    before: Option<(usize, usize)>,
) -> Result<(), Error> {
    let unwritable = || Error::new("terminal_unwritable");
    let no = |term: &mut dyn Terminal| {
        let _ = term.write_str(&format!("{DECLINED_LINE}\n"));
        Error::new("declined")
    };
    if !term.is_terminal() {
        return Err(no(term));
    }
    let text = final_text(f, items)?;
    let (cols, rows) = counted_size(term, before);
    let shown = term.rendered(&text);
    // Every screen row, as the terminal breaks the lines: a line taller
    // than a page is written over more than one.
    let lines: Vec<&str> = shown
        .strip_suffix('\n')
        .unwrap_or(&shown)
        .split('\n')
        .flat_map(|l| screen_pieces(l, cols))
        .collect();
    // What is written under a page and under the last one, counted as
    // the terminal shows it (in the language, wrapped), with the
    // column of what is typed after it. The line under a page is
    // counted with the most digits it can have.
    let all = lines.len();
    let more_at = |shown: usize| {
        MORE_LINE
            .replace("{shown}", &shown.to_string())
            .replace("{all}", &all.to_string())
    };
    let more_rows = text_rows(&term.rendered(&more_at(all)), cols, 1);
    let prompt_rows = text_rows(&term.rendered(FINAL_PROMPT), cols, 1);
    term.flush_input().map_err(|()| unwritable())?;
    if all + prompt_rows <= rows {
        term.write_str(&text).map_err(|()| unwritable())?;
    } else {
        // Each page leaves room for the line under it, or for the
        // question when it is the last: no line scrolls away before
        // Enter or y is read under it.
        let page = rows.saturating_sub(more_rows.max(prompt_rows)).max(1);
        let mut at = 0;
        while at < all {
            let end = (at + page).min(all);
            let mut chunk = String::new();
            for l in &lines[at..end] {
                chunk.push_str(l);
                chunk.push('\n');
            }
            at = end;
            // Already in the language and wrapped: written as it is.
            term.write_str(&chunk).map_err(|()| unwritable())?;
            if at < all {
                term.flush_input().map_err(|()| unwritable())?;
                term.write_str(&more_at(at)).map_err(|()| unwritable())?;
                term.flush_output().map_err(|()| unwritable())?;
                if term.read_line().map_err(|()| unwritable())?.is_none() {
                    return Err(no(term));
                }
            }
        }
    }
    term.flush_input().map_err(|()| unwritable())?;
    term.write_str(FINAL_PROMPT).map_err(|()| unwritable())?;
    term.flush_output().map_err(|()| unwritable())?;
    term.wait(QUIET_BEFORE_READ);
    term.flush_input().map_err(|()| unwritable())?;
    match term.read_line().map_err(|()| unwritable())? {
        Some(a) if a == "y" || a == "yes" => Ok(()),
        _ => Err(no(term)),
    }
}

/// The text of the root screen without its questions: what
/// [`super::approve_with`] writes to the terminal, the prompts left
/// out. The review's rows are made from these lines, so that the two
/// forms of the screen show the same content (a test holds this text
/// equal to what the line form writes).
pub fn screen_text(d: &Diff, key: KeyPlan, restore: Option<&str>, extra: &Extras) -> String {
    let mut screen = if extra.heading_shown {
        String::new()
    } else {
        format!("{}\n\n", review_heading())
    };
    screen.push_str(SCREEN_HEADER);
    screen.push_str("\n\n");
    if d.is_empty() {
        screen.push_str(UNCHANGED_LINE);
        screen.push('\n');
    } else {
        screen.push_str(&diff_text(d));
    }
    let mut under: Vec<&str> = Vec::new();
    match key {
        KeyPlan::Keep => {}
        KeyPlan::Place => under.push(KEY_LINE),
        KeyPlan::Replace => under.push(KEY_REPLACE_LINE),
    }
    under.extend(extra.level.iter().map(String::as_str));
    under.extend(restore);
    under.extend(extra.info.iter().map(String::as_str));
    if !under.is_empty() {
        screen.push('\n');
    }
    for line in under {
        screen.push_str(line);
        screen.push('\n');
    }
    // Read only: the lines root asks about after this screen, under
    // the heading root's last check has above them.
    let items = asked_items(d, extra);
    if !items.is_empty() {
        screen.push_str(&format!("\n{}\n", list_heading(items.len())));
    }
    for item in items {
        screen.push('\n');
        screen.push_str(&item);
        screen.push('\n');
    }
    screen.push('\n');
    screen
}

/// The heading of the files in the review.
pub const FILES_HEADING: &str = "Files this setup writes:";
/// A file whose bytes follow, each line indented by four spaces.
pub const FILE_SHOWN: &str = "{path} ({bytes} bytes):";
/// The AI key file.
pub const FILE_KEY: &str = "{path}: the AI key (not shown)";
/// The copy of the current `pezate.toml`.
pub const FILE_COPY: &str =
    "{path}: a copy of the pezate.toml in place now ({bytes} bytes, not listed)";
/// The heading of the facts root prints again after the screen.
pub const FACTS_HEADING: &str = "What pezate's root part prints again after this screen:";
/// The last lines of the review but one.
pub const AFTER_SCREEN: &str = "After this screen closes, pezate's root part prints four lines \
     and every change that needs your approval, and asks you once more. Check that they match \
     what you chose.";
/// Above [`AFTER_SCREEN`]: why the last check is not on this screen.
pub const PLAIN_ON_PURPOSE: &str = "The last check is plain text on purpose: pezate's root part \
     prints it itself, so that no other part can change what you see there.";
/// The last line of the review.
pub const CHECK_CODE: &str = "Check code: {code} (the same code is printed there)";

/// One line of a file as a row can carry it: printable ASCII as it is,
/// every other byte as `\xNN` (the file is hashed as its bytes; this is
/// only how a line is shown), indented by four spaces so that no line
/// of a file starts where pezate's own lines start.
pub fn file_line(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(4 + bytes.len());
    out.push_str("    ");
    for b in bytes {
        if (b' '..=b'~').contains(b) {
            out.push(char::from(*b));
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

/// Whether `line` of the root screen is, whole, one sentence of
/// pezate's own with no value in it: one of the English texts with a
/// translation that has no placeholder (leading spaces aside). A line
/// made from a template with a value in it, a line of the diff, and
/// anything else is data.
fn is_fixed(line: &str) -> bool {
    let body = line.trim_start_matches(' ');
    !body.is_empty()
        && crate::setup_texts::KEYED
            .iter()
            .any(|(_, english)| !english.contains('{') && *english == body)
}

/// The review for the draw-only role: the lines of the root screen
/// ([`screen_text`]; a whole sentence of pezate's own with no value in
/// it as a fixed row, every other line as data), the files to
/// write, the facts root prints again, and the check code. The check
/// value is [`Manifest::h`]; the question is the setup's. `Err` when a
/// row or the whole review is refused (nothing is cut to fit).
///
/// The rows are in `lang`, translated by root from its own tables
/// before they are sent: each line of the screen as the line form
/// shows it ([`crate::setup_texts::shown`]), the sentences of the
/// review itself by [`crate::setup_texts::REVIEW_KEYED`]. The values,
/// the lines of the files and the facts stay as they are; a language
/// without a translation shows English.
pub fn build(
    screen: &str,
    files: &[Planned<'_>],
    facts: &Facts,
    h: &[u8; 32],
    lang: pezate_i18n::Lang,
) -> Result<Review, Refused> {
    let tr = |english: &'static str| crate::setup_texts::review_text(lang, english);
    let mut rows = Vec::new();
    let text = screen.strip_suffix('\n').unwrap_or(screen);
    for line in text.split('\n') {
        let fixed = is_fixed(line);
        let shown = crate::setup_texts::shown(lang, line);
        rows.push(if fixed {
            Row::fixed(&shown)?
        } else {
            Row::data(&shown)?
        });
    }
    rows.push(Row::fixed(tr(FILES_HEADING))?);
    for f in files {
        let bytes = f.bytes.len().to_string();
        match f.kind {
            FileKind::Key => rows.push(Row::value(tr(FILE_KEY), &[("path", &f.path)])?),
            FileKind::Copy => rows.push(Row::value(
                tr(FILE_COPY),
                &[("path", &f.path), ("bytes", &bytes)],
            )?),
            FileKind::Shown => {
                rows.push(Row::value(
                    tr(FILE_SHOWN),
                    &[("path", &f.path), ("bytes", &bytes)],
                )?);
                let body = f.bytes.strip_suffix(b"\n").unwrap_or(f.bytes);
                if !f.bytes.is_empty() {
                    for line in body.split(|b| *b == b'\n') {
                        rows.push(Row::data(&file_line(line))?);
                    }
                }
            }
        }
    }
    rows.push(Row::data("")?);
    rows.push(Row::fixed(tr(FACTS_HEADING))?);
    for line in final_lines(facts).iter().take(3) {
        rows.push(Row::data(line)?);
    }
    rows.push(Row::data(&format!("Files to write:   {}", facts.files))?);
    rows.push(Row::data("")?);
    rows.push(Row::fixed(tr(PLAIN_ON_PURPOSE))?);
    rows.push(Row::fixed(tr(AFTER_SCREEN))?);
    rows.push(Row::value(tr(CHECK_CODE), &[("code", &facts.code)])?);
    Review::new(QuestionKind::SetupWrite, CheckValue::setup(*h), rows)
}
