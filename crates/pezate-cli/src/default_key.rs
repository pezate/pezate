// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The default approval key of `pezate approve`, `pezate rollback` and
//! `pezate keep`, used when `--key` is not given.
//!
//! The key is [`pezate_config::approval_key::PRIVATE`] below the home
//! directory of the caller's entry in `/etc/passwd` (the `pw_dir` that
//! getpwuid(3) would give for getuid(2); passwd(5):
//! `name:password:UID:GID:GECOS:directory:shell`). The `HOME` variable is
//! never read: a variable set by whoever started the command does not
//! choose the key. Users known only through another name service (no
//! line in `/etc/passwd`) have no default key and pass `--key`.
//!
//! The directories on the way are walked one at a time without following
//! a link: `pw_dir` itself is opened with `O_PATH | O_NOFOLLOW` (a link
//! there is refused), then `.config` and `.config/pezate` each below the
//! one before with `openat2(2)` and `RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH`. Each directory descriptor is
//! checked with fstat(2): a directory owned by the caller or by root, not
//! writable by group or others. So nobody but the caller and root can
//! replace a key file between this check and `ssh-keygen` opening the
//! same path.
//!
//! Both files are opened below the `.config/pezate` descriptor with
//! `openat2(2)` and the same resolve flags, and with `O_RDONLY |
//! O_NONBLOCK | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC` (open(2)), so a link is
//! refused and a FIFO cannot block the command. Each descriptor is
//! checked with fstat(2): a
//! regular file owned by the caller. The private key must not be open to
//! group or others at all (no read, write or execute bit), as ssh(1) asks
//! of identity files; its bytes are never read here (`ssh-keygen` reads
//! them when it signs). The public key must not be writable by group or
//! others, and must be one key that [`pezate_approval::Signer::parse`]
//! accepts (`ssh-ed25519` or `sk-ssh-ed25519@openssh.com`). Whether the
//! public key is the half of the private key is not checked here: a
//! signature by another private key is refused by the executor.
//!
//! Before anything is signed, the public key must be one of the keys in
//! `signers.d` now, compared as the executor compares signers: by the key
//! itself (its SHA-256 fingerprint, as ssh-keygen(1) `-l` prints it), not
//! by file name or comment. When it is not, the command refuses; no other
//! key is tried. This is an early refusal only: the executor's check of
//! the signature against `signers.d` is the one that counts.
//!
//! A security key (`sk-` key types, decided from the first word of the
//! `.pub` file, never from the private key) is refused with
//! [`KIND_NOT_SUPPORTED`]: this version does not use one as the approval
//! key. The same is checked for `--key` ([`given_kind`]). The public key
//! of a key given with `--key` is compared with `signers.d` the same way
//! before anything is shown ([`given_in_signers`]), and refused with the
//! executor's own code, [`UNKNOWN_SIGNER`], when it is not there. A key that has
//! no passphrase is refused with [`NO_PASSPHRASE`] by
//! [`crate::sign::require_passphrase`], whichever way it was chosen. A
//! login without a terminal that can be opened is refused with
//! [`NO_TERMINAL`] by [`crate::sign::require_terminal`], before the
//! person is asked to sign.
//!
//! Every refusal is a fixed code with a fixed sentence that tells the way
//! out ([`REFUSALS`]). Nothing read from the files is printed.

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use pezate_config::approval_key;

/// No entry with that uid and an absolute home directory in `/etc/passwd`.
pub const NO_USER: &str = "approval_key_no_user";
/// The private or the public key is missing.
pub const MISSING: &str = "approval_key_missing";
/// A link is at the key path or in a directory below `pw_dir`.
pub const LINK: &str = "approval_key_link";
/// A key path is a FIFO, a device, a socket or a directory.
pub const NOT_FILE: &str = "approval_key_not_file";
/// A key file is owned by another uid.
pub const WRONG_OWNER: &str = "approval_key_wrong_owner";
/// The private key is open to group or others, or the public key is
/// writable by them.
pub const OPEN_TO_OTHERS: &str = "approval_key_open_to_others";
/// A key file could not be opened or read.
pub const UNREADABLE: &str = "approval_key_unreadable";
/// A directory on the way (`pw_dir`, `.config`, `.config/pezate`) is
/// not a directory owned by the caller or root and closed to writes by
/// group and others.
pub const DIR_UNTRUSTED: &str = "approval_key_dir_untrusted";
/// The public key is not one ed25519 public key line.
pub const BAD_PUBLIC: &str = "approval_key_bad_public";
/// `signers.d` could not be read, or is not a directory owned by root
/// and closed to writes by group and others.
pub const SIGNERS_UNREADABLE: &str = "approval_key_signers_unreadable";
/// The public key is not one of the keys in `signers.d`.
pub const NOT_IN_SIGNERS: &str = "approval_key_not_in_signers";
/// The public key of a key given with `--key` is not in `signers.d`:
/// the code the executor would refuse its signature with
/// (`pezate_approval::Error::UnknownSigner`), given before the screen.
pub const UNKNOWN_SIGNER: &str = "unknown_signer";
/// The key is a security key (an `sk-` key type).
pub const KIND_NOT_SUPPORTED: &str = "approval_key_kind_not_supported";
/// The private key opens with an empty passphrase
/// ([`crate::sign::require_passphrase`]).
pub const NO_PASSPHRASE: &str = crate::sign::NO_PASSPHRASE;
/// The terminal `ssh-keygen` asks for the passphrase on cannot be opened
/// ([`crate::sign::require_terminal`]).
pub const NO_TERMINAL: &str = crate::sign::NO_TERMINAL;

/// The fixed sentence printed after each refusal code, on the next line.
/// Each tells the way out: the way by hand of the getting-started guide
/// (`pezate setup` makes the key only the first time, and refuses once a
/// configuration exists), or `--key`. The refusals of the file checks
/// (link, not a regular file, owner, mode, directories on the way) name
/// only the fix of the files: a key given with `--key` is not checked
/// that way, so it is not offered as the way past them.
pub const REFUSALS: &[(&str, &str)] = &[
    (
        NO_USER,
        "your user id has no entry with a home directory in /etc/passwd, so there is no default approval key. Pass --key <path>.",
    ),
    (
        MISSING,
        "there is no approval key at ~/.config/pezate/approval_ed25519 and ~/.config/pezate/approval_ed25519.pub (in the home directory of /etc/passwd, not $HOME). To make one by hand, see \"2. Allow yourself to approve\" in the getting-started guide (create the key with ssh-keygen, then an administrator puts the .pub file in signers.d and adds you to pezate-admin), or pass --key <path>.",
    ),
    (
        LINK,
        "a link is at the approval key path or in a directory below your home directory; pezate does not follow links there. Put the files themselves there (see \"2. Allow yourself to approve\" in the getting-started guide).",
    ),
    (
        NOT_FILE,
        "the approval key path is not a regular file. Put the key files themselves there (see \"2. Allow yourself to approve\" in the getting-started guide).",
    ),
    (
        WRONG_OWNER,
        "the approval key is not owned by your user id. Create your own key as yourself with ssh-keygen (see \"2. Allow yourself to approve\" in the getting-started guide).",
    ),
    (
        OPEN_TO_OTHERS,
        "the private approval key is open to group or others, or its .pub file can be written by them. Make the private key readable by you only (chmod 600) and the .pub writable by you only.",
    ),
    (
        UNREADABLE,
        "the approval key could not be read. Check the key files (see \"2. Allow yourself to approve\" in the getting-started guide), or pass --key <path>.",
    ),
    (
        DIR_UNTRUSTED,
        "your home directory, ~/.config or ~/.config/pezate is not a directory owned by you or root, or can be written by group or others. Make it writable by you only (chmod go-w).",
    ),
    (
        BAD_PUBLIC,
        "the .pub file of the approval key is not one ssh-ed25519 or sk-ssh-ed25519@openssh.com public key. Put the public key of your private key there (see \"2. Allow yourself to approve\" in the getting-started guide), or pass --key <path>.",
    ),
    (
        SIGNERS_UNREADABLE,
        "signers.d could not be read, or is not a directory owned by root that only root can write, so the approval key cannot be checked. Ask an administrator to fix it (see \"2. Allow yourself to approve\" in the getting-started guide), or pass --key <path>.",
    ),
    (
        NOT_IN_SIGNERS,
        "the public key of your approval key is not in signers.d (or signers.d does not exist), so the executor would refuse its signature; no other key is tried. Ask an administrator to put your .pub file in signers.d (see \"2. Allow yourself to approve\" in the getting-started guide), or pass --key <path>.",
    ),
    (
        KIND_NOT_SUPPORTED,
        "pezate does not use a security key (sk-ssh-ed25519) as the approval key in this version. Make an ed25519 key with a passphrase (see \"2. Allow yourself to approve\" in the getting-started guide).",
    ),
    (
        NO_PASSPHRASE,
        "the approval key has no passphrase, so pezate does not use it. Add one with ssh-keygen -p -f ~/.config/pezate/approval_ed25519 (or the file you gave with --key); ssh-keygen asks for it on your terminal, and pezate never reads it.",
    ),
    (
        NO_TERMINAL,
        "ssh-keygen cannot ask for the passphrase of the approval key here: this login has no terminal that can be opened (/dev/tty), so nothing was signed. Run this from a login that has a terminal, such as an SSH session or the console.",
    ),
];

/// The fixed sentence for refusal `code`; empty for a code not in
/// [`REFUSALS`].
pub fn advice(code: &str) -> &'static str {
    REFUSALS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or("", |(_, t)| *t)
}

/// The user database read for `pw_dir`.
pub const PASSWD: &str = "/etc/passwd";
/// Most bytes of [`PASSWD`] read.
pub const MAX_PASSWD: u64 = 1 << 20;
/// The approvers' directory when the configuration does not name another
/// (`approval.signers`).
pub const DEFAULT_SIGNERS: &str = "/etc/pezate/signers.d/";
/// Most entries of `signers.d` looked at (the executor's limit).
pub const MAX_SIGNERS: usize = 256;

/// The approvers' directory: `approval.signers` of the configuration
/// `config` (the bytes of `/etc/pezate/pezate.toml`; empty when it is
/// missing) when it parses (by the deb or the rpm rules), else [`DEFAULT_SIGNERS`].
pub fn configured_signers(config: Option<&[u8]>) -> PathBuf {
    config
        .and_then(|b| {
            pezate_config::parse_for(b, pezate_pkgver::Format::Deb)
                .or_else(|_| pezate_config::parse_for(b, pezate_pkgver::Format::Rpm))
                .ok()
        })
        .map_or_else(
            || PathBuf::from(DEFAULT_SIGNERS),
            |c| PathBuf::from(c.approval.signers),
        )
}

/// Where to look, and as whom. In use: [`PASSWD`], the configured
/// `signers.d`, `getuid()` and root (0); tests put all of it in a
/// temporary directory and name their own uids.
#[derive(Debug, Clone)]
pub struct Places<'a> {
    /// The passwd(5) file.
    pub passwd: &'a Path,
    /// The approvers' directory.
    pub signers: &'a Path,
    /// The caller's uid.
    pub uid: u32,
    /// Root's uid: the owner required of `signers` and its files, and
    /// the one other owner allowed for the directories on the way to the
    /// key.
    pub root: u32,
}

/// The key to sign with: `given` (from `--key`) when there is one, as it
/// is, without looking at the default key at all; otherwise the default
/// key found by `default`.
pub fn choose(
    given: Option<&Path>,
    default: impl FnOnce() -> Result<PathBuf, &'static str>,
) -> Result<PathBuf, &'static str> {
    match given {
        Some(k) => Ok(k.to_path_buf()),
        None => default(),
    }
}

/// The default private key of `p.uid`, checked as the module says, and
/// found in `p.signers`. The path returned is the one `ssh-keygen` is
/// given; its bytes are not read here.
pub fn find(p: &Places<'_>) -> Result<PathBuf, &'static str> {
    find_with_fingerprint(p).map(|(key, _)| key)
}

/// [`find`], and the fingerprint of the key's public half
/// (`SHA256:<base64>`, the form ssh-keygen(1) `-l` prints): the very
/// value that was found in `p.signers`, so that what is shown to the
/// person as the key's fingerprint is what was compared.
pub fn find_with_fingerprint(p: &Places<'_>) -> Result<(PathBuf, String), &'static str> {
    let home = pw_dir(p.passwd, p.uid).ok_or(NO_USER)?;
    // pw_dir itself, not followed if it is a link.
    let home_fd = rustix::fs::open(
        &home,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => MISSING,
        _ => UNREADABLE,
    })?;
    check_dir(&home_fd, p)?;
    // Then each directory below it, from the one before.
    let mut dir = home_fd;
    for part in approval_key::DIR.split('/') {
        let next = pezate_safe_open::openat2(
            &dir,
            part,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            NO_LINKS,
        )
        .map_err(|e| match e {
            Errno::NOENT => MISSING,
            Errno::LOOP | Errno::XDEV => LINK,
            Errno::NOTDIR => DIR_UNTRUSTED,
            _ => UNREADABLE,
        })?;
        check_dir(&next, p)?;
        dir = next;
    }
    // The private key: opened and checked, never read.
    let private = open_key(&dir, approval_key::NAME)?;
    check_key(&private, p.uid, 0o077)?;
    drop(private);
    let public = open_key(&dir, &format!("{}.pub", approval_key::NAME))?;
    let st = check_key(&public, p.uid, 0o022)?;
    let bytes = read_bounded(public, st.st_size)
        .map_err(|_| UNREADABLE)?
        .ok_or(BAD_PUBLIC)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| BAD_PUBLIC)?;
    let mine = pezate_approval::Signer::parse("approval_ed25519.pub", text)
        .map_err(|_| BAD_PUBLIC)?
        .fingerprint();
    if !kind_supported(text) {
        return Err(KIND_NOT_SUPPORTED);
    }
    if !in_signers(p.signers, p.root, &mine)? {
        return Err(NOT_IN_SIGNERS);
    }
    Ok((home.join(approval_key::PRIVATE), mine))
}

/// Whether the public key text `text` is of a kind used as the approval
/// key: its first word (the key type, as in an OpenSSH `.pub` file) does
/// not start with `sk-` (a security key).
pub fn kind_supported(text: &str) -> bool {
    !text
        .split_ascii_whitespace()
        .next()
        .is_some_and(|t| t.starts_with("sk-"))
}

/// The kind check of [`kind_supported`] for a key given with `--key`, on
/// its public key ([`given_public`]). When that cannot be read as a
/// regular file there is nothing to decide from, and the key goes on to
/// the passphrase check.
pub fn given_kind(key: &Path) -> Result<(), &'static str> {
    match given_public(key) {
        Some(text) if !kind_supported(&text) => Err(KIND_NOT_SUPPORTED),
        _ => Ok(()),
    }
}

/// The check of a key given with `--key` against `signers` (owned by
/// `root`), as [`find`] checks the default key: its public key
/// ([`given_public`]) must be one of the keys there, compared by its
/// fingerprint. [`UNKNOWN_SIGNER`] when it is not, or when `signers`
/// does not exist. When the public key cannot be read or is not one key,
/// or `signers` cannot be read, there is nothing to decide from here:
/// the key goes on, and the executor's check is the one that counts.
pub fn given_in_signers(key: &Path, signers: &Path, root: u32) -> Result<(), &'static str> {
    let Some(text) = given_public(key) else {
        return Ok(());
    };
    let Ok(signer) = pezate_approval::Signer::parse("key.pub", &text) else {
        return Ok(());
    };
    match in_signers(signers, root, &signer.fingerprint()) {
        Ok(false) => Err(UNKNOWN_SIGNER),
        Ok(true) | Err(_) => Ok(()),
    }
}

/// The fingerprint (`SHA256:<base64>`, the form ssh-keygen(1) `-l`
/// prints) of a key given with `--key`, from its public key
/// ([`given_public`]) as [`given_in_signers`] reads it. `None` when the
/// public key cannot be read or is not one key: there is then nothing to
/// show, as there was nothing to decide from. For showing only: it
/// refuses nothing, and the executor's check of the signature is the
/// one that counts.
pub fn given_fingerprint(key: &Path) -> Option<String> {
    let text = given_public(key)?;
    pezate_approval::Signer::parse("key.pub", &text)
        .ok()
        .map(|s| s.fingerprint())
}

/// The public key text of a key given with `--key`: the file itself when
/// its name ends in `.pub`, else `<key>.pub`. A `.pub` given as the key
/// does not sign: ssh-keygen runs without the agent's socket (see
/// `sign::AGENT_VARS`), so a private half held by ssh-agent is
/// never used, and the passphrase is typed at every signature. Only that
/// public key file is read, at
/// most [`pezate_approval::MAX_SIGNER_FILE`] bytes, opened without
/// blocking on a FIFO; the private key is not opened. `None` when it
/// cannot be read as a regular file of UTF-8 text.
fn given_public(key: &Path) -> Option<String> {
    let public = if key.extension().is_some_and(|e| e == "pub") {
        key.to_path_buf()
    } else {
        let mut p = key.as_os_str().to_owned();
        p.push(".pub");
        PathBuf::from(p)
    };
    let fd = rustix::fs::open(
        &public,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = rustix::fs::fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    let bytes = read_bounded(fd, st.st_size).ok()??;
    String::from_utf8(bytes).ok()
}

/// The home directory of the first entry of `uid` in the passwd file at
/// `path`, read up to [`MAX_PASSWD`] bytes. `None` when the file cannot
/// be read, has no well-formed entry for `uid`, or its directory is not
/// an absolute path.
pub fn pw_dir(path: &Path, uid: u32) -> Option<PathBuf> {
    let f = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    f.take(MAX_PASSWD).read_to_end(&mut bytes).ok()?;
    pw_dir_in(&bytes, uid)
}

/// [`pw_dir`] from the passwd text `bytes`.
pub fn pw_dir_in(bytes: &[u8], uid: u32) -> Option<PathBuf> {
    let want = uid.to_string();
    bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty() && !l.starts_with(b"#") && !l.starts_with(b"+"))
        .map(|l| l.split(|b| *b == b':').collect::<Vec<_>>())
        .find(|f| f.len() == 7 && f[2] == want.as_bytes())
        .map(|f| f[5])
        .filter(|d| d.starts_with(b"/"))
        .map(|d| PathBuf::from(OsStr::from_bytes(d)))
}

/// The resolve flags of every open below a directory descriptor.
const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);

/// The open flags of every file opened here.
fn file_flags() -> OFlags {
    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC
}

/// fstat the directory descriptor `fd`: [`LINK`] for a link, else
/// [`DIR_UNTRUSTED`] unless it is a directory owned by `p.uid` or
/// `p.root` and not writable by group or others.
fn check_dir(fd: &OwnedFd, p: &Places<'_>) -> Result<(), &'static str> {
    let st = rustix::fs::fstat(fd).map_err(|_| UNREADABLE)?;
    check_dir_stat(st.st_mode, st.st_uid, p.uid, p.root)
}

/// The checks of [`check_dir`] on the values fstat gave.
pub fn check_dir_stat(mode: u32, owner: u32, uid: u32, root: u32) -> Result<(), &'static str> {
    match FileType::from_raw_mode(mode) {
        FileType::Symlink => Err(LINK),
        FileType::Directory if (owner == uid || owner == root) && mode & 0o022 == 0 => Ok(()),
        _ => Err(DIR_UNTRUSTED),
    }
}

/// Open the key file `name` below the key directory `dir`.
fn open_key(dir: &OwnedFd, name: &str) -> Result<OwnedFd, &'static str> {
    pezate_safe_open::openat2(dir, name, file_flags(), Mode::empty(), NO_LINKS).map_err(|e| match e
    {
        Errno::NOENT => MISSING,
        Errno::LOOP | Errno::XDEV => LINK,
        Errno::NXIO | Errno::NOTDIR => NOT_FILE,
        _ => UNREADABLE,
    })
}

/// fstat `fd`: a regular file owned by `uid`, with none of the bits of
/// `closed` set in its mode.
fn check_key(fd: &OwnedFd, uid: u32, closed: u32) -> Result<rustix::fs::Stat, &'static str> {
    let st = rustix::fs::fstat(fd).map_err(|_| UNREADABLE)?;
    check_stat(st.st_mode, st.st_uid, uid, closed)?;
    Ok(st)
}

/// The checks of [`check_key`] on the values fstat gave: separate, so
/// that another owner can be tried without chown.
pub fn check_stat(mode: u32, owner: u32, uid: u32, closed: u32) -> Result<(), &'static str> {
    if FileType::from_raw_mode(mode) != FileType::RegularFile {
        return Err(NOT_FILE);
    }
    if owner != uid {
        return Err(WRONG_OWNER);
    }
    if mode & closed != 0 {
        return Err(OPEN_TO_OTHERS);
    }
    Ok(())
}

/// Read `fd`, whose size was `size`, when it is at most
/// [`pezate_approval::MAX_SIGNER_FILE`] bytes; `None` when it is larger.
fn read_bounded(fd: OwnedFd, size: i64) -> std::io::Result<Option<Vec<u8>>> {
    let max = pezate_approval::MAX_SIGNER_FILE as u64;
    if u64::try_from(size).map_or(true, |s| s > max) {
        return Ok(None);
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)?;
    Ok((buf.len() as u64 <= max).then_some(buf))
}

/// Whether a key with fingerprint `fingerprint` is in the directory
/// `dir`, owned by `owner` and not writable by group or others. A
/// missing directory holds no key. Entries that are not regular files
/// owned by `owner`, that cannot be read, or that are not one key, are
/// passed over: the executor refuses such a directory as a whole, and
/// its refusal is the one that counts.
fn in_signers(dir: &Path, owner: u32, fingerprint: &str) -> Result<bool, &'static str> {
    // A trailing slash would make O_NOFOLLOW follow a link.
    let raw = dir.as_os_str().as_bytes();
    let end = raw.len() - raw.iter().rev().take_while(|b| **b == b'/').count();
    let dir = Path::new(OsStr::from_bytes(raw.get(..end.max(1)).unwrap_or(b"/")));
    let fd = match rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(false),
        Err(_) => return Err(SIGNERS_UNREADABLE),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| SIGNERS_UNREADABLE)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != owner
        || st.st_mode & 0o022 != 0
    {
        return Err(SIGNERS_UNREADABLE);
    }
    let mut list = rustix::fs::Dir::read_from(&fd).map_err(|_| SIGNERS_UNREADABLE)?;
    // Every name first: a directory over the limit is refused whatever
    // order the entries come in, as the executor refuses it.
    let mut names = Vec::new();
    while let Some(entry) = list.read() {
        let entry = entry.map_err(|_| SIGNERS_UNREADABLE)?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() == MAX_SIGNERS {
            return Err(SIGNERS_UNREADABLE);
        }
        names.push(name.to_vec());
    }
    Ok(names
        .iter()
        .any(|n| signer_matches(&fd, OsStr::from_bytes(n), owner, fingerprint)))
}

/// Whether the entry `name` of `dir` is a regular file owned by `owner`,
/// not writable by group or others, holding one key with `fingerprint`.
fn signer_matches(dir: &OwnedFd, name: &OsStr, owner: u32, fingerprint: &str) -> bool {
    let Ok(fd) = pezate_safe_open::openat2(dir, name, file_flags(), Mode::empty(), NO_LINKS) else {
        return false;
    };
    let Ok(st) = rustix::fs::fstat(&fd) else {
        return false;
    };
    if check_stat(st.st_mode, st.st_uid, owner, 0o022).is_err() {
        return false;
    }
    let Ok(Some(bytes)) = read_bounded(fd, st.st_size) else {
        return false;
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|t| pezate_approval::Signer::parse("signer", t).ok())
        .is_some_and(|s| s.fingerprint() == fingerprint)
}

#[cfg(test)]
#[path = "default_key_tests.rs"]
mod tests;
