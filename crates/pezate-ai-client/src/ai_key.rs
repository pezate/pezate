// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The API key of a model behind an HTTPS endpoint.
//!
//! The key reaches the planner as a systemd credential: the unit names it
//! with `LoadCredential=`, and the planner reads exactly one file,
//! [`CREDENTIAL_NAME`] in the directory that the environment variable
//! [`CREDENTIALS_ENV`] names. No configuration value, other environment
//! variable, argument or file is ever consulted. The caller reads that one
//! variable and passes its value to [`read`]; nothing is searched for.
//!
//! The file is opened without following links (`openat2` with
//! `RESOLVE_NO_SYMLINKS`, or the walk of `pezate-safe-open`), must be a
//! regular file that neither group nor others can write, and must hold
//! 1 to [`MAX_KEY_BYTES`] bytes of printable ASCII without spaces
//! (0x21 to 0x7e). One trailing LF is dropped, as for the notifier's
//! secret files ([`pezate_config::webhook::one_line`]), so a key written
//! with `echo` is accepted; any other LF or CR is refused. Since what is
//! left can hold no line break or space, the key cannot add a line to the
//! HTTP header it is placed in.
//!
//! The key is never shown: [`ApiKey`] has no `Display`, `Clone` or
//! `Serialize`, its `Debug` is `ApiKey(<redacted>)`, and a refusal
//! ([`KeyError`]) carries a fixed code only, never the content, its length
//! or a hash. The key's buffer, and the buffer the file is read into, are
//! overwritten with zeros when dropped ([`crate::wipe`], best effort).

use std::ffi::OsStr;
use std::fmt;
use std::io::{ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// The environment variable systemd sets to the unit's credentials
/// directory.
pub const CREDENTIALS_ENV: &str = "CREDENTIALS_DIRECTORY";
/// The name of the key's credential, and of its file in that directory.
pub const CREDENTIAL_NAME: &str = "ai-api-key";
/// Longest key, in bytes, without the newline.
pub const MAX_KEY_BYTES: usize = 4096;
/// Largest key file: the key and one newline.
pub const MAX_KEY_FILE_BYTES: u64 = MAX_KEY_BYTES as u64 + 1;

/// The model API key. Its bytes are never shown, and are overwritten with
/// zeros when it is dropped.
pub struct ApiKey(Vec<u8>);

impl ApiKey {
    /// The key, for the `Authorization` header only.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

impl Drop for ApiKey {
    fn drop(&mut self) {
        crate::wipe::wipe(&mut self.0);
    }
}

/// A buffer that is overwritten with zeros when dropped, on every path.
struct Scratch(Vec<u8>);

impl Drop for Scratch {
    fn drop(&mut self) {
        crate::wipe::wipe(&mut self.0);
    }
}

/// Why the key was refused. Only the fixed code is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyError {
    /// Stable, machine-readable reason, one of:
    ///
    /// - `ai_key_missing`: no credentials directory, or no key file in it;
    /// - `ai_credentials_dir_bad`: the directory is not an absolute path
    ///   without `..`, or is not a directory;
    /// - `ai_key_link`: a symbolic link on the way or at the file;
    /// - `ai_key_not_file`: not a regular file;
    /// - `ai_key_writable`: group or others can write the file;
    /// - `ai_key_too_large`: over [`MAX_KEY_BYTES`] bytes without the
    ///   newline;
    /// - `ai_key_empty`: nothing but at most one newline;
    /// - `ai_key_newline`: a LF or CR other than one trailing LF;
    /// - `ai_key_bad_char`: a byte outside 0x21 to 0x7e;
    /// - `ai_key_read_failed`: any other error opening or reading it.
    pub code: &'static str,
}

impl KeyError {
    fn new(code: &'static str) -> Self {
        KeyError { code }
    }
}

/// `ai_key_refused (<code>)`.
impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ai_key_refused ({})", self.code)
    }
}

impl std::error::Error for KeyError {}

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);

/// Check the content of the key file and make the key of it.
pub fn parse(bytes: &[u8]) -> Result<ApiKey, KeyError> {
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(KeyError::new("ai_key_too_large"));
    }
    let b = pezate_config::webhook::one_line(bytes, "ai_key_newline").map_err(KeyError::new)?;
    if b.is_empty() {
        return Err(KeyError::new("ai_key_empty"));
    }
    if b.len() > MAX_KEY_BYTES {
        return Err(KeyError::new("ai_key_too_large"));
    }
    if !b.iter().all(|c| (0x21..=0x7e).contains(c)) {
        return Err(KeyError::new("ai_key_bad_char"));
    }
    // Exactly the room needed, so the key is never moved and no copy is
    // left behind by a reallocation.
    let mut key = Vec::with_capacity(b.len());
    key.extend_from_slice(b);
    Ok(ApiKey(key))
}

/// Read the key from [`CREDENTIAL_NAME`] in `credentials_dir`, the value
/// of [`CREDENTIALS_ENV`] (`None` when it is not set).
pub fn read(credentials_dir: Option<&OsStr>) -> Result<ApiKey, KeyError> {
    let dir = credentials_dir.ok_or(KeyError::new("ai_key_missing"))?;
    let fd = open(dir)?;
    let st = rfs::fstat(&fd).map_err(|_| KeyError::new("ai_key_read_failed"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(KeyError::new("ai_key_not_file"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(KeyError::new("ai_key_writable"));
    }
    if u64::try_from(st.st_size).map_or(true, |n| n > MAX_KEY_FILE_BYTES) {
        return Err(KeyError::new("ai_key_too_large"));
    }
    // One byte more than the largest file, to see a file that grew; the
    // buffer is allocated once at full size and never grows.
    let mut buf = Scratch(vec![0u8; MAX_KEY_FILE_BYTES as usize + 1]);
    let mut file = std::fs::File::from(fd);
    let mut n = 0;
    while n < buf.0.len() {
        match file.read(&mut buf.0[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(KeyError::new("ai_key_read_failed")),
        }
    }
    parse(&buf.0[..n])
}

/// Open the key file below the absolute directory `dir`, following no
/// link.
fn open(dir: &OsStr) -> Result<OwnedFd, KeyError> {
    let bad = || KeyError::new("ai_credentials_dir_bad");
    let bytes = dir.as_bytes();
    let rest = bytes.strip_prefix(b"/").ok_or_else(bad)?;
    if rest.split(|&c| c == b'/').any(|part| part == b"..") {
        return Err(bad());
    }
    let mut path = rest.to_vec();
    if !path.is_empty() && !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(CREDENTIAL_NAME.as_bytes());
    let root = rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| KeyError::new("ai_key_read_failed"))?;
    pezate_safe_open::openat2(
        &root,
        OsStr::from_bytes(&path),
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| {
        KeyError::new(match e {
            Errno::NOENT => "ai_key_missing",
            Errno::LOOP | Errno::XDEV => "ai_key_link",
            Errno::NOTDIR => "ai_credentials_dir_bad",
            _ => "ai_key_read_failed",
        })
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    const KEY: &str = "test-key-not-real";

    /// A fresh, empty directory, removed with its contents on drop.
    struct TmpDir(std::path::PathBuf);

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TmpDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl AsRef<Path> for TmpDir {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    fn temp_dir() -> TmpDir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "pezate-ai-client-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        TmpDir(d)
    }

    fn code(r: Result<ApiKey, KeyError>) -> &'static str {
        match r {
            Ok(_) => "ok",
            Err(e) => e.code,
        }
    }

    fn write(dir: &Path, content: &[u8], mode: u32) {
        let p = dir.join(CREDENTIAL_NAME);
        // A file left read-only by the last case cannot be written over.
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn read_in(dir: &Path) -> Result<ApiKey, KeyError> {
        read(Some(dir.as_os_str()))
    }

    #[test]
    fn content_rules() {
        let long = "k".repeat(MAX_KEY_BYTES);
        let longer = "k".repeat(MAX_KEY_BYTES + 1);
        let long_nl = format!("{long}\n");
        let longer_nl = format!("{longer}\n");
        let cases: &[(&[u8], &str)] = &[
            (KEY.as_bytes(), "ok"),
            (b"test-key-not-real\n", "ok"),
            (b"!~", "ok"),
            (long.as_bytes(), "ok"),
            (long_nl.as_bytes(), "ok"),
            (longer.as_bytes(), "ai_key_too_large"),
            (longer_nl.as_bytes(), "ai_key_too_large"),
            (b"", "ai_key_empty"),
            (b"\n", "ai_key_empty"),
            (b"\n\n", "ai_key_newline"),
            (b"test-key-not-real\n\n", "ai_key_newline"),
            (b"test-key-not-real\r\n", "ai_key_newline"),
            (b"test-key-not-real\r", "ai_key_newline"),
            (b"test-key\nnot-real", "ai_key_newline"),
            (b"test-key\rnot-real\n", "ai_key_newline"),
            (b"\r", "ai_key_newline"),
            (b"test key", "ai_key_bad_char"),
            (b"test-key-not-real ", "ai_key_bad_char"),
            (b"test-key-not-real\t", "ai_key_bad_char"),
            (b"test\0key", "ai_key_bad_char"),
            (b"test\x7fkey", "ai_key_bad_char"),
            (b"test\x1bkey", "ai_key_bad_char"),
            ("test-k\u{e9}y".as_bytes(), "ai_key_bad_char"),
            (b"test-key-not-real\n\x00", "ai_key_newline"),
        ];
        for (bytes, want) in cases {
            assert_eq!(
                code(parse(bytes)),
                *want,
                "{:?}",
                String::from_utf8_lossy(bytes)
            );
        }
        let k = parse(b"test-key-not-real\n").unwrap();
        assert_eq!(k.bytes(), KEY.as_bytes());
    }

    #[test]
    fn nothing_shows_the_key() {
        let k = parse(KEY.as_bytes()).unwrap();
        let shown = format!("{k:?} {k:#?}");
        assert_eq!(format!("{k:?}"), "ApiKey(<redacted>)");
        assert!(!shown.contains(KEY));
        assert!(!shown.contains(&KEY.len().to_string()));
        let e = parse(b"test-key-not-real\r\n").unwrap_err();
        assert_eq!(e.to_string(), "ai_key_refused (ai_key_newline)");
        assert!(!format!("{e} {e:?}").contains("test-key"));
    }

    #[test]
    fn scratch_is_zeroed_on_drop() {
        // The wipe itself, on a buffer that outlives it: the same call the
        // two Drop implementations make.
        let mut s = Scratch(KEY.as_bytes().to_vec());
        crate::wipe::wipe(&mut s.0);
        assert!(s.0.iter().all(|&c| c == 0));
    }

    #[test]
    fn reads_the_one_file() {
        let d = temp_dir();
        write(&d, b"test-key-not-real\n", 0o600);
        assert_eq!(read_in(&d).unwrap().bytes(), KEY.as_bytes());
        write(&d, KEY.as_bytes(), 0o400);
        assert_eq!(read_in(&d).unwrap().bytes(), KEY.as_bytes());
        // A trailing slash on the directory is the same directory.
        let mut with_slash = d.as_os_str().to_owned();
        with_slash.push("/");
        assert_eq!(code(read(Some(&with_slash))), "ok");
        // The owner is not checked (systemd sets it); write bits are.
        write(&d, KEY.as_bytes(), 0o640);
        assert_eq!(code(read_in(&d)), "ok");
    }

    #[test]
    fn where_it_is_refused() {
        assert_eq!(code(read(None)), "ai_key_missing");
        for dir in ["", "relative/dir", "/run/credentials/../x", "/.."] {
            assert_eq!(
                code(read(Some(OsStr::new(dir)))),
                "ai_credentials_dir_bad",
                "{dir}"
            );
        }
        let d = temp_dir();
        assert_eq!(code(read_in(&d)), "ai_key_missing");
        assert_eq!(code(read_in(&d.join("absent"))), "ai_key_missing");

        // The directory is a file.
        std::fs::write(d.join("plain"), KEY).unwrap();
        assert_eq!(code(read_in(&d.join("plain"))), "ai_credentials_dir_bad");

        // A link at the file, and a link on the way to it.
        let real = temp_dir();
        write(&real, KEY.as_bytes(), 0o600);
        symlink(real.join(CREDENTIAL_NAME), d.join(CREDENTIAL_NAME)).unwrap();
        assert_eq!(code(read_in(&d)), "ai_key_link");
        std::fs::remove_file(d.join(CREDENTIAL_NAME)).unwrap();
        symlink(&real, d.join("linked")).unwrap();
        assert_eq!(code(read_in(&d.join("linked"))), "ai_key_link");

        // Not a regular file.
        std::fs::create_dir(d.join(CREDENTIAL_NAME)).unwrap();
        assert_eq!(code(read_in(&d)), "ai_key_not_file");
        std::fs::remove_dir(d.join(CREDENTIAL_NAME)).unwrap();

        // Writable by group or others.
        for mode in [0o620, 0o602, 0o666] {
            write(&d, KEY.as_bytes(), mode);
            assert_eq!(code(read_in(&d)), "ai_key_writable", "{mode:o}");
        }

        // Too large, by size before reading.
        write(&d, &vec![b'k'; MAX_KEY_FILE_BYTES as usize + 1], 0o600);
        assert_eq!(code(read_in(&d)), "ai_key_too_large");

        // The content rules apply to the file.
        write(&d, b"test-key-not-real\r\n", 0o600);
        assert_eq!(code(read_in(&d)), "ai_key_newline");
        write(&d, b"", 0o600);
        assert_eq!(code(read_in(&d)), "ai_key_empty");
    }
}
