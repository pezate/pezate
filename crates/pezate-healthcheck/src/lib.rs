// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The health-check launcher, `pezate-healthcheck <profile>`.
//!
//! A procedure's `config_test` check names a profile; the executor starts
//! `pezate-healthcheck@<profile>.service` (no network) or
//! `pezate-healthcheck-net@<profile>.service` (loopback only), and those
//! units run this program with the profile name as their only argument.
//! What runs is defined by root in
//! `/etc/pezate/healthcheck.d/<profile>.toml`, never by the plan, and the
//! units run it as a throw-away user (`DynamicUser=yes`) with no
//! capabilities.
//!
//! A profile is exactly one of:
//!
//! ```toml
//! # Run a program, without a shell, with an empty environment except
//! # PATH, stdin from /dev/null. Passes when it exits 0.
//! command = ["/usr/sbin/nginx", "-t", "-q"]
//! ```
//!
//! ```toml
//! # One HTTP/1.0 GET to loopback, in the -net unit. No redirects are
//! # followed; only the status line is read. Passes on that status.
//! net = true
//! http = { port = 8080, path = "/health", expect_status = 200, host = "127.0.0.1" }
//! ```
//!
//! ```toml
//! # HTTPS: the same GET over TLS (1.2 at least), verified by exactly one
//! # of a name (chain, validity and name; against the system's CA store,
//! # or with `ca_file` against that file's CAs only) or 1 to 4 pins of
//! # the server key (SHA-256 of its SubjectPublicKeyInfo, lowercase hex;
//! # chain and validity are not checked).
//! net = true
//! # (TOML 1.0: an inline table is on one line, without a trailing comma.)
//! http = { port = 8443, path = "/health", expect_status = 200, tls = { server_name = "app.internal.example", ca_file = "/etc/pezate/healthcheck.d/ca/internal.pem" } }
//! # or: tls = { spki_sha256 = ["<64 hex digits>", "<64 hex digits>"] }
//! ```
//!
//! There is no mode that skips verification. `ca_file` is read with
//! [`read_ca_file`]: owned by root and not writable by group or others,
//! like the profile, and readable by others, since the launcher runs as a
//! throw-away user (`DynamicUser=yes`): `ca_file` must be 0644.
//!
//! `host` is `"127.0.0.1"` (the default) or `"::1"`. `net = true` is
//! required with `http` and refused with `command`, and it must agree
//! with the unit the program runs in ([`NET_ENV`]): a command never runs
//! with network, and an HTTP check in the no-network unit is a setup
//! error rather than a closed port.
//!
//! The file must be a regular file (not followed through a symlink),
//! owned by root and not writable by group or others, at most
//! [`MAX_PROFILE_BYTES`], in a directory owned by root and not writable
//! by group or others.
//!
//! Exit status: [`EXIT_PASS`], [`EXIT_FAIL`] or [`EXIT_SETUP`]. What it
//! prints goes to the journal; the executor judges by the unit's result
//! and exit status only. A failed check's line names one fixed reason of
//! [`reason::FAIL_REASONS`]; whoever passes it on to a notification or
//! the audit log takes it with [`reason::failure_reason`], never as text.
//!
//! This library holds only the profile rules (name, file, contents), so
//! that `pezate-config-apply`, which runs as root, checks the very same
//! rules without linking anything that runs a program or opens a socket.
//! Running a profile is in the binary, in the separate crate
//! `pezate-healthcheck-launcher`, so that its dependencies never enter the
//! dependency tree of the crates that link this library.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

pub mod profile;
pub mod reason;

pub use profile::{
    is_server_name, parse, Check, HttpCheck, Tls, MAX_ARGS, MAX_CA_PATH, MAX_PINS,
    MAX_PROFILE_BYTES, MAX_SERVER_NAME,
};

/// Where root writes the profiles.
pub const PROFILE_DIR: &str = "/etc/pezate/healthcheck.d";
/// The variable each unit sets to say whether it has network: `1` in
/// `pezate-healthcheck-net@.service`, `0` in `pezate-healthcheck@.service`.
pub const NET_ENV: &str = "PEZATE_HEALTHCHECK_NET";
/// The only variable a command gets.
pub const COMMAND_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// How long the whole HTTP exchange may take. The units stop the launcher
/// after `TimeoutStartSec=` in any case.
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// The check passed.
pub const EXIT_PASS: u8 = 0;
/// The check ran and failed.
pub const EXIT_FAIL: u8 = 1;
/// The profile is missing or invalid, or the launcher is not where it
/// should run. The executor counts it as a check that could not run.
pub const EXIT_SETUP: u8 = 2;

/// Largest `ca_file`, in bytes.
pub const MAX_CA_FILE_BYTES: usize = 256 * 1024;

/// Longest profile name, in bytes.
pub const MAX_NAME: usize = 64;

/// A profile name: 1 to [`MAX_NAME`] bytes of lowercase ASCII letters,
/// digits, `_` and `-`, not starting with `-`. Checked again here, whatever
/// the executor and systemd did: it becomes a file name.
pub fn is_profile_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Read and check profile `name` in `dir`: [`is_profile_name`],
/// [`read_profile`], then [`parse`]. Errors are stable codes.
pub fn load(dir: &Path, owner: u32, name: &str) -> Result<Check, &'static str> {
    if !is_profile_name(name) {
        return Err("bad_profile_name");
    }
    parse(&read_profile(dir, owner, name)?)
}

/// [`load`], and the file must also be readable by others
/// (`profile_not_world_readable`): the `pezate-healthcheck@` and
/// `pezate-healthcheck-net@` units read it as a dynamic user
/// (`DynamicUser=yes`), which is neither its owner nor in its group, so
/// only the "others" read bit lets them read it. `pezate-config-apply`
/// checks a profile this way, so that a file the units cannot read is
/// refused when it is configured rather than when a check runs.
pub fn load_for_units(dir: &Path, owner: u32, name: &str) -> Result<Check, &'static str> {
    if !is_profile_name(name) {
        return Err("bad_profile_name");
    }
    parse(&read_profile_with(
        dir,
        owner,
        name,
        Some("profile_not_world_readable"),
    )?)
}

/// Read `<dir>/<name>.toml`: the directory and the file opened without
/// following a symlink at the last component, both owned by `owner` and
/// not writable by group or others (checked with `fstat` on what was
/// opened), the file regular and at most [`MAX_PROFILE_BYTES`]. `name`
/// must pass [`is_profile_name`] (`bad_profile_name`).
pub fn read_profile(dir: &Path, owner: u32, name: &str) -> Result<Vec<u8>, &'static str> {
    read_profile_with(dir, owner, name, None)
}

/// [`read_profile`], and with `not_world_readable` set, the file must also
/// be readable by others (that code otherwise).
fn read_profile_with(
    dir: &Path,
    owner: u32,
    name: &str,
    not_world_readable: Option<&'static str>,
) -> Result<Vec<u8>, &'static str> {
    if !is_profile_name(name) {
        return Err("bad_profile_name");
    }
    read_owned(
        dir,
        &[],
        &format!("{name}.toml"),
        owner,
        MAX_PROFILE_BYTES,
        &Codes {
            dir_unreadable: "profile_dir_unreadable",
            dir_writable: "profile_dir_writable_by_others",
            missing: "profile_missing",
            not_regular: "profile_not_regular",
            unreadable: "profile_unreadable",
            writable: "profile_writable_by_others",
            too_large: "profile_too_large",
            not_world_readable,
        },
    )
}

/// Read a profile's `ca_file`, which [`parse`] allows only below
/// [`PROFILE_DIR`] (`ca_file_outside_profile_dir`), as the same path below
/// `dir` (which stands for [`PROFILE_DIR`]: the launcher and
/// `pezate-config-apply` pass their profile directory). `dir`, every
/// directory between it and the file, and the file are each opened
/// without following a symlink, and each must be owned by `owner` and not
/// writable by group or others; the file must be regular and at most
/// [`MAX_CA_FILE_BYTES`]. Anyone else who could write any of them would
/// choose whom the check trusts. The file must also be readable by
/// others (0644): the launcher reads it as a throw-away user, so a file
/// it cannot read is refused here (`ca_file_not_world_readable`) rather
/// than failing in the unit. Errors are stable codes starting with
/// `ca_file_`.
pub fn read_ca_file(dir: &Path, ca_file: &str, owner: u32) -> Result<Vec<u8>, &'static str> {
    let rel = profile::ca_file_below_profile_dir(ca_file).ok_or("ca_file_outside_profile_dir")?;
    let parts: Vec<&str> = rel.split('/').collect();
    let Some((file, subdirs)) = parts.split_last() else {
        return Err("ca_file_outside_profile_dir");
    };
    read_owned(
        dir,
        subdirs,
        file,
        owner,
        MAX_CA_FILE_BYTES,
        &Codes {
            dir_unreadable: "ca_file_dir_unreadable",
            dir_writable: "ca_file_dir_writable_by_others",
            missing: "ca_file_missing",
            not_regular: "ca_file_not_regular",
            unreadable: "ca_file_unreadable",
            writable: "ca_file_writable_by_others",
            too_large: "ca_file_too_large",
            not_world_readable: Some("ca_file_not_world_readable"),
        },
    )
}

/// The textual encoding of a certificate (RFC 7468 section 5).
const PEM_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
/// Its post-encapsulation boundary (RFC 7468 section 5).
const PEM_END: &[u8] = b"-----END CERTIFICATE-----";

/// A cheap check of the content of a `ca_file`, as read by
/// [`read_ca_file`]: after any trailing white space and line endings are
/// removed, it begins with `-----BEGIN CERTIFICATE-----` followed by a line
/// ending and ends with `-----END CERTIFICATE-----` on a line of its own
/// (the boundaries of RFC 7468; a line ending is CRLF, CR or LF).
/// Otherwise `ca_file_not_pem`. Nothing in between is decoded: the launcher
/// parses the certificates with the TLS library (and refuses a file without
/// one), and this lets `pezate-config-apply`, which does not link it,
/// refuse a file that is plainly not a PEM certificate file. Text before
/// the first boundary, which RFC 7468 lets parsers skip, is refused.
pub fn check_ca_pem(pem: &[u8]) -> Result<(), &'static str> {
    let is_eol = |b: &u8| *b == b'\n' || *b == b'\r';
    let end = pem
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .map_or(0, |i| i + 1);
    let text = &pem[..end];
    let begins = text
        .strip_prefix(PEM_BEGIN)
        .is_some_and(|rest| rest.first().is_some_and(is_eol));
    let ends = text
        .strip_suffix(PEM_END)
        .is_some_and(|rest| rest.last().is_some_and(is_eol));
    if begins && ends {
        Ok(())
    } else {
        Err("ca_file_not_pem")
    }
}

struct Codes {
    dir_unreadable: &'static str,
    dir_writable: &'static str,
    missing: &'static str,
    not_regular: &'static str,
    unreadable: &'static str,
    writable: &'static str,
    too_large: &'static str,
    /// When set, the file must be readable by others.
    not_world_readable: Option<&'static str>,
}

/// `<dir>/<subdirs...>/<file>`, each component opened with `O_NOFOLLOW`
/// from the one before and checked with `fstat`.
fn read_owned(
    dir: &Path,
    subdirs: &[&str],
    file: &str,
    owner: u32,
    max: usize,
    c: &Codes,
) -> Result<Vec<u8>, &'static str> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY;
    let check_dir = |fd: &rustix::fd::OwnedFd| {
        let st = rustix::fs::fstat(fd).map_err(|_| c.dir_unreadable)?;
        if st.st_uid != owner || st.st_mode & 0o022 != 0 {
            return Err(c.dir_writable);
        }
        Ok(())
    };
    let mut dirfd = rustix::fs::open(dir, flags | OFlags::DIRECTORY, Mode::empty())
        .map_err(|_| c.dir_unreadable)?;
    check_dir(&dirfd)?;
    for sub in subdirs {
        dirfd = rustix::fs::openat(&dirfd, *sub, flags | OFlags::DIRECTORY, Mode::empty())
            .map_err(|e| match e {
                Errno::NOENT => c.missing,
                _ => c.dir_unreadable,
            })?;
        check_dir(&dirfd)?;
    }
    let fd =
        rustix::fs::openat(&dirfd, file, flags | OFlags::NONBLOCK, Mode::empty()).map_err(|e| {
            match e {
                Errno::NOENT => c.missing,
                Errno::LOOP => c.not_regular,
                _ => c.unreadable,
            }
        })?;
    let st = rustix::fs::fstat(&fd).map_err(|_| c.unreadable)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(c.not_regular);
    }
    // Anyone else who can write the file chooses what runs or whom the
    // check trusts.
    if st.st_uid != owner || st.st_mode & 0o022 != 0 {
        return Err(c.writable);
    }
    if let Some(code) = c.not_world_readable {
        if st.st_mode & 0o004 == 0 {
            return Err(code);
        }
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| c.unreadable)?;
    if buf.len() > max {
        return Err(c.too_large);
    }
    Ok(buf)
}

#[cfg(test)]
mod lib_tests;
