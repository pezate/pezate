// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The profile file, `/etc/pezate/healthcheck.d/<profile>.toml`.
//!
//! Strict: unknown keys are refused, exactly one of `command` and `http`,
//! and every value is checked before anything runs. Errors are stable
//! codes; the file's text is never printed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Deserialize;

/// Largest profile file, in bytes.
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;
/// Most arguments after the program.
pub const MAX_ARGS: usize = 32;
/// Longest program path or argument, in bytes.
pub const MAX_ARG_BYTES: usize = 4096;
/// Longest HTTP path, in bytes.
pub const MAX_HTTP_PATH: usize = 1024;
/// Longest TLS `server_name`, in bytes.
pub const MAX_SERVER_NAME: usize = 253;
/// Most `spki_sha256` pins (two cover a key change).
pub const MAX_PINS: usize = 4;
/// Longest `ca_file` path, in bytes.
pub const MAX_CA_PATH: usize = 4096;

/// What a profile runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// A program (absolute path) and its arguments.
    Command(Vec<String>),
    /// One HTTP GET to loopback.
    Http(HttpCheck),
}

impl Check {
    /// Whether the profile needs the loopback network unit.
    pub fn net(&self) -> bool {
        matches!(self, Check::Http(_))
    }
}

/// An HTTP check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCheck {
    /// `127.0.0.1` or `::1`.
    pub host: IpAddr,
    /// 1 to 65535.
    pub port: u16,
    /// Starts with `/`, printable ASCII without spaces.
    pub path: String,
    /// 100 to 599.
    pub expect_status: u16,
    /// HTTPS: how the server is verified. `None` is plain HTTP.
    pub tls: Option<Tls>,
}

/// How an HTTPS check verifies the server. There is no mode without
/// verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tls {
    /// The chain, the validity period and the name: against the system's
    /// CA store, or with `ca_file` against that file's CAs only. The name
    /// is also sent as SNI.
    Name {
        /// A DNS name: lowercase ASCII letters, digits, `-` and `.`, at
        /// most [`MAX_SERVER_NAME`] bytes, not an IP address.
        server_name: String,
        /// An absolute path to a PEM file of CAs, read with
        /// [`crate::read_ca_file`] (owned by root, not writable by others).
        ca_file: Option<String>,
    },
    /// The SHA-256 of the server certificate's public key
    /// (SubjectPublicKeyInfo, DER), any of 1 to [`MAX_PINS`] values. The
    /// chain and the validity period are not checked, and no SNI is sent:
    /// this is for self-signed certificates.
    Pins(Vec<[u8; 32]>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    command: Option<Vec<String>>,
    http: Option<RawHttp>,
    net: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp {
    port: i64,
    path: String,
    expect_status: i64,
    host: Option<String>,
    tls: Option<RawTls>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTls {
    server_name: Option<String>,
    ca_file: Option<String>,
    spki_sha256: Option<Vec<String>>,
}

/// Parse and check a profile file.
pub fn parse(bytes: &[u8]) -> Result<Check, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "profile_not_utf8")?;
    let raw: Raw = toml::from_str(text).map_err(|_| "bad_profile_toml")?;
    match (raw.command, raw.http) {
        (Some(argv), None) => {
            if raw.net == Some(true) {
                return Err("net_with_command");
            }
            command(argv).map(Check::Command)
        }
        (None, Some(h)) => {
            if raw.net != Some(true) {
                return Err("http_needs_net");
            }
            http(h).map(Check::Http)
        }
        (Some(_), Some(_)) => Err("command_and_http"),
        (None, None) => Err("no_check"),
    }
}

fn command(argv: Vec<String>) -> Result<Vec<String>, &'static str> {
    let Some(program) = argv.first() else {
        return Err("empty_command");
    };
    if argv.len() > MAX_ARGS + 1 {
        return Err("too_many_args");
    }
    if !program.starts_with('/') {
        return Err("program_not_absolute");
    }
    if program.ends_with('/') || program.split('/').any(|c| c == "." || c == "..") {
        return Err("bad_program_path");
    }
    for a in &argv {
        if a.len() > MAX_ARG_BYTES || a.contains('\0') {
            return Err("bad_arg");
        }
    }
    Ok(argv)
}

fn http(h: RawHttp) -> Result<HttpCheck, &'static str> {
    let host = match h.host.as_deref() {
        None | Some("127.0.0.1") => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some("::1") => IpAddr::V6(Ipv6Addr::LOCALHOST),
        // Literal loopback addresses only: a name could resolve elsewhere.
        Some(_) => return Err("host_not_loopback"),
    };
    let port = u16::try_from(h.port)
        .ok()
        .filter(|p| *p != 0)
        .ok_or("bad_port")?;
    let expect_status = u16::try_from(h.expect_status)
        .ok()
        .filter(|s| (100..=599).contains(s))
        .ok_or("bad_expect_status")?;
    let path_ok = h.path.starts_with('/')
        && h.path.len() <= MAX_HTTP_PATH
        && h.path.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !path_ok {
        return Err("bad_http_path");
    }
    let tls = h.tls.map(tls).transpose()?;
    Ok(HttpCheck {
        host,
        port,
        path: h.path,
        expect_status,
        tls,
    })
}

/// Exactly one of `server_name` (with an optional `ca_file`) and
/// `spki_sha256`.
fn tls(t: RawTls) -> Result<Tls, &'static str> {
    match (t.server_name, t.ca_file, t.spki_sha256) {
        (Some(_), _, Some(_)) => Err("tls_name_and_pins"),
        (None, Some(_), Some(_)) => Err("ca_file_with_pins"),
        (None, Some(_), None) => Err("ca_file_without_server_name"),
        (None, None, None) => Err("tls_without_verification"),
        (Some(name), ca_file, None) => {
            if !is_server_name(&name) {
                return Err("bad_server_name");
            }
            if let Some(p) = &ca_file {
                if !is_ca_path(p) {
                    return Err("bad_ca_file_path");
                }
                if ca_file_below_profile_dir(p).is_none() {
                    return Err("ca_file_outside_profile_dir");
                }
            }
            Ok(Tls::Name {
                server_name: name,
                ca_file,
            })
        }
        (None, None, Some(pins)) => pins_of(&pins).map(Tls::Pins),
    }
}

/// A DNS name in lower case: labels of 1 to 63 letters, digits and `-`,
/// not starting or ending with `-`, at most [`MAX_SERVER_NAME`] bytes, and
/// the last label not all digits (which refuses IPv4 addresses; IPv6 has
/// `:`). An address is verified with a pin instead.
pub fn is_server_name(s: &str) -> bool {
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    !s.is_empty()
        && s.len() <= MAX_SERVER_NAME
        && s.split('.').all(label_ok)
        && !s
            .rsplit('.')
            .next()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// An absolute path without `.`, `..` or empty components, not ending with `/`,
/// at most [`MAX_CA_PATH`] bytes, without NUL.
fn is_ca_path(p: &str) -> bool {
    p.starts_with('/')
        && !p.contains("//")
        && !p.ends_with('/')
        && p.len() <= MAX_CA_PATH
        && !p.contains('\0')
        && !p.split('/').any(|c| c == "." || c == "..")
}

/// The part of `ca_file` below [`crate::PROFILE_DIR`] (non-empty, without
/// a leading `/`), or `None` when it is not below it. Only that directory
/// tree is root's by the package and checked on the way down
/// ([`crate::read_ca_file`]).
pub(crate) fn ca_file_below_profile_dir(p: &str) -> Option<&str> {
    p.strip_prefix(crate::PROFILE_DIR)?
        .strip_prefix('/')
        .filter(|r| !r.is_empty())
}

/// 1 to [`MAX_PINS`] distinct values of 64 lowercase hex digits.
fn pins_of(pins: &[String]) -> Result<Vec<[u8; 32]>, &'static str> {
    if pins.is_empty() || pins.len() > MAX_PINS {
        return Err("bad_pin_count");
    }
    let mut out: Vec<[u8; 32]> = Vec::with_capacity(pins.len());
    for p in pins {
        let pin = hex32(p).ok_or("bad_spki_sha256")?;
        if out.contains(&pin) {
            return Err("duplicate_spki_sha256");
        }
        out.push(pin);
    }
    Ok(out)
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = digit(b[2 * i])? << 4 | digit(b[2 * i + 1])?;
    }
    Some(out)
}
