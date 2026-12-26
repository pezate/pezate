// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The built-in HTTP check: one HTTP/1.0 GET to a loopback address.
//!
//! Redirects are never followed (a 3xx is just a status). Only the status
//! line is read, at most [`MAX_STATUS_LINE`] bytes, and the whole exchange
//! has one deadline, so a server that trickles bytes cannot hold the
//! check past it. Nothing of the answer is printed beyond the status.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use pezate_healthcheck::HttpCheck;

/// Most bytes read before the end of the status line.
pub const MAX_STATUS_LINE: usize = 1024;

/// The status code of one GET for `h`, within `timeout` in all. Errors are
/// stable codes: `connect_failed`, `send_failed`, `no_answer`,
/// `bad_status_line`, `not_loopback`.
pub fn status(h: &HttpCheck, timeout: Duration) -> Result<u16, &'static str> {
    // The profile parser allows only these; checked again before connecting.
    if !h.host.is_loopback() {
        return Err("not_loopback");
    }
    let end = Instant::now() + timeout;
    let addr = SocketAddr::new(h.host, h.port);
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|_| "connect_failed")?;
    let req = request(h, &host_header(addr));
    s.set_write_timeout(Some(left(end).ok_or("no_answer")?))
        .map_err(|_| "send_failed")?;
    s.write_all(req.as_bytes()).map_err(|_| "send_failed")?;
    read_status(&mut s, end, |s, d| s.set_read_timeout(Some(d)))
}

/// `127.0.0.1:8080` or `[::1]:8080`.
pub(crate) fn host_header(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    }
}

/// The GET for `h`, with `host` as the `Host` field.
pub(crate) fn request(h: &HttpCheck, host: &str) -> String {
    format!(
        "GET {} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
        h.path
    )
}

/// Read the status line from `s`, at most [`MAX_STATUS_LINE`] bytes, each
/// read cut to what is left until `end` ([`read_before`]), and parse it.
pub(crate) fn read_status<S: Read>(
    s: &mut S,
    end: Instant,
    set_timeout: impl Fn(&S, Duration) -> std::io::Result<()>,
) -> Result<u16, &'static str> {
    let mut line = Vec::with_capacity(128);
    let mut buf = [0u8; 256];
    loop {
        if let Some(i) = line.iter().position(|b| *b == b'\n') {
            line.truncate(i);
            break;
        }
        if line.len() >= MAX_STATUS_LINE {
            return Err("bad_status_line");
        }
        let want = (MAX_STATUS_LINE - line.len()).min(buf.len());
        let n = read_before(s, end, &mut buf[..want], &set_timeout)?;
        if n == 0 {
            if line.is_empty() {
                return Err("no_answer");
            }
            break;
        }
        line.extend_from_slice(&buf[..n]);
    }
    parse_status_line(&line)
}

/// What is left until `end`, or `None` once it is past.
pub(crate) fn left(end: Instant) -> Option<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

/// One read from `s` into `buf`, with the socket timeout (set by
/// `set_timeout`) cut to what is left until `end`. A read a signal
/// interrupts is tried again: with `SO_RCVTIMEO` set, the kernel returns
/// EINTR instead of restarting it (man 7 signal), so it is not a failure of
/// the server. Past `end`, and on any other error, it is `no_answer`.
pub(crate) fn read_before<S: Read>(
    s: &mut S,
    end: Instant,
    buf: &mut [u8],
    set_timeout: impl Fn(&S, Duration) -> std::io::Result<()>,
) -> Result<usize, &'static str> {
    loop {
        set_timeout(s, left(end).ok_or("no_answer")?).map_err(|_| "no_answer")?;
        match s.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err("no_answer"),
        }
    }
}

/// `HTTP/1.<digit> <3 digits>` followed by a space, a carriage return or
/// nothing.
pub fn parse_status_line(line: &[u8]) -> Result<u16, &'static str> {
    let bad = "bad_status_line";
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line.strip_prefix(b"HTTP/1.").ok_or(bad)?;
    let (minor, rest) = rest.split_first().ok_or(bad)?;
    if !minor.is_ascii_digit() {
        return Err(bad);
    }
    let rest = rest.strip_prefix(b" ").ok_or(bad)?;
    let code = rest.get(..3).ok_or(bad)?;
    if !code.iter().all(u8::is_ascii_digit) || !matches!(rest.get(3), None | Some(b' ')) {
        return Err(bad);
    }
    let n = code.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    if (100..=599).contains(&n) {
        Ok(n)
    } else {
        Err(bad)
    }
}
