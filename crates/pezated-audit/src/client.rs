// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Talking to the executor on `audit.sock`: one request line and one
//! response line per connection, as `pezate-ipc/1` defines.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use pezate_ipc::{AuditRequest, Response};
use serde::de::DeserializeOwned;

/// How long one read or write on the socket may wait.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// One exchange with the executor: send a request line, return the
/// response line (newline included). The error is a stable code.
pub trait Executor {
    /// Send `line` and wait for the answer.
    fn call(&mut self, line: &[u8]) -> Result<Vec<u8>, &'static str>;
}

/// The executor behind a socket path: a new connection for each request.
#[derive(Debug, Clone)]
pub struct Socket {
    /// The socket, normally [`pezate_ipc::AUDIT_SOCKET`].
    pub path: PathBuf,
}

impl Executor for Socket {
    fn call(&mut self, line: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut s = UnixStream::connect(&self.path).map_err(|_| "connect_failed")?;
        let _ = s.set_read_timeout(Some(TIMEOUT));
        let _ = s.set_write_timeout(Some(TIMEOUT));
        exchange(&mut s, line)
    }
}

/// Write one request line on a connected stream and read the answer up to
/// [`pezate_ipc::MAX_RESPONSE`] bytes and its first newline; anything after
/// that newline is ignored.
///
/// A connection the executor does not serve (a connection limit full,
/// [`pezate_ipc::EXECUTOR_BUSY`], or a peer it does not allow) is answered
/// with one line and closed before the request is read, so the write may
/// fail (a broken pipe) with that line waiting to be read: it is read all
/// the same, as `pezate` reads it, and only a failed write with no answer
/// at all is `write_failed`.
pub fn exchange<S: Read + Write>(stream: &mut S, line: &[u8]) -> Result<Vec<u8>, &'static str> {
    let wrote = stream.write_all(line).and_then(|()| stream.flush());
    match (wrote, read_answer(stream)) {
        (Ok(()), r) => r,
        (Err(_), Ok(b)) => Ok(b),
        (Err(_), Err(_)) => Err("write_failed"),
    }
}

/// Read one answer line (newline included), as [`exchange`] describes.
fn read_answer<S: Read>(stream: &mut S) -> Result<Vec<u8>, &'static str> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("read_failed"),
        };
        if n == 0 {
            return Err("no_response");
        }
        let start = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf[start..].iter().position(|&b| b == b'\n') {
            buf.truncate(start + i + 1);
            return Ok(buf);
        }
        if buf.len() > pezate_ipc::MAX_RESPONSE {
            return Err("response_too_large");
        }
    }
}

/// The executor's answer to one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<T> {
    /// Accepted, with its result.
    Done(T),
    /// Refused, with the executor's code ([`code_text`] already applied).
    Refused(String),
}

/// The executor's code as it may be logged: `[a-z0-9_]`, 1 to 64 bytes,
/// or else `unreadable_code`.
pub fn code_text(code: &str) -> String {
    let ok = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        code.to_string()
    } else {
        "unreadable_code".to_string()
    }
}

/// Send one request and read its answer strictly. The error is a stable
/// code for a failure on the way (the request could not be made, sent or
/// answered); a refusal is [`Answer::Refused`].
pub fn ask<T: DeserializeOwned>(
    exec: &mut dyn Executor,
    req: &AuditRequest,
) -> Result<Answer<T>, &'static str> {
    let line = pezate_ipc::encode_request(req).map_err(|_| "encode_failed")?;
    // The executor reads requests strictly; never send one it would refuse
    // as malformed.
    pezate_ipc::parse_request::<AuditRequest>(&line).map_err(|_| "bad_request")?;
    let resp = exec.call(&line)?;
    let r: Response<T> = pezate_ipc::parse_response(&resp).map_err(|_| "bad_response")?;
    match (r.result, r.error) {
        (Some(v), _) => Ok(Answer::Done(v)),
        (None, Some(e)) => Ok(Answer::Refused(code_text(&e.code))),
        (None, None) => Err("bad_response"),
    }
}
