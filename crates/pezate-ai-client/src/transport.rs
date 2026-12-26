// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The transport side of a call to an OpenAI-compatible Chat Completions
//! endpoint: the request head ([`request_bytes`], in a [`Wiped`] buffer),
//! the limits of the exchange ([`CONNECT_TIMEOUT`], [`RETRY_WAITS`],
//! [`MAX_HEAD`]), the fixed codes of a failed exchange and of an HTTP
//! status other than 200 ([`status_code`]), and the resolver check of a
//! failed lookup ([`resolve_failure_code`]).
//!
//! Written from HTTP/1.0 as RFC 1945 describes it, resolv.conf(5) and
//! systemd-resolved.service(8). The HTTPS client itself is the shared
//! `https.rs`, compiled into each program that uses it; every failure is a
//! fixed code ([`ModelError`]), never provider text.

use std::fmt;
use std::time::Duration;

use pezate_model::ModelError;

/// The connect stage's limit: lookup, TCP connect and TLS handshake.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The waits before the first, second and later transport retries.
pub const RETRY_WAITS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(8),
    Duration::from_secs(8),
];
/// Largest answer head, in bytes.
pub const MAX_HEAD: usize = 16 * 1024;

/// The TLS client could not be set up.
pub const AI_TLS_SETUP: &str = "ai_tls_setup";
/// The endpoint's name could not be resolved.
pub const AI_RESOLVE_FAILED: &str = "ai_resolve_failed";
/// The endpoint's name could not be resolved, and `/etc/resolv.conf`
/// does not name the local stub resolver of systemd-resolved
/// ([`RESOLVED_STUB`]). The planner's unit lets it reach that one local
/// address only (`IPAddressAllow=`), so lookups through any other name
/// server are blocked: the host needs systemd-resolved's stub.
pub const AI_RESOLVER_NOT_STUB: &str = "ai_resolver_not_stub";
/// The address of systemd-resolved's local DNS stub listener, as
/// systemd-resolved.service(8) documents it, and the only name server the
/// planner's unit lets it reach.
pub const RESOLVED_STUB: &str = "127.0.0.53";
/// The resolver configuration read after a failed lookup.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Most bytes of [`RESOLV_CONF`] read.
const MAX_RESOLV_CONF: u64 = 64 * 1024;
/// A resolved address is one that is always refused (loopback, private,
/// link-local, metadata, ...).
pub const AI_ADDRESS_REFUSED: &str = "ai_address_refused";
/// No resolved address could be connected to.
pub const AI_CONNECT_FAILED: &str = "ai_connect_failed";
/// The connect stage passed [`CONNECT_TIMEOUT`].
pub const AI_CONNECT_TIMEOUT: &str = "ai_connect_timeout";
/// The TLS handshake or the certificate check failed.
pub const AI_TLS_FAILED: &str = "ai_tls_failed";
/// Writing the request failed part way.
pub const AI_SEND_FAILED: &str = "ai_send_failed";
/// The deadline passed while the request was written.
pub const AI_TIMEOUT: &str = "ai_timeout";
/// The deadline passed after the whole request was written.
pub const AI_TIMEOUT_AFTER_SEND: &str = "ai_timeout_after_send";
/// The answer is not a well-formed HTTP response, or ended early.
pub const AI_BAD_RESPONSE: &str = "ai_bad_response";
/// The answer head is over [`MAX_HEAD`].
pub const AI_HEAD_TOO_LARGE: &str = "ai_head_too_large";
/// The answer body is over [`crate::chat::MAX_ANSWER_BODY`].
pub const AI_BODY_TOO_LARGE: &str = "ai_body_too_large";
/// The answer has a `Transfer-Encoding` (chunked).
pub const AI_CHUNKED_REFUSED: &str = "ai_chunked_refused";
/// The answer has a `Content-Encoding`, any value.
pub const AI_CONTENT_ENCODING: &str = "ai_content_encoding";
/// The answer is a redirect (3xx); none is followed.
pub const AI_REDIRECT_REFUSED: &str = "ai_redirect_refused";
/// The answer is 401 or 403: the key was not accepted.
pub const AI_UNAUTHORIZED: &str = "ai_unauthorized";
/// The answer is 429.
pub const AI_RATE_LIMITED: &str = "ai_rate_limited";
/// The answer is a 5xx.
pub const AI_SERVER_ERROR: &str = "ai_server_error";
/// The answer is another status than 200.
pub const AI_HTTP_STATUS: &str = "ai_http_status";
/// A value of the request head is not printable ASCII without spaces.
pub const AI_REQUEST_BAD_HEADER: &str = "ai_request_bad_header";

/// Whether the resolver configuration `text` names [`RESOLVED_STUB`] as a
/// name server. Read as resolv.conf(5) describes the file: one keyword
/// per line, `nameserver` followed by an address, separated by spaces or
/// tabs; lines starting with `;` or `#` are comments.
pub fn names_resolved_stub(text: &[u8]) -> bool {
    text.split(|b| *b == b'\n').any(|line| {
        let mut words = line
            .split(|b| *b == b' ' || *b == b'\t' || *b == b'\r')
            .filter(|w| !w.is_empty());
        words.next() == Some(b"nameserver".as_slice())
            && words.next() == Some(RESOLVED_STUB.as_bytes())
    })
}

/// The code of a lookup that failed for good, given the resolver
/// configuration (`None` when it could not be read for another reason
/// than being missing): [`AI_RESOLVER_NOT_STUB`] when it does not name
/// the stub, else [`AI_RESOLVE_FAILED`]. A missing file means the C
/// library's default name server on the loopback address, which is not
/// the stub either.
pub fn resolve_failure_code(conf: Option<&[u8]>) -> &'static str {
    match conf {
        Some(text) if !names_resolved_stub(text) => AI_RESOLVER_NOT_STUB,
        _ => AI_RESOLVE_FAILED,
    }
}

/// [`RESOLV_CONF`], at most [`MAX_RESOLV_CONF`] bytes: `Some(empty)` when
/// it is missing, `None` when it cannot be read.
pub fn read_resolv_conf() -> Option<Vec<u8>> {
    use std::io::Read;
    match std::fs::File::open(RESOLV_CONF) {
        Ok(f) => {
            let mut buf = Vec::new();
            f.take(MAX_RESOLV_CONF).read_to_end(&mut buf).ok()?;
            Some(buf)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    }
}

/// The code of an HTTP status other than 200.
pub fn status_code(status: u16) -> &'static str {
    match status {
        300..=399 => AI_REDIRECT_REFUSED,
        401 | 403 => AI_UNAUTHORIZED,
        429 => AI_RATE_LIMITED,
        500..=599 => AI_SERVER_ERROR,
        _ => AI_HTTP_STATUS,
    }
}

/// A byte buffer that is overwritten with zeros when dropped.
pub struct Wiped(Vec<u8>);

impl Wiped {
    /// `bytes`, to be overwritten with zeros when dropped.
    pub fn new(bytes: Vec<u8>) -> Self {
        Wiped(bytes)
    }

    /// The bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Wiped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wiped(<redacted>)")
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        crate::wipe::wipe(&mut self.0);
    }
}

/// Whether `v` may go into a head value: printable ASCII without spaces.
fn header_safe(v: &[u8]) -> bool {
    !v.is_empty() && v.iter().all(|c| (0x21..=0x7e).contains(c))
}

/// The request bytes: the head and `body`. Built in one buffer of exactly
/// the right size, so the key is copied once and no reallocation leaves a
/// copy behind; the buffer is [`Wiped`]. `host`, `path` and `key` must be
/// printable ASCII without spaces, or [`AI_REQUEST_BAD_HEADER`].
pub fn request_bytes(host: &str, path: &str, key: &[u8], body: &[u8]) -> Result<Wiped, ModelError> {
    if !header_safe(host.as_bytes()) || !header_safe(path.as_bytes()) || !header_safe(key) {
        return Err(ModelError {
            code: AI_REQUEST_BAD_HEADER,
        });
    }
    let before = format!("POST {path} HTTP/1.0\r\nHost: {host}\r\nAuthorization: Bearer ");
    let after = format!(
        "\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\n\
         Content-Length: {len}\r\n\
         User-Agent: pezate/{version}\r\n\
         Connection: close\r\n\r\n",
        len = body.len(),
        version = env!("CARGO_PKG_VERSION"),
    );
    let mut out = Wiped(Vec::with_capacity(
        before.len() + key.len() + after.len() + body.len(),
    ));
    out.0.extend_from_slice(before.as_bytes());
    out.0.extend_from_slice(key);
    out.0.extend_from_slice(after.as_bytes());
    out.0.extend_from_slice(body);
    Ok(out)
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
