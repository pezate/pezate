// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The webhook channel: one signed HTTPS POST per payload.
//!
//! One delivery ([`Webhook::deliver`]), all within `timeout_sec`:
//!
//! 1. the body: the canonical `pezate-notify/1` bytes (`format =
//!    "pezate"`) or a Slack message of fixed sentences (`format =
//!    "slack"`, [`crate::slack`]). A payload's `included` lists (package
//!    names, and the CVE ids the planner claims, `cves_claimed`, not
//!    checked against the feeds) are in it only when this run's
//!    `[notify] include` names them too: the executor adds them only when configured, and
//!    the notifier drops any list its own reading of the setting does
//!    not name;
//! 2. the host is resolved once with `ToSocketAddrs` on (host, 443)
//!    (a literal is not resolved). Every address is checked with
//!    `check_address` under `allow_private` ([`check_resolved`]); if any
//!    is refused the whole delivery is refused (`webhook_address_refused`),
//!    never only the good ones kept. The checked addresses are then
//!    connected to in order with [`TcpStream::connect_timeout`]; the name
//!    is never resolved again (no DNS rebinding between check and use);
//! 3. TLS with the system's OpenSSL (`SslConnector`): the peer is
//!    verified against the system's default CA store, TLS 1.2 at least,
//!    the host name of the URL is verified and sent as SNI (an IP literal
//!    is verified as an IP address and sent without SNI). There is no
//!    setting that turns any check off. No ALPN is offered;
//! 4. a fixed HTTP/1.1 request ([`request`]): `Host`, `Content-Type:
//!    application/json`, `Content-Length`, `User-Agent:
//!    pezate-notify/<version>`, `X-Pezate-Timestamp` (UNIX seconds),
//!    `X-Pezate-Delivery` (the payload id), `X-Pezate-Signature:
//!    v1=<hex HMAC-SHA256 of "<timestamp>.<body>">` with the key, and
//!    `Connection: close`. No proxy (the proxy environment variables are
//!    never read), no redirect, no cookie, no compression;
//! 5. at most [`MAX_RESPONSE`] bytes of the response are read, and only
//!    its status line is parsed ([`parse_status`]): 2xx is delivered,
//!    anything else fails with `webhook_http_<status>`.
//!
//! Failure codes: `webhook_resolve_failed`, `webhook_address_refused`,
//! `webhook_connect_failed`, `webhook_tls_failed`, `webhook_timeout`,
//! `webhook_bad_response`, `webhook_http_<status>`, `webhook_setup_failed`
//! (the request or the body could not be made). Retries are the run's
//! ([`crate::run`]): a failed delivery is kept in the cursor and tried
//! again on a later run.
//!
//! The total time limit is kept by a watchdog thread that shuts the socket
//! down at the deadline, so a server that answers one byte at a time
//! cannot stretch a delivery past `timeout_sec`; the name lookup runs in
//! its own thread for the same reason. The socket's read and write
//! timeouts are set as well.
//!
//! Steps 2 and 3, the response limit of step 5, the watchdog and the
//! status-line parsing live in the shared HTTPS client [`crate::https`],
//! which `pezate-fetch` uses as well.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use openssl::hash::{hash, MessageDigest};
use openssl::pkey::PKey;
use openssl::sign::Signer;
use pezate_config::webhook::{Host, WebhookKey, WebhookUrl};
use pezate_config::{NotifyFormat, NotifyInclude};
use pezate_plan_model::notify::Notification;

use crate::channel::{Channel, Delivered, HttpDelivery};
use crate::config::WebhookSettings;
use crate::https::{self, Client, Origin};

pub use crate::https::parse_status;

/// Most bytes of a response read; the rest is never looked at.
pub const MAX_RESPONSE: usize = 4096;
/// The `User-Agent` header: the crate and its version, nothing else.
pub const USER_AGENT: &str = concat!("pezate-notify/", env!("CARGO_PKG_VERSION"));

/// The webhook channel. Its `Debug` shows the host only (the URL path and
/// the key are secrets).
pub struct Webhook {
    url: WebhookUrl,
    key: WebhookKey,
    allow_private: bool,
    timeout: Duration,
    retries: u32,
    format: NotifyFormat,
    /// `[notify] include` names `packages`.
    include_packages: bool,
    /// `[notify] include` names `cves`.
    include_cves: bool,
    /// The shared HTTPS client ([`crate::https`]), which holds every
    /// safeguard.
    client: Client,
}

impl fmt::Debug for Webhook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Webhook")
            .field("host", &self.url.host)
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl Webhook {
    /// The channel for checked settings. `Err` (`webhook_tls_setup`) when
    /// the TLS client cannot be set up.
    pub fn new(s: WebhookSettings) -> Result<Webhook, &'static str> {
        let client = Client::new().map_err(|_| "webhook_tls_setup")?;
        Ok(Webhook::with_client(s, client))
    }

    fn with_client(s: WebhookSettings, client: Client) -> Webhook {
        Webhook {
            url: s.webhook.url,
            key: s.webhook.key,
            allow_private: s.allow_private,
            timeout: Duration::from_secs(u64::from(s.timeout_sec.max(1))),
            retries: s.retries,
            format: s.format,
            include_packages: s.include.contains(&NotifyInclude::Packages),
            include_cves: s.include.contains(&NotifyInclude::Cves),
            client,
        }
    }

    /// Tests only: also trust `ca` (in addition to the system store) and
    /// connect to `addrs` without the address check.
    #[cfg(test)]
    pub(crate) fn for_test(
        s: WebhookSettings,
        ca: &openssl::x509::X509,
        addrs: Vec<SocketAddr>,
    ) -> Result<Webhook, &'static str> {
        let client = Client::for_test(ca, addrs).map_err(|_| "webhook_tls_setup")?;
        Ok(Webhook::with_client(s, client))
    }

    /// The host the URL names (for the audit log).
    pub fn host(&self) -> &Host {
        &self.url.host
    }

    /// The body of a payload in the configured format, with only the
    /// `included` lists that `[notify] include` names.
    pub fn body(&self, n: &Notification) -> Result<Vec<u8>, &'static str> {
        let mut n = n.clone();
        n.retain_included(self.include_packages, self.include_cves);
        match self.format {
            NotifyFormat::Pezate => n.encode().map_err(|e| e.code),
            NotifyFormat::Slack => crate::slack::body(&n),
        }
    }

    fn attempt(&self, n: &Notification) -> Result<Delivered, String> {
        let start = Instant::now();
        let deadline = start + self.timeout;
        let body = self.body(n).map_err(|_| "webhook_setup_failed")?;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "webhook_setup_failed")?
            .as_secs();
        let req = request(&self.url, &body, ts, n.id, &self.key)?;
        let origin = Origin::with_private(self.url.host.clone(), self.allow_private);
        let status = self
            .client
            .status_only(&origin, &req, deadline, MAX_RESPONSE)
            .map_err(code)?;
        if !(200..300).contains(&status) {
            return Err(format!("webhook_http_{status}"));
        }
        let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(Delivered {
            http: Some(HttpDelivery {
                target_host: self.url.host.to_string(),
                http_status: status,
                ms,
                body_sha256: hex(
                    &hash(MessageDigest::sha256(), &body).map_err(|_| "webhook_setup_failed")?
                ),
            }),
        })
    }
}

impl Channel for Webhook {
    fn name(&self) -> &'static str {
        "webhook"
    }

    fn deliver(&mut self, n: &Notification) -> Result<Delivered, String> {
        n.check().map_err(|e| e.code.to_string())?;
        self.attempt(n)
    }

    fn retries(&self) -> Option<u32> {
        Some(self.retries)
    }
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The signature header's value: `v1=` and the hex HMAC-SHA256 of
/// `"<timestamp>.<body>"` with `key`.
pub fn signature(key: &[u8], ts: u64, body: &[u8]) -> Result<String, &'static str> {
    let k = PKey::hmac(key).map_err(|_| "webhook_setup_failed")?;
    let mut s = Signer::new(MessageDigest::sha256(), &k).map_err(|_| "webhook_setup_failed")?;
    s.update(format!("{ts}.").as_bytes())
        .and_then(|()| s.update(body))
        .map_err(|_| "webhook_setup_failed")?;
    let mac = s.sign_to_vec().map_err(|_| "webhook_setup_failed")?;
    Ok(format!("v1={}", hex(&mac)))
}

/// The whole request: the head with the fixed headers, then the body. The
/// target and host were checked when the URL was read (printable ASCII,
/// no space), so they cannot add a line.
pub fn request(
    url: &WebhookUrl,
    body: &[u8],
    ts: u64,
    id: u64,
    key: &WebhookKey,
) -> Result<Vec<u8>, &'static str> {
    let sig = signature(key.bytes(), ts, body)?;
    let head = format!(
        "POST {target} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         User-Agent: {USER_AGENT}\r\n\
         X-Pezate-Timestamp: {ts}\r\n\
         X-Pezate-Delivery: {id}\r\n\
         X-Pezate-Signature: {sig}\r\n\
         Connection: close\r\n\r\n",
        target = url.target,
        host = url.host,
        len = body.len(),
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    Ok(out)
}

/// The notifier's stable code for a failure of the shared client.
pub(crate) fn code(e: https::Error) -> &'static str {
    match e {
        https::Error::TlsSetup => "webhook_tls_setup",
        https::Error::Resolve => "webhook_resolve_failed",
        https::Error::AddressRefused => "webhook_address_refused",
        https::Error::Connect => "webhook_connect_failed",
        https::Error::Tls => "webhook_tls_failed",
        https::Error::Timeout | https::Error::ConnectTimeout => "webhook_timeout",
        https::Error::BadResponse
        | https::Error::HeadTooLarge
        | https::Error::TooLarge
        | https::Error::TransferEncoding
        | https::Error::ContentEncoding
        | https::Error::Sink => "webhook_bad_response",
    }
}

/// Resolve `host` on port 443, once, before `deadline`
/// ([`https::resolve`]).
pub fn resolve(host: &Host, deadline: Instant) -> Result<Vec<SocketAddr>, &'static str> {
    https::resolve(host, deadline).map_err(code)
}

/// Check every resolved address ([`https::check_resolved`]): none at all
/// is `webhook_resolve_failed`, and one refused address refuses the whole
/// list (`webhook_address_refused`).
pub fn check_resolved(addrs: &[SocketAddr], allow_private: bool) -> Result<(), &'static str> {
    https::check_resolved(addrs, allow_private).map_err(code)
}
