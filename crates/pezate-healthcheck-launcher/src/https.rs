// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The built-in HTTPS check: the HTTP check's one GET over TLS, with the
//! system's OpenSSL (TLS 1.2 at least, no ALPN).
//!
//! The server is always verified, in exactly one of two ways
//! ([`pezate_healthcheck::Tls`]); there is no mode without verification:
//!
//! - a name: `SslConnector::connect` checks the chain, the validity
//!   period and the name (host name verification is never turned off), and
//!   sends the name as SNI. The CAs are the system's store, or with
//!   `ca_file` that file's CAs only;
//! - pins: the SHA-256 of the server certificate's SubjectPublicKeyInfo
//!   must be one of the pins. The chain and the validity period are not
//!   checked (self-signed certificates) and no SNI is sent. The pin is
//!   checked in the verify callback, during the handshake, and again on
//!   the peer certificate right after it, before the request is sent.
//!
//! One deadline covers the connect, the handshake and every read and write
//! after it: the socket under TLS ([`Wire`]) sets its timeout to what is
//! left before each read and write, so a server that trickles bytes cannot
//! hold the check past it. The socket also reads at most
//! [`MAX_TLS_READ`] bytes in all, which bounds the certificate chain the
//! server can send (the `openssl` crate does not expose
//! `SSL_CTX_set_max_cert_list`, and this workspace allows no `unsafe`;
//! OpenSSL's own default limit of 100 KiB applies as well).
//!
//! Errors are stable codes. A failed certificate check has its own:
//! `tls_cert_expired` (also not yet valid), `tls_name_mismatch`,
//! `tls_chain_untrusted` (any other verification failure),
//! `tls_pin_mismatch`; any other handshake failure is
//! `tls_handshake_failed`. A connection that passes the deadline is
//! `no_answer`, as in the HTTP check.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use openssl::ssl::{
    HandshakeError, Ssl, SslConnector, SslContext, SslMethod, SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509Ref, X509StoreContextRef, X509VerifyResult, X509};
use pezate_healthcheck::{HttpCheck, Tls};

use crate::http::{host_header, left, read_status, request};

/// Most bytes read from the socket in one check: the handshake (with the
/// server's certificate chain) and the status line.
pub const MAX_TLS_READ: usize = 128 * 1024;

// X509_V_ERR_* values from OpenSSL's public API header (the same in
// OpenSSL 1.1 and 3).
const CERT_NOT_YET_VALID: i32 = 9;
const CERT_HAS_EXPIRED: i32 = 10;
const APPLICATION_VERIFICATION: i32 = 50;
const HOSTNAME_MISMATCH: i32 = 62;

/// How the server is verified, ready to connect.
pub enum Verifier {
    /// Chain, validity and name.
    Name {
        /// Peer verification on, with the CA store to use.
        connector: SslConnector,
        /// Verified, and sent as SNI.
        server_name: String,
    },
    /// The key pins.
    Pins {
        /// With the pin check as the verify callback.
        context: SslContext,
        /// The SHA-256 values of the accepted SubjectPublicKeyInfo.
        pins: Vec<[u8; 32]>,
    },
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verifier::Name { server_name, .. } => f
                .debug_struct("Name")
                .field("server_name", server_name)
                .finish(),
            Verifier::Pins { pins, .. } => f.debug_struct("Pins").field("n", &pins.len()).finish(),
        }
    }
}

/// The verifier for `tls`. `ca_pem` is the content of `ca_file`, read by
/// the caller with [`pezate_healthcheck::read_ca_file`]; it is required
/// exactly when the profile has `ca_file`. Errors (setup, not a failed
/// check): `bad_ca_file` (no certificate in it, or not PEM),
/// `tls_setup_failed`.
pub fn verifier(tls: &Tls, ca_pem: Option<&[u8]>) -> Result<Verifier, &'static str> {
    let setup = |_| "tls_setup_failed";
    match tls {
        Tls::Name {
            server_name,
            ca_file,
        } => {
            // Loads the system's default CA store, verifies the peer.
            let mut b = SslConnector::builder(SslMethod::tls_client()).map_err(setup)?;
            b.set_verify(SslVerifyMode::PEER);
            b.set_min_proto_version(Some(SslVersion::TLS1_2))
                .map_err(setup)?;
            match (ca_file, ca_pem) {
                (None, None) => {}
                (Some(_), Some(pem)) => {
                    // That file's CAs only, in place of the system's.
                    let cas = X509::stack_from_pem(pem).map_err(|_| "bad_ca_file")?;
                    if cas.is_empty() {
                        return Err("bad_ca_file");
                    }
                    let mut store = X509StoreBuilder::new().map_err(setup)?;
                    for ca in cas {
                        store.add_cert(ca).map_err(|_| "bad_ca_file")?;
                    }
                    b.set_cert_store(store.build());
                }
                _ => return Err("tls_setup_failed"),
            }
            Ok(Verifier::Name {
                connector: b.build(),
                server_name: server_name.clone(),
            })
        }
        Tls::Pins(pins) => {
            if ca_pem.is_some() {
                return Err("tls_setup_failed");
            }
            let mut b = SslContext::builder(SslMethod::tls_client()).map_err(setup)?;
            b.set_min_proto_version(Some(SslVersion::TLS1_2))
                .map_err(setup)?;
            let p = pins.clone();
            b.set_verify_callback(SslVerifyMode::PEER, move |_, ctx| pin_callback(&p, ctx));
            Ok(Verifier::Pins {
                context: b.build(),
                pins: pins.clone(),
            })
        }
    }
}

/// In pin mode, every certificate above the server's own is accepted
/// whatever OpenSSL found (the chain is not checked), and the server's own
/// (depth 0) only when its key is pinned, whatever its validity.
fn pin_callback(pins: &[[u8; 32]], ctx: &mut X509StoreContextRef) -> bool {
    if ctx.error_depth() != 0 {
        return true;
    }
    let ok = ctx.current_cert().is_some_and(|c| pinned(pins, c));
    if !ok {
        ctx.set_error(X509VerifyResult::APPLICATION_VERIFICATION);
    }
    ok
}

/// Whether the SHA-256 of `cert`'s SubjectPublicKeyInfo (DER) is pinned.
pub fn pinned(pins: &[[u8; 32]], cert: &X509Ref) -> bool {
    cert.public_key()
        .and_then(|k| k.public_key_to_der())
        .is_ok_and(|der| pins.contains(&openssl::sha::sha256(&der)))
}

/// The status code of one GET over TLS for `h`, verified by `v`, within
/// `timeout` in all. Errors are stable codes: those of the HTTP check
/// (`connect_failed`, `send_failed`, `no_answer`, `bad_status_line`,
/// `not_loopback`) and the TLS ones in the module documentation.
pub fn status(h: &HttpCheck, v: &Verifier, timeout: Duration) -> Result<u16, &'static str> {
    // The profile parser allows only these; checked again before connecting.
    if !h.host.is_loopback() {
        return Err("not_loopback");
    }
    let end = Instant::now() + timeout;
    let addr = SocketAddr::new(h.host, h.port);
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|_| "connect_failed")?;
    let wire = Wire { tcp, end, read: 0 };
    let (mut tls, host) = match v {
        Verifier::Name {
            connector,
            server_name,
        } => {
            let tls = connector
                .connect(server_name, wire)
                .map_err(|e| handshake_error(e, false))?;
            let host = if h.port == 443 {
                server_name.clone()
            } else {
                format!("{server_name}:{}", h.port)
            };
            (tls, host)
        }
        Verifier::Pins { context, pins } => {
            let ssl = Ssl::new(context).map_err(|_| "tls_setup_failed")?;
            let tls = ssl.connect(wire).map_err(|e| handshake_error(e, true))?;
            // Again on what the handshake ended with, before any request.
            let leaf = tls.ssl().peer_certificate();
            if !leaf.is_some_and(|c| pinned(pins, &c)) {
                return Err("tls_pin_mismatch");
            }
            (tls, host_header(addr))
        }
    };
    send(&mut tls, request(h, &host).as_bytes())?;
    // The deadline is kept below TLS, by the socket.
    read_status(&mut tls, end, |_, _| Ok(()))
}

fn send(tls: &mut SslStream<Wire>, req: &[u8]) -> Result<(), &'static str> {
    tls.write_all(req)
        .and_then(|()| tls.flush())
        .map_err(|e| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => "no_answer",
            _ => "send_failed",
        })
}

fn handshake_error(e: HandshakeError<Wire>, pins: bool) -> &'static str {
    match e {
        // A read or write that hit the socket timeout.
        HandshakeError::WouldBlock(_) => "no_answer",
        HandshakeError::SetupFailure(_) => "tls_handshake_failed",
        HandshakeError::Failure(m) => {
            if let Some(io) = m.error().io_error() {
                if matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                    return "no_answer";
                }
            }
            verify_error(m.ssl().verify_result().as_raw(), pins)
        }
    }
}

/// The code for a handshake that failed with verification result `r`
/// (`X509_V_*`). In pin mode only the pin is checked: the verify callback
/// accepts other certificate errors, which may still be left in the
/// result, so anything but the pin's own code is `tls_handshake_failed`
/// there, never an expiry or chain code.
pub(crate) fn verify_error(r: i32, pins: bool) -> &'static str {
    if pins {
        return match r {
            APPLICATION_VERIFICATION => "tls_pin_mismatch",
            _ => "tls_handshake_failed",
        };
    }
    match r {
        0 => "tls_handshake_failed",
        CERT_NOT_YET_VALID | CERT_HAS_EXPIRED => "tls_cert_expired",
        HOSTNAME_MISMATCH => "tls_name_mismatch",
        APPLICATION_VERIFICATION => "tls_pin_mismatch",
        _ => "tls_chain_untrusted",
    }
}

/// The socket under TLS. Before each read and write it sets the socket
/// timeout to what is left until `end` (past it, the call fails with
/// [`ErrorKind::TimedOut`]), and a call a signal interrupts is tried again
/// here: with `SO_RCVTIMEO`/`SO_SNDTIMEO` set, the kernel returns EINTR
/// instead of restarting it (man 7 signal), and OpenSSL would end the
/// connection. At most [`MAX_TLS_READ`] bytes are read in all.
pub(crate) struct Wire {
    pub(crate) tcp: TcpStream,
    pub(crate) end: Instant,
    pub(crate) read: usize,
}

impl std::fmt::Debug for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wire").field("read", &self.read).finish()
    }
}

fn timed_out() -> std::io::Error {
    std::io::Error::from(ErrorKind::TimedOut)
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let room = MAX_TLS_READ.saturating_sub(self.read);
        if room == 0 {
            return Err(std::io::Error::other("tls_read_limit"));
        }
        let want = buf.len().min(room);
        loop {
            let d = left(self.end).ok_or_else(timed_out)?;
            self.tcp.set_read_timeout(Some(d))?;
            match self.tcp.read(&mut buf[..want]) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Ok(n) => {
                    self.read += n;
                    return Ok(n);
                }
                r => return r,
            }
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            let d = left(self.end).ok_or_else(timed_out)?;
            self.tcp.set_write_timeout(Some(d))?;
            match self.tcp.write(buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}
