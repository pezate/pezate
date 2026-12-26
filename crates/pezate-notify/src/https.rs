// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The HTTPS client shared by the notifier's webhook and `pezate-fetch`.
//!
//! This file is compiled into both crates as a module (`pezate-fetch`
//! takes it with `#[path]`), not as a crate of its own: its only bypass,
//! the test address list, is `#[cfg(test)]`, so it exists only in each
//! crate's own test build and no other build or setting can reach it.
//!
//! Every safeguard is here, and no caller can turn one off. A caller
//! chooses only the destination ([`Origin`]: a host, and for the
//! notifier its reviewed `allow_private` setting), the request bytes,
//! the deadline and the size caps:
//!
//! - the host is resolved once ([`resolve`]) on port 443 ([`PORT`];
//!   there is no other port), and every resolved address is checked with
//!   [`check_address`] ([`check_resolved`]): one refused address refuses
//!   the whole list. Only the checked addresses are connected to, in
//!   order; the name is never resolved again;
//! - TLS with the system's OpenSSL: the peer is verified against the
//!   system's default CA store, TLS 1.2 at least, the host name is
//!   verified and sent as SNI (an IP literal is verified as an address).
//!   No ALPN is offered;
//! - no proxy: no environment variable is read here, and the request
//!   goes to the checked address itself;
//! - no redirect: a 3xx is returned to the caller as a status, and
//!   nothing here makes a second request;
//! - the deadline: the lookup runs in its own thread, and a watchdog
//!   shuts the socket down at the deadline, so a server that answers one
//!   byte at a time cannot stretch an exchange past it.
//!   [`Client::fetch_split`] gives each stage its own deadline
//!   ([`Deadlines`]) and says which stage a failure ended ([`Failure`]);
//! - the size caps: [`Client::status_only`] reads at most `max_response`
//!   bytes and parses only the status line; [`Client::fetch`] reads at
//!   most `max_head` bytes of head and `max_body` bytes of body, refuses
//!   `Transfer-Encoding` (chunked) and any `Content-Encoding` other than
//!   `identity`, and reads a body only for a 200;
//! - the content coding: every call accepts only `identity` (no
//!   coding), except a call made with [`Client::fetch_coded`] and
//!   [`Coding::Gzip`], which takes a gzip body as it is ([`Coding`]).
//!   Nothing here decompresses.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use openssl::ssl::{
    HandshakeError, ShutdownState, SslConnector, SslConnectorBuilder, SslMethod, SslStream,
    SslVerifyMode, SslVersion,
};
use pezate_config::webhook::{check_address, Host, PORT};

/// Why an exchange failed. Each caller turns it into its own stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The TLS client could not be set up.
    TlsSetup,
    /// The name could not be resolved, or resolved to nothing.
    Resolve,
    /// A resolved address was refused by [`check_address`].
    AddressRefused,
    /// No address could be connected to, or the request could not be
    /// sent.
    Connect,
    /// The TLS handshake or the certificate check failed.
    Tls,
    /// The deadline passed.
    Timeout,
    /// The connect deadline of [`Client::fetch_split`] passed before the
    /// TLS handshake was done. [`Client::fetch`] and
    /// [`Client::fetch_coded`] return it when their one deadline passed
    /// before a TCP connection was made (in the name lookup or the
    /// connect); a deadline that passed later, in the TLS handshake or
    /// the exchange, is [`Error::Timeout`]. [`Client::status_only`] never
    /// returns it.
    ConnectTimeout,
    /// The response is not well formed, or ended early.
    BadResponse,
    /// The response head is over `max_head`.
    HeadTooLarge,
    /// The body is over `max_body`.
    TooLarge,
    /// The response has a `Transfer-Encoding` (chunked or other).
    TransferEncoding,
    /// The response has a `Content-Encoding` other than `identity`.
    ContentEncoding,
    /// The body could not be written to the caller's sink.
    Sink,
}

/// Where to connect: a host on port 443.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    host: Host,
    allow_private: bool,
}

impl Origin {
    /// A host, with private addresses refused.
    pub fn public(host: Host) -> Origin {
        Origin {
            host,
            allow_private: false,
        }
    }

    /// A host whose private addresses are allowed (the notifier's
    /// reviewed `allow_private` setting). Loopback, link-local, metadata
    /// and the other always-refused ranges stay refused.
    pub fn with_private(host: Host, allow_private: bool) -> Origin {
        Origin {
            host,
            allow_private,
        }
    }

    /// The host.
    pub fn host(&self) -> &Host {
        &self.host
    }
}

/// The deadlines of one [`Client::fetch_split`], one for each stage.
/// The caller takes all three from one start time (for example
/// `start + connect`, `start + send`, `start + total`), not from the end
/// of the stage before. Each stage is held to its own deadline only and
/// starts when the one before it is done, so the whole call ends by the
/// latest of the three at the most. Out-of-order deadlines are allowed: a
/// stage whose deadline has already passed fails at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadlines {
    /// The name lookup, the TCP connect and the TLS handshake.
    pub connect_by: Instant,
    /// Writing the whole request.
    pub send_by: Instant,
    /// Reading the response, once the whole request is written.
    pub answer_by: Instant,
}

/// The stage of a [`Client::fetch_split`] that a failure ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Before any request byte was written: the lookup, the address check,
    /// the TCP connect or the TLS handshake.
    Connect,
    /// While the request was written: part of the request may have
    /// reached the server.
    Send,
    /// After the whole request was written: the server may have it, and
    /// may act on it.
    Answer,
}

/// Why a [`Client::fetch_split`] failed, and in which stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    /// What failed. A passed deadline is [`Error::ConnectTimeout`] in the
    /// [`Stage::Connect`] stage and [`Error::Timeout`] in the others.
    pub error: Error,
    /// Where it failed.
    pub stage: Stage,
}

impl Failure {
    /// Whether the caller may send the same request again: only for a
    /// failure in the [`Stage::Connect`] stage. There the request never
    /// left; anything later must not be retried (in the [`Stage::Send`]
    /// stage part of it may be with the server, and in the
    /// [`Stage::Answer`] stage all of it).
    pub fn may_retry(&self) -> bool {
        self.stage == Stage::Connect
    }
}

/// The caps of one [`Client::fetch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// Most bytes of the response head (status line and fields).
    pub max_head: usize,
    /// Most bytes of the body.
    pub max_body: u64,
}

/// Most header fields in a response head.
pub const MAX_FIELDS: usize = 128;

/// The content coding one call accepts for the body of a 200 (RFC 9110
/// section 8.4). The default, and the only one of [`Client::fetch`] and
/// [`Client::fetch_split`], is [`Coding::Identity`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Coding {
    /// No coding: a `Content-Encoding` other than `identity` is
    /// [`Error::ContentEncoding`].
    #[default]
    Identity,
    /// A gzip file (RFC 1952), kept compressed: the caller sends
    /// `Accept-Encoding: gzip` and stores the bytes as they come. The
    /// answer must have exactly one `Content-Encoding` field whose value
    /// is `gzip` (any case), or none at all; and the body must start with
    /// the gzip magic bytes `1f 8b` (RFC 1952 section 2.3.1). Anything
    /// else is [`Error::ContentEncoding`]: another coding, `x-gzip`, two
    /// codings (`gzip, gzip`, or two fields), and `identity`, which RFC
    /// 9110 section 12.5.3 keeps for `Accept-Encoding` and so names no
    /// coding of a response. Without the field, the representation itself
    /// is a gzip file (a server may send a `.gz` file so); its bytes are
    /// the same as those of a gzip coding, so they are taken when the
    /// magic bytes say so, and refused otherwise (an uncompressed body is
    /// not what was asked for).
    Gzip,
}

/// The gzip magic bytes (RFC 1952 section 2.3.1, ID1 and ID2).
pub const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// A response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The status code.
    pub status: u16,
    /// The fields, names in lower case, values with the outer spaces
    /// removed.
    fields: Vec<(String, Vec<u8>)>,
}

impl Head {
    /// Every value of the field `name` (lower case), in order.
    pub fn values(&self, name: &str) -> Vec<&[u8]> {
        self.fields
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_slice())
            .collect()
    }

    /// The value of `name` when it appears exactly once.
    pub fn one(&self, name: &str) -> Option<&[u8]> {
        match self.values(name).as_slice() {
            [v] => Some(v),
            _ => None,
        }
    }
}

/// What [`Client::fetch`] got: the head, and the body bytes written to
/// the sink (0 unless the status is 200).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// The response head.
    pub head: Head,
    /// Body bytes written to the sink.
    pub body_bytes: u64,
}

/// The TLS client's settings, the same for every use: peer verification
/// with the system's default CA store (`SslConnector::builder` loads the
/// default verify paths) and TLS 1.2 at least.
fn connector_builder() -> Result<SslConnectorBuilder, Error> {
    let mut b = SslConnector::builder(SslMethod::tls_client()).map_err(|_| Error::TlsSetup)?;
    b.set_verify(SslVerifyMode::PEER);
    b.set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|_| Error::TlsSetup)?;
    Ok(b)
}

/// The client.
pub struct Client {
    connector: SslConnector,
    /// Tests only: connect to these addresses instead of resolving and
    /// checking the host (the test server is on loopback, which
    /// [`check_address`] always refuses). Not compiled outside tests, so
    /// no setting can reach it.
    #[cfg(test)]
    test_addrs: Option<Vec<SocketAddr>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// A client with the system's CA store.
    pub fn new() -> Result<Client, Error> {
        Ok(Client {
            connector: connector_builder()?.build(),
            #[cfg(test)]
            test_addrs: None,
        })
    }

    /// Tests only: also trust `ca` (in addition to the system store) and
    /// connect to `addrs` without the address check.
    #[cfg(test)]
    pub fn for_test(ca: &openssl::x509::X509, addrs: Vec<SocketAddr>) -> Result<Client, Error> {
        let mut b = connector_builder()?;
        b.cert_store_mut()
            .add_cert(ca.clone())
            .map_err(|_| Error::TlsSetup)?;
        Ok(Client {
            connector: b.build(),
            test_addrs: Some(addrs),
        })
    }

    /// The checked addresses to connect to, before `deadline`.
    fn addresses(&self, origin: &Origin, deadline: Instant) -> Result<Vec<SocketAddr>, Error> {
        #[cfg(test)]
        if let Some(a) = &self.test_addrs {
            return Ok(a.clone());
        }
        let addrs = resolve(&origin.host, deadline)?;
        check_resolved(&addrs, origin.allow_private)?;
        Ok(addrs)
    }

    /// Send `req` to `origin` and return the status code of the response.
    /// At most `max_response` bytes are read, and only the status line is
    /// parsed ([`parse_status`]).
    pub fn status_only(
        &self,
        origin: &Origin,
        req: &[u8],
        deadline: Instant,
        max_response: usize,
    ) -> Result<u16, Error> {
        let addrs = self.addresses(origin, deadline)?;
        let tcp = connect(&addrs, deadline)?;
        exchange(
            &self.connector,
            &tls_name(&origin.host),
            tcp,
            deadline,
            |tls| {
                send(tls, req)?;
                read_status(tls, max_response)
            },
        )
    }

    /// Send `req` to `origin` and read the response head within
    /// `caps.max_head`. For a 200, the body (at most `caps.max_body`
    /// bytes) is written to `sink`; for any other status the body is not
    /// read. A body with a `Content-Length` must have exactly that many
    /// bytes; one without must end with the server's TLS close.
    pub fn fetch(
        &self,
        origin: &Origin,
        req: &[u8],
        deadline: Instant,
        caps: Caps,
        sink: &mut dyn Write,
    ) -> Result<Fetched, Error> {
        self.fetch_coded(origin, req, deadline, caps, Coding::Identity, sink)
    }

    /// [`Client::fetch`] that accepts the body of a 200 in `coding`
    /// ([`Coding`]); [`Coding::Identity`] is [`Client::fetch`] itself. The
    /// bytes go to `sink` as they come, never decoded.
    pub fn fetch_coded(
        &self,
        origin: &Origin,
        req: &[u8],
        deadline: Instant,
        caps: Caps,
        coding: Coding,
        sink: &mut dyn Write,
    ) -> Result<Fetched, Error> {
        let addrs = self
            .addresses(origin, deadline)
            .map_err(before_connection)?;
        let tcp = connect(&addrs, deadline).map_err(before_connection)?;
        exchange(
            &self.connector,
            &tls_name(&origin.host),
            tcp,
            deadline,
            |tls| {
                send(tls, req)?;
                read_full(tls, caps, coding, sink)
            },
        )
    }

    /// [`Client::fetch`] with a deadline for each stage: the lookup, the
    /// connect and the TLS handshake must be done by `by.connect_by`, the
    /// request written by `by.send_by`, and the response read by
    /// `by.answer_by`. Each stage sets the socket timeouts and its own
    /// watchdog to its deadline. A failure says its stage, so a caller can
    /// tell a failure before any request byte was written from one after
    /// ([`Failure::may_retry`]). The safeguards and caps are those of
    /// [`Client::fetch`].
    pub fn fetch_split(
        &self,
        origin: &Origin,
        req: &[u8],
        by: Deadlines,
        caps: Caps,
        sink: &mut dyn Write,
    ) -> Result<Fetched, Failure> {
        let mut tls = self.handshake(origin, by.connect_by).map_err(|e| Failure {
            error: if e == Error::Timeout {
                Error::ConnectTimeout
            } else {
                e
            },
            stage: Stage::Connect,
        })?;
        let fail = |error, stage| Failure { error, stage };
        match stage(&mut tls, by.send_by, |t| send(t, req)) {
            (Err(e), cut) => return Err(fail(if cut { Error::Timeout } else { e }, Stage::Send)),
            // Written in full, but the watchdog shut the socket down at
            // the send deadline. Every request byte has been handed to the
            // kernel, which may deliver it all before the shutdown, so the
            // server may have the whole request: this is reported as the
            // Answer stage (not Send), which a caller must never mistake
            // for a failure before the request was complete.
            (Ok(()), true) => return Err(fail(Error::Timeout, Stage::Answer)),
            (Ok(()), false) => {}
        }
        match stage(&mut tls, by.answer_by, |t| {
            read_full(t, caps, Coding::Identity, sink)
        }) {
            (Err(e), cut) => Err(fail(if cut { Error::Timeout } else { e }, Stage::Answer)),
            (Ok(f), _) => Ok(f),
        }
    }

    /// Resolve and check, connect and finish the TLS handshake with
    /// `origin`, all before `deadline` (the watchdog shuts the socket down
    /// at it). A passed deadline is [`Error::Timeout`] here.
    fn handshake(&self, origin: &Origin, deadline: Instant) -> Result<SslStream<Wire>, Error> {
        let addrs = self.addresses(origin, deadline)?;
        let tcp = connect(&addrs, deadline)?;
        let left = remaining(deadline)?;
        tcp.set_read_timeout(Some(left))
            .and_then(|()| tcp.set_write_timeout(Some(left)))
            .map_err(|_| Error::Connect)?;
        let dog = Watchdog::start(&tcp, deadline)?;
        let result = connector_connect(&self.connector, &tls_name(&origin.host), tcp, deadline);
        // A handshake the watchdog cut, or one done just as it fired (the
        // socket is shut down either way), is the deadline's.
        if dog.stop() {
            return Err(Error::Timeout);
        }
        result
    }
}

/// A failure before a TCP connection was made (the name lookup or the
/// connect), for [`Client::fetch_coded`]: a passed deadline there is
/// [`Error::ConnectTimeout`], so that a caller can tell a source that
/// could not be reached from one that stalled after it was reached. Any
/// other error is kept.
fn before_connection(e: Error) -> Error {
    if e == Error::Timeout {
        Error::ConnectTimeout
    } else {
        e
    }
}

/// The TLS handshake over `tcp`; a socket timeout is [`Error::Timeout`],
/// any other failure [`Error::Tls`].
fn connector_connect(
    connector: &SslConnector,
    name: &str,
    tcp: TcpStream,
    deadline: Instant,
) -> Result<SslStream<Wire>, Error> {
    connector
        .connect(name, Wire { tcp, deadline })
        .map_err(|e| match e {
            HandshakeError::WouldBlock(_) => Error::Timeout,
            HandshakeError::Failure(m) => match m.error().io_error() {
                Some(io) => io_error(io, Error::Tls),
                None => Error::Tls,
            },
            HandshakeError::SetupFailure(_) => Error::Tls,
        })
}

/// One stage of [`Client::fetch_split`] after the handshake: set the
/// socket timeouts and the retry deadline of the wire to `deadline`, then
/// `op` under a watchdog for `deadline`. The result, and whether the
/// watchdog shut the socket down (after which the connection is unusable).
fn stage<T>(
    tls: &mut SslStream<Wire>,
    deadline: Instant,
    op: impl FnOnce(&mut SslStream<Wire>) -> Result<T, Error>,
) -> (Result<T, Error>, bool) {
    let armed = remaining(deadline).and_then(|left| {
        let wire = tls.get_mut();
        wire.deadline = deadline;
        wire.tcp
            .set_read_timeout(Some(left))
            .and_then(|()| wire.tcp.set_write_timeout(Some(left)))
            .map_err(|_| Error::Connect)
    });
    if let Err(e) = armed {
        return (Err(e), false);
    }
    let dog = match Watchdog::start(&tls.get_ref().tcp, deadline) {
        Ok(d) => d,
        Err(e) => return (Err(e), false),
    };
    let result = op(tls);
    (result, dog.stop())
}

/// The name TLS verifies (and sends as SNI when it is a DNS name): the
/// name, or the address without brackets.
fn tls_name(h: &Host) -> String {
    match h {
        Host::Name(n) => n.clone(),
        Host::V4(a) => a.to_string(),
        Host::V6(a) => a.to_string(),
    }
}

/// What is left before `deadline`, or [`Error::Timeout`].
fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(left)
    }
}

/// Resolve `host` on port 443, once, before `deadline`. A literal is not
/// resolved. The lookup runs in its own thread so that a slow resolver
/// cannot hold the run past the deadline (the thread is left to finish on
/// its own).
pub fn resolve(host: &Host, deadline: Instant) -> Result<Vec<SocketAddr>, Error> {
    let name = match host {
        Host::Name(n) => n.clone(),
        Host::V4(a) => return Ok(vec![SocketAddr::new(IpAddr::V4(*a), PORT)]),
        Host::V6(a) => return Ok(vec![SocketAddr::new(IpAddr::V6(*a), PORT)]),
    };
    let left = remaining(deadline)?;
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("pezate-resolve".to_string())
        .spawn(move || {
            let r = (name.as_str(), PORT)
                .to_socket_addrs()
                .map(|a| a.collect::<Vec<_>>());
            let _ = tx.send(r);
        })
        .map_err(|_| Error::Resolve)?;
    match rx.recv_timeout(left) {
        Ok(Ok(a)) => Ok(a),
        Ok(Err(_)) => Err(Error::Resolve),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Error::Timeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::Resolve),
    }
}

/// Check every resolved address with [`check_address`]: none at all is
/// [`Error::Resolve`], and one refused address refuses the whole list
/// ([`Error::AddressRefused`]).
pub fn check_resolved(addrs: &[SocketAddr], allow_private: bool) -> Result<(), Error> {
    if addrs.is_empty() {
        return Err(Error::Resolve);
    }
    for a in addrs {
        check_address(a.ip(), allow_private).map_err(|_| Error::AddressRefused)?;
    }
    Ok(())
}

/// Connect to the first of `addrs` that answers, in order, before
/// `deadline`.
fn connect(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream, Error> {
    for a in addrs {
        let left = remaining(deadline)?;
        if let Ok(s) = TcpStream::connect_timeout(a, left) {
            return Ok(s);
        }
    }
    remaining(deadline)?;
    Err(Error::Connect)
}

/// Shuts the socket down at the deadline unless stopped first.
struct Watchdog {
    stop: mpsc::Sender<()>,
    handle: std::thread::JoinHandle<bool>,
}

impl Watchdog {
    fn start(tcp: &TcpStream, deadline: Instant) -> Result<Watchdog, Error> {
        let left = remaining(deadline)?;
        let sock = tcp.try_clone().map_err(|_| Error::Connect)?;
        let (stop, rx) = mpsc::channel::<()>();
        let handle = std::thread::Builder::new()
            .name("pezate-watchdog".to_string())
            .spawn(move || match rx.recv_timeout(left) {
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let _ = sock.shutdown(Shutdown::Both);
                    true
                }
                _ => false,
            })
            .map_err(|_| Error::Connect)?;
        Ok(Watchdog { stop, handle })
    }

    /// Stop it; whether it fired.
    fn stop(self) -> bool {
        drop(self.stop);
        self.handle.join().unwrap_or(true)
    }
}

fn io_error(e: &std::io::Error, otherwise: Error) -> Error {
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => Error::Timeout,
        _ => otherwise,
    }
}

/// The socket under TLS. A read or write a signal interrupts is retried
/// here, below OpenSSL: with `SO_RCVTIMEO` and `SO_SNDTIMEO` set, the
/// kernel returns EINTR instead of restarting the call (man 7 signal), and
/// OpenSSL's socket layer does not retry it but ends the handshake or the
/// connection with a fatal system-call error. Each retry first sets the
/// socket timeout to what is left; past the deadline it is a timeout.
struct Wire {
    tcp: TcpStream,
    deadline: Instant,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        retry_interrupted(
            &mut self.tcp,
            self.deadline,
            |t, d| t.set_read_timeout(Some(d)),
            |t| t.read(buf),
        )
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        retry_interrupted(
            &mut self.tcp,
            self.deadline,
            |t, d| t.set_write_timeout(Some(d)),
            |t| t.write(buf),
        )
    }

    fn flush(&mut self) -> std::io::Result<()> {
        retry_interrupted(
            &mut self.tcp,
            self.deadline,
            |t, d| t.set_write_timeout(Some(d)),
            |t| t.flush(),
        )
    }
}

/// `op` on `s`, again each time it is interrupted by a signal, after
/// `set_timeout` sets the socket timeout to what is left before
/// `deadline`. Past the deadline it is a [`ErrorKind::TimedOut`] error
/// ([`Error::Timeout`] after [`io_error`]); any other result is `op`'s.
pub(crate) fn retry_interrupted<S, T>(
    s: &mut S,
    deadline: Instant,
    set_timeout: impl Fn(&S, Duration) -> std::io::Result<()>,
    mut op: impl FnMut(&mut S) -> std::io::Result<T>,
) -> std::io::Result<T> {
    loop {
        match op(s) {
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                let left = remaining(deadline).map_err(|_| ErrorKind::TimedOut)?;
                set_timeout(s, left)?;
            }
            r => return r,
        }
    }
}

/// TLS over `tcp`, then `talk`, all under the watchdog.
fn exchange<T>(
    connector: &SslConnector,
    name: &str,
    tcp: TcpStream,
    deadline: Instant,
    talk: impl FnOnce(&mut SslStream<Wire>) -> Result<T, Error>,
) -> Result<T, Error> {
    let left = remaining(deadline)?;
    tcp.set_read_timeout(Some(left))
        .and_then(|()| tcp.set_write_timeout(Some(left)))
        .map_err(|_| Error::Connect)?;
    let dog = Watchdog::start(&tcp, deadline)?;
    let result =
        connector_connect(connector, name, tcp, deadline).and_then(|mut tls| talk(&mut tls));
    // A failure after the watchdog shut the socket down is the deadline's.
    if dog.stop() && result.is_err() {
        return Err(Error::Timeout);
    }
    result
}

fn send(tls: &mut SslStream<Wire>, req: &[u8]) -> Result<(), Error> {
    tls.write_all(req)
        .and_then(|()| tls.flush())
        .map_err(|e| io_error(&e, Error::Connect))
}

/// Read up to `max` bytes, stopping at the first line end, and parse the
/// status line.
fn read_status(tls: &mut SslStream<Wire>, max: usize) -> Result<u16, Error> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while buf.len() < max && !buf.contains(&b'\n') {
        let want = chunk.len().min(max - buf.len());
        match tls.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(k) => buf.extend_from_slice(&chunk[..k]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => {
                if buf.contains(&b'\n') {
                    break;
                }
                return Err(io_error(&e, Error::BadResponse));
            }
        }
    }
    parse_status(&buf).ok_or(Error::BadResponse)
}

/// The status code of a response's first line, `HTTP/1.<digit> NNN`
/// followed by a space or the end of the line, 100 to 599. Nothing else of
/// the response is looked at.
pub fn parse_status(buf: &[u8]) -> Option<u16> {
    let end = buf.iter().position(|&b| b == b'\n')?;
    let line = &buf[..end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let (minor, rest) = rest.split_first()?;
    if !minor.is_ascii_digit() {
        return None;
    }
    let rest = rest.strip_prefix(b" ")?;
    let digits = rest.get(..3)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let after = &rest[3..];
    if !(after.is_empty() || after.starts_with(b" ")) {
        return None;
    }
    let code = digits
        .iter()
        .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
    (100..=599).contains(&code).then_some(code)
}

/// A token character of a field name (RFC 9110).
fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Parse a head without its final empty line: the status line, then
/// `name: value` lines separated by CRLF. A folded line, a bad name, a
/// control character in a value or more than [`MAX_FIELDS`] fields is
/// [`Error::BadResponse`].
pub fn parse_head(head: &[u8]) -> Result<Head, Error> {
    // Every line but the last ends with CR before the LF split off here.
    let parts: Vec<&[u8]> = head.split(|&b| b == b'\n').collect();
    let mut lines = Vec::with_capacity(parts.len());
    for (i, p) in parts.iter().enumerate() {
        if i + 1 < parts.len() {
            lines.push(p.strip_suffix(b"\r").ok_or(Error::BadResponse)?);
        } else {
            lines.push(p);
        }
    }
    let (first, rest) = lines.split_first().ok_or(Error::BadResponse)?;
    let mut status_line = first.to_vec();
    status_line.push(b'\n');
    let status = parse_status(&status_line).ok_or(Error::BadResponse)?;
    let mut fields = Vec::new();
    for line in rest {
        if fields.len() >= MAX_FIELDS {
            return Err(Error::BadResponse);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(Error::BadResponse)?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() || !name.iter().all(|&c| is_tchar(c)) {
            return Err(Error::BadResponse);
        }
        if value.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f) {
            return Err(Error::BadResponse);
        }
        let trimmed =
            value
                .iter()
                .position(|&c| c != b' ' && c != b'\t')
                .map_or(&value[..0], |s| {
                    let e = value
                        .iter()
                        .rposition(|&c| c != b' ' && c != b'\t')
                        .map_or(s, |e| e + 1);
                    &value[s..e]
                });
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        fields.push((name, trimmed.to_vec()));
    }
    Ok(Head { status, fields })
}

/// A `Content-Length` value: 1 to 19 digits.
fn parse_length(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 19 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// Whether the content coding of a 200's `head` is one `coding` accepts,
/// and whether the body must then start with [`GZIP_MAGIC`] ([`Coding`]).
pub fn check_coding(head: &Head, coding: Coding) -> Result<bool, Error> {
    let values = head.values("content-encoding");
    match coding {
        Coding::Identity => {
            if values.iter().all(|v| v.eq_ignore_ascii_case(b"identity")) {
                Ok(false)
            } else {
                Err(Error::ContentEncoding)
            }
        }
        Coding::Gzip => match values.as_slice() {
            [] => Ok(true),
            [v] if v.eq_ignore_ascii_case(b"gzip") => Ok(true),
            _ => Err(Error::ContentEncoding),
        },
    }
}

/// Read the head (within `caps.max_head`), then for a 200 the body into
/// `sink` (within `caps.max_body`), in `coding`.
fn read_full(
    tls: &mut SslStream<Wire>,
    caps: Caps,
    coding: Coding,
    sink: &mut dyn Write,
) -> Result<Fetched, Error> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = vec![0u8; 16 * 1024];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > caps.max_head {
            return Err(Error::HeadTooLarge);
        }
        let want = chunk.len().min(caps.max_head + 4 - buf.len());
        match tls.read(&mut chunk[..want]) {
            Ok(0) => return Err(Error::BadResponse),
            Ok(k) => buf.extend_from_slice(&chunk[..k]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error(&e, Error::BadResponse)),
        }
    };
    if end > caps.max_head {
        return Err(Error::HeadTooLarge);
    }
    let head = parse_head(&buf[..end])?;
    if head.status != 200 {
        return Ok(Fetched {
            head,
            body_bytes: 0,
        });
    }
    if !head.values("transfer-encoding").is_empty() {
        return Err(Error::TransferEncoding);
    }
    let magic = check_coding(&head, coding)?;
    let length = match head.values("content-length").as_slice() {
        [] => None,
        [v] => Some(parse_length(v).ok_or(Error::BadResponse)?),
        _ => return Err(Error::BadResponse),
    };
    if length.is_some_and(|n| n > caps.max_body) {
        return Err(Error::TooLarge);
    }
    let limit = length.unwrap_or(caps.max_body);
    let mut got: u64 = 0;
    // The first bytes of a body that must be gzip, until there are two.
    let mut lead: Vec<u8> = Vec::with_capacity(2);
    let mut put = |bytes: &[u8], got: &mut u64| -> Result<(), Error> {
        if magic && lead.len() < 2 {
            let take = bytes.len().min(2 - lead.len());
            lead.extend_from_slice(&bytes[..take]);
            if !GZIP_MAGIC.starts_with(&lead) {
                return Err(Error::ContentEncoding);
            }
        }
        let room = limit - *got;
        let n = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if n > room {
            if length.is_some() {
                // Bytes past the stated length are not part of the body.
                let keep = usize::try_from(room).unwrap_or(0);
                sink.write_all(&bytes[..keep]).map_err(|_| Error::Sink)?;
                *got = limit;
                return Ok(());
            }
            return Err(Error::TooLarge);
        }
        sink.write_all(bytes).map_err(|_| Error::Sink)?;
        *got += n;
        Ok(())
    };
    put(&buf[end + 4..], &mut got)?;
    loop {
        if length.is_some_and(|n| got >= n) {
            break;
        }
        match tls.read(&mut chunk) {
            Ok(0) => {
                if length.is_some() {
                    return Err(Error::BadResponse);
                }
                // Without a length, only the server's TLS close ends the
                // body; a cut connection is not a body.
                if !tls.get_shutdown().contains(ShutdownState::RECEIVED) {
                    return Err(Error::BadResponse);
                }
                break;
            }
            Ok(k) => put(&chunk[..k], &mut got)?,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error(&e, Error::BadResponse)),
        }
    }
    if magic && got < 2 {
        return Err(Error::ContentEncoding);
    }
    sink.flush().map_err(|_| Error::Sink)?;
    Ok(Fetched {
        head,
        body_bytes: got,
    })
}
