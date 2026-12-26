// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The real [`Transport`]: the shared HTTPS client ([`crate::https`]) to
//! the one endpoint the person chose. The name is resolved once and every
//! address is checked as public (no private, loopback, link-local or
//! metadata address: a private endpoint is not offered by setup in this
//! version), the system's CA store, TLS 1.2 at least, port 443, no proxy,
//! no redirect, and the size caps of the planner: [`MAX_HEAD`] bytes of
//! head and `pezate_ai_client::chat::MAX_ANSWER_BODY` bytes of body. The
//! body of a status other than 200 is never read, and an answer with a
//! `Content-Encoding` is refused.

use pezate_ai_client::chat::MAX_ANSWER_BODY;
use pezate_ai_client::transport::{
    AI_ADDRESS_REFUSED, AI_BAD_RESPONSE, AI_BODY_TOO_LARGE, AI_CHUNKED_REFUSED, AI_CONNECT_FAILED,
    AI_CONNECT_TIMEOUT, AI_CONTENT_ENCODING, AI_HEAD_TOO_LARGE, AI_RESOLVE_FAILED, AI_SEND_FAILED,
    AI_TIMEOUT, AI_TIMEOUT_AFTER_SEND, AI_TLS_FAILED, AI_TLS_SETUP, MAX_HEAD,
};
use pezate_config::ai::Endpoint;
use pezate_config::webhook::Host;

use crate::call::{By, Exchanged, Transport};
use crate::https::{self, Caps, Client, Deadlines, Failure, Origin, Stage};

/// The code of a failed exchange (the planner's mapping, except that a
/// failed lookup is always [`AI_RESOLVE_FAILED`]: this part does not run
/// in the planner's unit, so the local stub resolver is not required).
pub fn transport_code(f: Failure) -> &'static str {
    match (f.error, f.stage) {
        (https::Error::TlsSetup, _) => AI_TLS_SETUP,
        (https::Error::Resolve, _) => AI_RESOLVE_FAILED,
        (https::Error::AddressRefused, _) => AI_ADDRESS_REFUSED,
        (https::Error::Connect, Stage::Connect) => AI_CONNECT_FAILED,
        (https::Error::Connect, Stage::Send | Stage::Answer) => AI_SEND_FAILED,
        (https::Error::ConnectTimeout, _) => AI_CONNECT_TIMEOUT,
        (https::Error::Tls, _) => AI_TLS_FAILED,
        (https::Error::Timeout, Stage::Connect) => AI_CONNECT_TIMEOUT,
        (https::Error::Timeout, Stage::Send) => AI_TIMEOUT,
        (https::Error::Timeout, Stage::Answer) => AI_TIMEOUT_AFTER_SEND,
        (https::Error::BadResponse | https::Error::Sink, _) => AI_BAD_RESPONSE,
        (https::Error::HeadTooLarge, _) => AI_HEAD_TOO_LARGE,
        (https::Error::TooLarge, _) => AI_BODY_TOO_LARGE,
        (https::Error::TransferEncoding, _) => AI_CHUNKED_REFUSED,
        (https::Error::ContentEncoding, _) => AI_CONTENT_ENCODING,
    }
}

/// Whether a failed exchange may be sent again: nothing was written
/// ([`Failure::may_retry`]) and the cause may pass: a failed lookup, a
/// failed connect, or the connect stage's deadline. A name lookup has no
/// deadline of its own; one still running at the connect deadline is
/// that deadline ([`AI_CONNECT_TIMEOUT`]).
pub fn may_retry(f: Failure) -> bool {
    f.may_retry()
        && matches!(
            f.error,
            https::Error::Resolve | https::Error::Connect | https::Error::ConnectTimeout
        )
}

/// The HTTPS transport to one endpoint.
pub struct Https {
    client: Client,
    origin: Origin,
}

impl std::fmt::Debug for Https {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Https").finish_non_exhaustive()
    }
}

impl Https {
    /// A client with the system's CA store for `endpoint`, or
    /// [`AI_TLS_SETUP`].
    pub fn new(endpoint: &Endpoint) -> Result<Https, &'static str> {
        Ok(Https {
            client: Client::new().map_err(|_| AI_TLS_SETUP)?,
            origin: Origin::public(Host::Name(endpoint.host.clone())),
        })
    }
}

impl Transport for Https {
    fn exchange(&mut self, wire: &[u8], by: By) -> Exchanged {
        let deadlines = Deadlines {
            connect_by: by.connect_by,
            send_by: by.done_by,
            answer_by: by.done_by,
        };
        let caps = Caps {
            max_head: MAX_HEAD,
            max_body: MAX_ANSWER_BODY as u64,
        };
        let mut sink: Vec<u8> = Vec::new();
        match self
            .client
            .fetch_split(&self.origin, wire, deadlines, caps, &mut sink)
        {
            Err(f) => Exchanged::Failed {
                code: transport_code(f),
                retry: may_retry(f),
            },
            Ok(fetched) if fetched.head.status != 200 => Exchanged::Status(fetched.head.status),
            Ok(fetched) if !fetched.head.values("content-encoding").is_empty() => {
                Exchanged::Failed {
                    code: AI_CONTENT_ENCODING,
                    retry: false,
                }
            }
            Ok(_) => Exchanged::Body(sink),
        }
    }
}
