// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The model backend for an OpenAI-compatible Chat Completions endpoint
//! ([`ChatCompletions`]).
//!
//! Written from the providers' public API reference for the Chat
//! Completions endpoint and from HTTP/1.0 as RFC 1945 describes it; the
//! request body and the answer envelope are in [`crate::chat`].
//!
//! One [`Model::complete`] sends one request to the one configured
//! endpoint (`[ai] endpoint` plus `/chat/completions`, checked by
//! `pezate_config::ai::check`) over the shared HTTPS client
//! ([`crate::https`]: the name resolved once and every address checked,
//! the system CA store, TLS 1.2 at least, port 443, no proxy, no
//! redirect):
//!
//! - the request is `POST <path> HTTP/1.0` with `Host`, `Authorization:
//!   Bearer <key>`, `Content-Type`, `Accept`, `Content-Length`,
//!   `User-Agent` and `Connection: close`. No `Accept-Encoding` is sent,
//!   and an answer with any `Content-Encoding` is refused
//!   ([`AI_CONTENT_ENCODING`]). HTTP/1.0 asks the server for a body ended
//!   by its length or by the close, not chunked; a chunked answer is
//!   refused ([`AI_CHUNKED_REFUSED`]);
//! - every value put in the head is checked once more to be printable
//!   ASCII without spaces, so no value can add a line
//!   ([`AI_REQUEST_BAD_HEADER`]);
//! - the answer is capped by the transport: at most [`MAX_HEAD`] bytes of
//!   head and [`crate::chat::MAX_ANSWER_BODY`] bytes of body. The status
//!   is looked at first: the body of any status but 200 is never parsed,
//!   whatever its `Content-Encoding`;
//! - time: the connect stage (lookup, TCP, TLS) has [`CONNECT_TIMEOUT`];
//!   sending the request and reading the answer have `[ai] timeout_sec`;
//!   the whole run has [`RUN_DEADLINE`], and a call is not started when
//!   one full exchange no longer fits before it ([`AI_RUN_DEADLINE`]);
//! - retries: only a failure before any request byte was written
//!   ([`crate::https::Failure::may_retry`]) whose cause may pass (a
//!   failed lookup, a failed connect, the connect deadline), at most
//!   `[ai] retries` times, after [`RETRY_WAITS`]. An address that is
//!   refused, a TLS failure, anything after the request started to go
//!   out, and every HTTP status (also 429 and 5xx) end the call: the
//!   provider may already have done, and charged, the work;
//! - every exchange that is started counts toward the call limits of
//!   [`crate::ai_budget`], retries included. They are kept in
//!   [`crate::ai_budget::CALLS_FILE`] by the system's clock; a run that
//!   would ask the endpoint and was given another time or another file is
//!   refused before anything is read or sent
//!   ([`AI_NOW_OVERRIDE_REFUSED`], [`AI_CALLS_OVERRIDE_REFUSED`]);
//! - tokens: an answer without `usage`, and an exchange that failed or
//!   was refused after the request started to go out, count as the worst
//!   case ([`worst_case`]) in the run's totals, which are summed without
//!   overflow.
//!
//! The key ([`ApiKey`]) goes into the request bytes only, built in one
//! buffer of exactly the right size that is overwritten with zeros as
//! soon as the exchange is over ([`Wiped`]: best effort). It is never formatted into a
//! string, never logged, and never part of an error: every failure is a
//! fixed code ([`ModelError`]), with the HTTP status and the try count
//! kept apart as integers ([`CallInfo`]). The answer of a status other
//! than 200 is not parsed, so no provider text reaches the log or the
//! screen.

use std::ffi::OsString;
use std::fmt;
#[cfg(test)]
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pezate_config::ai::Endpoint;
use pezate_config::webhook::Host;
use pezate_model::{Model, ModelError, Request, Response};

use crate::ai_budget::{self, DayBudget, Refusal};
use crate::ai_key::ApiKey;
use crate::chat::{self, SystemPrompt};
use crate::https::{self, Caps, Client, Deadlines, Failure, Origin, Stage};

// The request head, the limits of one exchange and the transport's codes.
use pezate_ai_client::transport::read_resolv_conf;
pub use pezate_ai_client::transport::{
    names_resolved_stub, request_bytes, resolve_failure_code, status_code, Wiped,
    AI_ADDRESS_REFUSED, AI_BAD_RESPONSE, AI_BODY_TOO_LARGE, AI_CHUNKED_REFUSED, AI_CONNECT_FAILED,
    AI_CONNECT_TIMEOUT, AI_CONTENT_ENCODING, AI_HEAD_TOO_LARGE, AI_HTTP_STATUS, AI_RATE_LIMITED,
    AI_REDIRECT_REFUSED, AI_REQUEST_BAD_HEADER, AI_RESOLVER_NOT_STUB, AI_RESOLVE_FAILED,
    AI_SEND_FAILED, AI_SERVER_ERROR, AI_TIMEOUT, AI_TIMEOUT_AFTER_SEND, AI_TLS_FAILED,
    AI_TLS_SETUP, AI_UNAUTHORIZED, CONNECT_TIMEOUT, MAX_HEAD, RESOLVED_STUB, RESOLV_CONF,
    RETRY_WAITS,
};

/// The name of this backend in the audit log and the status file.
pub const BACKEND_NAME: &str = "chat_completions";

/// The whole run's limit for model calls, measured from the start of the
/// run. Inside the unit's start timeout of 17 minutes
/// (`TimeoutStartSec=17min`), which leaves room for the submit after the
/// last call (up to 120 seconds) and a margin.
pub const RUN_DEADLINE: Duration = Duration::from_secs(13 * 60);

/// No `[ai] endpoint` is set.
pub const AI_ENDPOINT_MISSING: &str = "ai_endpoint_missing";
/// The planner's own environment holds a variable that changes whom
/// OpenSSL trusts or what it loads
/// ([`pezate_plan_model::planner_unit::is_tls_env_name`]), so the
/// endpoint is not used. Checked before OpenSSL is first used.
pub const AI_TLS_ENV_SET: &str = "ai_tls_env_set";
/// One more exchange would not end before [`RUN_DEADLINE`].
pub const AI_RUN_DEADLINE: &str = "ai_run_deadline";
/// The system's clock is before 1970 or out of range: the calls cannot
/// be counted, so none is made.
pub const AI_CLOCK_BAD: &str = "ai_clock_bad";
/// The run was given a time (`--now` or `PEZATE_PLAN_NOW`) and would ask
/// the endpoint: refused, since the limits on calls are kept by the
/// system's clock and a given time is for tests with recorded answers.
pub const AI_NOW_OVERRIDE_REFUSED: &str = "ai_now_override_refused";
/// The run was given a file of calls (`--ai-calls` or
/// `PEZATE_PLAN_AI_CALLS`) and would ask the endpoint: refused, since
/// another file would start the count again. The file is always
/// [`crate::ai_budget::CALLS_FILE`].
pub const AI_CALLS_OVERRIDE_REFUSED: &str = "ai_calls_override_refused";

/// The code of a failed exchange.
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

/// Whether a failed exchange is sent again: only when no request byte
/// was written ([`Failure::may_retry`]) and the cause may pass.
pub fn may_retry(f: Failure) -> bool {
    f.may_retry()
        && matches!(
            f.error,
            https::Error::Resolve | https::Error::Connect | https::Error::ConnectTimeout
        )
}

/// What the last [`Model::complete`] did, as integers and fixed codes
/// only: for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallInfo {
    /// HTTP exchanges started in that call (retries included).
    pub tries: u32,
    /// The HTTP status of the last exchange, when there was one.
    pub http_status: Option<u16>,
    /// Bytes of the answer body read (0 unless the status was 200).
    pub body_bytes: u64,
    /// The `finish_reason` of an accepted envelope (always `stop`).
    pub finish_reason: Option<&'static str>,
    /// Whether the answer had no complete `usage`, so the token counts
    /// are the worst case ([`worst_case`]).
    pub usage_missing: bool,
    /// Input tokens of every call of this run so far (saturating).
    pub run_input_tokens: u64,
    /// Output tokens of every call of this run so far (saturating).
    pub run_output_tokens: u64,
}

/// An event of the backend, for the audit log. Integers and fixed codes
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendEvent {
    /// A failed exchange is sent again after `wait_sec`.
    TransportRetry {
        /// The `complete` call (1 for the first request).
        attempt: u32,
        /// The exchange that failed, within that call.
        try_no: u32,
        /// Why it failed.
        code: &'static str,
        /// Seconds waited before the next exchange.
        wait_sec: u64,
    },
    /// A call limit was reached; no exchange was started.
    BudgetExceeded {
        /// `run` or `day`.
        scope: &'static str,
        /// Calls counted.
        used: u64,
        /// The limit.
        limit: u64,
        /// When the window has room again (seconds since 1970), for `day`.
        window_reopens_at: Option<i64>,
    },
}

/// The token counts to charge for an answer: the reported ones, or, when
/// `usage` was missing, at least the worst case: one token per byte of
/// the request body for the input and [`chat::MAX_TOKENS`] for the
/// output.
pub fn worst_case(answer: &chat::ChatAnswer, request_body_bytes: usize) -> (u64, u64) {
    if !answer.usage_missing {
        return (answer.input_tokens, answer.output_tokens);
    }
    let estimate = u64::try_from(request_body_bytes).unwrap_or(u64::MAX);
    (
        answer.input_tokens.max(estimate),
        answer.output_tokens.max(u64::from(chat::MAX_TOKENS)),
    )
}

/// The limits of time, which the tests make short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    connect: Duration,
    round_trip: Duration,
    run_deadline: Instant,
    waits: [Duration; 3],
}

/// The Chat Completions backend. Its `Debug` never shows the key.
pub struct ChatCompletions {
    client: Client,
    origin: Origin,
    host: String,
    path: String,
    key: ApiKey,
    retries: u32,
    limits: Limits,
    budget: DayBudget,
    /// The clock the file of calls is kept by.
    clock: Clock,
    calls_this_run: u32,
    attempt: u32,
    run_input_tokens: u64,
    run_output_tokens: u64,
    last: Option<CallInfo>,
    events: Vec<BackendEvent>,
}

impl fmt::Debug for ChatCompletions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatCompletions")
            .field("host", &self.host)
            .field("path", &self.path)
            .field("key", &self.key)
            .field("retries", &self.retries)
            .finish_non_exhaustive()
    }
}

impl ChatCompletions {
    fn with_limits(
        client: Client,
        endpoint: &Endpoint,
        key: ApiKey,
        retries: u32,
        limits: Limits,
        clock: Clock,
        budget: DayBudget,
    ) -> Self {
        ChatCompletions {
            client,
            origin: Origin::public(Host::Name(endpoint.host.clone())),
            host: endpoint.host.clone(),
            path: endpoint.request_path(),
            key,
            retries,
            limits,
            budget,
            clock,
            calls_this_run: 0,
            attempt: 0,
            run_input_tokens: 0,
            run_output_tokens: 0,
            last: None,
            events: Vec::new(),
        }
    }

    /// What the last [`Model::complete`] did.
    pub fn last_call(&self) -> Option<CallInfo> {
        self.last
    }

    /// The events since the last call of this function.
    pub fn take_events(&mut self) -> Vec<BackendEvent> {
        std::mem::take(&mut self.events)
    }

    /// The host of the endpoint.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The connect stage's limit, in seconds.
    pub fn connect_timeout_sec(&self) -> u64 {
        self.limits.connect.as_secs()
    }

    fn fail(&mut self, code: &'static str, tries: u32, http_status: Option<u16>) -> ModelError {
        self.last = Some(CallInfo {
            tries,
            http_status,
            body_bytes: 0,
            finish_reason: None,
            usage_missing: false,
            run_input_tokens: self.run_input_tokens,
            run_output_tokens: self.run_output_tokens,
        });
        ModelError { code }
    }

    /// Add the worst case of one exchange whose answer was not read (it
    /// failed after the request started to go out, or was refused) to
    /// the run's totals: the provider may have charged for it.
    fn charge_unread(&mut self, request_body_bytes: usize) {
        let none = chat::ChatAnswer {
            text: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            usage_missing: true,
        };
        let (i, o) = worst_case(&none, request_body_bytes);
        self.run_input_tokens = self.run_input_tokens.saturating_add(i);
        self.run_output_tokens = self.run_output_tokens.saturating_add(o);
    }

    /// The file of calls and the clock it is kept by, for the tests.
    #[cfg(test)]
    pub(crate) fn budget_and_clock(&self) -> (&DayBudget, Clock) {
        (&self.budget, self.clock)
    }

    /// Count one exchange against both limits, or say why not.
    fn take_call(&mut self) -> Result<(), &'static str> {
        if self.calls_this_run >= ai_budget::RUN_LIMIT {
            self.events.push(BackendEvent::BudgetExceeded {
                scope: "run",
                used: u64::from(self.calls_this_run),
                limit: u64::from(ai_budget::RUN_LIMIT),
                window_reopens_at: None,
            });
            return Err(ai_budget::AI_BUDGET_RUN);
        }
        let Some(now) = self.clock.now() else {
            return Err(AI_CLOCK_BAD);
        };
        match self.budget.take(now) {
            Ok(()) => {
                self.calls_this_run += 1;
                Ok(())
            }
            Err(
                r @ Refusal::Day {
                    used,
                    limit,
                    reopens_at,
                },
            ) => {
                self.events.push(BackendEvent::BudgetExceeded {
                    scope: "day",
                    used: u64::try_from(used).unwrap_or(u64::MAX),
                    limit: u64::try_from(limit).unwrap_or(u64::MAX),
                    window_reopens_at: Some(reopens_at),
                });
                Err(r.code())
            }
            Err(r) => Err(r.code()),
        }
    }
}

/// Where the Chat Completions backend takes its key and its TLS client
/// from. Outside this crate's tests there is one way to make it,
/// [`ChatSource::system`]: the system's CA store, the endpoint's own
/// addresses (checked), and the key in the credentials directory.
pub struct ChatSource {
    credentials_dir: Option<OsString>,
    /// The process environment named a TLS variable (only the names were
    /// looked at, never a value).
    tls_env_set: bool,
    #[cfg(test)]
    test: Option<TestWiring>,
}

impl fmt::Debug for ChatSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatSource").finish_non_exhaustive()
    }
}

/// The clock of the file of calls: the system's real time. Tests may fix
/// it; nothing outside them can, so a time given to the run (`--now`)
/// never reaches the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Clock {
    /// `SystemTime::now()`.
    Wall,
    /// Tests only: a fixed time, seconds since 1970.
    #[cfg(test)]
    Fixed(i64),
}

impl Clock {
    /// Seconds since 1970, or `None` for a clock before 1970 or out of
    /// range.
    fn now(self) -> Option<i64> {
        match self {
            Clock::Wall => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok()),
            #[cfg(test)]
            Clock::Fixed(t) => Some(t),
        }
    }
}

/// Tests only: the test CA and the test server's addresses (or `None`
/// for the system's client), the file of calls and its clock, and short
/// limits.
#[cfg(test)]
pub(crate) struct TestWiring {
    pub(crate) tls: Option<(openssl::x509::X509, Vec<std::net::SocketAddr>)>,
    pub(crate) calls: PathBuf,
    pub(crate) clock: i64,
    pub(crate) connect: Duration,
    pub(crate) round_trip: Duration,
    pub(crate) run_total: Duration,
    pub(crate) waits: [Duration; 3],
}

/// Whether one of `names` (the process environment's variable names)
/// is a TLS variable ([`pezate_plan_model::planner_unit::is_tls_env_name`]).
/// The names alone are taken, so no value is ever kept or printed.
pub fn names_tls_variable<I>(names: I) -> bool
where
    I: IntoIterator,
    I::Item: AsRef<std::ffi::OsStr>,
{
    use std::os::unix::ffi::OsStrExt;
    names
        .into_iter()
        .any(|n| pezate_plan_model::planner_unit::is_tls_env_name(n.as_ref().as_bytes()))
}

impl ChatSource {
    /// The key from `credentials_dir` (the value of
    /// [`crate::ai_key::CREDENTIALS_ENV`], read by the caller) and a
    /// client with the system's CA store. `env_names` are the names of
    /// the process environment (the caller drops the values): when one is
    /// a TLS variable, [`ChatSource::build`] refuses with
    /// [`AI_TLS_ENV_SET`] before anything else. OpenSSL reads these
    /// variables itself, from `EnvironmentFile=`, `PassEnvironment=` or a
    /// wrapper as well as from `Environment=`, so the process's own
    /// environment is what is checked.
    pub fn system<I>(credentials_dir: Option<OsString>, env_names: I) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<std::ffi::OsStr>,
    {
        ChatSource {
            credentials_dir,
            tls_env_set: names_tls_variable(env_names),
            #[cfg(test)]
            test: None,
        }
    }

    /// Tests only: a client that trusts the test CA and connects to the
    /// test server, with short limits.
    #[cfg(test)]
    pub(crate) fn for_test(credentials_dir: Option<OsString>, wiring: TestWiring) -> Self {
        ChatSource {
            credentials_dir,
            tls_env_set: false,
            test: Some(wiring),
        }
    }

    /// Tests only: as if the process environment had `names`.
    #[cfg(test)]
    pub(crate) fn with_env_names<I>(mut self, names: I) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<std::ffi::OsStr>,
    {
        self.tls_env_set = names_tls_variable(names);
        self
    }

    /// [`AI_TLS_ENV_SET`] when the environment named a TLS variable. The
    /// first check of a run with this backend, before the key is read and
    /// before OpenSSL is first used (the client is made last).
    pub(crate) fn check_env(&self) -> Result<(), &'static str> {
        if self.tls_env_set {
            Err(AI_TLS_ENV_SET)
        } else {
            Ok(())
        }
    }

    /// Tests only: the record of the last request beside the test
    /// wiring's file of calls, if there is a wiring.
    #[cfg(test)]
    pub(crate) fn test_last_request(&self) -> Option<PathBuf> {
        self.test
            .as_ref()
            .map(|w| w.calls.with_file_name("ai-last-request.json"))
    }

    /// Tests only: the fixed clock of the test wiring, if any.
    #[cfg(test)]
    pub(crate) fn test_clock(&self) -> Option<i64> {
        self.test.as_ref().map(|w| w.clock)
    }

    /// Make the backend for `[ai]` (`endpoint` as
    /// `pezate_config::ai::check` returned it): [`AI_TLS_ENV_SET`],
    /// [`AI_ENDPOINT_MISSING`],
    /// [`chat::AI_MODEL_MISSING`], the key's code
    /// ([`crate::ai_key::KeyError`]) or [`AI_TLS_SETUP`], checked in that
    /// order. The run started at `started`. The calls are counted in
    /// [`ai_budget::CALLS_FILE`], which must be owned by `uid`, by the
    /// system's clock: neither can be set from the run's arguments.
    pub(crate) fn build(
        self,
        ai: &pezate_config::Ai,
        endpoint: Option<&Endpoint>,
        started: Instant,
        uid: u32,
    ) -> Result<ChatCompletions, &'static str> {
        self.check_env()?;
        let endpoint = endpoint.ok_or(AI_ENDPOINT_MISSING)?;
        if ai.model.is_empty() {
            return Err(chat::AI_MODEL_MISSING);
        }
        let key = crate::ai_key::read(self.credentials_dir.as_deref()).map_err(|e| e.code)?;
        let limits = Limits {
            connect: CONNECT_TIMEOUT,
            round_trip: Duration::from_secs(u64::from(ai.timeout_sec)),
            run_deadline: started + RUN_DEADLINE,
            waits: RETRY_WAITS,
        };
        #[cfg(test)]
        if let Some(w) = self.test {
            let client = match w.tls {
                Some((ca, addrs)) => Client::for_test(&ca, addrs),
                None => Client::new(),
            }
            .map_err(|_| AI_TLS_SETUP)?;
            let limits = Limits {
                connect: w.connect,
                round_trip: w.round_trip,
                run_deadline: started + w.run_total,
                waits: w.waits,
            };
            return Ok(ChatCompletions::with_limits(
                client,
                endpoint,
                key,
                ai.retries,
                limits,
                Clock::Fixed(w.clock),
                DayBudget::new(w.calls, uid),
            ));
        }
        let client = Client::new().map_err(|_| AI_TLS_SETUP)?;
        Ok(ChatCompletions::with_limits(
            client,
            endpoint,
            key,
            ai.retries,
            limits,
            Clock::Wall,
            DayBudget::new(ai_budget::CALLS_FILE, uid),
        ))
    }
}

/// The exact body [`ChatCompletions`] sends for `req`: the one function
/// both the backend and the audit log's `model_request` use, so that the
/// log records what goes on the wire ([`crate::chat::request_body`], with
/// the fixed system prompt `req.system` is the text of).
pub fn request_body_for(req: &Request) -> Result<Vec<u8>, ModelError> {
    // A text that is none of the fixed ones is refused by request_body
    // (ai_request_system_mismatch).
    let system = SystemPrompt::of_text(&req.system).unwrap_or(SystemPrompt::fixed(false));
    chat::request_body(system, req)
}

impl Model for ChatCompletions {
    fn complete(&mut self, req: &Request) -> Result<Response, ModelError> {
        self.attempt = self.attempt.saturating_add(1);
        self.last = None;
        let body = match request_body_for(req) {
            Ok(b) => Wiped::new(b),
            Err(e) => return Err(self.fail(e.code, 0, None)),
        };
        let mut tries: u32 = 0;
        loop {
            let start = Instant::now();
            let one = self.limits.connect + self.limits.round_trip;
            if self.limits.run_deadline.saturating_duration_since(start) < one {
                return Err(self.fail(AI_RUN_DEADLINE, tries, None));
            }
            if let Err(code) = self.take_call() {
                return Err(self.fail(code, tries, None));
            }
            tries += 1;
            let wire = match request_bytes(&self.host, &self.path, self.key.bytes(), body.bytes()) {
                Ok(w) => w,
                Err(e) => return Err(self.fail(e.code, tries, None)),
            };
            let connect_by = start + self.limits.connect;
            let by = Deadlines {
                connect_by,
                send_by: connect_by + self.limits.round_trip,
                answer_by: connect_by + self.limits.round_trip,
            };
            let caps = Caps {
                max_head: MAX_HEAD,
                max_body: chat::MAX_ANSWER_BODY as u64,
            };
            let mut sink: Vec<u8> = Vec::new();
            let result = self
                .client
                .fetch_split(&self.origin, wire.bytes(), by, caps, &mut sink);
            drop(wire);
            let fetched = match result {
                Ok(f) => f,
                Err(f) => {
                    let code = transport_code(f);
                    if may_retry(f) && tries <= self.retries {
                        let idx = usize::try_from(tries - 1).unwrap_or(usize::MAX);
                        let wait = self.limits.waits[idx.min(self.limits.waits.len() - 1)];
                        self.events.push(BackendEvent::TransportRetry {
                            attempt: self.attempt,
                            try_no: tries,
                            code,
                            wait_sec: wait.as_secs(),
                        });
                        std::thread::sleep(
                            wait.min(
                                self.limits
                                    .run_deadline
                                    .saturating_duration_since(Instant::now()),
                            ),
                        );
                        continue;
                    }
                    if f.stage != Stage::Connect {
                        // Some or all of the request went out.
                        self.charge_unread(body.bytes().len());
                    }
                    // A lookup that failed for good: tell a host without
                    // the local stub apart, since the unit blocks every
                    // other name server.
                    let code = if code == AI_RESOLVE_FAILED {
                        resolve_failure_code(read_resolv_conf().as_deref())
                    } else {
                        code
                    };
                    return Err(self.fail(code, tries, None));
                }
            };
            let status = fetched.head.status;
            // The status first: a refusal is its status's code whatever
            // its body is in.
            if status != 200 {
                self.charge_unread(body.bytes().len());
                return Err(self.fail(status_code(status), tries, Some(status)));
            }
            if !fetched.head.values("content-encoding").is_empty() {
                self.charge_unread(body.bytes().len());
                return Err(self.fail(AI_CONTENT_ENCODING, tries, Some(status)));
            }
            let answer = match chat::read_answer(&sink) {
                Ok(a) => a,
                Err(e) => {
                    self.charge_unread(body.bytes().len());
                    return Err(self.fail(e.code, tries, Some(status)));
                }
            };
            let (input_tokens, output_tokens) = worst_case(&answer, body.bytes().len());
            self.run_input_tokens = self.run_input_tokens.saturating_add(input_tokens);
            self.run_output_tokens = self.run_output_tokens.saturating_add(output_tokens);
            self.last = Some(CallInfo {
                tries,
                http_status: Some(status),
                body_bytes: fetched.body_bytes,
                finish_reason: Some("stop"),
                usage_missing: answer.usage_missing,
                run_input_tokens: self.run_input_tokens,
                run_output_tokens: self.run_output_tokens,
            });
            return Ok(Response {
                text: answer.text,
                input_tokens,
                output_tokens,
            });
        }
    }
}

#[cfg(test)]
#[path = "ai_backend_tests.rs"]
mod tests;
