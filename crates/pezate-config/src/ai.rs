// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The analyzer's strict rules for the `[ai]` table.
//!
//! [`crate::parse`] reads `[ai]` leniently: it checks types and shapes
//! only, so that a component that never reads the table (the executor, the
//! root rollback helper, the notifier) is not stopped by an old or odd
//! value there. A rollback must not fail because of an AI setting. The one
//! exception is an `endpoint` with a query or a fragment
//! ([`ENDPOINT_QUERY`]): [`crate::parse`] refuses it in every component,
//! the executor included, because it could carry a secret.
//!
//! [`check`] holds the rules of this version for the one AI endpoint the
//! analyzer talks to: an OpenAI-compatible Chat Completions base URL over
//! HTTPS on port 443, named by a DNS name. Only the components that use or
//! report on the AI settings call it (the analyzer, `pezate status`,
//! `pezate-config-apply`). Like the rest of this crate it does no I/O; the
//! resolved addresses are checked later, when the analyzer connects
//! ([`crate::webhook::check_address`]).

use crate::{Ai, AiProvider, Error, Language};

/// Code of an `ai.provider` line other than `provider = "openai"`. This
/// version speaks one protocol, the OpenAI-compatible Chat Completions
/// API, named `openai`; every other value is refused.
pub const PROVIDER_NOT_SUPPORTED: &str = "ai_provider_not_supported";
/// Code of an `ai.ca_file` line: a private CA is not supported in this
/// version, and a setting that has no effect is refused rather than kept.
pub const CA_FILE_NOT_SUPPORTED: &str = "ai_ca_file_not_supported";
/// Code of an endpoint that does not start with `https://` (lower case),
/// whatever its host: plain HTTP is refused even to loopback.
pub const ENDPOINT_NOT_HTTPS: &str = "ai_endpoint_not_https";
/// Code of an endpoint with user information (`@` before the path).
pub const ENDPOINT_USERINFO: &str = "ai_endpoint_userinfo";
/// Code of an endpoint with a port other than 443, or an empty port.
pub const ENDPOINT_PORT: &str = "ai_endpoint_port";
/// Code of an endpoint with a query (`?`) or a fragment (`#`). The path
/// is recorded in the audit log, so it must not carry a secret.
pub const ENDPOINT_QUERY: &str = "ai_endpoint_query";
/// Code of an endpoint whose host is an IP literal (or a number spelt as
/// a host, such as `127.1`). Only DNS names are accepted in this version.
pub const ENDPOINT_IP_LITERAL: &str = "ai_endpoint_ip_literal";
/// Code of an endpoint that already ends with `/chat/completions`: the
/// setting is the base URL, and the analyzer adds that path itself.
pub const ENDPOINT_FULL_PATH: &str = "ai_endpoint_full_path";
/// Code of any other malformed endpoint.
pub const BAD_ENDPOINT: &str = "bad_endpoint";
/// Code of a `timeout_sec` outside
/// [`TIMEOUT_MIN_SECS`]..=[`TIMEOUT_MAX_SECS`].
pub const BAD_TIMEOUT: &str = "bad_timeout";
/// Code of a `retries` above [`RETRIES_MAX`].
pub const BAD_RETRIES: &str = "bad_retries";
/// Code of an `ai.model` that is not empty and breaks [`model_name_ok`].
/// The analyzer refuses such a name before anything is sent, so it is
/// refused here, where `pezate status` can tell it, instead of later.
pub const MODEL_BAD: &str = "ai_model_bad";

/// Code of an `ai.language` line that is not one of the closed list of
/// [`Language::tag`] values, byte for byte (no other case, no spaces).
pub const LANGUAGE_NOT_SUPPORTED: &str = "ai_language_not_supported";
/// Code of `language = "other"` without an `ai.language_name` line.
pub const LANGUAGE_NAME_MISSING: &str = "ai_language_name_missing";
/// Code of an `ai.language_name` that breaks [`language_name_ok`].
pub const LANGUAGE_NAME_BAD: &str = "ai_language_name_bad";
/// Code of an `ai.language_name` line without `language = "other"`: a
/// setting that has no effect is refused rather than kept.
pub const LANGUAGE_NAME_UNUSED: &str = "ai_language_name_unused";

/// Longest `ai.language_name`, in characters.
pub const LANGUAGE_NAME_MAX_CHARS: usize = 32;

/// The rule for `ai.language_name`: 1 to [`LANGUAGE_NAME_MAX_CHARS`]
/// characters, each a letter (Unicode alphabetic), a space or `-`, and no
/// space at either end. Controls, invisible characters, characters that
/// change the direction of text, digits and punctuation are refused.
pub fn language_name_ok(name: &str) -> bool {
    let count = name.chars().count();
    (1..=LANGUAGE_NAME_MAX_CHARS).contains(&count)
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && name
            .chars()
            .all(|c| c == ' ' || c == '-' || c.is_alphabetic())
}

/// The language of `ai`: the value of the closed list that
/// `ai.language` names ([`Language::En`] when the file has no line).
/// Refused with [`LANGUAGE_NOT_SUPPORTED`] for any other value; the
/// rules of `ai.language_name` are checked by [`check`].
pub fn language(ai: &Ai) -> Result<Language, Error> {
    Language::from_tag(&ai.language).ok_or(Error::at(LANGUAGE_NOT_SUPPORTED, "ai.language"))
}

/// Longest model name, in bytes. The shared parse ([`crate::parse`])
/// uses the same limit, so a name it accepts is never refused later for
/// its length.
pub const MODEL_MAX_BYTES: usize = 128;

/// The analyzer's rule for a model name: 1 to [`MODEL_MAX_BYTES`] bytes
/// of ASCII letters, digits and `._-:/`. Such a name needs no escaping in
/// JSON and cannot carry spaces or line breaks.
pub fn model_name_ok(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MODEL_MAX_BYTES
        && model
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b':' | b'/'))
}

/// Shortest `ai.timeout_sec` the analyzer accepts.
pub const TIMEOUT_MIN_SECS: u32 = 10;
/// Longest `ai.timeout_sec` the analyzer accepts.
pub const TIMEOUT_MAX_SECS: u32 = 300;
/// Most `ai.retries` the analyzer accepts.
pub const RETRIES_MAX: u32 = 3;

/// The path the analyzer adds to the base path of the endpoint.
pub const CHAT_COMPLETIONS_PATH: &str = "/chat/completions";

/// Longest endpoint, in bytes.
const MAX_ENDPOINT: usize = 2048;

/// A checked endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The DNS name, in ASCII lower case. Never an IP literal.
    pub host: String,
    /// The base path: empty, or starting with `/` and without a trailing
    /// `/`. Never ends with [`CHAT_COMPLETIONS_PATH`].
    pub base_path: String,
}

impl Endpoint {
    /// The request target: the base path and [`CHAT_COMPLETIONS_PATH`].
    pub fn request_path(&self) -> String {
        format!("{}{CHAT_COMPLETIONS_PATH}", self.base_path)
    }
}

/// Check `[ai]` by the analyzer's rules of this version. Returns the
/// checked endpoint, or `None` when none is set (the analyzer then makes
/// no plan with a real model).
///
/// The checks run in this order and the first failure is returned, with
/// the field it is about:
///
/// 1. `ai.provider` present with a value other than `openai`:
///    [`PROVIDER_NOT_SUPPORTED`] (no line is valid, and means the same
///    protocol);
/// 2. `ai.endpoint`, by [`parse_endpoint`];
/// 3. `ai.ca_file` present, any value: [`CA_FILE_NOT_SUPPORTED`];
/// 4. `ai.timeout_sec` outside the range: [`BAD_TIMEOUT`];
/// 5. `ai.retries` above the range: [`BAD_RETRIES`];
/// 6. `ai.model` not empty and not [`model_name_ok`]: [`MODEL_BAD`];
/// 7. `ai.language` not in the closed list: [`LANGUAGE_NOT_SUPPORTED`];
/// 8. `ai.language_name`: missing with `other`
///    ([`LANGUAGE_NAME_MISSING`]), present without `other`
///    ([`LANGUAGE_NAME_UNUSED`]), or not [`language_name_ok`]
///    ([`LANGUAGE_NAME_BAD`]).
///
/// An empty `ai.model` passes here: it is the analyzer's own error
/// (`ai_model_missing`) when it would call the model.
pub fn check(ai: &Ai) -> Result<Option<Endpoint>, Error> {
    if ai.provider.is_some_and(|p| p != AiProvider::OpenAi) {
        return Err(Error::at(PROVIDER_NOT_SUPPORTED, "ai.provider"));
    }
    let endpoint = match &ai.endpoint {
        Some(e) => Some(parse_endpoint(e).map_err(|code| Error::at(code, "ai.endpoint"))?),
        None => None,
    };
    if ai.ca_file.is_some() {
        return Err(Error::at(CA_FILE_NOT_SUPPORTED, "ai.ca_file"));
    }
    if !(TIMEOUT_MIN_SECS..=TIMEOUT_MAX_SECS).contains(&ai.timeout_sec) {
        return Err(Error::at(BAD_TIMEOUT, "ai.timeout_sec"));
    }
    if ai.retries > RETRIES_MAX {
        return Err(Error::at(BAD_RETRIES, "ai.retries"));
    }
    if !ai.model.is_empty() && !model_name_ok(&ai.model) {
        return Err(Error::at(MODEL_BAD, "ai.model"));
    }
    let lang = language(ai)?;
    match (lang, &ai.language_name) {
        (Language::Other, None) => {
            return Err(Error::at(LANGUAGE_NAME_MISSING, "ai.language_name"));
        }
        (Language::Other, Some(n)) if !language_name_ok(n) => {
            return Err(Error::at(LANGUAGE_NAME_BAD, "ai.language_name"));
        }
        (Language::Other, Some(_)) | (_, None) => {}
        (_, Some(_)) => return Err(Error::at(LANGUAGE_NAME_UNUSED, "ai.language_name")),
    }
    Ok(endpoint)
}

/// A byte allowed in the endpoint's path: an ASCII letter or digit,
/// `-`, `.`, `_`, `~` (the unreserved characters of RFC 3986, section
/// 2.3) and `/`. No percent-encoding, so no encoded dot, slash or NUL
/// can reach the provider's path normalisation.
fn is_path_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~' | b'/')
}

/// Parse an endpoint by the analyzer's rules. `Err` holds one of the
/// `ENDPOINT_*` codes or [`BAD_ENDPOINT`]:
///
/// - printable ASCII without spaces, 1 to 2048 bytes ([`BAD_ENDPOINT`]);
/// - starts with `https://` in lower case ([`ENDPOINT_NOT_HTTPS`]);
/// - no `?` and no `#` anywhere ([`ENDPOINT_QUERY`]);
/// - no `@` before the path ([`ENDPOINT_USERINFO`]);
/// - no port, or port `443` ([`ENDPOINT_PORT`]);
/// - the host is a DNS name; an IP literal in brackets, a dotted IPv4
///   address or a name whose last label is a number is
///   [`ENDPOINT_IP_LITERAL`], any other bad host [`BAD_ENDPOINT`];
/// - the path holds only ASCII letters, digits, `-`, `.`, `_`, `~` and
///   `/` ([`BAD_ENDPOINT`]);
/// - one trailing `/` is dropped; after that no path segment is empty,
///   `.` or `..` ([`BAD_ENDPOINT`]);
/// - the path does not end with [`CHAT_COMPLETIONS_PATH`], in any case
///   ([`ENDPOINT_FULL_PATH`]).
pub fn parse_endpoint(s: &str) -> Result<Endpoint, &'static str> {
    if s.is_empty() || s.len() > MAX_ENDPOINT || !s.bytes().all(|c| (0x21..=0x7e).contains(&c)) {
        return Err(BAD_ENDPOINT);
    }
    let rest = s.strip_prefix("https://").ok_or(ENDPOINT_NOT_HTTPS)?;
    if rest.contains(['?', '#']) {
        return Err(ENDPOINT_QUERY);
    }
    let end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.contains('@') {
        return Err(ENDPOINT_USERINFO);
    }
    if authority.starts_with('[') {
        return Err(ENDPOINT_IP_LITERAL);
    }
    let host_text = match authority.split_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return Err(ENDPOINT_PORT);
            }
            h
        }
        None => authority,
    };
    // A name that resolves to a refused address (`localhost`, a dotless
    // name, any name pointing inside) passes here by design: this check
    // does no I/O. The analyzer checks every resolved address with
    // `webhook::check_address(ip, false)` before it connects and refuses
    // the whole name if one address is refused; the analyzer's tests
    // cover that path.
    let host = match crate::webhook::host_name_or_v4(host_text) {
        Ok(crate::webhook::Host::Name(n)) => n,
        Ok(_) | Err(crate::webhook::URL_IP_LITERAL) => return Err(ENDPOINT_IP_LITERAL),
        Err(_) => return Err(BAD_ENDPOINT),
    };
    if !path.bytes().all(is_path_byte) {
        return Err(BAD_ENDPOINT);
    }
    let base_path = path.strip_suffix('/').unwrap_or(path);
    if !base_path.is_empty()
        && base_path
            .split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(BAD_ENDPOINT);
    }
    let lower = base_path.to_ascii_lowercase();
    if lower.ends_with(CHAT_COMPLETIONS_PATH) {
        return Err(ENDPOINT_FULL_PATH);
    }
    Ok(Endpoint {
        host,
        base_path: base_path.to_string(),
    })
}
