// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The reasons a check that ran and failed gives, as fixed codes.
//!
//! The launcher writes one line to standard error (the journal) for a
//! failed check:
//!
//! ```text
//! pezate-healthcheck: <profile>: failed: <reason>
//! pezate-healthcheck: <profile>: failed: <reason> (<detail>)
//! ```
//!
//! where `<reason>` is always one of [`FAIL_REASONS`] and `<detail>`, when
//! present, is numbers the launcher chose (an HTTP status, an exit
//! status), never text from the server or the command. Anything that
//! passes such a reason on, to a notification or the audit log, should
//! take it with [`failure_reason`], which returns the code from this list
//! (a `&'static str`), never the bytes of the line: a raw error string or
//! anything a server answered cannot reach a notification that way.

/// The TLS reasons, so that a person can tell a certificate problem from
/// an update that broke the service.
pub const TLS_FAIL_REASONS: &[&str] = &[
    "tls_handshake_failed",
    "tls_cert_expired",
    "tls_name_mismatch",
    "tls_chain_untrusted",
    "tls_pin_mismatch",
    "tls_setup_failed",
];

/// Every reason a check that ran and failed can give. The TLS ones are
/// also in [`TLS_FAIL_REASONS`].
pub const FAIL_REASONS: &[&str] = &[
    // HTTP and HTTPS.
    "not_loopback",
    "connect_failed",
    "send_failed",
    "no_answer",
    "bad_status_line",
    "unexpected_status",
    // TLS.
    "tls_handshake_failed",
    "tls_cert_expired",
    "tls_name_mismatch",
    "tls_chain_untrusted",
    "tls_pin_mismatch",
    "tls_setup_failed",
    // A command profile.
    "command_failed",
    // Any other failure (not given by this version; kept so that a code
    // outside this list is never printed).
    "check_failed",
];

/// The code that stands for a failure whose code is not in
/// [`FAIL_REASONS`].
pub const OTHER_FAILURE: &str = "check_failed";

/// What every line of the launcher starts with.
pub const LINE_PREFIX: &str = "pezate-healthcheck: ";

/// `code` itself if it is one of [`FAIL_REASONS`], else [`OTHER_FAILURE`].
/// Returns the entry of the list, so the result never borrows from the
/// input.
pub fn known_reason(code: &str) -> &'static str {
    FAIL_REASONS
        .iter()
        .copied()
        .find(|r| *r == code)
        .unwrap_or(OTHER_FAILURE)
}

/// Whether `code` is one of [`TLS_FAIL_REASONS`].
pub fn is_tls_reason(code: &str) -> bool {
    TLS_FAIL_REASONS.contains(&code)
}

/// The line the launcher writes for profile `profile` failing with
/// `reason`, which is passed through [`known_reason`], and an optional
/// `detail` the launcher chose (see the module documentation).
pub fn fail_line(profile: &str, reason: &str, detail: Option<&str>) -> String {
    let reason = known_reason(reason);
    match detail {
        Some(d) => format!("{LINE_PREFIX}{profile}: failed: {reason} ({d})"),
        None => format!("{LINE_PREFIX}{profile}: failed: {reason}"),
    }
}

/// The reason in `line`, a line the launcher wrote for profile `profile`
/// (a trailing line ending is allowed): `Some` only when the line has the
/// form of [`fail_line`] for that very profile and the reason is one of
/// [`FAIL_REASONS`]. The result is the entry of the list, never a slice of
/// `line`. Any other line (a passed check, a refused profile, another
/// profile, or text that only looks like a reason) is `None`; the caller
/// then has only the exit status, as before.
pub fn failure_reason(line: &[u8], profile: &str) -> Option<&'static str> {
    if !crate::is_profile_name(profile) {
        return None;
    }
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line.strip_prefix(LINE_PREFIX.as_bytes())?;
    let rest = rest.strip_prefix(profile.as_bytes())?;
    let rest = rest.strip_prefix(b": failed: ")?;
    let end = rest.iter().position(|b| *b == b' ').unwrap_or(rest.len());
    let (code, tail) = rest.split_at(end);
    if !tail.is_empty() && !(tail.starts_with(b" (") && tail.ends_with(b")")) {
        return None;
    }
    FAIL_REASONS.iter().copied().find(|r| r.as_bytes() == code)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn the_lists_are_codes() {
        for r in FAIL_REASONS.iter().chain(TLS_FAIL_REASONS) {
            assert!(
                !r.is_empty() && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{r}"
            );
        }
        for r in TLS_FAIL_REASONS {
            assert!(FAIL_REASONS.contains(r), "{r}");
            assert!(is_tls_reason(r));
        }
        assert!(!is_tls_reason("no_answer"));
        assert!(FAIL_REASONS.contains(&OTHER_FAILURE));
        let mut seen = std::collections::BTreeSet::new();
        for r in FAIL_REASONS {
            assert!(seen.insert(r), "twice: {r}");
        }
    }

    #[test]
    fn a_line_round_trips() {
        for r in FAIL_REASONS {
            let line = fail_line("web-tls", r, None);
            assert_eq!(failure_reason(line.as_bytes(), "web-tls"), Some(*r));
            let line = format!(
                "{}\n",
                fail_line("web-tls", r, Some("HTTP 503, expected 200"))
            );
            assert_eq!(failure_reason(line.as_bytes(), "web-tls"), Some(*r));
        }
        assert_eq!(
            fail_line("api", "tls_pin_mismatch", None),
            "pezate-healthcheck: api: failed: tls_pin_mismatch"
        );
    }

    #[test]
    fn an_unknown_code_is_never_printed() {
        for raw in [
            "error:0A000086:SSL routines::certificate verify failed",
            "Connection refused (os error 111)",
            "tls_pin_mismatch\nforged",
            "",
        ] {
            assert_eq!(
                fail_line("web", raw, None),
                "pezate-healthcheck: web: failed: check_failed"
            );
        }
    }

    #[test]
    fn other_lines_have_no_reason() {
        let p = "web";
        for line in [
            &b"pezate-healthcheck: web: passed: HTTP 200"[..],
            b"pezate-healthcheck: web: refused: profile_missing",
            b"pezate-healthcheck: api: failed: tls_pin_mismatch",
            b"pezate-healthcheck: web: failed: tls_pin_mismatchx",
            b"pezate-healthcheck: web: failed: Connection refused",
            b"pezate-healthcheck: web: failed: no_answer trailing",
            b"pezate-healthcheck: web: failed: no_answer (x",
            b"pezate-healthcheck: web: failed: ",
            b"xpezate-healthcheck: web: failed: no_answer",
            b"pezate-healthcheck: web: failed: tls_cert_expired\n\n",
            b"pezate-healthcheck: web: failed: \xff",
        ] {
            assert_eq!(
                failure_reason(line, p),
                None,
                "{:?}",
                String::from_utf8_lossy(line)
            );
        }
        // A profile name that is not one never matches.
        assert_eq!(
            failure_reason(b"pezate-healthcheck: : failed: no_answer", ""),
            None
        );
        assert_eq!(
            failure_reason(b"pezate-healthcheck: web: failed: no_answer\r\n", p),
            Some("no_answer")
        );
    }
}
