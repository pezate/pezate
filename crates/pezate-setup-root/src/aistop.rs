// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The launcher's last line after the AI part gave no proposal
//! (`STOP` with the reason `ai_refused`).
//!
//! The launcher clears the screen before its last line, so the front's
//! own line with the AI part's code is gone by then. The front therefore
//! sends the code, and the HTTP status when there is one, in the `STOP`
//! frame ([`crate::ctl::parse_stop`]). The front runs as an unprivileged
//! user next to the AI part and may have been taken over, so the launcher
//! shows the code only when it is one of the closed list [`AI_CODES`],
//! and the status only when it is three digits that fit the code
//! ([`status_fits`]); otherwise it shows [`crate::ctl::AI_REFUSED`] and
//! the generic sentence. Each sentence is a constant of this crate: no
//! text of the AI service (its reason phrase, its body) or of the model
//! is shown.
//!
//! The codes are those of the shared HTTPS client (`pezate-ai-client`,
//! `transport`, and `chat`, the reader of the answer's envelope), of the
//! AI part (`pezate-setup-ai`) and of the strict proposal reader the AI
//! part runs (`pezate-setup-proposal`, `codes`); this crate links none of
//! them, so the list is written out here, a test of the front checks the
//! form of what it sends, and another test of the front checks that the
//! codes here are the reader's and that every code of the AI client is
//! here.

use crate::ctl::AiDetail;

/// What the launcher says about one code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The endpoint's name could not be resolved.
    Resolve,
    /// The endpoint could not be reached, or not in time.
    Connect,
    /// HTTP 401 or 403.
    Unauthorized,
    /// HTTP 429.
    RateLimited,
    /// HTTP 5xx.
    ServerError,
    /// Another HTTP status than 200 (1xx, another 2xx, another 4xx).
    HttpStatus,
    /// A redirect (3xx); none is followed. The generic sentence.
    Redirect,
    /// The answer was not in the form of a proposal (not UTF-8, not
    /// JSON, not an object, or not of the proposal's schema), and so was
    /// the answer to the same request sent once more.
    ProposalTwice,
    /// The answer could not be read as a proposal, and it was not asked
    /// for again: it was over the size limit, or no exchange or no time
    /// was left for a second one. Also every code of the answer
    /// envelope's reader but `ai_model_refused`: the service answered,
    /// but not in a form pezate reads.
    ProposalOnce,
    /// The model itself declined to answer (`ai_model_refused`).
    ModelRefused,
    /// The request was sent, but the answer did not end in time
    /// (`ai_timeout_after_send`).
    AnswerTimeout,
    /// The answer was a proposal, but one pezate does not allow (a change
    /// that weakens a setting, a field or value outside its rules, and
    /// the like).
    ProposalNotAllowed,
    /// Any other code of the list. The generic sentence.
    Other,
}

/// The codes the launcher names, and what it says about each. A code
/// that is not here is not shown.
pub const AI_CODES: &[(&str, Kind)] = &[
    ("ai_resolve_failed", Kind::Resolve),
    ("ai_resolver_not_stub", Kind::Resolve),
    ("ai_connect_failed", Kind::Connect),
    ("ai_connect_timeout", Kind::Connect),
    ("ai_send_failed", Kind::Connect),
    ("ai_timeout", Kind::Connect),
    ("ai_unauthorized", Kind::Unauthorized),
    ("ai_rate_limited", Kind::RateLimited),
    ("ai_server_error", Kind::ServerError),
    ("ai_http_status", Kind::HttpStatus),
    ("ai_redirect_refused", Kind::Redirect),
    ("ai_tls_setup", Kind::Other),
    ("ai_address_refused", Kind::Other),
    ("ai_tls_failed", Kind::Other),
    ("ai_timeout_after_send", Kind::AnswerTimeout),
    ("ai_bad_response", Kind::Other),
    ("ai_head_too_large", Kind::Other),
    ("ai_body_too_large", Kind::Other),
    ("ai_chunked_refused", Kind::Other),
    ("ai_content_encoding", Kind::Other),
    ("ai_request_bad_header", Kind::Other),
    ("setup_ai_request_bad", Kind::Other),
    ("setup_ai_request_timeout", Kind::Other),
    ("setup_ai_language_bad", Kind::Other),
    ("setup_ai_key_bad", Kind::Other),
    ("setup_ai_facts_bad", Kind::Other),
    ("setup_ai_deadline", Kind::Other),
    ("setup_ai_calls_exhausted", Kind::Other),
    ("setup_ai_ask_refused", Kind::Other),
    ("setup_ai_answer_has_key", Kind::Other),
    ("setup_ai_request_too_large", Kind::Other),
    ("setup_ai_answer_unreadable", Kind::ProposalOnce),
    ("setup_ai_argv_unexpected", Kind::Other),
    ("setup_ai_env_unexpected", Kind::Other),
    ("setup_ai_harden_failed", Kind::Other),
    ("setup_ai_not_socket", Kind::Other),
    // The answer envelope's reader (`pezate_ai_client::chat`).
    ("ai_response_too_large", Kind::ProposalOnce),
    ("ai_response_not_json", Kind::ProposalOnce),
    ("ai_response_too_deep", Kind::ProposalOnce),
    ("ai_response_duplicate_key", Kind::ProposalOnce),
    ("ai_response_not_object", Kind::ProposalOnce),
    ("ai_choices_missing", Kind::ProposalOnce),
    ("ai_choices_many", Kind::ProposalOnce),
    ("ai_choice_bad", Kind::ProposalOnce),
    ("ai_model_refused", Kind::ModelRefused),
    ("ai_finish_reason_bad", Kind::ProposalOnce),
    ("ai_answer_truncated", Kind::ProposalOnce),
    ("ai_finish_reason", Kind::ProposalOnce),
    ("ai_content_missing", Kind::ProposalOnce),
    ("ai_content_bad", Kind::ProposalOnce),
    ("ai_usage_bad", Kind::ProposalOnce),
    // The strict reader's codes (`pezate_setup_proposal::codes::ALL`)
    // except the two that only the writer side can give
    // (`proposal_base_not_writable`, `proposal_write_mismatch`).
    ("proposal_too_large", Kind::ProposalOnce),
    ("proposal_not_utf8", Kind::ProposalTwice),
    ("proposal_not_json", Kind::ProposalTwice),
    ("proposal_too_deep", Kind::ProposalTwice),
    ("proposal_duplicate_key", Kind::ProposalTwice),
    ("proposal_not_object", Kind::ProposalTwice),
    ("proposal_unknown_key", Kind::ProposalTwice),
    ("proposal_missing_key", Kind::ProposalTwice),
    ("proposal_bad_type", Kind::ProposalTwice),
    ("proposal_bad_schema", Kind::ProposalTwice),
    ("proposal_bad_kind", Kind::ProposalTwice),
    ("proposal_questions_count", Kind::ProposalNotAllowed),
    ("proposal_options_count", Kind::ProposalNotAllowed),
    ("proposal_bad_id", Kind::ProposalNotAllowed),
    ("proposal_duplicate_id", Kind::ProposalNotAllowed),
    ("proposal_text_length", Kind::ProposalNotAllowed),
    ("proposal_text_char", Kind::ProposalNotAllowed),
    ("proposal_changes_count", Kind::ProposalNotAllowed),
    ("proposal_unknown_field", Kind::ProposalNotAllowed),
    ("proposal_field_not_proposable", Kind::ProposalNotAllowed),
    ("proposal_field_not_supported", Kind::ProposalNotAllowed),
    ("proposal_bad_op", Kind::ProposalNotAllowed),
    ("proposal_bad_value", Kind::ProposalNotAllowed),
    ("proposal_weakening", Kind::ProposalNotAllowed),
    ("proposal_duplicate_change", Kind::ProposalNotAllowed),
    ("proposal_conflicting_change", Kind::ProposalNotAllowed),
    ("proposal_not_in_inventory", Kind::ProposalNotAllowed),
];

/// The code of the list equal to `code`, as the list's own constant.
pub fn known(code: &str) -> Option<(&'static str, Kind)> {
    AI_CODES.iter().find(|(c, _)| *c == code).copied()
}

/// Whether `status` is what a code of `kind` comes with: the HTTP codes
/// always carry a status of their own range (as the shared client maps
/// them), every other code none.
pub fn status_fits(kind: Kind, status: Option<u16>) -> bool {
    match (kind, status) {
        (Kind::Unauthorized, Some(n)) => n == 401 || n == 403,
        (Kind::RateLimited, Some(n)) => n == 429,
        (Kind::ServerError, Some(n)) => (500..=599).contains(&n),
        (Kind::Redirect, Some(n)) => (300..=399).contains(&n),
        (Kind::HttpStatus, Some(n)) => {
            (100..=999).contains(&n)
                && n != 200
                && !(300..=399).contains(&n)
                && ![401, 403, 429].contains(&n)
                && !(500..=599).contains(&n)
        }
        (
            Kind::Resolve
            | Kind::Connect
            | Kind::Other
            | Kind::ProposalTwice
            | Kind::ProposalOnce
            | Kind::ModelRefused
            | Kind::AnswerTimeout
            | Kind::ProposalNotAllowed,
            None,
        ) => true,
        _ => false,
    }
}

/// The sentence for a code that could not be checked, and for every code
/// of [`Kind::Other`] and [`Kind::Redirect`].
pub const GENERIC_REASON: &str = "The AI part refused the answer.";

/// The sentence for [`Kind::ProposalTwice`].
pub const PROPOSAL_TWICE_REASON: &str = "The AI answered twice, but not in the form pezate \
     reads. Run pezate again, or choose another model.";

/// The sentence for [`Kind::ProposalOnce`].
pub const PROPOSAL_ONCE_REASON: &str = "The AI service answered, but not with a proposal \
     pezate can read. Run pezate again; if it happens again, choose another model.";

/// The sentence for [`Kind::ModelRefused`].
pub const MODEL_REFUSED_REASON: &str =
    "The AI model declined to answer. Run pezate again, or choose another model.";

/// The sentence for [`Kind::AnswerTimeout`].
pub const ANSWER_TIMEOUT_REASON: &str = "The AI service did not finish its answer in time. Run \
     pezate again, or choose a faster model.";

/// The sentence for [`Kind::ProposalNotAllowed`].
pub const PROPOSAL_NOT_ALLOWED_REASON: &str = "The AI proposed a change pezate does not allow.";

/// The sentence about the cause, for a detail that passed
/// [`crate::ctl::parse_stop`] (`None`: [`GENERIC_REASON`]).
pub fn reason(d: Option<AiDetail>) -> String {
    let Some(d) = d else {
        return GENERIC_REASON.to_string();
    };
    let Some((_, kind)) = known(d.code) else {
        return GENERIC_REASON.to_string();
    };
    let n = d.status.unwrap_or(0);
    match kind {
        Kind::Resolve => "The endpoint's host name could not be resolved; check this server's \
                          DNS and network."
            .to_string(),
        Kind::Connect => "pezate could not connect to the endpoint in time; check the network \
                          and any firewall between this server and the endpoint."
            .to_string(),
        Kind::Unauthorized => format!(
            "The AI service refused the API key (HTTP {n}). The key may be incomplete, mistyped \
             or revoked, or it may belong to another service. Nothing was written. Check the \
             key, then start the setup again."
        ),
        Kind::RateLimited => "The AI service asked pezate to wait (HTTP 429); try again later, \
                              or check your account's limits."
            .to_string(),
        Kind::ServerError => {
            format!("The AI service had an error (HTTP {n}); try again later.")
        }
        Kind::HttpStatus => {
            format!("The AI service answered HTTP {n}; check the endpoint and the model name.")
        }
        Kind::ProposalTwice => PROPOSAL_TWICE_REASON.to_string(),
        Kind::ProposalOnce => PROPOSAL_ONCE_REASON.to_string(),
        Kind::ModelRefused => MODEL_REFUSED_REASON.to_string(),
        Kind::AnswerTimeout => ANSWER_TIMEOUT_REASON.to_string(),
        Kind::ProposalNotAllowed => PROPOSAL_NOT_ALLOWED_REASON.to_string(),
        Kind::Redirect | Kind::Other => GENERIC_REASON.to_string(),
    }
}

/// The launcher's stop line (standard error) after a `STOP` with the
/// reason `ai_refused`: the code when it was checked, else
/// [`crate::ctl::AI_REFUSED`], and [`reason`]. That nothing was saved,
/// and where the way to configure by hand is, is said by the lines after
/// it ([`crate::last_lines::NOTHING_SAVED_LINE`],
/// [`crate::last_lines::HAND_LINE`]).
pub fn stopped_line(d: Option<AiDetail>) -> String {
    let code = d.map_or(crate::ctl::AI_REFUSED, |d| d.code);
    format!(
        "pezate-setup-root: setup stopped: the AI service gave no usable proposal ({code}). {}",
        reason(d)
    )
}
