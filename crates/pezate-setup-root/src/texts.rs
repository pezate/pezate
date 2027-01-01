// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The launcher's fixed lines in the language chosen at the entry.
//!
//! English stays the master: the code writes the English lines as
//! before, and [`shown`] replaces a whole line by its translation when it
//! is one of [`KEYED`], exactly or in the form of one of its `{name}`
//! templates (the values are kept as the English line has them). The
//! language is the closed argv value ([`crate::args::LANGS`]); until it
//! has been checked, and for `other`, every line is English. Nothing
//! here decides anything: only what a line looks like changes.

use pezate_i18n::Lang;

use crate::{aistop, approver, draw, last_lines, MANUAL_LINE};

/// The key and English text of each line the launcher translates. A
/// template that another one could also match comes first.
pub const KEYED: &[(&str, &str)] = &[
    ("root.nothing_saved", last_lines::NOTHING_SAVED_LINE),
    ("root.hand", last_lines::HAND_LINE),
    ("root.key_kept", last_lines::KEY_KEPT_LINE),
    ("root.manual", MANUAL_LINE),
    ("root.ai_stopped", AI_STOPPED),
    ("root.stopped", "pezate-setup-root: setup stopped: {reason}"),
    (
        "root.also_refused",
        "pezate-setup-root: also refused: {code}",
    ),
    ("root.refused", "pezate-setup-root: refused: {code}"),
    ("root.ai_generic", aistop::GENERIC_REASON),
    ("root.ai_resolve", AI_RESOLVE),
    ("root.ai_connect", AI_CONNECT),
    ("root.ai_unauthorized", AI_UNAUTHORIZED),
    ("root.ai_rate_limited", AI_RATE_LIMITED),
    ("root.ai_server_error", AI_SERVER_ERROR),
    ("root.ai_http_status", AI_HTTP_STATUS),
    ("root.ai_proposal_twice", aistop::PROPOSAL_TWICE_REASON),
    ("root.ai_proposal_once", aistop::PROPOSAL_ONCE_REASON),
    ("root.ai_model_refused", aistop::MODEL_REFUSED_REASON),
    ("root.ai_answer_timeout", aistop::ANSWER_TIMEOUT_REASON),
    (
        "root.ai_proposal_not_allowed",
        aistop::PROPOSAL_NOT_ALLOWED_REASON,
    ),
    ("root.draw_opening", draw::OPENING_LINE),
    ("root.draw_fallback", draw::FALLBACK_LINE),
    ("root.key_no_ssh_keygen", approver::KEY_NO_SSH_KEYGEN_LINE),
    ("root.key_unusable", approver::KEY_UNUSABLE_LINE),
    ("root.key_no_openat2", approver::KEY_NO_OPENAT2_LINE),
    ("root.key_mismatch", approver::KEY_MISMATCH_LINE),
    ("root.key_replaced", approver::KEY_REPLACED_LINE),
    ("root.key_failed", approver::KEY_FAILED_LINE),
    ("root.key_create", approver::KEY_CREATE_LINE),
    ("root.key_passphrase", approver::KEY_PASSPHRASE_LINE),
    ("root.key_ready", approver::KEY_READY_PROMPT),
    ("root.key_ready_typed", approver::KEY_READY_TYPED_PROMPT),
    ("root.key_retry", KEY_RETRY),
    (
        "root.key_no_passphrase_stop",
        approver::KEY_NO_PASSPHRASE_STOP_LINE,
    ),
    (
        "root.key_existing_no_passphrase",
        approver::KEY_EXISTING_NO_PASSPHRASE_LINE,
    ),
    ("root.key_not_deleted", approver::KEY_NOT_DELETED_LINE),
    ("root.key_kind", approver::KEY_KIND_LINE),
    ("root.key_open", approver::KEY_OPEN_LINE),
    ("root.key_recheck", approver::KEY_RECHECK_LINE),
    ("root.key_check", approver::KEY_CHECK_LINE),
    ("root.key_step_heading", approver::KEY_STEP_HEADING),
    ("root.step_key", approver::STEP_KEY),
];

/// [`aistop::stopped_line`] as a template.
pub const AI_STOPPED: &str =
    "pezate-setup-root: setup stopped: the AI service gave no usable proposal ({code}). {reason}";
/// The sentences of [`aistop::reason`], as templates.
pub const AI_RESOLVE: &str = "The endpoint's host name could not be resolved; check this \
     server's DNS and network.";
/// See [`AI_RESOLVE`].
pub const AI_CONNECT: &str = "pezate could not connect to the endpoint in time; check the \
     network and any firewall between this server and the endpoint.";
/// See [`AI_RESOLVE`].
/// For HTTP 401 the sentence is the decided one word for word; 403,
/// the other status of the code, is named as it came.
pub const AI_UNAUTHORIZED: &str = "The AI service refused the API key (HTTP {status}). The key \
     may be incomplete, mistyped or revoked, or it may belong to another service. Nothing was \
     written. Check the key, then start the setup again.";
/// See [`AI_RESOLVE`].
pub const AI_RATE_LIMITED: &str = "The AI service asked pezate to wait (HTTP 429); try again \
     later, or check your account's limits.";
/// See [`AI_RESOLVE`].
pub const AI_SERVER_ERROR: &str = "The AI service had an error (HTTP {status}); try again later.";
/// See [`AI_RESOLVE`].
pub const AI_HTTP_STATUS: &str =
    "The AI service answered HTTP {status}; check the endpoint and the model name.";
/// [`approver::key_retry_line`] as a template.
pub const KEY_RETRY: &str = "pezate setup: the key you just made has no passphrase, and \
     pezate does not accept an approval key without one, so the key was deleted. ssh-keygen \
     asks again now (try {k} of {n}): type a passphrase that is not empty. Nothing appears \
     while you type.";

/// The ASCII texts each translation keeps as they are, as often as the
/// English text has them (checked by the tests with
/// `pezate_i18n::check_keyed`).
pub const VERBATIM: &[&str] = &[
    "pezate-setup-root:",
    "pezate setup:",
    "~/.config/pezate",
    "approval_ed25519",
    "/etc/pezate",
    "sudo pezate-config-apply",
    "ssh-keygen -y",
    "ssh-keygen -p -f",
    "chmod 600",
    "/usr/bin/ssh-keygen",
    "openssh-client",
    "openat2(2)",
    "sk-ssh-ed25519",
    "\"2. Allow yourself to approve\"",
    "HTTP",
];

/// The language of the tables for the checked argv value; English for
/// any other value.
pub fn lang_of(tag: &str) -> Lang {
    Lang::from_tag(tag).unwrap_or(Lang::En)
}

/// `line` as shown in `lang`: its translation when it is one of
/// [`KEYED`], else `line` as it is. A step's heading (`== <name> ==`)
/// keeps its marks and shows the name translated.
pub fn shown(lang: Lang, line: &str) -> String {
    if let Some(name) = line.strip_prefix("== ").and_then(|r| r.strip_suffix(" ==")) {
        return format!("== {} ==", pezate_i18n::tr_line(lang, KEYED, name));
    }
    pezate_i18n::tr_line(lang, KEYED, line)
}

/// The commands with spaces that a wrapped line of the approval key step
/// never breaks ([`pezate_i18n::wrap`]); words without spaces (paths,
/// codes) are never broken anyway.
pub const KEEP_WHOLE: &[&str] = &[
    "ssh-keygen -y",
    "ssh-keygen -p -f",
    "sudo pezate-config-apply",
];

/// A paragraph of the approval key step as shown in `lang` on a
/// terminal of `columns` columns (`None` when it cannot tell): [`shown`],
/// then wrapped to [`pezate_i18n::wrap_width`] (72 columns, or a
/// narrower terminal's, but at least 40), the lines joined by line ends,
/// with none after the last.
pub fn step_text(lang: Lang, line: &str, columns: Option<usize>) -> String {
    let width = pezate_i18n::wrap_width(columns);
    pezate_i18n::wrap(&shown(lang, line), width, KEEP_WHOLE).join("\n")
}

/// A question of the approval key step as shown in `lang` on a terminal
/// of `columns` columns: [`shown`], then, when it explains before it
/// asks ([`pezate_i18n::split_question`]), the explanation as a
/// paragraph, an empty line, and the question alone on the last line;
/// each part wrapped as [`step_text`]. No line end after the question.
pub fn step_prompt(lang: Lang, prompt: &str, columns: Option<usize>) -> String {
    let width = pezate_i18n::wrap_width(columns);
    let text = shown(lang, prompt);
    let wrap = |s: &str| pezate_i18n::wrap(s, width, KEEP_WHOLE).join("\n");
    match pezate_i18n::split_question(&text) {
        Some((explanation, question)) => format!("{}\n\n{}", wrap(explanation), wrap(question)),
        None => wrap(&text),
    }
}
