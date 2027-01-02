// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Every fixed English text of the front, in one place. English is the
//! master; [`KEYED`] gives each text shown on the screen a key of the
//! built-in tables (`pezate-i18n`), and [`tr`] shows it in the language
//! chosen at the entry. "AI> " is never translated.
//!
//! None of these texts holds a value typed by the person, the API key,
//! or anything the AI model wrote. Values are added by the code: after a
//! fixed label, or in a `{name}` placeholder of a template ([`fill`]),
//! always after `pezate_render` made them safe.

use pezate_i18n::Lang;

/// The first line of the front's screen.
pub const TITLE: &str = "pezate setup";

/// The name of the language step, shown before the question for the
/// name of another language. Never translated: the language is being
/// chosen (the entry shows the same heading).
pub const STEP_LANGUAGE: &str = "Language";

/// The name of the step of the AI service, its key and its model.
pub const STEP_SERVICE: &str = "AI service";

/// The name of the protection level's step.
pub const STEP_LEVEL: &str = "Protection level";

/// The name of the consent step.
pub const STEP_CONSENT: &str = "What is sent to the AI";

/// The name of the step of the proposal and the choice of changes.
pub const STEP_CHANGES: &str = "Proposed changes";

/// The heading line of a step: its name between `== ` and ` ==`. The
/// marks are not translated.
pub fn step_heading(name: &str) -> String {
    format!("== {name} ==")
}

/// The commands with spaces that a wrapped line never breaks
/// (`pezate_i18n::wrap`); words without spaces (paths, codes, URLs)
/// are never broken anyway.
pub const KEEP_WHOLE: &[&str] = &["sudo pezate-config-apply", "sudo apt install snapper"];

/// Asked when `other` was chosen as the language.
pub const LANGUAGE_NAME_PROMPT: &str =
    "Name of your language in English (ASCII letters, spaces and '-', 1 to 32 characters): ";

/// After a language name that breaks its rule.
pub const LANGUAGE_NAME_BAD: &str = "That name is not accepted: use ASCII letters, spaces and \
     '-' only, 1 to 32 characters.";

/// The question before the menu of AI services.
pub const SERVICE_HEADER: &str = "Which AI service do you use?";

/// The first line of the menu of AI services.
pub const SERVICE_OPENAI: &str = "  1) OpenAI";

/// The second line of the menu.
pub const SERVICE_ANTHROPIC: &str = "  2) Anthropic (Claude)";

/// The third line of the menu.
pub const SERVICE_OTHER: &str =
    "  3) Another service with an OpenAI-compatible Chat Completions API";

/// Asked under the menu. There is no default.
pub const SERVICE_PROMPT: &str = "Number: ";

/// After an answer that is not 1, 2 or 3 (Enter alone included).
pub const SERVICE_BAD: &str = "That number is not accepted: type 1, 2 or 3.";

/// Asked for the API key when OpenAI was chosen.
pub const KEY_PROMPT_OPENAI: &str = "API key for OpenAI (shown as * while you type; press Enter \
     alone to stop and configure pezate by hand instead): ";

/// Asked for the API key when Anthropic was chosen.
pub const KEY_PROMPT_ANTHROPIC: &str = "API key for Anthropic (shown as * while you type; press \
     Enter alone to stop and configure pezate by hand instead): ";

/// After the endpoint set for OpenAI (a crate constant, never a typed
/// value), which follows [`CONSENT_ENDPOINT`].
pub const ENDPOINT_SET_OPENAI: &str = " (set for OpenAI)";

/// After the endpoint set for Anthropic.
pub const ENDPOINT_SET_ANTHROPIC: &str = " (set for Anthropic)";

/// Asked for the API key when another service was chosen. The key is
/// shown as one `*` for each character while it is typed.
pub const KEY_PROMPT: &str = "AI API key (shown as * while you type; press Enter alone to stop \
     and configure pezate by hand instead): ";

/// After a key that breaks its rule. Neither the key nor its length is
/// shown.
pub const KEY_BAD: &str =
    "That key is not accepted: use 1 to 512 printable ASCII characters without spaces.";

/// When no key was given.
pub const NO_KEY_LINE: &str = "No key was given: the AI is not used and nothing was sent.";

/// Asked for the endpoint when another service was chosen. There is no
/// default endpoint.
pub const ENDPOINT_PROMPT: &str =
    "AI endpoint (the https:// base URL of an OpenAI-compatible Chat Completions API): ";

/// After an endpoint the configuration's rule refuses; the fixed code
/// follows.
pub const ENDPOINT_BAD: &str = "That endpoint is not accepted. Code: ";

/// Asked for the model name when the chosen service has no default
/// model.
pub const MODEL_PROMPT: &str = "Model name: ";

/// Before the default model name, when the chosen service has one.
pub const MODEL_DEFAULT_PROMPT_START: &str = "Model name [";

/// After the default model name.
pub const MODEL_DEFAULT_PROMPT_END: &str = "] (press Enter to use it): ";

/// After the model, whatever service was chosen.
pub const CHANGE_LATER_LINE: &str = "To change these later, edit [ai] in /etc/pezate/pezate.toml \
     and /etc/pezate/ai.d/api-key, then run sudo pezate-config-apply.";

/// After a model name that breaks its rule.
pub const MODEL_BAD: &str =
    "That model name is not accepted: use 1 to 128 ASCII letters, digits and . _ - : / only.";

/// After the last of [`crate::TRIES`] refused answers.
pub const TOO_MANY_TRIES_LINE: &str = "Too many refused answers; nothing was sent.";

/// The way to configure without the setup.
pub const MANUAL_WAY: &str =
    "To configure by hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";

/// The first line of the consent screen.
pub const CONSENT_HEADER: &str = "Before anything is sent, read what will be sent and where.";

/// Before the endpoint as typed (through `pezate_render::ident`).
pub const CONSENT_ENDPOINT: &str = "Endpoint: ";

/// Before the endpoint's host name.
pub const CONSENT_HOST: &str = "Destination host: ";

/// Before the model name.
pub const CONSENT_MODEL: &str = "Model: ";

/// Before the list of facts.
pub const CONSENT_FACTS_HEADER: &str =
    "These facts about this server are sent, and nothing else from it (label [key in the data]):";

/// Under the list of facts.
pub const CONSENT_ALSO_SENT: &str = "Also sent: the model name and the language the AI is to \
     write in. Your API key is sent to the destination host only, in the request header. \
     The provider also sees the network address the request comes from, and the pezate \
     version in the request header.";

/// What the AI part adds to the facts: nothing from this server.
pub const CONSENT_SYSTEM_PROMPT: &str = "The AI part adds only a fixed public instruction \
     text to the request: the system prompt in the source of pezate-setup-ai (prompt.rs).";

/// The terms of the AI provider. pezate cannot accept them for the
/// person.
pub const CONSENT_TERMS: &str = "The AI provider's terms and data policy apply to what is \
     sent. You must have your own account with that provider and accept its terms yourself; \
     pezate cannot accept them on your behalf.";

/// The consent question. Enter alone or `y` sends, `n`, `N` or `no`
/// stops; `v` shows the exact bytes; anything else asks again.
pub const CONSENT_PROMPT: &str = "Send these facts? Press Enter or type y to send, n to stop, v \
     to view the exact bytes sent [Y/n/v]: ";

/// Before the exact bytes of the facts.
pub const EXACT_BYTES_HEADER: &str = "The exact bytes sent as the facts (one line):";

/// After the exact bytes of the facts.
pub const EXACT_BYTES_END: &str = "(end of the exact bytes)";

/// When the person did not type `y`.
pub const NOT_SENT_LINE: &str = "Nothing was sent.";

/// When less than the answer's wait ([`crate::ANSWER_TIMEOUT`]) and the
/// time needed after it ([`crate::AFTER_ANSWER_MARGIN`]) is left of the
/// front's own time ([`crate::FRONT_DEADLINE`]) after the consent.
pub const TOO_LITTLE_TIME_LINE: &str = "Too little time is left in this setup to wait for the \
     AI model's answer, so nothing was sent. Run the setup again.";

/// While the AI part works.
pub const ASKING_LINE: &str = "Asking the AI model for one proposal; this can take a few minutes.";

/// Before the AI part's fixed refusal code.
pub const REFUSED_LINE: &str = "No proposal was received. Code: ";

/// After the refusal code. The code comes from the AI part, which may
/// have been taken over: it was checked for its form only, so this
/// sentence does not vouch for it.
pub const REFUSED_SENTENCE: &str = "The AI part stopped with this code (checked for form \
     only). Nothing was changed.";

/// When the AI part sends the same request once more, because the first
/// answer was not in the proposal's form (`ARTY`).
pub const RETRY_LINE: &str =
    "The AI answer was not in the form pezate reads; asking the AI once more.";

/// When the AI part ended without an answer.
pub const AI_FAILED_LINE: &str = "The AI part ended without an answer. Nothing was changed.";

/// Before the code of a proposal that failed the front's own checks.
pub const PROPOSAL_INVALID_LINE: &str =
    "The proposal did not pass pezate's checks and is not used. Nothing was changed. Code: ";

/// The first line of the proposal screen: how to tell the AI's text
/// from pezate's own.
pub const AI_LINES_NOTE: &str =
    "Information from the AI is shown with \"AI>\" at the start of each line.";

/// Right below [`AI_LINES_NOTE`], always: pezate checks only the form
/// of the AI's lines, not what they say.
pub const AI_NOT_CHECKED_NOTE: &str =
    "pezate checks only the form of these lines, not whether they are right.";

/// The start of every line of text written by the AI model, wrapped
/// lines included. Never translated, and no fixed text of pezate starts
/// with it. The same prefix as `pezate show` uses
/// ([`pezate_render::ai::AI_LINE_PREFIX`]).
pub const AI_LINE_PREFIX: &str = pezate_render::ai::AI_LINE_PREFIX;

/// The explanation of the marks, shown before the changes only when at
/// least one change carries a mark.
pub const MARK_LEGEND: &[&str] = &[
    "Some changes carry a mark; pezate asks about each of them on its own:",
    "  [WIDEN]   lets pezate do more than now (for example, more packages it may update)",
    "  [NARROW]  turns off something that protects this server",
    "  [LOWER]   lowers a protection (rollback, snapshots, health checks or watching)",
    "  [REMOVE]  takes out an entry",
];

/// When the proposal changes nothing.
pub const NOTHING_PROPOSED_LINE: &str =
    "The proposal changes nothing in the current configuration.";

/// Before the number of proposed changes already in effect.
pub const ALREADY_IN_EFFECT: &str = "Proposed changes already in effect (not shown): ";

/// Before the position of a change.
pub const CHANGE_LABEL: &str = "Change ";

/// Between the position of a change and the number of changes.
pub const CHANGE_OF: &str = " of ";

/// Before the field's value now, under `Change k of n: [MARK] <key>`.
pub const CHANGE_NOW: &str = "  now:      ";

/// Before the field's value with the change.
pub const CHANGE_PROPOSED: &str = "  proposed: ";

/// Shown for an empty list.
pub const EMPTY_LIST: &str = "(none)";

/// Asked for each change, marked or not, after the AI's lines. Enter
/// alone or `y` includes it, `n`, `N` or `no` leaves it out; anything
/// else asks again.
pub const SELECT_PROMPT: &str = "Apply this change? [Y/n]: ";

/// Under pezate's own change of `allow.packages_all_security`
/// (`flow::own_all_security`), where an AI change shows its reason: who
/// proposes it. No line of it starts with [`AI_LINE_PREFIX`].
pub const ALL_SECURITY_OWN: &str = "pezate adds this change itself; the AI did not propose it.";

/// Under [`ALL_SECURITY_OWN`]: what the setting allows. It widens what
/// may be applied, not only what is planned: the executor runs an
/// upgrade step of an approved plan, approved by hand or automatically,
/// when the package allow list permits it, and this setting makes that
/// list permit the security upgrade of any package. So it also widens
/// what automatic approval, once set up, may approve.
pub const ALL_SECURITY_WHAT: &str = "This lets pezate plan and apply security updates for every \
     package, not only those named in allow.packages. If you set up automatic approval, these \
     updates may also be approved automatically.";

/// Asked for pezate's own change, after the AI's changes. Answered as
/// [`SELECT_PROMPT`]: Enter alone or `y` includes it, `n`, `N` or `no`
/// leaves it out.
pub const ALL_SECURITY_PROMPT: &str =
    "Plan updates for every package with a security update? [Y/n]: ";

/// Before the difference handed to the root screen.
pub const RESULT_HEADER: &str =
    "The change handed to the root screen (from the current configuration):";

/// When more marked lines were chosen than the root screen takes.
pub const TOO_MANY_MARKS_LINE: &str = "More than 20 marked lines were chosen; nothing was \
     handed over. Run the setup again and choose fewer changes.";

/// Before the code of a resulting configuration the checks refuse.
pub const CHECK_FAILED_LINE: &str =
    "The resulting configuration did not pass pezate's checks; nothing was handed over. Code: ";

/// When the current configuration cannot be read.
pub const CONFIG_INVALID_LINE: &str =
    "The current /etc/pezate/pezate.toml does not pass pezate's checks. Code: ";

/// When the facts from the inspector do not pass the front's checks.
pub const FACTS_INVALID_LINE: &str =
    "The facts collected on this server did not pass pezate's checks; nothing was sent.";

/// The last line before the hand-off.
pub const HANDOFF_LINE: &str = "Handing over to the root screen. It shows the change again \
     and asks you before anything is written.";

/// The question of the consent page (full screen only; the line
/// form's question and its `[Y/n/v]` are not shown there).
pub const CONSENT_QUESTION: &str = "Send these facts to the AI service?";
/// Its first choice, where the cursor starts: the answer `n`.
pub const CONSENT_DO_NOT_SEND: &str = "Do not send";
/// Under [`CONSENT_DO_NOT_SEND`]: what choosing it does.
pub const CONSENT_STOPS: &str = "Setup stops here. Nothing is sent and nothing is written.";
/// Its second choice: the answer `y`.
pub const CONSENT_SEND: &str = "Send";
/// The key hint of the consent page's key `v` (the answer `v`).
pub const CONSENT_BYTES: &str = "v Exact bytes";
/// Under [`CONSENT_SEND`]: once the facts are sent, Esc no longer goes
/// back.
pub const CONSENT_NO_BACK: &str = "After this you cannot go back to the earlier answers.";

/// Under [`CONSENT_SEND`] while the launcher can still start a new AI
/// part for this setup: going back from the page of the changes drops
/// the AI's answer.
pub const CONSENT_BACK_AGAIN: &str =
    "You can still go back after this, but the AI service's answer is then dropped.";

/// On the consent page after the person went back from the page of the
/// changes: the answer was dropped, and Send sends the facts again to a
/// new AI part.
pub const ANSWER_DROPPED_LINE: &str = "You went back, so the AI service's answer was dropped. \
     Choose Send to send the facts again and get a new one.";

/// When the launcher did not give the socket of a new AI part after
/// the person went back from the page of the changes.
pub const RENEW_FAILED_LINE: &str =
    "A new AI part could not be started, so the setup stops here. Nothing was written.";

/// Under [`CONSENT_SEND`] on the pages once the facts were sent again
/// [`crate::AI_RENEW_MAX`] times, whether after going back or after a
/// refused key (in place of [`CONSENT_NO_BACK`]): this time there is no
/// way back after Send.
pub const CONSENT_NO_BACK_USED: &str = "The facts can be sent again 3 times in one setup, and \
     this is the third. After you choose Send, you cannot go back.";

/// On the page of the changes once the facts were sent again
/// [`crate::AI_RENEW_MAX`] times, for either reason: why its key line
/// has no `Esc Back`.
pub const NO_BACK_LEFT_LINE: &str = "You cannot go back from here: the facts can be sent again 3 \
     times in one setup, and all 3 are used. To change an earlier answer, press Ctrl-C to stop \
     (nothing is written), then run pezate setup again.";

/// The question asked once before Esc goes back from the page of the
/// changes, over it.
pub const BACK_QUESTION: &str = "Go back? The AI service's answer and your choices on this page \
     are dropped. To get a new answer, the facts are sent again, and your AI service may charge \
     for it.";
/// Its first choice, where the cursor starts: stay on the page.
pub const BACK_STAY: &str = "Stay on this page";
/// Its second choice: go back to the consent page.
pub const BACK_GO: &str = "Go back";

/// Shown while the launcher starts a new AI part
/// ([`crate::AI_RENEW_WAIT`]).
pub const RENEW_STARTING_LINE: &str = "Starting a new AI part. This can take up to 15 seconds.";

/// On the `! ` line of the key's page after the AI service refused the
/// key, `{status}` the HTTP status (401 or 403).
pub const KEY_REFUSED_LINE: &str = "The AI service refused the API key (HTTP {status}). It may \
     be incomplete, mistyped or revoked, or belong to another service. The key was erased and \
     nothing was written.";
/// The key's field after a refusal.
pub const KEY_AGAIN_PROMPT: &str = "Type the API key again (shown as * while you type). If you \
     chose the wrong service, press Esc to go back.";
/// On the `! ` line when Enter was pressed there with no key typed.
pub const KEY_AGAIN_EMPTY: &str =
    "No key was typed. Type the API key, or press Ctrl-C to stop the setup.";
/// On the consent page after a key was typed again (in place of
/// [`ANSWER_DROPPED_LINE`]).
pub const CONSENT_AFTER_REFUSED: &str = "The facts were sent once, and the AI service refused \
     the key. Choose Send to send them again with the new key.";

/// Above the key's field when a key was typed before and the person
/// came back to it: Enter alone keeps that key (where it would stop the
/// setup the first time).
pub const KEY_KEPT_LINE: &str = "A key was received. Press Enter to keep it, or type a new one.";

/// Above the key's field when the person went back and changed the
/// endpoint: the key typed for the endpoint before was wiped.
pub const KEY_ERASED_LINE: &str = "The endpoint changed, so the earlier API key was erased. \
     Type the API key for the new endpoint.";

/// Above the question before stopping on the page of the proposed
/// changes, from which Esc does not go back.
pub const STOP_AFTER_SENT: &str = "The facts were already sent, so you cannot go back. To \
     change an earlier answer, stop and start the setup again.";

/// Under [`ASKING_LINE`] on a page while the AI part works: the time
/// waited so far, `{time}` as minutes and seconds (`0:42`).
pub const WAITING_LINE: &str =
    "Waiting for the AI service: {time}   Ctrl-C stops the setup (nothing has been written)";

/// The first line of the help of each step (full screen only).
pub const HELP_LANGUAGE: &str = "The language of the setup screens and of the AI's texts.";
/// See [`HELP_LANGUAGE`].
pub const HELP_SERVICE: &str = "The AI service that pezate asks, its model and your API key. \
     The key is kept in memory during the setup and is never shown.";
/// See [`HELP_LANGUAGE`].
pub const HELP_LEVEL: &str = "How pezate keeps this server recoverable when it applies changes. \
     The AI does not choose this.";
/// See [`HELP_LANGUAGE`].
pub const HELP_CONSENT: &str = "Nothing is sent until you choose Send here. Do not send stops \
     the setup and nothing is written. The key v shows the exact bytes that would be sent.";
/// See [`HELP_LANGUAGE`].
pub const HELP_CHANGES: &str = "Each change is included only while its box is checked. Lines \
     that start with AI> come from the AI. pezate checks only their form, not whether they \
     are right.";

/// The texts only the full-screen pages show; the line form never
/// does. Translated to Japanese; the other tables hold the English
/// text for now.
pub const PAGES_ONLY: &[&str] = &[
    CONSENT_QUESTION,
    CONSENT_DO_NOT_SEND,
    CONSENT_STOPS,
    CONSENT_SEND,
    CONSENT_BYTES,
    CONSENT_NO_BACK,
    CONSENT_BACK_AGAIN,
    ANSWER_DROPPED_LINE,
    RENEW_FAILED_LINE,
    CONSENT_NO_BACK_USED,
    NO_BACK_LEFT_LINE,
    BACK_QUESTION,
    BACK_STAY,
    BACK_GO,
    RENEW_STARTING_LINE,
    KEY_REFUSED_LINE,
    KEY_AGAIN_PROMPT,
    KEY_AGAIN_EMPTY,
    CONSENT_AFTER_REFUSED,
    KEY_KEPT_LINE,
    KEY_ERASED_LINE,
    STOP_AFTER_SENT,
    WAITING_LINE,
    HELP_LANGUAGE,
    HELP_SERVICE,
    HELP_LEVEL,
    HELP_CONSENT,
    HELP_CHANGES,
];

/// The help of the step named `step` (one of the step names).
pub fn step_help(step: &str) -> &'static str {
    match step {
        STEP_LANGUAGE => HELP_LANGUAGE,
        STEP_SERVICE => HELP_SERVICE,
        STEP_LEVEL => HELP_LEVEL,
        STEP_CONSENT => HELP_CONSENT,
        STEP_CHANGES => HELP_CHANGES,
        _ => "",
    }
}

/// The first line of the protection level's question.
pub const LEVEL_HEADER: &str = "Protection level of this server. pezate applies changes in \
     this version only on Protect-0 and Protect-1.";

/// Under [`LEVEL_HEADER`]: the AI model has no part in the level.
pub const LEVEL_NOT_AI: &str =
    "You choose it; the AI model does not, and it is not sent to the AI model.";

/// What Protect-0 is, after its public name and a colon (the same words
/// as the root screen's note of the level).
pub const LEVEL_PL0_WHAT: &str = "a test machine, where a problem affects nobody.";

/// What Protect-1 is.
pub const LEVEL_PL1_WHAT: &str = "your own machine, where a problem affects only you.";

/// What Protect-2 is.
pub const LEVEL_PL2_WHAT: &str = "other people depend on this server.";

/// What Protect-3 is.
pub const LEVEL_PL3_WHAT: &str = "critical or regulated.";

/// After the description of a level at which pezate applies changes.
pub const LEVEL_APPLIES: &str = "pezate applies changes here.";

/// After the description of a level at which it does not.
pub const LEVEL_DOES_NOT_APPLY: &str =
    "pezate does not apply changes here in this version: it collects advisories and reports only.";

/// Under the first choice (Protect-0) when `/` is not btrfs.
pub const LEVEL_NOT_BTRFS: &str = "/ is not btrfs: rollback would use the experimental diff \
     backup (you are asked about it on the last screen).";

/// Under the choices when `/` is btrfs but snapper is not installed.
/// Ctrl-C arrives as input while the front holds the terminal, so the
/// way to stop is the end of input.
pub const LEVEL_NO_SNAPPER: &str = "snapper is not installed, so Protect-1 is not offered. \
     To offer it: stop here (Ctrl-D), run sudo apt install snapper, then run pezate again.";

/// Asked when three levels are offered. There is no default.
pub const LEVEL_PROMPT_3: &str = "Type the number of the level [1-3]: ";

/// Asked when four levels are offered. There is no default.
pub const LEVEL_PROMPT_4: &str = "Type the number of the level [1-4]: ";

/// After an answer that is not one of the numbers shown (Enter alone
/// included).
pub const LEVEL_BAD: &str = "Type one of the numbers shown.";

/// Before the public name of the level the current file declares.
pub const LEVEL_KEPT_LABEL: &str = "Protection level: ";

/// After the public name of the level the current file declares.
pub const LEVEL_KEPT_END: &str = ", as declared in /etc/pezate/pezate.toml; the setup keeps it.";

/// When the current file's level is not one of the four names.
pub const LEVEL_INVALID_LINE: &str = "The protection level in /etc/pezate/pezate.toml is not \
     one of \"PL0\", \"PL1\", \"PL2\" or \"PL3\". Fix that line by hand, then run pezate again.";

/// [`ENDPOINT_BAD`] and the code, as one template.
pub const ENDPOINT_BAD_CODE: &str = "That endpoint is not accepted. Code: {code}";

/// The line that says the endpoint set for OpenAI: [`CONSENT_ENDPOINT`],
/// the endpoint and [`ENDPOINT_SET_OPENAI`], as one template.
pub const ENDPOINT_SET_OPENAI_LINE: &str = "Endpoint: {endpoint} (set for OpenAI)";

/// The same for Anthropic.
pub const ENDPOINT_SET_ANTHROPIC_LINE: &str = "Endpoint: {endpoint} (set for Anthropic)";

/// [`MODEL_DEFAULT_PROMPT_START`], the default model and
/// [`MODEL_DEFAULT_PROMPT_END`], as one template.
pub const MODEL_DEFAULT_PROMPT: &str = "Model name [{model}] (press Enter to use it): ";

/// [`CONSENT_ENDPOINT`] and the endpoint, as one template.
pub const CONSENT_ENDPOINT_LINE: &str = "Endpoint: {endpoint}";

/// [`CONSENT_HOST`] and the host, as one template.
pub const CONSENT_HOST_LINE: &str = "Destination host: {host}";

/// [`CONSENT_MODEL`] and the model, as one template.
pub const CONSENT_MODEL_LINE: &str = "Model: {model}";

/// [`REFUSED_LINE`] and the code, as one template.
pub const REFUSED_CODE: &str = "No proposal was received. Code: {code}";

/// [`PROPOSAL_INVALID_LINE`] and the code, as one template.
pub const PROPOSAL_INVALID_CODE: &str =
    "The proposal did not pass pezate's checks and is not used. Nothing was changed. Code: {code}";

/// [`ALREADY_IN_EFFECT`] and the count, as one template.
pub const ALREADY_IN_EFFECT_COUNT: &str = "Proposed changes already in effect (not shown): {count}";

/// [`CHANGE_LABEL`], the position, [`CHANGE_OF`] and the number of
/// changes, as one template; `: ` and the field follow.
pub const CHANGE_HEADING: &str = "Change {k} of {n}";

/// The label of [`CHANGE_NOW`], without its colon and padding.
pub const NOW_LABEL: &str = "now";

/// The label of [`CHANGE_PROPOSED`], without its colon and padding.
pub const PROPOSED_LABEL: &str = "proposed";

/// [`CHECK_FAILED_LINE`] and the code, as one template.
pub const CHECK_FAILED_CODE: &str =
    "The resulting configuration did not pass pezate's checks; nothing was handed over. Code: {code}";

/// [`CONFIG_INVALID_LINE`] and the code, as one template.
pub const CONFIG_INVALID_CODE: &str =
    "The current /etc/pezate/pezate.toml does not pass pezate's checks. Code: {code}";

/// [`LEVEL_KEPT_LABEL`], the level and [`LEVEL_KEPT_END`], as one
/// template.
pub const LEVEL_KEPT: &str =
    "Protection level: {level}, as declared in /etc/pezate/pezate.toml; the setup keeps it.";

/// The lines of [`MARK_LEGEND`] after the first, without their two
/// leading spaces: the keyed texts (the spaces are kept on the screen).
pub const MARK_WIDEN: &str =
    "[WIDEN]   lets pezate do more than now (for example, more packages it may update)";
/// See [`MARK_WIDEN`].
pub const MARK_NARROW: &str = "[NARROW]  turns off something that protects this server";
/// See [`MARK_WIDEN`].
pub const MARK_LOWER: &str =
    "[LOWER]   lowers a protection (rollback, snapshots, health checks or watching)";
/// See [`MARK_WIDEN`].
pub const MARK_REMOVE: &str = "[REMOVE]  takes out an entry";

/// After the lines of [`MARK_LEGEND`], only when the protection level's
/// line will be shown with [`MARK_LOWER`]'s mark: why it carries it.
pub const MARK_LEVEL_LOWER: &str = "The protection level line carries [LOWER] when the level you \
     chose is below Protect-2, the level pezate assumes when none is declared; it is always asked \
     on its own.";

/// The fixed lines of `pezate_config_diff`'s text form, shown under
/// [`RESULT_HEADER`]: the first line when there is no current file.
pub const DIFF_MISSING: &str =
    "There is no current configuration; changes are shown from the built-in defaults.";
/// The only line when nothing changes.
pub const DIFF_NO_CHANGES: &str = "No changes.";
/// The last line of the diff.
pub const DIFF_COUNT: &str = "{n} changes, {m} marked.";

/// The labels of the facts, one for each key of `pezate-setup-facts/1`,
/// in the order of the data. Each line of the consent screen is
/// `<label> [<key>]: <value>`.
pub const FACT_LABELS: &[(&str, &str)] = &[
    ("schema", "Format of the facts"),
    (
        "os",
        "Operating system release (ID, VERSION_ID, VERSION_CODENAME)",
    ),
    ("package_manager", "Package managers present"),
    ("packages", "Installed packages, name and version"),
    ("units", "Enabled systemd unit names"),
    (
        "listening",
        "Listening ports, tcp or udp and number, no address",
    ),
    ("snapper_configs", "Snapper configuration names"),
    ("root_fs", "Type of the / file system, btrfs subvolume kind"),
    ("fstab", "Whether fstab mounts /, and its type"),
    ("swap", "Kind of swap in use"),
    ("tools", "Tools present"),
    ("dropped", "Values left out by the character rules (counts)"),
    ("refused", "Unit names pezate refuses (count)"),
    ("over_limit", "Entries left out over the limits (counts)"),
    ("unread_entries", "Directory entries not read (counts)"),
    ("unread", "Sources not read"),
];

/// Every fixed text above except [`FACT_LABELS`], for the tests that
/// keep them printable ASCII and free of any value.
pub const ALL: &[&str] = &[
    TITLE,
    STEP_LANGUAGE,
    STEP_SERVICE,
    STEP_LEVEL,
    STEP_CONSENT,
    STEP_CHANGES,
    LANGUAGE_NAME_PROMPT,
    LANGUAGE_NAME_BAD,
    SERVICE_HEADER,
    SERVICE_OPENAI,
    SERVICE_ANTHROPIC,
    SERVICE_OTHER,
    SERVICE_PROMPT,
    SERVICE_BAD,
    KEY_PROMPT_OPENAI,
    KEY_PROMPT_ANTHROPIC,
    ENDPOINT_SET_OPENAI,
    ENDPOINT_SET_ANTHROPIC,
    KEY_PROMPT,
    KEY_BAD,
    NO_KEY_LINE,
    ENDPOINT_PROMPT,
    ENDPOINT_BAD,
    MODEL_PROMPT,
    MODEL_DEFAULT_PROMPT_START,
    MODEL_DEFAULT_PROMPT_END,
    CHANGE_LATER_LINE,
    MODEL_BAD,
    LEVEL_HEADER,
    LEVEL_NOT_AI,
    LEVEL_PL0_WHAT,
    LEVEL_PL1_WHAT,
    LEVEL_PL2_WHAT,
    LEVEL_PL3_WHAT,
    LEVEL_APPLIES,
    LEVEL_DOES_NOT_APPLY,
    LEVEL_NOT_BTRFS,
    LEVEL_NO_SNAPPER,
    LEVEL_PROMPT_3,
    LEVEL_PROMPT_4,
    LEVEL_BAD,
    LEVEL_KEPT_LABEL,
    LEVEL_KEPT_END,
    LEVEL_INVALID_LINE,
    TOO_MANY_TRIES_LINE,
    MANUAL_WAY,
    CONSENT_HEADER,
    CONSENT_ENDPOINT,
    CONSENT_HOST,
    CONSENT_MODEL,
    CONSENT_FACTS_HEADER,
    CONSENT_ALSO_SENT,
    CONSENT_SYSTEM_PROMPT,
    CONSENT_TERMS,
    CONSENT_PROMPT,
    EXACT_BYTES_HEADER,
    EXACT_BYTES_END,
    NOT_SENT_LINE,
    TOO_LITTLE_TIME_LINE,
    ASKING_LINE,
    REFUSED_LINE,
    REFUSED_SENTENCE,
    RETRY_LINE,
    AI_FAILED_LINE,
    PROPOSAL_INVALID_LINE,
    AI_LINES_NOTE,
    AI_NOT_CHECKED_NOTE,
    AI_LINE_PREFIX,
    NOTHING_PROPOSED_LINE,
    ALREADY_IN_EFFECT,
    CHANGE_LABEL,
    CHANGE_OF,
    CHANGE_NOW,
    CHANGE_PROPOSED,
    EMPTY_LIST,
    SELECT_PROMPT,
    ALL_SECURITY_OWN,
    ALL_SECURITY_WHAT,
    ALL_SECURITY_PROMPT,
    RESULT_HEADER,
    TOO_MANY_MARKS_LINE,
    CHECK_FAILED_LINE,
    CONFIG_INVALID_LINE,
    FACTS_INVALID_LINE,
    HANDOFF_LINE,
    CONSENT_QUESTION,
    CONSENT_DO_NOT_SEND,
    CONSENT_STOPS,
    CONSENT_SEND,
    CONSENT_BYTES,
    CONSENT_NO_BACK,
    CONSENT_BACK_AGAIN,
    ANSWER_DROPPED_LINE,
    RENEW_FAILED_LINE,
    CONSENT_NO_BACK_USED,
    NO_BACK_LEFT_LINE,
    BACK_QUESTION,
    BACK_STAY,
    BACK_GO,
    RENEW_STARTING_LINE,
    KEY_REFUSED_LINE,
    KEY_AGAIN_PROMPT,
    KEY_AGAIN_EMPTY,
    CONSENT_AFTER_REFUSED,
    KEY_KEPT_LINE,
    KEY_ERASED_LINE,
    STOP_AFTER_SENT,
    WAITING_LINE,
    HELP_LANGUAGE,
    HELP_SERVICE,
    HELP_LEVEL,
    HELP_CONSENT,
    HELP_CHANGES,
    ENDPOINT_BAD_CODE,
    ENDPOINT_SET_OPENAI_LINE,
    ENDPOINT_SET_ANTHROPIC_LINE,
    MODEL_DEFAULT_PROMPT,
    CONSENT_ENDPOINT_LINE,
    CONSENT_HOST_LINE,
    CONSENT_MODEL_LINE,
    REFUSED_CODE,
    PROPOSAL_INVALID_CODE,
    ALREADY_IN_EFFECT_COUNT,
    CHANGE_HEADING,
    NOW_LABEL,
    PROPOSED_LABEL,
    CHECK_FAILED_CODE,
    CONFIG_INVALID_CODE,
    LEVEL_KEPT,
    MARK_WIDEN,
    MARK_NARROW,
    MARK_LOWER,
    MARK_REMOVE,
    MARK_LEVEL_LOWER,
    DIFF_MISSING,
    DIFF_NO_CHANGES,
    DIFF_COUNT,
];

/// The key of each fixed text shown on the screen, and its English
/// text: the texts the six tables translate under `front.`. Not here:
/// [`AI_LINE_PREFIX`] and [`STEP_LANGUAGE`], never translated; the menu lines of OpenAI and
/// Anthropic, which are names; and the parts that the templates above
/// join.
pub const KEYED: &[(&str, &str)] = &[
    ("front.title", TITLE),
    ("front.step_service", STEP_SERVICE),
    ("front.step_level", STEP_LEVEL),
    ("front.step_consent", STEP_CONSENT),
    ("front.step_changes", STEP_CHANGES),
    ("front.language_name_prompt", LANGUAGE_NAME_PROMPT),
    ("front.language_name_bad", LANGUAGE_NAME_BAD),
    ("front.service_header", SERVICE_HEADER),
    ("front.service_other", SERVICE_OTHER),
    ("front.service_prompt", SERVICE_PROMPT),
    ("front.service_bad", SERVICE_BAD),
    ("front.key_prompt_openai", KEY_PROMPT_OPENAI),
    ("front.key_prompt_anthropic", KEY_PROMPT_ANTHROPIC),
    ("front.key_prompt", KEY_PROMPT),
    ("front.key_bad", KEY_BAD),
    ("front.no_key", NO_KEY_LINE),
    ("front.endpoint_prompt", ENDPOINT_PROMPT),
    ("front.endpoint_bad", ENDPOINT_BAD_CODE),
    ("front.endpoint_set_openai", ENDPOINT_SET_OPENAI_LINE),
    ("front.endpoint_set_anthropic", ENDPOINT_SET_ANTHROPIC_LINE),
    ("front.model_prompt", MODEL_PROMPT),
    ("front.model_default_prompt", MODEL_DEFAULT_PROMPT),
    ("front.change_later", CHANGE_LATER_LINE),
    ("front.model_bad", MODEL_BAD),
    ("front.too_many_tries", TOO_MANY_TRIES_LINE),
    ("front.manual_way", MANUAL_WAY),
    ("front.consent_header", CONSENT_HEADER),
    ("front.consent_endpoint", CONSENT_ENDPOINT_LINE),
    ("front.consent_host", CONSENT_HOST_LINE),
    ("front.consent_model", CONSENT_MODEL_LINE),
    ("front.consent_facts_header", CONSENT_FACTS_HEADER),
    ("front.consent_also_sent", CONSENT_ALSO_SENT),
    ("front.consent_system_prompt", CONSENT_SYSTEM_PROMPT),
    ("front.consent_terms", CONSENT_TERMS),
    ("front.consent_prompt", CONSENT_PROMPT),
    ("front.exact_bytes_header", EXACT_BYTES_HEADER),
    ("front.exact_bytes_end", EXACT_BYTES_END),
    ("front.not_sent", NOT_SENT_LINE),
    ("front.too_little_time", TOO_LITTLE_TIME_LINE),
    ("front.asking", ASKING_LINE),
    ("front.refused", REFUSED_CODE),
    ("front.refused_sentence", REFUSED_SENTENCE),
    ("front.ai_retry", RETRY_LINE),
    ("front.ai_failed", AI_FAILED_LINE),
    ("front.proposal_invalid", PROPOSAL_INVALID_CODE),
    ("front.ai_lines_note", AI_LINES_NOTE),
    ("front.ai_not_checked", AI_NOT_CHECKED_NOTE),
    ("front.mark_legend", MARK_LEGEND[0]),
    ("front.mark_widen", MARK_WIDEN),
    ("front.mark_narrow", MARK_NARROW),
    ("front.mark_lower", MARK_LOWER),
    ("front.mark_remove", MARK_REMOVE),
    ("front.mark_level_lower", MARK_LEVEL_LOWER),
    ("front.nothing_proposed", NOTHING_PROPOSED_LINE),
    ("front.already_in_effect", ALREADY_IN_EFFECT_COUNT),
    ("front.change_heading", CHANGE_HEADING),
    ("front.change_now", NOW_LABEL),
    ("front.change_proposed", PROPOSED_LABEL),
    ("front.empty_list", EMPTY_LIST),
    (
        "front.note_all_security",
        pezate_config_diff::NOTE_ALL_SECURITY,
    ),
    ("front.select_prompt", SELECT_PROMPT),
    ("front.all_security_own", ALL_SECURITY_OWN),
    ("front.all_security_what", ALL_SECURITY_WHAT),
    ("front.all_security_prompt", ALL_SECURITY_PROMPT),
    ("front.result_header", RESULT_HEADER),
    ("front.diff_missing", DIFF_MISSING),
    ("front.diff_no_changes", DIFF_NO_CHANGES),
    ("front.diff_count", DIFF_COUNT),
    ("front.too_many_marks", TOO_MANY_MARKS_LINE),
    ("front.check_failed", CHECK_FAILED_CODE),
    ("front.config_invalid", CONFIG_INVALID_CODE),
    ("front.facts_invalid", FACTS_INVALID_LINE),
    ("front.handoff", HANDOFF_LINE),
    ("front.consent_question", CONSENT_QUESTION),
    ("front.consent_do_not_send", CONSENT_DO_NOT_SEND),
    ("front.consent_stops", CONSENT_STOPS),
    ("front.consent_send", CONSENT_SEND),
    ("front.consent_bytes", CONSENT_BYTES),
    ("front.consent_no_back", CONSENT_NO_BACK),
    ("front.consent_back_again", CONSENT_BACK_AGAIN),
    ("front.answer_dropped", ANSWER_DROPPED_LINE),
    ("front.renew_failed", RENEW_FAILED_LINE),
    ("front.consent_no_back_used", CONSENT_NO_BACK_USED),
    ("front.no_back_left", NO_BACK_LEFT_LINE),
    ("front.back_question", BACK_QUESTION),
    ("front.back_stay", BACK_STAY),
    ("front.back_go", BACK_GO),
    ("front.renew_starting", RENEW_STARTING_LINE),
    ("front.key_refused", KEY_REFUSED_LINE),
    ("front.key_again", KEY_AGAIN_PROMPT),
    ("front.key_again_empty", KEY_AGAIN_EMPTY),
    ("front.consent_after_refused", CONSENT_AFTER_REFUSED),
    ("front.key_kept", KEY_KEPT_LINE),
    ("front.key_erased", KEY_ERASED_LINE),
    ("front.stop_after_sent", STOP_AFTER_SENT),
    ("front.waiting", WAITING_LINE),
    ("front.help_language", HELP_LANGUAGE),
    ("front.help_service", HELP_SERVICE),
    ("front.help_level", HELP_LEVEL),
    ("front.help_consent", HELP_CONSENT),
    ("front.help_changes", HELP_CHANGES),
    ("front.level_header", LEVEL_HEADER),
    ("front.level_not_ai", LEVEL_NOT_AI),
    ("front.level_pl0", LEVEL_PL0_WHAT),
    ("front.level_pl1", LEVEL_PL1_WHAT),
    ("front.level_pl2", LEVEL_PL2_WHAT),
    ("front.level_pl3", LEVEL_PL3_WHAT),
    ("front.level_applies", LEVEL_APPLIES),
    ("front.level_does_not_apply", LEVEL_DOES_NOT_APPLY),
    ("front.level_not_btrfs", LEVEL_NOT_BTRFS),
    ("front.level_no_snapper", LEVEL_NO_SNAPPER),
    ("front.level_prompt_3", LEVEL_PROMPT_3),
    ("front.level_prompt_4", LEVEL_PROMPT_4),
    ("front.level_bad", LEVEL_BAD),
    ("front.level_kept", LEVEL_KEPT),
    ("front.level_invalid", LEVEL_INVALID_LINE),
    ("front.fact.schema", FACT_LABELS[0].1),
    ("front.fact.os", FACT_LABELS[1].1),
    ("front.fact.package_manager", FACT_LABELS[2].1),
    ("front.fact.packages", FACT_LABELS[3].1),
    ("front.fact.units", FACT_LABELS[4].1),
    ("front.fact.listening", FACT_LABELS[5].1),
    ("front.fact.snapper_configs", FACT_LABELS[6].1),
    ("front.fact.root_fs", FACT_LABELS[7].1),
    ("front.fact.fstab", FACT_LABELS[8].1),
    ("front.fact.swap", FACT_LABELS[9].1),
    ("front.fact.tools", FACT_LABELS[10].1),
    ("front.fact.dropped", FACT_LABELS[11].1),
    ("front.fact.refused", FACT_LABELS[12].1),
    ("front.fact.over_limit", FACT_LABELS[13].1),
    ("front.fact.unread_entries", FACT_LABELS[14].1),
    ("front.fact.unread", FACT_LABELS[15].1),
];

/// The ASCII texts that each translation keeps as they are, as often as
/// the English text has them: answer hints, marks, paths, commands and
/// names (checked by the tests with `pezate_i18n::check_keyed`).
pub const VERBATIM: &[&str] = &[
    "[Y/n/v]",
    "[Y/n]",
    "[1-3]",
    "[1-4]",
    "[WIDEN]",
    "[NARROW]",
    "[LOWER]",
    "[REMOVE]",
    "/etc/pezate/pezate.toml",
    "/etc/pezate/ai.d/api-key",
    "sudo pezate-config-apply",
    "sudo apt install snapper",
    "Ctrl-D",
    "https://",
    "pezate-setup-ai",
    "prompt.rs",
    "Protect-0",
    "Protect-1",
    "\"PL0\"",
    "AI>",
];

/// The fixed text `english` (one of [`KEYED`]) in `lang`; English for
/// `en`, `other` and any text that is not keyed.
pub fn tr(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

/// The template `english` (one of [`KEYED`]) in `lang`, with its
/// placeholders filled from `values` in one pass. The values must
/// already be safe for the terminal.
pub fn fill(lang: Lang, english: &'static str, values: &[(&str, &str)]) -> String {
    pezate_i18n::subst(tr(lang, english), values)
}

/// The language of the tables for a language of the configuration (the
/// same closed list of tags).
pub fn lang_of(language: pezate_config::Language) -> Lang {
    Lang::from_tag(language.tag()).unwrap_or(Lang::En)
}

/// The reason codes of the `STOP` frame to the launcher
/// (`[a-z0-9_]{1,64}`).
pub mod stop {
    /// No key was typed.
    pub const NO_KEY: &str = "no_key";
    /// The person did not type `y` on the consent screen.
    pub const DECLINED: &str = "declined";
    /// The terminal reached its end (Ctrl-D) or failed.
    pub const CANCELLED: &str = "cancelled";
    /// Too many refused answers to one question.
    pub const TOO_MANY_TRIES: &str = "too_many_tries";
    /// The AI part answered a refusal code.
    pub const AI_REFUSED: &str = "ai_refused";
    /// The AI part ended without a well-formed answer.
    pub const AI_FAILED: &str = "ai_failed";
    /// The proposal failed the front's strict reading or the merge.
    pub const PROPOSAL_INVALID: &str = "proposal_invalid";
    /// The current configuration does not parse.
    pub const CONFIG_INVALID: &str = "config_invalid";
    /// The facts do not pass the front's checks.
    pub const FACTS_INVALID: &str = "facts_invalid";
    /// The result fails `pezate_config::ai::check` or the diff.
    pub const CHECK_FAILED: &str = "check_failed";
    /// More marked lines than the root screen takes.
    pub const TOO_MANY_MARKS: &str = "too_many_marks";
    /// The bundle would be over its limit.
    pub const BUNDLE_TOO_LARGE: &str = "bundle_too_large";
    /// A frame from the launcher was not what `pezate-setup-ctl/1`
    /// allows at that point.
    pub const PROTOCOL: &str = "front_protocol";
    /// After the consent, less than [`crate::ANSWER_TIMEOUT`] plus
    /// [`crate::AFTER_ANSWER_MARGIN`] was left
    /// of [`crate::FRONT_DEADLINE`]: nothing was sent.
    pub const TOO_LITTLE_TIME: &str = "too_little_time";
    /// The current configuration declares a protection level that is not
    /// one of the four names: nothing is asked or sent.
    pub const PROTECTION_LEVEL_INVALID: &str = "protection_level_invalid";

    /// Every code.
    pub const ALL: &[&str] = &[
        NO_KEY,
        DECLINED,
        CANCELLED,
        TOO_MANY_TRIES,
        AI_REFUSED,
        AI_FAILED,
        PROPOSAL_INVALID,
        CONFIG_INVALID,
        FACTS_INVALID,
        CHECK_FAILED,
        TOO_MANY_MARKS,
        BUNDLE_TOO_LARGE,
        PROTOCOL,
        TOO_LITTLE_TIME,
        PROTECTION_LEVEL_INVALID,
    ];
}
