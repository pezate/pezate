// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-front`: the terminal part of the first-time setup.
//!
//! `pezate-setup-root` starts it as `/usr/libexec/pezate/pezate-setup-front`
//! through its helper `pezate-setup-lower`, lowered to the system user
//! `pezate-setup` (with `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE` 0 and in a
//! session of its own), with no argv, the environment `PATH` and maybe
//! `TERM`, fd 0 and fd 1 its end of the control socket
//! (`pezate-setup-ctl/1`) and fd 2 `/dev/null`. It:
//!
//! 0. first of all sets `PR_SET_DUMPABLE` to 0 and `RLIMIT_CORE` to 0,
//!    refuses to run with uid or gid 0 or with supplementary groups,
//!    checks that fd 0 and fd 1 are the same socket ([`real::harden`]),
//!    refuses any argument and any environment variable but `PATH` and
//!    `TERM`, and only then sends `DMPS` with the payload
//!    `pezate-setup-ctl/1`;
//! 1. receives `HELO` with `recvmsg(2)` and room for two descriptors:
//!    the terminal, then its end of the socket pair to the AI part
//!    ([`real::receive_hello`]; exactly two, close-on-exec, and a
//!    truncated control message refuses). The terminal is never made the
//!    controlling terminal; `ISIG` is turned off on it while the front
//!    holds it ([`term::Tty`]); the language is the one the entry
//!    point chose and the launcher checked against its closed list.
//!    Then `FACT` (the inspector's output, unchanged) and `CONF` (the
//!    current configuration) or `NOCF`;
//! 2. checks the facts again ([`facts`]): exactly one trailing `\n` is
//!    stripped, every byte must be printable ASCII without a backslash,
//!    the JSON must be exactly `pezate-setup-facts/1`, and every value
//!    must pass the inspector's own character rule and every list its
//!    limit (`pezate_setup_inspect::check`), and they must not hold the
//!    word `PEZATE-UNTRUSTED-DATA` of the AI part's data-block markers in
//!    any ASCII case ([`facts::MARKER_WORD`], as the AI part refuses it);
//!    anything else refuses the whole facts before anything is asked
//!    (nothing is dropped, so the bytes shown stay the bytes sent);
//! 3. for the language `other`, asks its name
//!    (`pezate_config::ai::language_name_ok`, and ASCII only in this
//!    version);
//! 4. asks which AI service is used, by number (`flow::Service`): 1
//!    OpenAI, 2 Anthropic, 3 another service with an OpenAI-compatible
//!    Chat Completions API. For 3 it then asks the endpoint (before the
//!    key, so that a key is always typed for the endpoint it goes to).
//!    Then reads the API key with echo off ([`term`]), into a buffer
//!    wiped when dropped; an empty line ends the setup without the AI
//!    (`no_key`);
//! 5. for 1 and 2, sets the endpoint from [`OPENAI_ENDPOINT`] or
//!    [`ANTHROPIC_ENDPOINT`] and says so in one line after the key.
//!    Either way it passes `pezate_config::ai::parse_endpoint` and is
//!    written as typed; no provider is written. Then asks the model
//!    (`pezate_config::ai::model_name_ok`): for 2, Enter alone takes
//!    [`ANTHROPIC_DEFAULT_MODEL`]; otherwise there is no default. One
//!    line then says where to change these later. Then the protection level
//!    (`flow::protection_level`): a level the current file declares is
//!    kept and said in one line; a declared line that is not one of the
//!    four names stops the setup before the key is asked
//!    (`protection_level_invalid`); otherwise the person types the number
//!    of one of the levels `pezate_config::level_offer` gives for the
//!    facts (`root_fs.type` btrfs and `tools.snapper`), each shown with
//!    one line on what it is and whether pezate applies changes at it.
//!    There is no default. The level goes into the configuration of the
//!    bundle as `host.protection_level`; it is not sent to the AI part,
//!    and the AI's proposal cannot name it;
//! 6. shows the consent screen: the endpoint's host, the model, one line
//!    per key of the facts with a fixed label ([`texts::FACT_LABELS`]),
//!    what else is sent (and that the AI part adds only the fixed public
//!    system prompt of `pezate-setup-ai`), and the provider's terms. `v` shows the exact
//!    bytes that are sent as the facts. Only `y` goes on; anything else
//!    sends nothing (`declined`);
//! 7. when less than [`ANSWER_TIMEOUT`] plus [`AFTER_ANSWER_MARGIN`] is
//!    left of [`FRONT_DEADLINE`], stops without sending anything (`too_little_time`); otherwise
//!    sends `AEND`, `AMOD`, `ALNG`, `AKEY`, `AFCT` in this order to the
//!    AI part, then `shutdown(SHUT_WR)`, and reads one frame back: `PROP`
//!    or `RFSD` (`pezate-setup-ai/1`, see [`frame`]), within
//!    [`ANSWER_TIMEOUT`]; before it, the AI part may send one `ARTY`
//!    (the first answer was not in the proposal's form and the same
//!    request goes once more), and the front then says so
//!    ([`texts::RETRY_LINE`]) and keeps waiting until the same end;
//! 8. on `RFSD`, checks its form again (the AI part may have been taken
//!    over) and shows only a well-formed code, through
//!    `pezate_render::ident`, and the way to configure by hand
//!    (`ai_refused`; the `STOP` frame then carries the code and the HTTP
//!    status, if any, as `ai_refused ai=<code>[ status=<nnn>]`,
//!    [`frame::stop_detail`], because the launcher clears the screen
//!    before its last line); on `PROP`, reads it again with
//!    `pezate_setup_proposal::read` (only `propose` is taken), merges all
//!    of its changes into the configuration (all or nothing; names are
//!    checked against the facts) and shows each change that makes a
//!    difference with the mark the machine decided from the values
//!    before and after (table A). The AI's summary and reasons are shown
//!    inside a frame labelled as untrusted text written by the AI model,
//!    through `pezate_render::line`; every value through
//!    `pezate_render::ident`.
//!    A change without a mark is included unless `n` is typed; a marked
//!    one (`[WIDEN]`, `[NARROW]`, `[LOWER]`, `[REMOVE]`) is left out
//!    unless `y` is typed. After the AI's changes, pezate adds one of its
//!    own, asked after them with its own question and no AI line:
//!    `allow.packages_all_security = true` (`[WIDEN]`), so that pezate
//!    plans and applies the security updates of every package and not
//!    only of those the AI named. It is not added when the configuration holds `true`
//!    already or the AI proposed it (`flow::own_all_security`);
//! 9. merges the chosen changes, runs `pezate_config::ai::check` and the
//!    structural diff (at most 20 lines the root screen asks one at a
//!    time: the marked ones and the protection level's line,
//!    [`flow::asked_count`]), shows the diff, and
//!    sends the bundle `pezate-setup-bundle/1` ([`bundle`]) to the
//!    launcher as `BNDL`; any stop sends `STOP` with a reason code of the
//!    closed list [`texts::stop::ALL`]. The launcher then stops every child and the root
//!    writer shows its own diff and asks again.
//!
//! The key goes to the AI part in `AKEY` and to the launcher in the
//! bundle's `ai_key` (the only way it reaches the root writer, which
//! places it); it is never shown, never written to a file or a log, and
//! never part of the facts, an error or the configuration. The front
//! writes no file and talks to no network.
//!
//! The dialogue is asked in lines ([`ui::LineUi`]) or, when `TERM` is
//! set and not `dumb` and the terminal is at least 80x24, on
//! full-screen pages ([`full::FullUi`]). It is one dialogue
//! ([`flow`]): a page changes how an answer is chosen, and the answer
//! goes through the checks, the limit of tries and the deadline of the
//! line form. On the pages the consent step marks "Do not send", the
//! key is shown only as one `*` for each character, Esc goes back one
//! page until the facts are sent (steps 3 to 6; answers kept, the
//! answers that depend on a changed one dropped, the key wiped when the
//! service or the endpoint changes). On the page of the changes (step
//! 8), Esc goes back to the consent page, at most [`AI_RENEW_MAX`]
//! times, after one question whose first choice stays on the page
//! (nothing is sent to the launcher while it is open): the AI part's
//! answer and everything made from it are dropped, the front closes its socket to that AI part and sends
//! `AINW` ([`frame::AI_AGAIN`]) to the launcher, which stops that AI
//! part, starts a new one and hands over the socket to it in `AISK`
//! ([`frame::AI_SOCKET`], [`real::receive_ai_socket`]); the consent is
//! asked again from "Do not send", and Send sends the request of step 7
//! again, to the new AI part. Before the bundle is sent the pages end
//! and the difference is written in line form, with no question: the
//! one typed `y` before anything is written is the root writer's.
//! When the AI service refuses the API key (`ai_unauthorized`, HTTP
//! 401 or 403), on the pages and while a new AI part can be started
//! (the same [`AI_RENEW_MAX`]), the refused key is wiped, a new AI part
//! is asked for in the same way, and the key's page asks for a new key
//! with the reason under its field; Enter alone stays there. Every
//! other answer is kept, and the consent is asked again from "Do not
//! send". Otherwise the setup ends as for any refusal.
//! Stopping (Ctrl-C) sends `STOP cancelled`.
//!
//! Deadlines: see [`FRONT_DEADLINE`] and [`ANSWER_TIMEOUT`].
//!
//! Behaviour taken from the manual pages only: prctl(2)
//! (`PR_SET_DUMPABLE`), execve(2), getrlimit(2), fstat(2), unix(7)
//! (`SCM_RIGHTS`), recvmsg(2) (`MSG_CMSG_CLOEXEC`), shutdown(2),
//! termios(3) (`ECHO`, `ECHONL`, `ICANON`, `ISIG`, `VMIN`, `VTIME`,
//! `tcflush`), tty_ioctl(4), poll(2),
//! getgroups(2).

// The terminal and socket traits answer `Err(())` on purpose: the caller
// maps each failure to one fixed stop code and shows nothing else (no
// errno text reaches the terminal or the launcher).
#![allow(clippy::result_unit_err)]

pub mod bundle;
pub mod facts;
pub mod flow;
pub mod frame;
pub mod full;
pub mod real;
pub mod secret;
pub mod term;
pub mod texts;
pub mod ui;

#[cfg(test)]
mod tests;

/// The package format the configuration is read with: the one the root
/// writer uses (`pezate_config::parse`).
pub const FORMAT: pezate_pkgver::Format = pezate_pkgver::Format::Deb;

/// The longest API key, in bytes.
pub const KEY_MAX: usize = 512;

/// How many refused answers to one question end the setup.
pub const TRIES: usize = 3;

/// The endpoint set when OpenAI is chosen from the menu. It is written
/// to the configuration as a typed endpoint is, and passes the same
/// `pezate_config::ai::parse_endpoint` and `pezate_config::ai::check`.
pub const OPENAI_ENDPOINT: &str = "https://api.openai.com/v1";

/// The endpoint set when Anthropic is chosen from the menu: its
/// OpenAI-compatible Chat Completions API. Checked as
/// [`OPENAI_ENDPOINT`] is.
pub const ANTHROPIC_ENDPOINT: &str = "https://api.anthropic.com/v1";

/// The model name taken when Anthropic is chosen and Enter alone is
/// typed at the model's question. The one place to change it; it passes
/// `pezate_config::ai::model_name_ok` like a typed name.
pub const ANTHROPIC_DEFAULT_MODEL: &str = "claude-sonnet-5-5";

/// How many times the front may ask the launcher for a new AI part
/// ([`frame::AI_AGAIN`]): each time the person goes back from the page
/// of the changes, the facts and the key are sent once more. The same
/// number as the launcher's own limit
/// (`pezate_setup_root::AI_RENEW_MAX`), which refuses one more.
pub const AI_RENEW_MAX: usize = 3;

/// The longest wait for the launcher's [`frame::AI_SOCKET`] after
/// [`frame::AI_AGAIN`] (and never past [`FRONT_DEADLINE`]): it stops
/// the old AI part, waits for it, starts the new one and checks it
/// (`pezate_setup_root::REAP_TIMEOUT` and
/// `pezate_setup_root::DUMPABLE_TIMEOUT`, 15 seconds in all).
pub const AI_RENEW_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The front's own end, counted from its start: no read of the
/// terminal or of the AI part's answer waits past it. Inside the
/// launcher's limit on the whole front (`pezate_setup_root::FRONT_TIMEOUT`,
/// 60 minutes, counted from before the front started) and the AI part's
/// wait for the first byte of the request
/// (`pezate_setup_ai::pipe::FIRST_BYTE_WAIT`, 60 minutes, counted from
/// after the front started), so the front stops by itself, with a
/// reason, before either gives up on it. A read that reaches it ends the
/// setup with `cancelled`.
pub const FRONT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(55 * 60);

/// The longest wait for the AI part's answer after the request was sent
/// (and never past [`FRONT_DEADLINE`]). Longer than the AI part's own
/// limits once the first byte arrived: the rest of the request
/// (`pezate_setup_ai::pipe::REQUEST_TIMEOUT`, 600 seconds; the front sends
/// it at once) and the calls to the model (`pezate_setup_ai::call::TOTAL`,
/// 150 seconds), so the AI part answers (or ends) first.
pub const ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(13 * 60);

/// The time the front still needs after the AI part's answer arrived:
/// reading the proposal again, showing it and the result screen (the
/// person's choices and the diff), and handing the bundle to the
/// launcher. Added to [`ANSWER_TIMEOUT`] when deciding whether enough of
/// [`FRONT_DEADLINE`] is left to send the request at all
/// (`too_little_time`), so that a slow answer does not leave the front
/// without time to finish. The person's own answers on the result
/// screen are still bounded by [`FRONT_DEADLINE`] (`cancelled`).
pub const AFTER_ANSWER_MARGIN: std::time::Duration = std::time::Duration::from_secs(2 * 60);
