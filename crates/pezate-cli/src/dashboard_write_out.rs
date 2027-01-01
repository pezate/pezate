// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Writing a stored hand-off (Depth-B, prepared for a person to run) out
//! as files from the Menu of `pezate dashboard` (`Write it out as
//! files`): the same export as `pezate hand-off <plan_id> --out <dir>`.
//!
//! The drawing part is here; the writing part is the [`Writer`] the
//! `pezate` command gives, which calls the functions of `pezate
//! hand-off` ([`crate::hand_off::check_before_fetch`] and
//! [`crate::hand_off::export`], with the same request, the same files,
//! names and modes, and the same refusals of an unsafe or existing
//! destination). This module builds no request, reads no reply and
//! writes no file.
//!
//! # The way
//!
//! 1. Only from the Menu, for a plan the last `status` lists among its
//!    stored hand-offs. Opening it shows what `status` says of it
//!    (reasons, when it was stored, until when); the executor is not
//!    asked for its content (each fetch is an event in its audit log).
//! 2. The terminal is given back. When this process runs as root (its
//!    effective or its real uid is 0), [`AS_ROOT`] and back: nothing is
//!    asked or written.
//! 3. [`ABOUT`], then the folder is asked for in line form
//!    ([`pezate_term::Lent::ask_text`]: what was typed before the
//!    question is dropped, at most [`crate::hand_off::MAX_DEST`] bytes).
//!    An empty answer, or the end of input, goes back with nothing
//!    written ([`NOT_WRITTEN`]). A path that does not start with `/` (`~` included) is
//!    not taken ([`NOT_ABSOLUTE`]) and the question comes again: the
//!    folder the dashboard was started in would decide where it goes.
//! 4. The checks that need nothing fetched ([`Writer::before`], the
//!    command's `check_before_fetch`): a refused folder
//!    ([`DEST_UNSAFE`], [`DEST_EXISTS`]) is said with its code and the
//!    question comes again.
//! 5. The full path of the folder that will be created, then
//!    [`CREATE_ASK`] through [`pezate_term::Lent::confirm`] (what was
//!    typed before is dropped; only `y`, `Y` or `yes` is a yes, Enter
//!    alone is no). Any other answer: [`NOT_WRITTEN`], nothing fetched
//!    or written.
//! 6. On a yes, one [`Writer::write`]: the command's export, which
//!    checks the folder again, fetches the hand-off once and writes it.
//!    Its result is [`WRITTEN`] over the text `pezate hand-off` prints
//!    (where, the sha256 of `run.sh`, how to check and run it), left in
//!    line form to be copied, then the line to go back. A refusal is its
//!    text and code ([`refusal_line`]).
//!
//! Nothing here runs what was written, adds a right to run it, or
//! approves it: the screen only says where the files are.

use std::io;

use pezate_i18n::Lang;
use pezate_render::ident;
use pezate_term::{Device, Lent, Term, Text, Typed};

use crate::hand_off as ho;

/// What pezate does not do with a hand-off, before the folder is asked.
pub const ABOUT: &str = "pezate does not run this plan and makes no restore point for it. This writes its steps into a new folder, for you to read and run by hand.";
/// The question of the folder.
pub const ASK_DIR: &str = "Write into which folder? Give the full path of a folder that exists, is yours, and only you can write to (empty = go back):";
/// An answer that does not start with `/`.
pub const NOT_ABSOLUTE: &str = "Give the full path, starting with /.";
/// The question after the full path of the folder to create.
pub const CREATE_ASK: &str = "Create the folder above and write the files there?";
/// Any answer but a yes to [`CREATE_ASK`], and an empty answer to
/// [`ASK_DIR`].
pub const NOT_WRITTEN: &str = "Not written.";
/// The first line of the result.
pub const WRITTEN: &str = "Written. Nothing was run. Read run.sh and each step before you run them; pezate cannot undo what they do.";
/// [`ho::DEST_UNSAFE`].
pub const DEST_UNSAFE: &str = "This folder cannot be used. It must exist, belong to you, not be writable by others, and not be reached through a link. Use only letters, digits and . _ - / in the path.";
/// [`ho::DEST_EXISTS`].
pub const DEST_EXISTS: &str = "This plan was already written there. Nothing was replaced. Choose another folder, or remove the old one yourself.";
/// [`ho::WRITE_FAILED`].
pub const WRITE_FAILED: &str = "Writing failed part way. What was created has been removed. Check the free space, then try again.";
/// [`ho::CONFIG_STALE`].
pub const CONFIG_STALE: &str =
    "The settings changed after this plan was prepared, so it cannot be written out.";
/// [`ho::TEMPLATE_MISSING`].
pub const TEMPLATE_MISSING: &str = "This version cannot write out one of the steps in this plan.";
/// This process runs as root.
pub const AS_ROOT: &str =
    "Not available as root. Open the dashboard from your own account to write the files.";
/// Any other refusal of the checks of `pezate hand-off`.
pub const OTHER: &str = "Not written: pezate's own check of this plan failed ({code}).";

/// The key and English text of the fixed lines of this module that the
/// tables of `pezate-i18n` carry (under `dash.`).
pub const KEYED: &[(&str, &str)] = &[
    ("dash.hand_off_about", ABOUT),
    ("dash.hand_off_ask_dir", ASK_DIR),
    ("dash.hand_off_not_absolute", NOT_ABSOLUTE),
    ("dash.hand_off_create_ask", CREATE_ASK),
    ("dash.hand_off_not_written", NOT_WRITTEN),
    ("dash.hand_off_written", WRITTEN),
    ("dash.hand_off_dest_unsafe", DEST_UNSAFE),
    ("dash.hand_off_dest_exists", DEST_EXISTS),
    ("dash.hand_off_write_failed", WRITE_FAILED),
    ("dash.hand_off_config_stale", CONFIG_STALE),
    ("dash.hand_off_template_missing", TEMPLATE_MISSING),
    ("dash.hand_off_as_root", AS_ROOT),
    ("dash.hand_off_other", OTHER),
];

/// The ASCII words each translation of [`KEYED`] keeps as they are.
pub const VERBATIM: &[&str] = &["run.sh"];

/// `english` (a text of [`KEYED`]) in `lang`.
pub fn t(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

/// The writing part: the functions of `pezate hand-off`. The `pezate`
/// command gives the real one.
pub trait Writer {
    /// Whether this process runs as root: its effective or its real uid
    /// is 0.
    fn as_root(&self) -> bool;

    /// The checks of `pezate hand-off` that need nothing fetched
    /// ([`ho::check_before_fetch`] for the uid of this process): nothing
    /// is sent and nothing is written.
    fn before(&mut self, dest: &str, plan_id: &str) -> Result<(), ho::Failed>;

    /// The export of `pezate hand-off <plan_id> --out <dest>`
    /// ([`ho::export`], with the command's request and configuration):
    /// the text the command prints after writing.
    fn write(&mut self, dest: &str, plan_id: &str) -> Result<String, ho::Failed>;

    /// The state of the hand-off `plan_id` as one new `status` lists it
    /// among its hand-offs, `None` when it is not listed; the executor's
    /// error line when it could not be asked. No other request.
    fn hand_off_state(
        &mut self,
        plan_id: &str,
    ) -> Result<Option<pezate_ipc::hand_off::HandOffState>, String>;
}

impl Writer for super::approve::ReadOnly {
    fn as_root(&self) -> bool {
        match *self {}
    }
    fn before(&mut self, _: &str, _: &str) -> Result<(), ho::Failed> {
        match *self {}
    }
    fn write(&mut self, _: &str, _: &str) -> Result<String, ho::Failed> {
        match *self {}
    }
    fn hand_off_state(
        &mut self,
        _: &str,
    ) -> Result<Option<pezate_ipc::hand_off::HandOffState>, String> {
        match *self {}
    }
}

/// The text of a refusal of `pezate hand-off`, in `lang`, with its code
/// after it; an error of the fetch as it came.
pub fn refusal_line(f: &ho::Failed, lang: Lang) -> String {
    let code = match f {
        ho::Failed::Fetch(e) => return e.clone(),
        ho::Failed::Refused(s) => s.code,
    };
    let text = match code {
        ho::DEST_UNSAFE => DEST_UNSAFE,
        ho::DEST_EXISTS => DEST_EXISTS,
        ho::WRITE_FAILED => WRITE_FAILED,
        ho::CONFIG_STALE => CONFIG_STALE,
        ho::TEMPLATE_MISSING => TEMPLATE_MISSING,
        other => return pezate_i18n::subst(t(lang, OTHER), &[("code", &ident(other))]),
    };
    format!("{} ({code})", t(lang, text))
}

/// Whether the question of the folder comes again after `f`: a folder
/// refused by the checks made before anything is fetched.
fn ask_again(f: &ho::Failed) -> bool {
    matches!(f, ho::Failed::Refused(s) if s.code == ho::DEST_UNSAFE || s.code == ho::DEST_EXISTS)
}

/// Write `text` in line form, each line folded at the width of the line
/// form.
fn write_folded<D: Device>(lent: &mut Lent<D>, text: &str) -> io::Result<()> {
    for line in text.lines() {
        for l in pezate_i18n::wrap(line, pezate_i18n::WRAP_WIDTH, &[]) {
            lent.write_line(&Text::own(&l))?;
        }
    }
    Ok(())
}

/// Ask for the folder until it passes [`Writer::before`]: the folder, or
/// `None` to go back (an empty answer or the end of input, after
/// [`NOT_WRITTEN`]; another refusal, said before).
fn ask_dest<D: Device, W: Writer>(
    lent: &mut Lent<D>,
    w: &mut W,
    plan_id: &str,
    lang: Lang,
) -> io::Result<Option<String>> {
    let ask = Text::own(t(lang, ASK_DIR));
    loop {
        let dest = match lent.ask_text(&ask, ho::MAX_DEST) {
            Typed::Gone => {
                write_folded(lent, t(lang, NOT_WRITTEN))?;
                return Ok(None);
            }
            Typed::TooLong => {
                let f = ho::Failed::Refused(crate::Stop {
                    code: ho::DEST_UNSAFE,
                });
                write_folded(lent, &refusal_line(&f, lang))?;
                continue;
            }
            Typed::Line(l) => l.trim().to_string(),
        };
        if dest.is_empty() {
            write_folded(lent, t(lang, NOT_WRITTEN))?;
            return Ok(None);
        }
        if !dest.starts_with('/') {
            write_folded(lent, t(lang, NOT_ABSOLUTE))?;
            continue;
        }
        match w.before(&dest, plan_id) {
            Ok(()) => return Ok(Some(dest)),
            Err(f) => {
                write_folded(lent, &refusal_line(&f, lang))?;
                if !ask_again(&f) {
                    return Ok(None);
                }
            }
        }
    }
}

/// Write the hand-off `plan_id` out as files on `term` (see the module).
/// The texts in `lang`.
pub fn write_out<D: Device, W: Writer>(
    term: Term<D>,
    w: &mut W,
    plan_id: &str,
    lang: Lang,
) -> io::Result<Term<D>> {
    // From here the terminal is in line form: no key reader exists.
    let mut lent = term.hand_back()?;
    if w.as_root() {
        write_folded(&mut lent, t(lang, AS_ROOT))?;
        return super::approve::finish(lent, lang);
    }
    write_folded(&mut lent, t(lang, ABOUT))?;
    let Some(dest) = ask_dest(&mut lent, w, plan_id, lang)? else {
        return super::approve::finish(lent, lang);
    };
    // The whole path of what is created, as one literal word.
    lent.write_line(&Text::own(&format!(
        "    {}",
        ident(&ho::folder_of(&dest, plan_id))
    )))?;
    if !lent.confirm(t(lang, CREATE_ASK)) {
        write_folded(&mut lent, t(lang, NOT_WRITTEN))?;
        return super::approve::finish(lent, lang);
    }
    match w.write(&dest, plan_id) {
        Ok(text) => {
            write_folded(&mut lent, t(lang, WRITTEN))?;
            // The text of the command as it is, not folded: its lines
            // are to be copied.
            for l in text.lines() {
                lent.write_line(&Text::own(l))?;
            }
        }
        Err(f) => write_folded(&mut lent, &refusal_line(&f, lang))?,
    }
    super::approve::finish(lent, lang)
}
