// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The pages of the first-time setup on a full screen.
//!
//! A [`Form`] is the terminal of the setup in full-screen mode
//! (pezate-term). It shows one page at a time: a band with the step's
//! name, the text of the step, then choices with one to make
//! ([`Form::radio`]), boxes to check ([`Form::checks`]), a field
//! ([`Form::field`]) or nothing ([`Form::read`]), and under it the keys
//! that work. It decides nothing: the program asks, gets the choice
//! back, and checks it with the code that checks the answer typed in
//! line form.
//!
//! The rules every page keeps:
//!
//! - **Nothing typed before a page was shown answers it.** After a
//!   page is drawn, and after every change of the terminal's size, the
//!   input received so far is dropped. Pasted text is never keys
//!   (pezate-term), and only a lone Enter is Enter. When the key
//!   reader drops input (a sequence it does not know or one too long,
//!   a line end inside text, a paste on a page of choices), a key that
//!   came with it is not taken: the page is drawn again and the input
//!   dropped, and the first key pressed after that counts. Only the
//!   keys that stop (Ctrl-C and its kin) are taken right behind
//!   dropped input: they open the question before stopping.
//! - **The program says where the cursor starts.** With one choice to
//!   make, the marked choice (`(*)`) is the one the cursor is on and
//!   Enter answers with it; for a page that decides something the
//!   program starts the cursor on the side on which nothing is sent
//!   or written. Boxes (`[x]`) are checked with Space only.
//! - **Read to the end first.** Enter and Space act only once the last
//!   row of the page was in the window; until then they scroll. A
//!   change of the size starts this again.
//! - **Only what is seen is answered.** While the row of the cursor
//!   (or of the field) is outside the window, Enter and Space only
//!   bring it into the window: nothing is checked, chosen or answered.
//! - **Nothing is cut off.** Text wider than the page goes on over more
//!   rows and a page longer than the window scrolls; `^` and `v` on
//!   the frame say that there is more.
//! - **Text written by an AI model is rows that start with `AI> `** at
//!   the left edge, as in line form ([`Block::Ai`]). It cannot be the
//!   band, the label of a choice, a key hint or the help: those take
//!   only texts of the program.
//! - **A secret is shown only as `*`,** one for each character typed
//!   (and the count after them when they do not fit in the field). The
//!   page gets only that count from the [`Sink`], never a character of
//!   the secret, and keeps no copy of it ([`Shown::Stars`],
//!   [`Form::forget`]).
//! - **Stopping is one question.** Ctrl-C, Esc, Ctrl-D, Ctrl-Z and
//!   Ctrl-\ are keys here (the terminal is raw, none sends a signal):
//!   each opens a page that asks whether to stop, the cursor on going
//!   on (the one question whose cursor does not start on the side
//!   that stops: stopping loses the answers, going on loses nothing).
//!   Going on comes back to the step with its cursor where it started,
//!   and the Enter that answered is not a key of the step. Stopping
//!   ends the page with [`Stopped`]; the program writes nothing after
//!   it. In the help, Esc only closes the help.
//! - **Going back is Esc, where the program allows it**
//!   ([`Form::set_back`]): a lone Esc (told from the sequences that
//!   start with ESC by the key reader's short wait, and never one that
//!   came with dropped input) ends the page with [`Stopped`] and
//!   [`Form::went_back`]; nothing of the page is answered. The page
//!   gone back to is a new page: it drops what was typed before it was
//!   drawn. Elsewhere Esc asks before stopping, as above; while the
//!   program works ([`Form::poll_stop`]) it does nothing.
//! - **While the terminal is smaller than 80x24** only a notice is
//!   shown and only the keys that stop are taken; what was chosen and
//!   typed so far is kept.
//!
//! No page writes anything, and no page asks for a typed `y`: the one
//! question before anything is written is asked later by the root
//! part of the setup, in line form, after it dropped the input the
//! terminal had received. [`Form::to_lines`] gives the terminal back
//! (the input received so far is dropped, as pezate-term does) and
//! [`Form::write`] writes the last lines there; after that nothing is
//! read here.
//!
//! The frame is drawn with `+`, `-` and `|` only and no colour, so it
//! is the same in every locale and with `NO_COLOR`.
//!
//! [`Until`] ends a terminal at a set time, for a program whose whole
//! dialogue has a time limit.

mod form;
pub mod texts;
mod until;

#[cfg(any(test, feature = "fake"))]
pub mod fake;

pub use form::{
    BackAsk, Block, Choice, Extra, Form, Page, Picked, Shown, Sink, Stopped, DROP_LOOK, MAX_COLS,
};
pub use until::Until;

#[cfg(test)]
mod tests;
