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
//!   a paste on a page of choices), the key behind it is not taken:
//!   the page is drawn again and the input dropped before the next
//!   key counts.
//! - **The program says where the cursor starts.** With one choice to
//!   make, the marked choice (`(*)`) is the one the cursor is on and
//!   Enter answers with it; for a page that decides something the
//!   program starts the cursor on the side on which nothing is sent
//!   or written. Boxes (`[x]`) are checked with Space only.
//! - **Read to the end first.** Enter and Space act only once the last
//!   row of the page was in the window; until then they scroll. A
//!   change of the size starts this again.
//! - **Nothing is cut off.** Text wider than the page goes on over more
//!   rows and a page longer than the window scrolls; `^` and `v` on
//!   the frame say that there is more.
//! - **Text written by an AI model is rows that start with `AI> `** at
//!   the left edge, as in line form ([`Block::Ai`]). It cannot be the
//!   band, the label of a choice, a key hint or the help: those take
//!   only texts of the program.
//! - **A secret is not shown,** not even its length, and the page
//!   keeps no copy of it ([`Sink`], [`Form::forget`]).
//! - **Stopping is one question.** Ctrl-C, Esc, Ctrl-D, Ctrl-Z and
//!   Ctrl-\ are keys here (the terminal is raw, none sends a signal):
//!   each opens a page that asks whether to stop, the cursor on going
//!   on (the one question whose cursor does not start on the side
//!   that stops: stopping loses the answers, going on loses nothing).
//!   Going on comes back to the step with its cursor where it started,
//!   and the Enter that answered is not a key of the step. Stopping
//!   ends the page with [`Stopped`]; the program writes nothing after
//!   it. In the help, Esc only closes the help.
//! - **While the terminal is smaller than 80x24** only a notice is
//!   shown and only the keys that stop are taken; what was chosen and
//!   typed so far is kept.
//!
//! A decision that matters most is not taken on a page at all:
//! [`Form::to_lines`] gives the terminal back and [`Form::confirm`]
//! asks in line form, where only a typed `y` is yes.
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

pub use form::{Block, Choice, Extra, Form, Page, Picked, Sink, Stopped, MAX_COLS};
pub use until::Until;

#[cfg(test)]
mod tests;
