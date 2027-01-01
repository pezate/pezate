// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The terminal under pezate's full-screen views.
//!
//! Three things, each as small as it can be:
//!
//! - [`Term`] and [`Lent`]: into the alternate screen and raw modes and
//!   back. The terminal is given back when the view ends, when it is
//!   dropped (so also when a panic unwinds) and, on the real terminal,
//!   by the panic hook before a panic's message is printed. Ctrl+C,
//!   Ctrl+Z and Ctrl+\ send no signal in raw mode: they arrive as keys
//!   and the view ends in the ordinary way. A signal from outside
//!   (`kill`) is not caught: the terminal may stay raw until `reset` is
//!   typed. [`TERMINAL_RESET`] also turns off mouse reporting,
//!   bracketed paste and the application modes of the cursor keys and
//!   the keypad.
//! - the key reader ([`Term::next_event`], [`keys`]): read(2) on the
//!   terminal's own descriptor, a sequence of at most 16 bytes, nothing
//!   for what it does not know, for what is cut short and for every
//!   reply of the terminal; a longer sequence takes the rest of its
//!   read with it; only a lone `CR` is Enter; a bracketed
//!   paste is swallowed to its end mark, however slowly it arrives,
//!   and is never keys. When the
//!   terminal is given back the reader and its bytes are gone, and the
//!   question in line form ([`Lent::confirm`]) reads the same
//!   descriptor after dropping what the terminal had received, again
//!   and again until the terminal is quiet; when it cannot drop the
//!   input, or text keeps streaming in, the answer is no. A decision
//!   that matters is asked only through [`Lent::confirm`].
//! - [`Text`] and [`frame`]: rows of text escaped by pezate-render,
//!   measured and broken by pezate-i18n, with no colour; with
//!   [`frame_marked`], parts of rows a caller marks are drawn in cyan
//!   or bold ([`Look`]), each followed by the reset of all attributes.
//!   [`TERMINAL_RESET`] resets them too, whenever the terminal is given
//!   back.
//!
//! Terminal behaviour is taken from termios(3), ioctl_tty(2),
//! console_codes(4), ECMA-48 and the xterm control sequences document
//! only.

mod device;
pub mod keys;
mod term;
mod text;

pub use device::{Device, Size, Tty};
pub use keys::Key;
pub use term::{
    can_full_screen, Event, Lent, Term, Typed, Waited, ENTER_QUIET, LINE_MAX, MIN_SIZE, PASTE_WAIT,
    QUIET_MAX, QUIET_WAIT, SEQUENCE_WAIT, TERMINAL_ENTER, TERMINAL_RESET,
};
pub use text::{frame, frame_marked, Look, Mark, Text, SGR_BOLD, SGR_CYAN, SGR_RESET};

#[cfg(test)]
mod tests;
