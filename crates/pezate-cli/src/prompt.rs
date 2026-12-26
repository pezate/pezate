// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The yes/no questions of `pezate approve`, `pezate approve --dangerous`,
//! `pezate rollback` and `pezate keep`.
//!
//! Right before a question is shown, input that is already waiting on
//! the terminal (typed or pasted before the question appeared) is
//! discarded, so that it is not read as the answer to the
//! question. This is done with `tcflush(fd, TCIFLUSH)` as described in
//! POSIX (`tcflush(3)`), through `rustix::termios::tcflush`, and only
//! when the input is a terminal: input from a pipe or a file is read as
//! it is. When discarding fails, the question is asked all the same.

use std::io::{BufRead, IsTerminal, Write};

/// The input side of a question: whether it is a terminal, and how to
/// discard what is waiting on it.
pub trait Terminal {
    /// Is the input a terminal?
    fn is_terminal(&self) -> bool;
    /// Discard the input that was received but not yet read.
    fn discard_pending(&mut self) -> std::io::Result<()>;
}

/// The process's standard input.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stdin;

impl Terminal for Stdin {
    fn is_terminal(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn discard_pending(&mut self) -> std::io::Result<()> {
        rustix::termios::tcflush(std::io::stdin(), rustix::termios::QueueSelector::IFlush)
            .map_err(std::io::Error::from)
    }
}

/// Discard the input waiting on `term` when it is a terminal; nothing
/// otherwise. A failure is ignored: the question follows either way.
pub fn discard_pending_input(term: &mut impl Terminal) {
    if term.is_terminal() {
        let _ = term.discard_pending();
    }
}

/// Ask `question` with ` [y/N] ` after it on `out` and read one line from
/// `input`: yes for `y`, `Y` or `yes` (surrounding white space ignored),
/// no for anything else, at the end of input and on a read error. Input
/// waiting on `term` is discarded first ([`discard_pending_input`]).
pub fn ask(
    question: &str,
    term: &mut impl Terminal,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> bool {
    discard_pending_input(term);
    let _ = write!(out, "{question} [y/N] ");
    let _ = out.flush();
    let mut answer = String::new();
    if input.read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim(), "y" | "Y" | "yes")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A terminal or not, counting the discards; a discard can be made
    /// to fail.
    struct Fake {
        terminal: bool,
        fails: bool,
        discards: usize,
    }

    impl Fake {
        fn new(terminal: bool, fails: bool) -> Self {
            Fake {
                terminal,
                fails,
                discards: 0,
            }
        }
    }

    impl Terminal for Fake {
        fn is_terminal(&self) -> bool {
            self.terminal
        }

        fn discard_pending(&mut self) -> std::io::Result<()> {
            self.discards += 1;
            if self.fails {
                Err(std::io::Error::other("discard failed"))
            } else {
                Ok(())
            }
        }
    }

    fn run(term: &mut Fake, input: &str) -> (bool, String) {
        let mut out = Vec::new();
        let yes = ask(
            "Approve this procedure?",
            term,
            &mut Cursor::new(input),
            &mut out,
        );
        (yes, String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_terminal_is_flushed_once_before_the_question() {
        let mut t = Fake::new(true, false);
        let (yes, out) = run(&mut t, "y\n");
        assert!(yes);
        assert_eq!(t.discards, 1);
        assert_eq!(out, "Approve this procedure? [y/N] ");
    }

    #[test]
    fn input_that_is_not_a_terminal_is_not_flushed() {
        let mut t = Fake::new(false, false);
        let (yes, _) = run(&mut t, "yes\n");
        assert!(yes);
        assert_eq!(t.discards, 0);
        discard_pending_input(&mut t);
        assert_eq!(t.discards, 0);
    }

    #[test]
    fn a_failed_flush_still_asks() {
        let mut t = Fake::new(true, true);
        let (yes, out) = run(&mut t, "Y\n");
        assert!(yes);
        assert_eq!(t.discards, 1);
        assert_eq!(out, "Approve this procedure? [y/N] ");
        let mut t = Fake::new(true, true);
        assert!(!run(&mut t, "n\n").0);
    }

    /// Piped answers are read as before: one line per question, in order.
    #[test]
    fn piped_answers_are_read_line_by_line() {
        let mut t = Fake::new(false, false);
        let mut input = Cursor::new("y\n no \n  yes  \nY");
        let mut out = Vec::new();
        let answers: Vec<bool> = (0..5)
            .map(|i| ask(&format!("Approve step {i}?"), &mut t, &mut input, &mut out))
            .collect();
        assert_eq!(answers, vec![true, false, true, true, false]);
        assert_eq!(t.discards, 0);
        for (yes, s) in [
            (false, ""),
            (false, "\n"),
            (false, "yess\n"),
            (false, "N\n"),
        ] {
            assert_eq!(run(&mut Fake::new(false, false), s).0, yes, "{s:?}");
        }
    }
}
