// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The character check. It runs over the whole input, comments
//! and here-document bodies included, before any lexing.

use crate::{Limits, Lines, Reason, Rejection};

/// Checks the characters, the size and the line lengths of `input`.
///
/// Accepted: printable ASCII (0x20 to 0x7e), tab and newline. Everything
/// else is refused: NUL, CR, other control characters, DEL and every byte
/// above 0x7f (so bidi controls, zero-width characters and look-alike
/// letters never get through). A backslash before a newline (line
/// continuation) is refused too. The first problem, by offset, is reported.
pub fn check_chars(input: &[u8]) -> Result<(), Rejection> {
    check_with(input, &Limits::DEFAULT)
}

pub(crate) fn check_with(input: &[u8], limits: &Limits) -> Result<(), Rejection> {
    if input.len() > limits.max_input {
        let at = limits.max_input;
        let lines = Lines::new(input.get(..at).unwrap_or(input));
        return Err(Rejection {
            reason: Reason::InputTooLarge,
            pos: lines.pos(at),
        });
    }
    let mut line = 1usize;
    let mut line_start = 0usize;
    for (i, &b) in input.iter().enumerate() {
        let reason = match b {
            b'\n' => {
                line += 1;
                line_start = i + 1;
                continue;
            }
            0 => Some(Reason::NulByte),
            b'\r' => Some(Reason::CarriageReturn),
            b'\t' => None,
            0x01..=0x1f | 0x7f => Some(Reason::ControlCharacter),
            0x80..=0xff => Some(Reason::NonAscii),
            b'\\' if input.get(i + 1) == Some(&b'\n') => Some(Reason::LineContinuation),
            _ => None,
        };
        let reason = match reason {
            Some(r) => Some(r),
            None if i - line_start >= limits.max_line => Some(Reason::LineTooLong),
            None => None,
        };
        if let Some(reason) = reason {
            return Err(Rejection {
                reason,
                pos: crate::Pos {
                    offset: i,
                    line,
                    column: i - line_start + 1,
                },
            });
        }
    }
    Ok(())
}
