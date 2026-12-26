// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Lines of a registry file, read with a bounded buffer: a line longer
//! than the cap is reported as too long and skipped to its end, so memory
//! stays at the cap however long the line is.

use std::io::BufRead;

/// One line, without its newline.
pub(crate) enum Line<'a> {
    /// A line of at most the cap.
    Ok(&'a [u8]),
    /// A line over the cap (its bytes are dropped).
    TooLong,
}

/// Call `f` for each line of `r`; a last line without a newline counts.
/// `f` returns false to stop early. A read error is returned as is.
pub(crate) fn for_each_line<R: BufRead>(
    mut r: R,
    max: usize,
    mut f: impl FnMut(Line<'_>) -> bool,
) -> std::io::Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut too_long = false;
    loop {
        let avail = match r.fill_buf() {
            Ok(a) => a,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            if too_long {
                f(Line::TooLong);
            } else if !buf.is_empty() {
                f(Line::Ok(&buf));
            }
            return Ok(());
        }
        let (chunk, newline) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (&avail[..i], true),
            None => (avail, false),
        };
        if !too_long {
            if buf.len().saturating_add(chunk.len()) > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let used = chunk.len() + usize::from(newline);
        r.consume(used);
        if newline {
            let go_on = if too_long {
                f(Line::TooLong)
            } else {
                f(Line::Ok(&buf))
            };
            buf.clear();
            too_long = false;
            if !go_on {
                return Ok(());
            }
        }
    }
}
