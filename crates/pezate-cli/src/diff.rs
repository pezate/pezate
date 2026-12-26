// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A line diff of a file step against the file as it is now, for reading
//! ease only. The whole new content is always shown as well; the diff never
//! replaces it.
//!
//! The CLI reads the current file itself, with the user's own permissions
//! (the executor never sends file contents: configuration may hold secrets).
//! The diff is shown only when what was read hashes to the step's
//! `before_sha256`, so it describes exactly the file the step will replace.

use pezate_render::block;

/// Largest table the diff will build (lines before times lines after).
const MAX_CELLS: usize = 4_000_000;

/// What the CLI found at a file step's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Current {
    /// Read, and it hashes to `before_sha256`.
    Matches(String),
    /// Nothing there, as expected for a new file.
    AbsentAsExpected,
    /// Something is there although the step creates a new file.
    ExistsUnexpectedly,
    /// Read, but it does not hash to `before_sha256`.
    Differs,
    /// Could not be read as this user.
    Unreadable,
}

/// Decide what to show for one file step, from what reading the path gave.
pub fn classify(before_sha256: Option<&str>, read: Result<Option<Vec<u8>>, ()>) -> Current {
    match (before_sha256, read) {
        (_, Err(())) => Current::Unreadable,
        (None, Ok(None)) => Current::AbsentAsExpected,
        (None, Ok(Some(_))) => Current::ExistsUnexpectedly,
        (Some(_), Ok(None)) => Current::Differs,
        (Some(h), Ok(Some(bytes))) => {
            if pezate_plan_model::hash_bytes(&bytes) != h {
                return Current::Differs;
            }
            match String::from_utf8(bytes) {
                Ok(s) => Current::Matches(s),
                Err(_) => Current::Unreadable,
            }
        }
    }
}

/// Split into lines on `\n` only, keeping `\r` (so CRLF and LF differ), and
/// note whether each line ended with a newline (only the last may not).
fn split(text: &str) -> Vec<(&str, bool)> {
    let mut out: Vec<(&str, bool)> = text.split('\n').map(|l| (l, true)).collect();
    match out.last_mut() {
        // The text ended with a newline: drop the empty piece after it.
        Some(("", _)) => {
            out.pop();
        }
        // The last line has no newline.
        Some((_, eol)) => *eol = false,
        None => {}
    }
    out
}

fn show(prefix: &str, line: (&str, bool)) -> String {
    let mut s = format!("{prefix}{}", block(line.0));
    if !line.1 {
        s.push_str("  [no newline at end of file]");
    }
    s
}

/// Lines of a unified-style diff (`  ` same, `- ` removed, `+ ` added),
/// every line rendered safe. `None` when the files are too large to diff.
pub fn lines(old: &str, new: &str) -> Option<Vec<String>> {
    let a = split(old);
    let b = split(new);
    let (n, m) = (a.len(), b.len());
    if n.saturating_mul(m) > MAX_CELLS {
        return None;
    }
    // Longest common subsequence lengths, from the end.
    let w = m + 1;
    let mut t = vec![0u32; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let v = if a.get(i) == b.get(j) {
                t.get((i + 1) * w + j + 1).copied().unwrap_or(0) + 1
            } else {
                let down = t.get((i + 1) * w + j).copied().unwrap_or(0);
                let right = t.get(i * w + j + 1).copied().unwrap_or(0);
                down.max(right)
            };
            if let Some(c) = t.get_mut(i * w + j) {
                *c = v;
            }
        }
    }
    let at = |i: usize, j: usize| t.get(i * w + j).copied().unwrap_or(0);
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x == y => {
                out.push(show("  ", *x));
                i += 1;
                j += 1;
            }
            (Some(x), Some(_)) if at(i + 1, j) >= at(i, j + 1) => {
                out.push(show("- ", *x));
                i += 1;
            }
            (Some(_), Some(y)) => {
                out.push(show("+ ", *y));
                j += 1;
            }
            (Some(x), None) => {
                out.push(show("- ", *x));
                i += 1;
            }
            (None, Some(y)) => {
                out.push(show("+ ", *y));
                j += 1;
            }
            (None, None) => break,
        }
    }
    Some(out)
}

/// The text shown under a file step.
pub fn describe(current: &Current, new: &str) -> String {
    match current {
        Current::Matches(old) => match lines(old, new) {
            Some(ls) => {
                let mut s = format!("{}:\n", pezate_render::heading::CURRENT_DIFF);
                for l in ls {
                    s.push_str("  ");
                    s.push_str(&l);
                    s.push('\n');
                }
                s
            }
            None => "the file is too large for a diff; judge by the full new content\n".into(),
        },
        Current::AbsentAsExpected => "new file (nothing at this path now)\n".into(),
        Current::ExistsUnexpectedly => {
            "WARNING: something exists at this path now; the executor will refuse this step\n"
                .into()
        }
        Current::Differs => {
            "WARNING: the current file is not the one this step expects; the executor will refuse this step\n".into()
        }
        Current::Unreadable => {
            "cannot read the current file as this user; judge by the full new content\n".into()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn diff_lines() {
        let old = "a\nb\nc\n";
        let new = "a\nB\nc\nd\n";
        assert_eq!(
            lines(old, new).unwrap(),
            ["  a", "- b", "+ B", "  c", "+ d"]
        );
        assert_eq!(lines("", "x\n").unwrap(), ["+ x"]);
        // CRLF and LF differ; a missing final newline shows.
        let crlf = lines("a\r\n", "a\n").unwrap();
        assert_eq!(crlf.len(), 2, "{crlf:?}");
        let eol = lines("a\n", "a").unwrap();
        assert_eq!(eol, ["- a", "+ a  [no newline at end of file]"]);
        let big = "x\n".repeat(3000);
        assert!(lines(&big, &big).is_none());
    }

    #[test]
    fn only_a_matching_file_is_diffed() {
        let body = b"listen 80;\n".to_vec();
        let h = pezate_plan_model::hash_bytes(&body);
        assert_eq!(
            classify(Some(&h), Ok(Some(body.clone()))),
            Current::Matches("listen 80;\n".into())
        );
        let other = pezate_plan_model::hash_bytes(b"x");
        assert_eq!(
            classify(Some(&other), Ok(Some(body.clone()))),
            Current::Differs
        );
        assert_eq!(classify(Some(&h), Ok(None)), Current::Differs);
        assert_eq!(classify(Some(&h), Err(())), Current::Unreadable);
        assert_eq!(classify(None, Ok(None)), Current::AbsentAsExpected);
        assert_eq!(classify(None, Ok(Some(body))), Current::ExistsUnexpectedly);
    }

    #[test]
    fn diff_text_is_rendered_safely() {
        let old = "a\n".to_string();
        let d = describe(&Current::Matches(old), "a\n\u{1b}[2Jb\u{202e}\n");
        assert!(!d.contains('\u{1b}'));
        assert!(!d.contains('\u{202e}'));
    }
}
