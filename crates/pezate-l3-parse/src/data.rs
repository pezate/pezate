// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Data sections.
//!
//! The body of a here-document with a single-quoted delimiter
//! (`<<'EOF'`) never stays in the script. It becomes a data section, a
//! separate file `d1`, `d2`, ... of the procedure bundle, numbered in the
//! order of first reference in the canonical text; equal bodies share one
//! section. The bundle, data sections included, is what is signed. The
//! canonical script reads a section only as the standard input of the one
//! command the here-document belonged to (`v3` holds `/dev/null`):
//!
//! ```text
//! tee -- "${v1}" > "${v3}" < "${PEZATE_DATA}/d1"
//! cat > "${v2}" < "${PEZATE_DATA}/d2"
//! ```
//!
//! `PEZATE_DATA` is a readonly variable that the runner sets to the
//! directory of the data sections. A script may neither assign nor read
//! it (nor any other name starting with `PEZATE_`, which are kept for the
//! runner); the reference above is the only form, and only the canonical
//! form may hold it.
//!
//! The content of a section is data, never code: it is not lexed as shell
//! and passes only the character check of the whole input (printable
//! ASCII, tab and newline; no line continuation; lines up to
//! [`crate::MAX_LINE_BYTES`]), the size limit [`MAX_DATA_BYTES`] and the
//! count limit [`MAX_DATA_SECTIONS`]. Text in it that looks like
//! instructions is kept byte for byte.
//!
//! # Where a here-document may stand
//!
//! Only where the command reads its standard input as data and writes it
//! to a file, and nowhere that could interpret it:
//!
//! - `tee [-a|--append] [--] FILE... > /dev/null` with at least one file
//!   (not `-`), its standard output sent to `/dev/null` by exactly one
//!   `> /dev/null`: otherwise a copy of the
//!   data would reach the output of the run, the log and the planner's
//!   AI ([`Reason::TeeStdout`]);
//! - `cat` with no argument at all, with its output redirected to a file
//!   by `>` or `>>` (and not to the standard error by `>&2`).
//!
//! The command has exactly one input: one here-document and no `<`. It
//! stands alone in its pipeline (so `tee f <<'EOF' | x` cannot pass the
//! body on). Any other tool of the table, or a function of the script,
//! is [`Reason::HeredocTarget`] (unsupported); a builtin, a shell, an
//! interpreter or any command outside the table is
//! [`Reason::HeredocCommand`] (refused).
//!
//! # Where data may land
//!
//! Data written where the system reads it as code is code. Every file a
//! data section is written to must be an
//! absolute path known before the run, literal or a variable resolved to
//! literals ([`Reason::DataPathUnchecked`] otherwise). A path of
//! [`crate::DATA_REFUSED_PATHS`] is [`Reason::DataToCodePath`]; a path of
//! [`crate::DATA_FLAGGED_PATHS`] is accepted with the strong flag
//! [`crate::Flag::DataToCodePath`]. The destination of `cp`, `mv` and
//! `ln -s` is checked against the refused list too. The parser applies
//! these rules once every assignment of the script is known; the
//! extraction ([`crate::effects`]) applies the same code again.

use crate::ast::{Arg, FileRedir, Part, Redirect};
use crate::effects::DataId;
use crate::{chars, Limits, Pos, Reason, Rejection};

/// The most data sections a script may have (distinct bodies). The design
/// and the review give no number; this is the crate's choice.
pub const MAX_DATA_SECTIONS: usize = 32;

/// The largest data section, in bytes. The design and the review give no
/// number; this is the crate's choice (the whole input is limited to
/// [`crate::MAX_INPUT_BYTES`] anyway).
pub const MAX_DATA_BYTES: usize = 16 * 1024;

/// The variable that the runner sets, readonly, to the directory of the
/// data sections.
pub const DATA_VARIABLE: &str = "PEZATE_DATA";

/// The prefix of the names kept for the runner.
pub(crate) const RESERVED_PREFIX: &str = "PEZATE_";

/// Whether a variable name is kept for the runner.
pub(crate) fn is_reserved(name: &str) -> bool {
    name.starts_with(RESERVED_PREFIX)
}

/// One data section of a procedure bundle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DataSection {
    /// The number: `DataId(0)` is `d1`.
    pub id: DataId,
    /// The content: the lines of the here-document body, each with its
    /// newline (empty for an empty body).
    pub bytes: Vec<u8>,
}

impl DataSection {
    /// The file name in the bundle: `d1`, `d2`, ...
    pub fn name(&self) -> String {
        data_name(self.id)
    }
}

/// The file name of a data section: `d1` for `DataId(0)`.
pub fn data_name(id: DataId) -> String {
    format!("d{}", id.0 + 1)
}

/// Reads `/dN` (the part after `${PEZATE_DATA}` in a reference): `N`
/// without a leading zero, at most 9 digits.
pub(crate) fn parse_ref(s: &str) -> Option<DataId> {
    let n = s.strip_prefix("/d")?;
    if n.is_empty() || n.len() > 9 || n.starts_with('0') || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: usize = n.parse().ok()?;
    Some(DataId(n - 1))
}

/// Checks the content of one data section: size, characters and lines,
/// and that it is a sequence of whole lines (empty, or ending with a
/// newline), as the lexer gives a body. Positions are within the section.
pub(crate) fn check_section(bytes: &[u8], limits: &Limits) -> Result<(), Rejection> {
    if bytes.len() > limits.max_data_bytes {
        return Err(Rejection {
            reason: Reason::DataSectionTooLarge,
            pos: crate::Lines::new(bytes).pos(limits.max_data_bytes),
        });
    }
    chars::check_with(bytes, limits)?;
    if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
        return Err(Rejection {
            reason: Reason::NotCanonical,
            pos: crate::Lines::new(bytes).pos(bytes.len()),
        });
    }
    Ok(())
}

/// The data sections that a command reads.
pub(crate) fn data_ids(redirects: &[Redirect]) -> impl Iterator<Item = DataId> + '_ {
    redirects.iter().filter_map(|r| match r {
        Redirect::Data(id) => Some(*id),
        _ => None,
    })
}

/// Checks where a data section is the input of a command (see the module
/// documentation). `name` is the command name of a [`crate::SimpleCommand`]
/// (a tool, `exit` or `return`). A command without a data section passes.
pub(crate) fn feed_rule(name: &str, args: &[Arg], redirects: &[Redirect]) -> Result<(), Reason> {
    let count = data_ids(redirects).count();
    if count == 0 {
        return Ok(());
    }
    if !crate::tools::TOOLS.contains(&name) {
        return Err(Reason::HeredocCommand);
    }
    let reads_file = redirects.iter().any(|r| {
        matches!(
            r,
            Redirect::File {
                op: FileRedir::In,
                ..
            }
        )
    });
    if count > 1 || reads_file {
        return Err(Reason::HeredocTarget);
    }
    let ok = match name {
        "tee" => {
            let files: Vec<&crate::ast::Value> = args
                .iter()
                .filter_map(|a| match a {
                    Arg::Value(v) => Some(v),
                    _ => None,
                })
                .collect();
            let writes_files = !files.is_empty()
                && !files
                    .iter()
                    .any(|v| matches!(v.parts.as_slice(), [Part::Lit(s)] if s == "-"));
            if writes_files && !stdout_discarded(redirects) {
                return Err(Reason::TeeStdout);
            }
            writes_files
        }
        "cat" => {
            let to_file = redirects.iter().any(|r| {
                matches!(
                    r,
                    Redirect::File {
                        op: FileRedir::Out | FileRedir::Append,
                        ..
                    }
                )
            });
            let to_err = redirects.iter().any(|r| matches!(r, Redirect::OutToErr));
            args.is_empty() && to_file && !to_err
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Reason::HeredocTarget)
    }
}

/// The one file that `tee` must send its standard output to when it reads
/// a data section.
pub(crate) const NULL_DEVICE: &str = "/dev/null";

/// Whether the standard output of a command goes to `/dev/null` and
/// nowhere else: exactly one redirection of it, `> /dev/null` with the
/// path as one literal (`>>`, `>&2`, another file, a variable or a second
/// redirection do not count). `2>&1` and `2> FILE` may stand beside it.
fn stdout_discarded(redirects: &[Redirect]) -> bool {
    let mut out = redirects.iter().filter(|r| {
        matches!(
            r,
            Redirect::OutToErr
                | Redirect::File {
                    op: FileRedir::Out | FileRedir::Append,
                    ..
                }
        )
    });
    let first = out.next();
    let to_null = matches!(
        first,
        Some(Redirect::File { op: FileRedir::Out, target })
            if matches!(target.parts.as_slice(), [Part::Lit(s)] if s == NULL_DEVICE)
    );
    to_null && out.next().is_none()
}

/// A position for problems that belong to the data sections as a whole
/// rather than to a place in the script: the end of the script.
pub(crate) fn end_pos(script: &[u8]) -> Pos {
    crate::Lines::new(script).pos(script.len())
}
