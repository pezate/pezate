// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A strict deb822 reader (deb822(5), Debian Policy 5.1), stricter than
//! the format allows on purpose: anything this crate does not need to
//! accept is refused rather than guessed.
//!
//! - the text must be UTF-8 (the caller checks), without CR, NUL or any
//!   other control character than TAB;
//! - a field line is `Name: value`; the name is printable US-ASCII
//!   without space or colon and does not begin with `#` or `-`;
//! - a continuation line begins with a space or a TAB and has something
//!   else on it; a line of only spaces and TABs is refused (it is neither
//!   a separator nor a value);
//! - comment lines (`#`) are refused: `Release` and `Packages` files have
//!   none;
//! - stanzas are separated by one or more empty lines;
//! - a field name appears at most once per stanza, compared without
//!   regard to ASCII case (field names are case-insensitive).

/// Why the text is refused (a fixed word, for tests and logs).
pub type Bad = &'static str;

/// One field: its name as written, the value on the field line (trimmed),
/// and the continuation lines (with their leading space or TAB removed and
/// trailing spaces and TABs trimmed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field<'a> {
    /// The name as written.
    pub name: &'a str,
    /// The value on the first line.
    pub value: &'a str,
    /// The continuation lines.
    pub lines: Vec<&'a str>,
}

/// One stanza.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stanza<'a> {
    /// The fields, in order.
    pub fields: Vec<Field<'a>>,
}

impl<'a> Stanza<'a> {
    /// The field `name` (ASCII case-insensitive).
    pub fn get(&self, name: &str) -> Option<&Field<'a>> {
        self.fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// The single-line value of `name`: `Err` when it has continuation
    /// lines.
    pub fn single(&self, name: &str) -> Result<Option<&'a str>, Bad> {
        match self.get(name) {
            None => Ok(None),
            Some(f) if !f.lines.is_empty() => Err("multiline_value"),
            Some(f) => Ok(Some(f.value)),
        }
    }
}

/// Limits of one text.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most stanzas.
    pub max_stanzas: usize,
    /// Most fields in one stanza.
    pub max_fields: usize,
    /// Longest line in bytes.
    pub max_line: usize,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('#')
        && !name.starts_with('-')
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

/// Call `each` with every stanza of `text`, in order. Stops at the first
/// refusal, from the reader or from `each`.
pub fn for_each_stanza<'a, E>(
    text: &'a str,
    limits: Limits,
    mut each: impl FnMut(Stanza<'a>) -> Result<(), E>,
    bad: impl Fn(Bad) -> E,
) -> Result<usize, E> {
    if text
        .chars()
        .any(|c| (c.is_control() && c != '\t' && c != '\n') || c == '\u{feff}')
    {
        return Err(bad("control_character"));
    }
    let mut count = 0usize;
    let mut cur = Stanza::default();
    let body = text.strip_suffix('\n').unwrap_or(text);
    for line in body.split('\n') {
        if line.len() > limits.max_line {
            return Err(bad("line_too_long"));
        }
        if line.is_empty() {
            if !cur.fields.is_empty() {
                count += 1;
                if count > limits.max_stanzas {
                    return Err(bad("too_many_stanzas"));
                }
                each(std::mem::take(&mut cur))?;
            }
            continue;
        }
        let first = line.as_bytes()[0];
        if first == b' ' || first == b'\t' {
            let rest = line.trim_matches(|c| c == ' ' || c == '\t');
            if rest.is_empty() {
                return Err(bad("blank_continuation"));
            }
            match cur.fields.last_mut() {
                Some(f) => f.lines.push(rest),
                None => return Err(bad("continuation_without_field")),
            }
            continue;
        }
        if first == b'#' {
            return Err(bad("comment_line"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("no_colon"));
        };
        if !valid_name(name) {
            return Err(bad("bad_field_name"));
        }
        if cur.get(name).is_some() {
            return Err(bad("duplicate_field"));
        }
        if cur.fields.len() >= limits.max_fields {
            return Err(bad("too_many_fields"));
        }
        cur.fields.push(Field {
            name,
            value: value.trim_matches(|c| c == ' ' || c == '\t'),
            lines: Vec::new(),
        });
    }
    if !cur.fields.is_empty() {
        count += 1;
        if count > limits.max_stanzas {
            return Err(bad("too_many_stanzas"));
        }
        each(cur)?;
    }
    Ok(count)
}
