// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Built-in translation tables for the setup screens.
//!
//! English is the master: each crate keeps its English texts as Rust
//! constants, and a table only holds translations, looked up by key.
//! [`tr`] returns the translation when the table has one and the English
//! constant otherwise, so a missing key, or a whole table that could not
//! be read, shows English and never stops the program.
//!
//! The tables are compiled into the binary (`include_str!`) and read once,
//! on first use. Nothing is read from the file system at run time.
//!
//! # Table format
//!
//! UTF-8, lines ended by LF. Each line is one of:
//!
//! - empty;
//! - a comment, starting with `#`;
//! - an entry `key = text`: the key is `[a-z][a-z0-9_.]{0,63}`, then
//!   exactly one space, `=` and one space, then the text, which is not
//!   empty and runs to the end of the line. There are no escapes and no
//!   continuation lines.
//!
//! In a text, `{` and `}` appear only in placeholders `{name}`, where the
//! name is `[a-z_]{1,16}`. A text may not hold control characters (C0
//! including TAB and CR, DEL, C1), U+2028 or U+2029, invisible or
//! direction-changing characters, or the characters in
//! [`AMBIGUOUS_WIDTH`]. A table with a duplicate key or any line that
//! breaks these rules is dropped as a whole, so that language shows
//! English.
//!
//! [`width`] counts terminal columns of a table text, from the East Asian
//! Width property of Unicode Standard Annex #11.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::sync::OnceLock;

mod ucd;

/// A language of the setup screens. The closed list matches the language
/// values the setup passes between its programs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Lang {
    /// English, the master texts.
    #[default]
    En,
    /// Chinese.
    Zh,
    /// French.
    Fr,
    /// German.
    De,
    /// Spanish.
    Es,
    /// Japanese.
    Ja,
    /// Korean.
    Ko,
    /// Another language; the fixed texts are shown in English.
    Other,
}

impl Lang {
    /// Every language, in the order of the setup's language list.
    pub const ALL: [Lang; 8] = [
        Lang::En,
        Lang::Zh,
        Lang::Fr,
        Lang::De,
        Lang::Es,
        Lang::Ja,
        Lang::Ko,
        Lang::Other,
    ];

    /// The language value: `en`, `zh`, `fr`, `de`, `es`, `ja`, `ko` or
    /// `other`.
    pub fn tag(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Zh => "zh",
            Lang::Fr => "fr",
            Lang::De => "de",
            Lang::Es => "es",
            Lang::Ja => "ja",
            Lang::Ko => "ko",
            Lang::Other => "other",
        }
    }

    /// The language for an exact value from the closed list, or `None`.
    pub fn from_tag(tag: &str) -> Option<Lang> {
        Lang::ALL.into_iter().find(|l| l.tag() == tag)
    }

    /// The language of the locale variables `LC_ALL`, `LC_MESSAGES` and
    /// `LANG`, given as they are in the environment (`None` when unset).
    /// Total: every input gives a language, and nothing but the choice of
    /// a built-in table is taken from the values.
    ///
    /// The first of the three that is set and not empty decides (POSIX
    /// Base Definitions 8.2: `LC_ALL` comes first, then the category's
    /// own variable, then `LANG`; an empty value counts as unset). That
    /// value gives English unless it is ASCII, at most
    /// [`LOCALE_MAX`] bytes and its codeset is UTF-8 (for example
    /// `.UTF-8`, `.utf8` or `.utf-8`; see [`LocaleCharset::Utf8`]); then its
    /// first two letters choose `zh`, `fr`, `de`, `es`, `ja` or `ko`, and
    /// anything else is English. `LANGUAGE` (a GNU extension) is not
    /// read. The same rule as `message_lang` in
    /// `packaging/install_pezate.sh`; a test keeps the two equal.
    pub fn from_locale(
        lc_all: Option<&OsStr>,
        lc_messages: Option<&OsStr>,
        lang: Option<&OsStr>,
    ) -> Lang {
        let Some(value) = locale_value(lc_all, lc_messages, lang) else {
            return Lang::En;
        };
        if locale_charset_of(Some(value)) != LocaleCharset::Utf8 {
            return Lang::En;
        }
        match value.as_encoded_bytes().get(..2) {
            Some(b"zh") => Lang::Zh,
            Some(b"fr") => Lang::Fr,
            Some(b"de") => Lang::De,
            Some(b"es") => Lang::Es,
            Some(b"ja") => Lang::Ja,
            Some(b"ko") => Lang::Ko,
            _ => Lang::En,
        }
    }

    /// The index of the built-in table, for the six translated languages.
    fn table_index(self) -> Option<usize> {
        match self {
            Lang::Zh => Some(0),
            Lang::Fr => Some(1),
            Lang::De => Some(2),
            Lang::Es => Some(3),
            Lang::Ja => Some(4),
            Lang::Ko => Some(5),
            Lang::En | Lang::Other => None,
        }
    }
}

/// The value of the locale variables that decides for messages: the
/// first of `LC_ALL`, `LC_MESSAGES` and `LANG` that is set and not
/// empty (POSIX Base Definitions 8.2), `None` when none is. The one
/// [`Lang::from_locale`] and [`locale_charset`] look at.
pub fn locale_value<'a>(
    lc_all: Option<&'a OsStr>,
    lc_messages: Option<&'a OsStr>,
    lang: Option<&'a OsStr>,
) -> Option<&'a OsStr> {
    [lc_all, lc_messages, lang]
        .into_iter()
        .flatten()
        .find(|v| !v.is_empty())
}

/// What the deciding locale value ([`locale_value`]) says about the
/// characters the terminal can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocaleCharset {
    /// None of the three variables is set (or all are empty).
    Unset,
    /// Exactly `C` or `POSIX`: the POSIX locale by name (locale(7)).
    Posix,
    /// ASCII, at most [`LOCALE_MAX`] bytes, with the codeset (the part
    /// after the first `.` and before any `@`, locale(7)) `utf8` or
    /// `utf-8` in any ASCII case: the only values [`Lang::from_locale`]
    /// takes a language from.
    Utf8,
    /// Any other value: a locale whose characters are not UTF-8, as far
    /// as pezate can tell, so only ASCII is written.
    Other,
}

/// [`LocaleCharset`] of the locale variables, given as they are in the
/// environment (`None` when unset).
pub fn locale_charset(
    lc_all: Option<&OsStr>,
    lc_messages: Option<&OsStr>,
    lang: Option<&OsStr>,
) -> LocaleCharset {
    locale_charset_of(locale_value(lc_all, lc_messages, lang))
}

fn locale_charset_of(value: Option<&OsStr>) -> LocaleCharset {
    let Some(value) = value else {
        return LocaleCharset::Unset;
    };
    let bytes = value.as_encoded_bytes();
    if bytes == b"C" || bytes == b"POSIX" {
        return LocaleCharset::Posix;
    }
    if bytes.len() <= LOCALE_MAX && bytes.is_ascii() && codeset_is_utf8(bytes) {
        return LocaleCharset::Utf8;
    }
    LocaleCharset::Other
}

/// Whether the codeset of a locale name is UTF-8. locale(7) writes a
/// name as `language[_territory][.codeset][@modifier]`, so the codeset
/// is what follows the first `.` of the part before any `@`. It is UTF-8
/// when it is `utf8` or `utf-8` in any ASCII case (`UTF-8`, `utf8`,
/// `UTF8`, `utf-8`); a name with no codeset is not UTF-8.
fn codeset_is_utf8(name: &[u8]) -> bool {
    let base = name.split(|&b| b == b'@').next().unwrap_or(name);
    let Some(dot) = base.iter().position(|&b| b == b'.') else {
        return false;
    };
    let codeset = &base[dot + 1..];
    codeset.eq_ignore_ascii_case(b"utf8") || codeset.eq_ignore_ascii_case(b"utf-8")
}

/// The longest value of a locale variable [`Lang::from_locale`] looks
/// at, in bytes; a longer one gives English.
pub const LOCALE_MAX: usize = 64;

/// The key prefixes of the tables, one per group of fixed texts. Each
/// group is checked by its owner with [`check_keyed`], which counts a
/// group's keys by its prefix, so no prefix may start with another; every
/// key of every table is under exactly one of them (both kept by tests).
/// A prefix with no key yet is a group whose texts are not translated
/// yet.
pub const PREFIXES: &[&str] = &[
    "entry.",
    "front.",
    "root.",
    "apply.",
    "install.",
    "cmd.",
    "key.",
    "status.",
    "check.",
    "list.",
    "audit.",
    "integrity.",
    "help.",
    "show.",
    "approve.",
    "rollback.",
    "keep.",
    "conf.",
    "policy.",
    "refusal.",
    "review.",
    "draw.",
    "screen.",
    "dash.",
];

/// The start of every line of the AI's explanation on the approval
/// screen. No fixed text of pezate, English or translated, starts with
/// it, so a translated line is never taken for one of those.
pub const REFERENCE_MARK: &str = "|";

/// The built-in table texts, in the order of [`Lang::table_index`].
const SOURCES: [&str; 6] = [
    include_str!("../zh.txt"),
    include_str!("../fr.txt"),
    include_str!("../de.txt"),
    include_str!("../es.txt"),
    include_str!("../ja.txt"),
    include_str!("../ko.txt"),
];

/// The translations of one language. An empty table shows English.
#[derive(Debug, Default)]
pub struct Table {
    entries: BTreeMap<&'static str, &'static str>,
}

/// The table of English and of `other`: no translations.
static ENGLISH: Table = Table {
    entries: BTreeMap::new(),
};

static TABLES: [OnceLock<Table>; 6] = [const { OnceLock::new() }; 6];

impl Table {
    /// The built-in table of `lang`, read on first use. English, `other`
    /// and a table that could not be read give the empty table.
    pub fn for_lang(lang: Lang) -> &'static Table {
        match lang.table_index() {
            None => &ENGLISH,
            Some(i) => TABLES[i].get_or_init(|| Table {
                entries: parse(SOURCES[i]).unwrap_or_default(),
            }),
        }
    }

    /// The translation for `key`, if the table has one.
    pub fn get(&self, key: &str) -> Option<&'static str> {
        self.entries.get(key).copied()
    }

    /// The translation for `key`, or `english` when there is none.
    pub fn tr<'a>(&self, key: &str, english: &'a str) -> &'a str {
        match self.get(key) {
            Some(text) => text,
            None => english,
        }
    }

    /// The keys of the table, sorted.
    pub fn keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.entries.keys().copied()
    }

    /// The number of translations.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table has no translations (English).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The text for `key` in `lang`: the translation when the built-in table
/// has one, else `english`.
pub fn tr<'a>(lang: Lang, key: &str, english: &'a str) -> &'a str {
    Table::for_lang(lang).tr(key, english)
}

/// Characters whose East Asian Width is A (ambiguous): a terminal may
/// draw them one or two columns wide, so the tables do not use them.
/// A small fixed list of the ones a translation would be likely to use;
/// keep it in step with `i18n_ambiguous_re` in ci/check.sh.
pub const AMBIGUOUS_WIDTH: &[(char, char)] = &[
    ('\u{00A7}', '\u{00A7}'), // section sign
    ('\u{00B0}', '\u{00B0}'), // degree sign
    ('\u{00B7}', '\u{00B7}'), // middle dot
    ('\u{00D7}', '\u{00D7}'), // multiplication sign
    ('\u{00F7}', '\u{00F7}'), // division sign
    ('\u{0391}', '\u{03A9}'), // Greek capital letters
    ('\u{03B1}', '\u{03C9}'), // Greek small letters
    ('\u{2013}', '\u{2014}'), // en dash, em dash
    ('\u{2018}', '\u{2019}'), // single quotation marks
    ('\u{201C}', '\u{201D}'), // double quotation marks
    ('\u{2020}', '\u{2021}'), // daggers
    ('\u{2026}', '\u{2026}'), // horizontal ellipsis
    ('\u{203B}', '\u{203B}'), // reference mark
    ('\u{2190}', '\u{2199}'), // arrows
    ('\u{25A0}', '\u{25A1}'), // black and white squares
    ('\u{25CB}', '\u{25CB}'), // white circle
    ('\u{25CF}', '\u{25CF}'), // black circle
    ('\u{2605}', '\u{2606}'), // black and white stars
];

/// Whether `c` may not appear in a table text: control characters (C0,
/// DEL, C1), the line and paragraph separators, invisible and
/// direction-changing characters, and [`AMBIGUOUS_WIDTH`].
pub fn forbidden_char(c: char) -> bool {
    let invisible = matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    );
    c.is_control()
        || invisible
        || AMBIGUOUS_WIDTH
            .iter()
            .any(|&(lo, hi)| (lo..=hi).contains(&c))
}

/// Whether `key` is `[a-z][a-z0-9_.]{0,63}`.
fn valid_key(key: &str) -> bool {
    let b = key.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.')
}

/// Whether `name` is a placeholder name, `[a-z_]{1,16}`.
fn valid_name(name: &str) -> bool {
    (1..=16).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

/// Whether every `{` and `}` in `text` belongs to a placeholder `{name}`.
fn valid_braces(text: &str) -> bool {
    let mut rest = text;
    while let Some(i) = rest.find(['{', '}']) {
        if rest[i..].starts_with('}') {
            return false;
        }
        let after = &rest[i + 1..];
        let Some(end) = after.find('}') else {
            return false;
        };
        if !valid_name(&after[..end]) {
            return false;
        }
        rest = &after[end + 1..];
    }
    true
}

/// Whether `text` may be a translation: not empty, no forbidden character
/// and only well-formed placeholders.
fn valid_text(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(forbidden_char) && valid_braces(text)
}

/// Read a table in the format of the crate documentation. Total: any
/// malformed line, or a key given twice, makes the whole table `None`.
pub fn parse(source: &str) -> Option<BTreeMap<&str, &str>> {
    let mut entries = BTreeMap::new();
    for line in source.split('\n') {
        if line.is_empty() || line.starts_with('#') {
            if line.chars().any(forbidden_char) {
                return None;
            }
            continue;
        }
        let (key, text) = line.split_once(" = ")?;
        if !valid_key(key) || !valid_text(text) {
            return None;
        }
        if entries.insert(key, text).is_some() {
            return None;
        }
    }
    Some(entries)
}

/// Replace each placeholder `{name}` in `template` with its value from
/// `values`, in a single pass: a value is copied as it is and never read
/// again for placeholders. A placeholder with no value, and any brace
/// that is not part of a placeholder, is kept as written. The values
/// should already be made safe for the terminal by the caller.
pub fn subst(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let value = after.find('}').and_then(|end| {
            let name = &after[..end];
            if !valid_name(name) {
                return None;
            }
            values
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| (*v, end))
        });
        match value {
            Some((v, end)) => {
                out.push_str(v);
                rest = &after[end + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The terminal columns of `text`: 2 for each character whose East Asian
/// Width (Unicode Standard Annex #11) is W or F, 1 for any other. Meant
/// for the table texts, whose characters are checked; text from outside
/// is counted on the safe side by its own caller.
pub fn width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

fn char_width(c: char) -> usize {
    let cp = u32::from(c);
    if cp < 0x1100 {
        return 1;
    }
    let wide = ucd::WIDE_OR_FULLWIDTH
        .binary_search_by(|&(lo, hi)| {
            if hi < cp {
                std::cmp::Ordering::Less
            } else if lo > cp {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok();
    if wide {
        2
    } else {
        1
    }
}

/// The text that starts every line written by the AI model. No fixed
/// text of pezate, English or translated, starts with it.
pub const AI_PREFIX: &str = "AI>";

/// The placeholder names whose values are numbers: in [`tr_line`] they
/// match ASCII digits only.
pub const NUMBER_NAMES: &[&str] = &["n", "m", "k", "count", "status"];

/// Whether `template` is `{name}` placeholders and literal text only,
/// and starts with literal text or with a number placeholder: the form
/// of a template that [`tr_line`] matches.
fn literal_head(template: &str) -> bool {
    if template.is_empty() || !valid_braces(template) {
        return false;
    }
    match template.strip_prefix('{') {
        None => true,
        Some(after) => after
            .split_once('}')
            .is_some_and(|(name, _)| NUMBER_NAMES.contains(&name)),
    }
}

/// The values of the placeholders of `template` when `text` has its
/// form, or `None`. The literal parts must appear in `text` as they are,
/// in order; each value is the shortest non-empty text up to the next
/// literal part (the last value runs to the end), and only ASCII digits
/// for a name of [`NUMBER_NAMES`]. Two placeholders next to each other
/// never match.
fn match_template<'t, 'x>(template: &'t str, text: &'x str) -> Option<Vec<(&'t str, &'x str)>> {
    if !literal_head(template) {
        return None;
    }
    let mut values = Vec::new();
    let mut rest_t = template;
    let mut rest_x = text;
    // The literal before the first placeholder.
    let first = rest_t.find('{').unwrap_or(rest_t.len());
    rest_x = rest_x.strip_prefix(&rest_t[..first])?;
    rest_t = &rest_t[first..];
    while let Some(after) = rest_t.strip_prefix('{') {
        let end = after.find('}')?;
        let name = &after[..end];
        rest_t = &after[end + 1..];
        let lit_end = rest_t.find('{').unwrap_or(rest_t.len());
        let literal = &rest_t[..lit_end];
        if literal.is_empty() && lit_end < rest_t.len() {
            return None;
        }
        let value = if literal.is_empty() {
            std::mem::take(&mut rest_x)
        } else {
            // The shortest non-empty value: search from the second byte.
            let start = rest_x.chars().next()?.len_utf8();
            let at = rest_x[start..].find(literal)? + start;
            let v = &rest_x[..at];
            rest_x = &rest_x[at + literal.len()..];
            v
        };
        if value.is_empty()
            || (NUMBER_NAMES.contains(&name) && !value.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        values.push((name, value));
        rest_t = &rest_t[lit_end..];
    }
    rest_x.is_empty().then_some(values)
}

/// The translation of `body` (a line without its indentation) when it
/// is one of the English texts of `keyed`, exactly or by the form of a
/// template; `nested` also translates each value that is itself one of
/// them (one level).
fn tr_body(table: &Table, keyed: &[(&str, &str)], body: &str, nested: bool) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    for (key, english) in keyed {
        if *english == body {
            return table.get(key).map(str::to_string);
        }
    }
    for (key, english) in keyed {
        if !english.contains('{') {
            continue;
        }
        let Some(values) = match_template(english, body) else {
            continue;
        };
        let translation = table.get(key)?;
        let shown: Vec<(&str, String)> = values
            .iter()
            .map(|(n, v)| {
                let v = if nested {
                    tr_body(table, keyed, v, false).unwrap_or_else(|| v.to_string())
                } else {
                    v.to_string()
                };
                (*n, v)
            })
            .collect();
        let pairs: Vec<(&str, &str)> = shown.iter().map(|(n, v)| (*n, v.as_str())).collect();
        return Some(subst(translation, &pairs));
    }
    None
}

/// One line of fixed English text as shown in `lang`. `keyed` holds the
/// `(key, English)` texts of one program; a line equal to one of them
/// (after its leading spaces, which are kept) shows the translation. A
/// line in the form of an English template with `{name}` placeholders
/// shows the translated template with the same values, each taken as it
/// appears in the line (already made safe for the terminal by the code
/// that wrote the English line) and translated itself when it is one of
/// the texts. Any other line, and every line in English or `other`, is
/// returned as it is. A template always starts with literal text, so a
/// line that starts with [`AI_PREFIX`] is never matched.
pub fn tr_line(lang: Lang, keyed: &[(&str, &str)], line: &str) -> String {
    let table = Table::for_lang(lang);
    if table.is_empty() {
        return line.to_string();
    }
    let body = line.trim_start_matches(' ');
    let indent = &line[..line.len() - body.len()];
    match tr_body(table, keyed, body, true) {
        Some(t) => format!("{indent}{t}"),
        None => line.to_string(),
    }
}

/// Whether `line` (after its leading spaces) is one of the English
/// texts of `keyed`, exactly or in the form of one of its templates: a
/// sentence of pezate's own, which [`tr_line`] translates and a screen
/// may wrap, and not a line of data (a diff's line, a value).
pub fn is_keyed(keyed: &[(&str, &str)], line: &str) -> bool {
    let body = line.trim_start_matches(' ');
    !body.is_empty()
        && keyed.iter().any(|(_, english)| {
            *english == body || (english.contains('{') && match_template(english, body).is_some())
        })
}

/// [`tr_line`] for each line of `text`, the line ends kept.
pub fn tr_text(lang: Lang, keyed: &[(&str, &str)], text: &str) -> String {
    if Table::for_lang(lang).is_empty() {
        return text.to_string();
    }
    text.split('\n')
        .map(|l| tr_line(lang, keyed, l))
        .collect::<Vec<_>>()
        .join("\n")
}

/// [`tr_line`], but a value is always copied as it appears in the line
/// and never translated itself, even when it equals one of the texts of
/// `keyed`. For lines whose values come from outside pezate (a code the
/// executor answered, a path, a name): only the fixed text around them
/// changes with the language.
pub fn tr_line_flat(lang: Lang, keyed: &[(&str, &str)], line: &str) -> String {
    let table = Table::for_lang(lang);
    if table.is_empty() {
        return line.to_string();
    }
    let body = line.trim_start_matches(' ');
    let indent = &line[..line.len() - body.len()];
    match tr_body(table, keyed, body, false) {
        Some(t) => format!("{indent}{t}"),
        None => line.to_string(),
    }
}

/// [`tr_line_flat`] for each line of `text`, the line ends kept.
pub fn tr_text_flat(lang: Lang, keyed: &[(&str, &str)], text: &str) -> String {
    if Table::for_lang(lang).is_empty() {
        return text.to_string();
    }
    text.split('\n')
        .map(|l| tr_line_flat(lang, keyed, l))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of `english` in `lang`, looked up by the English text in
/// `keyed`; `english` itself when it is not there or has no translation.
pub fn tr_en(lang: Lang, keyed: &[(&str, &'static str)], english: &'static str) -> &'static str {
    match keyed.iter().find(|(_, en)| *en == english) {
        Some((key, _)) => tr(lang, key, english),
        None => english,
    }
}

/// The placeholder names of `text`, sorted (with repeats).
pub fn placeholders(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find('{') {
        let after = &rest[i + 1..];
        match after.find('}') {
            Some(end) if valid_name(&after[..end]) => {
                out.push(&after[..end]);
                rest = &after[end + 1..];
            }
            _ => rest = after,
        }
    }
    out.sort_unstable();
    out
}

/// Check the texts of one program against the six tables, for its unit
/// tests. `prefix` is the program's key prefix (`"front."`), `keyed` its
/// `(key, English)` texts and `verbatim` the ASCII answer hints, marks,
/// paths and commands that must appear the same number of times in each
/// translation as in the English text. Every error found is returned.
///
/// The rules: the keys of `keyed` start with `prefix` and are unique, and
/// so are the English texts; no English text starts with [`AI_PREFIX`];
/// an English text with a placeholder starts with literal text; each
/// table has exactly the keys of `keyed` under `prefix`; in each
/// translation the placeholder names and their counts are those of the
/// English text, it does not start with [`AI_PREFIX`] (after spaces), it
/// ends with a space exactly when the English text does, and it holds
/// each of `verbatim` as often as the English text. Neither an English
/// text nor a translation starts with [`REFERENCE_MARK`] (after spaces),
/// and no translation is spaces only.
pub fn check_keyed(prefix: &str, keyed: &[(&str, &str)], verbatim: &[&str]) -> Vec<String> {
    check_keyed_in(prefix, keyed, verbatim, &Lang::ALL)
}

/// [`check_keyed`] for a group translated into `langs` only so far:
/// the table of each of `langs` has exactly the keys of `keyed` under
/// `prefix`, checked by the same rules, and the table of every other
/// language has none (it shows English).
pub fn check_keyed_in(
    prefix: &str,
    keyed: &[(&str, &str)],
    verbatim: &[&str],
    langs: &[Lang],
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut keys = std::collections::BTreeSet::new();
    let mut texts = std::collections::BTreeSet::new();
    for (key, english) in keyed {
        if !key.starts_with(prefix) || !valid_key(key) {
            errors.push(format!("{key}: not a key under {prefix}"));
        }
        if !keys.insert(*key) {
            errors.push(format!("{key}: given twice"));
        }
        if !texts.insert(*english) {
            errors.push(format!("{key}: the same English text as another key"));
        }
        if english.trim_start().starts_with(AI_PREFIX) {
            errors.push(format!("{key}: English starts with {AI_PREFIX}"));
        }
        if english.trim_start().starts_with(REFERENCE_MARK) {
            errors.push(format!("{key}: English starts with {REFERENCE_MARK}"));
        }
        if english.contains('{') && !literal_head(english) {
            errors.push(format!(
                "{key}: English template must start with text or a number placeholder"
            ));
        }
    }
    for lang in Lang::ALL {
        let table = Table::for_lang(lang);
        let Some(i) = lang.table_index() else {
            continue;
        };
        if table.is_empty() {
            errors.push(format!("{}: table {i} does not parse", lang.tag()));
            continue;
        }
        let have: std::collections::BTreeSet<&str> =
            table.keys().filter(|k| k.starts_with(prefix)).collect();
        if !langs.contains(&lang) {
            for k in &have {
                errors.push(format!(
                    "{}: {k} is not translated in this language yet",
                    lang.tag()
                ));
            }
            continue;
        }
        for k in keys.difference(&have) {
            errors.push(format!("{}: missing {k}", lang.tag()));
        }
        for k in have.difference(&keys) {
            errors.push(format!("{}: {k} is not a key of the program", lang.tag()));
        }
        for (key, english) in keyed {
            let Some(text) = table.get(key) else {
                continue;
            };
            let at = format!("{} {key}", lang.tag());
            if placeholders(text) != placeholders(english) {
                errors.push(format!("{at}: placeholders differ from English"));
            }
            if text.trim_start().starts_with(AI_PREFIX) {
                errors.push(format!("{at}: starts with {AI_PREFIX}"));
            }
            if text.trim_start().starts_with(REFERENCE_MARK) {
                errors.push(format!("{at}: starts with {REFERENCE_MARK}"));
            }
            if text.trim().is_empty() {
                errors.push(format!("{at}: spaces only"));
            }
            if text.ends_with(' ') != english.ends_with(' ') {
                errors.push(format!(
                    "{at}: ends with a space where English does not, or the other way"
                ));
            }
            for v in verbatim {
                let want = english.matches(v).count();
                let got = text.matches(v).count();
                if want != got {
                    errors.push(format!("{at}: {v:?} {got} times, English {want}"));
                }
            }
        }
    }
    errors
}

/// The widest line of the screens' own text, in terminal columns
/// ([`width`]): [`wrap`] breaks there, or at the terminal's width when
/// it is narrower (but never below [`WRAP_MIN`]).
pub const WRAP_WIDTH: usize = 72;

/// The narrowest width [`wrap_width`] gives.
pub const WRAP_MIN: usize = 40;

/// The width to wrap a screen's own text to for a terminal of `columns`
/// columns (`None` when it cannot tell): [`WRAP_WIDTH`], or the
/// terminal's width when it is narrower, but at least [`WRAP_MIN`].
pub fn wrap_width(columns: Option<usize>) -> usize {
    match columns {
        Some(c) if c < WRAP_WIDTH => c.max(WRAP_MIN),
        _ => WRAP_WIDTH,
    }
}

/// Characters that do not start a line (closing marks and the small
/// kana of Japanese, full-width and ASCII punctuation).
const NO_LINE_START: &str = "\u{3001}\u{3002}\u{ff0c}\u{ff0e}\u{ff1a}\u{ff1b}\u{ff01}\u{ff1f}\u{ff09}\u{300d}\u{300f}\u{3011}\u{3015}\u{3009}\u{300b}\u{ff5d}\u{ff3d}\u{30fb}\u{30fc}\u{3005}\u{3041}\u{3043}\u{3045}\u{3047}\u{3049}\u{3063}\u{3083}\u{3085}\u{3087}\u{308e}\u{30a1}\u{30a3}\u{30a5}\u{30a7}\u{30a9}\u{30c3}\u{30e3}\u{30e5}\u{30e7}\u{30ee}\u{30f5}\u{30f6}.,:;!?)]}%";

/// Characters that do not end a line (opening marks).
const NO_LINE_END: &str =
    "\u{ff08}\u{300c}\u{300e}\u{3010}\u{3014}\u{3008}\u{300a}\u{ff5b}\u{ff3b}([{";

/// Whether `c` is drawn two columns wide and may be broken around, as
/// the characters of Chinese and Japanese text are. Hangul is wide too,
/// but Korean is broken at its spaces, like the scripts with narrow
/// characters.
fn breaks_around(c: char) -> bool {
    let hangul =
        matches!(c, '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{AC00}'..='\u{D7A3}');
    !hangul && char_width(c) == 2
}

/// One unit of [`wrap`]: text that is never broken, the spaces before
/// it, and whether a line may end before it.
struct Atom<'a> {
    spaces: &'a str,
    text: &'a str,
    break_before: bool,
}

/// Cut `body` (a line without its indentation) into [`Atom`]s. Each
/// phrase of `keep` that appears in it is one atom.
fn atoms<'a>(body: &'a str, keep: &[&str]) -> Vec<Atom<'a>> {
    let mut out: Vec<Atom<'a>> = Vec::new();
    let mut i = 0;
    let mut spaces_from = 0;
    while i < body.len() {
        let rest = &body[i..];
        let Some(c) = rest.chars().next() else {
            break;
        };
        if c == ' ' {
            i += 1;
            continue;
        }
        let spaces = &body[spaces_from..i];
        let len = if let Some(k) = keep.iter().find(|k| !k.is_empty() && rest.starts_with(**k)) {
            k.len()
        } else if breaks_around(c) {
            c.len_utf8()
        } else {
            // A run of characters that are neither spaces nor broken
            // around, up to the start of a kept phrase.
            let mut end = 0;
            for (j, ch) in rest.char_indices() {
                if ch == ' '
                    || breaks_around(ch)
                    || (j > 0
                        && keep
                            .iter()
                            .any(|k| !k.is_empty() && rest[j..].starts_with(*k)))
                {
                    break;
                }
                end = j + ch.len_utf8();
            }
            end
        };
        let text = &body[i..i + len];
        let first = text.chars().next().unwrap_or(' ');
        let after_open = out
            .last()
            .and_then(|a| a.text.chars().last())
            .is_some_and(|l| NO_LINE_END.contains(l));
        let break_before = !out.is_empty()
            && !after_open
            && !NO_LINE_START.contains(first)
            && (!spaces.is_empty()
                || breaks_around(first)
                || out
                    .last()
                    .and_then(|a| a.text.chars().last())
                    .is_some_and(breaks_around));
        out.push(Atom {
            spaces,
            text,
            break_before,
        });
        i += len;
        spaces_from = i;
    }
    out
}

/// The indentation of the lines after the first: past the list mark
/// (`- `, `1) ` or `1  `) or the `[MARK]` that follows the first line's
/// indentation; else two more than an indented first line, and none
/// for a line that is not indented.
fn hanging_indent(line: &str) -> usize {
    let body = line.trim_start_matches(' ');
    let indent = line.len() - body.len();
    if body.starts_with("- ") {
        return indent + 2;
    }
    let digits = body.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
        let after = &body[digits..];
        if after.starts_with(") ") || after.starts_with("  ") {
            return indent + digits + 2;
        }
    }
    // A mark and its explanation (`[WIDEN]   lets ...`): under the
    // explanation.
    if body.starts_with('[') {
        if let Some(close) = body.find("]  ") {
            let pad = body[close + 1..].bytes().take_while(|b| *b == b' ').count();
            return indent + close + 1 + pad;
        }
    }
    // A `label: value` line (two spaces in) hangs two further in; a
    // note or a description indented deeper keeps its indentation.
    match indent {
        0 => 0,
        1..=3 => indent + 2,
        _ => indent,
    }
}

/// `line` broken into lines of at most `width` terminal columns
/// ([`width`]), at spaces and, in Chinese and Japanese text, between
/// characters, never before a closing mark nor after an opening one.
/// No word is broken: a command, a path, a code or a URL (anything
/// without a space) and each phrase of `keep` (commands with spaces)
/// stay whole, on a line of their own when they are wider than `width`.
/// The lines after the first hang under the text ([`hanging_indent`]).
/// A space at the end of `line` (a question's) is kept.
pub fn wrap(line: &str, width: usize, keep: &[&str]) -> Vec<String> {
    let body = line.trim_start_matches(' ');
    let indent = line.len() - body.len();
    let trimmed = body.trim_end_matches(' ');
    let tail = &body[trimmed.len()..];
    let cont = " ".repeat(hanging_indent(line));
    let list = atoms(trimmed, keep);
    let mut lines = Vec::new();
    let mut cur = line[..indent].to_string();
    let mut empty = true;
    let mut k = 0;
    while k < list.len() {
        // A chunk: the atom that may start a line and those glued to it.
        let mut end = k + 1;
        while end < list.len() && !list[end].break_before {
            end += 1;
        }
        let mut chunk = String::new();
        for (n, a) in list[k..end].iter().enumerate() {
            if n > 0 {
                chunk.push_str(a.spaces);
            }
            chunk.push_str(a.text);
        }
        let spaces = list[k].spaces;
        if !empty && self::width(&cur) + self::width(spaces) + self::width(&chunk) > width {
            lines.push(std::mem::replace(&mut cur, cont.clone()));
        } else if !empty {
            cur.push_str(spaces);
        }
        cur.push_str(&chunk);
        empty = false;
        k = end;
    }
    cur.push_str(tail);
    lines.push(cur);
    lines
}

/// `prompt` cut before its last sentence: the explanation (up to and
/// with the full stop that ends it, `. ` or the full-width `\u{3002}`)
/// and the question after it, which keeps its space at the end. `None`
/// when `prompt` is one sentence. A screen shows the explanation as a
/// paragraph and the question alone on the last line, the words as
/// they are.
pub fn split_question(prompt: &str) -> Option<(&str, &str)> {
    let body = prompt.trim_end_matches(' ');
    let ascii = body.rfind(". ").map(|i| (i + 1, i + 2));
    let wide = body.rfind('\u{3002}').map(|i| {
        let end = i + '\u{3002}'.len_utf8();
        (end, end)
    });
    let (head_end, tail_start) = match (ascii, wide) {
        (Some(a), Some(w)) => {
            if a.0 > w.0 {
                a
            } else {
                w
            }
        }
        (Some(a), None) => a,
        (None, Some(w)) => w,
        (None, None) => return None,
    };
    let head = &prompt[..head_end];
    let tail = prompt[tail_start..].trim_start_matches(' ');
    (!head.trim().is_empty() && !tail.trim().is_empty()).then_some((head, tail))
}

/// Whether `text` is the translation of a key line whose English text is
/// `english`: the English text itself, byte for byte, placeholders
/// included, then one space and the translation in parentheses, to the
/// end of the line (`Protection level: {value} (<translation>)`). The
/// translation is not empty or spaces only and holds no placeholder, so
/// every value is written once, in the English part and in its order.
/// An English text that is empty or ends with a space is never a key
/// line.
pub fn key_line_form(english: &str, text: &str) -> bool {
    if english.is_empty() || english.ends_with(' ') {
        return false;
    }
    text.strip_prefix(english)
        .and_then(|rest| rest.strip_prefix(" ("))
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|note| !note.trim().is_empty() && !note.contains(['{', '}']))
}

/// Check the key lines of one program, for its unit tests: the lines an
/// approver decides by, which keep their English text in every language.
/// `keyed` is the program's `(key, English)` list given to
/// [`check_keyed`] and `key_lines` the keys among them that are key
/// lines. Each of `key_lines` must be a key of `keyed`, named once, and
/// in each of the six tables its translation must start with the English
/// text itself, byte for byte, placeholders included, and go on with
/// the translation in parentheses and nothing else ([`key_line_form`]):
/// the English words and the values stay on the line in the same order.
/// Every error found is returned.
pub fn check_key_lines(keyed: &[(&str, &str)], key_lines: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    for (i, key) in key_lines.iter().enumerate() {
        if key_lines[..i].contains(key) {
            errors.push(format!("{key}: a key line given twice"));
        }
        let Some((_, english)) = keyed.iter().find(|(k, _)| k == key) else {
            errors.push(format!(
                "{key}: a key line that is not a key of the program"
            ));
            continue;
        };
        for lang in Lang::ALL {
            if lang.table_index().is_none() {
                continue;
            }
            match Table::for_lang(lang).get(key) {
                Some(text) if key_line_form(english, text) => {}
                Some(text) if text.starts_with(english) && !english.is_empty() => {
                    errors.push(format!(
                        "{} {key}: a key line must go on with the translation in parentheses",
                        lang.tag()
                    ))
                }
                Some(_) => errors.push(format!(
                    "{} {key}: a key line must start with the English text",
                    lang.tag()
                )),
                None => errors.push(format!("{}: missing {key}", lang.tag())),
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests;
