// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate install-message <lang>`: the next steps that
//! `install_pezate.sh` prints once pezate is installed, in a language.
//!
//! Not in the help: only `install_pezate.sh` runs it, with a language it
//! picked from the locale. The script itself is ASCII and English; for a
//! language other than English it asks the pezate it just installed for
//! these lines, and prints its own English ones when this fails. The
//! value is one of the closed list (`en zh fr de es ja ko other`);
//! anything else shows English. Nothing is read but the argument, and
//! nothing is written but the three lines, each a paragraph wrapped at
//! 72 columns ([`screen`]).

use pezate_i18n::Lang;

/// The first line; `{version}` is this pezate's version.
pub const INSTALLED: &str = "pezate {version} is installed.";

/// The second line: the guided setup.
pub const NEXT_RUN: &str = "Next: run pezate in a terminal as your normal user. It sets pezate \
     up and tells you if anything is left for you to do.";

/// The third line: the rest is in `pezate help` ([`crate::help`]).
pub const NEXT_DETAILS: &str = "Details (configure by hand, upgrades, removal): pezate help";

/// The key and English text of each line.
pub const KEYED: &[(&str, &str)] = &[
    ("install.installed", INSTALLED),
    ("install.next_run", NEXT_RUN),
    ("install.details", NEXT_DETAILS),
];

/// The ASCII texts each translation keeps as they are.
pub const VERBATIM: &[&str] = &["pezate help", "pezate {version}"];

/// The language for the argument: one of the closed list, else English.
pub fn lang_of(arg: &str) -> Lang {
    Lang::from_tag(arg).unwrap_or(Lang::En)
}

/// The three lines in `lang`, for this pezate's `version`.
pub fn lines(lang: Lang, version: &str) -> [String; 3] {
    let tr = |english: &'static str| pezate_i18n::tr_en(lang, KEYED, english);
    [
        pezate_i18n::subst(tr(INSTALLED), &[("version", version)]),
        tr(NEXT_RUN).to_string(),
        tr(NEXT_DETAILS).to_string(),
    ]
}

/// The commands with spaces that a wrapped line never breaks.
pub const KEEP_WHOLE: &[&str] = &["pezate help"];

/// What is printed: the three [`lines`] in `lang`, each wrapped by
/// `pezate_i18n::wrap` to `pezate_i18n::WRAP_WIDTH` columns (counted
/// with the width of each character) and an empty line between them.
/// `install_pezate.sh` prints its English lines wrapped the same way.
pub fn screen(lang: Lang, version: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in lines(lang, version).iter().enumerate() {
        if i > 0 {
            out.push(String::new());
        }
        out.extend(pezate_i18n::wrap(line, pezate_i18n::WRAP_WIDTH, KEEP_WHOLE));
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SCRIPT: &str = include_str!("../../../packaging/install_pezate.sh");

    const TRANSLATED: [Lang; 6] = [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko];

    /// Each of the six tables has exactly the `install.` keys, with the
    /// same placeholders and none starting with "AI>".
    #[test]
    fn every_language_has_exactly_the_install_keys() {
        let errors = pezate_i18n::check_keyed("install.", KEYED, VERBATIM);
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// English is the script's own lines, word for word and wrapped the
    /// same way: the script's English lines after the heading are
    /// [`screen`] in English.
    #[test]
    fn english_is_the_scripts_lines() {
        let next = &SCRIPT[SCRIPT.find("next_steps() {").unwrap()..];
        let next = &next[..next.find("\n}\n").unwrap()];
        let english = &next[next.find("    fi\n    if [ -n \"$now\" ]; then").unwrap()..];
        let said: Vec<String> = english
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("say \""))
            .map(|l| l.strip_suffix('"').unwrap().to_string())
            .collect();
        // The first line with the version, or without it when dpkg-query
        // gives none; then the same lines.
        let mut want = screen(Lang::En, "$now");
        want.insert(1, "pezate is installed.".to_string());
        assert_eq!(said, want);
    }

    /// Every language: three paragraphs, no line wider than 72 columns,
    /// `pezate help` whole on the last line.
    #[test]
    fn every_language_is_three_paragraphs_of_72_columns() {
        for lang in Lang::ALL {
            let s = screen(lang, "0.5.1");
            assert_eq!(s.iter().filter(|l| l.is_empty()).count(), 2, "{lang:?}");
            assert!(!s[0].is_empty() && !s.last().unwrap().is_empty());
            assert!(s.windows(2).all(|p| !(p[0].is_empty() && p[1].is_empty())));
            for l in &s {
                assert!(pezate_i18n::width(l) <= 72, "{lang:?}: {l}");
            }
            assert!(s.last().unwrap().ends_with("pezate help"), "{lang:?}");
        }
    }

    /// Anything but the closed list is English; `other` is English too.
    #[test]
    fn the_language_is_the_closed_list() {
        for tag in ["", "EN", "ja_JP.UTF-8", "jp", "ja ", "xx", "other", "en"] {
            assert_eq!(
                lines(lang_of(tag), "1.0"),
                lines(Lang::En, "1.0"),
                "{tag:?}"
            );
        }
        for lang in TRANSLATED {
            assert_eq!(lang_of(lang.tag()), lang);
        }
    }

    /// Every line is translated, keeps the version and "pezate help" (at
    /// the end of the last line), and none starts with "AI>".
    #[test]
    fn every_line_is_translated() {
        let english = lines(Lang::En, "0.5.1");
        for lang in TRANSLATED {
            let l = lines(lang, "0.5.1");
            for (t, e) in l.iter().zip(&english) {
                assert_ne!(t, e, "{lang:?}");
                assert!(!t.starts_with("AI>"), "{lang:?}: {t}");
            }
            assert!(l[0].contains("pezate 0.5.1"), "{lang:?}");
            assert!(l[2].ends_with("pezate help"), "{lang:?}");
        }
    }

    /// Both install paths end with the same last line in English: the
    /// script's own, and this command's; it names `pezate help`.
    #[test]
    fn both_paths_print_pezate_help_last() {
        let ours = lines(Lang::En, "0.5.1");
        assert!(ours[2].ends_with(": pezate help"));
        let script = SCRIPT
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("say \"Details"))
            .collect::<Vec<_>>();
        assert_eq!(script, [format!("say \"{}\"", ours[2])]);
        assert!(!SCRIPT.contains("INSTALL.md\""));
    }

    /// The Japanese lines (printed with `--nocapture`).
    #[test]
    fn the_japanese_lines() {
        for l in lines(Lang::Ja, env!("CARGO_PKG_VERSION")) {
            println!("{l}");
        }
    }
}
