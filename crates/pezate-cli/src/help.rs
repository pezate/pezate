// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate help`: the usage text, a blank line, then [`MORE`]: how to set
//! pezate up, upgrade it and remove it. It needs no root and does not
//! connect to the executor. `pezate --help` is not this: it stays the
//! usage text alone.
//!
//! [`MORE`] is shown in the display language ([`crate::language`]), a
//! whole line at a time from the built-in tables ([`KEYED`]): each fixed
//! line is looked up by its English constant, and its indentation is
//! kept. The usage text and the command lines ([`COMMAND_LINES`]) are
//! the same in every language.
//!
//! The last line of `install_pezate.sh` points here
//! ([`crate::install_message::NEXT_DETAILS`]), and the three paths under
//! "Remove" are the ones that script adds (its `fixed_paths`; a test
//! keeps them equal).

use pezate_i18n::Lang;

/// The line of "Set up" that tells how to choose the display language
/// again.
pub const LANGUAGE_LINE: &str = "To change the language pezate shows, run pezate setup again.";

/// What `pezate help` prints after the usage text and a blank line, in
/// English.
pub const MORE: &str = "Set up:
  Run pezate (or pezate setup) in a terminal as your normal user.
  To change the language pezate shows, run pezate setup again.
  To configure by hand instead: edit /etc/pezate/pezate.toml with
  sudoedit, then run sudo pezate-config-apply. See pezate.toml(5)
  and pezate-config-apply(8).
  Automatic approval (optional): sudo pezate-config-apply --auto-policy. See pezate-config-apply(8).

Upgrade:
  sudo apt update && sudo apt upgrade

Remove:
  sudo apt purge pezate
  then remove the repository files the install script added:
  sudo rm /etc/apt/sources.list.d/pezate.sources /etc/apt/preferences.d/pezate /etc/apt/keyrings/pezate.gpg

More: man pezate, and INSTALL.md in the source or on the release page.";

/// The fixed lines of [`MORE`] the six tables translate under `help.`,
/// each without its indentation, with their English text. A sentence
/// that runs over several lines is translated line by line, so every
/// command and path stays on the line it is on in English.
pub const KEYED: &[(&str, &str)] = &[
    ("help.set_up", "Set up:"),
    (
        "help.run",
        "Run pezate (or pezate setup) in a terminal as your normal user.",
    ),
    ("help.language", LANGUAGE_LINE),
    (
        "help.by_hand_1",
        "To configure by hand instead: edit /etc/pezate/pezate.toml with",
    ),
    (
        "help.by_hand_2",
        "sudoedit, then run sudo pezate-config-apply. See pezate.toml(5)",
    ),
    ("help.by_hand_3", "and pezate-config-apply(8)."),
    ("help.upgrade", "Upgrade:"),
    ("help.remove", "Remove:"),
    (
        "help.remove_then",
        "then remove the repository files the install script added:",
    ),
    (
        "help.more",
        "More: man pezate, and INSTALL.md in the source or on the release page.",
    ),
];

/// The lines of [`MORE`] that are commands to type, without their
/// indentation: never translated.
pub const COMMAND_LINES: &[&str] = &[
    "sudo apt update && sudo apt upgrade",
    "sudo apt purge pezate",
    "sudo rm /etc/apt/sources.list.d/pezate.sources /etc/apt/preferences.d/pezate /etc/apt/keyrings/pezate.gpg",
];

/// The fixed lines of [`MORE`] that no table translates yet, without
/// their indentation: shown in English in every language until their
/// translations are written.
pub const NOT_TRANSLATED: &[&str] = &[
    "Automatic approval (optional): sudo pezate-config-apply --auto-policy. See pezate-config-apply(8).",
];

/// The ASCII texts each translation keeps as they are (checked by the
/// tests with `pezate_i18n::check_keyed`).
pub const VERBATIM: &[&str] = &[
    "pezate",
    "pezate setup",
    "/etc/pezate/pezate.toml",
    "sudo",
    "sudoedit",
    "sudo pezate-config-apply",
    "pezate.toml(5)",
    "pezate-config-apply(8)",
    "man pezate",
    "INSTALL.md",
];

/// The whole text of `pezate help` for the usage text `usage`, with its
/// final newline, in English.
pub fn text(usage: &str) -> String {
    text_in(Lang::En, usage)
}

/// [`text`] with [`MORE`] in `lang`. The usage text is not translated.
pub fn text_in(lang: Lang, usage: &str) -> String {
    format!("{usage}\n\n{}\n", more_in(lang))
}

/// [`MORE`] in `lang`: each line that is one of [`KEYED`] after its
/// leading spaces is replaced by its translation, the spaces kept; every
/// other line is written as it is.
pub fn more_in(lang: Lang) -> String {
    MORE.split('\n')
        .map(|line| {
            let body = line.trim_start_matches(' ');
            let indent = &line[..line.len() - body.len()];
            format!("{indent}{}", pezate_i18n::tr_en(lang, KEYED, body))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SCRIPT: &str = include_str!("../../../packaging/install_pezate.sh");

    /// The value the script gives `name` in `fixed_paths`.
    fn script_path(name: &str) -> &'static str {
        let body = SCRIPT.split("fixed_paths() {").nth(1).unwrap();
        let body = body.split('}').next().unwrap();
        body.lines()
            .find_map(|l| l.trim().strip_prefix(&format!("{name}=")))
            .unwrap()
    }

    /// The help names the three files the install script adds, in the
    /// order sources, prefs, keyring, as absolute paths.
    #[test]
    fn remove_names_the_scripts_three_paths() {
        let paths = ["sources", "prefs", "keyring"].map(script_path);
        for p in paths {
            assert!(p.starts_with("/etc/apt/"), "{p}");
        }
        let line = format!("  sudo rm {}", paths.join(" "));
        assert!(MORE.lines().any(|l| l == line), "{line}");
    }

    /// The help is the usage, a blank line, then the three parts.
    #[test]
    fn the_text_is_the_usage_then_the_three_parts() {
        let t = text("usage:\n  pezate x");
        assert!(t.starts_with("usage:\n  pezate x\n\nSet up:\n"));
        assert!(t.ends_with("on the release page.\n"));
        for head in ["Set up:", "Upgrade:", "Remove:"] {
            assert_eq!(MORE.lines().filter(|l| *l == head).count(), 1, "{head}");
        }
        assert!(MORE.is_ascii());
    }

    /// The setup's last screen says nothing on automatic approval; the
    /// help does, as the last line of "Set up".
    #[test]
    fn set_up_ends_with_the_line_on_automatic_approval() {
        let set_up = MORE.split("\n\nUpgrade:").next().unwrap();
        assert!(set_up.ends_with(
            "\n  Automatic approval (optional): sudo pezate-config-apply --auto-policy. \
             See pezate-config-apply(8)."
        ));
        assert_eq!(MORE.matches("--auto-policy").count(), 1);
    }

    /// The English text is the constant itself, whatever goes through
    /// the tables.
    #[test]
    fn english_is_the_constant() {
        assert_eq!(more_in(Lang::En), MORE);
        assert_eq!(more_in(Lang::Other), MORE);
        assert_eq!(text("u"), format!("u\n\n{MORE}\n"));
        assert_eq!(text_in(Lang::Other, "u"), text("u"));
    }

    /// The line on choosing the language again, word for word, in "Set
    /// up" right after the line on running pezate.
    #[test]
    fn the_language_line_is_in_set_up() {
        assert_eq!(
            LANGUAGE_LINE,
            "To change the language pezate shows, run pezate setup again."
        );
        let lines: Vec<&str> = MORE.lines().collect();
        assert_eq!(lines[0], "Set up:");
        assert_eq!(lines[2], format!("  {LANGUAGE_LINE}"));
        assert_eq!(MORE.matches(LANGUAGE_LINE).count(), 1);
    }

    /// Every line of the help is empty, a fixed line of [`KEYED`], a
    /// command of [`COMMAND_LINES`] or a line of [`NOT_TRANSLATED`], and
    /// each of those is a line of it.
    #[test]
    fn every_line_is_a_fixed_line_or_a_command() {
        let bodies: Vec<&str> = MORE.lines().map(|l| l.trim_start_matches(' ')).collect();
        for b in &bodies {
            let keyed = KEYED.iter().filter(|(_, en)| en == b).count();
            let command = COMMAND_LINES.iter().filter(|c| *c == b).count();
            let english = NOT_TRANSLATED.iter().filter(|c| *c == b).count();
            assert_eq!(keyed + command + english, usize::from(!b.is_empty()), "{b}");
        }
        for n in NOT_TRANSLATED {
            assert_eq!(bodies.iter().filter(|b| *b == n).count(), 1, "{n}");
            assert!(!KEYED.iter().any(|(_, en)| en == n), "{n}");
        }
        for (key, en) in KEYED {
            assert_eq!(bodies.iter().filter(|b| *b == en).count(), 1, "{key}");
        }
        for c in COMMAND_LINES {
            assert_eq!(bodies.iter().filter(|b| *b == c).count(), 1, "{c}");
            assert!(c.starts_with("sudo "), "{c}");
        }
    }

    /// Each of the six tables has exactly the `help.` keys of [`KEYED`],
    /// with the commands, paths and names of [`VERBATIM`] as often as in
    /// English.
    #[test]
    fn every_language_has_exactly_the_help_keys() {
        let errors = pezate_i18n::check_keyed("help.", KEYED, VERBATIM);
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// The fixed lines only the Japanese table translates for now; the
    /// other five tables carry their English text. Every `help.` key.
    const ENGLISH_BUT_JA: &[&str] = &[
        "Set up:",
        "Run pezate (or pezate setup) in a terminal as your normal user.",
        LANGUAGE_LINE,
        "To configure by hand instead: edit /etc/pezate/pezate.toml with",
        "sudoedit, then run sudo pezate-config-apply. See pezate.toml(5)",
        "and pezate-config-apply(8).",
        "Upgrade:",
        "Remove:",
        "then remove the repository files the install script added:",
        "More: man pezate, and INSTALL.md in the source or on the release page.",
    ];

    /// In each translated language every fixed line changes (in Japanese;
    /// in the other five only the lines outside [`ENGLISH_BUT_JA`]), the
    /// command lines, the lines of [`NOT_TRANSLATED`], the blank lines
    /// and the indentation do not, and the usage text stays as given.
    #[test]
    fn the_help_follows_the_language() {
        let english: Vec<&str> = MORE.split('\n').collect();
        for tag in ["zh", "fr", "de", "es", "ja", "ko"] {
            let lang = Lang::from_tag(tag).unwrap();
            let more = more_in(lang);
            let shown: Vec<&str> = more.split('\n').collect();
            assert_eq!(shown.len(), english.len(), "{tag}");
            for (en, tr) in english.iter().zip(&shown) {
                let body = en.trim_start_matches(' ');
                let indent = en.len() - body.len();
                let english_here = lang != Lang::Ja && ENGLISH_BUT_JA.contains(&body);
                if body.is_empty()
                    || COMMAND_LINES.contains(&body)
                    || NOT_TRANSLATED.contains(&body)
                    || english_here
                {
                    assert_eq!(tr, en, "{tag}");
                } else {
                    assert_ne!(tr, en, "{tag}");
                    assert_eq!(&tr[..indent], &en[..indent], "{tag}");
                    assert!(!tr[indent..].starts_with(' '), "{tag}: {tr}");
                }
            }
            let t = text_in(lang, "usage:\n  pezate x");
            assert_eq!(t, format!("usage:\n  pezate x\n\n{more}\n"));
        }
    }
}
