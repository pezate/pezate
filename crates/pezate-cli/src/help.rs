// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate help`: the usage text, a blank line, then [`MORE`]: how to set
//! pezate up, upgrade it and remove it. English only. It reads nothing,
//! needs no root and does not connect to the executor. `pezate --help`
//! is not this: it stays the usage text alone.
//!
//! The last line of `install_pezate.sh` points here
//! ([`crate::install_message::NEXT_DETAILS`]), and the three paths under
//! "Remove" are the ones that script adds (its `fixed_paths`; a test
//! keeps them equal).

/// What `pezate help` prints after the usage text and a blank line.
pub const MORE: &str = "Set up:
  Run pezate (or pezate setup) in a terminal as your normal user.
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

/// The whole text of `pezate help` for the usage text `usage`, with its
/// final newline.
pub fn text(usage: &str) -> String {
    format!("{usage}\n\n{MORE}\n")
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
}
