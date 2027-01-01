// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The logic of the `pezate` command, separate from terminal and socket I/O
//! so it can be tested.
//!
//! The CLI does not trust the executor's description of a procedure. From the
//! bytes the executor returns it recomputes the procedure hash, the
//! transaction hash, the machine marks and the record to be signed, and
//! refuses to sign if any of them differ. What the human sees is rendered
//! here from the structured procedure, never from text the planner wrote
//! (which appears only in a separate, labelled reference section).

pub mod audit;
pub mod check;
pub mod check_now;
pub mod dashboard;
pub mod default_key;
pub mod diff;
pub mod hand_off;
pub mod help;
pub mod home_dir;
pub mod install_message;
pub mod integrity;
pub mod language;
pub mod list;
pub mod prompt;
pub mod refusal;
pub mod screen;
pub mod setup;
pub mod setup_exec;
pub mod sign;
pub mod status;

/// The subcommands `pezate` accepts; it refuses any other. A test keeps
/// `man/pezate.1` in step with this list.
pub const COMMANDS: &[&str] = &[
    "show",
    "approve",
    "reject",
    "rollback",
    "keep",
    "pause",
    "resume",
    "status",
    "list",
    "integrity",
    "hand-off",
    "check",
    "setup",
    "help",
];

/// The options `pezate` accepts; the parser refuses any other. A test
/// keeps `man/pezate.1` in step with this list.
pub const OPTIONS: &[&str] = &[
    "--key",
    "--socket",
    "--reason",
    "--dangerous",
    "--cancel",
    "--json",
    "--out",
    "--state",
];

/// `pezate --version`: `pezate <version> (preview, <commit>)`, the
/// commit from the build-time variable `PEZATE_BUILD_COMMIT`. No build
/// time is ever in it, so that the same source and commit build the same
/// bytes.
pub fn version() -> String {
    version_line(
        env!("CARGO_PKG_VERSION"),
        option_env!("PEZATE_BUILD_COMMIT"),
    )
}

/// [`version`] from its parts: the commit's first 12 characters when it is
/// 12 to 40 hexadecimal digits; otherwise (absent, empty or anything else)
/// the version alone, `pezate <version>`.
pub fn version_line(version: &str, commit: Option<&str>) -> String {
    match commit
        .filter(|c| (12..=40).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|c| c.get(..12))
    {
        Some(c) => format!("pezate {version} (preview, {c})"),
        None => format!("pezate {version}"),
    }
}

/// Why the CLI refused to go on. Stable codes; nothing echoes input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stop {
    /// Stable code.
    pub code: &'static str,
}

pub(crate) fn stop(code: &'static str) -> Stop {
    Stop { code }
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for Stop {}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod trial_tests;
