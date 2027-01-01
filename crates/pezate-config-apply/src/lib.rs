// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-config-apply`: generate the polkit rules that let `pezate-exec`
//! restart and reload the allow-listed units, stop those of them that are
//! not protected-stop units (`pezate-unit-policy`), and start the
//! health-check units, from `/etc/pezate/pezate.toml`.
//!
//! Installed as `/usr/sbin/pezate-config-apply`. Root types
//! `sudo pezate-config-apply` after changing the configuration. The package
//! scripts never run it at first install. On upgrade they run
//! `pezate-config-apply --only-if-unchanged`, and only when a previous apply
//! left `/etc/pezate/polkit-applied`, so an upgrade can refresh the rules for
//! a new template but never grants units the administrator has not applied.
//!
//! What it does:
//!
//! 1. refuses unless the effective uid is 0, and refuses any argument
//!    other than the documented ones;
//! 2. reads `/etc/pezate/pezate.toml` (no link, root-owned, not writable
//!    by group or others, readable by group and others: it is
//!    `root:root 0644` and never holds a secret; another mode is
//!    `config_invalid` with `config_not_world_readable`) and validates it
//!    with `pezate_config::parse` (a secret in it is `secret_in_config`),
//!    the same validation as the executor; with `[notify] webhook = true`
//!    it also reads and checks the webhook's URL and key files exactly as
//!    the notifier does (`pezate_config::secret_file::load_webhook`: root's,
//!    group `pezate-notify` looked up in `/etc/group`, mode 0640 or
//!    stricter, no link, the URL's host allowed, the key long enough), and
//!    refuses a broken setup as `config_invalid` with the check's code and
//!    the field of the file (`notify.webhook_url_file` or
//!    `notify.webhook_key_file`); not on the `--only-if-unchanged`
//!    upgrade path, which only refreshes the rules;
//! 3. reads the template `/usr/share/pezate/polkit/pezate-config.rules.in`,
//!    checks its `pezate-template-version:` line against
//!    [`pezate_config::applied::TEMPLATE_VERSION`], checks that each
//!    placeholder occurs exactly once, checks every value again, replaces
//!    each placeholder with a JSON array written by `serde_json`, and
//!    refuses a result in which `@PEZATE_` remains;
//! 4. writes `/etc/polkit-1/rules.d/50-pezate.rules` and then
//!    `/etc/pezate/polkit-applied` atomically, root:root 0644 (see
//!    [`fsio`]); it never creates `/etc/polkit-1/rules.d`, and accepts
//!    it only in one of two shapes, root's or the system user
//!    `polkitd`'s, under a root-owned `/etc/polkit-1` (see [`rules_dir`]);
//!    only the `polkitd` shape is printed and kept in the record (format
//!    3); a root-owned directory gives the format 2 record and output of
//!    earlier releases, byte for byte (`recorded_rules_dir_owner`; the output
//!    but the lines on the executor's restart, see below);
//! 5. with `--needrestart-list-only` only, also writes
//!    `/etc/needrestart/conf.d/pezate.conf` (list-only mode), the same way.
//!
//! After a write it asks the running executor, read only, for the hash
//! of the configuration it loaded at its start and whether a procedure
//! is running (`status` on [`EXECUTOR_ADMIN_SOCKET`]). When that hash
//! differs from the file just read, the condition of
//! `executor_config_stale` in `pezate status`, it offers to restart the
//! executor: a question on the terminal, asked only when standard input
//! and output are both terminals and no procedure is running, and never
//! with `--only-if-unchanged`. Otherwise, and after a no, the last line
//! is [`EXECUTOR_RESTART_LINE`] and nothing is restarted. No answer from
//! the executor prints [`executor_restart::UNREACHABLE_LINE`] and asks
//! nothing. See [`executor_restart`].
//!
//! With `--only-if-unchanged` (the package upgrade path), step 2 is
//! followed by a check of the existing `/etc/pezate/polkit-applied`, read
//! with the same checks as the other inputs: it must exist, parse, and
//! record the `config-input-sha256` of the current configuration (the
//! configuration's values alone). The template version and the
//! `rules-input-sha256` (which also covers the stop list this build
//! derives) may differ. Otherwise the tool writes nothing and
//! exits with status 8 (see [`CODES`]), so an upgrade never grants units
//! the administrator added to the configuration but has not applied.
//!
//! After step 2 it also looks at the planner's `[ai]` setup and only
//! warns (see [`ai_warnings`]): the exit status and every file written
//! stay as they would be without it, since the polkit rules do not depend
//! on `[ai]` and a key may be placed after the configuration. The binary
//! prints each warning to stderr as
//! `pezate-config-apply: warning: <code>: <sentence>`. The key file is
//! never opened: only `fstat` of `/etc/pezate/ai.d` and `fstatat` of the
//! file with `AT_SYMLINK_NOFOLLOW` (`pezate_config::ai_key_file`).
//!
//! It also warns, the same way and with the same effect, when
//! `[host] protection_level` is not one of the four names (see
//! [`host_warnings`]): the host is then treated as `PL2` and pezate does
//! not apply changes there, which the polkit rules do not depend on.
//! And when `[snapshot] retain_days` is above 7 (see
//! [`snapshot_warnings`]): it is read as 7, the root rollback helper's
//! fixed window, and the executor starts as usual.
//!
//! When `openat2` answers `ENOSYS`, the files are opened by
//! [`pezate_safe_open`]'s component walk with the same checks, and one
//! line `pezate-config-apply: note: openat2_fallback: ...` goes to stderr
//! ([`fallback_note`]); nothing else changes.
//!
//! It reads no environment variable and does not use the working
//! directory. It touches no network, AI, AI key content or plan.
//!
//! `pezate-config-apply --from-setup` (only alone) is the root end of
//! the first-time setup: it reads a bundle on fd 0, shows the structural
//! diff on the terminal, asks for each marked line and for the whole
//! change, writes the AI key and `pezate.toml`, and then does steps 3 to
//! 4 above. It reads the one variable `PEZATE_SETUP_LOCK_FD` and its own
//! exit codes are in [`from_setup::SETUP_CODES`] (see [`from_setup`]).
//!
//! `sudo pezate-config-apply --auto-policy` (only alone) makes the signed
//! automatic-approval policy on a host declared `PL0`, the only way to
//! make one (the setup never signs): see [`auto_policy`]. It reads
//! `SUDO_UID` only; its own exit codes are in [`auto_policy::AUTO_CODES`].

use std::ffi::OsString;
use std::fmt;
use std::io::Write;

use pezate_config::applied::{
    config_input, config_input_sha256, healthcheck_profiles, healthcheck_units, rules_input,
    stop_units, PolkitApplied, RulesDirOwner, MAX_APPLIED_BYTES, TEMPLATE_VERSION,
};

pub mod approver;
pub mod auto_policy;
pub mod executor_restart;
pub mod from_setup;
pub mod fsio;
pub mod rules_dir;
pub mod setup_restart;
pub mod setup_snapper;
pub mod setup_texts;
pub mod template;

/// Why the tool stopped. Only a stable code, and for a refused
/// configuration the configuration's own code and field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Stable code, one of [`CODES`].
    pub code: &'static str,
    /// For `config_invalid`: the code of [`pezate_config::Error`]. For
    /// `healthcheck_profile_invalid`: the profile rule's code
    /// (`pezate_healthcheck`), or `net_does_not_match_config`. A broken
    /// webhook setup is also `config_invalid`, with the secret files'
    /// code (for example `notify_key_too_short`,
    /// `secret_file_wrong_group`, `notify_host_not_allowed`,
    /// `no_notify_group`).
    pub detail: Option<&'static str>,
    /// For `config_invalid`: the field, if known.
    pub field: Option<&'static str>,
    /// For `healthcheck_profile_invalid`: the profile's name (already a
    /// valid name: lowercase ASCII letters, digits, `_` and `-`).
    pub profile: Option<String>,
}

impl Error {
    /// An error with only a code.
    pub fn new(code: &'static str) -> Self {
        Error {
            code,
            detail: None,
            field: None,
            profile: None,
        }
    }

    /// The process exit status for this error.
    pub fn exit_code(&self) -> u8 {
        exit_code(self.code)
    }

    /// For `config_invalid`: the configuration's fix hint
    /// ([`pezate_config::Error::hint`]), when its code has one (for
    /// example `replaced_key` or `secret_in_config`).
    pub fn config_hint(&self) -> Option<&'static str> {
        if self.code != "config_invalid" && self.code != "setup_config_invalid" {
            return None;
        }
        pezate_config::Error {
            code: self.detail?,
            field: self.field,
        }
        .hint()
    }
}

/// The codes first (`config_invalid (replaced_key, table.key)`), then
/// `": "` and [`Error::config_hint`] only when there is one, so that a
/// match on the leading code keeps working.
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)?;
        match (self.detail, self.field, &self.profile) {
            (Some(d), _, Some(p)) => write!(f, " ({d}, profile {p})")?,
            (Some(d), Some(fl), None) => write!(f, " ({d}, {fl})")?,
            (Some(d), None, None) => write!(f, " ({d})")?,
            _ => {}
        }
        match self.config_hint() {
            Some(h) => write!(f, ": {h}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Error {}

/// Every code and its exit status. 0 is success.
pub const CODES: &[(&str, u8)] = &[
    ("usage", 2),
    ("not_root", 3),
    ("clock_invalid", 3),
    ("config_not_found", 4),
    ("config_invalid", 4),
    // No longer given (a secret in pezate.toml is refused by the
    // parser as `config_invalid` with `secret_in_config`); kept so that
    // the documented exit codes stay valid.
    ("secret_file_too_open", 4),
    ("healthcheck_profile_invalid", 4),
    ("template_not_found", 5),
    ("template_not_utf8", 5),
    ("template_no_version", 5),
    ("template_version_mismatch", 5),
    ("template_placeholder_count", 5),
    ("template_unknown_placeholder", 5),
    ("bad_value", 5),
    ("bad_unit_name", 5),
    ("bad_healthcheck_profile", 5),
    ("leftover_placeholder", 5),
    ("encode_failed", 5),
    ("rules_dir_missing", 6),
    // The polkit rules directory and its parent (see `rules_dir`).
    (rules_dir::RULES_DIR_WRONG_OWNER, 6),
    (rules_dir::RULES_DIR_WRONG_MODE, 6),
    (rules_dir::POLKIT_DIR_WRONG_OWNER, 6),
    (rules_dir::POLKIT_DIR_WRITABLE_BY_OTHERS, 6),
    ("needrestart_not_installed", 6),
    ("target_is_symlink", 6),
    ("target_not_regular", 6),
    ("link_in_path", 6),
    ("not_directory", 6),
    ("not_regular", 6),
    ("wrong_owner", 6),
    ("writable_by_others", 6),
    ("too_large", 6),
    ("bad_path", 6),
    ("not_found", 6),
    ("temp_file_exists", 6),
    // --only-if-unchanged refused to write; nothing is wrong with the
    // system, the administrator has to run the tool by hand.
    ("not_applied_before", 8),
    ("applied_invalid", 8),
    ("config_changed_since_apply", 8),
    ("openat2_unavailable", 7),
    ("permission", 7),
    ("io", 7),
    ("crash", 7),
];

/// What the administrator should do after `code`, if there is more to say
/// than the code. Printed to stderr by the binary.
pub fn hint(code: &str) -> Option<&'static str> {
    match code {
        "not_applied_before" | "applied_invalid" | "config_changed_since_apply" => Some(
            "the polkit rules were not changed. Review /etc/pezate/pezate.toml, \
             then run: sudo pezate-config-apply",
        ),
        _ => auto_policy::sentence(code).or_else(|| from_setup::setup_hint(code)),
    }
}

/// The note the binary prints to stderr once, after the run, when `used`
/// ([`pezate_safe_open::fallback_used`]): `openat2` answered `ENOSYS` (an
/// old kernel, or a seccomp filter such as systemd's
/// `RestrictSUIDSGID=yes`), so the files were opened by the component
/// walk, with the same checks. Nothing is refused; the exit status is not
/// changed. The tool has no audit log or JSON output, so this is the only
/// place it is told.
pub fn fallback_note(used: bool) -> Option<&'static str> {
    used.then_some(
        "note: openat2_fallback: openat2 is refused here (an old kernel or a \
         seccomp filter), so files were opened one path component at a time \
         with the same checks; no link was followed",
    )
}

/// The exit status of `code` ([`CODES`], then
/// [`from_setup::SETUP_CODES`], then [`auto_policy::AUTO_CODES`]); 1 for
/// an unknown code.
pub fn exit_code(code: &str) -> u8 {
    CODES
        .iter()
        .chain(from_setup::SETUP_CODES)
        .chain(auto_policy::AUTO_CODES)
        .find(|(c, _)| *c == code)
        .map_or(1, |(_, n)| *n)
}

/// The usage text, printed for `--help` and after a usage error.
pub const USAGE: &str = "\
usage: pezate-config-apply [--dry-run] [--needrestart-list-only]
       pezate-config-apply [--dry-run] --only-if-unchanged
       pezate-config-apply --from-setup
       pezate-config-apply --auto-policy
       pezate-config-apply --help

Run as root. Generates /etc/polkit-1/rules.d/50-pezate.rules from
/etc/pezate/pezate.toml and records it in /etc/pezate/polkit-applied.

  --dry-run                print what would be written; change nothing
  --needrestart-list-only  also write /etc/needrestart/conf.d/pezate.conf,
                           which sets needrestart to list services only
                           instead of restarting them (off by default)
  --only-if-unchanged      write only if /etc/pezate/polkit-applied records
                           the rule inputs of the current configuration
                           (only the template changed); used on upgrade.
                           Otherwise change nothing and exit with status 8
  --from-setup             used by pezate setup only: read its bundle on
                           standard input, show the change and ask on the
                           terminal, then write and apply it
  --auto-policy            on a Protect-0 host: show an automatic-approval
                           policy, ask on the terminal, have ssh-keygen sign
                           it as the user who ran sudo, check the signature
                           and place it in /etc/pezate/auto-approval
";

/// The options the tool accepts; [`parse_args`] refuses any other. A test
/// keeps `man/pezate-config-apply.8` in step with this list.
pub const OPTIONS: &[&str] = &[
    "--dry-run",
    "--needrestart-list-only",
    "--only-if-unchanged",
    "--help",
    from_setup::SETUP_OPTION,
    auto_policy::AUTO_POLICY_OPTION,
];

/// Where everything is read and written. Only [`Paths::production`] is
/// used by the binary; tests point it at temporary directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Directory of the configuration, and of the applied record.
    pub config_dir: String,
    /// The configuration file in `config_dir`.
    pub config_name: String,
    /// The applied record in `config_dir`.
    pub applied_name: String,
    /// Directory of the template.
    pub template_dir: String,
    /// The template in `template_dir`.
    pub template_name: String,
    /// The polkit rules directory; never created. Its parent is checked
    /// too ([`rules_dir`]).
    pub rules_dir: String,
    /// The generated rules file in `rules_dir`.
    pub rules_name: String,
    /// The health-check profiles (`/etc/pezate/healthcheck.d`); never
    /// created.
    pub healthcheck_dir: String,
    /// needrestart's drop-in directory; never created.
    pub needrestart_dir: String,
    /// The drop-in written with `--needrestart-list-only`.
    pub needrestart_name: String,
    /// The group file, where the gid of `pezate-notify` is looked up for
    /// the webhook's files (`/etc/group`).
    pub group_file: String,
    /// The passwd file, where the uid of `polkitd` is looked up when the
    /// rules directory is not root's (`/etc/passwd`).
    pub passwd_file: String,
    /// The login.defs file, for `SYS_UID_MAX` (`/etc/login.defs`).
    pub login_defs_file: String,
    /// Owner every directory and input must have, and owner of the outputs
    /// (0 in production).
    pub owner: u32,
    /// Group of the outputs (0 in production).
    pub group: u32,
}

impl Paths {
    /// The installed locations.
    pub fn production() -> Paths {
        Paths {
            config_dir: "/etc/pezate".to_string(),
            config_name: "pezate.toml".to_string(),
            applied_name: "polkit-applied".to_string(),
            template_dir: "/usr/share/pezate/polkit".to_string(),
            template_name: "pezate-config.rules.in".to_string(),
            rules_dir: "/etc/polkit-1/rules.d".to_string(),
            rules_name: "50-pezate.rules".to_string(),
            healthcheck_dir: pezate_healthcheck::PROFILE_DIR.to_string(),
            needrestart_dir: "/etc/needrestart/conf.d".to_string(),
            needrestart_name: "pezate.conf".to_string(),
            group_file: pezate_config::secret_file::GROUP_FILE.to_string(),
            passwd_file: "/etc/passwd".to_string(),
            login_defs_file: "/etc/login.defs".to_string(),
            owner: 0,
            group: 0,
        }
    }
}

/// What the process asks of the system, behind a trait so tests can be
/// "root" without being root.
pub trait System {
    /// The effective uid.
    fn euid(&self) -> u32;
    /// Seconds since 1970, or `None` for a clock before 1970.
    fn now(&self) -> Option<u64>;
    /// Runs before each rename; the real system does nothing. Tests return
    /// an error here to stand for a crash.
    fn before_rename(&self, _name: &str) -> Result<(), Error> {
        Ok(())
    }
    /// The running executor's answer to one read-only `status` request
    /// ([`executor_restart::status_of_answer`]). `None` when it cannot be
    /// asked or gave no answer of that form; the default, for systems
    /// with no executor.
    fn executor_status(&self) -> Option<executor_restart::Status> {
        None
    }
    /// Whether standard input and standard output are both terminals
    /// (isatty(3)). Only then is [`executor_restart::QUESTION`] asked.
    fn terminals(&self) -> bool {
        false
    }
    /// Drop what was typed on standard input and not read yet.
    fn discard_input(&self) {}
    /// One line from standard input, without its end. `None` at the end
    /// of input and for a read error; the default.
    fn read_answer(&self) -> Option<String> {
        None
    }
    /// Run `/usr/bin/systemctl` with `args`, each a constant of
    /// [`executor_restart`]. The default runs nothing.
    fn systemctl(&self, _args: &[&str]) -> executor_restart::Ran {
        executor_restart::Ran::default()
    }
    /// Wait one second between two requests to the restarted executor
    /// ([`executor_restart::confirm`]). The default does not wait.
    fn wait_second(&self) {}
    /// Send one line to the system log; `true` when it was sent. The
    /// default sends nothing.
    fn log(&self, _line: &str) -> bool {
        false
    }
}

/// The command line, once checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// `--dry-run`.
    pub dry_run: bool,
    /// `--needrestart-list-only`.
    pub needrestart_list_only: bool,
    /// `--only-if-unchanged`. Not together with `needrestart_list_only`.
    pub only_if_unchanged: bool,
}

/// What the command line asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// `--help`.
    Help,
    /// Generate (or, with `dry_run`, show) the files.
    Apply(Options),
    /// `--from-setup`, alone ([`from_setup`]).
    FromSetup,
    /// `--from-setup --draw-fd <n>`: as [`Command::FromSetup`], with the
    /// setup's draw-only role on the inherited descriptor `n`
    /// ([`from_setup::draw_role`]).
    FromSetupDraw(u32),
    /// `--auto-policy`, alone ([`auto_policy`]).
    AutoPolicy,
}

/// Parse the arguments after the program name. Each option at most once;
/// `--help` only alone; `--only-if-unchanged` not with
/// `--needrestart-list-only`; nothing else.
pub fn parse_args(args: &[OsString]) -> Result<Command, Error> {
    let usage = Error::new("usage");
    // The launcher's one form with the draw-only role, in this order.
    if let [a, b, n] = args {
        if a.to_str() == Some(from_setup::SETUP_OPTION)
            && b.to_str() == Some(from_setup::draw_role::DRAW_FD_OPTION)
        {
            return n
                .to_str()
                .and_then(from_setup::draw_role::fd_number)
                .map(Command::FromSetupDraw)
                .ok_or(usage);
        }
    }
    // --from-setup and --auto-policy take no other option (no --yes of
    // any kind: their questions are answered on the terminal only).
    for (opt, cmd) in [
        (from_setup::SETUP_OPTION, Command::FromSetup),
        (auto_policy::AUTO_POLICY_OPTION, Command::AutoPolicy),
    ] {
        if args.iter().any(|a| a.to_str() == Some(opt)) {
            return if args.len() == 1 { Ok(cmd) } else { Err(usage) };
        }
    }
    // Only the listed options (the manual page is checked against it).
    if !args
        .iter()
        .all(|a| a.to_str().is_some_and(|s| OPTIONS.contains(&s)))
    {
        return Err(usage);
    }
    if args.len() == 1 && args[0] == "--help" {
        return Ok(Command::Help);
    }
    let mut o = Options::default();
    for a in args {
        let flag = match a.to_str() {
            Some("--dry-run") => &mut o.dry_run,
            Some("--needrestart-list-only") => &mut o.needrestart_list_only,
            Some("--only-if-unchanged") => &mut o.only_if_unchanged,
            _ => return Err(usage),
        };
        if *flag {
            return Err(usage);
        }
        *flag = true;
    }
    // The upgrade path stays minimal: it only regenerates the rules.
    if o.only_if_unchanged && o.needrestart_list_only {
        return Err(usage);
    }
    Ok(Command::Apply(o))
}

/// The needrestart drop-in written with `--needrestart-list-only`.
///
/// `$nrconf{restart}` is needrestart's restart mode: `'l'` list only,
/// `'i'` interactive, `'a'` automatic. needrestart reads
/// `/etc/needrestart/conf.d/*.conf` after its main configuration, so this
/// file overrides the default. (needrestart's restart mode as documented in
/// its `needrestart.conf`; to be verified on Ubuntu 24.04 in a VM.)
pub const NEEDRESTART_CONF: &str = "\
# Written by pezate-config-apply --needrestart-list-only.
# needrestart only lists the services that need a restart and restarts
# none of them; pezate restarts services only as steps of an approved plan.
# Delete this file to return to needrestart's own setting.
$nrconf{restart} = 'l';
";

/// One file to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The full path, for messages.
    pub path: String,
    /// The content.
    pub content: String,
}

/// Printed after a successful write, after the hash of the rules, and
/// followed by `polkitd`, when the rules directory was accepted in that
/// shape ([`rules_dir`]), as in the record. Never printed for a
/// root-owned directory (`recorded_rules_dir_owner`).
pub const RULES_DIR_OWNER_LINE: &str = "rules-dir-owner: ";

/// The shape of the rules directory kept in the record and printed:
/// only `polkitd`. A root-owned directory gives `None`, so the record
/// stays format 2 and the output has no `rules-dir-owner` line, exactly
/// as earlier releases write them; an earlier release that reads only
/// format 2 can then still read a record written on such a host.
pub(crate) fn recorded_rules_dir_owner(shape: RulesDirOwner) -> Option<RulesDirOwner> {
    match shape {
        RulesDirOwner::Root => None,
        RulesDirOwner::Polkitd => Some(RulesDirOwner::Polkitd),
    }
}

/// Printed after a successful write. polkitd is expected to watch
/// rules.d and re-read it by itself (to be verified on a VM, per
/// distribution); this tool never restarts or reloads polkit itself.
pub const RELOAD_HINT: &str = "if polkit does not pick up the new rules by itself, \
     reload it: systemctl reload polkit (or restart it if reload is not supported)";

/// The `detail` of a `config_invalid` refusal for a configuration that
/// group or others cannot read (the executor's and the planner's code
/// for it too).
pub const CONFIG_NOT_WORLD_READABLE: &str = "config_not_world_readable";

/// The last line after a write when the executor still uses another
/// configuration than the one on disk and is not restarted by this run
/// ([`executor_restart::offer`]): it reads the configuration only at its
/// start, so it keeps the older one until it is restarted.
pub const EXECUTOR_RESTART_LINE: &str = "The executor still uses the previous settings. When no \
     procedure is running (pezate status), run: sudo systemctl restart pezated-exec";

/// [`EXECUTOR_RESTART_LINE`] when the executor's configuration
/// (`executor`, the `config_sha256` of its `status` answer,
/// [`System::executor_status`]) differs from the bytes now on disk
/// (`current`, their [`pezate_plan_model::config_hash::sha256`]): the
/// condition under which `pezate status` shows `executor_config_stale`
/// (`pezate_plan_model::config_hash::stale`). An executor that gave no
/// hash of the right form is not known to be stale, and nothing is
/// printed.
pub fn executor_line(executor: Option<&str>, current: &str) -> Option<&'static str> {
    let executor = executor.filter(|h| pezate_plan_model::is_sha256(h));
    pezate_plan_model::config_hash::stale(executor, Some(current)).then_some(EXECUTOR_RESTART_LINE)
}

/// The executor's admin socket, asked after a write for the hash of
/// the configuration it loaded ([`STATUS_REQUEST`]). The same path as
/// `pezate_ipc::ADMIN_SOCKET` (checked by the tests; that crate is not
/// linked here).
pub const EXECUTOR_ADMIN_SOCKET: &str = "/run/pezate-exec/admin/admin.sock";

/// The one request sent: the read-only `status`, as
/// `pezate_ipc::encode_request` writes it (checked by the tests).
pub const STATUS_REQUEST: &[u8] = b"{\"v\":1,\"op\":\"status\",\"args\":{}}\n";

/// The largest answer read: `pezate_ipc::MAX_RESPONSE` (checked by the
/// tests). A longer one is not read and counts as no answer.
pub const MAX_STATUS_ANSWER: usize = 3 * pezate_plan_model::MAX_BYTES;

/// What was (or, with `--dry-run`, would be) written, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The rules, the applied record, and the needrestart drop-in if asked.
    pub outputs: Vec<Output>,
    /// The record written to the applied file.
    pub applied: PolkitApplied,
    /// The warnings about the planner's `[ai]` setup ([`ai_warnings`]),
    /// then those about `[host]` ([`host_warnings`]), then those about
    /// `[snapshot]` ([`snapshot_warnings`]).
    pub warnings: Vec<Warning>,
}

/// `ai_config_refused`: `pezate_config::ai::check` refuses `[ai]`.
pub const AI_CONFIG_REFUSED: &str = "ai_config_refused";
/// `ai_key_file_mode`: the key file or its directory has another type,
/// owner or mode.
pub const AI_KEY_FILE_MODE: &str = "ai_key_file_mode";
/// `ai_key_not_placed`: an endpoint is set and there is no key file.
pub const AI_KEY_NOT_PLACED: &str = "ai_key_not_placed";

/// The fixed sentence after each warning code, the same facts as in
/// `pezate status`.
pub const AI_WARNINGS: &[(&str, &str)] = &[
    (
        AI_CONFIG_REFUSED,
        "the [ai] settings are refused by the planner's checks, so it makes no plans; nothing else depends on them",
    ),
    (
        AI_KEY_FILE_MODE,
        "the AI key file must be a regular file /etc/pezate/ai.d/api-key owned by root:root with mode 0600 or 0400, in the directory /etc/pezate/ai.d owned by root:root with mode 0700",
    ),
    (
        AI_KEY_NOT_PLACED,
        "[ai] endpoint is set but the AI key is not placed, so the planner cannot start: install -o root -g root -m 0600 <file> /etc/pezate/ai.d/api-key",
    ),
];

/// `bad_protection_level`: `[host] protection_level` is not one of the
/// four names, so the host is treated as `PL2`.
pub const BAD_PROTECTION_LEVEL: &str = pezate_config::BAD_PROTECTION_LEVEL;

/// The fixed sentence after each warning code about `[host]`. The value
/// itself is never printed.
pub const HOST_WARNINGS: &[(&str, &str)] = &[(
    BAD_PROTECTION_LEVEL,
    "[host] protection_level is not one of \"PL0\", \"PL1\", \"PL2\" or \"PL3\", so this host is treated as Protect-2 and changes are not applied on it: write it as one of these names in upper case in double quotes, such as protection_level = \"PL1\", or remove the line",
)];

/// `retain_days_rounded`: `[snapshot] retain_days` is above
/// `pezate_config::RETAIN_DAYS_MAX`, so it is read as that.
pub const RETAIN_DAYS_ROUNDED: &str = pezate_config::RETAIN_DAYS_ROUNDED;

/// The fixed sentence after each warning code about `[snapshot]`. The
/// value itself is never printed.
pub const SNAPSHOT_WARNINGS: &[(&str, &str)] = &[(
    RETAIN_DAYS_ROUNDED,
    "[snapshot] retain_days is more than 7, so it is read as 7: pezate rolls back only to a snapshot at most 7 days old; write a value from 1 to 7",
)];

/// One warning: a code of [`AI_WARNINGS`], [`HOST_WARNINGS`] or
/// [`SNAPSHOT_WARNINGS`], and for
/// [`AI_CONFIG_REFUSED`] the check's code and field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The code.
    pub code: &'static str,
    /// For [`AI_CONFIG_REFUSED`]: the code of `pezate_config::ai::check`.
    pub detail: Option<&'static str>,
    /// For [`AI_CONFIG_REFUSED`]: the field, if known.
    pub field: Option<&'static str>,
}

/// `<code>: <sentence>`, then ` (<detail>, <field>)` when there are some.
impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = AI_WARNINGS
            .iter()
            .chain(HOST_WARNINGS)
            .chain(SNAPSHOT_WARNINGS)
            .chain(from_setup::SETUP_WARNINGS)
            .chain(auto_policy::AUTO_WARNINGS)
            .find(|(c, _)| *c == self.code)
            .map_or("", |(_, t)| *t);
        write!(f, "{}: {text}", self.code)?;
        match (self.detail, self.field) {
            (Some(d), Some(fl)) => write!(f, " ({d}, {fl})"),
            (Some(d), None) => write!(f, " ({d})"),
            _ => Ok(()),
        }
    }
}

/// The warnings about the planner's setup, for the configuration `cfg`
/// read from `paths.config_dir`:
///
/// - [`AI_CONFIG_REFUSED`] when `pezate_config::ai::check` refuses
///   `[ai]` (the planner's own rules; the shared parse accepted it);
/// - [`AI_KEY_FILE_MODE`] when `ai.d/api-key` below `paths.config_dir`
///   or that directory is not as `pezate_config::ai_key_file` wants it
///   (`paths.owner:paths.group`; root:root in production);
/// - [`AI_KEY_NOT_PLACED`] when `[ai] endpoint` passes the check and
///   there is no key file.
///
/// Read only; nothing is opened but the directories.
pub fn ai_warnings(cfg: &pezate_config::Config, paths: &Paths) -> Vec<Warning> {
    let mut out = Vec::new();
    let endpoint = match pezate_config::ai::check(&cfg.ai) {
        Ok(e) => e.is_some(),
        Err(e) => {
            out.push(Warning {
                code: AI_CONFIG_REFUSED,
                detail: Some(e.code),
                field: e.field,
            });
            false
        }
    };
    let only = |code| Warning {
        code,
        detail: None,
        field: None,
    };
    match pezate_config::ai_key_file::check(&paths.config_dir, paths.owner, paths.group) {
        pezate_config::ai_key_file::KeyFile::BadMode => out.push(only(AI_KEY_FILE_MODE)),
        pezate_config::ai_key_file::KeyFile::NotPlaced if endpoint => {
            out.push(only(AI_KEY_NOT_PLACED));
        }
        _ => {}
    }
    out
}

/// The warnings about `[host]` in the configuration `cfg`:
/// [`BAD_PROTECTION_LEVEL`] when `protection_level` is there but is not
/// one of the four names ([`pezate_config::Host::problem`]). A missing
/// line is not warned about: it is the documented way to declare nothing,
/// and the host is treated as `PL2` all the same.
///
/// Reads nothing.
pub fn host_warnings(cfg: &pezate_config::Config) -> Vec<Warning> {
    cfg.host
        .problem()
        .filter(|e| e.code == BAD_PROTECTION_LEVEL)
        .map(|_| Warning {
            code: BAD_PROTECTION_LEVEL,
            detail: None,
            field: None,
        })
        .into_iter()
        .collect()
}

/// The warnings about `[snapshot]` in the configuration `cfg`:
/// [`RETAIN_DAYS_ROUNDED`] when `retain_days` is above
/// `pezate_config::RETAIN_DAYS_MAX` ([`pezate_config::Snapshot::problem`]).
/// The file is not refused: the executor reads the value as that limit.
///
/// Reads nothing.
pub fn snapshot_warnings(cfg: &pezate_config::Config) -> Vec<Warning> {
    cfg.snapshot
        .problem()
        .filter(|e| e.code == RETAIN_DAYS_ROUNDED)
        .map(|_| Warning {
            code: RETAIN_DAYS_ROUNDED,
            detail: None,
            field: None,
        })
        .into_iter()
        .collect()
}

impl Report {
    /// The exit status of a run that succeeded: always 0. The warnings
    /// ([`Report::warnings`]) never change it, nor anything written.
    pub fn exit_code(&self) -> u8 {
        0
    }
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

pub(crate) fn open_dir_or(
    path: &str,
    owner: u32,
    missing: &'static str,
) -> Result<std::os::fd::OwnedFd, Error> {
    fsio::open_dir(path, owner).map_err(|e| {
        if e.code == "not_found" {
            Error::new(missing)
        } else {
            e
        }
    })
}

/// Every configured health-check profile must have a valid file in
/// `paths.healthcheck_dir`, read and checked by the launcher's own rules
/// (`pezate_healthcheck::load_for_units`: also readable by others, as the
/// health-check units read it as a dynamic user, else
/// `profile_not_world_readable`), and its form must agree with
/// `net_profiles`: an `http` profile is a net profile, a `command` profile
/// is not. An HTTPS profile's `ca_file` must pass
/// `pezate_healthcheck::read_ca_file` below `paths.healthcheck_dir`
/// (which stands for `/etc/pezate/healthcheck.d`) with the same owner
/// (its `ca_file_` codes), and its content must pass
/// `pezate_healthcheck::check_ca_pem` (`ca_file_not_pem`). Otherwise `healthcheck_profile_invalid`, with the rule's code
/// and the profile name; nothing is written. Granting the start of a
/// unit whose check can never run would only fail later procedures.
/// Without profiles the directory is not opened.
fn check_healthcheck_profiles(cfg: &pezate_config::Config, paths: &Paths) -> Result<(), Error> {
    let dir = std::path::Path::new(&paths.healthcheck_dir);
    for p in healthcheck_profiles(cfg) {
        let invalid = |detail| Error {
            code: "healthcheck_profile_invalid",
            detail: Some(detail),
            field: None,
            profile: Some(p.name.clone()),
        };
        let check =
            pezate_healthcheck::load_for_units(dir, paths.owner, &p.name).map_err(invalid)?;
        if check.net() != p.net {
            return Err(invalid("net_does_not_match_config"));
        }
        // The CA file is checked as the launcher reads it: below the
        // profile directory, every component owned by the same owner as
        // the profiles and not writable by others, and the file readable
        // by the launcher's throw-away user.
        if let pezate_healthcheck::Check::Http(pezate_healthcheck::HttpCheck {
            tls:
                Some(pezate_healthcheck::Tls::Name {
                    ca_file: Some(ca), ..
                }),
            ..
        }) = &check
        {
            let pem = pezate_healthcheck::read_ca_file(dir, ca, paths.owner).map_err(invalid)?;
            // Not parsed here (no TLS library): only its PEM boundaries,
            // so that a file that is plainly not PEM is refused now rather
            // than as `bad_ca_file` by the launcher.
            pezate_healthcheck::check_ca_pem(&pem).map_err(invalid)?;
        }
    }
    Ok(())
}

/// With `[notify] webhook = true`: the webhook's secret files, read and
/// checked as the notifier reads them, below `paths.config_dir` (which
/// stands for `/etc/pezate`). Otherwise `config_invalid` with the check's
/// code and the field of the file; nothing is written. Without this, a broken setup would only
/// show in the notifier's audit log (`notify_config_invalid`).
fn check_webhook(n: &pezate_config::Notify, paths: &Paths) -> Result<(), Error> {
    let gid = pezate_config::secret_file::group_gid(
        std::path::Path::new(&paths.group_file),
        pezate_config::webhook::NOTIFY_GROUP,
    );
    pezate_config::secret_file::load_webhook(n, &paths.config_dir, paths.owner, gid)
        .map(|_| ())
        .map_err(|e| Error {
            code: "config_invalid",
            detail: Some(e.code),
            field: e.field,
            profile: None,
        })
}

/// For `--only-if-unchanged`: the existing record must exist, parse and
/// hold `current` as its `config-input-sha256`. Its template version and
/// its `rules-input-sha256` are not compared: a new template or a new
/// protected-stop list is what an upgrade brings.
fn check_unchanged(
    config_dir: &std::os::fd::OwnedFd,
    paths: &Paths,
    current: &str,
) -> Result<(), Error> {
    let (bytes, _) = fsio::read_file(
        config_dir,
        &paths.applied_name,
        paths.owner,
        MAX_APPLIED_BYTES,
    )
    .map_err(|e| match e.code {
        "not_found" => Error::new("not_applied_before"),
        "too_large" => Error::new("applied_invalid"),
        _ => e,
    })?;
    let record = PolkitApplied::parse(&bytes).map_err(|_| Error::new("applied_invalid"))?;
    if record.config_input_sha256 != current {
        return Err(Error::new("config_changed_since_apply"));
    }
    Ok(())
}

/// Read `paths.config_name` in `config_dir` as every path of this tool
/// reads it (no link, owned by `paths.owner`, not writable by group or
/// others, at most [`pezate_config::MAX_BYTES`]). `Ok(None)` when there is
/// no such file. Returns the bytes and the file's mode.
pub(crate) fn read_config_file(
    config_dir: &std::os::fd::OwnedFd,
    paths: &Paths,
) -> Result<Option<(Vec<u8>, u32)>, Error> {
    match fsio::read_file(
        config_dir,
        &paths.config_name,
        paths.owner,
        pezate_config::MAX_BYTES,
    ) {
        Ok(r) => Ok(Some(r)),
        Err(e) if e.code == "not_found" => Ok(None),
        Err(e) => Err(e),
    }
}

/// pezate.toml is root:root 0644 and never holds a secret: the planner
/// and the notifier read it as their own users. A mode that group or
/// others cannot read (0640, 0600, ...) would break them silently, and
/// the executor refuses to start with it; refused here too, before
/// anything is generated from it.
pub(crate) fn check_config_mode(mode: u32) -> Result<(), Error> {
    if mode & 0o044 != 0o044 {
        return Err(Error {
            code: "config_invalid",
            detail: Some(CONFIG_NOT_WORLD_READABLE),
            field: None,
            profile: None,
        });
    }
    Ok(())
}

/// The configuration's bytes, validated as the executor validates them
/// (`pezate_config::parse`, that is `parse_for` with the Debian package
/// name rules; a secret in the file is `secret_in_config`). The one
/// parse of this tool: the hand-written apply and `--from-setup` both
/// call it, for the current file and for the proposed one.
pub(crate) fn parse_config(bytes: &[u8]) -> Result<pezate_config::Config, Error> {
    pezate_config::parse(bytes).map_err(|e| Error {
        code: "config_invalid",
        detail: Some(e.code),
        field: e.field,
        profile: None,
    })
}

/// Everything the apply would write, checked, with the directories it
/// writes into. Nothing is written yet.
pub(crate) struct Prepared {
    /// The rules, the applied record, and the needrestart drop-in if asked.
    pub(crate) outputs: Vec<Output>,
    /// The record written to the applied file.
    pub(crate) applied: PolkitApplied,
    rules_dir: std::os::fd::OwnedFd,
    needrestart_dir: Option<std::os::fd::OwnedFd>,
}

/// The checks and the generation of the hand-written apply for the
/// configuration `cfg`, which is (or, under `--from-setup`, will be) the
/// file in `config_dir`: the health-check profiles, the webhook's files,
/// `--only-if-unchanged`, the template, and every target. Writes nothing.
pub(crate) fn prepare(
    cfg: &pezate_config::Config,
    opts: Options,
    paths: &Paths,
    config_dir: &std::os::fd::OwnedFd,
    now: u64,
) -> Result<Prepared, Error> {
    check_healthcheck_profiles(cfg, paths)?;
    if cfg.notify.webhook && !opts.only_if_unchanged {
        check_webhook(&cfg.notify, paths)?;
    }
    if opts.only_if_unchanged {
        if opts.needrestart_list_only {
            return Err(Error::new("usage"));
        }
        let current = config_input_sha256(cfg).map_err(|_| Error::new("encode_failed"))?;
        check_unchanged(config_dir, paths, &current)?;
    }

    // The template.
    let template_dir = open_dir_or(&paths.template_dir, paths.owner, "template_not_found")?;
    let (template_bytes, _) = fsio::read_file(
        &template_dir,
        &paths.template_name,
        paths.owner,
        template::MAX_TEMPLATE,
    )
    .map_err(|e| {
        if e.code == "not_found" {
            Error::new("template_not_found")
        } else {
            e
        }
    })?;
    let template_text =
        std::str::from_utf8(&template_bytes).map_err(|_| Error::new("template_not_utf8"))?;
    let hc_units = healthcheck_units(cfg);
    let rules = template::fill(template_text, &cfg.allow.units, &hc_units)?;

    // The hash of exactly the values just filled in (template::fill
    // derives its stop list with the same stop_units), in the canonical
    // form the executor computes from its own parsed configuration; and
    // the hash of the configuration's values alone, for a later
    // --only-if-unchanged.
    let units = &cfg.allow.units;
    let input = rules_input(units, &stop_units(units), healthcheck_profiles(cfg))
        .map_err(|_| Error::new("encode_failed"))?;
    let config =
        config_input(units, healthcheck_profiles(cfg)).map_err(|_| Error::new("encode_failed"))?;

    // Every target is checked before anything is written. The rules
    // directory's shape goes into the record only when it is polkitd's.
    let (rules_dir, rules_dir_owner) = rules_dir::open(paths)?;
    let applied = PolkitApplied {
        template_version: TEMPLATE_VERSION,
        rules_input_sha256: pezate_plan_model::hash_bytes(input.as_bytes()),
        config_input_sha256: pezate_plan_model::hash_bytes(config.as_bytes()),
        rules_sha256: pezate_plan_model::hash_bytes(rules.as_bytes()),
        applied_at: now,
        rules_dir_owner: recorded_rules_dir_owner(rules_dir_owner),
    };
    fsio::check_target(&rules_dir, &paths.rules_name)?;
    fsio::check_target(config_dir, &paths.applied_name)?;
    let needrestart_dir = if opts.needrestart_list_only {
        let d = open_dir_or(
            &paths.needrestart_dir,
            paths.owner,
            "needrestart_not_installed",
        )?;
        fsio::check_target(&d, &paths.needrestart_name)?;
        Some(d)
    } else {
        None
    };

    let mut outputs = vec![
        Output {
            path: join(&paths.rules_dir, &paths.rules_name),
            content: rules,
        },
        Output {
            path: join(&paths.config_dir, &paths.applied_name),
            content: applied.render(),
        },
    ];
    if opts.needrestart_list_only {
        outputs.push(Output {
            path: join(&paths.needrestart_dir, &paths.needrestart_name),
            content: NEEDRESTART_CONF.to_string(),
        });
    }
    Ok(Prepared {
        outputs,
        applied,
        rules_dir,
        needrestart_dir,
    })
}

/// Write what [`prepare`] made, in order, and print the summary lines of
/// the hand-written apply; then, only when every file is in place, the
/// step on the executor's restart ([`executor_restart::offer`]) for
/// `config_sha256`, the hash of the configuration read; `upgrade` is
/// that step's. Only the hand-written apply calls this:
/// `--from-setup` calls [`write_prepared_counted`].
pub(crate) fn write_prepared(
    p: &Prepared,
    config_dir: &std::os::fd::OwnedFd,
    paths: &Paths,
    sys: &dyn System,
    out: &mut dyn Write,
    config_sha256: &str,
    upgrade: bool,
) -> Result<(), Error> {
    write_prepared_counted(p, config_dir, paths, sys, out, &mut 0)?;
    executor_restart::offer(sys, out, config_sha256, upgrade);
    Ok(())
}

/// [`write_prepared`], counting in `done` the files whose rename over the
/// target succeeded (the rules are the first, the applied record the
/// second; a file whose step failed after its rename, at the directory's
/// `fsync`, is counted), so that a caller can tell which files were
/// replaced. It neither prints [`EXECUTOR_RESTART_LINE`] nor asks the
/// executor or the terminal anything: the setup restarts the executor
/// itself ([`setup_restart`]).
pub(crate) fn write_prepared_counted(
    p: &Prepared,
    config_dir: &std::os::fd::OwnedFd,
    paths: &Paths,
    sys: &dyn System,
    out: &mut dyn Write,
    done: &mut usize,
) -> Result<(), Error> {
    // The rules first: if the record cannot be written afterwards, the
    // executor sees a mismatch and starts nothing new, which is safe.
    let mut targets: Vec<(&std::os::fd::OwnedFd, &str)> = vec![
        (&p.rules_dir, paths.rules_name.as_str()),
        (config_dir, paths.applied_name.as_str()),
    ];
    if let Some(d) = &p.needrestart_dir {
        targets.push((d, paths.needrestart_name.as_str()));
    }
    for ((dir, name), o) in targets.into_iter().zip(&p.outputs) {
        let mut renamed = false;
        let result = fsio::write_atomic_renamed(
            dir,
            name,
            o.content.as_bytes(),
            paths.owner,
            paths.group,
            fsio::FILE_MODE,
            &mut || sys.before_rename(name),
            &mut renamed,
        );
        if renamed {
            *done += 1;
        }
        result?;
        let _ = writeln!(out, "wrote {}", o.path);
    }
    let _ = writeln!(out, "rules {}", p.applied.rules_sha256);
    if let Some(o) = p.applied.rules_dir_owner {
        let _ = writeln!(out, "{RULES_DIR_OWNER_LINE}{}", o.as_str());
    }
    let _ = writeln!(out, "{RELOAD_HINT}");
    Ok(())
}

/// Do the whole job for checked options (see [`parse_args`]). `out` gets
/// the dry-run listing or a short summary.
pub fn run(
    opts: Options,
    paths: &Paths,
    sys: &dyn System,
    out: &mut dyn Write,
) -> Result<Report, Error> {
    if sys.euid() != 0 {
        return Err(Error::new("not_root"));
    }
    let now = sys.now().ok_or(Error::new("clock_invalid"))?;

    // The configuration, validated as the executor validates it.
    let config_dir = open_dir_or(&paths.config_dir, paths.owner, "config_not_found")?;
    let (config_bytes, config_mode) =
        read_config_file(&config_dir, paths)?.ok_or(Error::new("config_not_found"))?;
    check_config_mode(config_mode)?;
    let cfg = parse_config(&config_bytes)?;
    // Warnings only: nothing below depends on [ai], [host] or
    // [snapshot] retain_days.
    let mut warnings = ai_warnings(&cfg, paths);
    warnings.extend(host_warnings(&cfg));
    warnings.extend(snapshot_warnings(&cfg));
    let prepared = prepare(&cfg, opts, paths, &config_dir, now)?;

    if opts.dry_run {
        for o in &prepared.outputs {
            let _ = writeln!(
                out,
                "=== would write {} (mode 0644, owner root:root)",
                o.path
            );
            let _ = out.write_all(o.content.as_bytes());
        }
        let _ = writeln!(out, "=== dry run: nothing was changed");
        return Ok(Report {
            outputs: prepared.outputs,
            applied: prepared.applied,
            warnings,
        });
    }

    let config_sha256 = pezate_plan_model::config_hash::sha256(&config_bytes);
    // The package upgrade's run never asks a question.
    let upgrade = opts.only_if_unchanged;
    write_prepared(
        &prepared,
        &config_dir,
        paths,
        sys,
        out,
        &config_sha256,
        upgrade,
    )?;
    Ok(Report {
        outputs: prepared.outputs,
        applied: prepared.applied,
        warnings,
    })
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_from_setup;
