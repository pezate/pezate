// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezated-exec`: the executor daemon. Without arguments it runs the
//! daemon; every path is fixed.
//! The socket directories below `/run/pezate-exec` must exist beforehand
//! (tmpfiles.d; the expected lines are in the `server` module
//! documentation). Any argument other than `--busy` alone is refused
//! (`bad_arguments`, exit 2) and nothing starts.
//!
//! # `pezated-exec --busy`
//!
//! A read-only mode for the executor's user and tests: whether a
//! procedure is in progress. It reads `/etc/passwd` (the uid of
//! `pezate-exec`) and the state file `/var/lib/pezate-exec/state.json`,
//! without following links and with the owner and mode checked as the
//! daemon would accept them; it writes nothing, opens no socket, connects
//! to no bus and takes no lock, so it works with the daemon stopped or
//! running. It prints one line to stdout and exits with:
//!
//! - `idle`, 0: nothing in progress (also when the state directory or file
//!   does not exist yet, as after a fresh install);
//! - `busy <plan_id> <state>`, 1: a procedure is `running`, `verifying`,
//!   `rolling_back` or `awaiting_reboot` (see
//!   [`pezated_exec::busy::BUSY_STATES`] for why these);
//! - `unreadable <code>`, 2: the state cannot be read or trusted.
//!
//! As root (effective uid 0, or when the effective uid cannot be read)
//! it refuses before reading anything: nothing on stdout, the line
//! `busy_as_root: refused: --busy must not run as root; read
//! /var/lib/pezate-exec/busy` on stderr, exit 3. Root reads the marker
//! file the daemon keeps instead ([`pezated_exec::busy::MARKER_NAME`]).
//!
//! The rules and codes are in [`pezated_exec::busy`].

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use pezated_exec::env;
use pezated_exec::{Options, Policy, SocketSpec, StartError};

const CONFIG_DIR: &str = "/etc/pezate";
const STATE_DIR: &str = "/var/lib/pezate-exec";
const LOG_DIR: &str = "/var/log/pezate-exec";
const RUNTIME_DIR: &str = pezate_ipc::RUNTIME_DIR;
const PASSWD: &str = "/etc/passwd";

fn options() -> Result<Options, StartError> {
    let passed = env::listen_fds(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_FDNAMES").ok().as_deref(),
        std::process::id(),
    )?;
    if passed.is_some() {
        // Taking the passed descriptors needs `unsafe` (from_raw_fd).
        return Err(StartError::new("socket_activation_unsupported"));
    }
    let passwd = env::read_accounts(Path::new("/etc/passwd"))?;
    let groups = env::read_accounts(Path::new("/etc/group"))?;
    let missing = || StartError::new("user_missing");
    let (planner, _) = env::user(&passwd, "pezate").ok_or_else(missing)?;
    let (auditor, _) = env::user(&passwd, "pezate-audit").ok_or_else(missing)?;
    // The socket directories' groups, by gid from /etc/group.
    let planner_gid = env::group(&groups, "pezate").ok_or_else(missing)?;
    let auditor_gid = env::group(&groups, "pezate-audit").ok_or_else(missing)?;
    let admin_gid = env::group(&groups, "pezate-admin").ok_or_else(missing)?;
    let me = env::my_uid()?;
    // Never on admin.sock, even if added to pezate-admin by mistake: this
    // daemon and every pezate service user on the host (the same names as
    // the polkit deny rules; optional services may not be installed).
    // The planner and the auditor were required above, so they are in.
    let deny = env::admin_deny_uids(&passwd, me);
    Ok(Options {
        config_dir: PathBuf::from(CONFIG_DIR),
        config_name: "pezate.toml".into(),
        config_owner: 0,
        // root:root 0644; it never holds a secret.
        config_group: 0,
        state_dir: PathBuf::from(STATE_DIR),
        state_owner: me,
        log_dir: PathBuf::from(LOG_DIR),
        log_owner: me,
        runtime_dir: PathBuf::from(RUNTIME_DIR),
        runtime_owner: me,
        notify_dir: PathBuf::from(RUNTIME_DIR).join("notify"),
        audit_notice: PathBuf::from(pezate_ipc::AUDIT_NOTICE),
        host_id_file: PathBuf::from(pezate_plan_model::host_id::HOST_ID_FILE),
        machine_id_file: PathBuf::from("/etc/machine-id"),
        runner_host_id_file: Some(PathBuf::from(
            pezate_exec_host::runner_host_id::RUNNER_HOST_ID_FILE,
        )),
        runner_host_id_owner: pezate_exec_host::runner_host_id::OWNER,
        plan: SocketSpec {
            dir_group: planner_gid,
            mode: 0o660,
            policy: Policy {
                uids: vec![planner],
                any: false,
                deny_uids: vec![],
            },
        },
        admin: SocketSpec {
            dir_group: admin_gid,
            mode: 0o660,
            policy: Policy {
                // Anyone the directory (group pezate-admin, supplementary
                // groups included) let through, and root.
                uids: vec![0],
                any: true,
                deny_uids: deny,
            },
        },
        audit: SocketSpec {
            dir_group: auditor_gid,
            mode: 0o660,
            policy: Policy {
                uids: vec![auditor],
                any: false,
                deny_uids: vec![],
            },
        },
        format: pezate_pkgver::Format::Deb,
        max_pending: pezated_exec::MAX_PENDING,
        request_deadline: pezated_exec::conn::REQUEST_DEADLINE,
        io_timeout: Duration::from_secs(10),
        core_wait: Duration::from_secs(30),
        journal: std::env::var_os("JOURNAL_STREAM").is_some(),
        rules_recheck: Duration::from_secs(10),
        verify_poll: Duration::from_secs(5),
        placement_probe: Some(pezated_exec::dbus::placement_probe),
        // The real security-update gate: gpgv's home base is owned by
        // this daemon.
        auto_gate: Some(pezated_exec::auto_gate::Settings { homedir_owner: me }),
        // The judge of whether a package holds data, reading the real
        // host.
        data_judge: Some(pezated_exec::dbus::host_data_judge),
        log_space: Some(pezated_exec::log_space::statvfs_reading),
        log_space_every: pezated_exec::log_space::RECHECK,
    })
}

fn run() -> Result<(), StartError> {
    let o = options()?;
    pezated_exec::start(o, pezated_exec::dbus::factory)?.wait()
}

/// `--busy`: one line to stdout, the exit status from the answer.
fn busy() -> ExitCode {
    use std::io::Write;
    // Never as root: root reads the marker file instead (the effective
    // uid is the owner of /proc/self).
    if pezated_exec::busy::may_run(env::my_uid().ok()).is_err() {
        let _ = writeln!(
            std::io::stderr(),
            "<3>pezated-exec: {}",
            pezated_exec::busy::AS_ROOT_LINE
        );
        return ExitCode::from(pezated_exec::busy::AS_ROOT_EXIT);
    }
    let answer = pezated_exec::busy::check(Path::new(STATE_DIR), Path::new(PASSWD));
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{}", answer.line())
        .and_then(|()| out.flush())
        .is_err()
    {
        // The line is the answer; without it the caller cannot tell.
        return ExitCode::from(2);
    }
    ExitCode::from(answer.exit_code())
}

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [a] if a == "--busy" => return busy(),
        _ => {
            use std::io::Write;
            let e = StartError::new("bad_arguments");
            let _ = writeln!(std::io::stderr(), "<3>pezated-exec: {e}");
            return ExitCode::from(e.exit_code());
        }
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "<3>pezated-exec: {e}");
            ExitCode::from(e.exit_code())
        }
    }
}
