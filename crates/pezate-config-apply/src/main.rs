// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `/usr/sbin/pezate-config-apply`: run by root (`sudo
//! pezate-config-apply`) and by the package scripts. See the library
//! documentation. Reads no environment variable, except
//! `PEZATE_SETUP_LOCK_FD`, `SUDO_UID` and `PEZATE_SETUP_DRAW_SIZE` with
//! `--from-setup`, and
//! `SUDO_UID` with `--auto-policy`. Errors go to stderr as
//! `pezate-config-apply: refused: <code>`; the exit status tells the codes
//! apart (`pezate_config_apply::CODES`).

use std::io::Write;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pezate_config_apply::auto_policy;
use pezate_config_apply::executor_restart;
use pezate_config_apply::from_setup::{self, SetupPaths, SetupSystem, Terminal};
use pezate_config_apply::{fallback_note, hint, parse_args, run, Command, Paths, System, USAGE};

struct Real;

impl System for Real {
    fn euid(&self) -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn now(&self) -> Option<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs())
    }

    /// One read-only `status` request on the executor's admin socket, with
    /// a time limit each way; any failure (no executor, busy, refused,
    /// too slow, too long, malformed) is `None`.
    fn executor_status(&self) -> Option<executor_restart::Status> {
        use pezate_config_apply::{MAX_STATUS_ANSWER, STATUS_REQUEST};
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let mut s = UnixStream::connect(pezate_config_apply::EXECUTOR_ADMIN_SOCKET).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
        s.write_all(STATUS_REQUEST).ok()?;
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut buf = Vec::new();
        s.take(MAX_STATUS_ANSWER as u64 + 1)
            .read_to_end(&mut buf)
            .ok()?;
        executor_restart::status_of_answer(&buf)
    }

    fn terminals(&self) -> bool {
        executor_restart::real::terminals()
    }

    fn discard_input(&self) {
        executor_restart::real::discard_input();
    }

    fn read_answer(&self) -> Option<String> {
        executor_restart::real::read_answer()
    }

    /// systemctl is looked at before each run
    /// ([`executor_restart::real::run`]).
    fn systemctl(&self, args: &[&str]) -> executor_restart::Ran {
        executor_restart::real::run(args)
    }

    fn wait_second(&self) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }

    /// `/dev/log`, as the setup's record ([`from_setup::real::send_log`]).
    fn log(&self, line: &str) -> bool {
        from_setup::real::send_log(line).is_ok()
    }
}

impl SetupSystem for Real {
    fn as_system(&self) -> &dyn System {
        self
    }
    /// statfs(2) of `/`: btrfs (`BTRFS_SUPER_MAGIC`, linux/magic.h; the
    /// low 32 bits, as `f_type` differs in width and sign by
    /// architecture).
    fn snapshot_available(&self) -> bool {
        const BTRFS_SUPER_MAGIC: i128 = 0x9123_683e;
        rustix::fs::statfs("/")
            .is_ok_and(|s| i128::from(s.f_type) & 0xffff_ffff == BTRFS_SUPER_MAGIC)
    }
    fn snapper_installed(&self) -> bool {
        from_setup::real::program_ok(from_setup::SNAPPER_PROGRAM)
    }
    fn harden(&self) -> Result<(), ()> {
        use rustix::process::DumpableBehavior;
        let l = rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        rustix::process::setrlimit(rustix::process::Resource::Core, l).map_err(|_| ())?;
        rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| ())?;
        match rustix::process::dumpable_behavior() {
            Ok(DumpableBehavior::NotDumpable) => Ok(()),
            _ => Err(()),
        }
    }

    fn lock_fd_env(&self) -> Option<std::ffi::OsString> {
        std::env::var_os(from_setup::LOCK_FD_ENV)
    }

    fn review_nonce(&self) -> Result<[u8; 32], ()> {
        from_setup::real::random_bytes()
    }

    fn sudo_uid_env(&self) -> Option<std::ffi::OsString> {
        std::env::var_os("SUDO_UID")
    }

    fn draw_size_env(&self) -> Option<std::ffi::OsString> {
        std::env::var_os(from_setup::DRAW_SIZE_ENV)
    }

    fn draw_role(&self) -> Result<Option<Box<dyn from_setup::review::DrawRole>>, ()> {
        use from_setup::draw_role::Taken;
        let taken = DRAW.lock().map_err(|_| ())?.take();
        match taken {
            None => Ok(None),
            Some(Taken::Role(r)) => Ok(Some(Box::new(r))),
            Some(Taken::Fallback) => {
                DRAW_FELL_BACK.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(None)
            }
            Some(Taken::Failed) => Err(()),
        }
    }

    fn draw_fell_back(&self) -> bool {
        DRAW_FELL_BACK.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn terminal(&self) -> Result<Box<dyn Terminal>, ()> {
        Ok(Box::new(from_setup::real::Tty::open()?))
    }

    fn audit(&self, line: &str) -> Result<(), ()> {
        from_setup::real::send_log(line)
    }

    /// What [`from_setup_main`] read from fd 3 before it opened or
    /// duplicated anything.
    fn launcher_input(&self) -> Result<Option<Vec<u8>>, ()> {
        LAUNCHER_FD3.get().cloned().unwrap_or(Err(()))
    }

    /// usermod is looked at first, as snapper is: the program and every
    /// directory above it ([`from_setup::real::run_checked`]).
    fn add_to_group(&self, name: &str) -> Result<(), ()> {
        from_setup::real::run_checked(
            pezate_config_apply::approver::USERMOD,
            &pezate_config_apply::approver::usermod_args(name),
        )
    }

    /// gpasswd is looked at first, as usermod is.
    fn remove_from_group(&self, name: &str) -> Result<(), ()> {
        from_setup::real::run_checked(
            pezate_config_apply::approver::GPASSWD,
            &pezate_config_apply::approver::gpasswd_args(name),
        )
    }

    /// snapper is looked at again just before it runs: the program and
    /// every directory above it ([`from_setup::real::run_checked`]).
    fn snapper_run(&self, args: &[&str]) -> Result<(), ()> {
        from_setup::real::run_checked(from_setup::SNAPPER_PROGRAM, args)
    }

    /// systemctl is looked at again before each run, as snapper is.
    fn systemctl_run(&self, args: &[&str]) -> Result<(), ()> {
        from_setup::real::run_checked(pezate_config_apply::setup_restart::SYSTEMCTL, args)
    }

    fn host_id(&self) -> Result<String, ()> {
        auto_policy::real::host_id()
    }

    fn random_id(&self) -> Result<String, ()> {
        auto_policy::real::random_id()
    }

    /// ssh-keygen is looked at again before it signs, as before the
    /// passphrase check ([`from_setup::real::program_ok`]); a missing or
    /// unsafe one is never run (`policy_sign_failed`).
    fn sign_policy(&self, req: &auto_policy::SignRequest<'_>) -> pezate_approval::signing::Attempt {
        if !from_setup::real::program_ok(auto_policy::SSH_KEYGEN) {
            return pezate_approval::signing::Attempt::Stopped;
        }
        auto_policy::real::sign(req)
    }

    /// ssh-keygen is looked at first, as snapper is: the program and
    /// every directory above it ([`from_setup::real::program_ok`]); a
    /// missing or unsafe one is `Err` (`passphrase_check_failed`).
    fn key_passphrase(
        &self,
        req: &auto_policy::SignRequest<'_>,
    ) -> Result<auto_policy::Passphrase, ()> {
        if !from_setup::real::program_ok(auto_policy::SSH_KEYGEN) {
            return Err(());
        }
        auto_policy::real::passphrase(req)
    }
}

/// `/proc/locks`, at most 1 MiB; empty when it cannot be read (the lock
/// then counts as taken by another process).
fn proc_locks() -> String {
    use std::io::Read;
    let mut s = String::new();
    if let Ok(f) = std::fs::File::open("/proc/locks") {
        let _ = f.take(1024 * 1024).read_to_string(&mut s);
    }
    s
}

/// fd 3 as [`from_setup_main`] found it at its start.
static LAUNCHER_FD3: std::sync::OnceLock<Result<Option<Vec<u8>>, ()>> = std::sync::OnceLock::new();

/// The draw-only role the launcher handed over, as [`from_setup_main`]
/// took it ([`from_setup::draw_role::take`]); given out once.
static DRAW: std::sync::Mutex<Option<from_setup::draw_role::Taken>> = std::sync::Mutex::new(None);
/// Whether a role was handed over and stopped ([`from_setup::draw_role::Taken::Fallback`]).
static DRAW_FELL_BACK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn from_setup_main(draw_fd: Option<u32>) -> ExitCode {
    // The first step: fd 3 is looked at (and read) before anything is
    // opened or duplicated, so a descriptor this process makes later
    // can never land on the number 3 and be taken for the launcher's
    // frame (a person running this by hand with `3<&-`). The frame holds
    // no secret; it is parsed only where run_from_setup asks for it.
    let _ = LAUNCHER_FD3.set(from_setup::real::read_fd3());
    // Then the draw-only role's socket, when the launcher handed one
    // over: taken and checked (or the role stopped) before anything
    // else runs. Only root can stop it; run_from_setup refuses others.
    if let Some(n) = draw_fd {
        if rustix::process::geteuid().is_root() {
            let taken = from_setup::draw_role::take(n);
            if let Ok(mut d) = DRAW.lock() {
                *d = Some(taken);
            }
        }
    }
    let mut stdout = std::io::stdout().lock();
    // fd 0 is read through a descriptor of its own, never through std's
    // buffered stdin, so no copy of the bundle (and of the key) is left in
    // a buffer that is not wiped. The copy is taken at 10 or above, away
    // from the numbers the launcher hands over.
    use std::os::fd::AsFd;
    let fd0 = match rustix::io::fcntl_dupfd_cloexec(std::io::stdin().as_fd(), 10) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = writeln!(std::io::stderr().lock(), "pezate-config-apply: refused: io");
            return ExitCode::from(pezate_config_apply::exit_code("io"));
        }
    };
    let mut stdin = std::fs::File::from(fd0);
    let mut progress = from_setup::Progress::default();
    let result = from_setup::run_from_setup(
        &Paths::production(),
        &SetupPaths::production(),
        &Real,
        &mut stdin,
        &mut proc_locks,
        &mut stdout,
        &mut progress,
    );
    let _ = stdout.flush();
    let mut err = std::io::stderr().lock();
    if let Some(note) = fallback_note(pezate_safe_open::fallback_used()) {
        let _ = writeln!(err, "pezate-config-apply: {note}");
    }
    let nothing_saved = from_setup::nothing_saved_lines(&result, progress);
    match result {
        Ok(report) => {
            for w in &report.warnings {
                let _ = writeln!(err, "pezate-config-apply: warning: {w}");
            }
            ExitCode::from(report.exit_code())
        }
        Err(e) => {
            let _ = writeln!(err, "pezate-config-apply: refused: {e}");
            // In the bundle's language once it was read; English before.
            let shown = |l: &str| pezate_config_apply::setup_texts::shown(progress.lang, l);
            if let Some(h) = hint(e.code) {
                let _ = writeln!(err, "pezate-config-apply: {}", shown(h));
            }
            for line in nothing_saved {
                let _ = writeln!(err, "{}", shown(line));
            }
            ExitCode::from(e.exit_code())
        }
    }
}

/// `--auto-policy`. Its first step, before it opens anything else, is
/// [`auto_policy::real::check_fds`].
fn auto_policy_main() -> ExitCode {
    let fds = auto_policy::real::check_fds();
    let mut stdout = std::io::stdout().lock();
    let result = fds.and_then(|()| {
        auto_policy::run_auto_policy(
            &Paths::production(),
            &SetupPaths::production(),
            &Real,
            &mut stdout,
        )
    });
    let _ = stdout.flush();
    let mut err = std::io::stderr().lock();
    if let Some(note) = fallback_note(pezate_safe_open::fallback_used()) {
        let _ = writeln!(err, "pezate-config-apply: {note}");
    }
    match result {
        Ok(report) => {
            for w in &report.warnings {
                let _ = writeln!(err, "pezate-config-apply: warning: {w}");
            }
            ExitCode::from(report.exit_code())
        }
        Err(e) => {
            let _ = writeln!(err, "pezate-config-apply: refused: {e}");
            if let Some(h) = hint(e.code) {
                let _ = writeln!(err, "pezate-config-apply: {h}");
            }
            ExitCode::from(e.exit_code())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut stdout = std::io::stdout().lock();
    let result = match parse_args(&args) {
        Ok(Command::Help) => {
            let _ = stdout.write_all(USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Ok(Command::Apply(opts)) => run(opts, &Paths::production(), &Real, &mut stdout),
        Ok(Command::FromSetup) => {
            drop(stdout);
            return from_setup_main(None);
        }
        Ok(Command::FromSetupDraw(n)) => {
            drop(stdout);
            return from_setup_main(Some(n));
        }
        Ok(Command::AutoPolicy) => {
            // Nothing is opened before auto_policy_main's first step.
            drop(stdout);
            return auto_policy_main();
        }
        Err(e) => Err(e),
    };
    let _ = stdout.flush();
    if let Some(note) = fallback_note(pezate_safe_open::fallback_used()) {
        let _ = writeln!(std::io::stderr().lock(), "pezate-config-apply: {note}");
    }
    match result {
        Ok(report) => {
            // Warnings only; the exit status stays 0.
            let mut err = std::io::stderr().lock();
            for w in &report.warnings {
                let _ = writeln!(err, "pezate-config-apply: warning: {w}");
            }
            ExitCode::from(report.exit_code())
        }
        Err(e) => {
            let mut err = std::io::stderr().lock();
            // Stable interface: package scripts and the guide match on
            // "pezate-config-apply: refused: <code>". Do not change it.
            let _ = writeln!(err, "pezate-config-apply: refused: {e}");
            if let Some(h) = hint(e.code) {
                let _ = writeln!(err, "pezate-config-apply: {h}");
            }
            if e.code == "usage" {
                let _ = err.write_all(USAGE.as_bytes());
            }
            ExitCode::from(e.exit_code())
        }
    }
}
