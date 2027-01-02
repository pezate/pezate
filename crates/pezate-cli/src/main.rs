// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate` command.
//!
//! ```text
//! pezate show <plan_id> [--json]
//! pezate approve <plan_id> [--key <path>]
//! pezate approve --dangerous <plan_id> [--key <path>]
//! pezate reject <plan_id> --reason <text>
//! pezate rollback <plan_id> [--key <path>]
//! pezate rollback <plan_id> --json
//! pezate keep <plan_id> [--key <path>] --reason fixed_by_hand|accepted_as_is
//! pezate pause | resume
//! pezate status [<plan_id>] [--json]
//! pezate list [--state <state>] [--json]
//! pezate integrity [--json]
//! pezate hand-off <plan_id> --out <dir>
//! pezate check [--json]
//! pezate audit [--json] [--prev-head <file>:<seq>:<hash>]
//! pezate audit --planner <plan_id|plan_hash> [--json]
//! pezate dashboard [--plain] [--interval <seconds>]
//! pezate --version
//! pezate setup
//! pezate
//! ```
//!
//! Until the first-time setup is done, `pezate` with no arguments starts
//! it, as `pezate setup` does: see [`pezate_cli::setup`]. Once it is done,
//! `pezate` alone opens `pezate dashboard` when standard input and output
//! are a terminal ([`pezate_cli::dashboard`]) and prints the usage as
//! before otherwise, and `pezate setup` prints that a configuration
//! exists.
//!
//! Common option: `--socket <path>` (default `/run/pezate-exec/admin/admin.sock`).
//!
//! Without `--key`, `approve`, `rollback` and `keep` sign with the
//! default approval key, `~/.config/pezate/approval_ed25519` below the
//! home directory of the caller's entry in `/etc/passwd` (never `$HOME`),
//! and only when its public key is in `signers.d`: see
//! [`pezate_cli::default_key`].
//!
//! Whichever key is chosen, it must have a passphrase: right after the
//! key is chosen, before anything is shown, and again right before it
//! signs, `ssh-keygen -y -P '' -f <key>` is run as the caller
//! ([`pezate_cli::sign::require_passphrase`]); a key that opens with the
//! empty passphrase is refused with `approval_key_no_passphrase`, and a
//! security key (`sk-` key type) with `approval_key_kind_not_supported`.
//! ssh-agent is not used: the passphrase is typed at every signature.
//!
//! Approval always needs a person at a terminal. There is no `--yes`: with
//! `show --json` it would amount to automatic approval, whose rules are not
//! decided yet. The same holds for `rollback`: it shows the procedure, the
//! snapshot and fixed warnings, asks y/N, then signs the rollback record
//! (sshsig namespace `pezate-rollback/1`). `rollback --json` only prints
//! the checked record's facts and signs nothing. `rollback --cancel` is
//! refused here, with the fixed advice to use snapper as root: cancelling
//! is not offered in this version. `keep` closes a procedure that needs a
//! person (class B) as it is, without a rollback: it shows the procedure,
//! the reason it stopped for and a fixed lead sentence, asks y/N, then
//! signs the keep record (sshsig namespace `pezate-keep/1`). `--reason`
//! is one of the two fixed values, never free text.

use std::io::{IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use pezate_cli::{check, screen, sign, status, Stop};

mod dashboard_decider;
use pezate_exec::{KeptByHand, RolledBackByHand, Shown, ShownKeep, ShownRollback, ShownSecond};
use pezate_ipc::{AdminRequest, Empty, ExecStatus, Response, State};

const DEFAULT_SOCKET: &str = pezate_ipc::ADMIN_SOCKET;
/// The error when the executor's socket cannot be connected to.
const CONNECT_FAILED: &str = "cannot connect to the executor";
/// The group whose members may reach the executor's admin socket.
const ADMIN_GROUP: &str = "pezate-admin";
/// Not looked up in PATH.
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
/// The terminal that must open before a signature is asked for
/// ([`pezate_cli::sign::TERMINAL`]).
#[cfg(not(test))]
const SIGNING_TERMINAL: &str = sign::TERMINAL;
/// In the tests of this file `/dev/null` stands for it, so that a test
/// run from a terminal never opens the real one.
#[cfg(test)]
const SIGNING_TERMINAL: &str = "/dev/null";
/// The line `pezate approve` stops with when its question cannot be
/// asked ([`question_terminal`]).
const E_APPROVE_TERMINAL: &str = "approval needs a terminal";
/// The same for `pezate approve --dangerous`.
const E_SECOND_TERMINAL: &str = "the second stage needs a terminal";
/// The same for a signed `pezate rollback`.
const E_ROLLBACK_TERMINAL: &str = "a rollback needs a terminal";
/// The same for `pezate keep`.
const E_KEEP_TERMINAL: &str = "a keep needs a terminal";
const USAGE: &str = "usage:
  pezate show <plan_id> [--json]
  pezate approve <plan_id> [--key <path>]
  pezate approve --dangerous <plan_id> [--key <path>]
  pezate reject <plan_id> --reason <text>
  pezate rollback <plan_id> [--key <path>]
  pezate rollback <plan_id> --json
  pezate keep <plan_id> [--key <path>] --reason fixed_by_hand|accepted_as_is
  pezate pause | resume
  pezate status [<plan_id>] [--json]
  pezate list [--state <state>] [--json]
  pezate integrity [--json]
  pezate hand-off <plan_id> --out <dir>
  pezate check [--json]
  pezate audit [--json] [--prev-head <file>:<seq>:<hash>]
  pezate audit --planner <plan_id|plan_hash> [--json]
  pezate dashboard [--plain] [--interval <seconds>]
  pezate --version
  pezate setup
  pezate help
options: --socket <path>";

#[derive(Debug, Default)]
struct Args {
    command: String,
    plan_id: Option<String>,
    key: Option<PathBuf>,
    socket: Option<PathBuf>,
    reason: Option<String>,
    dangerous: bool,
    json: bool,
    cancel: bool,
    out: Option<String>,
    state: Option<String>,
    /// Where the default approval key is looked for; never from the
    /// command line.
    key_places: KeyPlaces,
    /// The ssh-keygen run, instead of [`SSH_KEYGEN`]; tests only, never
    /// from the command line.
    ssh_keygen: Option<String>,
    /// The terminal looked at before a signature, instead of
    /// [`SIGNING_TERMINAL`]; tests only, never from the command line.
    terminal: Option<PathBuf>,
}

impl Args {
    /// The ssh-keygen to run: [`SSH_KEYGEN`] in use.
    fn ssh_keygen(&self) -> &str {
        self.ssh_keygen.as_deref().unwrap_or(SSH_KEYGEN)
    }

    /// The terminal ssh-keygen asks for the passphrase on:
    /// [`SIGNING_TERMINAL`] in use.
    fn terminal(&self) -> &std::path::Path {
        self.terminal
            .as_deref()
            .unwrap_or(std::path::Path::new(SIGNING_TERMINAL))
    }
}

/// Where the default approval key is looked for: in use, `/etc/passwd`,
/// the configuration's `approval.signers` and `getuid()`. Tests name
/// files in a temporary directory instead.
#[derive(Debug)]
struct KeyPlaces {
    /// The passwd(5) file.
    passwd: PathBuf,
    /// The configuration that names `signers.d`.
    config: PathBuf,
    /// `signers.d` itself, instead of the configured one.
    signers: Option<PathBuf>,
    /// The caller's uid, instead of `getuid()`.
    uid: Option<u32>,
    /// Root's uid (0): the owner of `signers.d`.
    root: u32,
}

impl Default for KeyPlaces {
    fn default() -> Self {
        KeyPlaces {
            passwd: PathBuf::from(pezate_cli::default_key::PASSWD),
            config: PathBuf::from(status::config::CONFIG_PATH),
            signers: None,
            uid: None,
            root: 0,
        }
    }
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut a = Args {
        command: it.next().ok_or("no command")?,
        ..Args::default()
    };
    while let Some(arg) = it.next() {
        // Only the listed options (the manual page is checked against it).
        if arg.starts_with('-') && !pezate_cli::OPTIONS.contains(&arg.as_str()) {
            return Err("unknown option".into());
        }
        let mut value = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--key" => a.key = Some(PathBuf::from(value("--key")?)),
            "--socket" => a.socket = Some(PathBuf::from(value("--socket")?)),
            "--reason" => a.reason = Some(value("--reason")?),
            "--dangerous" => a.dangerous = true,
            "--cancel" => a.cancel = true,
            "--json" => a.json = true,
            "--out" => a.out = Some(value("--out")?),
            "--state" => a.state = Some(value("--state")?),
            s if s.starts_with('-') => return Err("unknown option".into()),
            s if a.plan_id.is_none() => a.plan_id = Some(s.to_string()),
            _ => return Err("too many arguments".into()),
        }
    }
    if a.command == "status" && (a.key.is_some() || a.reason.is_some() || a.dangerous || a.cancel) {
        return Err("status takes only a plan_id, --json and --socket".into());
    }
    if a.command == "list" {
        if a.plan_id.is_some()
            || a.key.is_some()
            || a.reason.is_some()
            || a.dangerous
            || a.cancel
            || a.out.is_some()
        {
            return Err("list takes only --state, --json and --socket".into());
        }
    } else if a.state.is_some() {
        return Err("--state is an option of list".into());
    }
    if a.command == "integrity"
        && (a.plan_id.is_some() || a.key.is_some() || a.reason.is_some() || a.dangerous || a.cancel)
    {
        return Err("integrity takes only --json".into());
    }
    if a.command == "check"
        && (a.plan_id.is_some()
            || a.key.is_some()
            || a.reason.is_some()
            || a.dangerous
            || a.cancel
            || a.out.is_some())
    {
        return Err("check takes only --json and --socket".into());
    }
    if a.command == "hand-off" {
        if a.key.is_some() || a.reason.is_some() || a.dangerous || a.cancel || a.json {
            return Err("hand-off takes only a plan_id, --out and --socket".into());
        }
    } else if a.out.is_some() {
        return Err("--out is an option of hand-off".into());
    }
    if a.command == "rollback" {
        if a.reason.is_some() || a.dangerous {
            return Err("rollback takes a plan_id, --key or --json, and --socket".into());
        }
        if a.json && a.key.is_some() {
            return Err("rollback --json only shows the record; leave out --key".into());
        }
    } else if a.cancel {
        return Err("--cancel is an option of rollback".into());
    }
    if a.command == "keep" {
        if a.dangerous || a.json {
            return Err("keep takes a plan_id, --key, --reason and --socket".into());
        }
        if a.reason
            .as_deref()
            .is_some_and(|r| !pezate_approval::keep::is_person_reason(r))
        {
            return Err(KEEP_REASON_USAGE.into());
        }
    }
    Ok(a)
}

/// The error for a `keep --reason` that is not one of the fixed values.
const KEEP_REASON_USAGE: &str = "keep --reason is fixed_by_hand or accepted_as_is";

/// How long to wait for the executor's answer to any request but a
/// signed rollback. Longer, with a margin to spare, than the
/// longest the executor may take over a `check`
/// (`pezate_exec_host::systemd_actions::FIXED_CHECK_WORST_CASE`): a test
/// keeps it so. The executor's deadlines are shortened to fit, never this
/// lengthened: one admin connection is not to be held longer.
const READ_TIMEOUT: Duration = Duration::from_secs(120);

/// How long the executor waits for the rollback helper's start job
/// (`pezate_exec_host::systemd_actions::ROLLBACK_DEADLINE`, 16 minutes,
/// longer than the unit's `TimeoutStartSec=15min`). A copy, because
/// pezate-exec-host would bring D-Bus into the CLI; a test keeps them
/// equal.
const ROLLBACK_HELPER_DEADLINE_SECS: u64 = 16 * 60;

/// How long to wait for the answer to a signed rollback: the executor
/// first waits up to [`pezate_exec::ROLLBACK_WAIT_SECS`] for the package
/// manager, then up to [`ROLLBACK_HELPER_DEADLINE_SECS`] for the helper,
/// and the usual [`READ_TIMEOUT`] is kept on top for the rest (checking
/// the record, saving the state, reading the helper's result, polls that
/// run late). 600 + 960 + 120 s = 28 minutes.
const ROLLBACK_READ_TIMEOUT: Duration = Duration::from_secs(
    pezate_exec::ROLLBACK_WAIT_SECS + ROLLBACK_HELPER_DEADLINE_SECS + READ_TIMEOUT.as_secs(),
);

/// The read timeout for one request: only a signed rollback waits longer.
fn read_timeout(req: &AdminRequest) -> Duration {
    match req {
        AdminRequest::Rollback { .. } => ROLLBACK_READ_TIMEOUT,
        _ => READ_TIMEOUT,
    }
}

/// How long a signed rollback's answer is awaited before
/// [`ROLLBACK_NOTICE`] is printed.
const ROLLBACK_NOTICE_AFTER: Duration = Duration::from_secs(10);

/// The one line printed to stderr while a signed rollback's answer takes
/// longer than [`ROLLBACK_NOTICE_AFTER`]: the executor may be waiting up
/// to [`pezate_exec::ROLLBACK_WAIT_SECS`] for the package manager. A test
/// keeps the minutes equal to that constant.
const ROLLBACK_NOTICE: &str =
    "waiting for the package manager to finish before rolling back (up to 10 minutes)";

/// When and what to print while waiting for one request's answer: only a
/// signed rollback announces its wait.
fn wait_notice(req: &AdminRequest) -> Option<(Duration, &'static str)> {
    match req {
        AdminRequest::Rollback { .. } => Some((ROLLBACK_NOTICE_AFTER, ROLLBACK_NOTICE)),
        _ => None,
    }
}

/// Read the executor's answer from `s`, waiting at most `timeout` for
/// each read. With a notice, the line is written to `err` once, if no
/// answer has finished arriving after its delay; the reading then goes
/// on, on the same thread, for the rest of `timeout`.
fn read_reply(
    s: &UnixStream,
    timeout: Duration,
    notice: Option<(Duration, &str)>,
    err: &mut impl Write,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut r = s.take(pezate_ipc::MAX_RESPONSE as u64 + 1);
    let first = match notice {
        Some((after, _)) if !after.is_zero() && after < timeout => after,
        _ => timeout,
    };
    let _ = s.set_read_timeout(Some(first));
    match r.read_to_end(&mut buf) {
        Ok(_) => return Ok(buf),
        Err(e) if whole_before_reset(&e, &buf) => return Ok(buf),
        Err(e)
            if first < timeout
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
        Err(_) => return Err("read failed".into()),
    }
    if let Some((_, line)) = notice {
        let _ = writeln!(err, "{line}");
        let _ = err.flush();
    }
    // What arrived before the notice stays in `buf`.
    let _ = s.set_read_timeout(Some(timeout.saturating_sub(first)));
    match r.read_to_end(&mut buf) {
        Ok(_) => Ok(buf),
        Err(e) if whole_before_reset(&e, &buf) => Ok(buf),
        Err(_) => Err("read failed".into()),
    }
}

/// Whether a read that ended with a reset still gave a whole answer (one
/// line, its newline included). The executor answers a connection it
/// will not serve (`executor_busy`, `peer_not_allowed`) with one line and
/// closes it without reading the request, and the kernel then reports
/// the unread request as a reset after the line: the line is the answer.
fn whole_before_reset(e: &std::io::Error, buf: &[u8]) -> bool {
    e.kind() == std::io::ErrorKind::ConnectionReset && buf.ends_with(b"\n")
}

/// One request, one response.
fn call<T>(socket: &std::path::Path, req: &AdminRequest) -> Result<T, String>
where
    T: for<'de> serde::Deserialize<'de>,
{
    call_peer(socket, req).map(|(v, _)| v)
}

/// [`call`], also giving the uid that served the socket (`SO_PEERCRED`
/// at connect time; `None` when it cannot be told).
fn call_peer<T>(socket: &std::path::Path, req: &AdminRequest) -> Result<(T, Option<u32>), String>
where
    T: for<'de> serde::Deserialize<'de>,
{
    call_peer_with(socket, req, wait_notice(req))
}

/// [`call_peer`] with `notice` in place of [`wait_notice`].
fn call_peer_with<T>(
    socket: &std::path::Path,
    req: &AdminRequest,
    notice: Option<(Duration, &str)>,
) -> Result<(T, Option<u32>), String>
where
    T: for<'de> serde::Deserialize<'de>,
{
    let line = pezate_ipc::encode_request(req).map_err(|e| e.code().to_string())?;
    let mut s = UnixStream::connect(socket).map_err(|e| connect_error(socket, &e))?;
    let peer = pezate_cli::audit::peer_uid(&s);
    // A connection the executor will not serve is answered with one
    // line and closed before the request is read, so the write may fail
    // (a broken pipe) with that line waiting to be read: it is read all
    // the same, and only no answer at all is a failed write.
    let wrote = s.write_all(&line);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let read = read_reply(&s, read_timeout(req), notice, &mut std::io::stderr());
    reply_of(wrote.is_ok(), read).map(|v| (v, peer))
}

/// The answer of one request from what was read, `wrote` telling
/// whether all its bytes were written (see [`call_peer_with`]).
fn reply_of<T>(wrote: bool, read: Result<Vec<u8>, String>) -> Result<T, String>
where
    T: for<'de> serde::Deserialize<'de>,
{
    let buf = match (wrote, read) {
        (true, r) => r?,
        (false, Ok(b)) if !b.is_empty() => b,
        (false, _) => return Err("write failed".into()),
    };
    let r: Response<T> = pezate_ipc::parse_response(&buf).map_err(|e| e.code().to_string())?;
    match (r.result, r.error) {
        (Some(v), _) => Ok(v),
        (None, Some(e)) => Err(pezate_cli::refusal::refusal_line(&e)),
        (None, None) => Err("empty response".into()),
    }
}

/// [`call`] for the rollback of `pezate dashboard`: without the line
/// [`wait_notice`] writes to standard error (the full screen says the
/// wait itself), and with its answer awaited in the background, given
/// through `advice` to the receiver. The same request bytes and the same
/// timeouts. The connection is made and every byte
/// of the request is written on this thread, so that once this returns
/// `Ok` the request is with the executor whatever becomes of this
/// process; only the reading of the answer is left to a thread. A
/// connection that cannot be made is the error (through `advice`), and
/// nothing was sent. A write that failed has its
/// answer (or `write failed`) read here, before this returns.
fn call_then_await<T>(
    socket: &std::path::Path,
    req: &AdminRequest,
    advice: fn(String) -> String,
) -> Result<std::sync::mpsc::Receiver<Result<T, String>>, String>
where
    T: for<'de> serde::Deserialize<'de> + Send + 'static,
{
    let line = pezate_ipc::encode_request(req).map_err(|e| e.code().to_string())?;
    let mut s = UnixStream::connect(socket).map_err(|e| advice(connect_error(socket, &e)))?;
    let wrote = s.write_all(&line).is_ok();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let timeout = read_timeout(req);
    let (tx, rx) = std::sync::mpsc::channel();
    let read = move || {
        reply_of(wrote, read_reply(&s, timeout, None, &mut std::io::sink())).map_err(advice)
    };
    if wrote {
        // The executor goes on whether or not the answer is read.
        std::thread::spawn(move || {
            let _ = tx.send(read());
        });
    } else {
        let _ = tx.send(read());
    }
    Ok(rx)
}

/// Read a file step's current content with this user's permissions, for the
/// diff only.
fn current_file(
    proc: &pezate_plan_model::Procedure,
    i: usize,
) -> Option<pezate_cli::diff::Current> {
    let pezate_plan_model::Step::File(f) = proc.steps.get(i)? else {
        return None;
    };
    Some(pezate_cli::diff::classify(
        f.before_sha256.as_deref(),
        read_regular(&f.path),
    ))
}

/// Read a regular file without following a link at the last component and
/// without opening anything else (a FIFO would block): look first with
/// lstat, then check that what was opened is the same file.
fn read_regular(path: &str) -> Result<Option<Vec<u8>>, ()> {
    use std::os::unix::fs::MetadataExt;
    let before = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if !before.file_type().is_file() {
        return Err(());
    }
    let file = std::fs::File::open(path).map_err(|_| ())?;
    let now = file.metadata().map_err(|_| ())?;
    if !now.is_file() || now.dev() != before.dev() || now.ino() != before.ino() {
        return Err(());
    }
    let max = pezate_plan_model::MAX_FILE_CONTENT as u64 + 1;
    let mut buf = Vec::new();
    file.take(max).read_to_end(&mut buf).map_err(|_| ())?;
    Ok(Some(buf))
}

/// A yes/no question on the terminal ([`pezate_cli::prompt::ask`]):
/// input already waiting on it is discarded first.
fn ask(question: &str) -> bool {
    pezate_cli::prompt::ask(
        question,
        &mut pezate_cli::prompt::Stdin,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout(),
    )
}

/// Whether a question may be asked, given whether the input and the
/// output are terminals: only when both are. The answer is read from the
/// input, and what the person answers to (the screen and the question)
/// is written to the output, so a person has to be at both.
fn question_terminal_of(input: bool, output: bool) -> bool {
    input && output
}

/// [`question_terminal_of`] for the standard input and output of this
/// process. Checked before every question of `pezate approve` (with or
/// without `--dangerous`), `pezate rollback` and `pezate keep`; when it
/// does not hold, the command refuses with its `needs a terminal` line
/// and nothing is asked or signed.
fn question_terminal() -> bool {
    question_terminal_of(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    )
}

fn stop(s: Stop) -> String {
    format!("refusing to continue: {s}")
}

/// The key to sign with: `--key` as given, or else the default approval
/// key ([`pezate_cli::default_key`]): below the `pw_dir` of the caller's
/// uid in `/etc/passwd`, checked, and found in the configured
/// `signers.d` (owned by root); a `--key` whose public key can be read
/// must be in that `signers.d` too (`unknown_signer` otherwise, the
/// executor's code). Either way not a security key, and with a
/// passphrase ([`key_has_passphrase`]). A refusal is the `refusing to
/// continue` line with its code, then the fixed sentence with the way
/// out. Every command that signs takes its key from here.
fn approval_key(a: &Args) -> Result<PathBuf, String> {
    chosen_key(a).map(|(key, _)| key)
}

/// [`approval_key`], and the key's fingerprint (`SHA256:<base64>`, as
/// ssh-keygen(1) `-l` prints it) for the lines a person confirms on: of
/// the default key always (the one compared with `signers.d`); of a
/// `--key` when its public key can be read as one key
/// ([`pezate_cli::default_key::given_fingerprint`]), `None` otherwise.
/// The checks and their order are those of [`approval_key`]; the
/// fingerprint of a `--key` is read after them.
fn approval_key_with_fingerprint(a: &Args) -> Result<(PathBuf, Option<String>), String> {
    let (key, fingerprint) = chosen_key(a)?;
    let fingerprint = match &a.key {
        Some(_) => pezate_cli::default_key::given_fingerprint(&key),
        None => fingerprint,
    };
    Ok((key, fingerprint))
}

/// The work of [`approval_key`]: the key, and the fingerprint the
/// default key was found in `signers.d` by (`None` for a `--key`).
fn chosen_key(a: &Args) -> Result<(PathBuf, Option<String>), String> {
    use pezate_cli::default_key as dk;
    let p = &a.key_places;
    let signers = || match &p.signers {
        Some(s) => s.clone(),
        None => dk::configured_signers(status::config::read_current(&p.config).as_deref()),
    };
    let mut fingerprint = None;
    let key = dk::choose(a.key.as_deref(), || {
        dk::find_with_fingerprint(&dk::Places {
            passwd: &p.passwd,
            signers: &signers(),
            uid: p.uid.unwrap_or_else(|| rustix::process::getuid().as_raw()),
            root: p.root,
        })
        .map(|(key, mine)| {
            fingerprint = Some(mine);
            key
        })
    })
    .and_then(|k| match &a.key {
        // Not a security key, and in signers.d, before any screen.
        Some(_) => dk::given_kind(&k)
            .and_then(|()| dk::given_in_signers(&k, &signers(), p.root))
            .map(|()| k),
        None => Ok(k),
    })
    .map_err(key_refusal)?;
    key_has_passphrase(a, &key)?;
    Ok((key, fingerprint))
}

/// Refuse `key` when it opens with an empty passphrase
/// ([`pezate_cli::sign::require_passphrase`], run as the caller). Called
/// when the key is chosen, and again right before each signature, so a
/// key replaced while the screen was read is checked too.
fn key_has_passphrase(a: &Args, key: &std::path::Path) -> Result<(), String> {
    sign::require_passphrase(a.ssh_keygen(), key).map_err(|s| key_refusal(s.code))
}

/// Refuse with `approval_key_no_terminal` and its sentence when the
/// terminal ssh-keygen asks for the passphrase on cannot be opened
/// ([`pezate_cli::sign::require_terminal_at`]). Called where standard
/// input and output were found to be terminals, before the person is
/// asked: without it ssh-keygen would take the record on its standard
/// input for the passphrase and speak of a wrong passphrase.
fn signing_terminal(a: &Args) -> Result<(), String> {
    sign::require_terminal_at(a.terminal()).map_err(|s| key_refusal(s.code))
}

/// The `refusing to continue` line of `code`, then its fixed sentence
/// when it has one.
fn key_refusal(code: &'static str) -> String {
    match pezate_cli::default_key::advice(code) {
        "" => stop(Stop { code }),
        advice => format!("{}\n{advice}", stop(Stop { code })),
    }
}

/// The start of the executor's refusal of a hand-off
/// (`pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE`), as [`call_peer`]
/// gives it.
fn is_hand_off_refusal(e: &str) -> bool {
    e.starts_with(&format!(
        "executor refused: {} (",
        pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE
    ))
}

/// The exit status of `pezate show` and `pezate approve` (with or
/// without `--dangerous`) given a hand-off: pezate does not apply it, so
/// not 0, and not 1 (any other failure) or 2 (usage), so that scripts can
/// tell a procedure to hand to a person from an error.
const EXIT_HAND_OFF: u8 = 3;

/// The exit status of any command the executor did not serve because one
/// of its connection limits was full ([`pezate_ipc::EXECUTOR_BUSY`]):
/// the executor runs and may be asked again, unlike a socket that could
/// not be reached (1).
const EXIT_EXECUTOR_BUSY: u8 = 4;

/// The start of the executor's refusal of a connection by a limit, as
/// [`call_peer`] gives it.
fn is_executor_busy(e: &str) -> bool {
    e.starts_with(&format!(
        "executor refused: {} (",
        pezate_ipc::EXECUTOR_BUSY
    ))
}

/// The exit status for a failed command: [`EXIT_EXECUTOR_BUSY`] when the
/// executor refused the connection by a limit; [`EXIT_HAND_OFF`] when
/// `show` or `approve` was refused because the plan is a hand-off; 1
/// otherwise. `rollback` keeps 1: there is nothing of a hand-off to roll
/// back.
fn exit_status(a: &Args, e: &str) -> u8 {
    if is_executor_busy(e) {
        EXIT_EXECUTOR_BUSY
    } else if (a.command == "show" || a.command == "approve") && is_hand_off_refusal(e) {
        EXIT_HAND_OFF
    } else {
        1
    }
}

/// `pezate show` for a hand-off, which the executor refuses to show:
/// the stage, the stored hand-off's reasons from `status`, and the
/// commands to see it and write it out, on standard output. The
/// executor's refusal is returned as it is (standard error, exit status
/// [`EXIT_HAND_OFF`]).
fn show_hand_off(a: &Args, socket: &std::path::Path, id: &str, refusal: String) -> String {
    let s: Option<ExecStatus> = call(socket, &AdminRequest::Status {}).ok();
    let x = s.as_ref().and_then(|s| status::find_hand_off(s, id));
    if a.json {
        if let Some(x) = x {
            println!("{}", status::hand_off_json(x));
        }
    } else {
        print!("{}", status::show_hand_off(id, x));
    }
    refusal
}

fn show(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let id = a.plan_id.clone().ok_or("plan_id needed")?;
    let shown: Shown = match call(
        socket,
        &AdminRequest::Show {
            plan_id: id.clone(),
        },
    ) {
        Ok(v) => v,
        Err(e) if is_hand_off_refusal(&e) => return Err(show_hand_off(a, socket, &id, e)),
        Err(e) if !a.json && e.starts_with("executor refused: not_pending (") => {
            // A procedure past approval: a person's keep is said with the
            // refusal, so that it never reads as one pezate applied.
            let s: Option<ExecStatus> = call(socket, &AdminRequest::Status {}).ok();
            let p = s.as_ref().and_then(|s| status::find(s, &id).ok());
            if let Some(l) = p.and_then(status::kept_line) {
                println!("{l}");
            }
            // A plan that failed and was rolled back: what to do next.
            if let Some(t) = p.and_then(status::failed_rolled_back_text) {
                println!("{t}");
            }
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    let c = check::stage1(&shown).map_err(stop)?;
    let current = current_config();
    let collector = status::collector::load();
    if a.json {
        let mut v = screen::show_json_with_config(&c, current.as_deref());
        screen::add_first_fill(&mut v, &c.proc, &collector);
        if let (Some(d), Some(o)) = (
            status::collector::debian_source_json(&collector),
            v.as_object_mut(),
        ) {
            o.insert("debian_tracker".into(), d);
        }
        println!("{v}");
    } else {
        print!("{}", screen::protection_header(&c));
        print!("{}", screen::restore_lines(&c));
        print!("{}", screen::config_header(&c, current.as_deref()));
        print!(
            "{}",
            screen::stage1_checked(&c, &|i| current_file(&c.proc, i), terminal_width())
        );
        if let Some(t) = &c.trial {
            print!("{}", screen::trial_lines(t));
        }
        print!("{}", screen::show_warnings(&c));
        print!("{}", screen::first_fill_lines(&c.proc, &collector));
        print!("{}", status::collector::debian_source_lines(&collector));
        println!("{} {}", pezate_render::heading::PLAN_HASH, c.plan_hash);
    }
    Ok(())
}

/// The width of the terminal on standard output, for text written by the
/// AI model ([`pezate_render::ai::ai_lines_text`]);
/// [`pezate_render::ai::FRAME_WIDTH_DEFAULT`] when it is not a terminal
/// or does not tell.
fn terminal_width() -> usize {
    rustix::termios::tcgetwinsize(std::io::stdout())
        .ok()
        .map(|w| usize::from(w.ws_col))
        .filter(|c| *c > 0)
        .unwrap_or(pezate_render::ai::FRAME_WIDTH_DEFAULT)
}

/// The sentence for the plan `id` when it failed and pezate rolled it
/// back, and the reboot that finishes the rollback is awaited
/// ([`status::failed_rolled_back_text`]), from one `status` answer;
/// `None` otherwise, also when the executor does not answer.
fn failed_rolled_back_note(socket: &std::path::Path, id: &str) -> Option<String> {
    let s: ExecStatus = call(socket, &AdminRequest::Status {}).ok()?;
    status::find(&s, id)
        .ok()
        .and_then(status::failed_rolled_back_text)
}

/// The end of `pezate approve` (both stages): when the plan's run has
/// already ended in a rollback after a failure, say so and what to do
/// next.
fn print_run_result(socket: &std::path::Path, id: &str) {
    if let Some(t) = failed_rolled_back_note(socket, id) {
        println!("{t}");
    }
}

/// What [`approve_prepare`] made ready for one stage-1 approval: the key,
/// the checked answer of one `show` and the screen made from it. It is
/// used for one signature at most: [`approve_sign_send`] takes it by
/// value. Nothing of it is written to a file.
#[derive(Debug)]
struct Prepared {
    /// The plan id as it was asked for; the one the approval is sent
    /// with.
    plan_id: String,
    /// The key to sign with ([`approval_key`]).
    key: PathBuf,
    /// Its fingerprint (`SHA256:<base64>`), when its public key could be
    /// read; for the lines a person confirms on.
    key_fingerprint: Option<String>,
    /// The checked answer: the record's exact bytes and its hashes.
    c: check::Checked,
    /// The approval screen ([`screen::approve_screen_at`]), not yet
    /// written anywhere; its last line is [`screen::signed_ids_line`].
    screen: String,
    /// When the answer of `show` was received, for a caller that lets a
    /// person read only so long before asking again.
    opened: std::time::Instant,
    /// The same moment by the system time, which also counts the time
    /// the machine was suspended.
    opened_wall: std::time::SystemTime,
}

/// Why [`approve_prepare`] stopped: the line to refuse with, and whether
/// the executor said the plan no longer waits for an approval (the
/// caller then says how its run ended, before the line).
#[derive(Debug)]
struct PrepareStop {
    line: String,
    after_not_pending: bool,
}

impl From<String> for PrepareStop {
    fn from(line: String) -> PrepareStop {
        PrepareStop {
            line,
            after_not_pending: false,
        }
    }
}

/// The first part of a stage-1 approval: choose and check the key
/// ([`approval_key_with_fingerprint`]), ask the executor to `show` the
/// plan once, check the answer ([`check::stage1`]) and make the screen
/// from it, with text written by the AI model folded at `width`. It
/// writes nothing to standard output and reads nothing from a terminal;
/// the caller shows [`Prepared::screen`].
fn approve_prepare(
    a: &Args,
    socket: &std::path::Path,
    width: usize,
) -> Result<Prepared, PrepareStop> {
    let id = a
        .plan_id
        .clone()
        .ok_or_else(|| "plan_id needed".to_string())?;
    let (key, key_fingerprint) = approval_key_with_fingerprint(a)?;
    let shown: Shown = match call(
        socket,
        &AdminRequest::Show {
            plan_id: id.clone(),
        },
    ) {
        Ok(v) => v,
        // Approved and run already: a failure and its rollback are
        // said with the refusal.
        Err(e) if e.starts_with("executor refused: not_pending (") => {
            return Err(PrepareStop {
                line: e,
                after_not_pending: true,
            });
        }
        Err(e) => return Err(e.into()),
    };
    let opened = std::time::Instant::now();
    let opened_wall = std::time::SystemTime::now();
    // The trial record the answer carries is checked against the record
    // here, and shown before the question.
    let c = check::stage1(&shown).map_err(stop)?;
    let screen = screen::approve_screen_at(
        &c,
        current_config().as_deref(),
        &status::collector::load(),
        &|i| current_file(&c.proc, i),
        width,
    );
    Ok(Prepared {
        plan_id: id,
        key,
        key_fingerprint,
        c,
        screen,
        opened,
        opened_wall,
    })
}

/// The second part: the yes or no of the person. Asked only when the
/// standard input and output are both terminals ([`question_terminal`])
/// and the terminal ssh-keygen asks for the passphrase on can be opened
/// ([`signing_terminal`]); anything but a yes is `not approved`.
fn approve_confirm(a: &Args) -> Result<(), String> {
    if !question_terminal() {
        return Err(E_APPROVE_TERMINAL.into());
    }
    signing_terminal(a)?;
    if !ask("Approve this procedure?") {
        return Err("not approved".into());
    }
    Ok(())
}

/// The code [`approve_sign_send`] refuses with when what was shown for
/// the yes is not the record about to be signed.
const REVIEW_DIFFERS: &str = "review_differs";

/// The `plan_hash` and the `approval_id` of the record of `c`, as the
/// value a shown review carries ([`pezate_review::CheckValue`]). It only
/// tells one record from another; an approval is decided by the
/// signature over the record, never by this value.
fn check_value_of(c: &check::Checked) -> Result<pezate_review::CheckValue, String> {
    pezate_review::CheckValue::approval(&c.plan_hash, &c.record.approval_id)
        .map_err(|r| stop(Stop { code: r.code() }))
}

/// The result of [`approve_sign_send`]: the state the executor answered
/// the approval with, and the plan id of the procedure approved.
#[derive(Debug)]
struct Sent {
    state: State,
    plan_id: String,
}

/// The third part: sign the record of `p` and send the approval. `drawn`
/// is the value of what the person was shown and said yes to; when it is
/// not that of `p` (a mix-up of two plans in the caller), nothing is
/// signed or sent ([`REVIEW_DIFFERS`]). The key's passphrase is checked
/// again right before the signature ([`key_has_passphrase`]); ssh-keygen
/// then asks for it on the terminal and signs the exact bytes of the
/// record the answer of `show` held. `p` is taken by value: whatever the
/// end, the same record is not signed twice.
fn approve_sign_send(
    a: &Args,
    socket: &std::path::Path,
    p: Prepared,
    drawn: &pezate_review::CheckValue,
) -> Result<Sent, String> {
    if check_value_of(&p.c)? != *drawn {
        return Err(stop(Stop {
            code: REVIEW_DIFFERS,
        }));
    }
    let Prepared {
        plan_id, key, c, ..
    } = p;
    key_has_passphrase(a, &key)?;
    let sig = sign::sign(a.ssh_keygen(), &key, &c.record_bytes).map_err(stop)?;
    let state: State = call(
        socket,
        &AdminRequest::Approve {
            plan_id,
            plan_hash: c.plan_hash,
            txn_hash: c.txn_hash,
            signature: String::from_utf8(sig).map_err(|_| "bad signature".to_string())?,
        },
    )?;
    Ok(Sent {
        state,
        plan_id: c.proc.plan_id,
    })
}

/// The line that says an approval was taken: for a plan that now waits
/// for its second stage, how to go on; otherwise `Approved.`.
fn approved_line(s: &Sent) -> String {
    match s.state {
        State::AwaitingSecond => format!(
            "Approved (stage 1). The second stage is needed: pezate approve --dangerous {}",
            pezate_render::ident(&s.plan_id)
        ),
        _ => "Approved.".to_string(),
    }
}

/// The last part: say the result of [`approve_sign_send`] on standard
/// output ([`approve_report_text`]).
fn approve_report(socket: &std::path::Path, s: &Sent) {
    print!("{}", approve_report_text(socket, s));
}

/// The result of [`approve_sign_send`]: [`approved_line`], and, unless a
/// second stage is awaited, how the plan's run ended when it has ended
/// already ([`print_run_result`]); each line with its line end.
fn approve_report_text(socket: &std::path::Path, s: &Sent) -> String {
    let mut out = format!("{}\n", approved_line(s));
    if !matches!(s.state, State::AwaitingSecond) {
        if let Some(t) = failed_rolled_back_note(socket, &s.plan_id) {
            out.push_str(&t);
            out.push('\n');
        }
    }
    out
}

/// `pezate approve` (stage 1): [`approve_prepare`], the screen, then
/// [`approve_confirm`], [`approve_sign_send`] and [`approve_report`].
fn approve(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let p = match approve_prepare(a, socket, terminal_width()) {
        Ok(p) => p,
        Err(e) => {
            if e.after_not_pending {
                if let Some(id) = &a.plan_id {
                    print_run_result(socket, id);
                }
            }
            return Err(e.line);
        }
    };
    print!("{}", p.screen);
    approve_confirm(a)?;
    // What was shown is what is signed: both come from `p`.
    let drawn = check_value_of(&p.c)?;
    let sent = approve_sign_send(a, socket, p, &drawn)?;
    approve_report(socket, &sent);
    Ok(())
}

/// `pezate reject`: one request, answered with nothing.
fn reject_send(socket: &std::path::Path, plan_id: String, reason: String) -> Result<(), String> {
    call::<Empty>(socket, &AdminRequest::Reject { plan_id, reason }).map(|_| ())
}

fn approve_dangerous(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let id = a.plan_id.clone().ok_or("plan_id needed")?;
    let key = approval_key(a)?;
    if !question_terminal() {
        return Err(E_SECOND_TERMINAL.into());
    }
    signing_terminal(a)?;
    let c = second_fetch(socket, &id)?;
    // The whole procedure first, when the auditor did not review it.
    let whole = match &c.not_reviewed {
        Some(reason) => {
            println!("{}", screen::not_reviewed_line(reason));
            ask("Approve this procedure although the auditor did not review it?")
        }
        None => true,
    };
    let all = whole
        && check::confirm_each(&c.steps, |i| {
            // The step, with this step's part of the bound trial record.
            let Some(text) = screen::second_step_screen(&c, i) else {
                return false;
            };
            print!("{text}");
            ask(&format!("Approve step {i}?"))
        });
    if !all {
        // One no rejects the whole procedure: steps depend on each other.
        let _: Empty = call(
            socket,
            &AdminRequest::Reject {
                plan_id: id,
                reason: "second stage declined".into(),
            },
        )?;
        return Err("declined; the procedure was rejected".into());
    }
    let req = second_sign(a, &key, &id, &c)?;
    let _: State = call(socket, &req)?;
    print!("{}", second_report_text(socket, &c.proc.plan_id));
    Ok(())
}

/// The first part of a second stage, for `pezate approve --dangerous`
/// and the dashboard alike: one `show_second` for `id`, and the answer
/// checked ([`check::stage2`]).
fn second_fetch(socket: &std::path::Path, id: &str) -> Result<check::CheckedSecond, String> {
    let shown: ShownSecond = call(
        socket,
        &AdminRequest::ShowSecond {
            plan_id: id.to_string(),
        },
    )?;
    check::stage2(&shown).map_err(stop)
}

/// The signature of a second stage, for `pezate approve --dangerous` and
/// the dashboard alike: the key's passphrase checked again right before
/// it ([`key_has_passphrase`]), ssh-keygen signing the exact bytes of the
/// checked stage-2 record (it asks for the passphrase on the terminal;
/// pezate never reads it), and the one request for `id` that carries it.
/// Nothing is sent here.
fn second_sign(
    a: &Args,
    key: &std::path::Path,
    id: &str,
    c: &check::CheckedSecond,
) -> Result<AdminRequest, String> {
    key_has_passphrase(a, key)?;
    let sig = sign::sign(a.ssh_keygen(), key, &c.second_bytes).map_err(stop)?;
    Ok(AdminRequest::ApproveDangerous {
        plan_id: id.to_string(),
        plan_hash: c.plan_hash.clone(),
        signature: String::from_utf8(sig).map_err(|_| "bad signature".to_string())?,
    })
}

/// The line that says a second stage was taken
/// ([`approve_dangerous`]).
const APPROVED_STAGE2: &str = "Approved (stage 2).";

/// The end of a second stage that the executor took: [`APPROVED_STAGE2`],
/// then, when the plan's run has already ended in a rollback after a
/// failure, what to do next ([`failed_rolled_back_note`]); each line
/// with its line end.
fn second_report_text(socket: &std::path::Path, id: &str) -> String {
    let mut out = format!("{APPROVED_STAGE2}\n");
    if let Some(t) = failed_rolled_back_note(socket, id) {
        out.push_str(&t);
        out.push('\n');
    }
    out
}

/// A manual rollback: fetch the record, check it, show the procedure, the
/// snapshot and the fixed warnings, ask, sign and send.
fn rollback(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let id = a.plan_id.clone().ok_or("plan_id needed")?;
    if a.cancel {
        // Not offered in v1; nothing is sent.
        return Err(format!(
            "{}: {}",
            pezate_exec::ROLLBACK_CANCEL_NOT_SUPPORTED,
            pezate_exec::ROLLBACK_CANCEL_ADVICE
        ));
    }
    // The key is chosen and checked before anything is asked.
    let key = if a.json { None } else { Some(approval_key(a)?) };
    let c = rollback_fetch(socket, &id)?;
    if a.json {
        println!("{}", screen::rollback_json(&c));
        return Ok(());
    }
    let key = key.ok_or("--key needed")?;
    print!("{}", screen::rollback(&c));
    if !question_terminal() {
        return Err(E_ROLLBACK_TERMINAL.into());
    }
    signing_terminal(a)?;
    if !ask("Roll back this procedure?") {
        return Err("not rolled back".into());
    }
    let req = rollback_sign(a, &key, &id, &c)?;
    let got: RolledBackByHand = call(socket, &req).map_err(with_rollback_advice)?;
    print!("{}", screen_rollback_result(&got));
    if got.state == State::NeedsAttention {
        return Err("the rollback did not complete; a person must check".into());
    }
    Ok(())
}

/// The first part of a manual rollback, for `pezate rollback` and the
/// dashboard alike: one `show_rollback` for `id`, its refusal with its
/// fixed sentence ([`with_rollback_advice`]), and the answer checked
/// ([`check::rollback`]).
fn rollback_fetch(socket: &std::path::Path, id: &str) -> Result<check::CheckedRollback, String> {
    let shown: ShownRollback = call(
        socket,
        &AdminRequest::ShowRollback {
            plan_id: id.to_string(),
        },
    )
    .map_err(with_rollback_advice)?;
    check::rollback(&shown).map_err(stop)
}

/// The signature of a manual rollback, for `pezate rollback` and the
/// dashboard alike: the key's passphrase checked again right before it
/// ([`key_has_passphrase`]), ssh-keygen signing the exact bytes of the
/// checked record (it asks for the passphrase on the terminal; pezate
/// never reads it), and the one request for `id` that carries it.
/// Nothing is sent here.
fn rollback_sign(
    a: &Args,
    key: &std::path::Path,
    id: &str,
    c: &check::CheckedRollback,
) -> Result<AdminRequest, String> {
    key_has_passphrase(a, key)?;
    let sig = sign::sign_rollback(a.ssh_keygen(), key, &c.record_bytes).map_err(stop)?;
    Ok(AdminRequest::Rollback {
        plan_id: id.to_string(),
        cancel: false,
        signature: String::from_utf8(sig).map_err(|_| "bad signature".to_string())?,
    })
}

/// Keep a stuck procedure as it is: fetch the record for the reason
/// asked, check it, show the procedure and the fixed lead, ask, sign and
/// send. With two signers configured, the first person's signature is
/// kept by the executor until a second person runs the same command.
fn keep(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let id = a.plan_id.clone().ok_or("plan_id needed")?;
    let key = approval_key(a)?;
    let reason = a.reason.clone().ok_or("--reason needed")?;
    let c = keep_fetch(socket, &id, &reason)?;
    print!("{}", screen::keep(&c));
    if !question_terminal() {
        return Err(E_KEEP_TERMINAL.into());
    }
    signing_terminal(a)?;
    if !ask("Keep this procedure as it is?") {
        return Err("not kept".into());
    }
    let got = keep_sign_send(a, socket, &key, &id, &c)?;
    if got.second_needed {
        println!(
            "{}",
            pezate_render::heading::KEEP_SECOND_NEEDED
                .replace("{plan}", &pezate_render::ident(&c.proc.plan_id).to_string())
                .replace("{reason}", &pezate_render::ident(&reason).to_string())
        );
    } else {
        println!("{}", pezate_render::heading::KEPT);
    }
    Ok(())
}

/// The first part of a keep, for `pezate keep` and the dashboard alike:
/// `reason` must be one of the person's reasons
/// ([`pezate_approval::keep::is_person_reason`]; nothing is sent
/// otherwise), then one `show_keep` for `id` with it, and the answer
/// checked ([`check::keep`]).
fn keep_fetch(
    socket: &std::path::Path,
    id: &str,
    reason: &str,
) -> Result<check::CheckedKeep, String> {
    if !pezate_approval::keep::is_person_reason(reason) {
        return Err(KEEP_REASON_USAGE.into());
    }
    let shown: ShownKeep = call(
        socket,
        &AdminRequest::ShowKeep {
            plan_id: id.to_string(),
            person_reason: reason.to_string(),
        },
    )?;
    check::keep(&shown, reason).map_err(stop)
}

/// The signature and the request of a keep, for `pezate keep` and the
/// dashboard alike: the passphrase checked again, ssh-keygen signing the
/// exact bytes of the checked record, and one `keep` request for `id`.
fn keep_sign_send(
    a: &Args,
    socket: &std::path::Path,
    key: &std::path::Path,
    id: &str,
    c: &check::CheckedKeep,
) -> Result<KeptByHand, String> {
    key_has_passphrase(a, key)?;
    let sig = sign::sign_keep(a.ssh_keygen(), key, &c.record_bytes).map_err(stop)?;
    call(
        socket,
        &AdminRequest::Keep {
            plan_id: id.to_string(),
            signature: String::from_utf8(sig).map_err(|_| "bad signature".to_string())?,
        },
    )
}

/// The error when the socket cannot be connected to: [`CONNECT_FAILED`],
/// followed by a hint about the group when permission was denied (EACCES
/// or EPERM), the usual cause right after install. Other causes give
/// [`CONNECT_FAILED`] alone.
fn connect_error(socket: &std::path::Path, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "{CONNECT_FAILED}: permission denied on {}; is this user in the \
             {ADMIN_GROUP} group? (log in again after adding it)",
            socket.display()
        )
    } else {
        CONNECT_FAILED.to_string()
    }
}

/// A refused `show_rollback` or `rollback` whose code has a fixed
/// sentence ([`pezate_render::heading::ROLLBACK_REFUSALS`]): the sentence
/// follows the refusal. Any other error is returned as it is.
fn with_rollback_advice(e: String) -> String {
    for (code, text) in pezate_render::heading::ROLLBACK_REFUSALS {
        if e.starts_with(&format!("executor refused: {code} (")) {
            return format!("{e}\n{code}: {text}");
        }
    }
    e
}

/// A `resume` refused because the host holds: what remains, one per
/// line (the executor's detail lists them separated by `; `), then the
/// fixed sentence ([`pezate_render::heading::RESUME_BLOCKED`]). Any other
/// error is returned as it is.
fn with_resume_advice(e: String) -> String {
    let code = pezate_exec::HOST_BLOCKED;
    let Some(rest) = e.strip_prefix(&format!("executor refused: {code} (")) else {
        return e;
    };
    let rest = rest.strip_suffix(')').unwrap_or(rest);
    let list = rest
        .split_once("remain: ")
        .map_or(rest, |(_, l)| l)
        .split("; ")
        .map(|p| format!("  {p}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "executor refused: {code}: nothing can start while these remain:\n{list}\n{}",
        pezate_render::heading::RESUME_BLOCKED
    )
}

/// What `pezate rollback` prints after the executor answered
/// ([`screen::rollback_result`]).
fn screen_rollback_result(got: &RolledBackByHand) -> String {
    screen::rollback_result(got)
}

/// The sha256 of `/etc/pezate/pezate.toml` now, to compare with the one
/// the executor loaded at start (`executor_config_stale`).
fn current_config() -> Option<String> {
    status::config::current_sha256(std::path::Path::new(status::config::CONFIG_PATH))
}

/// What systemd says about the executor's unit, asked only when the
/// default socket could not be connected to: another `--socket`
/// names an executor whose unit is not known. Read only.
fn service_state<T>(
    socket: &std::path::Path,
    s: &Result<T, String>,
) -> Option<status::service::ServiceState> {
    match s {
        Err(e)
            if e.starts_with(CONNECT_FAILED) && socket == std::path::Path::new(DEFAULT_SOCKET) =>
        {
            status::service::query()
        }
        _ => None,
    }
}

/// Read only: one `list` request, optionally for one state
/// ([`pezate_cli::list`]). The state is checked before anything is sent.
fn show_list(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let state = a
        .state
        .as_deref()
        .map(pezate_cli::list::parse_state)
        .transpose()?;
    // Every procedure is asked for: the state shown may be `expired` for
    // one the executor still has as waiting (pezate_cli::list::select).
    let plans: Vec<pezate_ipc::PlanStatus> = call(socket, &AdminRequest::List { state: None })?;
    let plans = match state {
        Some(st) => pezate_cli::list::select(plans, st, status::now()),
        None => plans,
    };
    if a.json {
        println!("{}", pezate_cli::list::json(&plans));
    } else if state.is_none() {
        // Without --state, the superseded procedures are only counted.
        print!("{}", pezate_cli::list::human_default(&plans));
    } else {
        print!("{}", pezate_cli::list::human(&plans));
    }
    Ok(())
}

/// `pezate check`: ask the executor to start the fetcher and the
/// scanner once now ([`pezate_cli::check_now`]); their runs are not
/// waited for. A refused start gets its fixed advice.
fn start_check(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    use pezate_cli::check_now;
    let got = check_send(socket)?;
    if a.json {
        println!("{}", check_now::json(&got).map_err(stop)?);
    } else {
        print!("{}", check_now::human(&got).map_err(stop)?);
    }
    Ok(())
}

/// The request of `pezate check` (also sent by the dashboard's Menu),
/// its answer, or the refusal with its fixed advice.
fn check_send(socket: &std::path::Path) -> Result<pezate_ipc::CheckStarted, String> {
    call(socket, &AdminRequest::Check {}).map_err(pezate_cli::check_now::with_refusal_advice)
}

/// What `pezate pause` prints once the executor paused.
const PAUSED: &str = "Paused.";
/// What `pezate resume` prints once the executor resumed.
const RESUMED: &str = "Resumed.";

/// The request of `pezate pause` (also sent by the dashboard's Menu),
/// and the line it prints.
fn pause_send(socket: &std::path::Path) -> Result<&'static str, String> {
    call::<Empty>(socket, &AdminRequest::Pause {}).map(|_| PAUSED)
}

/// The request of `pezate resume` (also sent by the dashboard's Menu),
/// and the line it prints; the refusal as the executor gave it
/// ([`with_resume_advice`] is for the command line).
fn resume_send(socket: &std::path::Path) -> Result<&'static str, String> {
    call::<Empty>(socket, &AdminRequest::Resume {}).map(|_| RESUMED)
}

/// Read only: one `status` request, whatever is shown.
fn show_status(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let target = status::target(a.plan_id.as_deref()).map_err(|s| s.to_string())?;
    let Some(id) = target else {
        // The collector's state is read directly, so it shows even when
        // the executor is down; the command still fails then.
        let c = status::collector::load();
        let mut s: Result<ExecStatus, String> = call(socket, &AdminRequest::Status {});
        if let Ok(s) = &mut s {
            status::config::add_warning(s, current_config().as_deref());
        }
        let svc = service_state(socket, &s);
        let i = pezate_cli::integrity::load();
        // The planner's part, read by this command (never the key).
        let ai = status::planner::load();
        let ai_warnings = status::planner::warnings(&ai);
        // The notifier's status file: whether it runs on its defaults.
        let notify_warnings = status::notifier::load();
        // The fetcher's and the scanner's last runs, read only; a unit
        // not read is unknown and never fails the command.
        let mut runs = status::units::query();
        // A run that succeeded with no source due fetched nothing: the
        // fetcher's record of it, from the collector's status file.
        runs.fetch_idle = status::units::fetch_idle(
            runs.fetch.as_ref(),
            c.status.as_ref().and_then(|s| s.fetch_last_run.as_ref()),
        );
        if a.json {
            let mut v = status::json_report_with(
                s.as_ref().ok(),
                matches!(&s, Err(e) if is_executor_busy(e)),
                &c,
            );
            if let Some(o) = v.as_object_mut() {
                o.insert("integrity".into(), pezate_cli::integrity::status_json(&i));
                o.insert(
                    "executor_service".into(),
                    status::service::json(svc.as_ref()),
                );
                o.insert(
                    "planner_warnings".into(),
                    status::planner::json_warnings(&ai_warnings),
                );
                o.insert(
                    "notifier_warnings".into(),
                    status::notifier::json_warnings(&notify_warnings),
                );
                o.insert(
                    "planner_service".into(),
                    status::service::planner_json(&ai.unit),
                );
                o.insert("units".into(), status::units::json(&runs));
                for (key, value) in status::units::next_json(&runs) {
                    o.insert(key.into(), value);
                }
                o.insert(
                    "audit_path".into(),
                    status::audit_path::json(runs.audit_path.as_ref()),
                );
            }
            println!("{v}");
        } else {
            print!(
                "{}",
                status::human_status_with(
                    s.as_ref().ok(),
                    matches!(&s, Err(e) if is_executor_busy(e)),
                    &c,
                    svc.as_ref(),
                    &runs,
                    &ai_warnings,
                    &notify_warnings,
                    &i,
                )
            );
        }
        return s.map(|_| ());
    };
    // The preview heading comes first for one procedure too, also when
    // the executor cannot be reached (the error then goes to stderr).
    if !a.json {
        print!("{}", status::preview_heading());
    }
    let s: Result<ExecStatus, String> = call(socket, &AdminRequest::Status {});
    match &s {
        Err(e) if is_executor_busy(e) => eprint!("{}", status::service::busy_lines()),
        Err(_) => {
            let svc = service_state(socket, &s);
            eprint!("{}", status::service::down_lines(svc.as_ref()));
            eprint!("{}", status::service::human(svc.as_ref()));
        }
        Ok(_) => {}
    }
    let s = s?;
    // A stored hand-off: its summary from the same answer, never the
    // procedure (`pezate hand-off` writes that out).
    if let (Err(_), Some(x)) = (status::find(&s, id), status::find_hand_off(&s, id)) {
        if a.json {
            println!("{}", status::hand_off_json(x));
        } else {
            print!("{}", status::human_hand_off(x));
        }
        return Ok(());
    }
    let p = status::find(&s, id)
        .map_err(|_| format!("no such procedure: {}", pezate_render::ident(id)))?;
    if a.json {
        println!("{}", status::json_one(p));
    } else {
        print!("{}", status::human_one(p));
    }
    Ok(())
}

/// `pezate hand-off`: fetch a stored hand-off, check it, and write it out
/// as files for a person to read and run ([`pezate_cli::hand_off`]).
/// Nothing is written unless every check passed.
fn hand_off(a: &Args, socket: &std::path::Path) -> Result<(), String> {
    let id = a.plan_id.clone().ok_or("plan_id needed")?;
    let out = a.out.clone().ok_or("--out needed")?;
    let (folder, files) = hand_off_export(socket, &out, &id).map_err(hand_off_error)?;
    print!("{}", pezate_cli::hand_off::screen(&folder, &files));
    Ok(())
}

/// The export of `pezate hand-off` ([`pezate_cli::hand_off::export`]),
/// with the request and the configuration of the command: the one
/// writer of both the command and the dashboard's Menu. Every check of
/// the destination that needs nothing fetched comes first (its
/// characters, its owner and mode, no `<dir>/<plan_id>` yet): a fetch
/// is an audit event, so a refused export makes none. `write` checks all
/// of it again.
fn hand_off_export(
    socket: &std::path::Path,
    out: &str,
    id: &str,
) -> Result<(String, pezate_cli::hand_off::Files), pezate_cli::hand_off::Failed> {
    use pezate_cli::hand_off as ho;
    let uid = ho::process_uid().map_err(ho::Failed::Refused)?;
    ho::export(
        out,
        id,
        uid,
        || {
            call(
                socket,
                &AdminRequest::HandOff {
                    plan_id: id.to_string(),
                },
            )
        },
        // The configuration now, for the file steps' allow list
        // (readable by every user: root:root 0644).
        || {
            pezate_cli::status::config::read_current(std::path::Path::new(
                pezate_cli::status::config::CONFIG_PATH,
            ))
        },
    )
}

/// The error line of the command for `f`.
fn hand_off_error(f: pezate_cli::hand_off::Failed) -> String {
    match f {
        pezate_cli::hand_off::Failed::Refused(s) => stop(s),
        pezate_cli::hand_off::Failed::Fetch(e) => e,
    }
}

/// Read only: the discovery scanner's facts file, which only an
/// administrator can read. Nothing is sent to the executor.
fn show_integrity(a: &Args) -> Result<(), String> {
    use pezate_cli::integrity;
    let f = integrity::load_facts()?;
    if a.json {
        println!("{}", f.raw);
    } else {
        print!("{}", integrity::screen(&f, unix_now()));
    }
    Ok(())
}

/// What `pezate integrity` prints, or its error (also for the
/// dashboard's Menu).
fn integrity_text() -> Result<String, String> {
    use pezate_cli::integrity;
    let f = integrity::load_facts()?;
    Ok(integrity::screen(&f, unix_now()))
}

/// Seconds since 1970 by this machine's clock.
fn unix_now() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

fn run(a: &Args) -> Result<(), String> {
    // Only the listed commands (the manual page is checked against it).
    if !pezate_cli::COMMANDS.contains(&a.command.as_str()) {
        return Err(USAGE.into());
    }
    let socket = a
        .socket
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
    match a.command.as_str() {
        "show" => show(a, &socket).map_err(|e| refusal_advice(a, &socket, e)),
        "status" => show_status(a, &socket),
        "list" => show_list(a, &socket),
        "integrity" => show_integrity(a),
        "hand-off" => hand_off(a, &socket),
        "approve" if a.dangerous => {
            approve_dangerous(a, &socket).map_err(|e| refusal_advice(a, &socket, e))
        }
        "approve" => approve(a, &socket).map_err(|e| refusal_advice(a, &socket, e)),
        "rollback" => rollback(a, &socket),
        "keep" => keep(a, &socket),
        "reject" => {
            let id = a.plan_id.clone().ok_or("plan_id needed")?;
            let reason = a.reason.clone().ok_or("--reason needed")?;
            reject_send(&socket, id, reason)?;
            println!("Rejected.");
            Ok(())
        }
        "check" => start_check(a, &socket),
        // `main` takes `pezate setup` alone before the parser; with
        // anything after it, it is refused there.
        "setup" => Err("setup takes no arguments".into()),
        // Likewise `pezate help`.
        "help" => Err("help takes no arguments".into()),
        "pause" => pause_send(&socket).map(|l| println!("{l}")),
        "resume" => resume_send(&socket)
            .map(|l| println!("{l}"))
            .map_err(with_resume_advice),
        _ => Err(USAGE.into()),
    }
}

/// The executor's refusal to `show` or `approve`, followed by its fixed
/// sentence for the plan asked about when it has one
/// ([`pezate_cli::refusal`]). For `expired`, the procedure's expiry is
/// read from one more `status` answer.
fn refusal_advice(a: &Args, socket: &std::path::Path, e: String) -> String {
    let Some(id) = &a.plan_id else {
        return e;
    };
    let expires_at = || {
        let s: ExecStatus = call(socket, &AdminRequest::Status {}).ok()?;
        status::find(&s, id).ok()?.expires_at.clone()
    };
    pezate_cli::refusal::with_advice(e, id, &expires_at)
}

/// Read only: check the executor's audit log chain (`pezate audit`), or
/// with `--planner` show the planner's records for one plan
/// ([`pezate_cli::audit::planner`]).
/// Exit status 0 (`ok`), 3 (`incomplete`), 2 (`broken`), 1 (a wrong
/// argument), as [`pezate_cli::audit`] describes. It has its own parser:
/// its exit status for a wrong argument is 1, not 2.
fn audit(rest: Vec<String>) -> ExitCode {
    use pezate_cli::audit;
    let a = match audit::parse_args(rest.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pezate: {e}\n{}", audit::USAGE);
            return ExitCode::from(1);
        }
    };
    if let Some(sel) = &a.planner {
        let out = planner_records(sel);
        if a.json {
            println!("{}", audit::planner::json(&out));
        } else {
            print!("{}", audit::planner::human(&out));
        }
        return ExitCode::from(out.exit_code());
    }
    let socket = a
        .socket
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
    let r = audit_report(&socket, a.prev_head.as_ref());
    if a.json {
        println!("{}", audit::json(&r));
    } else {
        print!("{}", audit::human(&r));
    }
    ExitCode::from(r.exit_code())
}

/// `pezate audit --planner <sel>` (also for the dashboard's Menu): only
/// the planner's log is read; the executor is not asked.
fn planner_records(
    sel: &pezate_cli::audit::planner::Selector,
) -> pezate_cli::audit::planner::Outcome {
    use pezate_cli::audit;
    let uid = pezate_plan_model::collect_status::passwd_uid(
        std::path::Path::new("/etc/passwd"),
        pezate_plan_model::plan_status::PLANNER_USER,
    )
    .ok_or(audit::planner::PLANNER_USER_UNKNOWN);
    audit::planner::read(std::path::Path::new(audit::planner::LOG_DIR), uid, sel)
}

/// The check of `pezate audit` (also for the dashboard's Menu, without
/// `--prev-head`): one `status`, then the log files.
fn audit_report(
    socket: &std::path::Path,
    prev_head: Option<&pezate_cli::audit::Anchor>,
) -> pezate_cli::audit::Report {
    use pezate_cli::audit;
    // The executor's head first, then the files: lines written in
    // between are after the head, which the check accepts.
    let owners = audit::owners_from(
        std::path::Path::new("/etc/passwd"),
        std::path::Path::new("/etc/group"),
    );
    // The uid that served the answer is compared, in the check, with the
    // owner of the log directory it opens.
    let facts = match call_peer::<serde_json::Value>(socket, &AdminRequest::Status {}) {
        Ok((v, peer)) => audit::ExecutorFacts::from_status(&v).with_peer(peer),
        Err(_) => audit::ExecutorFacts::unavailable(),
    };
    audit::report(
        std::path::Path::new(audit::LOG_DIR),
        owners,
        facts,
        prev_head,
        unix_now(),
    )
}

/// `pezate` with no arguments (`typed_setup` false) or `pezate setup`:
/// the entry of the first-time setup ([`pezate_cli::setup`]). Returns
/// only when it does not execute sudo.
fn setup_entry(typed_setup: bool) -> ExitCode {
    use pezate_cli::language;
    use pezate_cli::setup::{self as s, Entry};
    let paths = s::Paths::production();
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let mark = s::marker(&paths.marker, paths.owner);
    match s::decide(typed_setup, mark, terminal) {
        // After the setup, on a terminal: the dashboard.
        Entry::Usage if terminal && mark == s::Mark::Done => dashboard(Vec::new()),
        Entry::Usage => {
            eprintln!("pezate: no command\n{USAGE}");
            ExitCode::from(2)
        }
        Entry::AlreadyDone => {
            // On a terminal, as a person: choose the display language
            // again. It writes the person's own language file and runs
            // nothing as root. Root has no language file, and without a
            // terminal there is nobody to ask: the line alone, as before.
            if terminal && !rustix::process::geteuid().is_root() {
                pezate_cli::prompt::discard_pending_input(&mut pezate_cli::prompt::Stdin);
                let places = language::Places::of_process();
                let mut out = std::io::stdout();
                // The page where the terminal can show one, the line menu
                // otherwise, as for the setup itself. ASCII only in a
                // locale that is not UTF-8.
                let term = std::env::var("TERM").ok();
                let not_utf8 = language::Locale::of_process().not_utf8();
                let chosen = match s::language_on_terminal(term.as_deref(), not_utf8) {
                    Some(chosen) => chosen,
                    None => s::choose_language_in(std::io::stdin().lock(), &mut out, not_utf8),
                };
                s::rechoose_chosen(chosen, &mut out, &mut std::io::stderr(), not_utf8, |lang| {
                    language::save_as_person(&places, lang)
                });
            } else {
                println!("{}", s::ALREADY_DONE_LINE);
            }
            ExitCode::from(s::EXIT_SETUP_ALREADY_DONE)
        }
        Entry::NotATerminal => {
            eprintln!("{}", s::NOT_A_TERMINAL_LINE);
            ExitCode::from(s::EXIT_SETUP_NEEDED)
        }
        Entry::Setup => {
            let mut out = std::io::stdout();
            pezate_cli::prompt::discard_pending_input(&mut pezate_cli::prompt::Stdin);
            // On a terminal that can show pages the language is chosen
            // on one; the line menu otherwise (TERM=dumb, a small
            // terminal). In a locale that is not UTF-8 the menu and the
            // lines after it are ASCII only; the chosen language is
            // still saved.
            let term = std::env::var("TERM").ok();
            let not_utf8 = language::Locale::of_process().not_utf8();
            let chosen = match s::language_on_terminal(term.as_deref(), not_utf8) {
                Some(chosen) => chosen,
                None => {
                    // Too small for pages: say so once, before the first
                    // question, while nothing has been written.
                    let size = rustix::termios::tcgetwinsize(std::io::stdout())
                        .ok()
                        .map(|w| pezate_term::Size {
                            cols: w.ws_col,
                            rows: w.ws_row,
                        });
                    if let Some(line) =
                        s::small_terminal_line(display_language(), term.as_deref(), size)
                    {
                        let _ = writeln!(out, "{line}");
                    }
                    s::choose_language_in(std::io::stdin().lock(), &mut out, not_utf8)
                }
            };
            let Some(lang) = chosen else {
                eprintln!("{}", s::not_started_line("no_language"));
                return ExitCode::from(s::EXIT_SETUP_NEEDED);
            };
            let root = rustix::process::geteuid().is_root();
            let shown = s::screens_lang(lang, not_utf8);
            if !root {
                // The chosen language, kept for the commands after the
                // setup: written now, as the person, so that it stays
                // even when the setup stops later. A failure does not
                // stop the setup; a caller whose real uid is root is
                // told that nothing was saved.
                let columns = rustix::termios::tcgetwinsize(std::io::stdout())
                    .ok()
                    .map(|w| usize::from(w.ws_col))
                    .filter(|c| *c > 0);
                let places = language::Places::of_process();
                s::chosen_as_person(
                    lang,
                    not_utf8,
                    columns,
                    &mut out,
                    &mut std::io::stderr(),
                    |l| language::save_as_person(&places, l),
                );
            }
            let _ = out.flush();
            // Best effort: drop what was typed ahead, so it does not reach
            // sudo's password prompt. A failure (not a terminal after all,
            // a revoked one) is ignored: sudo reads the password itself.
            // The terminal settings were not changed, so there is nothing
            // to restore.
            let _ =
                rustix::termios::tcflush(std::io::stdin(), rustix::termios::QueueSelector::IFlush);
            let var = std::env::var_os;
            // SUDO_* matter only when this already runs as root (`sudo
            // pezate`). The person they name ends up only as an
            // informational "who" line in pezate-config-apply's record;
            // it grants nothing, and the launcher checks it first.
            let caller = s::Caller {
                root,
                term: var("TERM"),
                sudo: [var("SUDO_UID"), var("SUDO_GID"), var("SUDO_USER")],
            };
            let code = s::launch(lang, &caller, &paths, &mut pezate_cli::setup_exec::RealExec);
            eprintln!("{}", s::not_started_line_in(shown, code));
            ExitCode::from(s::EXIT_SETUP_NEEDED)
        }
    }
}

/// What `pezate dashboard` reads: the executor's admin socket, one
/// request per connection ([`call`]), and the same files and units as
/// `pezate status`.
struct DashboardSource {
    socket: PathBuf,
}

impl pezate_cli::dashboard::Source for DashboardSource {
    fn call(&mut self, req: &AdminRequest) -> Result<serde_json::Value, String> {
        call(&self.socket, req)
    }

    fn local(&mut self) -> pezate_cli::dashboard::Local {
        let collector = status::collector::load();
        let mut units = status::units::query();
        units.fetch_idle = status::units::fetch_idle(
            units.fetch.as_ref(),
            collector
                .status
                .as_ref()
                .and_then(|s| s.fetch_last_run.as_ref()),
        );
        pezate_cli::dashboard::Local {
            planner: status::planner::warnings(&status::planner::load()),
            collector: Some(collector),
            units,
            config_sha256: current_config(),
            now: status::now(),
        }
    }

    fn name_of(&self, uid: u32) -> Option<String> {
        status::who::name_of(std::path::Path::new(status::who::PASSWD), uid)
    }

    /// What `pezate status` reads besides the screen's reads: the
    /// executor's unit as [`service_state`] asks it, the notifier's
    /// status file and the scanner's integrity file. No request to the
    /// executor.
    fn status_more(&mut self, error: Option<&str>) -> pezate_cli::dashboard::StatusMore {
        let reached: Result<(), String> = match error {
            Some(e) => Err(e.to_string()),
            None => Ok(()),
        };
        pezate_cli::dashboard::StatusMore {
            service: service_state(&self.socket, &reached),
            notifier: status::notifier::load(),
            integrity: Some(pezate_cli::integrity::load()),
        }
    }
}

/// `pezate dashboard` ([`pezate_cli::dashboard`]): the full screen on a
/// terminal of at least 80x24, else the line form once: what `pezate
/// status` prints, the procedures and the lines to type, with the exit
/// status of `pezate status`. A user the socket refuses gets the
/// refusal line of `status` and no screen. It has its own parser, as
/// `audit` has.
fn dashboard(rest: Vec<String>) -> ExitCode {
    use pezate_cli::dashboard as d;
    let o = match d::parse(&rest) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("pezate: {e}\n{}", d::USAGE);
            return ExitCode::from(2);
        }
    };
    let socket = o
        .socket
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
    let as_status = Args {
        command: "status".into(),
        socket: Some(socket.clone()),
        ..Args::default()
    };
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let size = rustix::termios::tcgetwinsize(std::io::stdout())
        .ok()
        .map(|w| pezate_term::Size {
            cols: w.ws_col,
            rows: w.ws_row,
        });
    let term = std::env::var("TERM").ok();
    let mut narrow = None;
    match d::form(o.plain, terminal, term.as_deref(), size) {
        // Said before the state and again after it.
        d::Form::Lines { narrow: true } => narrow = Some(d::small_line(display_language(), size)),
        d::Form::Lines { narrow: false } => {}
        d::Form::Live => {
            let mut src = DashboardSource {
                socket: socket.clone(),
            };
            let first = d::read(&mut src);
            if let Err(e) = &first.exec {
                if d::access_refused(e) {
                    eprintln!("pezate: {e}");
                    return ExitCode::from(exit_status(&as_status, e));
                }
            }
            // Not the same terminal after all: the line form.
            if let Ok(tty) = pezate_term::Tty::stdio() {
                // The first approval and the rejection, with the default
                // approval key only.
                let mut dec = dashboard_decider::Tui::new(socket.clone());
                // As the person, with no language file: the language is
                // asked once, and the one chosen is written as the setup
                // writes it. Never as root; only in a UTF-8 locale,
                // where the page's own names can show (LC_ALL=C and any
                // locale that is not UTF-8 leave it out); not when the
                // screens are in a language the page does not offer
                // (nothing is written then).
                let places = pezate_cli::language::Places::of_process();
                let locale = pezate_cli::language::Locale::of_process();
                let lang = display_language();
                let mut save = |lang| pezate_cli::language::save_as_person(&places, lang);
                let ask = locale.first_page_allowed()
                    && d::language_offered(lang).is_some()
                    && pezate_cli::language::missing(&places);
                let start = d::Start {
                    lang,
                    colour: d::colour_allowed(std::env::var_os("NO_COLOR").as_deref()),
                    save_language: if ask { Some(&mut save) } else { None },
                };
                return match d::run_full(
                    tty,
                    &mut src,
                    first,
                    o.interval,
                    std::time::Instant::now,
                    Some(&mut dec),
                    start,
                ) {
                    Ok(_) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("pezate: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
        }
    }
    if let Some(line) = &narrow {
        println!("{line}");
    }
    let r = show_status(&as_status, &socket);
    if r.is_ok() {
        if let Ok(plans) =
            call::<Vec<pezate_ipc::PlanStatus>>(&socket, &AdminRequest::List { state: None })
        {
            print!("{}", d::line_form(&plans, status::now()));
        }
    }
    if let Some(line) = &narrow {
        println!("{line}");
    }
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pezate: {e}");
            ExitCode::from(exit_status(&as_status, &e))
        }
    }
}

/// The display language of this run ([`pezate_cli::language`]):
/// `LC_ALL` of `C` or `POSIX`, or a locale that is set and not UTF-8,
/// is English; then the caller's language file (never as root), then
/// the locale, then English.
fn display_language() -> pezate_i18n::Lang {
    use pezate_cli::language;
    language::resolve(
        &language::Places::of_process(),
        &language::Locale::of_process(),
    )
}

/// `setup` after an option (`pezate --socket x setup`): the command
/// must come first and `setup` takes no options, so this is a wrong
/// command line (exit 2), not an unknown command.
fn setup_after_option(first: Option<&str>, rest: &[String]) -> bool {
    first.is_some_and(|f| f.starts_with('-')) && rest.iter().any(|a| a == "setup")
}

/// `pezate install-message <lang>`: the three paragraphs of
/// [`pezate_cli::install_message`]; exactly one argument, else exit 2.
fn install_message(args: Vec<String>) -> ExitCode {
    use pezate_cli::install_message as im;
    let [tag] = args.as_slice() else {
        return ExitCode::from(2);
    };
    let mut out = std::io::stdout().lock();
    for line in im::screen(im::lang_of(tag), env!("CARGO_PKG_VERSION")) {
        if writeln!(out, "{line}").is_err() {
            return ExitCode::FAILURE;
        }
    }
    if out.flush().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut all = std::env::args().skip(1);
    let first = all.next();
    if first.as_deref() == Some("audit") {
        return audit(all.collect());
    }
    if first.as_deref() == Some("dashboard") {
        return dashboard(all.collect());
    }
    // Not in the help: install_pezate.sh's next steps in a language.
    if first.as_deref() == Some("install-message") {
        return install_message(all.collect());
    }
    match first.as_deref() {
        None => return setup_entry(false),
        Some("setup") if all.len() == 0 => return setup_entry(true),
        Some("setup") => {
            eprintln!("pezate: setup takes no arguments\n{USAGE}");
            return ExitCode::from(2);
        }
        // The usage and how to set up, upgrade and remove pezate; no root,
        // no socket.
        Some("help") if all.len() == 0 => {
            let mut out = std::io::stdout().lock();
            if out
                .write_all(pezate_cli::help::text_in(display_language(), USAGE).as_bytes())
                .and_then(|()| out.flush())
                .is_err()
            {
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
        Some("help") => {
            eprintln!("pezate: help takes no arguments\n{USAGE}");
            return ExitCode::from(2);
        }
        _ => {}
    }
    let rest: Vec<String> = all.collect();
    if setup_after_option(first.as_deref(), &rest) {
        eprintln!("pezate: setup takes no arguments\n{USAGE}");
        return ExitCode::from(2);
    }
    let all = rest.into_iter();
    // Alone only, before any command.
    if first.as_deref() == Some("--version") && all.len() == 0 {
        println!("{}", pezate_cli::version());
        return ExitCode::SUCCESS;
    }
    let args = match parse_args(first.into_iter().chain(all)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pezate: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pezate: {e}");
            ExitCode::from(exit_status(&args, &e))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{parse_args, read_regular};

    /// `install-message` is for install_pezate.sh only: not in the help.
    #[test]
    fn install_message_is_hidden() {
        assert!(!super::USAGE.contains("install-message"));
    }

    /// Every command of the usage is in the dashboard help's list of
    /// commands, with its options taken away, but `pezate dashboard`
    /// (the screen the help is in) and the `--json` forms (the line
    /// under the list says they are for the command line).
    #[test]
    fn every_command_of_the_usage_is_in_the_dashboards_help() {
        let listed: Vec<&str> = pezate_cli::dashboard::words::COMMANDS
            .iter()
            .flat_map(|(c, _, _)| c.split(", "))
            .collect();
        let mut seen = 0;
        for line in super::USAGE
            .lines()
            .filter_map(|l| l.strip_prefix("  pezate "))
        {
            for form in line.split(" | ") {
                let words: Vec<&str> = form
                    .split(' ')
                    .take_while(|w| {
                        !w.starts_with('[')
                            && (!w.starts_with("--")
                                || matches!(*w, "--dangerous" | "--planner" | "--version"))
                    })
                    .map(|w| if w.starts_with('<') { "<id>" } else { w })
                    .collect();
                let command = format!("pezate {}", words.join(" "));
                if command == "pezate dashboard"
                    || (form.ends_with("--json") && listed.contains(&command.as_str()))
                {
                    continue;
                }
                assert!(
                    listed.contains(&command.as_str()),
                    "{command} (from {form})"
                );
                seen += 1;
            }
        }
        assert_eq!(seen, 18);
    }

    #[test]
    fn setup_after_an_option_is_a_wrong_command_line() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(super::setup_after_option(
            Some("--socket"),
            &v(&["x", "setup"])
        ));
        assert!(super::setup_after_option(Some("--json"), &v(&["setup"])));
        assert!(!super::setup_after_option(Some("show"), &v(&["setup"])));
        assert!(!super::setup_after_option(Some("--socket"), &v(&["x"])));
        assert!(!super::setup_after_option(None, &[]));
    }

    /// The command line `v`, with `/bin/false` for ssh-keygen: every key
    /// passes the passphrase check (any end but 0), and no real key of
    /// the user running the tests is opened.
    fn args(v: &[&str]) -> Result<super::Args, String> {
        parse_args(v.iter().map(|s| s.to_string())).map(|mut a| {
            a.ssh_keygen = Some("/bin/false".into());
            a
        })
    }

    #[test]
    fn default_socket_is_where_the_daemon_listens() {
        assert_eq!(super::DEFAULT_SOCKET, pezate_ipc::ADMIN_SOCKET);
        assert_eq!(
            std::path::Path::new(pezate_ipc::RUNTIME_DIR).join("admin/admin.sock"),
            std::path::Path::new(super::DEFAULT_SOCKET)
        );
    }

    #[test]
    fn every_listed_option_and_command_is_handled() {
        // The lists gate the parser; each entry must also have its own
        // branch, or the manual page would name something refused.
        for opt in pezate_cli::OPTIONS {
            for cmd in pezate_cli::COMMANDS {
                for v in [&[*cmd, opt][..], &[*cmd, opt, "x"][..]] {
                    if let Err(e) = args(v) {
                        assert_ne!(e, "unknown option", "{v:?}");
                    }
                }
            }
        }
        for cmd in pezate_cli::COMMANDS {
            let a = args(&[cmd, "--socket", "/nonexistent/x.sock"]).unwrap();
            assert_ne!(super::run(&a).unwrap_err(), super::USAGE, "{cmd}");
        }
        let a = args(&["frobnicate", "--socket", "/nonexistent/x.sock"]).unwrap();
        assert_eq!(super::run(&a).unwrap_err(), super::USAGE);
        assert_eq!(args(&["show", "--yes"]).unwrap_err(), "unknown option");
    }

    #[test]
    fn list_takes_a_state_json_and_a_socket_only() {
        let a = args(&["list", "--state", "pending", "--json"]).unwrap();
        assert_eq!((a.state.as_deref(), a.json), (Some("pending"), true));
        assert!(args(&["list"]).unwrap().state.is_none());
        for bad in [
            &["list", "pp-1"][..],
            &["list", "--key", "k"][..],
            &["list", "--reason", "r"][..],
            &["list", "--dangerous"][..],
            &["list", "--out", "d"][..],
        ] {
            assert_eq!(
                args(bad).unwrap_err(),
                "list takes only --state, --json and --socket",
                "{bad:?}"
            );
        }
        for cmd in ["status", "show", "approve"] {
            assert_eq!(
                args(&[cmd, "--state", "pending"]).unwrap_err(),
                "--state is an option of list"
            );
        }
        assert_eq!(
            args(&["list", "--state"]).unwrap_err(),
            "--state needs a value"
        );
        // A wrong state is refused before connecting.
        let a = args(&[
            "list",
            "--state",
            "bogus",
            "--socket",
            "/nonexistent/x.sock",
        ])
        .unwrap();
        let e = super::run(&a).unwrap_err();
        assert!(e.starts_with("--state is one of: "), "{e}");
        // Not reachable: the same error as the other admin commands.
        let a = args(&["list", "--socket", "/nonexistent/x.sock"]).unwrap();
        assert_eq!(super::run(&a).unwrap_err(), super::CONNECT_FAILED);
        assert!(super::USAGE.contains("pezate list [--state <state>] [--json]"));
    }

    #[test]
    fn check_takes_json_and_a_socket_only() {
        let a = args(&["check", "--json"]).unwrap();
        assert_eq!((a.command.as_str(), a.json), ("check", true));
        assert!(!args(&["check"]).unwrap().json);
        for bad in [
            &["check", "pp-1"][..],
            &["check", "pezate-collect.service"][..],
            &["check", "--key", "k"][..],
            &["check", "--reason", "r"][..],
            &["check", "--dangerous"][..],
            &["check", "--cancel"][..],
            &["check", "--out", "d"][..],
        ] {
            let e = args(bad).unwrap_err();
            assert!(
                e == "check takes only --json and --socket"
                    || e.ends_with("is an option of rollback"),
                "{bad:?}: {e}"
            );
        }
        assert_eq!(
            args(&["check", "--state", "pending"]).unwrap_err(),
            "--state is an option of list"
        );
        let a = args(&["check", "--socket", "/nonexistent/x.sock"]).unwrap();
        assert_eq!(super::run(&a).unwrap_err(), super::CONNECT_FAILED);
        assert!(super::USAGE.contains("pezate check [--json]"));
        assert!(pezate_cli::COMMANDS.contains(&"check"));
    }

    /// `show` and `approve` given a hand-off exit with their own status,
    /// 3; the same refusal for `rollback`, and any other error, stays 1.
    #[test]
    fn show_and_approve_of_a_hand_off_have_their_own_exit_status() {
        let refusal = format!(
            "executor refused: hand_off_not_approvable ({})",
            pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE_DETAIL
        );
        assert_eq!(
            refusal,
            "executor refused: hand_off_not_approvable (pezate does not apply this procedure; write it out with pezate hand-off)"
        );
        assert_eq!(super::EXIT_HAND_OFF, 3);
        for cmd in [
            &["show", "pp-1"][..],
            &["approve", "pp-1", "--key", "k"][..],
            &["approve", "--dangerous", "pp-1", "--key", "k"][..],
        ] {
            let a = args(cmd).unwrap();
            assert_eq!(super::exit_status(&a, &refusal), 3, "{cmd:?}");
            for e in [
                "executor refused: unknown_plan (no such plan)",
                "executor refused: hand_off_not_approvablex (x)",
                "executor refused: approval_does_not_match (x)",
                "cannot connect to the executor",
            ] {
                assert_eq!(super::exit_status(&a, e), 1, "{cmd:?} {e}");
            }
        }
        let rollback = args(&["rollback", "pp-1", "--json"]).unwrap();
        assert_eq!(super::exit_status(&rollback, &refusal), 1);
    }

    /// A connection refused by one of the executor's limits: every
    /// command exits 4, not 1 (not reached) nor 3 (a hand-off).
    #[test]
    fn executor_busy_has_its_own_exit_status() {
        let busy = format!(
            "executor refused: {} ({})",
            pezate_ipc::EXECUTOR_BUSY,
            pezate_ipc::EXECUTOR_BUSY_DETAIL
        );
        assert_eq!(super::EXIT_EXECUTOR_BUSY, 4);
        for cmd in [
            &["status"][..],
            &["status", "pp-1"][..],
            &["show", "pp-1"][..],
            &["pause"][..],
            &["rollback", "pp-1", "--key", "k"][..],
        ] {
            let a = args(cmd).unwrap();
            assert_eq!(super::exit_status(&a, &busy), 4, "{cmd:?}");
            for e in [
                "cannot connect to the executor",
                "executor refused: busy (the executor is running a procedure; try again later)",
                "executor refused: executor_busyx (x)",
            ] {
                assert_ne!(super::exit_status(&a, e), 4, "{cmd:?} {e}");
            }
        }
    }

    /// The dashboard's rollback: every byte of the request is written
    /// before `call_then_await` returns (the executor has it whatever
    /// becomes of this process); only the answer comes later, through
    /// the receiver, with the advice applied. No connection: an error
    /// at once, nothing sent.
    #[test]
    fn the_dashboard_rollback_is_written_before_the_wait() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("pezate-cli-await-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("admin.sock");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let req = pezate_ipc::AdminRequest::Pause {};
        let rx =
            super::call_then_await::<pezate_ipc::Empty>(&sock, &req, |e| format!("{e}\nadvice"))
                .unwrap();
        // Not one byte was read yet: the whole request, and the end of
        // the writing side, are already there.
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(got, pezate_ipc::encode_request(&req).unwrap());
        assert!(rx.try_recv().is_err());
        let line = br#"{"v":1,"ok":false,"error":{"code":"executor_busy","detail":"try again"}}"#;
        s.write_all(line).unwrap();
        s.write_all(b"\n").unwrap();
        drop(s);
        let answer = rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
        assert_eq!(
            answer.unwrap_err(),
            "executor refused: executor_busy (try again)\nadvice"
        );
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
        let none = std::path::Path::new("/nonexistent/x.sock");
        let e = super::call_then_await::<pezate_ipc::Empty>(none, &req, |e| format!("{e}\nadvice"))
            .unwrap_err();
        assert!(e.ends_with("\nadvice"), "{e}");
    }

    /// Live, over a real socket that answers like a full executor: the
    /// command fails with the refusal, exit status 4.
    #[test]
    fn a_full_executor_is_told_apart_from_one_not_reached() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("pezate-cli-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("admin.sock");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_write_timeout(Some(std::time::Duration::from_secs(30)))
                .unwrap();
            let line = br#"{"v":1,"ok":false,"error":{"code":"executor_busy","detail":"too many connections; try again later"}}"#;
            let _ = s.write_all(line);
            let _ = s.write_all(b"\n");
        });
        let a = args(&["pause", "--socket", sock.to_str().unwrap()]).unwrap();
        let e = super::run(&a).unwrap_err();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            e,
            "executor refused: executor_busy (too many connections; try again later)"
        );
        assert_eq!(super::exit_status(&a, &e), 4);
    }

    /// `target_not_available` to `show`, live over a socket, and to
    /// `approve` (with or without `--dangerous`): the refusal, then the
    /// fixed sentence with the plan id.
    #[test]
    fn target_not_available_is_explained_in_show_and_approve() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("pezate-cli-tna-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("admin.sock");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let _ = std::io::Read::read_to_end(&mut s, &mut req);
            let line = br#"{"v":1,"ok":false,"error":{"code":"target_not_available","detail":"refused by the executor"}}"#;
            let _ = s.write_all(line);
            let _ = s.write_all(b"\n");
        });
        let a = args(&["show", "pp-7", "--socket", sock.to_str().unwrap()]).unwrap();
        let e = super::run(&a).unwrap_err();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let want = "executor refused: target_not_available (refused by the executor)\n\
                    The version this plan updates to is no longer offered by apt on this host";
        assert!(e.starts_with(want), "{e}");
        assert!(
            e.ends_with("you can reject this one with pezate reject pp-7 --reason <text>."),
            "{e}"
        );
        let refused = "executor refused: target_not_available (refused by the executor)";
        let none = std::path::Path::new("/nonexistent/x.sock");
        for cmd in [
            &["approve", "pp-7"][..],
            &["approve", "--dangerous", "pp-7"][..],
        ] {
            let a = args(cmd).unwrap();
            assert_eq!(
                super::refusal_advice(&a, none, refused.to_string()),
                pezate_cli::refusal::with_advice(refused.to_string(), "pp-7", &|| None),
                "{cmd:?}"
            );
            assert!(
                super::refusal_advice(&a, none, refused.to_string()).contains("pezate reject pp-7")
            );
        }
    }

    /// A `target_not_available` answer that names packages, live over a
    /// socket: `show` prints the refusal, the line with the packages,
    /// then the fixed sentence. `approve` and `approve --dangerous` get
    /// the same answer from the same call ([`super::call`], the first
    /// thing each sends) and print it the same way.
    #[test]
    fn the_packages_not_offered_are_named_in_show_and_approve() {
        use std::io::Write;
        let want = "executor refused: target_not_available (refused by the executor)\n\
                    Not offered by apt on this host: libfoo 1.2-3, bar 2.0 and 2 more\n\
                    The version this plan updates to is no longer offered by apt on this host";
        let check = |cmd: &[&str], e: &str| {
            assert!(e.starts_with(want), "{cmd:?}: {e}");
            assert!(
                e.ends_with("you can reject this one with pezate reject pp-7 --reason <text>."),
                "{cmd:?}: {e}"
            );
            assert_eq!(e.lines().count(), 3, "{cmd:?}: {e}");
        };
        let dir = std::env::temp_dir().join(format!("pezate-cli-tnan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("admin.sock");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut s, _) = l.accept().unwrap();
                let mut req = Vec::new();
                let _ = std::io::Read::read_to_end(&mut s, &mut req);
                let line = br#"{"v":1,"ok":false,"error":{"code":"target_not_available","detail":"refused by the executor","not_offered":{"packages":[{"step":1,"name":"libfoo","version":"1.2-3"},{"step":4,"name":"bar","version":"2.0"}],"more":2}}}"#;
                let _ = s.write_all(line);
                let _ = s.write_all(b"\n");
            }
        });
        let show = ["show", "pp-7", "--socket", sock.to_str().unwrap()];
        let a = args(&show).unwrap();
        check(&show, &super::run(&a).unwrap_err());
        for cmd in [
            &["approve", "pp-7"][..],
            &["approve", "--dangerous", "pp-7"][..],
        ] {
            let a = args(cmd).unwrap();
            // What the command's first request gets from the executor.
            let plan_id = "pp-7".to_string();
            let refused = if cmd.contains(&"--dangerous") {
                let req = pezate_ipc::AdminRequest::ShowSecond { plan_id };
                super::call::<pezate_exec::ShownSecond>(&sock, &req).map(|_| ())
            } else {
                let req = pezate_ipc::AdminRequest::Show { plan_id };
                super::call::<pezate_exec::Shown>(&sock, &req).map(|_| ())
            }
            .unwrap_err();
            check(cmd, &super::refusal_advice(&a, &sock, refused));
        }
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `expired` to `show`, live over a socket: the refusal, then the
    /// fixed sentence with the expiry read from one `status` answer; the
    /// same for `approve` (with or without `--dangerous`).
    #[test]
    fn expired_is_explained_in_show_and_approve() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("pezate-cli-exp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("admin.sock");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let hash = format!("sha256:{}", "0".repeat(64));
        let status = format!(
            r#"{{"v":1,"ok":true,"result":{{"version":"0.5.1","host_id":"{}","paused":false,"log":{{"file":"audit.jsonl","seq":1,"hash":"{hash}"}},"plans":[{{"plan_id":"pp-7","plan_hash":"{hash}","state":"expired","expires_at":"2026-12-18T03:00:00Z"}}]}}}}"#,
            "0".repeat(32)
        );
        let server = std::thread::spawn(move || {
            let answers = [
                br#"{"v":1,"ok":false,"error":{"code":"expired","detail":"refused by the executor"}}"#.to_vec(),
                status.into_bytes(),
            ];
            for answer in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut req = Vec::new();
                let _ = std::io::Read::read_to_end(&mut s, &mut req);
                let _ = s.write_all(&answer);
                let _ = s.write_all(b"\n");
            }
        });
        let a = args(&["show", "pp-7", "--socket", sock.to_str().unwrap()]).unwrap();
        let e = super::run(&a).unwrap_err();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            e,
            "executor refused: expired (refused by the executor)\n\
             This plan expired at 2026-12-18T03:00:00Z, so it can no longer be approved; plans \
             expire so that an old plan is not applied to a host that has changed since. pezate \
             makes a new plan at a later collection if an update is still needed."
        );
        // approve: the same sentence; the executor not reached for the
        // time, `(unreadable)`.
        let none = std::path::Path::new("/nonexistent/x.sock");
        let refused = "executor refused: expired (refused by the executor)";
        for cmd in [
            &["approve", "pp-7"][..],
            &["approve", "--dangerous", "pp-7"][..],
        ] {
            let a = args(cmd).unwrap();
            let t = super::refusal_advice(&a, none, refused.to_string());
            assert!(
                t.starts_with(&format!("{refused}\nThis plan expired at (unreadable), so")),
                "{cmd:?}: {t}"
            );
        }
    }

    #[test]
    fn status_arguments() {
        let a = args(&["status"]).unwrap();
        assert_eq!(
            (a.command.as_str(), a.plan_id, a.json),
            ("status", None, false)
        );
        for v in [
            &["status", "pp-1", "--json"][..],
            &["status", "--json", "pp-1"][..],
        ] {
            let a = args(v).unwrap();
            assert_eq!(a.plan_id.as_deref(), Some("pp-1"));
            assert!(a.json);
        }
        let a = args(&["status", "--json"]).unwrap();
        assert!(a.json && a.plan_id.is_none());
        assert_eq!(
            args(&["status", "pp-1", "pp-2"]).unwrap_err(),
            "too many arguments"
        );
        assert_eq!(args(&["status", "--all"]).unwrap_err(), "unknown option");
        for extra in [
            &["status", "--dangerous"][..],
            &["status", "pp-1", "--key", "k"][..],
            &["status", "--reason", "r"][..],
        ] {
            assert!(args(extra).is_err(), "{extra:?}");
        }
        // A bad plan id parses but is refused before anything is sent.
        let a = args(&["status", "PP 1"]).unwrap();
        assert!(pezate_cli::status::target(a.plan_id.as_deref()).is_err());
    }

    #[test]
    fn status_of_an_unknown_plan_fails_without_a_daemon_answering_it() {
        // No socket: a bad plan id is refused first, before connecting.
        let a = args(&["status", "bad id", "--socket", "/nonexistent/x.sock"]).unwrap();
        let e = super::run(&a).unwrap_err();
        assert_eq!(e, "bad_plan_id");
        let a = args(&["status", "pp-1", "--socket", "/nonexistent/x.sock"]).unwrap();
        assert_eq!(
            super::run(&a).unwrap_err(),
            "cannot connect to the executor"
        );
    }

    #[test]
    fn keep_arguments() {
        let a = args(&["keep", "pp-1", "--key", "k", "--reason", "fixed_by_hand"]).unwrap();
        assert_eq!(
            (
                a.command.as_str(),
                a.plan_id.as_deref(),
                a.reason.as_deref()
            ),
            ("keep", Some("pp-1"), Some("fixed_by_hand"))
        );
        assert!(args(&["keep", "pp-1", "--key", "k", "--reason", "accepted_as_is"]).is_ok());
        for bad in [
            &["keep", "pp-1", "--key", "k", "--reason", "it is fine"][..],
            &["keep", "pp-1", "--key", "k", "--reason", "fixed"][..],
            &["keep", "pp-1", "--json"][..],
            &["keep", "pp-1", "--cancel"][..],
            &["keep", "--dangerous", "pp-1"][..],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
        // Each needed part is asked for before anything is sent.
        let sock = "/nonexistent/x.sock";
        for (v, e) in [
            (&["keep", "--socket", sock][..], "plan_id needed"),
            (
                &["keep", "pp-1", "--key", "k", "--socket", sock][..],
                "--reason needed",
            ),
        ] {
            assert_eq!(super::run(&args(v).unwrap()).unwrap_err(), e, "{v:?}");
        }
        let a = args(&[
            "keep",
            "pp-1",
            "--key",
            "k",
            "--reason",
            "fixed_by_hand",
            "--socket",
            sock,
        ])
        .unwrap();
        assert_eq!(
            super::run(&a).unwrap_err(),
            "cannot connect to the executor"
        );
        // No --key: the default key is looked for before anything is
        // sent: refused when there is none, used when it is good.
        let mut a = args(&["keep", "pp-1", "--socket", sock]).unwrap();
        let t = KeyTree::new("keep");
        a.key_places = t.places();
        assert_eq!(super::run(&a).unwrap_err(), missing_key());
        t.add_good_key();
        a.reason = Some("fixed_by_hand".into());
        assert_eq!(
            super::run(&a).unwrap_err(),
            "cannot connect to the executor"
        );
    }

    /// The refusal for a missing default key, as printed.
    fn missing_key() -> String {
        use pezate_cli::default_key as dk;
        format!(
            "refusing to continue: {}\n{}",
            dk::MISSING,
            dk::advice(dk::MISSING)
        )
    }

    /// A passwd file naming the test user with an empty home directory,
    /// and an empty `signers.d`, in a temporary directory removed on drop.
    struct KeyTree(std::path::PathBuf, u32);

    impl Drop for KeyTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl KeyTree {
        fn new(tag: &str) -> KeyTree {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let root = std::env::temp_dir()
                .join(format!("pezate-cli-main-key-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for d in ["home", "signers.d"] {
                std::fs::create_dir_all(root.join(d)).unwrap();
                std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let uid = std::fs::metadata(&root).unwrap().uid();
            std::fs::write(
                root.join("passwd"),
                format!("t:x:{uid}:{uid}::{}:/bin/sh\n", root.join("home").display()),
            )
            .unwrap();
            KeyTree(root, uid)
        }

        fn places(&self) -> super::KeyPlaces {
            super::KeyPlaces {
                passwd: self.0.join("passwd"),
                config: self.0.join("no-config.toml"),
                signers: Some(self.0.join("signers.d")),
                uid: Some(self.1),
                // The test user stands for root.
                root: self.1,
            }
        }

        /// A key pair in the home directory, its public key in `signers.d`.
        fn add_good_key(&self) {
            use ssh_key::{private::Ed25519Keypair, PrivateKey};
            use std::os::unix::fs::PermissionsExt;
            let dir = self.0.join("home/.config/pezate");
            std::fs::create_dir_all(&dir).unwrap();
            for d in ["home/.config", "home/.config/pezate"] {
                std::fs::set_permissions(self.0.join(d), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let k = PrivateKey::from(Ed25519Keypair::from_seed(&[5; 32]));
            let line = format!("{}\n", k.public_key().to_openssh().unwrap());
            let private = dir.join("approval_ed25519");
            std::fs::write(&private, "not read").unwrap();
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::write(dir.join("approval_ed25519.pub"), &line).unwrap();
            std::fs::write(self.0.join("signers.d/p.pub"), &line).unwrap();
        }

        /// The private key of [`KeyTree::add_good_key`].
        fn key(&self) -> std::path::PathBuf {
            self.0.join("home/.config/pezate/approval_ed25519")
        }

        /// A security key's public key as the `.pub` of the key and in
        /// `signers.d`.
        fn make_security_key(&self) {
            use ssh_key::private::Ed25519Keypair;
            use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};
            let k = Ed25519Keypair::from_seed(&[6; 32]);
            let data = KeyData::SkEd25519(SkEd25519::new(Ed25519PublicKey(k.public.0), "ssh:"));
            let line = format!(
                "{}\n",
                ssh_key::PublicKey::new(data, "sk").to_openssh().unwrap()
            );
            assert!(line.starts_with("sk-ssh-ed25519@openssh.com "));
            std::fs::write(
                self.0.join("home/.config/pezate/approval_ed25519.pub"),
                &line,
            )
            .unwrap();
            std::fs::write(self.0.join("signers.d/p.pub"), &line).unwrap();
        }

        /// A fake ssh-keygen that appends its arguments to `calls` and
        /// exits with `exit`. Written from a child `sh`, so that no write
        /// descriptor of it is open in this process (ETXTBSY).
        fn fake_ssh_keygen(&self, exit: u8) -> String {
            use std::io::Write;
            let p = self.0.join(format!("ssh-keygen-{exit}"));
            let text = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit {exit}\n",
                self.calls_file().display()
            );
            let mut c = std::process::Command::new("/bin/sh")
                .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
                .arg(&p)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            assert!(c.wait().unwrap().success());
            p.to_str().unwrap().to_string()
        }

        fn calls_file(&self) -> std::path::PathBuf {
            self.0.join("calls")
        }

        /// What the fake ssh-keygen was called with, and forget it.
        fn take_calls(&self) -> String {
            let c = std::fs::read_to_string(self.calls_file()).unwrap_or_default();
            let _ = std::fs::remove_file(self.calls_file());
            c
        }
    }

    /// The command lines of every command that signs with the approval
    /// key, without `--key` (the default key) and with it.
    fn signing_commands(t: &KeyTree) -> Vec<super::Args> {
        let sock = "/nonexistent/x.sock";
        let key = t.key();
        let key = key.to_str().unwrap();
        let mut out = Vec::new();
        for given in [false, true] {
            for v in [
                &["approve", "pp-1"][..],
                &["approve", "--dangerous", "pp-1"][..],
                &["rollback", "pp-1"][..],
                &["keep", "pp-1", "--reason", "fixed_by_hand"][..],
            ] {
                let mut v = v.to_vec();
                v.extend(["--socket", sock]);
                if given {
                    v.extend(["--key", key]);
                }
                let mut a = args(&v).unwrap();
                a.key_places = t.places();
                out.push(a);
            }
        }
        out
    }

    fn refusal(code: &str) -> String {
        format!(
            "refusing to continue: {code}\n{}",
            pezate_cli::default_key::advice(code)
        )
    }

    /// Every command that signs checks the key's passphrase right after
    /// choosing it, before anything is shown or sent: a key that opens
    /// with the empty passphrase is refused with the same code and
    /// sentence, and ssh-keygen is run once, with `-y -P ''` only (it
    /// never signs). With a passphrase, the command goes on (here to the
    /// executor that is not there, or to the terminal it needs).
    #[test]
    fn every_signing_command_refuses_a_key_without_a_passphrase() {
        let t = KeyTree::new("nopass");
        t.add_good_key();
        let no = t.fake_ssh_keygen(0);
        let yes = t.fake_ssh_keygen(255);
        let want = format!("-y -P  -f {}\n", t.key().display());
        let all = signing_commands(&t);
        assert_eq!(all.len(), 8);
        for mut a in all {
            let what = format!("{} {:?} {}", a.command, a.key, a.dangerous);
            a.ssh_keygen = Some(no.clone());
            assert_eq!(
                super::run(&a).unwrap_err(),
                refusal(pezate_cli::default_key::NO_PASSPHRASE),
                "{what}"
            );
            assert_eq!(t.take_calls(), want, "{what}");
            a.ssh_keygen = Some(yes.clone());
            let e = super::run(&a).unwrap_err();
            assert!(!e.contains("approval_key_"), "{what}: {e}");
            assert!(
                e == "cannot connect to the executor" || e.ends_with("needs a terminal"),
                "{what}: {e}"
            );
            assert_eq!(t.take_calls(), want, "{what}");
        }
        // rollback --json signs nothing and chooses no key.
        let mut a = args(&[
            "rollback",
            "pp-1",
            "--json",
            "--socket",
            "/nonexistent/x.sock",
        ])
        .unwrap();
        a.ssh_keygen = Some(no);
        assert_eq!(
            super::run(&a).unwrap_err(),
            "cannot connect to the executor"
        );
        assert_eq!(t.take_calls(), "");
    }

    /// Without a terminal that can be opened, the fixed code and its
    /// sentence; with one, nothing. The terminal is a file of the test,
    /// and the default of these tests is not the real one.
    #[test]
    fn a_login_without_a_terminal_is_refused_before_the_signature() {
        let t = KeyTree::new("notty");
        assert_eq!(super::SIGNING_TERMINAL, "/dev/null");
        for mut a in signing_commands(&t) {
            assert_eq!(a.terminal(), std::path::Path::new("/dev/null"));
            assert_eq!(super::signing_terminal(&a), Ok(()));
            a.terminal = Some(t.0.join("no-such-terminal"));
            assert_eq!(
                super::signing_terminal(&a).unwrap_err(),
                "refusing to continue: approval_key_no_terminal\n\
                 ssh-keygen cannot ask for the passphrase of the approval key here: \
                 this login has no terminal that can be opened (/dev/tty), so nothing \
                 was signed. Run this from a login that has a terminal, such as an SSH \
                 session or the console."
            );
            assert_eq!(
                super::signing_terminal(&a).unwrap_err(),
                refusal(pezate_cli::default_key::NO_TERMINAL)
            );
        }
        // No ssh-keygen was run for it.
        assert_eq!(t.take_calls(), "");
    }

    #[test]
    fn a_question_needs_a_terminal_on_both_the_input_and_the_output() {
        assert!(super::question_terminal_of(true, true));
        // The output goes to a file or a pipe: nobody reads the screen.
        assert!(!super::question_terminal_of(true, false));
        assert!(!super::question_terminal_of(false, true));
        assert!(!super::question_terminal_of(false, false));
        // Under the test runner at least one of the two is not a
        // terminal, or both are (run by hand): the check agrees with the
        // two it is made of.
        use std::io::IsTerminal;
        assert_eq!(
            super::question_terminal(),
            std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
        );
        // One fixed line a command, whichever of the two is missing.
        for e in [
            super::E_APPROVE_TERMINAL,
            super::E_SECOND_TERMINAL,
            super::E_ROLLBACK_TERMINAL,
            super::E_KEEP_TERMINAL,
        ] {
            assert!(e.ends_with("needs a terminal"), "{e}");
            assert!(!e.contains("input") && !e.contains("stdin"), "{e}");
        }
        assert_eq!(super::E_APPROVE_TERMINAL, "approval needs a terminal");
        assert_eq!(
            super::E_SECOND_TERMINAL,
            "the second stage needs a terminal"
        );
        assert_eq!(super::E_ROLLBACK_TERMINAL, "a rollback needs a terminal");
        assert_eq!(super::E_KEEP_TERMINAL, "a keep needs a terminal");
    }

    #[test]
    fn a_missing_ssh_keygen_refuses_every_signing_command() {
        let t = KeyTree::new("nokeygen");
        t.add_good_key();
        for mut a in signing_commands(&t) {
            a.ssh_keygen = Some(t.0.join("no-such").to_str().unwrap().into());
            assert_eq!(
                super::run(&a).unwrap_err(),
                "refusing to continue: ssh_keygen_not_found"
            );
        }
    }

    /// A security key is refused by its public key's type, before
    /// ssh-keygen is run at all: the default key's `.pub`, or the `.pub`
    /// next to `--key`, or `--key` naming a `.pub` file.
    #[test]
    fn every_signing_command_refuses_a_security_key() {
        let t = KeyTree::new("sk");
        t.add_good_key();
        t.make_security_key();
        let no = t.fake_ssh_keygen(0);
        let want = refusal(pezate_cli::default_key::KIND_NOT_SUPPORTED);
        for mut a in signing_commands(&t) {
            a.ssh_keygen = Some(no.clone());
            assert_eq!(super::run(&a).unwrap_err(), want, "{}", a.command);
            assert_eq!(t.take_calls(), "", "{}", a.command);
        }
        let mut a = args(&["approve", "pp-1", "--socket", "/nonexistent/x.sock"]).unwrap();
        a.key = Some(t.key().with_extension("pub"));
        assert_eq!(super::run(&a).unwrap_err(), want);
    }

    /// A key given with `--key` whose public key is not in `signers.d`
    /// is refused with the executor's `unknown_signer` before anything
    /// is fetched, shown or signed, by every command that signs (here
    /// before connecting to the executor, which is not there, and before
    /// ssh-keygen is run). A listed key goes on as before.
    #[test]
    fn every_signing_command_refuses_a_given_key_not_in_signers_d() {
        let t = KeyTree::new("unlisted");
        t.add_good_key();
        let yes = t.fake_ssh_keygen(255);
        // Listed: on to the executor or the terminal, as before.
        for mut a in signing_commands(&t) {
            let what = format!("{} {:?} {}", a.command, a.key, a.dangerous);
            a.ssh_keygen = Some(yes.clone());
            let e = super::run(&a).unwrap_err();
            assert!(
                e == "cannot connect to the executor" || e.ends_with("needs a terminal"),
                "{what}: {e}"
            );
            assert_ne!(t.take_calls(), "", "{what}");
        }
        // The same key no longer in signers.d.
        std::fs::remove_file(t.0.join("signers.d/p.pub")).unwrap();
        for mut a in signing_commands(&t).into_iter().filter(|a| a.key.is_some()) {
            let what = format!("{} {}", a.command, a.dangerous);
            a.ssh_keygen = Some(yes.clone());
            assert_eq!(
                super::run(&a).unwrap_err(),
                "refusing to continue: unknown_signer",
                "{what}"
            );
            assert_eq!(t.take_calls(), "", "{what}");
        }
    }

    #[test]
    fn rollback_arguments() {
        let a = args(&["rollback", "pp-1", "--key", "k"]).unwrap();
        assert_eq!(
            (a.command.as_str(), a.plan_id.as_deref(), a.json, a.cancel),
            ("rollback", Some("pp-1"), false, false)
        );
        assert!(a.key.is_some());
        let a = args(&["rollback", "pp-1", "--json"]).unwrap();
        assert!(a.json && a.key.is_none());
        let a = args(&["rollback", "pp-1", "--cancel"]).unwrap();
        assert!(a.cancel);
        for bad in [
            &["rollback", "pp-1", "--json", "--key", "k"][..],
            &["rollback", "pp-1", "--dangerous"][..],
            &["rollback", "pp-1", "--reason", "r"][..],
            &["approve", "pp-1", "--cancel"][..],
            &["status", "--cancel"][..],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    /// The files of `dir`, each as its path below `dir`, its mode and
    /// its bytes (a folder with no bytes), in order.
    fn tree(dir: &std::path::Path) -> Vec<(String, u32, Vec<u8>)> {
        use std::os::unix::fs::PermissionsExt;
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                let m = std::fs::symlink_metadata(e.path()).unwrap();
                let rel = e.path().strip_prefix(dir).unwrap().display().to_string();
                let mode = m.permissions().mode() & 0o7777;
                if m.is_dir() {
                    todo.push(e.path());
                    out.push((rel, mode, Vec::new()));
                } else {
                    out.push((rel, mode, std::fs::read(e.path()).unwrap()));
                }
            }
        }
        out.sort();
        out
    }

    /// The dashboard's `Write it out as files` sends what `pezate
    /// hand-off` sends (one `hand_off`, only after the checks) and
    /// writes the same files, with the same names and modes; a folder
    /// that is refused is refused before anything is sent, as by the
    /// command.
    #[test]
    fn the_dashboard_writes_out_what_the_command_writes() {
        use pezate_cli::dashboard::write_out::Writer;
        use pezate_cli::hand_off as ho;
        use pezate_plan_model as plan;
        use std::os::unix::fs::PermissionsExt;
        let proc = plan::Procedure {
            schema: plan::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: "0123456789abcdef0123456789abcdef".into(),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: format!("sha256:{}", "a".repeat(64)),
            steps: vec![
                plan::Step::Snapshot {},
                plan::Step::Package(plan::PackageStep {
                    action: plan::PackageAction::Upgrade,
                    name: "openssl".into(),
                    from: "1.0-1".into(),
                    to: Some("1.0-2".into()),
                    cves: vec![],
                }),
                plan::Step::Unit(plan::UnitStep {
                    action: plan::UnitAction::Restart,
                    name: "nginx.service".into(),
                }),
                plan::Step::Check(plan::CheckStep {
                    kind: plan::CheckKind::UnitActive,
                    name: Some("nginx.service".into()),
                    port: None,
                    url: None,
                    expect: None,
                    profile: None,
                }),
            ],
            explain: Some("Upgrade openssl.".into()),
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: None,
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        };
        let bytes = String::from_utf8(plan::canonical(&proc).unwrap()).unwrap();
        let fetched = pezate_ipc::HandOffFetched {
            plan_id: "pp-1".into(),
            plan_hash: plan::hash_bytes(bytes.as_bytes()),
            plan: bytes,
            scripts: vec![],
            format: "deb".into(),
            reasons: vec!["outside_restore_scope".into()],
            causes: vec!["outside_snapshot".into()],
            outside_scope: vec![],
            new_packages: vec![],
            details: vec![],
            config_sha256: None,
            stored_at: "2026-11-21T03:00:05Z".into(),
            expires_at: proc.expires_at.clone(),
        };
        let answer = ok_answer(&serde_json::to_value(&fetched).unwrap());
        let t = KeyTree::new("dash-hand-off");
        let out = |name: &str| {
            let d = t.0.join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            d
        };
        let (cli_dir, tui_dir) = (out("cli"), out("tui"));
        let cli = FakeExec::start(&t.0, "ho-cli.sock", vec![answer.clone()]);
        let a = args(&[
            "hand-off",
            "pp-1",
            "--out",
            cli_dir.to_str().unwrap(),
            "--socket",
            cli.sock.to_str().unwrap(),
        ])
        .unwrap();
        super::run(&a).unwrap();
        let by_cli = cli.seen();
        let tui = FakeExec::start(&t.0, "ho-tui.sock", vec![answer]);
        let mut d = super::dashboard_decider::Tui::new(tui.sock.clone());
        let dest = tui_dir.to_str().unwrap();
        assert!(!d.as_root());
        d.before(dest, "pp-1").unwrap();
        let text = d.write(dest, "pp-1").unwrap();
        let by_tui = tui.seen();
        assert_eq!(by_cli.len(), 1, "{by_cli:?}");
        assert_eq!(by_tui, by_cli);
        let v: serde_json::Value = serde_json::from_str(by_tui[0].trim_end()).unwrap();
        assert_eq!(v["op"], "hand_off");
        let (a, b) = (tree(&cli_dir), tree(&tui_dir));
        assert!(a.iter().any(|(p, _, _)| p == "pp-1/run.sh"), "{a:?}");
        assert!(
            a.iter().any(|(p, m, _)| p == "pp-1" && *m == 0o700),
            "{a:?}"
        );
        assert!(a
            .iter()
            .filter(|(_, _, b)| !b.is_empty())
            .all(|(_, m, _)| *m == 0o600));
        assert_eq!(a, b);
        assert!(
            text.contains(&format!("{}/pp-1", tui_dir.display())),
            "{text}"
        );
        assert!(
            text.contains(&format!("cd '{}/pp-1'", tui_dir.display())),
            "{text}"
        );
        // Written once already, or a folder others can write: refused
        // before anything is sent, with the command's codes.
        let again = FakeExec::start(&t.0, "ho-again.sock", vec![refused_answer("x")]);
        let mut d = super::dashboard_decider::Tui::new(again.sock.clone());
        let code = |r: Result<(), ho::Failed>| match r {
            Err(ho::Failed::Refused(s)) => s.code,
            _ => "not refused by a check",
        };
        assert_eq!(code(d.before(dest, "pp-1")), ho::DEST_EXISTS);
        let wide = out("wide");
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            code(d.before(wide.to_str().unwrap(), "pp-1")),
            ho::DEST_UNSAFE
        );
        assert_eq!(code(d.before("/tmp/a b", "pp-1")), ho::DEST_UNSAFE);
        // The export itself checks again: nothing replaced, nothing sent.
        assert_eq!(
            d.write(dest, "pp-1").unwrap_err(),
            ho::Failed::Refused(pezate_cli::Stop {
                code: ho::DEST_EXISTS
            })
        );
        assert!(again.seen().is_empty());
        assert_eq!(tree(&tui_dir), b);
    }

    /// The screen refuses the key of the first approval only when the
    /// configuration says `approval.second_signer = "other"`.
    #[test]
    fn the_second_signer_setting_is_read_from_the_configuration() {
        use super::dashboard_decider::second_signer_other;
        assert!(second_signer_other(Some(
            b"[approval]\nsecond_signer = \"other\"\n"
        )));
        assert!(!second_signer_other(Some(
            b"[approval]\nsecond_signer = \"same\"\n"
        )));
        assert!(!second_signer_other(Some(b"")));
        assert!(!second_signer_other(Some(b"not toml [")));
        assert!(!second_signer_other(None));
    }

    #[test]
    fn hand_off_takes_a_plan_id_out_and_socket_only() {
        let a = args(&["hand-off", "pp-1", "--out", "/tmp/x"]).unwrap();
        assert_eq!(a.out.as_deref(), Some("/tmp/x"));
        for bad in [
            &["hand-off", "pp-1", "--out"][..],
            &["hand-off", "pp-1", "--out", "/tmp/x", "--json"][..],
            &["hand-off", "pp-1", "--out", "/tmp/x", "--key", "k"][..],
            &["show", "pp-1", "--out", "/tmp/x"][..],
            &["status", "--out", "/tmp/x"][..],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
        // A destination that would be refused is refused before connecting.
        let a = args(&[
            "hand-off",
            "pp-1",
            "--out",
            "/tmp/a b",
            "--socket",
            "/nonexistent/x.sock",
        ])
        .unwrap();
        let e = super::run(&a).unwrap_err();
        assert!(e.ends_with("hand_off_dest_unsafe"), "{e}");
        let a = args(&["hand-off", "pp-1", "--socket", "/nonexistent/x.sock"]).unwrap();
        assert_eq!(super::run(&a).unwrap_err(), "--out needed");
    }

    #[test]
    fn an_existing_hand_off_folder_is_refused_before_fetching() {
        use std::os::unix::fs::PermissionsExt;
        // The socket does not exist: any fetch would fail to connect, so
        // the code that comes back tells whether a fetch was tried.
        let dir = std::env::temp_dir().join(format!("pezate-main-ho-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let out = dir.to_str().unwrap().to_string();
        let run = || {
            let a = args(&[
                "hand-off",
                "pp-1",
                "--out",
                &out,
                "--socket",
                "/nonexistent/x.sock",
            ])
            .unwrap();
            super::run(&a).unwrap_err()
        };
        // Nothing there yet: the checks pass and it goes on to fetch.
        assert_eq!(run(), "cannot connect to the executor");
        // Written once already: refused without fetching again.
        std::fs::create_dir(dir.join("pp-1")).unwrap();
        let e = run();
        assert!(e.ends_with("hand_off_dest_exists"), "{e}");
        // A folder others can write is refused before fetching too.
        std::fs::remove_dir(dir.join("pp-1")).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = run();
        assert!(e.ends_with("hand_off_dest_unsafe"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_cancel_and_missing_key_are_refused_before_connecting() {
        let a = args(&[
            "rollback",
            "pp-1",
            "--cancel",
            "--socket",
            "/nonexistent/x.sock",
        ])
        .unwrap();
        let e = super::run(&a).unwrap_err();
        assert!(e.starts_with("rollback_cancel_not_supported: "), "{e}");
        assert!(e.ends_with(pezate_exec::ROLLBACK_CANCEL_ADVICE));
        let a = args(&["rollback", "pp-1", "--socket", "/nonexistent/x.sock"]).unwrap();
        // No --key: the default key is looked for in the places given
        // (here a temporary passwd and home without a key), and refused
        // before anything is sent.
        let t = KeyTree::new("rollback");
        let mut a = a;
        a.key_places = t.places();
        assert_eq!(super::run(&a).unwrap_err(), missing_key());
        let a = args(&[
            "rollback",
            "pp-1",
            "--json",
            "--socket",
            "/nonexistent/x.sock",
        ])
        .unwrap();
        assert_eq!(
            super::run(&a).unwrap_err(),
            "cannot connect to the executor"
        );
    }

    #[test]
    fn only_a_signed_rollback_waits_longer() {
        use pezate_ipc::AdminRequest;
        use std::time::Duration;
        let rollback = AdminRequest::Rollback {
            plan_id: "pp-1".into(),
            cancel: false,
            signature: String::new(),
        };
        assert_eq!(super::read_timeout(&rollback), super::ROLLBACK_READ_TIMEOUT);
        assert_eq!(super::ROLLBACK_READ_TIMEOUT, Duration::from_secs(28 * 60));
        for other in [
            AdminRequest::ShowRollback {
                plan_id: "pp-1".into(),
            },
            AdminRequest::Show {
                plan_id: "pp-1".into(),
            },
            AdminRequest::Status {},
        ] {
            assert_eq!(super::read_timeout(&other), Duration::from_secs(120));
        }
    }

    #[test]
    fn only_a_signed_rollback_announces_its_wait() {
        use pezate_ipc::AdminRequest;
        let rollback = AdminRequest::Rollback {
            plan_id: "pp-1".into(),
            cancel: false,
            signature: String::new(),
        };
        assert_eq!(
            super::wait_notice(&rollback),
            Some((super::ROLLBACK_NOTICE_AFTER, super::ROLLBACK_NOTICE))
        );
        for other in [
            AdminRequest::ShowRollback {
                plan_id: "pp-1".into(),
            },
            AdminRequest::Status {},
        ] {
            assert_eq!(super::wait_notice(&other), None);
        }
        // The minutes in the line are the executor's own wait.
        let minutes = pezate_exec::ROLLBACK_WAIT_SECS / 60;
        assert_eq!(pezate_exec::ROLLBACK_WAIT_SECS % 60, 0);
        assert!(super::ROLLBACK_NOTICE.ends_with(&format!("(up to {minutes} minutes)")));
        assert!(super::ROLLBACK_NOTICE
            .bytes()
            .all(|b| (0x20..0x7f).contains(&b)));
        assert!(super::ROLLBACK_NOTICE_AFTER < super::READ_TIMEOUT);
    }

    #[test]
    fn a_slow_answer_is_announced_once_and_still_read() {
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (a, mut b) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            b.write_all(b"late").unwrap();
        });
        let mut err = Vec::new();
        let got = super::read_reply(
            &a,
            Duration::from_secs(20),
            Some((Duration::from_millis(50), "wait line")),
            &mut err,
        );
        t.join().unwrap();
        assert_eq!(got.unwrap(), b"late");
        assert_eq!(err, b"wait line\n");
    }

    #[test]
    fn a_quick_answer_is_not_announced() {
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"soon").unwrap();
        drop(b);
        let mut err = Vec::new();
        let got = super::read_reply(
            &a,
            Duration::from_secs(20),
            Some((Duration::from_secs(10), "wait line")),
            &mut err,
        );
        assert_eq!(got.unwrap(), b"soon");
        assert!(err.is_empty());
    }

    #[test]
    fn the_deadline_still_ends_the_wait() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        // The peer stays open and never answers.
        let (a, _b) = UnixStream::pair().unwrap();
        let mut err = Vec::new();
        let got = super::read_reply(
            &a,
            Duration::from_millis(200),
            Some((Duration::from_millis(50), "wait line")),
            &mut err,
        );
        assert_eq!(got.unwrap_err(), "read failed");
        assert_eq!(err, b"wait line\n");
        // Without a notice nothing is printed.
        let mut err = Vec::new();
        let got = super::read_reply(&a, Duration::from_millis(100), None, &mut err);
        assert_eq!(got.unwrap_err(), "read failed");
        assert!(err.is_empty());
    }

    #[test]
    fn the_rollback_timeout_covers_the_executor_waits() {
        use std::time::Duration;
        // The copy matches the executor's own deadline for the helper.
        assert_eq!(
            Duration::from_secs(super::ROLLBACK_HELPER_DEADLINE_SECS),
            pezate_exec_host::systemd_actions::ROLLBACK_DEADLINE
        );
        // Longer than the package manager wait plus the helper's job,
        // with the usual timeout left for the rest.
        let waits = Duration::from_secs(pezate_exec::ROLLBACK_WAIT_SECS)
            + pezate_exec_host::systemd_actions::ROLLBACK_DEADLINE;
        assert!(super::ROLLBACK_READ_TIMEOUT >= waits + super::READ_TIMEOUT);
    }

    #[test]
    fn the_read_timeout_covers_the_worst_case_of_check_with_a_margin() {
        use pezate_exec_host::systemd_actions as sa;
        use std::time::Duration;
        // The executor's longest check, from its own deadlines: the
        // connection, then per unit one timer read and one start.
        let units = u32::try_from(sa::FixedUnit::ALL.len()).unwrap();
        let worst = sa::FIXED_CONNECT_DEADLINE
            + (sa::FIXED_TIMER_READ_DEADLINE + sa::FIXED_START_DEADLINE) * units;
        assert_eq!(worst, sa::FIXED_CHECK_WORST_CASE);
        // Below what the command waits, with a margin to spare: one
        // reply timeout of the D-Bus library (25 s), for a call the bus
        // itself answers late, which the executor's deadlines do not cut.
        let margin = Duration::from_secs(25);
        let waits = super::read_timeout(&pezate_ipc::AdminRequest::Check {});
        assert_eq!(waits, super::READ_TIMEOUT);
        assert!(worst + margin <= waits, "{worst:?}");
        // The command's wait is not what was stretched to fit.
        assert_eq!(super::READ_TIMEOUT, Duration::from_secs(120));
    }

    #[test]
    fn a_busy_package_manager_refusal_carries_the_fixed_sentence() {
        let code = pezate_exec::ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT;
        let e = super::with_rollback_advice(format!(
            "executor refused: {code} (refused by the executor)"
        ));
        let (_, text) = pezate_render::heading::ROLLBACK_REFUSALS
            .iter()
            .find(|(c, _)| *c == code)
            .unwrap();
        assert!(e.ends_with(&format!("\n{code}: {text}")), "{e}");
        assert!(text.contains("nothing was changed"));
    }

    #[test]
    fn a_blocked_resume_lists_what_remains() {
        let e = super::with_resume_advice(
            "executor refused: host_blocked (not resumed: nothing can start while these \
             remain: pp-1 awaiting_reboot fake_failure; pp-2 needs_attention \
             rollback_unverified (class C))"
                .into(),
        );
        let lines: Vec<&str> = e.lines().collect();
        assert_eq!(
            lines[..3],
            [
                "executor refused: host_blocked: nothing can start while these remain:",
                "  pp-1 awaiting_reboot fake_failure",
                "  pp-2 needs_attention rollback_unverified (class C)",
            ]
        );
        assert_eq!(lines[3], pezate_render::heading::RESUME_BLOCKED);
        // Other errors are left as they are.
        let other = "executor refused: persist_failed (refused by the executor)";
        assert_eq!(super::with_resume_advice(other.into()), other);
    }

    #[test]
    fn a_newer_plan_refusal_carries_the_fixed_sentence() {
        let code = pezate_exec::NEWER_PLAN_APPLIED;
        let e = super::with_rollback_advice(format!(
            "executor refused: {code} (refused by the executor)"
        ));
        let (_, text) = pezate_render::heading::ROLLBACK_REFUSALS
            .iter()
            .find(|(c, _)| *c == code)
            .unwrap();
        assert!(e.ends_with(&format!("\n{code}: {text}")), "{e}");
        // Other errors are left as they are.
        let other = "executor refused: snapshot_missing (refused by the executor)";
        assert_eq!(super::with_rollback_advice(other.into()), other);
        assert_eq!(
            super::with_rollback_advice("cannot connect to the executor".into()),
            "cannot connect to the executor"
        );
    }

    #[test]
    fn a_denied_connect_names_the_admin_group() {
        use std::io::{Error, ErrorKind};
        let p = std::path::Path::new("/run/pezate-exec/admin/admin.sock");
        assert_eq!(
            super::connect_error(p, &Error::from(ErrorKind::PermissionDenied)),
            "cannot connect to the executor: permission denied on \
             /run/pezate-exec/admin/admin.sock; is this user in the pezate-admin \
             group? (log in again after adding it)"
        );
        // EACCES and EPERM are both permission denied.
        for errno in [13, 1] {
            let e = super::connect_error(p, &Error::from_raw_os_error(errno));
            assert!(e.starts_with("cannot connect to the executor: permission denied on "));
            assert!(e.contains("pezate-admin"), "{e}");
        }
        // Other causes keep the message as it was.
        for kind in [ErrorKind::NotFound, ErrorKind::ConnectionRefused] {
            assert_eq!(
                super::connect_error(p, &Error::from(kind)),
                "cannot connect to the executor"
            );
        }
        // The rollback advice leaves it as it is.
        let e = super::connect_error(p, &Error::from(ErrorKind::PermissionDenied));
        assert_eq!(super::with_rollback_advice(e.clone()), e);
    }

    #[test]
    fn a_denied_socket_gives_the_group_hint() {
        use std::os::unix::fs::PermissionsExt;
        // A directory nobody may search: connecting to a socket in it is
        // refused with EACCES (unless the tests run as root).
        let dir = std::env::temp_dir().join(format!("pezate-main-deny-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let sock = dir.join("x.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied = std::os::unix::net::UnixStream::connect(&sock)
            .err()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let a = args(&["status", "pp-1", "--socket", sock.to_str().unwrap()]).unwrap();
        let e = super::run(&a).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        if denied {
            assert!(e.starts_with("cannot connect to the executor: permission denied on "));
            assert!(e.contains("pezate-admin group"), "{e}");
        }
    }

    #[test]
    fn rollback_result_screen() {
        use pezate_ipc::State;
        let got = pezate_exec::RolledBackByHand {
            state: State::AwaitingReboot,
            reason: Some("manual_rollback".into()),
            signer_fingerprint: "SHA256:x".into(),
        };
        let out = super::screen_rollback_result(&got);
        assert_eq!(
            out,
            format!(
                "State: awaiting_reboot\nReason: manual_rollback\n{}\n",
                pezate_render::heading::REBOOT_WARNING
            )
        );
        let failed = pezate_exec::RolledBackByHand {
            state: State::NeedsAttention,
            reason: Some("rollback\u{1b}[31m".into()),
            signer_fingerprint: "SHA256:x".into(),
        };
        let out = super::screen_rollback_result(&failed);
        assert!(!out.contains('\u{1b}'));
        assert!(!out.contains(pezate_render::heading::REBOOT_WARNING));
    }

    #[test]
    fn only_regular_files_are_read() {
        let dir = std::env::temp_dir().join(format!("pezate-cli-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("f");
        std::fs::write(&file, b"x").unwrap();
        let link = dir.join("l");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let fifo = dir.join("p");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        let s = |p: &std::path::Path| p.to_str().unwrap().to_string();
        assert_eq!(read_regular(&s(&file)), Ok(Some(b"x".to_vec())));
        assert_eq!(read_regular(&s(&dir.join("missing"))), Ok(None));
        assert_eq!(read_regular(&s(&link)), Err(()), "links are not followed");
        assert_eq!(read_regular(&s(&dir)), Err(()));
        if made {
            assert_eq!(read_regular(&s(&fifo)), Err(()), "a FIFO is not opened");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::State;

    /// A fake executor on the socket `sock`: the n-th request is answered
    /// with the n-th of `answers` (the last one again after them), and
    /// every request is kept.
    struct FakeExec {
        sock: std::path::PathBuf,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        server: std::thread::JoinHandle<Vec<String>>,
    }

    impl FakeExec {
        fn start(dir: &std::path::Path, name: &str, answers: Vec<String>) -> FakeExec {
            use std::io::Write;
            use std::sync::atomic::Ordering;
            let sock = dir.join(name);
            let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
            l.set_nonblocking(true).unwrap();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done = stop.clone();
            let server = std::thread::spawn(move || {
                let mut seen = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    let Ok((mut s, _)) = l.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    };
                    s.set_nonblocking(false).unwrap();
                    let mut req = Vec::new();
                    let _ = std::io::Read::read_to_end(&mut s, &mut req);
                    let n = seen.len().min(answers.len() - 1);
                    seen.push(String::from_utf8_lossy(&req).into_owned());
                    let _ = s.write_all(answers[n].as_bytes());
                    let _ = s.write_all(b"\n");
                }
                seen
            });
            FakeExec { sock, stop, server }
        }

        /// Stop, and the requests received, in order.
        fn seen(self) -> Vec<String> {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            self.server.join().unwrap()
        }
    }

    fn ok_answer(result: &serde_json::Value) -> String {
        format!(r#"{{"v":1,"ok":true,"result":{result}}}"#)
    }

    fn refused_answer(code: &str) -> String {
        format!(
            r#"{{"v":1,"ok":false,"error":{{"code":"{code}","detail":"refused by the executor"}}}}"#
        )
    }

    /// The `op` of each request of `seen`.
    fn ops(seen: &[String]) -> Vec<String> {
        seen.iter()
            .map(|r| {
                let v: serde_json::Value = serde_json::from_str(r.trim_end()).unwrap();
                v["op"].as_str().unwrap().to_string()
            })
            .collect()
    }

    /// A synthetic `show` answer that passes [`pezate_cli::check::stage1`]:
    /// a procedure without upgrades, and the stage-1 record built for it
    /// as the executor builds it.
    struct Approvable {
        result: serde_json::Value,
        record: String,
        plan_hash: String,
        approval_id: String,
    }

    fn approvable(plan_id: &str, approval_id: &str, warnings: &[&str]) -> Approvable {
        use pezate_approval::record;
        use pezate_plan_model as plan;
        let p: plan::Procedure = serde_json::from_value(serde_json::json!({
            "schema": plan::SCHEMA,
            "plan_id": plan_id,
            "host_id": "0123456789abcdef0123456789abcdef",
            "created_at": "2026-11-21T03:00:00Z",
            "expires_at": "2026-11-22T03:00:00Z",
            "inventory_hash": format!("sha256:{}", "a".repeat(64)),
            "steps": [
                {"op": "snapshot"},
                {"op": "unit", "action": "restart", "name": "ssh.service"},
            ],
        }))
        .unwrap();
        let bytes = plan::canonical(&p).unwrap();
        let audit = pezate_ipc::AuditResult {
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        };
        let marks = pezate_exec::marks::Marks::audited(&p, &audit, None);
        let rec = record::stage1(
            &p,
            approval_id,
            None,
            &marks.second_stage(),
            pezate_exec::audit_seen(&audit),
            pezate_exec::RestoreBackend::Snapper,
        )
        .unwrap();
        let record = String::from_utf8(record::to_bytes(&rec).unwrap()).unwrap();
        let plan_hash = plan::hash_bytes(&bytes);
        let result = serde_json::json!({
            "format": "deb",
            "plan": String::from_utf8(bytes).unwrap(),
            "plan_hash": plan_hash,
            "resolution": null,
            "txn_hash": null,
            "marks": marks,
            "audit": audit,
            "record": record,
            "warnings": warnings,
        });
        Approvable {
            result,
            record,
            plan_hash,
            approval_id: approval_id.to_string(),
        }
    }

    const ID_A: &str = "000000000000000000000000000000aa";
    const ID_B: &str = "000000000000000000000000000000bb";

    /// `pezate approve <plan_id>` with the default key of `t`, the
    /// program `keygen` and the socket `sock`. The terminal named is a
    /// file that does not exist: nothing here may need it.
    fn approve_args(
        t: &KeyTree,
        plan_id: &str,
        sock: &std::path::Path,
        keygen: &str,
    ) -> super::Args {
        let mut a = args(&["approve", plan_id, "--socket", sock.to_str().unwrap()]).unwrap();
        a.key_places = t.places();
        a.ssh_keygen = Some(keygen.to_string());
        a.terminal = Some(t.0.join("no-such-terminal"));
        a
    }

    /// The fingerprint of the key of [`KeyTree::add_good_key`].
    fn good_key_fingerprint(t: &KeyTree) -> String {
        let text = std::fs::read_to_string(t.key().with_extension("pub")).unwrap();
        pezate_approval::Signer::parse("k.pub", &text)
            .unwrap()
            .fingerprint()
    }

    /// A fake ssh-keygen that appends its arguments to the calls file of
    /// `t`. Asked to sign (`-Y`), it appends the SHA-256 of its standard
    /// input to `sums`, prints `signature` and exits with 0; asked
    /// anything else (the passphrase check), it exits with 255.
    fn signing_ssh_keygen(t: &KeyTree) -> String {
        use std::io::Write;
        let p = t.0.join("ssh-keygen-signs");
        let text = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
             case \" $* \" in\n\
             *' -Y sign '*) sha256sum | cut -d' ' -f1 >> '{}'; echo signature; exit 0;;\n\
             esac\nexit 255\n",
            t.calls_file().display(),
            t.0.join("sums").display()
        );
        let mut c = std::process::Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(&p)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
        p.to_str().unwrap().to_string()
    }

    /// The first part of an approval asks the executor to `show` the
    /// plan once, runs ssh-keygen once (the passphrase check, never a
    /// signature) and needs no terminal: the one named here cannot be
    /// opened. What it gives holds the key and its fingerprint, the
    /// record's exact bytes, and the screen `pezate approve` prints,
    /// whose last line names the record.
    #[test]
    fn approve_prepare_shows_once_and_holds_the_record_and_its_screen() {
        use pezate_cli::{screen, status};
        let t = KeyTree::new("prepare");
        t.add_good_key();
        let keygen = t.fake_ssh_keygen(255);
        let plan = approvable("pp-7", ID_A, &[]);
        let x = FakeExec::start(&t.0, "admin.sock", vec![ok_answer(&plan.result)]);
        let a = approve_args(&t, "pp-7", &x.sock, &keygen);
        let before = std::time::Instant::now();
        let p = super::approve_prepare(&a, &x.sock, 72).unwrap();
        let seen = x.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(
            seen[0].as_bytes(),
            pezate_ipc::encode_request(&super::AdminRequest::Show {
                plan_id: "pp-7".into()
            })
            .unwrap()
        );
        assert_eq!(t.take_calls(), format!("-y -P  -f {}\n", t.key().display()));
        assert_eq!(p.plan_id, "pp-7");
        assert_eq!(p.key, t.key());
        assert_eq!(p.key_fingerprint, Some(good_key_fingerprint(&t)));
        assert_eq!(p.c.record_bytes, plan.record.as_bytes());
        assert_eq!(p.c.plan_hash, plan.plan_hash);
        assert_eq!(p.c.record.approval_id, plan.approval_id);
        assert!(p.opened >= before && p.opened <= std::time::Instant::now());
        // The screen is the one of `pezate approve`, at the width asked.
        let want = screen::approve_screen_at(
            &p.c,
            super::current_config().as_deref(),
            &status::collector::load(),
            &|i| super::current_file(&p.c.proc, i),
            72,
        );
        assert_eq!(p.screen, want);
        let last = format!(
            "plan_hash {} approval_id {}",
            plan.plan_hash, plan.approval_id
        );
        assert_eq!(screen::signed_ids_line(&p.c), format!("{last}\n"));
        assert_eq!(p.screen.lines().last(), Some(last.as_str()), "{}", p.screen);
        // The value a review of it carries is that of the record.
        assert_eq!(
            super::check_value_of(&p.c).unwrap().approval_ids(),
            Some((plan.plan_hash.as_str(), plan.approval_id.as_str()))
        );
    }

    /// The code of the first part itself writes to no standard stream
    /// and asks nothing: the caller shows the screen and asks.
    #[test]
    fn approve_prepare_has_no_output_and_no_question_of_its_own() {
        let text = include_str!("main.rs");
        let start = text.find("\nfn approve_prepare(").unwrap();
        let body = &text[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains("approval_key_with_fingerprint(a)"), "{body}");
        for word in [
            "print!",
            "println!",
            "write",
            "ask(",
            "question(",
            "terminal",
            "stdin",
            "stdout",
            "stderr",
            "sign::",
        ] {
            assert!(!body.contains(word), "{word}");
        }
    }

    /// What the first part refuses with is what `pezate approve` prints
    /// for the same answers (before the fixed sentence the command adds):
    /// a missing plan id, a key refused before anything is sent, a plan
    /// that no longer waits, an answer that fails a check. Only `not_pending` asks the caller to say how the
    /// run ended. Nothing is ever signed.
    #[test]
    fn approve_prepare_refuses_with_the_lines_of_approve() {
        let none = std::path::Path::new("/nonexistent/x.sock");
        // No plan id: before the key is looked at.
        let t = KeyTree::new("prepare-refusals");
        let keygen = t.fake_ssh_keygen(255);
        let mut a = approve_args(&t, "pp-7", none, &keygen);
        a.plan_id = None;
        let e = super::approve_prepare(&a, none, 80).unwrap_err();
        assert_eq!(
            (e.line.as_str(), e.after_not_pending),
            ("plan_id needed", false)
        );
        assert_eq!(super::run(&a).unwrap_err(), e.line);
        assert_eq!(t.take_calls(), "");
        // No key: nothing is sent (the socket is not there either).
        let a = approve_args(&t, "pp-7", none, &keygen);
        let e = super::approve_prepare(&a, none, 80).unwrap_err();
        assert_eq!(
            (e.line.clone(), e.after_not_pending),
            (missing_key(), false)
        );
        assert_eq!(super::run(&a).unwrap_err(), e.line);
        assert_eq!(t.take_calls(), "");
        // A key without a passphrase.
        t.add_good_key();
        let no = t.fake_ssh_keygen(0);
        let a = approve_args(&t, "pp-7", none, &no);
        let e = super::approve_prepare(&a, none, 80).unwrap_err();
        assert_eq!(
            (e.line.clone(), e.after_not_pending),
            (refusal(pezate_cli::default_key::NO_PASSPHRASE), false)
        );
        assert_eq!(super::run(&a).unwrap_err(), e.line);
        t.take_calls();
        // The executor's answers: each is given to the first part, then
        // to the whole command.
        let mut tampered = approvable("pp-7", ID_A, &[]).result;
        tampered["plan_hash"] = format!("sha256:{}", "b".repeat(64)).into();
        let mut other_record = approvable("pp-7", ID_A, &[]).result;
        other_record["record"] = approvable("pp-8", ID_A, &[]).record.into();
        let cases = [
            (
                "notpending",
                refused_answer("not_pending"),
                "executor refused: not_pending (refused by the executor)",
                true,
            ),
            (
                "busy",
                refused_answer("busy"),
                "executor refused: busy (refused by the executor)",
                false,
            ),
            (
                "hash",
                ok_answer(&tampered),
                "refusing to continue: plan_hash_differs",
                false,
            ),
            (
                "record",
                ok_answer(&other_record),
                "refusing to continue: record_differs",
                false,
            ),
        ];
        for (tag, answer, line, after) in cases {
            let keygen = t.fake_ssh_keygen(255);
            let x = FakeExec::start(&t.0, &format!("{tag}-1.sock"), vec![answer.clone()]);
            let a = approve_args(&t, "pp-7", &x.sock, &keygen);
            let e = super::approve_prepare(&a, &x.sock, 80).unwrap_err();
            let seen = x.seen();
            assert_eq!(
                (e.line.as_str(), e.after_not_pending),
                (line, after),
                "{tag}"
            );
            // One request, the show, whatever the refusal.
            assert_eq!(ops(&seen), ["show"], "{tag}");
            assert_eq!(
                t.take_calls(),
                format!("-y -P  -f {}\n", t.key().display()),
                "{tag}"
            );
            // The command: the same line, then its fixed sentence when
            // it has one; never an approval, never a signature.
            let x = FakeExec::start(&t.0, &format!("{tag}-2.sock"), vec![answer]);
            let a = approve_args(&t, "pp-7", &x.sock, &keygen);
            let said = super::run(&a).unwrap_err();
            let seen = x.seen();
            assert!(
                said == line || said.starts_with(&format!("{line}\n")),
                "{tag}: {said}"
            );
            assert_eq!(ops(&seen)[0], "show", "{tag}");
            assert!(
                ops(&seen)[1..].iter().all(|o| o == "status"),
                "{tag}: {seen:?}"
            );
            // How the run ended is asked for only after `not_pending`.
            if after {
                assert!(seen.len() > 1, "{tag}: {seen:?}");
            }
            assert_eq!(
                t.take_calls(),
                format!("-y -P  -f {}\n", t.key().display()),
                "{tag}"
            );
        }
    }

    /// The question is asked only at a terminal, and only when the
    /// terminal the passphrase is asked on can be opened. (Here that
    /// terminal is a file that does not exist, so nothing is ever asked,
    /// wherever the tests run.)
    #[test]
    fn approve_confirm_asks_nothing_without_its_terminals() {
        let t = KeyTree::new("confirm");
        let a = approve_args(
            &t,
            "pp-7",
            std::path::Path::new("/nonexistent/x.sock"),
            "none",
        );
        let want = if super::question_terminal() {
            refusal(pezate_cli::default_key::NO_TERMINAL)
        } else {
            "approval needs a terminal".to_string()
        };
        assert_eq!(super::approve_confirm(&a).unwrap_err(), want);
    }

    /// The third part signs and sends nothing when the value of what was
    /// shown is not that of the record it holds: another plan hash,
    /// another approval id, or a value of another kind. ssh-keygen is
    /// not run at all, not even for the passphrase check.
    #[test]
    fn approve_sign_send_refuses_a_review_of_another_record() {
        use pezate_review::CheckValue;
        let t = KeyTree::new("sign-differs");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let plan = approvable("pp-7", ID_A, &[]);
        let other = approvable("pp-8", ID_B, &[]);
        assert_ne!(plan.plan_hash, other.plan_hash);
        let drawn = [
            CheckValue::approval(&other.plan_hash, &plan.approval_id).unwrap(),
            CheckValue::approval(&plan.plan_hash, &other.approval_id).unwrap(),
            CheckValue::approval(&other.plan_hash, &other.approval_id).unwrap(),
            CheckValue::setup([7; 32]),
        ];
        let x = FakeExec::start(&t.0, "admin.sock", vec![ok_answer(&plan.result)]);
        let a = approve_args(&t, "pp-7", &x.sock, &keygen);
        for d in &drawn {
            let p = super::approve_prepare(&a, &x.sock, 80).unwrap();
            t.take_calls();
            assert_eq!(
                super::approve_sign_send(&a, &x.sock, p, d).unwrap_err(),
                "refusing to continue: review_differs"
            );
            assert_eq!(t.take_calls(), "");
        }
        let seen = x.seen();
        assert_eq!(ops(&seen), ["show"; 4]);
        assert!(!t.0.join("sums").exists());
        assert_eq!(
            super::exit_status(&a, "refusing to continue: review_differs"),
            1
        );
    }

    /// With the value of the record it holds, the third part checks the
    /// key's passphrase again, then has ssh-keygen sign the exact bytes
    /// of the record the `show` answer held, once, and sends one
    /// approval: the request `pezate approve` sends, with the plan id as
    /// it was asked for.
    #[test]
    fn approve_sign_send_signs_the_shown_record_and_sends_one_approval() {
        let t = KeyTree::new("sign-send");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let plan = approvable("pp-7", ID_A, &[]);
        let x = FakeExec::start(
            &t.0,
            "admin.sock",
            vec![
                ok_answer(&plan.result),
                ok_answer(&serde_json::json!("awaiting_second")),
            ],
        );
        let a = approve_args(&t, "pp-7", &x.sock, &keygen);
        let p = super::approve_prepare(&a, &x.sock, 80).unwrap();
        let check = format!("-y -P  -f {}\n", t.key().display());
        assert_eq!(t.take_calls(), check);
        let drawn = super::check_value_of(&p.c).unwrap();
        let sent = super::approve_sign_send(&a, &x.sock, p, &drawn).unwrap();
        assert_eq!(sent.state, State::AwaitingSecond);
        assert_eq!(sent.plan_id, "pp-7");
        // The passphrase check first, then one signature.
        assert_eq!(
            t.take_calls(),
            format!(
                "{check}-q -Y sign -n {} -O hashalg=sha512 -f {}\n",
                pezate_approval::NAMESPACE,
                t.key().display()
            )
        );
        // The bytes signed are the record's, as the answer held them.
        let sum = pezate_plan_model::hash_bytes(plan.record.as_bytes());
        assert_eq!(
            std::fs::read_to_string(t.0.join("sums")).unwrap(),
            format!("{}\n", sum.strip_prefix("sha256:").unwrap())
        );
        let seen = x.seen();
        assert_eq!(ops(&seen), ["show", "approve"]);
        assert_eq!(
            seen[1].as_bytes(),
            pezate_ipc::encode_request(&super::AdminRequest::Approve {
                plan_id: "pp-7".into(),
                plan_hash: plan.plan_hash.clone(),
                txn_hash: None,
                signature: "signature\n".into(),
            })
            .unwrap()
        );
    }

    /// A key that opens with the empty passphrase when the signature is
    /// due (replaced while the screen was read) is refused there:
    /// nothing is signed or sent. A refused approval is the executor's
    /// line, and the signature is not kept for another try.
    #[test]
    fn approve_sign_send_checks_the_passphrase_again_and_keeps_nothing() {
        let t = KeyTree::new("sign-again");
        t.add_good_key();
        let yes = t.fake_ssh_keygen(255);
        let no = t.fake_ssh_keygen(0);
        let plan = approvable("pp-7", ID_A, &[]);
        let x = FakeExec::start(
            &t.0,
            "admin.sock",
            vec![
                ok_answer(&plan.result),
                ok_answer(&plan.result),
                refused_answer("not_pending"),
            ],
        );
        let mut a = approve_args(&t, "pp-7", &x.sock, &yes);
        let p = super::approve_prepare(&a, &x.sock, 80).unwrap();
        t.take_calls();
        let drawn = super::check_value_of(&p.c).unwrap();
        a.ssh_keygen = Some(no);
        assert_eq!(
            super::approve_sign_send(&a, &x.sock, p, &drawn).unwrap_err(),
            refusal(pezate_cli::default_key::NO_PASSPHRASE)
        );
        assert_eq!(t.take_calls(), format!("-y -P  -f {}\n", t.key().display()));
        // The executor refuses the approval.
        a.ssh_keygen = Some(signing_ssh_keygen(&t));
        let p = super::approve_prepare(&a, &x.sock, 80).unwrap();
        assert_eq!(
            super::approve_sign_send(&a, &x.sock, p, &drawn).unwrap_err(),
            "executor refused: not_pending (refused by the executor)"
        );
        assert_eq!(ops(&x.seen()), ["show", "show", "approve"]);
    }

    /// The line of an approval taken, and what the last part asks the
    /// executor: nothing when a second stage is awaited, else one
    /// `status` for how the run ended.
    #[test]
    fn approve_report_says_the_state_and_asks_status_only_after_a_full_approval() {
        let t = KeyTree::new("report");
        let second = super::Sent {
            state: State::AwaitingSecond,
            plan_id: "pp-7".into(),
        };
        let full = super::Sent {
            state: State::Approved,
            plan_id: "pp-7".into(),
        };
        assert_eq!(
            super::approved_line(&second),
            "Approved (stage 1). The second stage is needed: pezate approve --dangerous pp-7"
        );
        assert_eq!(super::approved_line(&full), "Approved.");
        let x = FakeExec::start(&t.0, "admin.sock", vec![refused_answer("busy")]);
        super::approve_report(&x.sock, &second);
        super::approve_report(&x.sock, &full);
        assert_eq!(ops(&x.seen()), ["status"]);
    }

    /// The fingerprint that goes with the key: of the default key, the
    /// one found in `signers.d`; of a `--key`, that of its public key,
    /// or none when that cannot be read. The key and the ssh-keygen runs
    /// are those of [`super::approval_key`].
    #[test]
    fn the_approval_key_comes_with_its_fingerprint() {
        let t = KeyTree::new("key-fingerprint");
        t.add_good_key();
        let keygen = t.fake_ssh_keygen(255);
        let none = std::path::Path::new("/nonexistent/x.sock");
        let check = format!("-y -P  -f {}\n", t.key().display());
        let want = good_key_fingerprint(&t);
        assert!(want.starts_with("SHA256:") && want.len() == 50, "{want}");
        // The default key.
        let mut a = approve_args(&t, "pp-7", none, &keygen);
        assert_eq!(super::approval_key(&a).unwrap(), t.key());
        assert_eq!(t.take_calls(), check);
        assert_eq!(
            super::approval_key_with_fingerprint(&a).unwrap(),
            (t.key(), Some(want.clone()))
        );
        assert_eq!(t.take_calls(), check);
        // The same key, given.
        a.key = Some(t.key());
        assert_eq!(
            super::approval_key_with_fingerprint(&a).unwrap(),
            (t.key(), Some(want))
        );
        assert_eq!(t.take_calls(), check);
        // A given key without a public key beside it: no fingerprint,
        // and the key goes on as before.
        let bare = t.0.join("bare-key");
        std::fs::write(&bare, "not read").unwrap();
        a.key = Some(bare.clone());
        assert_eq!(super::approval_key(&a).unwrap(), bare);
        assert_eq!(
            super::approval_key_with_fingerprint(&a).unwrap(),
            (bare.clone(), None)
        );
        assert_eq!(
            t.take_calls(),
            format!("-y -P  -f {}\n", bare.display()).repeat(2)
        );
        // A refusal is the same either way.
        let t = KeyTree::new("key-fingerprint-none");
        let a = approve_args(&t, "pp-7", none, &keygen);
        assert_eq!(super::approval_key(&a).unwrap_err(), missing_key());
        assert_eq!(
            super::approval_key_with_fingerprint(&a).unwrap_err(),
            missing_key()
        );
    }

    /// A rejection is one `reject` request with the plan id and the
    /// reason as given, answered with nothing; a refusal is the
    /// executor's line. `pezate reject` sends the same request.
    #[test]
    fn reject_send_sends_one_reject_request() {
        let t = KeyTree::new("reject");
        let x = FakeExec::start(
            &t.0,
            "admin.sock",
            vec![
                ok_answer(&serde_json::json!({})),
                ok_answer(&serde_json::json!({})),
                refused_answer("not_pending"),
            ],
        );
        super::reject_send(&x.sock, "pp-7".into(), "not now".into()).unwrap();
        let sock = x.sock.to_str().unwrap();
        let a = args(&["reject", "pp-7", "--reason", "not now", "--socket", sock]).unwrap();
        super::run(&a).unwrap();
        assert_eq!(
            super::reject_send(&x.sock, "pp-7".into(), "not now".into()).unwrap_err(),
            "executor refused: not_pending (refused by the executor)"
        );
        let seen = x.seen();
        let want = pezate_ipc::encode_request(&super::AdminRequest::Reject {
            plan_id: "pp-7".into(),
            reason: "not now".into(),
        })
        .unwrap();
        assert_eq!(seen.len(), 3, "{seen:?}");
        for r in &seen {
            assert_eq!(r.as_bytes(), want);
        }
        let v: serde_json::Value = serde_json::from_str(seen[0].trim_end()).unwrap();
        assert_eq!(v["op"], "reject");
        assert!(seen[0].contains(r#""plan_id":"pp-7""#), "{seen:?}");
        assert!(seen[0].contains(r#""reason":"not now""#), "{seen:?}");
        // Without a plan id or a reason, nothing is sent.
        let a = args(&["reject", "pp-7", "--socket", "/nonexistent/x.sock"]).unwrap();
        assert_eq!(super::run(&a).unwrap_err(), "--reason needed");
    }

    /// The dashboard's rejection of a hand-off: its check is one `status`
    /// read for the hand-offs (the state of the same plan_id, `None` when
    /// it is not listed), and what it sends is the request of `pezate
    /// reject --reason`, byte for byte.
    #[test]
    fn a_hand_off_is_rejected_with_the_commands_request() {
        use pezate_cli::dashboard::approve::Decider;
        use pezate_cli::dashboard::write_out::Writer;
        use pezate_ipc::hand_off::HandOffState;
        let t = KeyTree::new("dash-ho-reject");
        let with = |state: &str| {
            ok_answer(&serde_json::json!({
                "version": "0.6.0",
                "host_id": "0123456789abcdef0123456789abcdef",
                "paused": false,
                "log": {"file": "audit.jsonl", "seq": 1, "hash": ID_B},
                "plans": [],
                "hand_offs": [{
                    "plan_id": "pp-1",
                    "plan_hash": ID_B,
                    "state": state,
                    "reasons": ["outside_restore_scope"],
                    "causes": ["outside_snapshot"],
                    "stored_at": "2026-11-21T03:00:05Z",
                    "expires_at": "2099-01-01T00:00:00Z",
                }],
            }))
        };
        let cli = FakeExec::start(
            &t.0,
            "ho-rj-cli.sock",
            vec![ok_answer(&serde_json::json!({}))],
        );
        let sock = cli.sock.to_str().unwrap();
        let a = args(&["reject", "pp-1", "--reason", "not wanted", "--socket", sock]).unwrap();
        super::run(&a).unwrap();
        let by_cli = cli.seen();
        assert_eq!(by_cli.len(), 1, "{by_cli:?}");
        let tui = FakeExec::start(
            &t.0,
            "ho-rj-tui.sock",
            vec![
                with("stored"),
                with("rejected"),
                with("expired"),
                with("stored"),
                ok_answer(&serde_json::json!({})),
            ],
        );
        let mut d = super::dashboard_decider::Tui::new(tui.sock.clone());
        assert_eq!(d.hand_off_state("pp-1"), Ok(Some(HandOffState::Stored)));
        assert_eq!(d.hand_off_state("pp-1"), Ok(Some(HandOffState::Rejected)));
        assert_eq!(d.hand_off_state("pp-1"), Ok(Some(HandOffState::Expired)));
        assert_eq!(d.hand_off_state("pp-2"), Ok(None));
        d.reject("pp-1", "not wanted".into()).unwrap();
        let by_tui = tui.seen();
        assert_eq!(by_tui.len(), 5, "{by_tui:?}");
        let status = pezate_ipc::encode_request(&super::AdminRequest::Status {}).unwrap();
        for r in &by_tui[..4] {
            assert_eq!(r.as_bytes(), status);
        }
        assert_eq!(by_tui[4], by_cli[0]);
        let v: serde_json::Value = serde_json::from_str(by_tui[4].trim_end()).unwrap();
        assert_eq!(v["op"], "reject");
        let _ = std::fs::remove_dir_all(&t.0);
    }

    /// The Menu of the dashboard sends, for pause, resume and check,
    /// the same bytes as `pezate pause`, `pezate resume` and `pezate
    /// check`, one request each; their answers and refusals come back
    /// as those commands have them.
    #[test]
    fn the_menu_commands_send_what_the_commands_send() {
        use pezate_cli::dashboard::menu::Commands;
        let t = KeyTree::new("dash-menu");
        let check_ok = ok_answer(&serde_json::json!({
            "units": ["pezate-fetch.service", "pezate-scan.service"],
            "wait": pezate_ipc::check::CHECK_WAIT,
            "next": pezate_ipc::check::CHECK_NEXT,
        }));
        let empty = ok_answer(&serde_json::json!({}));
        for (cmd, answer) in [
            ("pause", empty.clone()),
            ("resume", empty.clone()),
            ("check", check_ok.clone()),
        ] {
            let cli = FakeExec::start(&t.0, &format!("{cmd}-cli.sock"), vec![answer.clone()]);
            let a = args(&[cmd, "--socket", cli.sock.to_str().unwrap()]).unwrap();
            super::run(&a).unwrap();
            let by_cli = cli.seen();
            let tui = FakeExec::start(&t.0, &format!("{cmd}-tui.sock"), vec![answer]);
            let mut d = super::dashboard_decider::Tui::new(tui.sock.clone());
            let got = match cmd {
                "pause" => d.pause(),
                "resume" => d.resume(),
                _ => d.check(pezate_i18n::Lang::En),
            }
            .unwrap();
            let by_tui = tui.seen();
            assert_eq!(by_cli.len(), 1, "{cmd}: {by_cli:?}");
            assert_eq!(by_tui, by_cli, "{cmd}");
            let v: serde_json::Value = serde_json::from_str(by_tui[0].trim_end()).unwrap();
            assert_eq!(v["op"], cmd);
            match cmd {
                "pause" => assert_eq!(got, "Paused."),
                "resume" => assert_eq!(got, "Resumed."),
                _ => assert!(
                    got.starts_with("Asked systemd to start pezate-fetch.service"),
                    "{got}"
                ),
            }
        }
        // Refusals: the executor's line as the command has it, before its
        // own advice (resume) or with it (check).
        let x = FakeExec::start(
            &t.0,
            "refused.sock",
            vec![
                refused_answer(pezate_exec::HOST_BLOCKED),
                refused_answer(pezate_ipc::check::CHECK_RATE_LIMITED),
            ],
        );
        let mut d = super::dashboard_decider::Tui::new(x.sock.clone());
        assert_eq!(
            d.resume().unwrap_err(),
            "executor refused: host_blocked (refused by the executor)"
        );
        assert_eq!(
            d.check(pezate_i18n::Lang::En).unwrap_err(),
            "executor refused: check_rate_limited (refused by the executor)"
        );
        assert_eq!(x.seen().len(), 2);
        let _ = std::fs::remove_dir_all(&t.0);
    }

    /// The planner's record is not read without root, and the Menu's
    /// views call the functions of `pezate integrity` and `pezate audit`.
    #[test]
    fn the_menu_views_are_the_commands_text() {
        use pezate_cli::dashboard::menu::Commands;
        let mut d =
            super::dashboard_decider::Tui::new(std::path::PathBuf::from("/nonexistent/x.sock"));
        let root = rustix::process::geteuid().is_root() || rustix::process::getuid().is_root();
        if !root {
            assert_eq!(d.planner_record("pp-20270115-070000-1a2b3c4d"), None);
        }
        assert_eq!(d.integrity(), super::integrity_text());
        let (text, code) = d.audit();
        let r = super::audit_report(std::path::Path::new("/nonexistent/x.sock"), None);
        assert_eq!(text, pezate_cli::audit::human(&r));
        assert_eq!(code, r.exit_code());
    }

    /// A `status` answer that lists `plan_id` with `plan_hash` in `state`.
    fn status_answer(plan_id: &str, plan_hash: &str, state: &str) -> String {
        format!(
            r#"{{"v":1,"ok":true,"result":{{"version":"0.6.0","host_id":"0123456789abcdef0123456789abcdef","paused":false,"log":{{"file":"audit.jsonl","seq":1,"hash":"{plan_hash}"}},"plans":[{{"plan_id":"{plan_id}","plan_hash":"{plan_hash}","state":"{state}","expires_at":"2099-01-01T00:00:00Z"}}]}}}}"#
        )
    }

    /// A `show_rollback` answer for the procedure of [`approvable`]
    /// `plan_id`, in `verifying`, with the record built as the executor
    /// builds it; and that record's bytes.
    fn rollbackable(plan_id: &str, approval_id: &str) -> (serde_json::Value, String) {
        use pezate_approval::rollback as rb;
        let a = approvable(plan_id, ID_B, &[]);
        let rec = rb::build(&rb::Fields {
            approval_id,
            host_id: "0123456789abcdef0123456789abcdef",
            plan_id,
            plan_hash: &a.plan_hash,
            snapshot: "42",
            state: "verifying",
            not_after: "2099-01-01T00:10:00Z",
        })
        .unwrap();
        let record = String::from_utf8(rb::to_bytes(&rec).unwrap()).unwrap();
        let result = serde_json::json!({
            "format": "deb",
            "plan": a.result["plan"],
            "plan_hash": a.plan_hash,
            "state": "verifying",
            "snapshot": "42",
            "record": record,
        });
        (result, record)
    }

    /// A `show_keep` answer for the procedure of [`approvable`]
    /// `plan_id`, stopped for `reason`, kept for `person_reason`; and the
    /// record's bytes.
    fn keepable(
        plan_id: &str,
        approval_id: &str,
        reason: &str,
        person_reason: &str,
        first_signer: Option<&str>,
    ) -> (serde_json::Value, String) {
        use pezate_approval::keep as kp;
        let a = approvable(plan_id, ID_B, &[]);
        let rec = kp::build(&kp::Fields {
            approval_id,
            host_id: "0123456789abcdef0123456789abcdef",
            plan_id,
            plan_hash: &a.plan_hash,
            state: kp::STATE,
            reason,
            person_reason,
            not_after: "2099-01-01T00:10:00Z",
        })
        .unwrap();
        let record = String::from_utf8(kp::to_bytes(&rec).unwrap()).unwrap();
        let mut result = serde_json::json!({
            "format": "deb",
            "plan": a.result["plan"],
            "plan_hash": a.plan_hash,
            "state": "needs_attention",
            "reason": reason,
            "record": record,
        });
        if let Some(f) = first_signer {
            result["first_signer"] = serde_json::json!(f);
        }
        (result, record)
    }

    /// One `status` answer listing `plan_id` in `state` for `reason`,
    /// with `warnings`.
    fn status_with(
        plan_id: &str,
        plan_hash: &str,
        state: &str,
        reason: &str,
        warnings: &[&str],
    ) -> String {
        let v = serde_json::json!({
            "version": "0.6.0",
            "host_id": "0123456789abcdef0123456789abcdef",
            "paused": false,
            "log": {"file": "audit.jsonl", "seq": 1, "hash": plan_hash},
            "plans": [{
                "plan_id": plan_id,
                "plan_hash": plan_hash,
                "state": state,
                "reason": reason,
                "expires_at": "2099-01-01T00:00:00Z",
            }],
            "warnings": warnings,
        });
        ok_answer(&v)
    }

    /// The lines ssh-keygen was asked to sign, as the SHA-256 of what it
    /// read, in order; emptied.
    fn take_sums(t: &KeyTree) -> Vec<String> {
        let p = t.0.join("sums");
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        let _ = std::fs::remove_file(&p);
        text.lines().map(str::to_string).collect()
    }

    /// A rollback from the dashboard sends what `pezate rollback` sends:
    /// the same `show_rollback`, then (after one `status` that finds the
    /// plan in a state a rollback starts from, under the same hash) the
    /// same `rollback` request, byte for byte, with the signature ssh-keygen
    /// made over the same record bytes in the rollback namespace.
    #[test]
    fn a_rollback_from_the_dashboard_sends_the_bytes_of_pezate_rollback() {
        use pezate_cli::dashboard::approve::Reopen;
        use pezate_cli::dashboard::signed::{Sent, Signer};
        let t = KeyTree::new("dash-rollback");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let (shown, record) = rollbackable("pp-7", ID_A);
        let hash = shown["plan_hash"].as_str().unwrap().to_string();
        let done = ok_answer(&serde_json::json!({
            "state": "rolled_back",
            "signer_fingerprint": good_key_fingerprint(&t),
        }));
        // The command line's functions.
        let cli = FakeExec::start(&t.0, "cli.sock", vec![ok_answer(&shown), done.clone()]);
        let a = approve_args(&t, "pp-7", &cli.sock, &keygen);
        let key = super::approval_key(&a).unwrap();
        let c = super::rollback_fetch(&cli.sock, "pp-7").unwrap();
        let req = super::rollback_sign(&a, &key, "pp-7", &c).unwrap();
        let got: super::RolledBackByHand = super::call(&cli.sock, &req).unwrap();
        assert_eq!(got.state, State::RolledBack);
        let cli_sums = take_sums(&t);
        let cli_seen = cli.seen();
        // The dashboard's.
        let dash = FakeExec::start(
            &t.0,
            "dash.sock",
            vec![
                ok_answer(&shown),
                status_with("pp-7", &hash, "rolling_back", "", &[]),
                status_with(
                    "pp-7",
                    &format!("sha256:{}", "c".repeat(64)),
                    "done",
                    "",
                    &[],
                ),
                status_with("pp-7", &hash, "done", "", &[]),
                ok_answer(&shown),
                done,
            ],
        );
        let mut a = approve_args(&t, "pp-7", &dash.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, dash.sock.clone());
        let act = d.rollback_prepare("pp-7").unwrap();
        let p = d.parts(&act).clone();
        assert_eq!(
            p.check,
            pezate_review::CheckValue::approval(&hash, ID_A).unwrap()
        );
        assert_eq!(p.head, pezate_cli::screen::rollback_warnings());
        assert!(p.confirm.starts_with(&format!(
            "Plan: pp-7\nplan_hash {hash} approval_id {ID_A}\nSignature: manual rollback (namespace pezate-rollback/1)\n"
        )), "{}", p.confirm);
        assert!(p
            .confirm
            .contains(&format!("Key fingerprint: {}\n", good_key_fingerprint(&t))));
        // Being rolled back, or under another hash: opened again.
        assert_eq!(d.still(&act), Err(Reopen::Changed));
        assert_eq!(d.still(&act), Err(Reopen::Changed));
        // The state and reason of that answer, for the line before the
        // question.
        assert_eq!(
            d.still(&act),
            Ok(pezate_cli::dashboard::signed::Now {
                state: State::Done,
                reason: Some(String::new()),
            })
        );
        // What was drawn must be this record.
        let other = pezate_review::CheckValue::approval(&hash, ID_B).unwrap();
        let act2 = d.rollback_prepare("pp-7");
        assert!(act2.is_ok());
        assert!(d.act_sign_send(act2.unwrap(), &other).is_err());
        let rx = match d.act_sign_send(act, &p.check).unwrap() {
            Sent::Rollback(rx) => Some(rx),
            Sent::Keep(_) => None,
        }
        .unwrap();
        let got = rx.recv().unwrap().unwrap();
        assert_eq!(got.state, State::RolledBack);
        let dash_sums = take_sums(&t);
        let dash_seen = dash.seen();
        // One signature each, over the same bytes: the record's.
        assert_eq!(cli_sums.len(), 1);
        assert_eq!(dash_sums, cli_sums);
        assert_eq!(c.record_bytes, record.as_bytes());
        assert_eq!(
            ops(&dash_seen),
            [
                "show_rollback",
                "status",
                "status",
                "status",
                "show_rollback",
                "rollback"
            ]
        );
        assert_eq!(dash_seen[0], cli_seen[0]);
        assert_eq!(dash_seen[5], cli_seen[1]);
        assert!(t.take_calls().contains("-Y sign -n pezate-rollback/1"));
    }

    /// A `show_second` answer for `plan_id` whose step 1 the auditor
    /// marked, and whose stage-1 record (approval id `approval_id`) was
    /// approved: built as the executor builds it; and the stage-2
    /// record's bytes.
    fn second_shown(plan_id: &str, approval_id: &str) -> (serde_json::Value, String) {
        use pezate_approval::record;
        use pezate_plan_model as plan;
        let p: plan::Procedure = serde_json::from_value(serde_json::json!({
            "schema": plan::SCHEMA,
            "plan_id": plan_id,
            "host_id": "0123456789abcdef0123456789abcdef",
            "created_at": "2098-12-31T03:00:00Z",
            "expires_at": "2099-01-01T03:00:00Z",
            "inventory_hash": format!("sha256:{}", "a".repeat(64)),
            "steps": [
                {"op": "snapshot"},
                {"op": "unit", "action": "restart", "name": "ssh.service"},
            ],
        }))
        .unwrap();
        let bytes = plan::canonical(&p).unwrap();
        let audit = pezate_ipc::AuditResult {
            outcome: pezate_ipc::AuditOutcome::Reviewed,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        };
        let marks = pezate_exec::marks::Marks::new(&p, &[1], None);
        let first = record::stage1(
            &p,
            approval_id,
            None,
            &marks.second_stage(),
            pezate_exec::audit_seen(&audit),
            pezate_exec::RestoreBackend::Snapper,
        )
        .unwrap();
        let second = record::stage2(&first).unwrap();
        let second = String::from_utf8(record::to_bytes(&second).unwrap()).unwrap();
        let shown = serde_json::json!({
            "format": "deb",
            "plan": String::from_utf8(bytes.clone()).unwrap(),
            "plan_hash": plan::hash_bytes(&bytes),
            "resolution": null,
            "stage1": String::from_utf8(record::to_bytes(&first).unwrap()).unwrap(),
            "stage2": second,
        });
        (shown, second)
    }

    /// The second approval from the dashboard sends what `pezate approve
    /// --dangerous` sends: the same `show_second`, then (after one
    /// `status` that finds the plan in `awaiting_second` under the same
    /// hash) the same `approve_dangerous` request, byte for byte, with
    /// the signature ssh-keygen made over the same stage-2 record bytes
    /// in the approval namespace, and the same `status` for the result.
    #[test]
    fn a_second_approval_from_the_dashboard_sends_the_bytes_of_pezate_approve_dangerous() {
        use pezate_cli::dashboard::approve::Reopen;
        use pezate_cli::dashboard::second::Seconder;
        let t = KeyTree::new("dash-second");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let (shown, record) = second_shown("pp-7", ID_A);
        let hash = shown["plan_hash"].as_str().unwrap().to_string();
        let approved = ok_answer(&serde_json::json!("approved"));
        let after = status_answer("pp-7", &hash, "approved");
        // The command line's functions, as `pezate approve --dangerous`
        // calls them after every step was confirmed.
        let cli = FakeExec::start(
            &t.0,
            "cli.sock",
            vec![ok_answer(&shown), approved.clone(), after.clone()],
        );
        let a = approve_args(&t, "pp-7", &cli.sock, &keygen);
        let key = super::approval_key(&a).unwrap();
        let c = super::second_fetch(&cli.sock, "pp-7").unwrap();
        assert_eq!(c.steps, [1]);
        assert_eq!(c.second_bytes, record.as_bytes());
        let req = super::second_sign(&a, &key, "pp-7", &c).unwrap();
        let _: State = super::call(&cli.sock, &req).unwrap();
        let cli_text = super::second_report_text(&cli.sock, "pp-7");
        assert_eq!(cli_text, "Approved (stage 2).\n");
        let cli_sums = take_sums(&t);
        let cli_seen = cli.seen();
        assert_eq!(
            ops(&cli_seen),
            ["show_second", "approve_dangerous", "status"]
        );
        // The dashboard's.
        let dash = FakeExec::start(
            &t.0,
            "dash.sock",
            vec![
                ok_answer(&shown),
                status_answer("pp-7", &hash, "pending"),
                status_answer(
                    "pp-7",
                    &format!("sha256:{}", "c".repeat(64)),
                    "awaiting_second",
                ),
                status_answer("pp-7", &hash, "awaiting_second"),
                approved,
                after,
            ],
        );
        let mut a = approve_args(&t, "pp-7", &dash.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, dash.sock.clone());
        let act = d.second_prepare("pp-7").unwrap();
        let p = d.second_parts(&act).clone();
        assert_eq!(
            p.check,
            pezate_review::CheckValue::approval(&hash, ID_A).unwrap()
        );
        assert_eq!(p.not_reviewed, None);
        assert_eq!(p.steps.len(), 1);
        assert_eq!(p.steps[0].0, 1);
        assert_eq!(
            Some(p.steps[0].1.clone()),
            pezate_cli::screen::second_step_screen(&c, 1)
        );
        assert_eq!(p.not_after, "2099-01-01T03:00:00Z");
        assert_eq!(p.first_signer, None);
        assert_eq!(p.fingerprint, good_key_fingerprint(&t));
        assert!(
            p.confirm.starts_with(&format!(
                "Plan: pp-7\nplan_hash {hash} approval_id {ID_A}\nSignature: second approval of 1 marked steps (namespace pezate-approval/1)\nSigning key: "
            )),
            "{}",
            p.confirm
        );
        assert!(
            p.confirm.ends_with(&format!(
                "\nKey fingerprint: {}\n",
                good_key_fingerprint(&t)
            )),
            "{}",
            p.confirm
        );
        // Not in awaiting_second, or under another hash: opened again.
        assert_eq!(d.second_still(&act), Err(Reopen::Changed));
        assert_eq!(d.second_still(&act), Err(Reopen::Changed));
        assert_eq!(d.second_still(&act), Ok(()));
        assert!(!d.second_too_old(&act));
        // What was drawn must be this record: nothing signed or sent.
        let other = pezate_review::CheckValue::approval(&hash, ID_B).unwrap();
        t.take_calls();
        let act_other = act;
        assert!(d.second_sign_send(act_other, &other).is_err());
        assert!(take_sums(&t).is_empty());
        assert_eq!(
            ops(&dash.seen()),
            ["show_second", "status", "status", "status"]
        );
        // Again, then signed with the check value drawn.
        let dash2 = FakeExec::start(
            &t.0,
            "dash2.sock",
            vec![
                ok_answer(&shown),
                ok_answer(&serde_json::json!("approved")),
                status_answer("pp-7", &hash, "approved"),
            ],
        );
        let mut a = approve_args(&t, "pp-7", &dash2.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, dash2.sock.clone());
        let act = d.second_prepare("pp-7").unwrap();
        let said = d.second_sign_send(act, &p.check).unwrap();
        assert_eq!(said, cli_text);
        let dash_sums = take_sums(&t);
        let dash_seen = dash2.seen();
        // One signature each, over the same bytes: the stage-2 record's.
        assert_eq!(cli_sums.len(), 1);
        assert_eq!(dash_sums, cli_sums);
        assert_eq!(dash_seen, cli_seen);
        let calls = t.take_calls();
        assert!(calls.contains("-Y sign -n pezate-approval/1"), "{calls}");
        assert!(!calls.contains("pezate-rollback"), "{calls}");
    }

    /// A keep from the dashboard sends what `pezate keep --reason` sends,
    /// byte for byte; before the question, one `status` must still say
    /// the plan may be kept.
    #[test]
    fn a_keep_from_the_dashboard_sends_the_bytes_of_pezate_keep() {
        use pezate_cli::dashboard::approve::Reopen;
        use pezate_cli::dashboard::signed::{Sent, Signer};
        let t = KeyTree::new("dash-keep");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let b = pezate_exec::PLAN_ACTION_REASONS[0];
        let reason = pezate_approval::keep::FIXED_BY_HAND;
        let (shown, record) = keepable("pp-7", ID_A, b, reason, None);
        let hash = shown["plan_hash"].as_str().unwrap().to_string();
        let second = ok_answer(&serde_json::json!({
            "state": "needs_attention",
            "reason": b,
            "second_needed": true,
            "signer_fingerprint": good_key_fingerprint(&t),
        }));
        let cli = FakeExec::start(&t.0, "cli.sock", vec![ok_answer(&shown), second.clone()]);
        let a = approve_args(&t, "pp-7", &cli.sock, &keygen);
        let key = super::approval_key(&a).unwrap();
        let c = super::keep_fetch(&cli.sock, "pp-7", reason).unwrap();
        let got = super::keep_sign_send(&a, &cli.sock, &key, "pp-7", &c).unwrap();
        assert!(got.second_needed);
        let cli_sums = take_sums(&t);
        let cli_seen = cli.seen();
        let dash = FakeExec::start(
            &t.0,
            "dash.sock",
            vec![
                ok_answer(&shown),
                status_with("pp-7", &hash, "needs_attention", b, &["host_id_cloned"]),
                status_with("pp-7", &hash, "needs_attention", "some_unknown_reason", &[]),
                status_with("pp-7", &hash, "needs_attention", b, &[]),
                second,
            ],
        );
        let mut a = approve_args(&t, "pp-7", &dash.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, dash.sock.clone());
        let act = d.keep_prepare("pp-7", reason).unwrap();
        let p = d.parts(&act).clone();
        assert_eq!(p.first_signer, None);
        assert_eq!(p.fingerprint, good_key_fingerprint(&t));
        assert!(
            p.body.starts_with(pezate_render::heading::KEEP_LEAD),
            "{}",
            p.body
        );
        assert!(
            p.confirm.contains(
                "Signature: keep as it is, reason fixed_by_hand (namespace pezate-keep/1)\n"
            ),
            "{}",
            p.confirm
        );
        assert_eq!(d.still(&act), Err(Reopen::Changed));
        assert_eq!(d.still(&act), Err(Reopen::Changed));
        assert_eq!(
            d.still(&act),
            Ok(pezate_cli::dashboard::signed::Now {
                state: State::NeedsAttention,
                reason: Some(b.to_string()),
            })
        );
        let got = match d.act_sign_send(act, &p.check).unwrap() {
            Sent::Keep(got) => Some(got),
            Sent::Rollback(_) => None,
        }
        .unwrap();
        assert!(got.second_needed);
        let dash_sums = take_sums(&t);
        let dash_seen = dash.seen();
        // One signature each, over the same bytes: the record's.
        assert_eq!(cli_sums.len(), 1);
        assert_eq!(dash_sums, cli_sums);
        assert_eq!(c.record_bytes, record.as_bytes());
        assert_eq!(
            ops(&dash_seen),
            ["show_keep", "status", "status", "status", "keep"]
        );
        assert_eq!(dash_seen[0], cli_seen[0]);
        assert_eq!(dash_seen[4], cli_seen[1]);
        assert!(t.take_calls().contains("-Y sign -n pezate-keep/1"));
        // A reason that is not one of the two: nothing is sent.
        let none = FakeExec::start(&t.0, "none.sock", vec![ok_answer(&shown)]);
        let mut a = approve_args(&t, "pp-7", &none.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, none.sock.clone());
        assert!(d.keep_prepare("pp-7", "because").is_err());
        assert!(none.seen().is_empty());
    }

    /// The deciding part of the dashboard calls the functions of `pezate
    /// approve`: one `show`; before the question one `status` each time,
    /// which must list the plan as pending with the same `plan_hash`;
    /// then the signature of the shown record and one approval. Opened
    /// more than 15 minutes ago by either clock, nothing is asked.
    #[test]
    fn the_dashboard_decider_is_pezate_approve_with_a_status_before_the_question() {
        use pezate_cli::dashboard::approve::{Decider, Reopen};
        let t = KeyTree::new("dash-decide");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let plan = approvable("pp-7", ID_A, &[]);
        let other = format!("sha256:{}", "b".repeat(64));
        let x = FakeExec::start(
            &t.0,
            "admin.sock",
            vec![
                ok_answer(&plan.result),
                status_answer("pp-7", &plan.plan_hash, "pending"),
                status_answer("pp-7", &other, "pending"),
                status_answer("pp-7", &plan.plan_hash, "awaiting_second"),
                status_answer("pp-8", &plan.plan_hash, "pending"),
                status_answer("pp-7", &plan.plan_hash, "pending"),
                ok_answer(&serde_json::json!("awaiting_second")),
            ],
        );
        let mut a = approve_args(&t, "pp-7", &x.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, x.sock.clone());
        let mut p = d.prepare("pp-7", 76).unwrap();
        assert!(
            d.screen(&p).ends_with(&format!(
                "plan_hash {} approval_id {ID_A}\n",
                plan.plan_hash
            )),
            "{}",
            d.screen(&p)
        );
        let drawn = d.check_value(&p).unwrap();
        assert_eq!(drawn, super::check_value_of(&p.c).unwrap());
        assert_eq!(d.still_pending(&p), Ok(None));
        assert_eq!(d.still_pending(&p), Err(Reopen::Changed));
        assert_eq!(d.still_pending(&p), Err(Reopen::Changed));
        assert_eq!(
            d.still_listed("pp-7", &plan.plan_hash),
            Err(Reopen::Changed)
        );
        let lines = d.confirm_lines(&p, Some("1 package: openssl")).unwrap();
        assert!(
            lines.starts_with("Plan: pp-7\nPackages: 1 package: openssl\n"),
            "{lines}"
        );
        assert!(
            lines.contains(&format!("Key fingerprint: {}\n", good_key_fingerprint(&t))),
            "{lines}"
        );
        // Opened 15 minutes ago by the system time: no request.
        let wall = p.opened_wall;
        p.opened_wall = wall - pezate_cli::dashboard::approve::OPEN_FOR;
        assert_eq!(d.still_pending(&p), Err(Reopen::TooOld));
        p.opened_wall = wall;
        assert_eq!(d.still_pending(&p), Ok(None));
        t.take_calls();
        let said = d.sign_send(p, &drawn).unwrap();
        // The second approval is in the Menu: no line to type.
        assert_eq!(
            said,
            format!(
                "Approved (stage 1).\n{}\n",
                pezate_cli::dashboard::approve::NEEDS_SECOND
            )
        );
        assert!(!said.contains("--dangerous"), "{said}");
        assert!(t.take_calls().contains("-Y sign"));
        let seen = x.seen();
        assert_eq!(
            ops(&seen),
            ["show", "status", "status", "status", "status", "status", "approve"]
        );
    }

    /// A refusal of the first part is the lines `pezate approve` says:
    /// the executor's line and its advice; nothing is signed.
    #[test]
    fn the_dashboard_decider_says_the_refusals_of_pezate_approve() {
        use pezate_cli::dashboard::approve::Decider;
        let t = KeyTree::new("dash-refuse");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let x = FakeExec::start(&t.0, "admin.sock", vec![refused_answer("unknown_plan")]);
        let mut a = approve_args(&t, "pp-7", &x.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, x.sock.clone());
        let e = d.prepare("pp-7", 76).err().unwrap();
        assert!(e.starts_with("executor refused: unknown_plan"), "{e}");
        assert!(!t.take_calls().contains("-Y sign"));
        assert_eq!(ops(&x.seen()), ["show"]);
    }

    /// While the plan is read, the deciding part lists the plans of one
    /// `status`, each with its plan_hash and whether it waits for its
    /// first approval; its clocks say when 15 minutes passed.
    #[test]
    fn the_dashboard_decider_lists_the_plans_of_one_status() {
        use pezate_cli::dashboard::approve::{Decider, Listed, OPEN_FOR};
        let t = KeyTree::new("dash-list");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let plan = approvable("pp-7", ID_A, &[]);
        let x = FakeExec::start(
            &t.0,
            "admin.sock",
            vec![
                ok_answer(&plan.result),
                status_answer("pp-7", &plan.plan_hash, "awaiting_second"),
            ],
        );
        let mut a = approve_args(&t, "pp-7", &x.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, x.sock.clone());
        let mut p = d.prepare("pp-7", 76).unwrap();
        assert_eq!(
            d.listed_plans().unwrap(),
            [Listed {
                plan_id: "pp-7".into(),
                plan_hash: plan.plan_hash.clone(),
                pending: false,
            }]
        );
        assert!(!d.too_old(&p));
        p.opened_wall -= OPEN_FOR;
        assert!(d.too_old(&p));
        assert_eq!(ops(&x.seen()), ["show", "status"]);
    }

    /// The summary for the lines to confirm on is the one of the `status`
    /// that found the plan pending under the same plan_hash; a rejection
    /// is refused when the plan is listed under another plan_hash than
    /// the one it was opened with.
    #[test]
    fn the_dashboard_decider_takes_the_summary_and_hash_of_the_last_status() {
        use pezate_cli::dashboard::approve::{Decider, Reopen};
        let t = KeyTree::new("dash-sum");
        t.add_good_key();
        let keygen = signing_ssh_keygen(&t);
        let plan = approvable("pp-7", ID_A, &[]);
        let other = format!("sha256:{}", "c".repeat(64));
        let with_summary = |hash: &str| {
            status_answer("pp-7", hash, "pending").replace(
                r#""state":"pending""#,
                r#""state":"pending","summary":"2 packages: openssl, libssl3""#,
            )
        };
        let x = FakeExec::start(
            &t.0,
            "admin.sock",
            vec![
                ok_answer(&plan.result),
                with_summary(&plan.plan_hash),
                with_summary(&other),
                with_summary(&plan.plan_hash),
            ],
        );
        let mut a = approve_args(&t, "pp-7", &x.sock, &keygen);
        a.plan_id = None;
        let mut d = super::dashboard_decider::Tui::with_args(a, x.sock.clone());
        let p = d.prepare("pp-7", 76).unwrap();
        assert_eq!(
            d.still_pending(&p),
            Ok(Some("2 packages: openssl, libssl3".to_string()))
        );
        assert_eq!(
            d.still_listed("pp-7", &plan.plan_hash),
            Err(Reopen::Changed)
        );
        assert_eq!(d.still_listed("pp-7", &plan.plan_hash), Ok(()));
        assert_eq!(ops(&x.seen()), ["show", "status", "status", "status"]);
    }
}
