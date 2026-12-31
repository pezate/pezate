// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Startup, the three sockets and the core thread.
//!
//! One core thread owns the executor. It takes requests from the socket
//! threads one at a time and, when no request waits, runs the next
//! approved procedure; so runs never overlap and go in the order of
//! approval. While requests keep coming, that scheduled work (with the
//! second health check) also runs before the next request once
//! [`Options::verify_poll`] has passed since it last ran, but starts no
//! new procedure there: the request is handled first. Each socket's
//! accepting thread checks the peer and the connection limits
//! ([`crate::conn`]: a pool per socket, a cap per peer uid, one place on
//! `admin.sock` kept for root; a connection over a limit gets the line
//! `executor_busy` and is closed); a thread per connection
//! then reads one bounded line, all of it within
//! [`Options::request_deadline`] of the accept, and parses it; `status`, `list` and the planner's `status` are
//! answered from a copy of the last written state, so they work while a
//! run is going on. Anything else goes to the core thread; if it has not
//! started on the request within [`Options::core_wait`] (a run is going
//! on), the request is withdrawn and the answer is `busy`.
//!
//! # Socket directories
//!
//! Each socket lives in its own directory below the runtime directory, and
//! the directory's group decides who can reach it: the executor never
//! changes a group (a non-root process can only give a file a group it is
//! in, and the executor must not be in `pezate-admin`). Each directory has
//! the setgid bit, so a socket bound in it gets the directory's group
//! instead of the executor's primary group. The directories are made ahead
//! of time by tmpfiles.d; at start each must be a real directory owned by
//! the executor, with exactly the expected group, the setgid bit, and no
//! access beyond the owner and group read and search
//! (`mode & 0o027 == 0`), otherwise `socket_dir_invalid`. After binding,
//! the socket must have that group (`socket_group_mismatch`) and mode 0660
//! (`socket_mode_mismatch`), or it is removed and the start fails.
//! `SO_PEERCRED` is still checked on every connection.
//!
//! The tmpfiles.d lines expected (`/usr/lib/tmpfiles.d/pezate-exec.conf`):
//!
//! ```text
//! d /run/pezate-exec        0755 pezate-exec pezate-exec  -
//! d /run/pezate-exec/plan   2750 pezate-exec pezate       -
//! d /run/pezate-exec/admin  2750 pezate-exec pezate-admin -
//! d /run/pezate-exec/audit  2750 pezate-exec pezate-audit -
//! ```
//!
//! The sockets are then `/run/pezate-exec/plan/plan.sock`,
//! `/run/pezate-exec/admin/admin.sock` and
//! `/run/pezate-exec/audit/audit.sock`, each mode 0660 with the group of
//! its directory. The auditor's directory also holds the notice
//! [`Options::audit_notice`] (`/run/pezate-exec/audit/notice`, mode 0640;
//! see [`crate::dhost`]); the check at start looks at the directories
//! only, so the notice left by an earlier run does not stop it.
//!
//! # The auditor's socket
//!
//! Only the auditor's uid passes the peer check on `audit.sock`. It may
//! ask `pending` (answered from the copy of the last written state, like
//! `status`: the procedures in `pending` with no auditor result yet),
//! `fetch` (a waiting procedure as stored and its scripts, through the
//! core thread; refused without a log line, like `show` for every code
//! but `target_not_available`) and send
//! `result` (through the core thread; a refusal is logged as
//! `request_refused`).
//!
//! # Host id file
//!
//! The host id in the state file is the one every procedure must carry.
//! Right after the state file and the audit log are opened (or made at the
//! first start), it is published as [`Options::host_id_file`]
//! (`/run/pezate-exec/host_id`, mode 0644, the id and a newline, written
//! atomically; [`crate::audit::publish_host_id`]), where the planner and
//! the notifier read it ([`pezate_plan_model::host_id::read_file`]). If it
//! cannot be written the start fails with `host_id_write_failed`.
//!
//! The root runner does not trust that file (the executor owns it). It
//! reads the host id from root's file
//! [`Options::runner_host_id_file`] (`/var/lib/pezate-runner/host_id`,
//! which the package writes), with
//! [`pezate_exec_host::runner_host_id::read`]. The executor reads the same
//! file the same way before it opens its state: at the first start (no
//! state, so also after the state was lost) a usable file's id becomes
//! the executor's; otherwise a new one is made, as before. At a later
//! start, a usable file with another id fails the start with
//! `runner_host_id_mismatch` (exit 7), checked as soon as the state is
//! parsed, before any migration, rotation finish or write, so a refused
//! start writes nothing. A file that is not usable only gives a warning
//! until a start finds it usable: `runner_host_id_missing` only when it
//! is absent (`ENOENT` on the file or a directory on the way), which
//! reconfiguring the package fixes; `runner_host_id_untrusted` for
//! anything else (a link, not a regular file, not readable, a parent
//! that is not a directory, another owner, writable by group or others,
//! not of the form, or any other failure), which it does not. Either is
//! named in that start's `daemon_start` event (`runner_host_id`), with
//! the fixed code of what was wrong (`runner_host_id_reason`, one of
//! [`pezate_exec_host::runner_host_id::ALL`]).
//!
//! # A start that cannot write the audit log
//!
//! Just before the restore (which may roll back a procedure found
//! `running`), when there is a saved state, the daemon writes one event,
//! `restore_started`, to the audit log and the state file. Earlier writes
//! of the start may come before it (the machine-id's hash at the first
//! start, `state_behind_log`, `host_id_cloned`); any of them failing fails
//! the start the same way. If a write fails, nothing is restored or
//! rolled back and the state stays as it was: the start fails with the
//! write's own code (`log_write_failed` or `state_write_failed`, exit 14;
//! `log_rotation_failed`, exit 10), on stderr (the journal, and `systemctl
//! status`). The detail is `restore_not_started` only when the
//! `restore_started` write itself failed; an earlier write fails with its
//! own detail or none (a restart after such a failure usually fails at
//! `state_behind_log`, since the failed attempt's line is ahead of the
//! state). A restart by the unit does the same until the log can be
//! written, so a restart never starts a rollback without a record; the
//! first start that can write rolls back once. A write that fails later,
//! during the restore, fails the start likewise with the code that made
//! the daemon's host fatal and the detail `persist_failed`, with no
//! rollback started: the executor saves `rolling_back` before it starts
//! the helper, and the daemon's host refuses every change to the machine
//! once a write has failed ([`crate::dhost`]).
//!
//! # State from a newer version
//!
//! An update of pezate is applied like any other procedure, so it can be
//! rolled back: the binaries return to the old version while the state
//! file and the audit log, outside the snapshot, stay as the newer version
//! wrote them. The state carries its format version
//! ([`crate::audit::SAVED_VERSION`]); right after the lock, only that
//! version is read, everything else in the file ignored. Above this
//! binary's, the daemon does not fail (its unit would restart it again
//! and again) but waits, `state_from_newer_version`:
//!
//! - the configuration, the state and the audit log are not opened, and
//!   nothing is written to the state directory or the log directory: a
//!   write by this version would drop the fields it does not know;
//! - one line goes to stderr (the journal under systemd), the only record,
//!   since the audit log cannot be written;
//! - the sockets are bound; `status` answers with the warning
//!   `state_from_newer_version` and nothing else (no procedures, an empty
//!   log head, `paused`), and every other request on any socket is refused
//!   with that code, without reaching the core thread or being logged in
//!   the audit log; each refusal is noted on stderr instead, as one fixed
//!   line `pezated-exec refused op=<op> code=state_from_newer_version`
//!   (`<4>` first under systemd), at most one per op per minute with the
//!   count of those left out (`refusal_note`);
//! - the host id file is never written. The id read from a state this
//!   version does not understand is not vouched for, and nothing can be
//!   approved anyway. After the reboot a snapper rollback needs, `/run` is
//!   empty and the planner finds no id, so it makes no plans for this
//!   host; without a reboot the newer version's file stays as it was.
//!   `status` shows the host id only when that file holds the same id as
//!   the state.
//!
//! It lasts until a newer pezate is installed and the daemon restarted:
//! installing the package does not restart a running executor, so the
//! texts ask for a restart (or a reboot) as well.
//! A state at or below this version is parsed strictly as always (an
//! unknown field refused, never skipped), and one that is not even JSON
//! fails with `state_invalid`. The audit log has no format version of its
//! own: its line format is fixed, and new event kinds and data fields
//! open with an older reader, so it needs no check of its own.
//!
//! # A copied disk
//!
//! A disk copied to another machine keeps the state file, so both machines
//! have the same host id. The state also records the sha256 of
//! [`Options::machine_id_file`] (`/etc/machine-id`) at the first start (or,
//! silently, at the first start after a state written before it existed).
//! At each start after, another hash logs `host_id_cloned` once, with both
//! hashes and never the machine-id, and gives the warning
//! `host_id_cloned` in `status` and in the `show` answer for as long as the
//! daemon runs. It refuses nothing and never changes the host id: approval
//! records are also bound to the plan id and the plan hash. A machine-id
//! that cannot be read, or is not 32 lowercase hex digits, records and
//! compares nothing.
//!
//! # The snapshot permission
//!
//! Last at start, the daemon asks snapper once, reading only, whether its
//! user may take snapshots ([`pezate_exec::Host::snapshot_access`]:
//! `GetConfig`, which snapperd permission-checks as it checks
//! `CreateSingleSnapshot`). The answer is kept in memory only: a refusal
//! gives the warning `snapshot_not_permitted` and `snapshot_check` in
//! `status`; snapper not reachable gives only `snapshot_check` with its
//! code. Neither stops the start. Each `submit` of a procedure with a
//! snapshot step asks again and refuses it with `snapshot_not_permitted`
//! while snapper refuses, so the missing `ALLOW_USERS` entry is found
//! before approval rather than at the first step of the run.
//!
//! # The btrfs program
//!
//! Right after, the daemon looks whether `/usr/bin/btrfs` or
//! `/usr/sbin/btrfs` is an executable regular file
//! ([`pezate_exec::Host::btrfs_present`]; it is never run). The root
//! rollback helper needs it to read the default subvolume. Without it,
//! `status` gives the warning `btrfs_not_found` and `btrfs_check`, and
//! each `submit` (which looks again) refuses with `btrfs_not_found`. Not a
//! reason not to start; kept in memory only.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{
    self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, TrySendError,
};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pezate_exec::{Executor, Refused};
use pezate_exec_host::peer::{self, Peer};
use pezate_exec_host::state::StateFile;
use pezate_ipc::{AdminRequest, AuditRequest, Empty, PlanRequest};
use serde::Serialize;
use serde_json::json;

use crate::audit::{Audit, STATE_NAME};
use crate::codes::StartError;
use crate::dhost::{lock, Cache, DaemonHost, Inner, StatusReply};
use crate::view::Ctx;

/// The three sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// `plan.sock`, the planner.
    Plan,
    /// `admin.sock`, people in `pezate-admin`.
    Admin,
    /// `audit.sock`, the auditor.
    Audit,
}

impl Kind {
    /// The socket file name.
    pub fn file(self) -> &'static str {
        match self {
            Kind::Plan => "plan.sock",
            Kind::Admin => "admin.sock",
            Kind::Audit => "audit.sock",
        }
    }

    /// The directory of the socket, below the runtime directory.
    pub fn dir(self) -> &'static str {
        match self {
            Kind::Plan => "plan",
            Kind::Admin => "admin",
            Kind::Audit => "audit",
        }
    }

    /// Where the socket is in production: [`pezate_ipc::RUNTIME_DIR`],
    /// then [`Kind::dir`], then [`Kind::file`]. Clients use the same
    /// constants.
    pub fn default_path(self) -> &'static str {
        match self {
            Kind::Plan => pezate_ipc::PLAN_SOCKET,
            Kind::Admin => pezate_ipc::ADMIN_SOCKET,
            Kind::Audit => pezate_ipc::AUDIT_SOCKET,
        }
    }

    /// Largest request on this socket, newline included.
    pub fn max_message(self) -> usize {
        match self {
            Kind::Plan => pezate_ipc::MAX_PLAN_MESSAGE,
            Kind::Admin | Kind::Audit => pezate_ipc::MAX_MESSAGE,
        }
    }
}

/// Who may use a socket, by `SO_PEERCRED`, checked on top of what the
/// kernel already checked when the peer reached the socket through its
/// directory (group membership, supplementary groups included).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// These uids may.
    pub uids: Vec<u32>,
    /// Any uid that reached the socket may, unless in `deny_uids`. Used for
    /// `admin.sock`, whose directory's group (`pezate-admin`) is the gate:
    /// membership is left to the kernel, since `SO_PEERCRED` shows only
    /// the primary gid.
    pub any: bool,
    /// These uids never may, whatever their groups (on `admin.sock`: the
    /// service users and the executor itself). Checked first.
    pub deny_uids: Vec<u32>,
}

impl Policy {
    /// Whether `p` may use the socket.
    pub fn allows(&self, p: &Peer) -> bool {
        !self.deny_uids.contains(&p.uid) && (self.any || peer::allowed(p, &self.uids))
    }
}

/// One socket's directory, file and users.
#[derive(Debug, Clone)]
pub struct SocketSpec {
    /// The group the socket's directory must have (by gid). The executor
    /// only checks it; tmpfiles.d sets it.
    pub dir_group: u32,
    /// Mode of the socket file; the directory is the gate.
    pub mode: u32,
    /// Who may use it.
    pub policy: Policy,
}

/// Everything the daemon needs to know at start. Production values are in
/// `main.rs`; tests point every path at a temporary directory.
#[derive(Debug, Clone)]
pub struct Options {
    /// Directory of the configuration (`/etc/pezate`).
    pub config_dir: PathBuf,
    /// The configuration file in it.
    pub config_name: String,
    /// Owner of the configuration and of the trust files (root).
    pub config_owner: u32,
    /// Group of the configuration (root). `pezate.toml` is `root:root
    /// 0644` and never holds a secret: the planner and the notifier read it
    /// too, each as its own user. A file of another group, or one that
    /// group or others cannot read, is refused at start.
    pub config_group: u32,
    /// The state directory (`/var/lib/pezate-exec`).
    pub state_dir: PathBuf,
    /// Its owner (the executor's uid).
    pub state_owner: u32,
    /// The log directory (`/var/log/pezate-exec`).
    pub log_dir: PathBuf,
    /// Owner of the log files (the executor's uid).
    pub log_owner: u32,
    /// The runtime directory holding the sockets (`/run/pezate-exec`).
    pub runtime_dir: PathBuf,
    /// Owner of the runtime directory (the executor's uid).
    pub runtime_owner: u32,
    /// The notification spool directory (`/run/pezate-exec/notify`),
    /// which must be owned by [`Options::runtime_owner`]; see
    /// [`crate::notify`]. Missing means notifications are not spooled.
    pub notify_dir: PathBuf,
    /// The notice for the auditor (`/run/pezate-exec/audit/notice`, beside
    /// `audit.sock`), replaced each time a procedure enters `pending`; see
    /// [`crate::dhost`]. Its directory must exist; if it cannot be written
    /// the failure is only logged.
    pub audit_notice: PathBuf,
    /// Where the host id from the state file is published at every start
    /// (`/run/pezate-exec/host_id`, [`pezate_plan_model::host_id`]), for
    /// the planner and the notifier. Its directory must exist.
    pub host_id_file: PathBuf,
    /// The machine-id file (`/etc/machine-id`). Its sha256 is recorded in
    /// the state at the first start and compared at each start after:
    /// another value logs `host_id_cloned` and gives the warning of that
    /// name. Unreadable or malformed: nothing is recorded or compared.
    pub machine_id_file: PathBuf,
    /// The host id file the package writes for the root runner
    /// ([`pezate_exec_host::runner_host_id::RUNNER_HOST_ID_FILE`]), read at
    /// start with [`pezate_exec_host::runner_host_id::read`]: at the first
    /// start its id is adopted; after, another id refuses the start
    /// (`runner_host_id_mismatch`), and a file that is not usable gives
    /// the warning `runner_host_id_untrusted` or `runner_host_id_missing`.
    /// `None` reads nothing (tests
    /// that are not about it).
    pub runner_host_id_file: Option<PathBuf>,
    /// The owner that file must have: root (0) in production.
    pub runner_host_id_owner: u32,
    /// `plan.sock`.
    pub plan: SocketSpec,
    /// `admin.sock`.
    pub admin: SocketSpec,
    /// `audit.sock`.
    pub audit: SocketSpec,
    /// The package format of this host.
    pub format: pezate_pkgver::Format,
    /// Most procedures waiting for approval.
    pub max_pending: usize,
    /// Read and write timeout of each read and write of a connection.
    pub io_timeout: Duration,
    /// The longest a served connection may take to send its whole
    /// request from its accept, and to take its whole answer from the
    /// start of the write ([`crate::conn`]); production uses
    /// [`crate::conn::REQUEST_DEADLINE`].
    pub request_deadline: Duration,
    /// How long a request waits for the core thread before `busy`.
    pub core_wait: Duration,
    /// Copy the log head to stderr after each append (the journal under
    /// systemd).
    pub journal: bool,
    /// While the polkit rules check blocks ([`polkit_check`]), how often
    /// the idle core thread reads the record again, so that `status` and a
    /// waiting approved procedure follow `pezate-config-apply` without a
    /// request.
    pub rules_recheck: Duration,
    /// While a procedure waits for its second health check, or for the
    /// auditor's result and is not yet marked overdue, the longest the
    /// idle core thread sleeps before looking at the clock again (it wakes
    /// earlier when the check or the mark is due sooner). Bounds how late
    /// either comes after a jump of the wall clock. Also the interval at
    /// which the core thread does its scheduled work between requests
    /// while they keep coming.
    pub verify_poll: Duration,
    /// The placement rule ([`pezate_exec_host::placement::measure_dir`]
    /// below `/` in production), measured for the state and the log
    /// directory before anything is opened or written: an `Err` detail
    /// stops the start with [`pezate_exec::placement_code`] (exit 7).
    /// `None`: not measured at start (tests that do not set one; the
    /// host's [`pezate_exec::Host::placement_rule`] still blocks
    /// approvals).
    pub placement_probe: Option<PlacementProbe>,
    /// The security-update gate of automatic approval
    /// ([`crate::auto_gate::Gate::system`]), installed at start in
    /// production. `None` keeps [`pezate_exec::auto::NotYet`] (tests that
    /// are not about it): nothing is approved automatically.
    pub auto_gate: Option<crate::auto_gate::Settings>,
    /// The judge of whether a package holds data
    /// ([`pezate_exec::data_judge`]), installed at start in production:
    /// [`crate::dbus::host_data_judge`], which reads the real host.
    /// `None` keeps [`pezate_exec::data_judge::NotReady`] (tests that
    /// are not about it), which cannot tell for any package. Only the
    /// code that builds these options chooses it: no setting, policy,
    /// environment variable or argument does.
    pub data_judge: Option<DataJudgeMaker>,
    /// How the free space of the file system holding
    /// [`Options::log_dir`] is read ([`crate::log_space`]):
    /// [`crate::log_space::statvfs_reading`] in production. `None`: not
    /// read, never low (tests that are not about it).
    pub log_space: Option<crate::log_space::ReadSpace>,
    /// The free space is read again at most this often:
    /// [`crate::log_space::RECHECK`] in production.
    pub log_space_every: Duration,
}

/// The placement rule for one directory: `Ok` when it passes or does not
/// apply (`/` not btrfs), else a detail of
/// [`pezate_exec::PLACEMENT_DETAILS`] or
/// [`pezate_exec::PLACEMENT_UNKNOWN_DETAILS`].
pub type PlacementProbe = fn(&Path) -> Result<(), &'static str>;

/// Makes the judge of whether a package holds data
/// ([`Options::data_judge`]).
pub type DataJudgeMaker = fn() -> Box<dyn pezate_exec::data_judge::DataJudge>;

/// Measure the placement rule for the state and the log directory, before
/// anything is written. The first refusal is the start error.
pub fn check_start_placement(o: &Options) -> Result<(), StartError> {
    let Some(probe) = o.placement_probe else {
        return Ok(());
    };
    for dir in [&o.state_dir, &o.log_dir] {
        if let Err(d) = probe(dir) {
            return Err(StartError::with(pezate_exec::placement_code(d), d));
        }
    }
    Ok(())
}

/// The journal line of a start that made a new audit chain (no state and
/// no log were there): notice priority, the file and its genesis.
pub fn new_chain_line(file: &str, genesis: &str) -> String {
    format!("<5>pezated-exec: new audit chain started: file={file} genesis={genesis}")
}

impl Options {
    fn spec(&self, k: Kind) -> &SocketSpec {
        match k {
            Kind::Plan => &self.plan,
            Kind::Admin => &self.admin,
            Kind::Audit => &self.audit,
        }
    }
}

/// A parsed request.
#[derive(Debug)]
enum Req {
    Plan(PlanRequest),
    Audit(AuditRequest),
    Admin(AdminRequest),
    Stop,
    /// Sent once by [`start`] after the sockets are bound: write the
    /// notice for the auditor if a procedure waits for its result.
    StartNotice,
}

/// Most jobs waiting for the core at once: one for each connection the
/// pools serve at once ([`crate::conn`]), so a connection let in is only
/// refused here while withdrawn jobs still wait for the core to drop them.
const CORE_QUEUE: usize =
    crate::conn::PLAN.pool + crate::conn::ADMIN.pool + crate::conn::AUDIT.pool;

/// A request on its way to the core. The request stays in `req` until the
/// core takes it or its sender withdraws it ([`Pending`]); either empties
/// it, so a withdrawn request is freed at once, while its (now small) job
/// may still wait in the queue for the core to skip it.
struct Job {
    req: Arc<Mutex<Option<Req>>>,
    uid: u32,
    reply: Sender<Vec<u8>>,
}

impl Job {
    /// A job from the executor itself (the stop, the start notice): nobody
    /// waits for its answer.
    fn internal(req: Req) -> Job {
        let (reply, _) = mpsc::channel();
        Job {
            req: Arc::new(Mutex::new(Some(req))),
            uid: 0,
            reply,
        }
    }
}

/// The sender's side of a queued job. Dropping it withdraws the request
/// unless the core has already taken it, so a connection that ends for
/// any reason leaves nothing of its request in the queue.
struct Pending {
    req: Arc<Mutex<Option<Req>>>,
    reply: Receiver<Vec<u8>>,
}

impl Pending {
    /// Withdraw the request: true if it was still waiting (the core will
    /// skip its job), false if the core had already taken it.
    fn withdraw(&self) -> bool {
        lock(&self.req).take().is_some()
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.withdraw();
    }
}

/// The answer when the core cannot take a request now (it is running a
/// procedure): the request was not applied and may be sent again.
fn core_busy() -> Vec<u8> {
    err_line(
        "busy",
        "the executor is running a procedure; try again later",
    )
}

fn core_stopping() -> Vec<u8> {
    err_line("stopping", "the executor is stopping")
}

/// Queue `req` for the core without waiting: a full queue answers
/// [`core_busy`] at once.
fn enqueue(jobs: &SyncSender<Job>, req: Req, uid: u32) -> Result<Pending, Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    let cell = Arc::new(Mutex::new(Some(req)));
    let job = Job {
        req: cell.clone(),
        uid,
        reply: tx,
    };
    match jobs.try_send(job) {
        Ok(()) => Ok(Pending {
            req: cell,
            reply: rx,
        }),
        Err(TrySendError::Full(_)) => Err(core_busy()),
        Err(TrySendError::Disconnected(_)) => Err(core_stopping()),
    }
}

struct Shared {
    stop: AtomicBool,
    /// Waiting on a state from a newer version ([`start`]): only `status`
    /// is answered.
    newer: bool,
    /// The rate limit on refusal lines while `newer`.
    refusals: crate::refusal_note::Limiter,
    /// The connections served at once ([`crate::conn`]).
    pools: Arc<crate::conn::Pools>,
    /// The thinning of the connections' journal lines.
    conn_journal: crate::conn::Journal,
    jobs: SyncSender<Job>,
    cache: Arc<Mutex<Cache>>,
    opts: Options,
}

/// A running daemon.
pub struct Daemon {
    shared: Arc<Shared>,
    core: Option<JoinHandle<Result<(), StartError>>>,
    acceptors: Vec<JoinHandle<()>>,
    sockets: Vec<PathBuf>,
}

fn err_line(code: &str, detail: &str) -> Vec<u8> {
    pezate_ipc::encode_err(code, detail).unwrap_or_else(|_| {
        b"{\"v\":1,\"ok\":false,\"error\":{\"code\":\"internal\",\"detail\":\"internal\"}}\n"
            .to_vec()
    })
}

fn ok_line<T: Serialize>(v: T) -> Vec<u8> {
    pezate_ipc::encode_ok(v)
        .unwrap_or_else(|e| err_line(e.code(), "the answer could not be encoded"))
}

fn refused_line(r: Refused) -> Vec<u8> {
    if r.code == pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE {
        return err_line(r.code, pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE_DETAIL);
    }
    err_line(r.code, pezate_ipc::REFUSED_DETAIL)
}

/// [`refused_line`] for a request about procedure `plan_id`: a refusal
/// with [`pezate_exec::PLAN_SUPERSEDED`] carries the fixed sentence that
/// names the newer procedure ([`pezate_ipc::plan_superseded_detail`]),
/// from the executor's own record of what replaced it, so that the person
/// knows which one to review. The id is the only part of the detail that
/// is not fixed text, and only when it has a plan id's form.
fn plan_refused_line<H: Inner>(x: &Exec<H>, plan_id: Option<&str>, r: Refused) -> Vec<u8> {
    if r.code == pezate_exec::PLAN_SUPERSEDED {
        let detail = plan_id
            .and_then(|id| x.superseded_by(id))
            .and_then(pezate_ipc::plan_superseded_detail);
        if let Some(d) = detail {
            return err_line(r.code, &d);
        }
    }
    refused_line(r)
}

/// The answer to a `submit` refused with `r`. Gate 1's refusal for `/`
/// not at the top level (`rollback_ineffective_subvol_pinned`, detail
/// [`pezate_ipc::NEXT_UPDATE_PINS`]) carries that fixed detail, so the
/// planner can print the rolled-back host's lines; every other refusal is
/// [`refused_line`]. `root_not_top_level` says the gate gave that detail.
fn submit_refused_line(r: Refused, root_not_top_level: bool) -> Vec<u8> {
    if root_not_top_level && r.code == pezate_exec::boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED {
        err_line(r.code, pezate_ipc::NEXT_UPDATE_PINS)
    } else {
        refused_line(r)
    }
}

/// Read the configuration; a missing file means the built-in defaults.
/// Also gives the sha256 of the bytes read (of empty bytes for a missing
/// file; [`pezate_plan_model::config_hash`]).
///
/// `pezate.toml` is `root:root 0644` and never holds a secret. A file that
/// group or others cannot read refuses the start with its own code,
/// [`CONFIG_NOT_WORLD_READABLE`]: the planner and the notifier, which read
/// it as their own users, could not. Any other refusal is
/// `config_invalid` with the reader's code (a group other than root is
/// `config_wrong_group`, a secret in the file `secret_in_config`).
fn load_config(o: &Options) -> Result<(pezate_config::Config, String), StartError> {
    use pezate_exec_host::config_file::{load_bytes, CONFIG_NOT_WORLD_READABLE};
    let dir = o
        .config_dir
        .to_str()
        .ok_or(StartError::new("config_invalid"))?;
    match load_bytes(dir, &o.config_name, o.config_owner, o.config_group) {
        Ok((c, bytes)) => Ok((c, pezate_plan_model::config_hash::sha256(&bytes))),
        Err(e) if e.code == "not_found" => pezate_config::parse(b"")
            .map(|c| (c, pezate_plan_model::config_hash::sha256(b"")))
            .map_err(|e| StartError::config(e.code, e.field)),
        Err(e) if e.code == CONFIG_NOT_WORLD_READABLE => {
            Err(StartError::new(CONFIG_NOT_WORLD_READABLE))
        }
        Err(e) => Err(StartError::config(e.code, e.field)),
    }
}

/// The allow lists of the configuration on disk now, and the sha256 of
/// the bytes read, for the check just before a run
/// ([`pezate_exec::Executor::set_config_reread`]), read with the same
/// checks as at start and mapped the same way; the executor compares the
/// hash with the one loaded at start (`executor_config_stale`). Unlike
/// at start, a missing file is an error: the run is refused
/// (`config_unreadable_at_run`) rather than taking the defaults.
pub fn reread_config(o: &Options) -> Result<pezate_exec::ConfigOnDisk, &'static str> {
    let dir = o
        .config_dir
        .to_str()
        .ok_or(pezate_exec::CONFIG_UNREADABLE_AT_RUN)?;
    let (cfg, bytes) = pezate_exec_host::config_file::load_bytes(
        dir,
        &o.config_name,
        o.config_owner,
        o.config_group,
    )
    .map_err(|e| e.code)?;
    let x = crate::exec_settings::exec_settings(&cfg);
    Ok(pezate_exec::ConfigOnDisk {
        allow: pezate_exec::AllowLists {
            file_allow: x.file_allow,
            unit_allow: x.unit_allow,
            package_allow: x.package_allow,
            packages_all_security: x.packages_all_security,
            healthcheck_allow: x.healthcheck_allow,
        },
        config_sha256: pezate_plan_model::config_hash::sha256(&bytes),
        protection_level: x.protection_level,
    })
}

/// The approvers' keys. The configured directory is below `/etc/pezate`;
/// it is looked up below [`Options::config_dir`] instead, so tests can
/// move the whole tree. A missing directory means no approvers.
/// The hash of the approvers' key files as read (no link followed): each
/// file, sorted by name, as its name, a NUL byte, its length as 8 bytes
/// big-endian and its bytes. An absent directory hashes as no files.
pub fn signers_hash(files: &[(String, Vec<u8>)]) -> String {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut buf = Vec::new();
    for (name, bytes) in sorted {
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        buf.extend_from_slice(bytes);
    }
    pezate_plan_model::hash_bytes(&buf)
}

/// The approvers and the hash of their key files ([`signers_hash`]).
fn load_signers(
    o: &Options,
    cfg: &pezate_config::Config,
) -> Result<(Vec<pezate_approval::Signer>, String), StartError> {
    read_signers(o, &cfg.approval.signers).map_err(|c| StartError::with("signers_invalid", c))
}

/// [`load_signers`] from the configured directory `signers` (below
/// `/etc/pezate`), with every check: no link followed, owner and mode
/// ([`pezate_exec_host::config_file::list_trust_dir_in`]), the size and
/// format of each key. Read at start, and again before each signature is
/// verified ([`pezate_exec::Executor::set_signers_reread`]). Errors are
/// the reader's codes.
fn read_signers(
    o: &Options,
    signers: &str,
) -> Result<(Vec<pezate_approval::Signer>, String), &'static str> {
    let base = o.config_dir.to_str().ok_or("bad_path")?;
    let rest = signers
        .strip_prefix(pezate_exec_host::config_file::CONFIG_DIR)
        .ok_or("outside_base")?;
    let path = format!("{}{}", base.trim_end_matches('/'), rest);
    let files = match pezate_exec_host::config_file::list_trust_dir_in(base, &path, o.config_owner)
    {
        Ok(f) => f,
        Err(e) if e.code == "not_found" => Vec::new(),
        Err(e) => return Err(e.code),
    };
    let signers = files
        .iter()
        .map(|(name, bytes)| {
            let text = std::str::from_utf8(bytes).map_err(|_| "not_utf8")?;
            pezate_approval::Signer::parse(name, text).map_err(|e| e.code())
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    Ok((signers, signers_hash(&files)))
}

/// At start, after `daemon_start`: an automatic procedure the audit log
/// says began to apply and never ended, and that the restored state does
/// not hold as running or in its second check, stops automatic approval
/// (`auto_stopped`, `auto_unfinished_at_start`). Then the policy is read
/// once, for `status`.
fn auto_at_start<H: crate::dhost::Inner>(
    x: &mut pezate_exec::Executor<DaemonHost<H>>,
) -> Result<(), &'static str> {
    let open = x.host.audit.auto.open.clone();
    for h in open {
        let live = x.host.view().plans.iter().any(|p| {
            p.plan_hash == h
                && matches!(
                    p.state,
                    pezate_ipc::State::Running | pezate_ipc::State::Verifying
                )
        });
        if !live {
            x.host.log(
                crate::event_kind::AUTO_STOPPED,
                json!({
                    "op": "start",
                    "plan_hash": h,
                    "code": pezate_exec::auto::AUTO_UNFINISHED_AT_START,
                }),
            )?;
        }
    }
    x.auto_refresh();
    Ok(())
}

/// Whether `/etc/pezate/polkit-applied` (below [`Options::config_dir`],
/// read as the configuration is: no link followed, owned by
/// [`Options::config_owner`], not writable by group or others) records
/// polkit rules generated from the rule inputs of `cfg`, the configuration
/// loaded at start, with this build's template version.
///
/// Missing, unreadable or invalid: [`pezate_exec::POLKIT_RULES_NOT_APPLIED`]
/// with the reading or parsing code as detail. Valid but for other inputs
/// or another template: [`pezate_exec::POLKIT_RULES_OUTDATED`], detail
/// `template_version_mismatch` or `rules_input_mismatch`. This keeps a
/// correctly working executor inside the rules root generated; it is not a
/// security boundary (the rules themselves are).
pub fn polkit_check(
    dir: &str,
    owner: u32,
    cfg: &pezate_config::Config,
) -> pezate_exec::RulesReport {
    use pezate_config::applied::{PolkitApplied, APPLIED_NAME, TEMPLATE_VERSION};
    let report = |blocked, detail| pezate_exec::RulesReport {
        blocked: Some(blocked),
        detail: Some(detail),
    };
    let not_applied = |d| report(pezate_exec::POLKIT_RULES_NOT_APPLIED, d);
    let bytes = match pezate_exec_host::config_file::read_polkit_applied(dir, APPLIED_NAME, owner) {
        Ok(b) => b,
        Err(e) => return not_applied(e.code),
    };
    let rec = match PolkitApplied::parse(&bytes) {
        Ok(r) => r,
        Err(e) => return not_applied(e.code),
    };
    if rec.matches(cfg) {
        pezate_exec::RulesReport::APPLIED
    } else if rec.template_version != TEMPLATE_VERSION {
        report(
            pezate_exec::POLKIT_RULES_OUTDATED,
            "template_version_mismatch",
        )
    } else {
        report(pezate_exec::POLKIT_RULES_OUTDATED, "rules_input_mismatch")
    }
}

/// Log a polkit rules check (`polkit_applied_check`) under `op`, and give
/// the daemon's host the warnings that follow.
fn log_rules<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    report: &pezate_exec::RulesReport,
) -> Result<(), &'static str> {
    let mut data = Ctx::new(op).fields();
    data.insert("applied".into(), json!(report.blocked.is_none()));
    data.insert("blocked".into(), json!(report.blocked));
    data.insert("detail".into(), json!(report.detail));
    x.host.log(
        crate::event_kind::POLKIT_APPLIED_CHECK,
        serde_json::Value::Object(data),
    )?;
    let w = x.warnings();
    x.host.set_warnings(w);
    Ok(())
}

/// Log a placement measurement (`state_placement`) under `op`, and give
/// the daemon's host the warnings that follow.
fn log_placement<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    report: &pezate_exec::PlacementReport,
) -> Result<(), &'static str> {
    let mut data = Ctx::new(op).fields();
    for (k, p) in [
        ("state", report.state),
        ("log", report.log),
        ("journal", report.journal),
    ] {
        data.insert(k.into(), json!(p.code()));
        if let pezate_exec::Placement::Unknown(why) = p {
            data.insert(format!("{k}_detail"), json!(why));
        }
    }
    data.insert("blocked".into(), json!(report.blocked));
    data.insert("detail".into(), json!(report.detail));
    x.host.log(
        crate::event_kind::STATE_PLACEMENT,
        serde_json::Value::Object(data),
    )?;
    let w = x.warnings();
    x.host.set_warnings(w);
    Ok(())
}

/// Log a change of the approvers' keys read again (`signers_changed`):
/// the fingerprints added and removed, the hash of the files now and how
/// many keys are trusted now (`key_count`; 0 refuses every signature).
/// Never the keys themselves.
fn log_signers<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    c: &pezate_exec::SignersChange,
) -> Result<(), &'static str> {
    let mut data = Ctx::new(op).fields();
    data.insert("added".into(), json!(c.added));
    data.insert("removed".into(), json!(c.removed));
    data.insert("signers_hash".into(), json!(c.signers_hash));
    data.insert("key_count".into(), json!(c.key_count));
    x.host.log(
        crate::event_kind::SIGNERS_CHANGED,
        serde_json::Value::Object(data),
    )
}

/// After a request or a run: log the placement, the polkit check and the
/// approvers' keys again if they changed, and refresh the warnings.
fn after_core_work<H: Inner>(x: &mut Exec<H>, op: &'static str) -> Result<(), &'static str> {
    if let Some(r) = x.take_placement_change() {
        log_placement(x, op, &r)?;
    }
    if let Some(r) = x.take_rules_change() {
        log_rules(x, op, &r)?;
    }
    if let Some(c) = x.take_signers_change() {
        log_signers(x, op, &c)?;
    }
    log_boot_watch(x, op)?;
    let w = x.warnings();
    x.host.set_warnings(w);
    let c = x.snapshot_check();
    x.host.set_snapshot_check(c);
    let b = x.btrfs_check();
    x.host.set_btrfs_check(b);
    let g = x.boot_check();
    x.host.set_boot_check(g);
    let r = x.limits_reopen_at();
    x.host.set_limits_reopen_at(r);
    let held = x.held_for_review().map(str::to_string);
    x.host.set_held_for_review(held);
    Ok(())
}

/// Log a change of the boot watch between looking and not
/// (`boot_watch_unavailable`) under `op`, once per change.
fn log_boot_watch<H: Inner>(x: &mut Exec<H>, op: &'static str) -> Result<(), &'static str> {
    let Some(c) = x.take_boot_watch_change() else {
        return Ok(());
    };
    let mut data = Ctx::new(op).fields();
    data.insert("unavailable".into(), json!(c.unavailable));
    data.insert("code".into(), json!(c.code));
    x.host.log(
        crate::event_kind::BOOT_WATCH_UNAVAILABLE,
        serde_json::Value::Object(data),
    )
}

/// Hold an exclusive lock on `dir/lock` so that a second daemon on the
/// same state refuses to start.
fn take_lock(dir: &Path) -> Result<std::fs::File, StartError> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(dir.join("lock"))
        .map_err(|_| StartError::new("state_unreadable"))?;
    rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| StartError::new("already_running"))?;
    Ok(f)
}

/// The runtime directory must be a real directory of ours that only we
/// can write.
fn check_runtime_dir(o: &Options) -> Result<(), StartError> {
    let m = std::fs::symlink_metadata(&o.runtime_dir)
        .map_err(|_| StartError::new("runtime_dir_invalid"))?;
    if !m.is_dir() || m.uid() != o.runtime_owner || m.mode() & 0o022 != 0 {
        return Err(StartError::new("runtime_dir_invalid"));
    }
    Ok(())
}

/// A socket's directory: a real directory owned by the executor, with
/// exactly the expected group, the setgid bit (so the socket bound in it
/// gets that group), and nothing beyond owner access and group read and
/// search.
fn check_socket_dir(o: &Options, k: Kind) -> Result<PathBuf, StartError> {
    let dir = o.runtime_dir.join(k.dir());
    let bad = |c| StartError::with("socket_dir_invalid", c);
    let m = std::fs::symlink_metadata(&dir).map_err(|_| bad(k.dir()))?;
    if !m.is_dir() || m.uid() != o.runtime_owner || m.gid() != o.spec(k).dir_group {
        return Err(bad(k.dir()));
    }
    if m.mode() & 0o027 != 0 || m.mode() & 0o2000 == 0 {
        return Err(bad(k.dir()));
    }
    Ok(dir)
}

/// Bind a socket under a temporary name, give it its mode, check it, then
/// rename it into place, so it never exists under its name with the wrong
/// mode or group. Its group is never changed by the executor: it comes
/// from the setgid directory, and is checked to be `spec.dir_group`
/// (`socket_group_mismatch`), with the mode exactly 0660
/// (`socket_mode_mismatch`); otherwise the socket is removed.
fn bind(dir: &Path, k: Kind, spec: &SocketSpec) -> Result<UnixListener, StartError> {
    let fail = |c| StartError::with("socket_bind_failed", c);
    let path = dir.join(k.file());
    let tmp = dir.join(format!(".{}.tmp", k.file()));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(fail("stale_tmp")),
    }
    let l = UnixListener::bind(&tmp).map_err(|_| fail("bind"))?;
    let cleanup = |e| {
        let _ = std::fs::remove_file(&tmp);
        e
    };
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(spec.mode))
        .map_err(|_| cleanup(fail("chmod")))?;
    // The path, not the listener: fstat on a socket fd shows the socket's
    // own inode, not the file in the directory.
    let m = std::fs::symlink_metadata(&tmp).map_err(|_| cleanup(fail("stat")))?;
    if m.gid() != spec.dir_group {
        return Err(cleanup(StartError::with("socket_group_mismatch", k.dir())));
    }
    if m.mode() & 0o7777 != 0o660 {
        return Err(cleanup(StartError::with("socket_mode_mismatch", k.dir())));
    }
    std::fs::rename(&tmp, &path).map_err(|_| cleanup(fail("rename")))?;
    Ok(l)
}

/// Why reading a request stopped.
enum ReadError {
    TooLarge,
    Io,
    /// The whole request did not come by its deadline.
    Deadline,
}

/// Whether a read or write error is its timeout.
fn timed_out(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// The time left until `deadline`, at most `each`; `None` when it has
/// passed.
fn left(deadline: Instant, each: Duration) -> Option<Duration> {
    let rest = deadline.saturating_duration_since(Instant::now());
    if rest.is_zero() {
        None
    } else {
        Some(rest.min(each))
    }
}

/// Read up to and including the first newline, at most `max` bytes,
/// all of it by `deadline`; each read also waits at most `each`. At end
/// of input without a newline, what was read is returned (and refused by
/// the parser as bad framing).
fn read_line(
    s: &mut UnixStream,
    max: usize,
    deadline: Instant,
    each: Duration,
) -> Result<Vec<u8>, ReadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let wait = left(deadline, each).ok_or(ReadError::Deadline)?;
        s.set_read_timeout(Some(wait)).map_err(|_| ReadError::Io)?;
        let n = match s.read(&mut chunk) {
            Ok(0) => return Ok(buf),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if timed_out(&e) && left(deadline, each).is_none() => {
                return Err(ReadError::Deadline)
            }
            Err(_) => return Err(ReadError::Io),
        };
        let part = chunk.get(..n).ok_or(ReadError::Io)?;
        if let Some(i) = part.iter().position(|b| *b == b'\n') {
            buf.extend_from_slice(part.get(..=i).ok_or(ReadError::Io)?);
            if buf.len() > max {
                return Err(ReadError::TooLarge);
            }
            return Ok(buf);
        }
        buf.extend_from_slice(part);
        if buf.len() > max {
            return Err(ReadError::TooLarge);
        }
    }
}

/// Write all of `out` within `within` of now, each write waiting at most
/// `each`. `false` when it could not be (the connection is then closed
/// without the rest).
fn write_all_by(s: &mut UnixStream, out: &[u8], within: Duration, each: Duration) -> bool {
    let deadline = Instant::now() + within;
    let mut rest = out;
    while !rest.is_empty() {
        let Some(wait) = left(deadline, each) else {
            return false;
        };
        if s.set_write_timeout(Some(wait)).is_err() {
            return false;
        }
        match s.write(rest) {
            Ok(0) => return false,
            Ok(n) => rest = rest.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// Send one short line on a connection that is not served, without
/// waiting on the peer: a single write on the non-blocking socket. A
/// fresh connection's buffer takes the line; if not, nothing more is
/// tried.
fn reply_now(s: &UnixStream, out: &[u8]) {
    if s.set_nonblocking(true).is_ok() {
        let mut w = s;
        let _ = w.write(out);
    }
}

fn note(journal: bool, what: &str) {
    if journal {
        let _ = writeln!(std::io::stderr(), "<4>{what}");
    }
}

/// The journal line of a connection event, thinned ([`crate::conn`]).
///
/// This is where the accept path writes to the journal: [`admit`] calls
/// it in the socket's accepting thread, before the next accept, for a
/// peer refused by the policy or by a limit ([`serve`] calls it too, in
/// the connection's own thread, at the request deadline). The write to
/// stderr (with [`Options::journal`]) is a plain blocking write (the
/// journal's stream under systemd), so while journald does not read,
/// accepts on that socket wait; nothing else there waits on a peer. What
/// a peer can make it write is bounded: fixed words and numbers only, at
/// most one line per socket, uid and event in
/// [`crate::conn::NOTE_WINDOW`], and, with the counters full, one more
/// line in that window for all the others ([`crate::thin`]).
fn note_conn(sh: &Shared, k: Kind, p: &Peer, ev: crate::conn::Event) {
    if let Some(l) = sh.conn_journal.note(k, p.uid, p.gid, ev, Instant::now()) {
        note(sh.opts.journal, &l);
    }
}

/// Serve one connection that passed the peer check and the limits,
/// accepted at `accepted`. Whether the connection is to be shut down
/// (it ended without a whole answer, or with an error after which the
/// rest of the request is not read); [`admit`] closes it, after giving
/// its place back.
fn serve(s: &mut UnixStream, k: Kind, p: Peer, accepted: Instant, sh: &Shared) -> bool {
    let o = &sh.opts;
    let deadline = accepted + o.request_deadline;
    let line = match read_line(s, k.max_message(), deadline, o.io_timeout) {
        Ok(l) => l,
        Err(ReadError::TooLarge) => {
            let _ = write_all_by(
                s,
                &err_line("too_large", "the request is too large"),
                o.request_deadline,
                o.io_timeout,
            );
            return true;
        }
        Err(ReadError::Deadline) => {
            note_conn(sh, k, &p, crate::conn::Event::Timeout);
            return true;
        }
        Err(ReadError::Io) => return false,
    };
    let out = answer(k, &line, p.uid, sh);
    !write_all_by(s, &out, o.request_deadline, o.io_timeout)
}

/// The fixed line of a connection refused by a limit.
fn executor_busy() -> Vec<u8> {
    err_line(pezate_ipc::EXECUTOR_BUSY, pezate_ipc::EXECUTOR_BUSY_DETAIL)
}

/// A new connection on socket `k`: the peer, the socket's policy and the
/// limits, in that order, none of it waiting on the peer; then a thread
/// serves it, holding its place until it ends.
///
/// The place is given back once [`serve`] has returned (the whole answer
/// written, or the connection given up) and before the stream is shut
/// down or closed. A peer sees the end of the stream only after that, so
/// a client that reads each answer to its end and only then connects
/// again never finds its own finished connection still holding a place.
/// The thread does nothing after giving the place back but close the
/// stream, so the connections that hold no place stay as few as the
/// threads about to end: no peer can make one wait there.
fn admit(s: UnixStream, k: Kind, sh: &Arc<Shared>) {
    let accepted = Instant::now();
    let Ok(p) = peer::peer(&s) else {
        return;
    };
    if !sh.opts.spec(k).policy.allows(&p) {
        // The accept path's journal write (see `note_conn`): thinned and
        // bounded, written before the next accept.
        note_conn(sh, k, &p, crate::conn::Event::NotAllowed);
        reply_now(
            &s,
            &err_line("peer_not_allowed", "this user may not use this socket"),
        );
        return;
    }
    let slot = match sh.pools.acquire(k, p.uid) {
        Ok(slot) => slot,
        Err(full) => {
            note_conn(sh, k, &p, crate::conn::Event::Busy(full));
            reply_now(&s, &executor_busy());
            return;
        }
    };
    let sh2 = sh.clone();
    // A thread that cannot be made drops the connection and its place.
    let _ = std::thread::Builder::new()
        .name("conn".into())
        .spawn(move || {
            let mut s = s;
            let shut = serve(&mut s, k, p, accepted, &sh2);
            // The place first, then the end of the stream (see above).
            drop(slot);
            if shut {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            drop(s);
        });
}

/// The detail of every refusal while the state is from a newer version.
const NEWER_DETAIL: &str = "the executor's state was written by a newer pezate; update pezate again, then restart the executor (sudo systemctl restart pezated-exec.service); see pezate status";

fn newer_refused() -> Vec<u8> {
    err_line(pezate_ipc::warning::STATE_FROM_NEWER_VERSION, NEWER_DETAIL)
}

fn parse_err(e: pezate_ipc::Error) -> Vec<u8> {
    err_line(
        e.code(),
        "the request was refused before reaching the executor",
    )
}

/// Parse a request and answer it, from the cache or through the core.
fn answer(k: Kind, line: &[u8], uid: u32, sh: &Shared) -> Vec<u8> {
    if sh.newer {
        return answer_newer(k, line, sh);
    }
    let req = match k {
        Kind::Plan => match pezate_ipc::parse_request::<PlanRequest>(line) {
            Ok(PlanRequest::Status { plan_id }) => {
                let c = lock(&sh.cache);
                return match c.plans.iter().find(|p| p.plan_id == plan_id) {
                    Some(p) => ok_line(p.state),
                    None => err_line("unknown_plan", "no such procedure"),
                };
            }
            Ok(r) => Req::Plan(r),
            Err(e) => return parse_err(e),
        },
        Kind::Audit => match pezate_ipc::parse_request::<AuditRequest>(line) {
            Ok(AuditRequest::Pending {}) => return ok_line(lock(&sh.cache).audit_pending.clone()),
            Ok(r) => Req::Audit(r),
            Err(e) => return parse_err(e),
        },
        Kind::Admin => match pezate_ipc::parse_request::<AdminRequest>(line) {
            Ok(AdminRequest::Status {}) => return ok_line(lock(&sh.cache).status.clone()),
            Ok(AdminRequest::List { state }) => {
                let c = lock(&sh.cache);
                let v: Vec<_> = c
                    .plans
                    .iter()
                    .filter(|p| state.is_none_or(|s| p.state == s))
                    .cloned()
                    .collect();
                return ok_line(v);
            }
            Ok(r) => Req::Admin(r),
            Err(e) => return parse_err(e),
        },
    };
    through_core(req, uid, sh)
}

/// While the state is from a newer version: `status` from the cache,
/// every other well-formed request refused, nothing sent to the core and
/// nothing logged.
fn answer_newer(k: Kind, line: &[u8], sh: &Shared) -> Vec<u8> {
    let parsed = match k {
        Kind::Plan => pezate_ipc::parse_request::<PlanRequest>(line).map(|r| plan_op(&r)),
        Kind::Audit => pezate_ipc::parse_request::<AuditRequest>(line).map(|r| audit_op(&r)),
        Kind::Admin => match pezate_ipc::parse_request::<AdminRequest>(line) {
            Ok(AdminRequest::Status {}) => return ok_line(lock(&sh.cache).status.clone()),
            Ok(r) => Ok(admin_op(&r)),
            Err(e) => Err(e),
        },
    };
    match parsed {
        Ok(op) => {
            note_refused(sh, op);
            newer_refused()
        }
        Err(e) => parse_err(e),
    }
}

/// Record a refusal while waiting on a state from a newer version: the
/// audit log cannot be written, so one fixed line goes to stderr (the
/// journal under systemd), rate limited per op ([`crate::refusal_note`]).
fn note_refused(sh: &Shared, op: &str) {
    if let Some(l) = sh.refusals.refused(op) {
        let prefix = if sh.opts.journal { "<4>" } else { "" };
        let _ = writeln!(std::io::stderr(), "{prefix}{l}");
    }
}

/// The op name of a request, from the fixed list
/// ([`crate::refusal_note::KNOWN_OPS`]), never from the request's text.
pub(crate) fn plan_op(r: &PlanRequest) -> &'static str {
    match r {
        PlanRequest::Submit { .. } => "submit",
        PlanRequest::Status { .. } => "status",
    }
}

pub(crate) fn audit_op(r: &AuditRequest) -> &'static str {
    match r {
        AuditRequest::Pending {} => "pending",
        AuditRequest::Fetch { .. } => "fetch",
        AuditRequest::Result { .. } => "result",
    }
}

pub(crate) fn admin_op(r: &AdminRequest) -> &'static str {
    match r {
        AdminRequest::List { .. } => "list",
        AdminRequest::Show { .. } => "show",
        AdminRequest::ShowSecond { .. } => "show_second",
        AdminRequest::Approve { .. } => "approve",
        AdminRequest::Reject { .. } => "reject",
        AdminRequest::ApproveDangerous { .. } => "approve_dangerous",
        AdminRequest::ShowRollback { .. } => "show_rollback",
        AdminRequest::Rollback { .. } => "rollback",
        AdminRequest::ShowKeep { .. } => "show_keep",
        AdminRequest::Keep { .. } => "keep",
        AdminRequest::HandOff { .. } => "hand_off",
        AdminRequest::Check {} => "check",
        AdminRequest::Pause {} => "pause",
        AdminRequest::Resume {} => "resume",
        AdminRequest::Status {} => "status",
    }
}

fn through_core(req: Req, uid: u32, sh: &Shared) -> Vec<u8> {
    let p = match enqueue(&sh.jobs, req, uid) {
        Ok(p) => p,
        Err(out) => return out,
    };
    match p.reply.recv_timeout(sh.opts.core_wait) {
        Ok(out) => return out,
        Err(RecvTimeoutError::Disconnected) => return core_stopping(),
        Err(RecvTimeoutError::Timeout) => {}
    }
    // Withdraw the request unless the core has already taken it.
    if p.withdraw() {
        return core_busy();
    }
    p.reply.recv().unwrap_or_else(|_| core_stopping())
}

type Exec<H> = Executor<DaemonHost<H>>;

/// Log a refused state-changing request, then answer it. `plan_id` is
/// the plan the request names, if any: the line then carries that plan's
/// hash as the executor holds it. The line is thinned like those of
/// `check` ([`crate::thin::Notes`]): at most one per uid, op, code and
/// plan hash ([`crate::dhost::RefusalKey`]) in
/// [`crate::dhost::REFUSAL_WINDOW`], the next one adding `suppressed`,
/// how many were not written, and `suppressed_untracked` for those of its
/// code that had no counter; any line written also carries those held for
/// the other codes, `suppressed_untracked_by_code` (code: count). The plan hash in the key lets the refusals
/// about many plans fill the table ([`crate::dhost::MAX_REFUSAL_NOTES`]);
/// once it is full, the refusals with no counter share one window, so at
/// most one of them is written per window, and the audit log gets at
/// most `MAX_REFUSAL_NOTES + 1` of these lines in each window, however
/// many plans or uids there are ([`crate::thin`]).
fn refused<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    plan_id: Option<&str>,
    r: Refused,
) -> Vec<u8> {
    let mut data = Ctx::by(op, uid).fields();
    let plan_hash = plan_id.and_then(|id| plan_hash_field(x, id));
    let named = take_not_offered(x, plan_id, r);
    if let Some(n) = &named {
        data.extend(not_offered_fields(n));
    }
    match log_refused(x, op, uid, r.code, plan_hash.as_deref(), data) {
        Ok(()) => match &named {
            Some(n) => not_offered_line(n),
            None => plan_refused_line(x, plan_id, r),
        },
        Err(c) => err_line(c, "the audit log could not be written"),
    }
}

/// The package steps a refusal `r` about `plan_id` with
/// [`pezate_ipc::TARGET_NOT_AVAILABLE`] is about, as the executor found
/// them at that refusal ([`pezate_exec::Executor::take_not_offered`]):
/// taken once. `None` for every other refusal, and when the host could
/// not tell which.
fn take_not_offered<H: Inner>(
    x: &mut Exec<H>,
    plan_id: Option<&str>,
    r: Refused,
) -> Option<pezate_ipc::NotOffered> {
    let named = plan_id.and_then(|id| x.take_not_offered(id))?;
    (r.code == pezate_ipc::TARGET_NOT_AVAILABLE && !named.packages.is_empty()).then_some(named)
}

/// The audit fields of a refusal that names package steps: `not_offered`
/// (`step`, `name`, `version`; at most [`pezate_ipc::MAX_NOT_OFFERED`])
/// and `not_offered_total`. Every name and version is the stored
/// procedure's own and of [`pezate_ipc::is_package_token`]; one that is
/// not is left out here too.
fn not_offered_fields(n: &pezate_ipc::NotOffered) -> serde_json::Map<String, serde_json::Value> {
    let list: Vec<serde_json::Value> = n
        .packages
        .iter()
        .filter(|p| {
            pezate_ipc::is_package_token(&p.name) && pezate_ipc::is_package_token(&p.version)
        })
        .take(pezate_ipc::MAX_NOT_OFFERED)
        .map(|p| json!({"step": p.step, "name": p.name, "version": p.version}))
        .collect();
    let total = u64::try_from(n.packages.len())
        .unwrap_or(u64::MAX)
        .saturating_add(u64::from(n.more));
    let mut data = serde_json::Map::new();
    data.insert("not_offered".into(), json!(list));
    data.insert("not_offered_total".into(), json!(total));
    data
}

/// The answer to a refusal with [`pezate_ipc::TARGET_NOT_AVAILABLE`]
/// that names its package steps: the fixed detail, and the steps as a
/// field of their own ([`pezate_ipc::ErrorBody::not_offered`]).
fn not_offered_line(n: &pezate_ipc::NotOffered) -> Vec<u8> {
    pezate_ipc::encode_err_not_offered(pezate_ipc::REFUSED_DETAIL, n)
        .unwrap_or_else(|_| err_line(pezate_ipc::TARGET_NOT_AVAILABLE, pezate_ipc::REFUSED_DETAIL))
}

/// The answer to a refused `show` or `show_second` (`op`). A refusal
/// with [`pezate_ipc::TARGET_NOT_AVAILABLE`] is logged like a refused
/// state-changing request ([`refused`]: `request_refused`, thinned the
/// same way), with the package steps it is about, and the answer names
/// them. Every other refusal of these two read requests is answered as
/// before and not logged.
fn show_refused<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    plan_id: &str,
    r: Refused,
) -> Vec<u8> {
    if r.code == pezate_ipc::TARGET_NOT_AVAILABLE {
        return refused(x, op, uid, Some(plan_id), r);
    }
    plan_refused_line(x, Some(plan_id), r)
}

/// Write a `request_refused` line with `code` (and `plan_hash`, the
/// executor's own, when given) over `data` when one is due for (uid, op,
/// code, plan hash); count it otherwise.
fn log_refused<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    code: &'static str,
    plan_hash: Option<&str>,
    data: serde_json::Map<String, serde_json::Value>,
) -> Result<(), &'static str> {
    log_refused_as(
        x,
        crate::event_kind::REQUEST_REFUSED,
        op,
        uid,
        code,
        plan_hash,
        data,
    )
}

/// [`log_refused`] for a refusal written as event `kind`: the same
/// counters ([`crate::dhost::DaemonHost::refusal_notes`]), keys, window
/// and fields. `rollback_refused` and `keep_refused` of `show_rollback`
/// and `show_keep` are written this way, so that they are thinned like
/// every other refused request.
fn log_refused_as<H: Inner>(
    x: &mut Exec<H>,
    kind: &'static str,
    op: &'static str,
    uid: u32,
    code: &'static str,
    plan_hash: Option<&str>,
    mut data: serde_json::Map<String, serde_json::Value>,
) -> Result<(), &'static str> {
    let plan = plan_hash.and_then(crate::dhost::plan_key);
    data.insert("code".into(), json!(code));
    if let (Some(h), Some(_)) = (plan_hash, plan) {
        data.insert("plan_hash".into(), json!(h));
    }
    log_thinned(x, Table::Refusals, kind, (uid, op, code, plan), data)
}

/// Which table of counters a thinned line is counted in.
#[derive(Clone, Copy)]
enum Table {
    /// The refused requests ([`crate::dhost::DaemonHost::refusal_notes`]).
    Refusals,
    /// The records handed out by `show_rollback` and `show_keep`
    /// ([`crate::dhost::DaemonHost::issued_notes`]).
    Issued,
}

fn notes<H: Inner>(
    x: &mut Exec<H>,
    t: Table,
) -> &mut crate::thin::Notes<crate::dhost::RefusalKey, &'static str> {
    match t {
        Table::Refusals => &mut x.host.refusal_notes,
        Table::Issued => &mut x.host.issued_notes,
    }
}

/// Write event `kind` with `data` when a line is due for `key` in table
/// `t` ([`crate::thin::Notes`]), adding `suppressed`,
/// `suppressed_untracked` and `suppressed_untracked_by_code` as the
/// counts say; count it otherwise. `Ok` also when it was only counted.
fn log_thinned<H: Inner>(
    x: &mut Exec<H>,
    t: Table,
    kind: &'static str,
    key: crate::dhost::RefusalKey,
    mut data: serde_json::Map<String, serde_json::Value>,
) -> Result<(), &'static str> {
    let now = Instant::now();
    let Some(due) = notes(x, t).due(key, now) else {
        return Ok(());
    };
    if due.suppressed > 0 {
        data.insert("suppressed".into(), json!(due.suppressed));
    }
    if due.untracked > 0 {
        data.insert("suppressed_untracked".into(), json!(due.untracked));
    }
    let carried = notes(x, t).carried(&key);
    if !carried.is_empty() {
        data.insert(
            "suppressed_untracked_by_code".into(),
            crate::check_now::by_code(&carried),
        );
    }
    match x.host.log(kind, serde_json::Value::Object(data)) {
        Ok(()) => {
            notes(x, t).written(key, now);
            Ok(())
        }
        Err(c) => {
            notes(x, t).lost(key, now);
            Err(c)
        }
    }
}

/// The key of a thinned `rollback_issued` or `keep_issued` line: uid,
/// op, event and the record's `approval_id` (through its SHA-256), so
/// that the same record handed out again is thinned while each new
/// record is written at least once (unless the table is full).
fn issued_key(
    uid: u32,
    op: &'static str,
    kind: &'static str,
    approval_id: &str,
) -> crate::dhost::RefusalKey {
    let id = pezate_plan_model::hash_bytes(approval_id.as_bytes());
    (uid, op, kind, crate::dhost::plan_key(&id))
}

/// The plan's hash as an event field, when the plan is known: events name
/// a plan by its hash, never by the planner's plan id.
fn plan_hash_field<H: Inner>(x: &Exec<H>, plan_id: &str) -> Option<String> {
    x.host
        .view()
        .plans
        .iter()
        .find(|p| p.proc.plan_id == plan_id)
        .map(|p| p.plan_hash.clone())
        .filter(|h| pezate_plan_model::is_sha256(h))
}

/// Log a refused `show_rollback` or `rollback`, then answer it. A refused
/// cancel is answered with the fixed advice to use snapper as root.
/// A refused `show_rollback` is thinned like the other refused requests
/// ([`log_refused_as`]); a refused signed `rollback` is always written.
fn rollback_refused<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    plan_id: &str,
    cancel: bool,
    r: Refused,
) -> Vec<u8> {
    let mut data = Ctx::by(op, uid).fields();
    if cancel {
        data.insert("cancel".into(), json!(true));
    }
    let cancel_refused = r.code == pezate_exec::ROLLBACK_CANCEL_NOT_SUPPORTED;
    match log_op_refused(
        x,
        crate::event_kind::ROLLBACK_REFUSED,
        op,
        uid,
        plan_id,
        r.code,
        data,
    ) {
        Ok(()) if cancel_refused => err_line(r.code, pezate_exec::ROLLBACK_CANCEL_ADVICE),
        Ok(()) => plan_refused_line(x, Some(plan_id), r),
        Err(c) => err_line(c, "the audit log could not be written"),
    }
}

/// Log a refused `show_keep` or `keep`, then answer it. A refused
/// `show_keep` is thinned like the other refused requests
/// ([`log_refused_as`]); a refused signed `keep` is always written.
fn keep_refused<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    plan_id: &str,
    r: Refused,
) -> Vec<u8> {
    let data = Ctx::by(op, uid).fields();
    match log_op_refused(
        x,
        crate::event_kind::KEEP_REFUSED,
        op,
        uid,
        plan_id,
        r.code,
        data,
    ) {
        Ok(()) => plan_refused_line(x, Some(plan_id), r),
        Err(c) => err_line(c, "the audit log could not be written"),
    }
}

/// Write a `rollback_refused` or `keep_refused` line (`kind`) with `code`
/// and the plan's hash, when known, over `data`: thinned for
/// `show_rollback` and `show_keep`, always written for the signed
/// requests.
fn log_op_refused<H: Inner>(
    x: &mut Exec<H>,
    kind: &'static str,
    op: &'static str,
    uid: u32,
    plan_id: &str,
    code: &'static str,
    mut data: serde_json::Map<String, serde_json::Value>,
) -> Result<(), &'static str> {
    let plan_hash = plan_hash_field(x, plan_id);
    if matches!(op, "show_rollback" | "show_keep") {
        return log_refused_as(x, kind, op, uid, code, plan_hash.as_deref(), data);
    }
    data.insert("code".into(), json!(code));
    if let Some(h) = plan_hash {
        data.insert("plan_hash".into(), json!(h));
    }
    x.host.log(kind, serde_json::Value::Object(data))
}

/// Log the keep record handed out, before the answer, thinned
/// ([`issued_key`]).
fn log_keep_issued<H: Inner>(
    x: &mut Exec<H>,
    uid: u32,
    shown: &pezate_exec::ShownKeep,
) -> Result<(), &'static str> {
    let rec =
        pezate_approval::keep::parse(shown.record.as_bytes()).map_err(|_| "record_invalid")?;
    let mut data = Ctx::by("show_keep", uid).fields();
    if pezate_plan_model::is_sha256(&rec.plan_hash) {
        data.insert("plan_hash".into(), json!(rec.plan_hash));
    }
    data.insert("approval_id".into(), json!(rec.approval_id));
    data.insert("state".into(), json!(rec.state));
    data.insert("reason".into(), json!(rec.reason));
    data.insert("person_reason".into(), json!(rec.person_reason));
    if pezate_auditlog::is_timestamp(&rec.not_after) {
        data.insert("not_after".into(), json!(rec.not_after));
    }
    let kind = crate::event_kind::KEEP_ISSUED;
    let key = issued_key(uid, "show_keep", kind, &rec.approval_id);
    log_thinned(x, Table::Issued, kind, key, data)
}

/// Log a `resume` refused because the host holds
/// ([`pezate_exec::Executor::holds`]), then answer it with what remains:
/// the event names each procedure by its hash with its state, reason and
/// class; the answer's detail by its plan id, so that the person (or the
/// automation) that resumed sees why nothing will start. At most
/// [`pezate_ipc::MAX_REPORTED`] are listed, with the total.
fn resume_blocked<H: Inner>(x: &mut Exec<H>, uid: u32, r: Refused) -> Vec<u8> {
    let holds = x.holds();
    let shown = holds.iter().take(pezate_ipc::MAX_REPORTED);
    let mut data = Ctx::by("resume", uid).fields();
    let listed: Vec<serde_json::Value> = shown
        .clone()
        .map(|h| {
            json!({
                "plan_hash": Some(&h.plan_hash).filter(|v| pezate_plan_model::is_sha256(v)),
                "state": h.state_code(),
                "reason": h.reason.as_deref().filter(|c| crate::view::is_code(c)),
                "class": h.class.map(pezate_exec::AttentionClass::letter),
            })
        })
        .collect();
    data.insert("holds".into(), serde_json::Value::Array(listed));
    data.insert("holds_total".into(), json!(holds.len()));
    let parts: Vec<String> = shown
        .map(|h| {
            let id = Some(h.plan_id.as_str())
                .filter(|i| pezate_plan_model::is_plan_id(i))
                .unwrap_or("(unnamed)");
            let reason = h
                .reason
                .as_deref()
                .filter(|c| crate::view::is_code(c))
                .unwrap_or("-");
            match h.class {
                Some(c) => format!("{id} {} {reason} (class {})", h.state_code(), c.letter()),
                None => format!("{id} {} {reason}", h.state_code()),
            }
        })
        .collect();
    let more = holds.len().saturating_sub(parts.len());
    let mut detail = format!(
        "not resumed: nothing can start while these remain: {}",
        parts.join("; ")
    );
    if more > 0 {
        detail.push_str(&format!("; and {more} more"));
    }
    match log_refused(x, "resume", uid, r.code, None, data) {
        Ok(()) => err_line(r.code, &detail),
        Err(c) => err_line(c, "the audit log could not be written"),
    }
}

/// Log the approval record handed out by `show` (stage 1) or
/// `show_second` (stage 2), before the answer: `approval_id`, `stage`,
/// `plan_hash` and, for stage 1, `not_after`. Never the record itself.
fn log_approval_issued<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    plan_hash: &str,
    record: &str,
) -> Result<(), &'static str> {
    let mut data = Ctx::by(op, uid).fields();
    if pezate_plan_model::is_sha256(plan_hash) {
        data.insert("plan_hash".into(), json!(plan_hash));
    }
    if op == "show" {
        let rec = pezate_approval::record::parse_stage1(record.as_bytes())
            .map_err(|_| "record_invalid")?;
        data.insert("approval_id".into(), json!(rec.approval_id));
        data.insert("stage".into(), json!(1));
        if pezate_auditlog::is_timestamp(&rec.not_after) {
            data.insert("not_after".into(), json!(rec.not_after));
        }
    } else {
        let rec = pezate_approval::record::parse_stage2(record.as_bytes())
            .map_err(|_| "record_invalid")?;
        data.insert("approval_id".into(), json!(rec.approval_id));
        data.insert("stage".into(), json!(2));
    }
    x.host.log(
        crate::event_kind::APPROVAL_ISSUED,
        serde_json::Value::Object(data),
    )
}

/// Log the rollback record handed out, before the answer, thinned
/// ([`issued_key`]).
fn log_rollback_issued<H: Inner>(
    x: &mut Exec<H>,
    uid: u32,
    shown: &pezate_exec::ShownRollback,
) -> Result<(), &'static str> {
    let rec =
        pezate_approval::rollback::parse(shown.record.as_bytes()).map_err(|_| "record_invalid")?;
    let mut data = Ctx::by("show_rollback", uid).fields();
    if pezate_plan_model::is_sha256(&rec.plan_hash) {
        data.insert("plan_hash".into(), json!(rec.plan_hash));
    }
    data.insert("approval_id".into(), json!(rec.approval_id));
    data.insert("state".into(), json!(rec.state));
    if let serde_json::Value::Object(f) = crate::view::snapshot_field(&rec.snapshot) {
        data.extend(f);
    }
    if pezate_auditlog::is_timestamp(&rec.not_after) {
        data.insert("not_after".into(), json!(rec.not_after));
    }
    let kind = crate::event_kind::ROLLBACK_ISSUED;
    let key = issued_key(uid, "show_rollback", kind, &rec.approval_id);
    log_thinned(x, Table::Issued, kind, key, data)
}

/// Answer `r`; a refusal is logged ([`refused`]), naming `plan_id`'s
/// plan when given.
fn done<H: Inner, T: Serialize>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    plan_id: Option<&str>,
    r: Result<T, Refused>,
) -> Vec<u8> {
    match r {
        Ok(v) => ok_line(v),
        Err(e) => refused(x, op, uid, plan_id, e),
    }
}

/// Handle one request in the core thread.
fn handle<H: Inner>(x: &mut Exec<H>, req: Req, uid: u32) -> Vec<u8> {
    match req {
        Req::Stop => ok_line(Empty {}),
        Req::StartNotice => {
            x.host.start_notice();
            ok_line(Empty {})
        }
        Req::Plan(PlanRequest::Submit {
            plan,
            planner_audit_head,
            scripts,
            config_sha256,
            planner_audit_genesis,
        }) => {
            let plan_hash = pezate_plan_model::hash_bytes(plan.as_bytes());
            let mut ctx = Ctx::by("submit", uid);
            ctx.extra.push(("planner_audit_head", planner_audit_head));
            if let Some(g) = &planner_audit_genesis {
                ctx.extra.push(("planner_audit_genesis", g.clone()));
            }
            x.host.set_ctx(ctx);
            // Whatever becomes of the procedure: a new chain of the
            // planner's is recorded (and logged) first. It refuses
            // nothing.
            if let Some(g) = &planner_audit_genesis {
                if x.note_planner_genesis(g, &plan_hash).is_err() {
                    let code = x.host.fatal.unwrap_or("state_write_failed");
                    return err_line(code, "the audit log could not be written");
                }
            }
            match x.submit_from(plan.as_bytes(), &scripts, config_sha256.as_deref()) {
                Ok(staged) => ok_line(staged),
                Err(r) => {
                    let mut data = Ctx::by("submit", uid).fields();
                    data.insert("code".into(), json!(r.code));
                    data.insert("plan_hash".into(), json!(plan_hash));
                    // Gate 1's detail, class and package, which
                    // the code alone does not say.
                    let mut root_not_top_level = false;
                    if let Some(b) = x.take_boot_refusal().filter(|b| b.code == r.code) {
                        root_not_top_level = b.detail == Some(pezate_ipc::NEXT_UPDATE_PINS);
                        for (k, v) in [("detail", b.detail), ("class", b.class)] {
                            if let Some(v) = v {
                                data.insert(k.into(), json!(v));
                            }
                        }
                        if let Some(p) = b.package.filter(|p| pezate_ipc::is_package_token(p)) {
                            data.insert("package".into(), json!(p));
                        }
                    }
                    // The unit whose stop was refused.
                    if let Some(u) = x
                        .take_protected_stop()
                        .filter(|_| r.code == pezate_exec::STOP_OF_PROTECTED_UNIT)
                    {
                        data.insert("unit".into(), json!(u));
                    }
                    // What the host declares, as a fixed code (never the
                    // raw value), and the level it is treated as.
                    if r.code == pezate_exec::PROTECTION_LEVEL_NOT_PREVIEW {
                        let d = x.protection_level();
                        data.insert("protection_level".into(), json!(d.code()));
                        data.insert(
                            "effective_protection_level".into(),
                            json!(d.effective().as_str()),
                        );
                        data.insert("protection_level_declared".into(), json!(d.declared()));
                    }
                    // Both hashes, so the log shows which configurations
                    // differed.
                    if r.code == pezate_exec::CONFIG_STALE {
                        data.insert("config_sha256".into(), json!(config_sha256));
                        data.insert(
                            "executor_config_sha256".into(),
                            json!(x.host.config_sha256()),
                        );
                    }
                    match x.host.log(
                        crate::event_kind::PLAN_REFUSED,
                        serde_json::Value::Object(data),
                    ) {
                        Ok(()) => submit_refused_line(r, root_not_top_level),
                        Err(c) => err_line(c, "the audit log could not be written"),
                    }
                }
            }
        }
        // Answered from the cache before reaching here.
        Req::Plan(PlanRequest::Status { .. }) => err_line("internal", "internal"),
        Req::Audit(AuditRequest::Fetch { plan_id }) => {
            x.host.set_ctx(Ctx::by("audit_fetch", uid));
            match x.audit_fetch(&plan_id) {
                Ok(f) => ok_line(f),
                Err(r) => plan_refused_line(x, Some(&plan_id), r),
            }
        }
        Req::Audit(r @ AuditRequest::Result { .. }) => {
            x.host.set_ctx(Ctx::by("audit_result", uid));
            let (r, plan_id) = match r.into_result() {
                Some((plan_id, plan_hash, result)) => {
                    let r = x.audit_result(&plan_id, &plan_hash, &result);
                    if r.is_ok() {
                        // The one automatic decision, right when the
                        // procedure can be approved. Its failure to save
                        // makes the host fatal; the auditor's answer
                        // stands.
                        x.host.set_ctx(Ctx::new("auto_approval"));
                        let _ = x.auto_decide(&plan_id);
                        x.host.set_ctx(Ctx::by("audit_result", uid));
                    }
                    (r.map(|()| Empty {}), Some(plan_id))
                }
                None => (Err(Refused { code: "internal" }), None),
            };
            done(x, "audit_result", uid, plan_id.as_deref(), r)
        }
        // Answered from the cache before reaching here.
        Req::Audit(AuditRequest::Pending {}) => err_line("internal", "internal"),
        Req::Admin(a) => admin(x, a, uid),
    }
}

/// The requests that change the machine or start a procedure: refused
/// with [`crate::log_space::LOG_SPACE_LOW`] while the audit log's file
/// system is low on space. The op and the plan the request names, if any;
/// `None` for every other request, which still answers.
fn starts_work(a: &AdminRequest) -> Option<(&'static str, Option<&str>)> {
    match a {
        AdminRequest::Approve { plan_id, .. } => Some(("approve", Some(plan_id))),
        AdminRequest::ApproveDangerous { plan_id, .. } => {
            Some(("approve_dangerous", Some(plan_id)))
        }
        AdminRequest::Resume {} => Some(("resume", None)),
        AdminRequest::Check {} => Some(("check", None)),
        AdminRequest::List { .. }
        | AdminRequest::Show { .. }
        | AdminRequest::ShowSecond { .. }
        | AdminRequest::Reject { .. }
        | AdminRequest::ShowRollback { .. }
        | AdminRequest::Rollback { .. }
        | AdminRequest::ShowKeep { .. }
        | AdminRequest::Keep { .. }
        | AdminRequest::HandOff { .. }
        | AdminRequest::Pause {}
        | AdminRequest::Status {} => None,
    }
}

/// While the audit log's file system is low on space
/// ([`crate::log_space`]): log the refusal of `op` with `log_space_low`
/// (`request_refused`, thinned like the other refused requests; with the
/// plan's hash for `plan_id`) and answer it with the fixed detail.
/// Nothing starts and the host is not made fatal. `None` while there is
/// room.
fn refuse_if_log_space_low<H: Inner>(
    x: &mut Exec<H>,
    op: &'static str,
    uid: u32,
    plan_id: Option<&str>,
) -> Option<Vec<u8>> {
    use crate::log_space::{LOG_SPACE_LOW, LOG_SPACE_LOW_DETAIL};
    if !x.host.log_space_low() {
        return None;
    }
    x.host.set_ctx(Ctx::by(op, uid));
    let data = Ctx::by(op, uid).fields();
    let plan_hash = plan_id.and_then(|id| plan_hash_field(x, id));
    Some(
        match log_refused(x, op, uid, LOG_SPACE_LOW, plan_hash.as_deref(), data) {
            Ok(()) => err_line(LOG_SPACE_LOW, LOG_SPACE_LOW_DETAIL),
            Err(c) => err_line(c, "the audit log could not be written"),
        },
    )
}

fn admin<H: Inner>(x: &mut Exec<H>, a: AdminRequest, uid: u32) -> Vec<u8> {
    if let Some((op, plan_id)) = starts_work(&a) {
        if let Some(out) = refuse_if_log_space_low(x, op, uid, plan_id) {
            return out;
        }
    }
    match a {
        AdminRequest::Show { plan_id } => {
            x.host.set_ctx(Ctx::by("show", uid));
            match x.show(&plan_id) {
                Ok(s) => match log_approval_issued(x, "show", uid, &s.plan_hash, &s.record) {
                    Ok(()) => ok_line(s),
                    Err(c) => err_line(c, "the audit log could not be written"),
                },
                Err(r) => show_refused(x, "show", uid, &plan_id, r),
            }
        }
        AdminRequest::HandOff { plan_id } => {
            x.host.set_ctx(Ctx::by("hand_off", uid));
            match x.hand_off(&plan_id) {
                // The answer is encoded first, so that the audit line can
                // hold the hash of the exact bytes handed over.
                Ok(h) => match pezate_ipc::encode_ok(&h) {
                    Ok(line) => match log_hand_off_fetched(x, uid, &h, &line) {
                        Ok(()) => line,
                        Err(c) => err_line(c, "the audit log could not be written"),
                    },
                    Err(e) => err_line(e.code(), "the answer could not be encoded"),
                },
                Err(r) => refused(x, "hand_off", uid, Some(&plan_id), r),
            }
        }
        AdminRequest::ShowSecond { plan_id } => {
            x.host.set_ctx(Ctx::by("show_second", uid));
            match x.show_second(&plan_id) {
                Ok(s) => {
                    match log_approval_issued(x, "show_second", uid, &s.plan_hash, &s.stage2) {
                        Ok(()) => ok_line(s),
                        Err(c) => err_line(c, "the audit log could not be written"),
                    }
                }
                Err(r) => show_refused(x, "show_second", uid, &plan_id, r),
            }
        }
        AdminRequest::Approve {
            plan_id,
            plan_hash,
            txn_hash,
            signature,
        } => {
            x.host.set_ctx(Ctx::by("approve", uid));
            let r = x.approve(
                &plan_id,
                &plan_hash,
                txn_hash.as_deref(),
                signature.as_bytes(),
            );
            done(x, "approve", uid, Some(&plan_id), r)
        }
        AdminRequest::ApproveDangerous {
            plan_id,
            plan_hash,
            signature,
        } => {
            x.host.set_ctx(Ctx::by("approve_dangerous", uid));
            let r = x.approve_dangerous(&plan_id, &plan_hash, signature.as_bytes());
            done(x, "approve_dangerous", uid, Some(&plan_id), r)
        }
        AdminRequest::Reject { plan_id, reason } => {
            // The reason is a person's text: only its hash is logged.
            let mut ctx = Ctx::by("reject", uid);
            ctx.extra.push((
                "reason_hash",
                pezate_plan_model::hash_bytes(reason.as_bytes()),
            ));
            x.host.set_ctx(ctx);
            let r = x.reject_by(&plan_id, Some(uid)).map(|()| Empty {});
            done(x, "reject", uid, Some(&plan_id), r)
        }
        AdminRequest::ShowRollback { plan_id } => {
            x.host.set_ctx(Ctx::by("show_rollback", uid));
            match x.show_rollback(&plan_id) {
                Ok(shown) => match log_rollback_issued(x, uid, &shown) {
                    Ok(()) => ok_line(shown),
                    Err(c) => err_line(c, "the audit log could not be written"),
                },
                Err(r) => rollback_refused(x, "show_rollback", uid, &plan_id, false, r),
            }
        }
        AdminRequest::Rollback {
            plan_id,
            cancel,
            signature,
        } => {
            // A person's signed rollback: the record the last
            // `show_rollback` issued, checked by the executor (state,
            // snapshot, one plan at a time, the daily limit, the
            // signature, its validity and single use), whatever
            // `[rollback] mode` says.
            x.host.set_ctx(Ctx::by("rollback", uid));
            match x.rollback_manual(&plan_id, cancel, signature.as_bytes()) {
                Ok(v) => ok_line(v),
                Err(r) => rollback_refused(x, "rollback", uid, &plan_id, cancel, r),
            }
        }
        AdminRequest::ShowKeep {
            plan_id,
            person_reason,
        } => {
            x.host.set_ctx(Ctx::by("show_keep", uid));
            match x.show_keep(&plan_id, &person_reason) {
                Ok(shown) => match log_keep_issued(x, uid, &shown) {
                    Ok(()) => ok_line(shown),
                    Err(c) => err_line(c, "the audit log could not be written"),
                },
                Err(r) => keep_refused(x, "show_keep", uid, &plan_id, r),
            }
        }
        AdminRequest::Keep { plan_id, signature } => {
            // A person's signed keep: the record the last `show_keep`
            // issued, checked by the executor (class B only, the record
            // rebuilt from the state now, the signature, its validity and
            // single use, a second signer when configured). Nothing on
            // the machine changes.
            x.host.set_ctx(Ctx::by("keep", uid));
            match x.keep_as_is(&plan_id, signature.as_bytes()) {
                Ok(v) => ok_line(v),
                Err(r) => keep_refused(x, "keep", uid, &plan_id, r),
            }
        }
        AdminRequest::Check {} => {
            // Start the fetcher and the scanner once now: the timers
            // read, the limit, who asked logged, then the starts, not
            // waited for (crate::check_now). Not refused while paused.
            x.host.set_ctx(Ctx::by("check", uid));
            let base = Ctx::by("check", uid).fields();
            let mut gate = std::mem::take(&mut x.host.check_gate);
            let got = crate::check_now::run(
                &mut gate,
                std::time::Instant::now(),
                &base,
                uid,
                &mut x.host,
            );
            x.host.check_gate = gate;
            match got {
                crate::check_now::Answer::Started(s) => ok_line(s),
                crate::check_now::Answer::Refused { code, detail } => err_line(code, &detail),
                crate::check_now::Answer::LogFailed(c) => {
                    err_line(c, "the audit log could not be written")
                }
            }
        }
        AdminRequest::Pause {} => {
            x.host.set_ctx(Ctx::by("pause", uid));
            let r = x.pause_by(Some(uid)).map(|()| Empty {});
            done(x, "pause", uid, None, r)
        }
        AdminRequest::Resume {} => {
            x.host.set_ctx(Ctx::by("resume", uid));
            match x.resume() {
                Ok(()) => ok_line(Empty {}),
                Err(r) if r.code == pezate_exec::HOST_BLOCKED => resume_blocked(x, uid, r),
                Err(r) => refused(x, "resume", uid, None, r),
            }
        }
        // Answered from the cache before reaching here.
        AdminRequest::List { .. } | AdminRequest::Status {} => err_line("internal", "internal"),
    }
}

/// Record a hand-off given out: only what the executor measured itself
/// (the procedure's hash, the sha256 of each stored script text and data
/// section, the sha256 of the exact answer line `answer` it hands over,
/// the uid of the peer). Never a text of the procedure, only hashes.
/// The files are built from that answer and written by the client, after
/// this event: where it writes them, and their bytes, never reach the
/// executor (`hand_off` carries only the plan id), so they are not
/// logged here.
fn log_hand_off_fetched<H: Inner>(
    x: &mut Exec<H>,
    uid: u32,
    h: &pezate_ipc::HandOffFetched,
    answer: &[u8],
) -> Result<(), &'static str> {
    let mut data = Ctx::by("hand_off", uid).fields();
    data.insert("plan_hash".into(), json!(h.plan_hash));
    data.insert(
        "answer_sha256".into(),
        json!(pezate_plan_model::hash_bytes(answer)),
    );
    let scripts: Vec<serde_json::Value> = h
        .scripts
        .iter()
        .map(|b| {
            json!({
                "step": b.step,
                "canon_sha256": pezate_plan_model::hash_bytes(b.canon.as_bytes()),
                "data_sha256": b
                    .data
                    .iter()
                    .map(|d| pezate_plan_model::hash_bytes(d.content.as_bytes()))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    data.insert("scripts".into(), json!(scripts));
    x.host.log(
        crate::event_kind::HAND_OFF_FETCHED,
        serde_json::Value::Object(data),
    )
}

/// Take a job's request unless its sender withdrew it.
fn take(job: &Job) -> Option<Req> {
    lock(&job.req).take()
}

/// How often the scheduled work of the core loop runs while requests keep
/// coming: it runs whenever the queue is empty, and also before the next
/// request when it last ran at least `every` ago. `every` is
/// [`Options::verify_poll`], the longest the idle loop sleeps between two
/// looks, so a busy queue does not put it off for longer than that plus
/// the request being answered.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pace {
    every: Duration,
    last: Option<Instant>,
}

impl Pace {
    /// Not run yet: due at once.
    pub(crate) fn new(every: Duration) -> Pace {
        Pace { every, last: None }
    }

    /// Whether the scheduled work is due before the next request at `now`.
    pub(crate) fn due(&self, now: Instant) -> bool {
        self.last
            .is_none_or(|l| now.saturating_duration_since(l) >= self.every)
    }

    /// The scheduled work ended at `now`.
    pub(crate) fn ran(&mut self, now: Instant) {
        self.last = Some(now);
    }
}

/// The scheduled work of the core loop, in its fixed order: the
/// `audit_overdue` look, the boot watch, the policy reread, the recheck of
/// the polkit rules when due, then the next run or second health check
/// ([`pezate_exec::Executor::run_next`]). `Ok(true)`: work was done that
/// asks for another look at once (a recheck, or a run).
///
/// With `may_start` false (the run before a request already taken), no
/// approved procedure starts: only a second health check already due runs,
/// with its rollback, so that the request (a pause, say) is handled before
/// a new procedure can start. Everything else runs as with `may_start`.
fn scheduled_work<H: Inner>(
    x: &mut Exec<H>,
    recheck_at: &mut Option<Instant>,
    rules_recheck: Duration,
    may_start: bool,
) -> Result<bool, StartError> {
    // A plan the auditor never answered for: tell a person
    // once (`audit_overdue`). It refuses nothing.
    x.host.set_ctx(Ctx::new("audit_watch"));
    if x.note_audit_overdue().is_err() {
        if let Some(f) = x.host.fatal {
            return Err(StartError::new(f));
        }
    }
    // A rollback waiting for the reboot: look at the boot
    // files again when due, and tell a person once if they
    // changed since the switch. It cancels nothing.
    // Only /boot is watched in practice: the unit hides the
    // module directories (ProtectKernelModules=yes). A look
    // that cannot be taken is told (boot_watch_unavailable).
    x.host.set_ctx(Ctx::new("boot_watch"));
    if x.watch_boot().is_err() {
        if let Some(f) = x.host.fatal {
            return Err(StartError::new(f));
        }
    }
    log_boot_watch(x, "boot_watch").map_err(StartError::new)?;
    // Automatic approval asked for: read the policy again from
    // time to time, so that `status` shows one installed or
    // ended since (logged only when the answer changed).
    if x.host.auto_reread_wait() == Some(0) {
        x.host.set_ctx(Ctx::new("auto_watch"));
        // The gate's roots looked at again with the policy,
        // as every decision looks at them.
        x.host.auto_gate_ready = x.auto_gate_ready();
        let begun = x.host.auto_try_begins();
        x.auto_refresh();
        x.host.auto_tried(begun);
        if let Some(f) = x.host.fatal {
            return Err(StartError::new(f));
        }
        after_core_work(x, "auto_watch").map_err(StartError::new)?;
    }
    // Blocked by the polkit rules check: look again from
    // time to time, so that fixing it needs no request.
    if x.rules_blocked().is_none() {
        *recheck_at = None;
    } else {
        let now = Instant::now();
        if *recheck_at.get_or_insert(now + rules_recheck) <= now {
            *recheck_at = None;
            x.host.set_ctx(Ctx::new("recheck"));
            let _ = x.recheck_rules();
            after_core_work(x, "recheck").map_err(StartError::new)?;
            return Ok(true);
        }
    }
    x.host.set_ctx(Ctx::new("run"));
    if x.host.log_space_look().is_err() {
        if let Some(f) = x.host.fatal {
            return Err(StartError::new(f));
        }
    }
    // While the audit log's file system is low on space, no
    // approved procedure starts (it stays approved, also one
    // the auditor's result approved automatically; its policy
    // is checked again when it starts); a second health check
    // already due still runs, with its rollback. Between requests
    // (`may_start` false) the same split holds whatever the space: a
    // procedure waiting for its second check runs nothing else until the
    // check is due (`run_next`), and with none waiting `run_next` would
    // start the next approved procedure, so it is not called.
    let hold = (!may_start || x.host.log_space_low()) && x.second_check_wait().is_none();
    let ran = !hold && x.run_next().is_some();
    after_core_work(x, "run").map_err(StartError::new)?;
    if ran {
        if let Some(f) = x.host.fatal {
            return Err(StartError::new(f));
        }
        return Ok(true);
    }
    Ok(false)
}

/// The core loop. Returns when asked to stop or on a fatal error.
fn core_loop<H: Inner>(
    x: &mut Exec<H>,
    rx: &Receiver<Job>,
    rules_recheck: Duration,
    verify_poll: Duration,
) -> Result<(), StartError> {
    // When the polkit rules check is next looked at again, while it
    // blocks. Kept apart from the other waits, so that a shorter one
    // (the policy reread, a second health check) cannot put it off.
    let mut recheck_at: Option<Instant> = None;
    // The scheduled work also runs between requests, at most once per
    // `verify_poll` (the requests keep their order).
    let mut pace = Pace::new(verify_poll);
    loop {
        let job = match rx.try_recv() {
            Ok(j) => {
                if pace.due(Instant::now()) {
                    // No new procedure starts here: the request taken
                    // (a pause, say) is handled first.
                    scheduled_work(x, &mut recheck_at, rules_recheck, false)?;
                    pace.ran(Instant::now());
                }
                Some(j)
            }
            Err(TryRecvError::Disconnected) => return Ok(()),
            Err(TryRecvError::Empty) => {
                if scheduled_work(x, &mut recheck_at, rules_recheck, true)? {
                    pace.ran(Instant::now());
                    continue;
                }
                pace.ran(Instant::now());
                // A procedure waits for its second health check, or for
                // the auditor's result: sleep until the check is due or
                // the wait for the auditor runs out at most (a request
                // wakes the loop sooner), then look again.
                let floor = Duration::from_millis(10).min(verify_poll);
                // A count limit reached: look again when the window
                // reopens (an approved procedure may start then, and the
                // warnings change).
                let verify = [
                    x.second_check_wait(),
                    x.audit_overdue_wait(),
                    x.limits_wait(),
                    x.boot_watch_wait(),
                    x.host.auto_reread_wait(),
                    x.host.log_space_wait(),
                ]
                .into_iter()
                .flatten()
                .min()
                .map(|s| Duration::from_secs(s).clamp(floor, verify_poll));
                // Never past the recheck of the polkit rules (the look
                // before a run may have just found them blocking).
                if x.rules_blocked().is_none() {
                    recheck_at = None;
                } else {
                    recheck_at.get_or_insert(Instant::now() + rules_recheck);
                }
                let recheck = recheck_at.map(|d| d.saturating_duration_since(Instant::now()));
                match verify.into_iter().chain(recheck).min() {
                    Some(wait) => match rx.recv_timeout(wait) {
                        Ok(j) => Some(j),
                        Err(RecvTimeoutError::Disconnected) => return Ok(()),
                        Err(RecvTimeoutError::Timeout) => continue,
                    },
                    None => match rx.recv() {
                        Ok(j) => Some(j),
                        Err(_) => return Ok(()),
                    },
                }
            }
        };
        let Some(job) = job else { continue };
        let Some(req) = take(&job) else {
            continue;
        };
        let stop = matches!(req, Req::Stop);
        // The free space of the audit log's file system, read again for
        // each request (at most once per `log_space_every`).
        x.host.set_ctx(Ctx::new("request"));
        let mut out = match x.host.log_space_look() {
            Ok(()) => handle(x, req, job.uid),
            // Fatal: answered just below.
            Err(c) => err_line(c, "the audit log could not be written"),
        };
        if let Err(c) = after_core_work(x, "request") {
            out = err_line(c, "the audit log could not be written");
        }
        if let Some(f) = x.host.fatal {
            let _ = job
                .reply
                .send(err_line(f, "the audit log or state could not be written"));
            return Err(StartError::new(f));
        }
        if stop {
            x.host.set_ctx(Ctx::new("stop"));
            let r = x
                .host
                .log(crate::event_kind::DAEMON_STOP, json!({ "op": "stop" }));
            let _ = job.reply.send(out);
            return r.map_err(StartError::new);
        }
        let _ = job.reply.send(out);
    }
}

/// The detail of the start error when the `restore_started` write, just
/// before the restore, failed: nothing was restored or rolled back. (A
/// write of the start before it fails without this detail.)
pub const RESTORE_NOT_STARTED: &str = "restore_not_started";

/// The start error when the root runner's host id file holds another
/// host id than the executor's state.
pub const RUNNER_HOST_ID_MISMATCH: &str = "runner_host_id_mismatch";
/// Its fixed sentence.
pub const RUNNER_HOST_ID_MISMATCH_HINT: &str = "the host id in /var/lib/pezate-runner/host_id is not the one in the executor's state, so the executor does not start: the disk may have been copied from another machine, or a file replaced. Find out why before changing either.";

/// The `status` warning for the result of reading the root runner's host
/// id file: none when it was not read or was usable;
/// [`pezate_ipc::warning::RUNNER_HOST_ID_MISSING`] only when it is absent
/// ([`pezate_exec_host::runner_host_id::MISSING`]: `ENOENT` on the file or
/// a directory on the way), which reconfiguring the package fixes; else
/// [`pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED`] (a link, not a
/// regular file, not readable, a parent that is not a directory, another
/// owner, writable by group or others, not of the form, or any other
/// failure), which it does not, since the package does not change a path
/// that is already there.
fn runner_host_id_warning(read: Option<&Result<String, &'static str>>) -> Option<&'static str> {
    match read {
        None | Some(Ok(_)) => None,
        Some(Err(c)) if *c == pezate_exec_host::runner_host_id::MISSING => {
            Some(pezate_ipc::warning::RUNNER_HOST_ID_MISSING)
        }
        Some(Err(_)) => Some(pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED),
    }
}

/// Everything up to a restored executor, in the fixed order.
fn open_executor<H: Inner, F>(
    o: &Options,
    cache: Arc<Mutex<Cache>>,
    factory: F,
) -> Result<Exec<H>, StartError>
where
    F: FnOnce(&Options, &pezate_config::Config) -> Result<H, StartError>,
{
    // 1. Configuration and the approvers' keys.
    let (cfg, config_sha256) = load_config(o)?;
    let (signers, keys_hash) = load_signers(o, &cfg)?;
    // 2. State file and audit log, checked against each other.
    let state = StateFile::new(&o.state_dir, STATE_NAME, o.state_owner)
        .map_err(|_| StartError::new("state_unreadable"))?;
    // The root runner's host id, read before the state so that a first
    // start takes it as its own. After the first start the state must
    // hold the same id: another one refuses the start as soon as the state
    // is parsed, before any migration, rotation finish or write
    // ([`Audit::open_adopting`]).
    let runner_host_id = o
        .runner_host_id_file
        .as_ref()
        .map(|p| pezate_exec_host::runner_host_id::read(p, o.runner_host_id_owner));
    let runner = match &runner_host_id {
        Some(Ok(id)) => Some(id.as_str()),
        _ => None,
    };
    let (mut audit, ahead) =
        Audit::open_adopting(state, &o.log_dir, o.log_owner, o.journal, runner)?;
    // Missing or unusable, the executor starts with a warning (the runner
    // refuses every script step).
    let runner_host_id_warning = runner_host_id_warning(runner_host_id.as_ref());
    // A new chain (first start): shown, never silent.
    let new_chain = audit.created.then(|| audit.saved.log.genesis.clone());
    if let Some(g) = &new_chain {
        if o.journal {
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr(),
                "{}",
                new_chain_line(&audit.saved.log.file, g)
            );
        }
    }
    // The lines taken in, named before anything else is appended.
    let behind = crate::audit::state_behind_log_data(ahead, audit.ahead_last_seq);
    // The machine-id's hash: recorded the first time it can be read,
    // compared after. Never a reason to refuse, and the host id stays.
    // The state is not written here: a commit now would bind the lines
    // taken in before `state_behind_log` names them, and a crash between
    // the two would leave them looking covered by the state at the next
    // start. It is written with that event, or after it (below).
    let (cloned, record_machine_id) = match (
        audit.saved.machine_id_sha256.clone(),
        crate::audit::machine_id_sha256(&o.machine_id_file),
    ) {
        (None, Some(now)) => {
            audit.saved.machine_id_sha256 = Some(now);
            (None, true)
        }
        (Some(recorded), Some(current)) if recorded != current => {
            (Some((recorded, current)), false)
        }
        _ => (None, false),
    };
    // The state's host id is the one that counts; publish it so that the
    // planner and the notifier use the same.
    crate::audit::publish_host_id(&o.host_id_file, &audit.saved.host_id)?;
    // 3. The machine (filesystem view, D-Bus clients).
    let inner = factory(o, &cfg)?;
    let mut exec_cfg = pezate_exec::Config {
        host_id: audit.saved.host_id.clone(),
        format: o.format,
        signers,
        second_signer: pezate_exec::SecondSigner::Same,
        max_pending: o.max_pending,
        file_allow: Vec::new(),
        unit_allow: Vec::new(),
        package_allow: Vec::new(),
        packages_all_security: false,
        healthcheck_allow: Vec::new(),
        // Set from `[rollback] mode` and `[healthcheck]` just below.
        rollback_mode: pezate_exec::RollbackMode::Auto,
        second_check_after: pezate_config::SECOND_CHECK_DEFAULT_SECS,
        defaults: pezate_exec::DefaultChecks::default(),
        // Set from `[snapshot] backend` just below.
        restore_backend: pezate_exec::RestoreBackend::Snapper,
        // Set from `[host] protection_level` just below.
        protection_level: pezate_exec::Declaration::NotDeclared,
        // Set from `[repositories] custom_packages` just below.
        custom_packages: pezate_exec::CustomPackages::Mark,
    };
    crate::exec_settings::exec_settings(&cfg).apply(&mut exec_cfg);
    let mut host = DaemonHost::new(inner, audit, cache);
    host.set_runner_host_id_warning(runner_host_id_warning);
    // What `status` reports of the configuration loaded above.
    let loaded_at = host.inner.now();
    host.set_config_loaded(config_sha256.clone(), loaded_at);
    host.set_protection_level(cfg.host.protection_level);
    // The restore method as the settings handed to the core have it.
    host.set_restore_backend(exec_cfg.restore_backend);
    // Automatic approval on a diff-backup host runs as manual: the
    // policy is not even read, and status says so.
    let auto_restore_partial = cfg.snapshot.auto_restore_partial(cfg.approval.mode);
    host.set_auto_restore_partial(auto_restore_partial);
    // A retain_days above the rollback helper's fixed window is read as
    // that window: the executor starts as usual, and status says so.
    host.set_retain_days_rounded(cfg.snapshot.problem().is_some());
    // The diff backup chosen where a snapshot method is available: kept
    // (only the configuration chooses), and said in status.
    if cfg.snapshot.backend == pezate_config::SnapshotBackend::DiffBackup {
        // The file system alone, whatever the store's state.
        let over = pezate_exec_host::diff::snapshot_available(std::path::Path::new("/"));
        host.set_diff_over_snapshot(over);
    }
    host.set_auto_approval(crate::auto_policy::Settings {
        asked: cfg.approval.mode == pezate_config::Mode::AutoLowRisk && !auto_restore_partial,
        base: o.config_dir.to_string_lossy().into_owned(),
        owner: o.config_owner,
        pl0: cfg.host.protection_level
            == pezate_exec::Declaration::Declared(pezate_exec::ProtectionLevel::Pl0),
        snapper: cfg.snapshot.backend == pezate_config::SnapshotBackend::Snapper,
    });
    host.set_audit_notice(o.audit_notice.clone());
    if let Some(read) = o.log_space {
        host.set_log_space(crate::log_space::Watch::new(
            o.log_dir.clone(),
            read,
            o.log_space_every,
        ));
    }
    // Before the restore, which may change states too.
    host.set_notify(crate::notify::Settings {
        journal: o.journal && cfg.notify.journal,
        spool: cfg.notify.spool.then(|| o.notify_dir.clone()),
        spool_owner: o.runtime_owner,
        include_packages: cfg
            .notify
            .include
            .contains(&pezate_config::NotifyInclude::Packages),
        include_cves: cfg
            .notify
            .include
            .contains(&pezate_config::NotifyInclude::Cves),
    });
    let fatal = |c: &'static str| StartError::new(c);
    if ahead > 0 {
        // A crash after an append and before the state write. Logged (and
        // committed) before any other state write of this start.
        host.log(crate::event_kind::STATE_BEHIND_LOG, behind)
            .map_err(fatal)?;
    }
    if record_machine_id {
        host.audit
            .commit()
            .map_err(|_| StartError::new("state_write_failed"))?;
    }
    if let Some((recorded, current)) = &cloned {
        host.log(
            crate::event_kind::HOST_ID_CLONED,
            json!({ "op": "start", "recorded": recorded, "current": current }),
        )
        .map_err(fatal)?;
    }
    // 4. Restore: the executor rolls back what was running.
    host.set_ctx(Ctx::new("restore"));
    let saved = host.audit.saved.exec.clone();
    let upgraded = host.audit.upgraded.take();
    let renamed = std::mem::take(&mut host.audit.renamed);
    let mut x = match saved {
        Some(s) => {
            host.load_view(s.as_bytes())
                .map_err(|_| StartError::new("state_invalid"))?;
            // The audit log and the state must take a write before the
            // restore may change anything (a rollback is never started
            // without a record): otherwise the start fails and nothing
            // changes, at every restart, until they can be written.
            let plans = host.view().plans.len();
            host.log(
                crate::event_kind::RESTORE_STARTED,
                json!({ "op": "restore", "plans": plans }),
            )
            .map_err(|c| StartError::with(c, RESTORE_NOT_STARTED))?;
            // The restore consumes the host; its fatal code is kept here.
            let fatal_note = host.fatal_note();
            // The level of the previous start, from the chained audit
            // log (its last trusted `daemon_start`; this start's own is
            // written below). None when the log gives none: then what
            // waits is made `invalid`, as after a lowering.
            let previous = host.audit.auto.level.clone();
            Executor::restore_after_level(exec_cfg, host, s.as_bytes(), previous.as_deref())
                .map_err(|r| {
                    match *crate::dhost::lock(&fatal_note) {
                        // A write failed during the restore: nothing was
                        // started without a record (see the module docs).
                        Some(code) => StartError::with(code, r.code),
                        None => StartError::with("restore_failed", r.code),
                    }
                })?
        }
        None => {
            Executor::new(exec_cfg, host).map_err(|r| StartError::with("restore_failed", r.code))?
        }
    };
    if let Some(f) = x.host.fatal {
        return Err(StartError::new(f));
    }
    x.set_host_id_cloned(cloned.is_some());
    // V1 tells a submit made from another configuration (`config_stale`);
    // V2 reads the file again and allows only what both allow.
    x.set_config_sha256(Some(config_sha256.clone()));
    let reread_opts = o.clone();
    x.set_config_reread(Box::new(move || reread_config(&reread_opts)));
    // `signers.d` again before each signature is verified: a key removed
    // stops working at once, without a restart. The directory named at
    // start is the one read.
    let signers_opts = o.clone();
    let signers_dir = cfg.approval.signers.clone();
    x.set_signers_reread(Box::new(move || read_signers(&signers_opts, &signers_dir)));
    // The keys in force at this start, compared with each snapshot's.
    x.set_signers_hash(&keys_hash)
        .map_err(|r| StartError::with("restore_failed", r.code))?;
    let plans = x.host.view().plans.len();
    let mut start = json!({
        "op": "start",
        "version": env!("CARGO_PKG_VERSION"),
        "plans": plans,
        "signers_hash": keys_hash,
        // How many approvers' keys were loaded; 0 refuses every signature
        // (`no_approver_keys` in `status`) and is not a start failure.
        "key_count": x.signer_count(),
        "config_sha256": config_sha256,
        "restore_backend": x.restore_backend().as_str(),
        "protection_level": x.protection_level().code(),
    });
    if let (Some(g), Some(m)) = (&new_chain, start.as_object_mut()) {
        // The first record of a chain this start made.
        m.insert("new_chain".into(), json!(true));
        m.insert("genesis".into(), json!(g));
    }
    if let (true, Some(m)) = (auto_restore_partial, start.as_object_mut()) {
        // Asked for automatic approval, running as manual.
        m.insert(pezate_config::AUTO_RESTORE_PARTIAL.into(), json!(true));
    }
    if let (Some(code), Some(m)) = (runner_host_id_warning, start.as_object_mut()) {
        // The root runner's host id file was not usable: the warning's
        // fixed code and the fixed code of what was wrong
        // (`pezate_exec_host::runner_host_id::ALL`), never the file's
        // content or an errno.
        m.insert("runner_host_id".into(), json!(code));
        if let Some(Err(reason)) = &runner_host_id {
            m.insert("runner_host_id_reason".into(), json!(reason));
        }
    }
    x.host
        .log(crate::event_kind::DAEMON_START, start)
        .map_err(fatal)?;
    // The marker for the restored state, written whatever it held (the
    // package removes it when configured). The commit above wrote it
    // too; this one says so at the start in any case.
    x.host.audit.refresh_marker();
    if let Some(g) = o.auto_gate {
        // The real gate: the signed lists, the cached `.deb` files and
        // dpkg's status, through the fixed gpgv call and keyring.
        x.set_auto_gate(Box::new(crate::auto_gate::Gate::system(g)));
    }
    if let Some(make) = o.data_judge {
        // The judge of the real host, in place of the stand-in that
        // cannot tell. It is asked only on a host not declared PL0, for
        // a transaction that passed every other condition of automatic
        // approval, and reads nothing until then.
        x.set_data_judge(make());
    }
    x.host.auto_gate_ready = x.auto_gate_ready();
    auto_at_start(&mut x).map_err(fatal)?;
    if let Some((from, reset)) = upgraded {
        x.host
            .log(
                crate::event_kind::STATE_UPGRADED,
                json!({
                    "op": "start",
                    "from": from,
                    // Plan hashes, at most MAX_CHANGE_LISTED; the count is
                    // always complete.
                    "reset": reset
                        .iter()
                        .take(pezate_exec::MAX_CHANGE_LISTED)
                        .collect::<Vec<_>>(),
                    "reset_count": reset.len(),
                    // Set aside for the Level-B rename (from version 18
                    // or below): procedures made `invalid` or cleared, and
                    // hand-offs dropped; never applied.
                    "set_aside_reason": pezate_exec::PLAN_WORDS_RENAMED,
                    "set_aside": renamed
                        .invalidated
                        .iter()
                        .chain(&renamed.cleared)
                        .take(pezate_exec::MAX_CHANGE_LISTED)
                        .collect::<Vec<_>>(),
                    "set_aside_count": renamed.invalidated.len() + renamed.cleared.len(),
                    "set_aside_invalidated_count": renamed.invalidated.len(),
                    "hand_offs_dropped_count": renamed.hand_offs.len(),
                }),
            )
            .map_err(fatal)?;
    }
    // Another restore backend than at the previous start: the restore
    // made the procedures approved under the old one `invalid` and dropped
    // the records kept for signing (their state changes are logged above);
    // logged here, with one critical journal line. The change was saved
    // with the state as not yet logged, and is forgotten only after the
    // event is written: a start that fails in between logs it at the next
    // start.
    while let Some(c) = x.restore_backend_change().cloned() {
        log_restore_backend_change(&mut x, &c, &config_sha256).map_err(fatal)?;
        x.restore_backend_change_logged()
            .map_err(|r| StartError::with("state_write_failed", r.code))?;
    }
    // The protective settings against those recorded at the previous
    // start: a change is logged (a lowering with a critical journal line)
    // before the new ones are recorded, so a start that fails in between
    // logs it again at the next start. A lowered protection level made
    // the waiting procedures `invalid` in the restore, before anything
    // above (their state changes are logged above); the event counts
    // them.
    log_config_changes(&mut x, &cfg, &config_sha256)?;
    // 5. Where the state and the audit log lie (logged after daemon_start,
    // still before the sockets open): inside the root subvolume a rollback
    // would rewind them, so nothing new is approved or run.
    let report = x.check_placement(&o.state_dir.to_string_lossy(), &o.log_dir.to_string_lossy());
    log_placement(&mut x, "start", &report).map_err(fatal)?;
    // The start's own measurement is logged above, not again.
    let _ = x.take_placement_change();
    // 6. Whether the polkit rules were generated from this configuration.
    // Not a reason to stop: the daemon answers, refuses approvals and runs
    // nothing new until root runs `pezate-config-apply`.
    let dir = o
        .config_dir
        .to_str()
        .ok_or(StartError::new("config_invalid"))?
        .to_string();
    let owner = o.config_owner;
    let report = x.set_rules_check(Box::new(move || polkit_check(&dir, owner, &cfg)));
    log_rules(&mut x, "start", &report).map_err(fatal)?;
    // 7. Whether snapper lets the executor's user take a snapshot, asked
    // reading only. Never a reason not to start: `status` shows it,
    // and V1 asks again for each procedure submitted.
    let c = x.check_snapshot_access();
    x.host.set_snapshot_check(c);
    // 8. Whether the `btrfs` program the root rollback helper needs is
    // there, looked at without running it. Never a reason not to
    // start either: `status` shows it, and V1 looks again.
    let b = x.check_btrfs();
    x.host.set_btrfs_check(b);
    // 9. Whether a rollback by switching the default subvolume would take
    // effect here (gate 1, the boot pin), read only. Never a reason not to start:
    // `status` prints it as the `Rollback:` line, and V1, `show` and V2
    // look again.
    let g = x.check_boot();
    x.host.set_boot_check(Some(g));
    let w = x.warnings();
    x.host.set_warnings(w);
    Ok(x)
}

/// Compare the protective settings of `cfg` with those recorded at an
/// earlier start ([`crate::config_watch`]), log what changed, then record
/// them. With no record (the first start) they are only recorded. What
/// the restore made `invalid` for a lowered protection level
/// ([`pezate_exec::Executor::take_level_lowered`]) is counted in
/// `protection_level_changed`.
fn log_config_changes<H: Inner>(
    x: &mut Executor<DaemonHost<H>>,
    cfg: &pezate_config::Config,
    config_sha256: &str,
) -> Result<(), StartError> {
    let now = crate::config_watch::baseline(cfg);
    let changes = x
        .config_baseline()
        .map(|recorded| crate::config_watch::compare(recorded, &now))
        .unwrap_or_default();
    let invalidated = x.take_level_lowered();
    for r in crate::config_watch::records(&changes, invalidated.as_ref(), config_sha256) {
        x.host.log(r.event, r.data).map_err(StartError::new)?;
        for line in r.serious {
            let _ = writeln!(std::io::stderr(), "{line}");
        }
    }
    x.set_config_baseline(now)
        .map_err(|r| StartError::with("state_write_failed", r.code))
}

/// Log a restore backend change found at start
/// ([`pezate_exec::Executor::restore_backend_change`]) as
/// `restore_backend_changed`, and write one critical journal line to
/// stderr (fixed text and codes only).
fn log_restore_backend_change<H: Inner>(
    x: &mut Executor<DaemonHost<H>>,
    c: &pezate_exec::RestoreBackendChange,
    config_sha256: &str,
) -> Result<(), &'static str> {
    x.host.log(
        crate::event_kind::RESTORE_BACKEND_CHANGED,
        json!({
            "op": "start",
            "from": c.from.as_str(),
            "to": c.to.as_str(),
            "config_sha256": config_sha256,
            "invalidated": c.invalidated,
            "invalidated_count": c.invalidated_count,
            "dropped": c.dropped,
            "dropped_count": c.dropped_count,
        }),
    )?;
    let _ = writeln!(std::io::stderr(), "{}", restore_backend_change_line(c));
    Ok(())
}

/// The critical journal line for a restore backend change.
pub fn restore_backend_change_line(c: &pezate_exec::RestoreBackendChange) -> String {
    format!(
        "<3>pezated-exec {} from={} to={} invalidated={} dropped={}: Restore backend changed from {} to {}. Approved plans signed under {} were invalidated.",
        crate::event_kind::RESTORE_BACKEND_CHANGED,
        c.from.as_str(),
        c.to.as_str(),
        c.invalidated_count,
        c.dropped_count,
        c.from.as_str(),
        c.to.as_str(),
        c.from.as_str(),
    )
}

/// The state file, if it was written by a newer version
/// ([`crate::audit::newer_version`]). Read only; a state that cannot be
/// read fails as at a normal start.
fn newer_state(o: &Options) -> Result<Option<crate::audit::Newer>, StartError> {
    let state = StateFile::new(&o.state_dir, STATE_NAME, o.state_owner)
        .map_err(|_| StartError::new("state_unreadable"))?;
    let bytes = state
        .load()
        .map_err(|_| StartError::new("state_unreadable"))?;
    Ok(bytes.and_then(|b| crate::audit::newer_version(&b)))
}

/// Enter the wait on a state from a newer version: one line to stderr
/// (the journal under systemd; the audit log cannot be written), and the
/// `status` answer with the warning. The host id is shown only when the
/// published file already holds the id read from the state; the file is
/// never written (see the module documentation).
fn enter_newer(o: &Options, cache: &Arc<Mutex<Cache>>, n: &crate::audit::Newer) {
    let _ = writeln!(
        std::io::stderr(),
        "<4>pezated-exec {} state_v={} supported_v={}: {NEWER_DETAIL}; nothing is approved or applied until then",
        pezate_ipc::warning::STATE_FROM_NEWER_VERSION,
        n.v,
        crate::audit::SAVED_VERSION,
    );
    let published = pezate_plan_model::host_id::read_file(&o.host_id_file, o.runtime_owner).ok();
    let host_id = match (&n.host_id, published) {
        (Some(id), Some(p)) if *id == p => p,
        _ => String::new(),
    };
    let mut c = lock(cache);
    c.plans.clear();
    c.status = StatusReply {
        auto_approval: None,
        audit_log_space: None,
        restore_backend: None,
        version: env!("CARGO_PKG_VERSION").to_string(),
        host_id,
        paused: true,
        running: None,
        log: pezate_ipc::LogPosition {
            file: String::new(),
            seq: None,
            hash: String::new(),
            genesis: None,
        },
        plans: Vec::new(),
        warnings: vec![pezate_ipc::warning::STATE_FROM_NEWER_VERSION.to_string()],
        config_sha256: None,
        config_loaded_at: None,
        protection_level: None,
        planner_chain_restarted_at: None,
        audit_overdue: None,
        snapshot_check: None,
        btrfs_check: None,
        boot_check: None,
        pause_reason: None,
        paused_by_uid: None,
        paused_at: None,
        limits_reopen_at: None,
        held_for_review: None,
        hand_offs: Vec::new(),
    };
}

/// The core thread while waiting on a state from a newer version: it
/// holds the lock and only waits to be stopped. The socket threads answer
/// everything themselves ([`answer_newer`]).
fn newer_loop(rx: &Receiver<Job>) -> Result<(), StartError> {
    while let Ok(job) = rx.recv() {
        let Some(req) = take(&job) else {
            continue;
        };
        if matches!(req, Req::Stop) {
            let _ = job.reply.send(ok_line(Empty {}));
            return Ok(());
        }
        let _ = job.reply.send(newer_refused());
    }
    Ok(())
}

/// Start the daemon: open everything in order in the core thread, then bind
/// the sockets. `factory` makes the machine side; it runs after the log is
/// open.
pub fn start<H, F>(o: Options, factory: F) -> Result<Daemon, StartError>
where
    H: Inner + 'static,
    F: FnOnce(&Options, &pezate_config::Config) -> Result<H, StartError> + Send + 'static,
{
    let cache = Arc::new(Mutex::new(Cache {
        plans: Vec::new(),
        audit_pending: Vec::new(),
        status: StatusReply {
            auto_approval: None,
            audit_log_space: None,
            restore_backend: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
            host_id: String::new(),
            paused: false,
            running: None,
            log: pezate_ipc::LogPosition {
                file: String::new(),
                seq: None,
                hash: String::new(),
                genesis: None,
            },
            plans: Vec::new(),
            warnings: Vec::new(),
            config_sha256: None,
            config_loaded_at: None,
            protection_level: None,
            planner_chain_restarted_at: None,
            audit_overdue: None,
            snapshot_check: None,
            btrfs_check: None,
            boot_check: None,
            pause_reason: None,
            paused_by_uid: None,
            paused_at: None,
            limits_reopen_at: None,
            held_for_review: None,
            hand_offs: Vec::new(),
        },
    }));
    let (jobs, rx) = mpsc::sync_channel::<Job>(CORE_QUEUE);
    let (ready_tx, ready_rx) = mpsc::channel::<Result<bool, StartError>>();
    // Before the lock file, the state and the log: a refusal writes
    // nothing at all.
    check_start_placement(&o)?;
    let core_opts = o.clone();
    let core_cache = cache.clone();
    let core = std::thread::Builder::new()
        .name("core".into())
        .spawn(move || -> Result<(), StartError> {
            let lock_file = match take_lock(&core_opts.state_dir) {
                Ok(f) => f,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return Err(e);
                }
            };
            match newer_state(&core_opts) {
                Ok(None) => {}
                Ok(Some(n)) => {
                    enter_newer(&core_opts, &core_cache, &n);
                    let _ = ready_tx.send(Ok(true));
                    let r = newer_loop(&rx);
                    drop(lock_file);
                    return r;
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return Err(e);
                }
            }
            let mut x = match open_executor(&core_opts, core_cache, factory) {
                Ok(x) => x,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return Err(e);
                }
            };
            let _ = ready_tx.send(Ok(false));
            let r = core_loop(&mut x, &rx, core_opts.rules_recheck, core_opts.verify_poll);
            drop(lock_file);
            r
        })
        .map_err(|_| StartError::new("core_failed"))?;
    let ready = ready_rx
        .recv()
        .unwrap_or(Err(StartError::new("core_failed")));
    let newer = match ready {
        Ok(n) => n,
        Err(e) => {
            let _ = core.join();
            return Err(e);
        }
    };
    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        newer,
        refusals: crate::refusal_note::Limiter::new(crate::refusal_note::system_clock()),
        pools: Arc::new(crate::conn::Pools::default()),
        conn_journal: crate::conn::Journal::default(),
        jobs,
        cache,
        opts: o,
    });
    let mut d = Daemon {
        shared,
        core: Some(core),
        acceptors: Vec::new(),
        sockets: Vec::new(),
    };
    if let Err(e) = d.bind_all() {
        let _ = d.stop();
        return Err(e);
    }
    // Only now can the auditor woken by the notice reach `audit.sock`.
    // The core takes it in turn with the requests; nobody waits for it.
    if !newer {
        // Waits for room in the queue (the core is running), never
        // refused as busy.
        let _ = d.shared.jobs.send(Job::internal(Req::StartNotice));
    }
    Ok(d)
}

fn accept_loop(l: UnixListener, k: Kind, sh: Arc<Shared>) {
    for conn in l.incoming() {
        if sh.stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(s) = conn else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        admit(s, k, &sh);
    }
}

impl Daemon {
    fn bind_all(&mut self) -> Result<(), StartError> {
        let o = &self.shared.opts;
        check_runtime_dir(o)?;
        let mut dirs = Vec::new();
        for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
            dirs.push((k, check_socket_dir(o, k)?));
        }
        for (k, dir) in dirs {
            let l = bind(&dir, k, o.spec(k))?;
            self.sockets.push(dir.join(k.file()));
            let sh = self.shared.clone();
            let h = std::thread::Builder::new()
                .name("accept".into())
                .spawn(move || accept_loop(l, k, sh))
                .map_err(|_| StartError::new("core_failed"))?;
            self.acceptors.push(h);
        }
        Ok(())
    }

    /// The connections served at once on socket `k` now.
    #[cfg(test)]
    pub(crate) fn held(&self, k: Kind) -> usize {
        self.shared.pools.held(k)
    }

    /// The path of a socket.
    pub fn socket(&self, k: Kind) -> PathBuf {
        self.shared.opts.runtime_dir.join(k.dir()).join(k.file())
    }

    /// Wait until the core thread ends (a fatal error, or [`Daemon::stop`]
    /// from elsewhere).
    pub fn wait(mut self) -> Result<(), StartError> {
        let r = match self.core.take() {
            Some(h) => h.join().unwrap_or(Err(StartError::new("core_failed"))),
            None => Ok(()),
        };
        self.close_sockets();
        r
    }

    fn close_sockets(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        for p in &self.sockets {
            // Wake the acceptor so it sees the stop flag.
            let _ = UnixStream::connect(p);
        }
        for h in self.acceptors.drain(..) {
            let _ = h.join();
        }
        for p in self.sockets.drain(..) {
            let _ = std::fs::remove_file(p);
        }
    }

    /// Stop: close the sockets, let the core finish the request it is on
    /// (and log the stop), and wait for it.
    pub fn stop(mut self) -> Result<(), StartError> {
        self.close_sockets();
        // Waits for room in the queue: the stop is never refused as busy.
        let _ = self.shared.jobs.send(Job::internal(Req::Stop));
        match self.core.take() {
            Some(h) => h.join().unwrap_or(Err(StartError::new("core_failed"))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "socket_dir_tests.rs"]
mod socket_dir_tests;

#[cfg(test)]
#[path = "write_deadline_tests.rs"]
mod write_deadline_tests;

#[cfg(test)]
#[path = "core_queue_tests.rs"]
mod core_queue_tests;
