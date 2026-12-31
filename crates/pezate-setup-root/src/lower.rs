// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-lower <role>`: started by `pezate-setup-root` only, with
//! a cleared environment and with fd 0 to 2 already the descriptors the
//! part must have. It then either executes the part at its fixed path
//! (`inspect`, `front`, `ai`, `draw`), or, for `sweep`, kills every other
//! `pezate-setup` process and exits, or, for `keygen` and `keycheck`
//! (the approval key, [`crate::approver`]), checks that it runs as the
//! person sudo named ([`lower_human`]) and executes ssh-keygen(1) with
//! fixed arguments; `keypass` does the same in a session of its own, to
//! ask ssh-keygen whether the key opens with the empty passphrase; and
//! `keydrop <dev> <ino> <dev> <ino>` deletes, as that person and without
//! executing anything, the new key pair whose device and inode numbers
//! it was given ([`crate::real::drop_key`]).
//!
//! The uid change itself happens in the forked child before this program
//! runs: the launcher spawns it with std's `CommandExt::uid` and
//! `CommandExt::gid` (as root, std's child calls `setgroups` with an empty
//! list, then `setgid`, then `setuid`; as root, setgid(2) and setuid(2)
//! set the real, effective and saved ids, the same as `setresgid(g, g, g)`
//! and `setresuid(u, u, u)`). The workspace forbids unsafe code, and
//! rustix 0.38 makes a uid from a number only through an unsafe function,
//! so this program does not set ids itself; it checks the result instead.
//!
//! The steps, in this order:
//!
//! 1. one thread only (rustix changes ids per thread; with one thread that
//!    is the whole process);
//! 2. the `pezate-setup` checks again ([`crate::account::check_setup_user`]);
//! 3. `/proc/self/status`: all four uids are `pezate-setup`'s, all four
//!    gids its group's, the supplementary group list is empty, and
//!    `CapEff`, `CapPrm` and `CapAmb` are all zero (capabilities(7): a
//!    change of every uid from 0 to non-zero clears them; a leftover
//!    capability refuses);
//! 4. `setresuid(0, 0, 0)` must fail;
//! 5. `setsid` (no controlling terminal; `/dev/tty` cannot be opened);
//! 6. `PR_SET_NO_NEW_PRIVS`, `RLIMIT_NPROC` = [`crate::CHILD_NPROC`],
//!    `RLIMIT_CORE` = 0, `PR_SET_DUMPABLE` = 0 (for the time until exec;
//!    execve(2) sets it back to 1, so each part sets it again first thing
//!    in its `main`), `PR_SET_PDEATHSIG` = `SIGKILL` (prctl(2): cleared by
//!    a uid change, which is already done), and the parent still the one
//!    that started us (otherwise no signal would come), not init (pid 1),
//!    and running as root in all four uid fields of its `/proc/<ppid>/
//!    status` (so not a subreaper of another uid that adopted us after
//!    the launcher died);
//! 7. no descriptor above 2 survives exec: every one must be close-on-exec
//!    (read from `/proc/self/fdinfo`), otherwise refuse;
//! 8. `chdir("/")`, then exec with the environment `PATH` (and `TERM` for
//!    the front and the draw-only role only).
//!
//! Any failure exits with a status other than 0 before the exec.
//!
//! The key roles run as the person, not as `pezate-setup`; their steps
//! are in [`lower_human`].

use crate::account::{approver_refusal, check_setup_user, passwd, Human, SetupUser};
use crate::approver;
use crate::{args, Paths, ACCOUNTS_MAX, CHILD_PATH};

/// The parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `pezate-setup-inspect`.
    Inspect,
    /// `pezate-setup-front`.
    Front,
    /// `pezate-setup-ai`.
    Ai,
    /// `pezate-setup-draw`, the draw-only role ([`crate::draw`]).
    Draw,
    /// Kill every other process of the lowered uid.
    Sweep,
    /// ssh-keygen makes the approval key, as the person.
    KeyGen,
    /// ssh-keygen prints the public key of the approval key, as the
    /// person.
    KeyCheck,
    /// ssh-keygen tries the approval key with the empty passphrase, as
    /// the person, with no terminal.
    KeyPass,
    /// Delete the key pair this run made, as the person. Nothing is
    /// executed.
    KeyDrop,
}

impl Role {
    /// The argv value.
    pub fn name(self) -> &'static str {
        match self {
            Role::Inspect => "inspect",
            Role::Front => "front",
            Role::Ai => "ai",
            Role::Draw => "draw",
            Role::Sweep => "sweep",
            Role::KeyGen => "keygen",
            Role::KeyCheck => "keycheck",
            Role::KeyPass => "keypass",
            Role::KeyDrop => "keydrop",
        }
    }

    /// The closed list.
    pub fn parse(s: &str) -> Option<Role> {
        [
            Role::Inspect,
            Role::Front,
            Role::Ai,
            Role::Draw,
            Role::Sweep,
            Role::KeyGen,
            Role::KeyCheck,
            Role::KeyPass,
            Role::KeyDrop,
        ]
        .into_iter()
        .find(|r| r.name() == s)
    }

    /// The program executed, `None` for the sweeper and for the
    /// deletion of a new key.
    pub fn program(self, paths: &Paths) -> Option<&str> {
        match self {
            Role::Inspect => Some(&paths.inspect),
            Role::Front => Some(&paths.front),
            Role::Ai => Some(&paths.ai),
            Role::Draw => Some(&paths.draw),
            Role::Sweep | Role::KeyDrop => None,
            Role::KeyGen | Role::KeyCheck | Role::KeyPass => Some(&paths.ssh_keygen),
        }
    }

    /// Whether the role runs as the person rather than `pezate-setup`.
    pub fn as_person(self) -> bool {
        matches!(
            self,
            Role::KeyGen | Role::KeyCheck | Role::KeyPass | Role::KeyDrop
        )
    }

    /// Whether a role of the person talks to nobody: it runs in a
    /// session of its own, with no controlling terminal.
    pub fn quiet(self) -> bool {
        matches!(self, Role::KeyPass | Role::KeyDrop)
    }
}

/// Exit statuses of the helper.
pub mod status {
    /// The sweeper left nothing behind.
    pub const SWEPT: u8 = 0;
    /// The sweeper could not kill everything.
    pub const NOT_SWEPT: u8 = 1;
    /// Bad argv.
    pub const USAGE: u8 = 2;
    /// A check or a lowering step failed; nothing was executed.
    pub const REFUSED: u8 = 3;
    /// The exec failed.
    pub const EXEC_FAILED: u8 = 4;
    /// `keydrop` deleted both files of the new key.
    pub const DROPPED: u8 = 0;
    /// `keydrop` found another file than the one this run made at one of
    /// the two names (or none); nothing was deleted.
    pub const NOT_OURS: u8 = 5;
    /// `keydrop` could not delete the files, or not both.
    pub const NOT_DROPPED: u8 = 6;
}

/// The ids `/proc/self/status` shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    /// Real, effective, saved and file system uid.
    pub uids: [u32; 4],
    /// Real, effective, saved and file system gid.
    pub gids: [u32; 4],
    /// Number of supplementary groups.
    pub groups: usize,
    /// `CapEff`, `CapPrm` and `CapAmb`.
    pub caps: [u64; 3],
}

/// The system calls of the helper, so that tests can check the order.
pub trait Creds {
    /// The fixed paths.
    fn paths(&self) -> &Paths;
    /// The number of threads of this process.
    fn threads(&mut self) -> Result<usize, ()>;
    /// The parent pid now.
    fn ppid(&self) -> u32;
    /// The four uids of process `pid` (`/proc/<pid>/status`).
    fn uids_of(&mut self, pid: u32) -> Result<[u32; 4], ()>;
    /// A root-owned file (see [`crate::flow::Host::read_root_file`]).
    fn read_root_file(&mut self, path: &str, max: usize) -> Result<Option<Vec<u8>>, ()>;
    /// The ids of this process.
    fn ids(&mut self) -> Result<Ids, ()>;
    /// Whether `setresuid(0, 0, 0)` succeeds (it must not).
    fn can_regain_root(&mut self) -> bool;
    /// `setsid`.
    fn setsid(&mut self) -> Result<(), ()>;
    /// `PR_SET_NO_NEW_PRIVS`.
    fn no_new_privs(&mut self) -> Result<(), ()>;
    /// `RLIMIT_NPROC`, soft and hard.
    fn limit_nproc(&mut self, n: u64) -> Result<(), ()>;
    /// `RLIMIT_CORE` 0, soft and hard.
    fn no_core(&mut self) -> Result<(), ()>;
    /// `PR_SET_DUMPABLE` 0.
    fn not_dumpable(&mut self) -> Result<(), ()>;
    /// `PR_SET_PDEATHSIG` `SIGKILL`.
    fn die_with_parent(&mut self) -> Result<(), ()>;
    /// Descriptors above 2 that are not close-on-exec.
    fn inherited_fds(&mut self) -> Result<Vec<i32>, ()>;
    /// `chdir("/")`.
    fn chdir_root(&mut self) -> Result<(), ()>;
    /// Make the approval key's directories below `home` as needed
    /// (`.config` and `.config/pezate`, mode 0700), every one walked with
    /// no link and owned by `uid`, not writable by group or others.
    fn make_key_dir(&mut self, home: &str, uid: u32) -> Result<(), ()>;
    /// Delete the key pair below `home` when both files are the ones
    /// `ids` names ([`crate::real::drop_key`]).
    fn drop_key(&mut self, home: &str, uid: u32, ids: approver::KeyIds) -> approver::KeyDrop;
    /// Execute `program` with `args` and exactly `env`. Returns only on
    /// failure.
    fn exec(&mut self, program: &str, args: &[&str], env: &[(&str, &str)]);
    /// Kill every other process of `uid` (`kill(-1, SIGKILL)`, checked
    /// in `/proc`), a few rounds; `true` when none is left.
    fn sweep(&mut self, uid: u32) -> bool;
}

fn text(b: Option<Vec<u8>>) -> Result<String, ()> {
    String::from_utf8(b.ok_or(())?).map_err(|_| ())
}

/// Steps 1 to 8 before the exec. Returns the checked user.
pub fn lower<C: Creds + ?Sized>(c: &mut C, parent: u32) -> Result<SetupUser, ()> {
    if c.threads()? != 1 {
        return Err(());
    }
    let paths = c.paths().clone();
    let passwd = text(c.read_root_file(&paths.passwd, ACCOUNTS_MAX)?)?;
    let group = text(c.read_root_file(&paths.group, ACCOUNTS_MAX)?)?;
    let user = check_setup_user(&passwd, &group).map_err(|_| ())?;
    let want = Ids {
        uids: [user.uid; 4],
        gids: [user.gid; 4],
        groups: 0,
        caps: [0; 3],
    };
    if c.ids()? != want || c.can_regain_root() {
        return Err(());
    }
    c.setsid()?;
    c.no_new_privs()?;
    c.limit_nproc(crate::CHILD_NPROC)?;
    c.no_core()?;
    c.not_dumpable()?;
    c.die_with_parent()?;
    let now = c.ppid();
    if now != parent || now <= 1 || c.uids_of(now)? != [0; 4] {
        return Err(());
    }
    if !c.inherited_fds()?.is_empty() {
        return Err(());
    }
    c.chdir_root()?;
    Ok(user)
}

/// The steps of the key roles before the exec, as the person (the
/// launcher spawned this helper with the person's uid and primary gid and
/// no supplementary group):
///
/// 1. one thread only;
/// 2. the passwd line of the real uid (the first one, as `getpwuid`
///    answers) must pass [`approver_refusal`], as the launcher checked;
/// 3. `/proc/self/status`: all four uids that uid, all four gids its
///    primary gid, no supplementary group, no capability, and
///    `setresuid(0, 0, 0)` must fail;
/// 4. `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0,
///    `PR_SET_PDEATHSIG` `SIGKILL` and the parent the launcher, running
///    as root; no descriptor above 2 survives exec; `chdir("/")`.
///    `PR_SET_DUMPABLE` 0 lasts only until the exec: execve(2) sets it
///    back to 1 for ssh-keygen, which is not set-user-ID, and ssh-keygen
///    is not made not dumpable here. What stays across the exec is
///    `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE` 0 (no core file of
///    ssh-keygen) and `PR_SET_PDEATHSIG`; ssh-keygen runs as the person,
///    who may trace their own processes anyway.
///
/// Unlike the `pezate-setup` roles there is no `setsid` for `keygen` and
/// `keycheck`: ssh-keygen asks the person for the passphrase on the
/// controlling terminal. The roles that talk to nobody (`quiet`:
/// `keypass` and `keydrop`) do call `setsid`, after item 3: ssh-keygen
/// is given the passphrase to try (the empty one) and must not ask, so
/// it gets no controlling terminal, and a process group of its own that
/// the launcher kills when the wait runs out. And no
/// `RLIMIT_NPROC`: it counts every process of the person's uid, which may
/// already be more than any small number.
pub fn lower_human<C: Creds + ?Sized>(c: &mut C, parent: u32, quiet: bool) -> Result<Human, ()> {
    if c.threads()? != 1 {
        return Err(());
    }
    let paths = c.paths().clone();
    let text = text(c.read_root_file(&paths.passwd, ACCOUNTS_MAX)?)?;
    let ids = c.ids()?;
    let uid = ids.uids[0];
    let entry = passwd(&text)
        .into_iter()
        .flatten()
        .find(|e| e.uid == uid)
        .ok_or(())?;
    let human = Human {
        uid,
        gid: entry.gid,
        name: entry.name.to_string(),
        home: entry.home.to_string(),
        shell: entry.shell.to_string(),
    };
    if approver_refusal(&human).is_some() {
        return Err(());
    }
    let want = Ids {
        uids: [uid; 4],
        gids: [human.gid; 4],
        groups: 0,
        caps: [0; 3],
    };
    if ids != want || c.can_regain_root() {
        return Err(());
    }
    if quiet {
        c.setsid()?;
    }
    c.no_new_privs()?;
    c.no_core()?;
    c.not_dumpable()?;
    c.die_with_parent()?;
    let now = c.ppid();
    if now != parent || now <= 1 || c.uids_of(now)? != [0; 4] {
        return Err(());
    }
    if !c.inherited_fds()?.is_empty() {
        return Err(());
    }
    c.chdir_root()?;
    Ok(human)
}

/// One decimal number of `keydrop`'s argv: digits only, no sign, no
/// leading zero, within `u64`.
fn number(arg: &std::ffi::OsString) -> Option<u64> {
    let s = arg.to_str()?;
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// The four numbers after `keydrop`: the device and inode of the private
/// key, then of the public key.
pub fn drop_ids(rest: &[std::ffi::OsString]) -> Option<approver::KeyIds> {
    let [a, b, c, d] = rest else {
        return None;
    };
    Some(approver::KeyIds {
        private: (number(a)?, number(b)?),
        public: (number(c)?, number(d)?),
    })
}

/// The argv of `keydrop` for `ids` (after the role's name).
pub fn drop_args(ids: approver::KeyIds) -> [String; 4] {
    [
        ids.private.0.to_string(),
        ids.private.1.to_string(),
        ids.public.0.to_string(),
        ids.public.1.to_string(),
    ]
}

fn key_main<C: Creds + ?Sized>(
    c: &mut C,
    role: Role,
    ids: Option<approver::KeyIds>,
    parent: u32,
) -> u8 {
    let Ok(human) = lower_human(c, parent, role.quiet()) else {
        return status::REFUSED;
    };
    let paths = c.paths().clone();
    let (_, private) = approver::key_paths(&human.home);
    // PATH alone: no SSH_AUTH_SOCK, SSH_ASKPASS, SSH_ASKPASS_REQUIRE,
    // DISPLAY or WAYLAND_DISPLAY reaches ssh-keygen.
    let env = [("PATH", CHILD_PATH)];
    match role {
        Role::KeyGen => {
            if c.make_key_dir(&human.home, human.uid).is_err() {
                return status::REFUSED;
            }
            c.exec(&paths.ssh_keygen, &approver::keygen_args(&private), &env);
        }
        Role::KeyPass => {
            c.exec(&paths.ssh_keygen, &approver::keypass_args(&private), &env);
        }
        Role::KeyDrop => {
            let Some(ids) = ids else {
                return status::USAGE;
            };
            return match c.drop_key(&human.home, human.uid, ids) {
                approver::KeyDrop::Done => status::DROPPED,
                approver::KeyDrop::NotOurs => status::NOT_OURS,
                approver::KeyDrop::Failed => status::NOT_DROPPED,
            };
        }
        Role::KeyCheck => {
            c.exec(&paths.ssh_keygen, &approver::keycheck_args(&private), &env);
        }
        // Not roles of the person; `main` does not come here with them.
        Role::Inspect | Role::Front | Role::Ai | Role::Draw | Role::Sweep => return status::USAGE,
    }
    status::EXEC_FAILED
}

/// The helper's `main`: `args` after `argv[0]`, `term` the `TERM` it was
/// given.
pub fn main<C: Creds + ?Sized>(c: &mut C, args: &[std::ffi::OsString], term: Option<&str>) -> u8 {
    let (role, rest) = match args {
        [one, rest @ ..] => (one.to_str().and_then(Role::parse), rest),
        [] => (None, args),
    };
    let Some(role) = role else {
        return status::USAGE;
    };
    // Only keydrop takes more: exactly its four numbers.
    let ids = if role == Role::KeyDrop {
        let Some(ids) = drop_ids(rest) else {
            return status::USAGE;
        };
        Some(ids)
    } else if rest.is_empty() {
        None
    } else {
        return status::USAGE;
    };
    let parent = c.ppid();
    if role.as_person() {
        return key_main(c, role, ids, parent);
    }
    let Ok(user) = lower(c, parent) else {
        return status::REFUSED;
    };
    let paths = c.paths().clone();
    match role.program(&paths) {
        None => {
            if c.sweep(user.uid) {
                status::SWEPT
            } else {
                status::NOT_SWEPT
            }
        }
        Some(program) => {
            let mut env = vec![("PATH", CHILD_PATH)];
            if matches!(role, Role::Front | Role::Draw) {
                if let Some(t) = term.filter(|t| args::term_ok(t)) {
                    env.push(("TERM", t));
                }
            }
            c.exec(program, &[], &env);
            status::EXEC_FAILED
        }
    }
}
