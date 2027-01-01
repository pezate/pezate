// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The launcher's order of steps, over a [`Host`] that the binary
//! implements with system calls ([`crate::real::RealHost`]) and the tests
//! with a fake.

use std::ffi::OsString;

use crate::account::{
    approver_refusal, check_person_unique, check_setup_user_at, check_sudo, Human, SetupUser,
};
use crate::approver::{self, KeyDrop, KeyIds, KeyMode, KeyState, Passphrase};
use crate::ctl;
use crate::pause::Waited;
use crate::secret::Secret;
use crate::stop::{stop_all, Stopper};
use crate::{
    args, Paths, Screen, ACCOUNTS_MAX, ALREADY_DONE_LINE, CONFIG_MAX, FDS_INHERITED_LINE,
    MANUAL_LINE,
};

/// What the launcher needs from the system. Every method that starts or
/// talks to a child is only called after the checks.
pub trait Host: Stopper {
    /// The fixed paths.
    fn paths(&self) -> &Paths;
    /// `RLIMIT_CORE` 0 (soft and hard) and `PR_SET_DUMPABLE` 0 for this
    /// process. Called first.
    fn harden(&mut self) -> Result<(), ()>;
    /// The descriptors above 2 that are not close-on-exec (from
    /// `/proc/self/fd` and `fdinfo`). Called right after
    /// [`Host::harden`]. `Err` when they cannot be listed.
    fn inherited_fds(&mut self) -> Result<Vec<i32>, ()>;
    /// Real and effective uid.
    fn ids(&self) -> (u32, u32);
    /// One environment variable. Only `SUDO_UID`, `SUDO_GID`, `SUDO_USER`
    /// and `TERM` are asked for.
    fn env(&self, name: &str) -> Option<OsString>;
    /// Whether stdin and stdout are both terminals.
    fn terminals(&self) -> bool;
    /// Read a root-owned file not writable by group or others, through no
    /// link, at most `max` bytes. `Ok(None)` when it does not exist.
    fn read_root_file(&mut self, path: &str, max: usize) -> Result<Option<Vec<u8>>, ()>;
    /// [`Host::read_root_file`] for the configuration, which must also
    /// be readable by others (`config_not_public`, `config_unreadable`).
    fn read_config(&mut self, path: &str, max: usize) -> Result<Option<Vec<u8>>, &'static str>;
    /// Whether anything exists at `path` (`lstat`).
    fn exists(&mut self, path: &str) -> Result<bool, ()>;
    /// Take the lock (`setup_busy`, `lock_unsafe`).
    fn lock(&mut self) -> Result<(), &'static str>;
    /// `PR_SET_CHILD_SUBREAPER`.
    fn become_subreaper(&mut self) -> Result<(), ()>;
    /// Remember the terminal's settings.
    fn save_terminal(&mut self);
    /// Clear `O_NONBLOCK` on fd 0 to 2, put the saved settings back, drop
    /// typed-ahead input (`tcflush(TCIFLUSH)`) and write, for
    /// [`Screen::Clear`], [`crate::terminal_clear`] (the screen is
    /// cleared), for [`Screen::Keep`], [`crate::TERMINAL_RESTORE`] (what
    /// is on the screen stays). Every step is tried; `Err` when any
    /// failed (or nothing was saved).
    fn restore_terminal(&mut self, screen: Screen) -> Result<(), ()>;
    /// Drop what was typed ahead on the terminal (`tcflush(TCIFLUSH)` on
    /// fd 0).
    fn flush_input(&mut self);
    /// With echo off, drop what was typed ahead, write `prompt` (no line
    /// end; shown in the language and wrapped, its explanation as a
    /// paragraph above the question, [`crate::texts::step_prompt`]) and
    /// read one line from the terminal (fd 0), at most
    /// [`approver::KEY_TIMEOUT`] ([`crate::pause::wait_enter`]): Enter
    /// alone, a line that is not empty (its bytes were not shown and are
    /// dropped; the host never hands them on), or the end (end of file,
    /// Ctrl-C, an error or the timeout). When fd 0 is not a terminal,
    /// any line counts as Enter alone.
    fn wait_for_enter(&mut self, prompt: &str) -> Waited;
    /// Record whether an approval key made in this run (with a
    /// passphrase) stays in the person's home: `true` once the new key
    /// passed the passphrase test, `false` again when it was found
    /// replaced. Read for the last lines ([`crate::last_lines::lines`]).
    fn set_key_kept(&mut self, kept: bool);
    /// A line of the approval key step that says why it stopped and what
    /// to do (the step's other lines go through [`Host::say`]). It is
    /// held, not written: the screen is cleared when the step stops, and
    /// the launcher's last lines then print it first
    /// ([`crate::last_lines::lines`]), so it is not scrolled away.
    fn say_reason(&mut self, line: &str);
    /// Start the inspector lowered to `user`, read its facts (at most
    /// [`crate::FACTS_MAX`] bytes, within [`crate::INSPECT_TIMEOUT`]) and
    /// wait for its exit status 0. `inspect_failed`, `facts_too_large`.
    fn run_inspect(&mut self, user: SetupUser) -> Result<Vec<u8>, &'static str>;
    /// Start the front lowered to `user`, on a new control socket.
    fn start_front(&mut self, user: SetupUser, term: Option<&str>) -> Result<(), &'static str>;
    /// Read one control frame from the front, tag in `allowed`, within
    /// `timeout`.
    fn front_recv(
        &mut self,
        allowed: &[[u8; 4]],
        timeout: std::time::Duration,
    ) -> Result<([u8; 4], Secret), ctl::ReadError>;
    /// Whether `/proc` shows the front as `user`, not dumpable, and
    /// running [`Paths::front`].
    fn front_not_dumpable(&mut self, user: SetupUser) -> bool;
    /// Send [`ctl::HELLO`] (with the terminal and the AI socket),
    /// [`ctl::FACTS`] and [`ctl::CONFIG`] or [`ctl::NO_CONFIG`].
    fn front_send(
        &mut self,
        lang: &str,
        facts: &[u8],
        config: Option<&[u8]>,
    ) -> Result<(), &'static str>;
    /// Start the AI role lowered to `user` on the other end of the AI
    /// socket.
    fn start_ai(&mut self, user: SetupUser) -> Result<(), &'static str>;
    /// Whether `/proc` shows the AI role as `user`, not dumpable and
    /// running [`Paths::ai`] (not the helper before its exec) within
    /// [`crate::DUMPABLE_TIMEOUT`].
    fn ai_not_dumpable(&mut self, user: SetupUser) -> bool;
    /// Stop the AI role the front asked to replace ([`ctl::AI_AGAIN`]):
    /// SIGKILL it (a pid not yet waited for, so not reused), wait for it
    /// (at most [`crate::REAP_TIMEOUT`]), and then check in `/proc`
    /// that the front is the only process with `user`'s uid as any of
    /// its ids ([`crate::procs::uid_pids`]). The launcher's ends of the
    /// old AI socket pair are closed already (the front's was handed
    /// on, the role's given to it). `Err` (`setup_child_survived`)
    /// when the role did not go or another process of `user` is left;
    /// the caller then stops every child and writes nothing.
    fn stop_ai(&mut self, user: SetupUser) -> Result<(), &'static str>;
    /// A new socket pair for a new AI role, made only when no end of an
    /// earlier pair is held (`child_failed`): one end for
    /// [`Host::start_ai`], the other for [`Host::front_send_ai`].
    fn new_ai_socket(&mut self) -> Result<(), &'static str>;
    /// Send [`ctl::AI_SOCKET`] with exactly one descriptor, the front's
    /// end of the pair [`Host::new_ai_socket`] made, and close it here
    /// (`front_failed`).
    fn front_send_ai(&mut self) -> Result<(), &'static str>;
    /// Whether the draw-only role is started at all
    /// ([`crate::draw::wanted`]): `term` is not `dumb`, the terminal on
    /// stdout is large enough for the full-screen pages, and
    /// [`Paths::draw`] is a program root may start. Starts nothing.
    fn draw_wanted(&mut self, term: Option<&str>) -> bool;
    /// Start the draw-only role lowered to `user`, on a new socket pair
    /// made here (its end is the role's fd 0 and fd 1). `Err`, with
    /// nothing started, when the launcher still holds a socket of the
    /// front or of the AI role or a child it did not wait for
    /// ([`crate::real::nothing_held`]). Only [`crate::draw::start`]
    /// calls it, after its count of the `pezate-setup` processes.
    fn start_draw(&mut self, user: SetupUser, term: Option<&str>) -> Result<(), ()>;
    /// Whether the draw-only role wrote anything (or closed its socket)
    /// within `wait`: poll(2) on the launcher's end, nothing is read.
    /// `true` at once when there is no role (the read that follows then
    /// says so).
    fn draw_spoke(&mut self, wait: std::time::Duration) -> bool;
    /// Read one frame from the draw-only role, tag in `allowed`, within
    /// `timeout` ([`crate::draw::read_frame`]).
    fn draw_recv(
        &mut self,
        allowed: &[[u8; 4]],
        timeout: std::time::Duration,
    ) -> Result<([u8; 4], Vec<u8>), ctl::ReadError>;
    /// Whether `/proc` shows the draw-only role as `user`, not dumpable,
    /// and running [`Paths::draw`].
    fn draw_not_dumpable(&mut self, user: SetupUser) -> bool;
    /// Send [`crate::draw::HELLO`] with exactly one descriptor, the
    /// terminal (a new open of it, as for the front).
    fn draw_hello(&mut self, lang: &str) -> Result<(), ()>;
    /// Whether `/proc` shows exactly one process with `user`'s uid as
    /// any of its ids, and that one is the draw-only role
    /// [`Host::start_draw`] started. A process whose `status` cannot be
    /// read counts as one of that uid ([`crate::procs::uid_pids`]).
    fn draw_alone(&mut self, user: SetupUser) -> bool;
    /// What the fixed place of the approval key in `human`'s home holds
    /// ([`approver::KeyState`]), by its type only: every directory walked
    /// with no link, owned by the person and not writable by group or
    /// others (a missing `.config` or `pezate` directory is
    /// [`KeyState::Neither`]). The private key is never opened. `Err`
    /// when the home cannot be walked so.
    fn key_state(&mut self, human: &Human) -> Result<KeyState, ()>;
    /// Whether [`Paths::ssh_keygen`] is a regular file of root, not
    /// writable by group or others and executable, by `fstatat(...,
    /// AT_SYMLINK_NOFOLLOW)` (nothing is run;
    /// [`crate::real::program_mode_ok`]).
    fn ssh_keygen_ok(&mut self) -> bool;
    /// The device and inode of `human`'s private key at the fixed place
    /// (a regular file of the person, by `fstatat(...,
    /// AT_SYMLINK_NOFOLLOW)`; the file is not opened). `Err` otherwise.
    fn private_key_id(&mut self, human: &Human) -> Result<(u64, u64), ()>;
    /// [`Host::private_key_id`] for the public key.
    fn public_key_id(&mut self, human: &Human) -> Result<(u64, u64), ()>;
    /// Whether `human`'s private key at the fixed place (a regular file
    /// of the person) has no permission bit for group or others, by
    /// `fstatat(..., AT_SYMLINK_NOFOLLOW)`; the file is not opened.
    fn private_key_closed(&mut self, human: &Human) -> Result<bool, ()>;
    /// Ask ssh-keygen, as `human`, whether the private key opens with
    /// the empty passphrase: the child `pezate-setup-lower keypass`
    /// ([`crate::real::run_quiet`]: no terminal, `/dev/null` as fd 0 to
    /// 2, `PATH` alone, at most [`approver::KEYPASS_TIMEOUT`]), then
    /// every child left is waited for (`setup_child_survived`). When
    /// the check did not run or did not end, `approval_key_failed`.
    fn run_keypass(&mut self, human: &Human) -> Result<Passphrase, &'static str>;
    /// Delete, as `human`, the key pair this run made, when both files
    /// are still the ones `ids` names: the child `pezate-setup-lower
    /// keydrop` ([`crate::real::drop_key`]), started and waited for as
    /// [`Host::run_keypass`]'s. Root deletes nothing itself.
    fn run_keydrop(&mut self, human: &Human, ids: KeyIds) -> Result<KeyDrop, &'static str>;
    /// Run the key child as `human` (`pezate-setup-lower keygen` or
    /// `keycheck`) on the terminal, wait for it (at most
    /// [`approver::KEY_TIMEOUT`]) and then for every child left
    /// (`setup_child_survived`). For [`KeyMode::Check`], what ssh-keygen
    /// printed (at most [`approver::PUBKEY_MAX`] bytes). Any status but 0
    /// is `approval_key_failed`.
    fn run_key_child(
        &mut self,
        human: &Human,
        mode: KeyMode,
    ) -> Result<Option<Vec<u8>>, &'static str>;
    /// Read `human`'s public key at the fixed place (see
    /// [`crate::real::read_user_pub`]).
    fn read_user_pub(&mut self, human: &Human) -> Result<Vec<u8>, approver::PubReadError>;
    /// Put the bundle in a new pipe, wipe it, put `launcher` (the frame
    /// `pezate-setup-launcher/1`) in another pipe on fd 3, clear
    /// `FD_CLOEXEC` on the lock and on fd 3 and execute
    /// `pezate-config-apply --from-setup` with the bundle's pipe on fd 0
    /// and [`crate::LOCK_FD_ENV`], and `SUDO_UID` when `sudo_uid` is
    /// given (the uid [`check_sudo`] accepted). With `draw` (the
    /// draw-only role is ready, [`crate::draw::Started::Ready`]), the
    /// launcher's end of the role's socket is kept open across the
    /// execve(2) as well: moved to 10 or above, `FD_CLOEXEC` cleared on
    /// exactly that descriptor, and its number passed as
    /// `--draw-fd <n>` after `--from-setup`. Returns only on failure
    /// (`bundle_too_large`, `handoff_failed`); the caller then stops the
    /// role.
    fn hand_off(
        &mut self,
        bundle: Secret,
        term: Option<&str>,
        sudo_uid: Option<u32>,
        launcher: &[u8],
        draw: bool,
    ) -> &'static str;
    /// A line on stdout.
    fn say(&mut self, line: &str);
    /// A paragraph of the approval key step on stdout, shown in the
    /// language and wrapped to the terminal's width
    /// ([`crate::texts::step_text`]). The step's empty lines and its
    /// heading go through [`Host::say`].
    fn say_step(&mut self, line: &str);
    /// The language value, once it has passed [`args::parse`]: from then
    /// on the lines said (and the last lines) may be shown in that
    /// language ([`crate::texts`]). Nothing else depends on it.
    fn set_language(&mut self, _lang: &'static str) {}
}

/// How the run ended without the hand-off.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// Refused or failed with this code.
    Refused(&'static str),
    /// The marker exists: [`ALREADY_DONE_LINE`] was printed.
    AlreadyDone,
    /// The front stopped with this reason.
    Stopped(String),
    /// The front stopped with this reason (the first `String`) after the
    /// root had refused with this code because the AI role could not be
    /// started or confirmed not dumpable. The front runs as the user and
    /// picks its reason, so the root's own code is kept in the record.
    StoppedAfterRefusal(String, &'static str),
    /// The front stopped with the reason [`ctl::AI_REFUSED`], and this
    /// detail when it passed [`ctl::parse_stop`]
    /// ([`crate::aistop::stopped_line`]).
    AiRefused(Option<ctl::AiDetail>),
}

impl End {
    /// The exit status.
    pub fn exit_code(&self) -> u8 {
        match self {
            End::Refused(c) => crate::exit_code(c),
            End::AlreadyDone => crate::exit_code("setup_already_done"),
            End::Stopped(_) | End::StoppedAfterRefusal(..) | End::AiRefused(_) => {
                crate::exit_code("setup_stopped")
            }
        }
    }
}

fn env_str<H: Host + ?Sized>(h: &H, name: &str) -> Result<Option<String>, &'static str> {
    match h.env(name) {
        None => Ok(None),
        Some(v) => v.into_string().map(Some).map_err(|_| "sudo_env_mismatch"),
    }
}

fn text(bytes: Vec<u8>) -> Result<String, &'static str> {
    String::from_utf8(bytes).map_err(|_| "accounts_unreadable")
}

/// Run the launcher. Returns only when there is no hand-off (a refusal, a
/// stop, the marker, or a failed exec).
pub fn run<H: Host + ?Sized>(h: &mut H, argv: &[OsString]) -> End {
    if h.harden().is_err() {
        return End::Refused("harden_failed");
    }
    // Every child would inherit such a descriptor, and each part refuses
    // to run with one: say so now rather than fail later with
    // inspect_failed.
    match h.inherited_fds() {
        Ok(fds) if fds.is_empty() => {}
        Ok(_) => {
            h.say(FDS_INHERITED_LINE);
            return End::Refused("fds_inherited");
        }
        Err(()) => return End::Refused("harden_failed"),
    }
    match checks(h, argv) {
        Err(e) => e,
        Ok(None) => End::AlreadyDone,
        Ok(Some(c)) => with_children(h, c),
    }
}

/// What the checks found.
struct Checked {
    lang: &'static str,
    setup: SetupUser,
    config: Option<Vec<u8>>,
    term: Option<String>,
    /// The uid sudo(8) named (after [`check_sudo`]; `None` for root's
    /// own shell).
    sudo_uid: Option<u32>,
    /// That person, when the approval key and the group may be offered.
    approver: Option<Human>,
}

fn checks<H: Host + ?Sized>(h: &mut H, argv: &[OsString]) -> Result<Option<Checked>, End> {
    let refuse = End::Refused;
    let lang = args::parse(argv).map_err(refuse)?;
    h.set_language(lang);
    if h.ids() != (0, 0) {
        return Err(refuse("not_root"));
    }
    if !h.terminals() {
        return Err(refuse("not_a_terminal"));
    }
    let paths = h.paths().clone();
    let passwd = h
        .read_root_file(&paths.passwd, ACCOUNTS_MAX)
        .map_err(|()| refuse("accounts_unreadable"))?
        .ok_or(refuse("accounts_unreadable"))?;
    let passwd = text(passwd).map_err(refuse)?;
    let uid = env_str(h, "SUDO_UID").map_err(refuse)?;
    let gid = env_str(h, "SUDO_GID").map_err(refuse)?;
    let user = env_str(h, "SUDO_USER").map_err(refuse)?;
    let human =
        check_sudo(uid.as_deref(), gid.as_deref(), user.as_deref(), &passwd).map_err(refuse)?;
    let term = h
        .env("TERM")
        .and_then(|t| t.into_string().ok())
        .filter(|t| args::term_ok(t));
    h.become_subreaper()
        .map_err(|()| refuse("subreaper_failed"))?;
    h.lock().map_err(refuse)?;
    if h.exists(&paths.marker)
        .map_err(|()| refuse("marker_unreadable"))?
    {
        h.say(ALREADY_DONE_LINE);
        return Ok(None);
    }
    // The approval key's place is looked at before any child starts, so
    // that a place pezate cannot use stops the setup before the person
    // spends time on it. A person refused, or a home that cannot be
    // walked with no link, gets no key step (the writer prints how to do
    // it by hand).
    let sudo_uid = human.as_ref().map(|x| x.uid);
    let person = human.as_ref().map(|x| x.name.clone());
    let mut existing = false;
    let approver = match human.filter(|x| approver_refusal(x).is_none()) {
        None => None,
        Some(a) => {
            // Without ssh-keygen the key step cannot finish: stop now,
            // before any child starts.
            if !h.ssh_keygen_ok() {
                h.say(approver::KEY_NO_SSH_KEYGEN_LINE);
                return Err(refuse("approval_key_no_ssh_keygen"));
            }
            match h.key_state(&a) {
                Ok(KeyState::Neither) => Some(a),
                Ok(KeyState::Both) => {
                    existing = true;
                    Some(a)
                }
                Ok(_) => {
                    h.say(approver::KEY_UNUSABLE_LINE);
                    return Err(refuse("approval_key_unusable"));
                }
                Err(()) => None,
            }
        }
    };
    let config = h.read_config(&paths.config, CONFIG_MAX).map_err(refuse)?;
    let group = h
        .read_root_file(&paths.group, ACCOUNTS_MAX)
        .map_err(|()| refuse("accounts_unreadable"))?
        .ok_or(refuse("accounts_unreadable"))?;
    let group = text(group).map_err(refuse)?;
    // The person's name on exactly one passwd line: usermod(8) and
    // initgroups(3) find the person by name.
    let accounts = check_setup_user_at(&passwd, &group).and_then(|s| {
        person
            .as_deref()
            .map_or(Ok(()), |name| check_person_unique(&passwd, name))
            .map(|()| s)
    });
    let setup = match accounts {
        Ok(s) => s,
        Err(e) => {
            if let Some(line) = e.line() {
                h.say(&line);
            }
            return Err(refuse(e.code));
        }
    };
    match h.remaining(setup.uid) {
        Ok(0) => {}
        Ok(_) => return Err(refuse("setup_user_running")),
        Err(()) => return Err(refuse("setup_user_running")),
    }
    // A pair that is already there must have a passphrase, be closed to
    // group and others and not be a security key's: looked at now, before
    // any setup part starts and before the person is asked anything, and
    // again in the key step. The key is never changed here.
    if let Some(a) = approver.as_ref().filter(|_| existing) {
        existing_key_usable(h, a)?;
        if let Ok(bytes) = h.read_user_pub(a) {
            if approver::pubkey_line(&bytes).is_some_and(|l| approver::is_security_key(&l)) {
                h.say(approver::KEY_KIND_LINE);
                return Err(refuse("approval_key_kind_not_supported"));
            }
        }
    }
    Ok(Some(Checked {
        lang,
        setup,
        config,
        term,
        sudo_uid,
        approver,
    }))
}

/// End with `code` after a `keypass` or `keydrop` child that did not do
/// its work, with [`approver::KEY_FAILED_LINE`] for `approval_key_failed`.
fn key_refused<H: Host + ?Sized>(h: &mut H, code: &'static str) -> End {
    if code == "approval_key_failed" {
        h.say_reason(approver::KEY_FAILED_LINE);
    }
    End::Refused(code)
}

/// The checks of a pair that was already there, by its private key: no
/// permission bit for group or others ([`approver::KEY_OPEN_LINE`]),
/// and a passphrase ([`approver::KEY_EXISTING_NO_PASSPHRASE_LINE`]).
/// Nothing is changed or deleted, whatever is found.
fn existing_key_usable<H: Host + ?Sized>(h: &mut H, a: &Human) -> Result<(), End> {
    match h.private_key_closed(a) {
        Ok(true) => {}
        Ok(false) => {
            h.say_reason(approver::KEY_OPEN_LINE);
            return Err(End::Refused("approval_key_unusable"));
        }
        Err(()) => {
            h.say_reason(approver::KEY_UNUSABLE_LINE);
            return Err(End::Refused("approval_key_unusable"));
        }
    }
    match h.run_keypass(a) {
        Ok(Passphrase::Set) => Ok(()),
        Ok(Passphrase::Empty) => {
            h.say_reason(approver::KEY_EXISTING_NO_PASSPHRASE_LINE);
            Err(End::Refused("approval_key_no_passphrase"))
        }
        Err(code) => Err(key_refused(h, code)),
    }
}

/// Make the new key: ssh-keygen asks the person for the passphrase on
/// the terminal, and the key it made is then asked for with the empty
/// passphrase ([`Host::run_keypass`]). A key that has none is deleted by
/// the person's own child ([`Host::run_keydrop`]), which is given the
/// device and inode both files had right after ssh-keygen ended and
/// deletes only those; root then looks that both names are gone, and
/// ssh-keygen asks again, [`approver::KEY_TRIES`] times in all. Returns
/// the private key's device and inode.
fn make_key<H: Host + ?Sized>(h: &mut H, a: &Human) -> Result<(u64, u64), End> {
    let mut attempt = 1;
    loop {
        key_child(h, a, KeyMode::Create)?;
        // The pair ssh-keygen just made, by device and inode.
        let Ok(private) = h.private_key_id(a) else {
            h.say_reason(approver::KEY_UNUSABLE_LINE);
            return Err(End::Refused("approval_key_unusable"));
        };
        let public = h.public_key_id(a);
        match h.run_keypass(a) {
            Ok(Passphrase::Set) => {
                // A key with a passphrase now stays, whatever comes next.
                h.set_key_kept(true);
                return Ok(private);
            }
            Ok(Passphrase::Empty) => {}
            Err(code) => return Err(key_refused(h, code)),
        }
        let not_deleted = |h: &mut H| {
            h.say_reason(approver::KEY_NOT_DELETED_LINE);
            End::Refused("approval_key_failed")
        };
        let Ok(public) = public else {
            return Err(not_deleted(h));
        };
        match h.run_keydrop(a, KeyIds { private, public }) {
            Ok(KeyDrop::Done) => {}
            Ok(KeyDrop::NotOurs) => {
                h.say_reason(approver::KEY_REPLACED_LINE);
                return Err(End::Refused("approval_key_mismatch"));
            }
            Ok(KeyDrop::Failed) | Err("approval_key_failed") => return Err(not_deleted(h)),
            Err(code) => return Err(End::Refused(code)),
        }
        if h.key_state(a) != Ok(KeyState::Neither) {
            return Err(not_deleted(h));
        }
        if attempt >= approver::KEY_TRIES {
            h.say_reason(approver::KEY_NO_PASSPHRASE_STOP_LINE);
            return Err(End::Refused("approval_key_no_passphrase"));
        }
        attempt += 1;
        // A paragraph of its own under what ssh-keygen printed.
        h.say("");
        h.say_step(&approver::key_retry_line(attempt));
    }
}

/// The approval key step (see [`approver`]): run the key child (a new
/// key is made with a passphrase, [`make_key`], then checked with
/// `ssh-keygen -y` like an existing one, which must have a passphrase
/// too, [`existing_key_usable`]),
/// read the public key, check it against what `-y` printed. The private
/// key's device and inode are taken right after ssh-keygen made it (or,
/// for an existing pair, before `-y`) and must be the same after the
/// public key was read: a private key and `.pub` swapped together for
/// another matching pair, and still swapped when the public key has been
/// read, stop the setup
/// ([`approver::KEY_REPLACED_LINE`]). Returns `<type> <base64>`; on any
/// failure the setup ends and nothing is written.
fn key_step<H: Host + ?Sized>(h: &mut H, a: &Human) -> Result<String, End> {
    let unusable = |h: &mut H| {
        h.say_reason(approver::KEY_UNUSABLE_LINE);
        End::Refused("approval_key_unusable")
    };
    // The screen was just cleared: the step's heading comes first, then
    // each paragraph after an empty line.
    h.say(&approver::key_step_heading());
    h.say("");
    h.say_step(approver::KEY_STEP_HEADING);
    let mode = match h.key_state(a) {
        Ok(KeyState::Neither) => KeyMode::Create,
        Ok(KeyState::Both) => KeyMode::Check,
        _ => return Err(unusable(h)),
    };
    // The private key that -y reads next, by device and inode.
    let id = if mode == KeyMode::Create {
        h.say("");
        h.say_step(approver::KEY_CREATE_LINE);
        h.say("");
        h.say_step(approver::KEY_PASSPHRASE_LINE);
        h.say("");
        // A key press made while the proposal was on the screen must not
        // reach ssh-keygen's question as an empty passphrase: drop what
        // was typed ahead, then wait for the person.
        h.flush_input();
        let mut prompt = approver::KEY_READY_PROMPT;
        let mut typed = 0;
        loop {
            match h.wait_for_enter(prompt) {
                Waited::Enter => break,
                Waited::End => {
                    // End the prompt's line, so the stop line starts on
                    // its own.
                    h.say("");
                    return Err(End::Stopped(KEY_READY_CANCELLED.to_string()));
                }
                // Something was typed at the pause (a passphrase meant
                // for ssh-keygen, perhaps). It was not shown and is
                // gone; ask for Enter alone.
                Waited::Typed => {
                    typed += 1;
                    if typed >= approver::KEY_READY_TRIES {
                        return Err(End::Stopped(KEY_READY_TOO_MANY.to_string()));
                    }
                    prompt = approver::KEY_READY_TYPED_PROMPT;
                    // Asked again as a paragraph of its own.
                    h.say("");
                }
            }
        }
        let id = make_key(h, a)?;
        // The new pair is checked as an existing one is: a .pub that
        // another process of the person put there meanwhile is not the
        // one registered.
        h.say("");
        h.say_step(approver::KEY_RECHECK_LINE);
        id
    } else {
        let Ok(id) = h.private_key_id(a) else {
            return Err(unusable(h));
        };
        // Once more: the pair may have been replaced since the early
        // look.
        existing_key_usable(h, a)?;
        h.say("");
        h.say_step(approver::KEY_CHECK_LINE);
        id
    };
    let derived = key_child(h, a, KeyMode::Check)?;
    let bytes = match h.read_user_pub(a) {
        Ok(b) => b,
        // The kernel has no openat2: the key cannot be read with the setup's checks, which
        // KEY_UNUSABLE_LINE would put on the files.
        Err(approver::PubReadError::NoOpenat2) => {
            h.say_reason(approver::KEY_NO_OPENAT2_LINE);
            return Err(End::Refused("approval_key_no_openat2"));
        }
        Err(approver::PubReadError::Unusable) => return Err(unusable(h)),
    };
    // Both files swapped together for another pair that matches: -y and
    // the .pub would agree, but the private key is another file.
    if h.private_key_id(a) != Ok(id) {
        // The key at that place is not the one made here.
        h.set_key_kept(false);
        h.say_reason(approver::KEY_REPLACED_LINE);
        return Err(End::Refused("approval_key_mismatch"));
    }
    let Some(line) = approver::pubkey_line(&bytes) else {
        return Err(unusable(h));
    };
    if approver::is_security_key(&line) {
        h.say_reason(approver::KEY_KIND_LINE);
        return Err(End::Refused("approval_key_kind_not_supported"));
    }
    let same = derived
        .as_deref()
        .and_then(approver::pubkey_line)
        .is_some_and(|d| approver::same_key(&line, &d));
    if !same {
        h.say_reason(approver::KEY_MISMATCH_LINE);
        return Err(End::Refused("approval_key_mismatch"));
    }
    Ok(line)
}

/// The stop reason when the person ends the terminal (end of file) at
/// [`approver::KEY_READY_PROMPT`]: the front's own code for that.
pub const KEY_READY_CANCELLED: &str = "cancelled";

/// The stop reason after [`approver::KEY_READY_TRIES`] lines in a row
/// that were not empty at [`approver::KEY_READY_PROMPT`]: the front's
/// own code for too many refused answers.
pub const KEY_READY_TOO_MANY: &str = "too_many_tries";

/// Run the key child once, then put the terminal back (ssh-keygen had
/// it) and drop what was typed ahead. What `-y` printed, for
/// [`KeyMode::Check`]. The screen is kept ([`Screen::Keep`]): the person
/// sees ssh-keygen's questions, the fingerprint it printed and the
/// launcher's lines of the step (from its heading on a cleared screen)
/// until the hand-off.
fn key_child<H: Host + ?Sized>(
    h: &mut H,
    a: &Human,
    mode: KeyMode,
) -> Result<Option<Vec<u8>>, End> {
    let printed = match h.run_key_child(a, mode) {
        Ok(d) => d,
        Err(code) => {
            let _ = h.restore_terminal(Screen::Keep);
            if code == "approval_key_failed" {
                h.say_reason(approver::KEY_FAILED_LINE);
            }
            return Err(End::Refused(code));
        }
    };
    if h.restore_terminal(Screen::Keep).is_err() {
        return Err(End::Refused("terminal_unwritable"));
    }
    Ok(printed)
}

/// Stop every child, put the terminal back and end with `end`. The
/// screen is cleared: the launcher's last lines follow, and nothing the
/// front left may stand beside them.
fn finish<H: Host + ?Sized>(h: &mut H, user: SetupUser, end: End) -> End {
    let stopped = stop_all(h, user);
    // Best effort: nothing is handed off after this.
    let _ = h.restore_terminal(Screen::Clear);
    match stopped {
        Err(code) => End::Refused(code),
        Ok(()) => {
            h.say(MANUAL_LINE);
            end
        }
    }
}

/// The front may refuse the facts (or stop for another reason) and exit
/// before the AI role is confirmed; the AI role check then fails because
/// of that. Look briefly for a stop the front already sent so that the
/// run ends with its reason, with `refused` (the root's own code) kept
/// beside it. Only [`ctl::STOP`] with a valid reason counts; anything
/// else (a bundle, nothing, a bad frame) ends with `refused` alone.
/// Nothing is exchanged with the AI role.
fn refused_or_stopped<H: Host + ?Sized>(h: &mut H, refused: &'static str) -> End {
    match h.front_recv(&[ctl::STOP], crate::STOP_PEEK_TIMEOUT) {
        Ok((tag, p)) if tag == ctl::STOP => match ctl::parse_stop(p.as_ref()) {
            Some(stop) => End::StoppedAfterRefusal(stop.reason, refused),
            None => End::Refused(refused),
        },
        _ => End::Refused(refused),
    }
}

/// Replace the AI role, as the front asked ([`ctl::AI_AGAIN`]): the old
/// one is stopped and gone, and the front the only process of the
/// setup user, before the new one starts; the new one is checked as the
/// first was before the front gets its socket. No two AI roles are ever
/// alive at once, and the root reads nothing of either.
fn renew_ai<H: Host + ?Sized>(h: &mut H, user: SetupUser) -> Result<(), &'static str> {
    h.stop_ai(user)?;
    h.new_ai_socket()?;
    h.start_ai(user)?;
    if !h.ai_not_dumpable(user) {
        return Err("dumpable_not_confirmed");
    }
    h.front_send_ai()
}

fn with_children<H: Host + ?Sized>(h: &mut H, c: Checked) -> End {
    let Checked {
        lang,
        setup: user,
        config,
        term,
        sudo_uid,
        approver,
    } = c;
    h.save_terminal();
    let facts = match h.run_inspect(user) {
        Ok(f) => f,
        Err(code) => return finish(h, user, End::Refused(code)),
    };
    // Nothing the inspector left behind may meet the front before it is
    // not dumpable.
    if let Err(code) = stop_all(h, user) {
        let _ = h.restore_terminal(Screen::Clear);
        return End::Refused(code);
    }
    if let Err(code) = h.start_front(user, term.as_deref()) {
        return finish(h, user, End::Refused(code));
    }
    // The front reports that it cleared the dumpable attribute;
    // /proc must agree before the AI role exists.
    match h.front_recv(&[ctl::DUMPABLE], crate::DUMPABLE_TIMEOUT) {
        Ok((_, p)) if p.as_ref() == ctl::PROTOCOL.as_bytes() => {}
        Ok(_) | Err(ctl::ReadError::Protocol) => {
            return finish(h, user, End::Refused("protocol_error"));
        }
        Err(_) => return finish(h, user, End::Refused("dumpable_not_confirmed")),
    }
    if !h.front_not_dumpable(user) {
        return finish(h, user, End::Refused("dumpable_not_confirmed"));
    }
    if let Err(code) = h.front_send(lang, &facts, config.as_deref()) {
        return finish(h, user, End::Refused(code));
    }
    drop(facts);
    drop(config);
    if let Err(code) = h.start_ai(user) {
        let end = refused_or_stopped(h, code);
        return finish(h, user, end);
    }
    if !h.ai_not_dumpable(user) {
        let end = refused_or_stopped(h, "dumpable_not_confirmed");
        return finish(h, user, end);
    }
    // The whole conversation has FRONT_TIMEOUT from here, however
    // often the AI role is replaced.
    let until = std::time::Instant::now() + crate::FRONT_TIMEOUT;
    let mut wait = crate::FRONT_TIMEOUT;
    let mut renewed = 0usize;
    let bundle = loop {
        let got = h.front_recv(&[ctl::BUNDLE, ctl::STOP, ctl::AI_AGAIN], wait);
        match got {
            Ok((tag, p)) if tag == ctl::AI_AGAIN && p.is_empty() => {
                renewed += 1;
                if renewed > crate::AI_RENEW_MAX {
                    return finish(h, user, End::Refused("protocol_error"));
                }
                if let Err(code) = renew_ai(h, user) {
                    return finish(h, user, End::Refused(code));
                }
                wait = until.saturating_duration_since(std::time::Instant::now());
                continue;
            }
            other => break other,
        }
    };
    let bundle = match bundle {
        Ok((tag, p)) if tag == ctl::BUNDLE && !p.is_empty() => p,
        Ok((tag, p)) if tag == ctl::STOP => {
            let end = match ctl::parse_stop(p.as_ref()) {
                Some(stop) if stop.reason == ctl::AI_REFUSED => End::AiRefused(stop.ai),
                Some(stop) => End::Stopped(stop.reason),
                None => End::Refused("protocol_error"),
            };
            return finish(h, user, end);
        }
        Ok(_) | Err(ctl::ReadError::Protocol) => {
            return finish(h, user, End::Refused("protocol_error"));
        }
        Err(ctl::ReadError::Timeout) => return finish(h, user, End::Refused("front_timeout")),
        Err(_) => return finish(h, user, End::Refused("front_failed")),
    };
    // No unprivileged process may be alive when the root screen
    // shows; if one is, write nothing.
    if let Err(code) = stop_all(h, user) {
        drop(bundle);
        let _ = h.restore_terminal(Screen::Clear);
        return End::Refused(code);
    }
    // The terminal is put back now, for the key step or the root screen,
    // and the screen is cleared (scrolled up into the scrollback first):
    // the key step starts on a clean screen under its heading, and no
    // line the front left stands beside the key step's lines. Without a
    // key step the hand-off follows at once. The diff that
    // pezate-config-apply prints must be visible and complete: if the
    // terminal cannot be put back, write nothing.
    if h.restore_terminal(Screen::Clear).is_err() {
        drop(bundle);
        return End::Refused("terminal_unwritable");
    }
    // The key child starts only now: no process that touched the AI is
    // alive, and none starts again. No draw-only role is alive either:
    // ssh-keygen reads the passphrase on this terminal, and no other
    // process holds it meanwhile.
    let frame = match &approver {
        None => approver::launcher_frame(None),
        Some(a) => match key_step(h, a) {
            Ok(line) => approver::launcher_frame(Some((&line, &a.name))),
            Err(end) => {
                drop(bundle);
                // The key step's lines stay above; the launcher's last
                // lines then follow on a cleared screen, as after every
                // other stop.
                let _ = h.restore_terminal(Screen::Clear);
                return end;
            }
        },
    };
    let Some(frame) = frame else {
        drop(bundle);
        if approver.is_some() {
            let _ = h.restore_terminal(Screen::Clear);
        }
        return End::Refused("handoff_failed");
    };
    // The root screen starts here: whatever the front left on the
    // screen is cleared (scrolled up into the scrollback, with the key
    // step's lines and ssh-keygen's fingerprint) before
    // pezate-config-apply prints anything.
    if approver.is_some() && h.restore_terminal(Screen::Clear).is_err() {
        drop(bundle);
        return End::Refused("terminal_unwritable");
    }
    // The draw-only role: a new pezate-setup process that never talked
    // to the AI, started only now that none of the others is left and
    // the key step is over. When it is ready it is kept for the root
    // screen: pezate-config-apply takes its socket across the hand-off
    // and has it draw the review, read only; root still prints the last
    // check and asks itself. When it cannot be started the setup goes
    // on without it, in line form.
    let draw = match crate::draw::start(h, user, lang, term.as_deref()) {
        Ok(crate::draw::Started::LineForm) => false,
        // The terminal was put back and cleared: one line, a paragraph
        // of its own, before the root screen.
        Ok(crate::draw::Started::Fallback) => {
            h.say(crate::draw::FALLBACK_LINE);
            h.say("");
            false
        }
        Ok(crate::draw::Started::Ready) => true,
        Err(code) => {
            drop(bundle);
            let _ = h.restore_terminal(Screen::Clear);
            return End::Refused(code);
        }
    };
    let code = h.hand_off(bundle, term.as_deref(), sudo_uid, frame.as_bytes(), draw);
    // Only on failure: the role is stopped before the last lines.
    if draw {
        if let Err(stop) = crate::draw::stop(h, user) {
            return End::Refused(stop);
        }
    }
    End::Refused(code)
}
