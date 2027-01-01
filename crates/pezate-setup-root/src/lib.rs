// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-setup-root`: the root launcher of the first-time setup.
//!
//! The unprivileged `pezate` command executes, after the language screen,
//! exactly `/usr/bin/sudo -k -- /usr/libexec/pezate/pezate-setup-root
//! <lang>`. This program then:
//!
//! 0. first of all sets `RLIMIT_CORE` to 0 (soft and hard) and
//!    `PR_SET_DUMPABLE` to 0: it holds the bundle, and so the API key, in
//!    memory, so no core file may be written and no process of another
//!    uid may attach to it (`harden_failed` otherwise); then refuses
//!    when a descriptor above 2 that is not close-on-exec is open
//!    (`fds_inherited`, with [`FDS_INHERITED_LINE`]): every child would
//!    inherit it, and each part refuses to run with one. The workspace
//!    forbids `unsafe`, and rustix 0.38 has no `close_range(2)`, so the
//!    launcher cannot take hold of a descriptor it did not open to mark
//!    it close-on-exec; it says so instead of failing later with
//!    `inspect_failed`;
//! 1. accepts only that argv (one language value from a closed list) and
//!    refuses anything else ([`args`]);
//! 2. refuses unless it runs as root with a terminal on stdin and stdout;
//! 3. trusts no environment variable: it reads only `SUDO_UID`,
//!    `SUDO_GID`, `SUDO_USER` (checked again against `/etc/passwd`) and
//!    `TERM` (checked against a character rule), and starts every child
//!    with a cleared environment ([`account::check_sudo`]);
//! 4. becomes the child subreaper (`PR_SET_CHILD_SUBREAPER`), takes the
//!    lock [`Paths::lock`], and stops with [`ALREADY_DONE_LINE`] when the
//!    setup marker exists (nothing is written, no child is started);
//! 5. checks the system user `pezate-setup` ([`account::check_setup_user`])
//!    and that it runs no process;
//! 6. starts, each lowered to `pezate-setup` by the helper
//!    `pezate-setup-lower` ([`lower`]): the inspector (facts on a pipe),
//!    then the front (control socket, [`ctl`]), and, only after the front
//!    has reported that it is not dumpable, the AI role;
//! 7. while the front asks for it (the person went back from the page
//!    of the changes, after the facts were sent; at most
//!    [`AI_RENEW_MAX`] times), replaces the AI role: stops it and waits
//!    for it, checks that the front is the only `pezate-setup` process
//!    left, starts a new AI role on a new socket pair, checks it as the
//!    first, and only then gives the front its end ([`ctl`], item 5);
//!    then receives the bundle (or a stop reason) from the front, kills
//!    every child, waits until no child is left and checks `/proc` that no
//!    `pezate-setup` process remains ([`stop`]); if one remains it writes
//!    nothing;
//! 8. restores the terminal (after clearing `O_NONBLOCK` on fd 0 to 2;
//!    any failure refuses with `terminal_unwritable` and nothing is
//!    written) with [`terminal_clear`], which scrolls the screen up into
//!    the scrollback and clears it: the approval key step then starts on
//!    a clean screen under its heading ([`approver::key_step_heading`]), or the hand-off
//!    follows at once;
//! 9. for the person sudo named, when [`account::approver_refusal`]
//!    accepts them, runs the approval key child as that person (a new
//!    key is made and then checked with `ssh-keygen -y`, an existing one
//!    checked) and reads the public key only ([`approver`]; ssh-keygen
//!    and the fixed place were looked at already after item 4, so a
//!    missing ssh-keygen or a place that cannot be used stops the setup
//!    before any child starts), then restores the terminal again. A key
//!    without a passphrase is not used: an existing one stops the setup
//!    (looked at already after item 5, before any setup part starts), a
//!    new one is deleted by a child that runs as the person, and
//!    ssh-keygen asks again ([`approver`], "The passphrase"), unless it
//!    is the third such key. Before the first run that makes a key, the
//!    launcher drops typed-ahead input and waits for Enter
//!    ([`approver::KEY_READY_PROMPT`]; end of file stops as `cancelled`).
//!    The line is read with echo off and nothing typed on it is kept
//!    ([`pause`]); a line that is not empty is asked again
//!    ([`approver::KEY_READY_TYPED_PROMPT`]), and the third one stops as
//!    `too_many_tries`.
//!    After each ssh-keygen run the
//!    terminal is put back with [`TERMINAL_RESTORE`] (the screen is
//!    kept); after the step, with [`terminal_clear`], before the hand-off,
//!    and also when the step stops, before the launcher's last lines;
//! 10. on a terminal that can show full-screen pages, after the key
//!     step (no other process holds the terminal while ssh-keygen reads
//!     the passphrase), starts the draw-only role ([`draw`]): a new
//!     `pezate-setup` process that never talked to the AI, started only
//!     when no other `pezate-setup` process is left, and counted again
//!     once it says it is ready (it must be the only one). When it
//!     cannot be started it is stopped, with the same checks as in item
//!     7 and the terminal put back, and the setup goes on without it;
//! 11. executes `/usr/sbin/pezate-config-apply --from-setup` with the
//!     bundle on fd 0 (a pipe), the frame `pezate-setup-launcher/1` on
//!     fd 3 (a pipe; [`approver::launcher_frame`]), the setup lock kept
//!     open across the exec ([`LOCK_FD_ENV`]), and the `SUDO_UID` checked
//!     in item 3 (when sudo named a human). With a ready draw-only role,
//!     the launcher's end of its socket is kept open across the exec as
//!     well (at 10 or above, `FD_CLOEXEC` cleared on exactly that
//!     descriptor), its number passed as `--draw-fd <n>`: the writer has
//!     the role show the review, read only, stops it and asks itself
//!     ([`draw`]). When the exec fails, the role is stopped.
//!
//! # The lock across the hand-off
//!
//! The lock descriptor is close-on-exec until just before the exec into
//! `pezate-config-apply`; then `FD_CLOEXEC` is cleared on it, so the
//! writer inherits the open file description that holds the `flock`, and
//! no second setup can start between the hand-off and the write. Its
//! number is passed as `PEZATE_SETUP_LOCK_FD=<n>` ([`LOCK_FD_ENV`]).
//!
//! `pezate-config-apply --from-setup` must take the same lock itself, as
//! it may be run without `pezate-setup-root`. flock(2): the lock belongs
//! to the open file description, so a new `open` of [`Paths::lock`] by the
//! writer finds it taken by the inherited descriptor. The workspace
//! forbids `unsafe`, so the writer cannot turn the number into a
//! descriptor to call flock(2) on it. How it takes the lock:
//!
//! 1. it opens [`Paths::lock`] itself with no link (created 0600 if
//!    missing; a regular file of root, with no group or other bits);
//! 2. if `PEZATE_SETUP_LOCK_FD` is set, the number must be above 2 and
//!    `/proc/self/fd/<n>` must be the same file as its own open (`st_dev`
//!    and `st_ino`); otherwise it refuses (`lock_unsafe`);
//! 3. it takes `LOCK_EX | LOCK_NB` on its own open. If that succeeds,
//!    nothing else held the lock, and it holds it now;
//! 4. if that answers `EWOULDBLOCK`, the lock counts as its own only when
//!    step 2 found the variable's descriptor and `/proc/locks`
//!    (proc_locks(5)) shows an exclusive `FLOCK` lock on that file
//!    (device and inode) held by its own pid: this launcher took it, and
//!    execve(2) keeps the pid. Waiting lines (`->`) do not count.
//!    Otherwise, and when `/proc/locks` cannot be read, it refuses as
//!    busy (`setup_busy`).
//!
//! The number is a hint, never trusted on its own.
//!
//! # The terminal at the hand-off
//!
//! The front had the terminal and could have left hidden text, equal
//! colours, a scroll region, the alternate screen, a hidden cursor or
//! another character set behind, so that the diff `pezate-config-apply`
//! prints next would be invisible, or text that looks like the root's.
//! Right before the hand-off (and before the launcher's last lines after
//! a stop) the launcher writes [`terminal_clear`]: the fixed sequence
//! [`TERMINAL_RESET`], which ends by clearing the screen, with the
//! screen's lines first scrolled up into the scrollback. Nothing the
//! front wrote is then on the screen when the root screen starts. Between
//! the front's end and the hand-off only the approval key step runs (no
//! process that touched the AI is alive then); it starts on a screen
//! cleared with [`terminal_clear`], and after each ssh-keygen run the
//! launcher writes [`TERMINAL_RESTORE`], the same resets without the
//! clear (when the step stops, [`terminal_clear`] comes before the last
//! lines), so that the person sees ssh-keygen's questions and the
//! fingerprint it printed, which the root screen asks them to compare
//! (scrolled up, it stays in the scrollback). The launcher writes these
//! fixed sequences (console_codes(4)) rather than `ESC c` (RIS, full
//! reset): RIS differs between terminals, on some it also drops the
//! scrollback (the operator loses what the setup showed), and nothing
//! tells when it has settled; the fixed sequence is interpreted in order,
//! before the next byte. The sequence also resets the colour palette and
//! the default foreground and background colours (the xterm control
//! sequences OSC 104, OSC 110 and OSC 111, each ended by BEL), so a front
//! that set the default foreground to the background colour cannot hide
//! the diff after SGR 0. A terminal that does not know an OSC sequence
//! drops it up to the BEL. The Linux console's own palette sequence
//! (`ESC ] R`) is not sent, because it has no terminator and a terminal
//! that does not know it could take the following output as part of an
//! unterminated OSC string.
//!
//! The front never shares an open file description with the launcher:
//! its terminal descriptor is a new `open("/dev/tty", O_RDWR | O_NOCTTY |
//! O_CLOEXEC)`, made only when fd 0 is that controlling terminal (same
//! session by `tcgetsid`, same device as `tty_nr` in `/proc/self/stat`;
//! [`real::open_terminal`]), so `O_NONBLOCK` set by the front cannot cut
//! short the output after the hand-off.
//!
//! # Residual risk: the environment before `main`
//!
//! ld.so and glibc read the environment (`GLIBC_TUNABLES`, `LD_*`,
//! `MALLOC_*` and the like) before `main` runs, so the checks above come
//! too late for them. The launcher relies on sudo's `env_reset` (sudoers
//! default) for its own start; every child, the helper
//! `pezate-setup-lower` included, and `pezate-config-apply` are executed
//! with a cleared environment that holds `PATH` (and `TERM` after its
//! character rule, and [`LOCK_FD_ENV`] for the writer) only.
//!
//! It never parses the facts, the bundle or anything the AI wrote; it
//! checks their size only. The bundle (which may hold the API key) passes
//! through memory and pipes only, never through a file.
//!
//! Behaviour taken from the manual pages only: sudo(8) (`-k`, `--`, the
//! `SUDO_*` variables), prctl(2) (`PR_SET_CHILD_SUBREAPER`,
//! `PR_SET_DUMPABLE`, `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG`),
//! execve(2) (the dumpable attribute is reset to 1), proc(5) (the owner of
//! `/proc/<pid>` files is root when the process is not dumpable; the `Uid:`
//! line of `status`), kill(2), wait(2), setresuid(2), setgroups(2),
//! getrlimit(2), setrlimit(2), passwd(5), group(5), pipe(7), unix(7)
//! (`SCM_RIGHTS`), termios(3), tty(4), console_codes(4), open(2),
//! fcntl(2), flock(2), capabilities(7).

// The system-call traits answer `Err(())` on purpose: the caller maps
// each failure to one fixed refusal code and shows nothing else (no errno
// text reaches the terminal or the children).
#![allow(clippy::result_unit_err)]

pub mod account;
pub mod aistop;
pub mod approver;
pub mod args;
pub mod ctl;
pub mod draw;
pub mod flow;
pub mod last_lines;
pub mod lower;
pub mod pause;
pub mod procs;
pub mod real;
pub mod secret;
pub mod stop;
pub mod texts;

#[cfg(test)]
mod tests;

use std::time::Duration;

/// The line printed (on stdout) when the setup marker exists. The same
/// text as the `pezate` entry point and `pezate-config-apply
/// --from-setup`.
pub const ALREADY_DONE_LINE: &str = "pezate: a configuration already exists; to change it, \
     edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";

/// Printed (stdout) when the launcher was started with a descriptor
/// above 2 that is not close-on-exec. Nothing is written.
pub const FDS_INHERITED_LINE: &str = "pezate-setup-root: it was started with a file \
     descriptor open other than 0, 1 and 2, which every part of the setup would inherit; \
     nothing was written. Run pezate setup from a shell that holds no other descriptor \
     open (sudo closes them unless told otherwise).";

/// The line printed after any stop before the hand-off.
pub const MANUAL_LINE: &str =
    "pezate-setup-root: to configure by hand, edit /etc/pezate/pezate.toml and run: \
     sudo pezate-config-apply";

/// The bytes written to the terminal before the hand-off, in this order
/// (console_codes(4)):
///
/// - `ESC [ ? 1049 l`: leave the alternate screen, first, because leaving
///   it restores the saved cursor state (which carries attributes and the
///   character set) that the front may have saved;
/// - `SI`, `ESC ( B`: select G0, and G0 the default (ASCII) set;
/// - `ESC [ 0 m`: all attributes off (no hidden text, default colours);
/// - `ESC ] 104 BEL`, `ESC ] 110 BEL`, `ESC ] 111 BEL`: reset the colour
///   palette and the default foreground and background colours;
/// - `ESC [ r`: the scrolling region is the whole screen;
/// - `ESC [ ? 6 l`, `ESC [ ? 7 h`: origin mode off, autowrap on (so no
///   line end is cut off);
/// - `ESC [ ? 25 h`: show the cursor;
/// - `ESC [ H`, `ESC [ 2 J`: cursor home, clear the screen.
pub const TERMINAL_RESET: &[u8] =
    b"\x1b[?1049l\x0f\x1b(B\x1b[0m\x1b]104\x07\x1b]110\x07\x1b]111\x07\x1b[r\x1b[?6l\x1b[?7h\x1b[?25h\x1b[H\x1b[2J";

/// The bytes written to the terminal where the screen is kept: after
/// every ssh-keygen run of the approval key step, so that ssh-keygen's
/// questions, the fingerprint it prints when it makes a key and the
/// launcher's own lines of the step stay on the screen. The same resets
/// as [`TERMINAL_RESET`] in an order that leaves the cursor where it was,
/// and no clear (console_codes(4), and the xterm control sequences):
///
/// - `ESC 7` (DECSC): save the cursor first. Leaving the alternate
///   screen (the next one) also restores the cursor as DECRC does, on
///   the normal screen too on xterm-like terminals; without this save it
///   went back to a position saved long before (or home), and the
///   following lines overwrote earlier ones;
/// - `ESC [ ? 1049 l`: leave the alternate screen;
/// - `ESC 7` (DECSC): save the cursor, so that the next two, which move
///   it home, do not make the following lines overwrite the screen;
/// - `ESC [ ? 6 l`, `ESC [ r`: origin mode off, the scrolling region the
///   whole screen;
/// - `ESC 8` (DECRC): the cursor back where it was (DECRC also puts back
///   the attributes, the character set and the origin mode saved with
///   it, so these are reset after it);
/// - `SI`, `ESC ( B`, `ESC [ 0 m`, `ESC ] 104 BEL`, `ESC ] 110 BEL`,
///   `ESC ] 111 BEL`, `ESC [ ? 7 h`, `ESC [ ? 25 h`: as in
///   [`TERMINAL_RESET`].
///
/// Origin mode may be left on by DECRC when the front set it; with the
/// scrolling region the whole screen it does not change where the text
/// goes. Before any screen of the root's own (the hand-off to
/// `pezate-config-apply`) and after a stop, [`terminal_clear`] is
/// written instead, so nothing the front left can stand on the screen
/// as root text.
pub const TERMINAL_RESTORE: &[u8] =
    b"\x1b7\x1b[?1049l\x1b7\x1b[?6l\x1b[r\x1b8\x0f\x1b(B\x1b[0m\x1b]104\x07\x1b]110\x07\x1b]111\x07\x1b[?7h\x1b[?25h";

/// The most lines [`terminal_clear`] scrolls up.
pub const SCROLL_MAX: u16 = 500;

/// How the terminal is put back ([`flow::Host::restore_terminal`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    /// [`terminal_clear`]: the screen is cleared.
    Clear,
    /// [`TERMINAL_RESTORE`]: what is on the screen stays.
    Keep,
}

/// The bytes written where the screen is cleared, for a screen of `rows`
/// lines (`TIOCGWINSZ`; `None` when unknown): [`TERMINAL_RESET`], with,
/// when `rows` is 1 to [`SCROLL_MAX`], the cursor first put on the last
/// line (`ESC [ <rows> ; 1 H`) and `rows` line feeds written before
/// `ESC [ H ESC [ 2 J`. The line feeds scroll every line on the screen up
/// and off it, so that what the approval key step showed (ssh-keygen's
/// fingerprint of the new key, which the root screen asks the person to
/// compare) is kept above in the terminal's scrollback, which `ESC [ 2 J`
/// alone does not do on every terminal. `ESC [ H ESC [ 2 J` follows in
/// every case, so the screen is empty even when the size the terminal
/// reports is wrong.
pub fn terminal_clear(rows: Option<u16>) -> Vec<u8> {
    const CLEAR: &[u8] = b"\x1b[H\x1b[2J";
    let head = &TERMINAL_RESET[..TERMINAL_RESET.len() - CLEAR.len()];
    let mut out = head.to_vec();
    if let Some(n) = rows.filter(|n| (1..=SCROLL_MAX).contains(n)) {
        out.extend_from_slice(format!("\x1b[{n};1H").as_bytes());
        out.extend(std::iter::repeat_n(b'\n', usize::from(n)));
    }
    out.extend_from_slice(CLEAR);
    out
}

/// The environment variable that tells `pezate-config-apply
/// --from-setup` the number of the inherited lock descriptor (see the
/// crate documentation, "The lock across the hand-off").
pub const LOCK_FD_ENV: &str = "PEZATE_SETUP_LOCK_FD";

/// The environment variable that tells `pezate-config-apply
/// --from-setup`, when the draw-only role's socket is handed over, the
/// terminal's size as `<columns>x<rows>`, read before the role was
/// started: the role held the terminal after that and could have set
/// its size, so the writer pages its last check by no more than this.
pub const DRAW_SIZE_ENV: &str = "PEZATE_SETUP_DRAW_SIZE";

/// `PATH` given to every child and to `pezate-config-apply`.
pub const CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// The system user the unprivileged setup parts run as, and its group.
pub const SETUP_USER: &str = "pezate-setup";
/// Its home directory, as the package's sysusers line creates it.
pub const SETUP_HOME: &str = "/";
/// Its shell, as the package's sysusers line creates it.
pub const SETUP_SHELL: &str = "/usr/sbin/nologin";
/// The system uid and gid range. A constant (Debian's range for
/// dynamically allocated system users, 100-999, see the Debian Policy
/// section 9.2.2); `/etc/login.defs` is not read.
pub const SYSTEM_IDS: std::ops::RangeInclusive<u32> = 100..=999;

/// `RLIMIT_NPROC` of every child (soft and hard). Counts the threads of
/// every `pezate-setup` process together (getrlimit(2)).
pub const CHILD_NPROC: u64 = 16;

/// The largest facts document read from the inspector.
pub const FACTS_MAX: usize = 256 * 1024;
/// The largest current `pezate.toml` read and passed to the front: the
/// writer's own limit (`pezate_config::MAX_BYTES`, which a test holds
/// equal), so that a file the writer would refuse stops here, before the
/// dialogue.
pub const CONFIG_MAX: usize = 256 * 1024;
/// The largest bundle carried to `pezate-config-apply` (64 KiB, the
/// limit of `pezate-setup-bundle/1`).
pub const BUNDLE_MAX: usize = 64 * 1024;
/// The largest `/etc/passwd` or `/etc/group` read.
pub const ACCOUNTS_MAX: usize = 4 * 1024 * 1024;

/// How long the inspector may run.
pub const INSPECT_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the front has to report that it is not dumpable, and the AI
/// role to become not dumpable.
pub const DUMPABLE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many times the front may have the AI role replaced
/// ([`ctl::AI_AGAIN`]): each new AI role is sent the facts and the key
/// once more. The front stops asking at the same number
/// (`pezate_setup_front::AI_RENEW_MAX`); one more is `protocol_error`.
pub const AI_RENEW_MAX: usize = 3;

/// How long the launcher waits for the draw-only role's first frame
/// before it prints [`draw::OPENING_LINE`] (the wait goes on, up to
/// [`DUMPABLE_TIMEOUT`] in all).
pub const DRAW_NOTICE_AFTER: Duration = Duration::from_secs(1);
/// How long the draw-only role has, after it was sent the terminal, to
/// say that it can show the pages ([`draw::READY`]).
pub const DRAW_READY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the whole conversation in the front may take.
pub const FRONT_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// How long to look for a stop the front already sent, when the AI role
/// could not be started or confirmed not dumpable.
pub const STOP_PEEK_TIMEOUT: Duration = Duration::from_secs(1);
/// How long one round of the stop sequence may wait for children to go.
pub const REAP_TIMEOUT: Duration = Duration::from_secs(5);
/// Rounds of kill, sweep, wait and check before `setup_child_survived`.
pub const STOP_ROUNDS: usize = 3;

/// The fixed paths. Production values in [`Paths::production`]; tests
/// build their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    /// The helper that lowers itself and executes one part.
    pub lower: String,
    /// The inspector.
    pub inspect: String,
    /// The front (terminal dialogue).
    pub front: String,
    /// The AI role.
    pub ai: String,
    /// The draw-only role ([`draw`]).
    pub draw: String,
    /// The root writer executed at the end.
    pub config_apply: String,
    /// The setup marker (written by `pezate-config-apply`).
    pub marker: String,
    /// The current configuration. Passed to the front only when it is
    /// readable by group and others (mode bits `0o044`, as the package
    /// installs it, `0644`; the rule of `pezate-config-apply`, which
    /// refuses any other mode as `config_invalid`): then the front learns
    /// nothing that any local user could not read. By design it never holds a secret (`pezate-config`:
    /// secrets live in their own files, and `notify.slack_webhook` is
    /// refused unless empty); a file closed to others is refused as
    /// `config_not_public`, since root does not parse it to find out.
    pub config: String,
    /// The account databases.
    pub passwd: String,
    /// The group database.
    pub group: String,
    /// The lock that keeps two setups apart.
    pub lock: String,
    /// The process file system.
    pub proc: String,
    /// ssh-keygen(1), run by the key child as the person.
    pub ssh_keygen: String,
}

impl Paths {
    /// The installed paths.
    pub fn production() -> Paths {
        Paths {
            lower: "/usr/libexec/pezate/pezate-setup-lower".into(),
            inspect: "/usr/libexec/pezate/pezate-setup-inspect".into(),
            front: "/usr/libexec/pezate/pezate-setup-front".into(),
            ai: "/usr/libexec/pezate/pezate-setup-ai".into(),
            draw: "/usr/libexec/pezate/pezate-setup-draw".into(),
            config_apply: "/usr/sbin/pezate-config-apply".into(),
            marker: "/etc/pezate/polkit-applied".into(),
            config: "/etc/pezate/pezate.toml".into(),
            passwd: "/etc/passwd".into(),
            group: "/etc/group".into(),
            lock: "/run/pezate-setup.lock".into(),
            proc: "/proc".into(),
            ssh_keygen: "/usr/bin/ssh-keygen".into(),
        }
    }
}

/// The codes and their exit statuses (20 to 31, 36 and 37). They do not
/// overlap with `pezate-config-apply`'s (1 to 19, 32, and 33 to 35 of
/// its `--auto-policy`), whose status is the final one after the
/// hand-off, nor with the `pezate` entry point's (0 to 6).
/// Printed as `pezate-setup-root: refused: <code>`.
pub const CODES: &[(&str, u8)] = &[
    ("usage", 20),
    ("not_root", 21),
    ("not_a_terminal", 22),
    ("sudo_env_mismatch", 23),
    ("setup_already_done", 24),
    ("setup_busy", 25),
    ("setup_user_invalid", 26),
    ("setup_user_running", 26),
    ("config_unreadable", 27),
    ("config_not_public", 27),
    ("marker_unreadable", 27),
    ("accounts_unreadable", 27),
    ("approval_key_unusable", 27),
    ("approval_key_no_ssh_keygen", 27),
    ("approval_key_no_openat2", 27),
    ("approval_key_mismatch", 27),
    ("approval_key_failed", 28),
    ("child_failed", 28),
    ("inspect_failed", 28),
    ("facts_too_large", 28),
    ("front_failed", 28),
    ("dumpable_not_confirmed", 28),
    ("protocol_error", 28),
    ("front_timeout", 28),
    ("subreaper_failed", 28),
    ("harden_failed", 28),
    ("fds_inherited", 28),
    ("lock_unsafe", 25),
    ("setup_stopped", 29),
    ("setup_child_survived", 30),
    ("handoff_failed", 31),
    ("bundle_too_large", 31),
    ("terminal_unwritable", 31),
    ("approval_key_no_passphrase", 36),
    ("approval_key_kind_not_supported", 37),
];

/// The exit status of `code`; 28 (`child_failed`) for an unknown code.
pub fn exit_code(code: &str) -> u8 {
    CODES
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(28, |(_, n)| *n)
}
