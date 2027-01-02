// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approval key and the `pezate-admin` group (the launcher's side).
//!
//! After every `pezate-setup` child has been stopped and the terminal put
//! back, and only for the person sudo(8) named (`SUDO_UID`, checked
//! against `/etc/passwd` by [`crate::account::check_sudo`] and then by
//! [`crate::account::approver_refusal`]):
//!
//! 1. the launcher looks at the one fixed place in that person's home,
//!    `<home>/.config/pezate/` ([`KEY_DIR`]): the private key
//!    [`KEY_NAME`] and the public key [`PUB_NAME`]. It never opens the
//!    private key; it only reads its type with `fstatat(...,
//!    AT_SYMLINK_NOFOLLOW)`. Both missing: a new key is made. Both regular
//!    files: the pair is checked. Anything else (only one of them, a
//!    link, another kind of file) stops the setup with
//!    [`KEY_UNUSABLE_LINE`] and nothing is written;
//! 2. the key child (`pezate-setup-lower keygen` or `keycheck`, lowered
//!    to the person's uid and primary gid with no supplementary group,
//!    see [`crate::lower`]) runs `/usr/bin/ssh-keygen` with fixed
//!    arguments ([`keygen_args`], [`keycheck_args`]): `-t ed25519` with
//!    no `-N`, so ssh-keygen asks for the passphrase itself, on the
//!    terminal, and pezate never sees it; or `-y`, which prints the
//!    public key of the private key (asking for its passphrase if it has
//!    one) on a pipe to the launcher. A new key is then checked with `-y`
//!    too ([`KEY_RECHECK_LINE`]; the passphrase is asked again), so that
//!    a `.pub` put there by another process of the person between the
//!    two is not registered. The private key's device and inode are
//!    taken right after it was made (or, for an existing pair, before
//!    `-y`) and checked again after the public key was read, so that a
//!    swap of both files for another matching pair that is still in place
//!    when the public key has been read stops the setup with
//!    [`KEY_REPLACED_LINE`] (a swap undone before that is not seen). ssh-keygen(1) is the only program that
//!    reads the private key; pezate does not;
//! 3. root reads the public key only ([`crate::real::read_user_pub`]):
//!    the home is opened from `/` with no link in any component (a link
//!    anywhere on the way, also above the home, is refused), then
//!    `.config` and `.config/pezate` each below the one before with no
//!    link; the home and these two must each be a directory owned by the
//!    person and not writable by group or others (the directories above
//!    the home are not checked for their owner). The file is first
//!    opened with `O_PATH | O_NOFOLLOW` (open(2): the file itself is not
//!    opened), and `fstat` and `fstatfs` must show a regular file of the
//!    person, not writable by group or others, at most [`PUBKEY_MAX`]
//!    bytes, not on a FUSE file system; only then is it opened again
//!    with `O_RDONLY | O_NONBLOCK | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC` and
//!    must be the same file. A link, a FIFO, a device or a file served
//!    by FUSE is refused before it is opened for reading. Both opens
//!    carry `RESOLVE_NO_XDEV`; where the kernel has no openat2(2)
//!    (`ENOSYS`), the setup stops with [`KEY_NO_OPENAT2_LINE`];
//! 4. the line must be one `ssh-ed25519` or `sk-ssh-ed25519@openssh.com`
//!    key ([`pubkey_line`]); its type and key must be those `ssh-keygen
//!    -y` printed ([`same_key`]), or the setup stops with
//!    [`KEY_MISMATCH_LINE`];
//! 5. the type and key (never the comment) go to `pezate-config-apply
//!    --from-setup` on fd 3 in the frame [`launcher_frame`]; the writer
//!    shows the fingerprint, asks `y`, and only then registers it and
//!    adds the person to `pezate-admin`.
//!
//! Two checks are first made early, before any child starts, so that a
//! setup that cannot finish stops before the person spends time on it:
//! `/usr/bin/ssh-keygen` must be a regular file of root, not writable by
//! group or others, and executable (`fstatat(..., AT_SYMLINK_NOFOLLOW)`;
//! otherwise [`KEY_NO_SSH_KEYGEN_LINE`]), and the
//! fixed place must hold both files or neither (item 1; otherwise
//! [`KEY_UNUSABLE_LINE`]). The place is looked at again before the key
//! child starts.
//!
//! # The passphrase
//!
//! pezate does not use an approval key without a passphrase, and it
//! never reads or holds one. Whether a key has one is asked of
//! ssh-keygen, as the person: the child `pezate-setup-lower keypass`
//! (lowered like the key child, and in a session of its own with no
//! controlling terminal) executes `/usr/bin/ssh-keygen -y -P '' -f
//! <key>` ([`keypass_args`]) with `PATH` as its whole environment (so
//! without `SSH_AUTH_SOCK`, `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`,
//! `DISPLAY` and `WAYLAND_DISPLAY`) and `/dev/null` as fd 0, 1 and 2,
//! and is killed with its process group after [`KEYPASS_TIMEOUT`]. Exit
//! status 0 means the key opened with the empty passphrase
//! ([`keypass_result`]). Root does not open the private key.
//!
//! - A pair that is already there is checked so twice: early, before
//!   any setup part starts, and again right before `ssh-keygen -y`. Its
//!   private key must also have no permission bit for group or others
//!   ([`KEY_OPEN_LINE`]), and its public key must not be a security
//!   key's ([`KEY_KIND_LINE`]). Without a passphrase the setup stops
//!   with [`KEY_EXISTING_NO_PASSPHRASE_LINE`]; the person's key is never
//!   changed or deleted, and `ssh-keygen -p` is not run for them.
//! - A key ssh-keygen just made is checked right after. With an empty
//!   passphrase, the child `pezate-setup-lower keydrop` deletes it, as
//!   the person and only when both names still hold the files this run
//!   made (their device and inode, taken right after ssh-keygen ended;
//!   [`crate::real::drop_key`]), [`key_retry_line`] is printed and
//!   ssh-keygen asks again, [`KEY_TRIES`] times in all; then
//!   [`KEY_NO_PASSPHRASE_STOP_LINE`]. Root deletes nothing in the
//!   person's home. Before the first ssh-keygen run that makes a key, the
//!   launcher drops what was typed ahead and waits for Enter
//!   ([`KEY_READY_PROMPT`]), so that no key press made earlier reaches
//!   ssh-keygen's question. The pause is read with echo off
//!   ([`crate::pause`]): a passphrase typed there by mistake is not
//!   shown, is not kept and is asked for again as Enter alone
//!   ([`KEY_READY_TYPED_PROMPT`]), [`KEY_READY_TRIES`] times in all.
//!
//! When there is no such person (root's own shell, `SUDO_UID=0`) or the
//! person is refused, the frame carries no key and no user, and the
//! writer prints how to do both by hand.
//!
//! Behaviour taken from the manual pages only: ssh-keygen(1) (`-t`, `-C`,
//! `-f`, `-y`, `-P`, `-p`, the passphrase asked when `-N` is not given),
//! sudo(8),
//! passwd(5), open(2) (`O_PATH`), openat2(2) (`RESOLVE_NO_XDEV`,
//! `ENOSYS`), fstatat(2), statfs(2)
//! (`FUSE_SUPER_MAGIC`), pipe(7).

use std::time::Duration;

/// The directory of the approval key, below the person's home.
pub const KEY_DIR: &str = ".config/pezate";
/// The private key's file name (made and read by ssh-keygen only).
pub const KEY_NAME: &str = "approval_ed25519";
/// The public key's file name (ssh-keygen(1): the private key's name
/// with `.pub`).
pub const PUB_NAME: &str = "approval_ed25519.pub";
/// The comment of a new key (`-C`): no host or user name.
pub const KEY_COMMENT: &str = "pezate-approval";
/// The largest public key file read.
pub const PUBKEY_MAX: usize = 1024;
/// The format name of the frame on fd 3.
pub const LAUNCHER_SCHEMA: &str = "pezate-setup-launcher/1";
/// The largest frame on fd 3.
pub const LAUNCHER_MAX: usize = 4096;
/// How long ssh-keygen may wait for the person.
pub const KEY_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// `f_type` of a FUSE file system (statfs(2)).
pub const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// Printed (stdout) when `/usr/bin/ssh-keygen` is missing, not a regular
/// file of root that only root may change, or not executable, before any
/// child starts. Nothing is written.
pub const KEY_NO_SSH_KEYGEN_LINE: &str = "pezate-setup-root: /usr/bin/ssh-keygen is missing, \
     is not a regular file of root that only root may change, or is not executable, so the \
     approval key cannot be made or checked; nothing was written. \
     Install the package openssh-client and run the setup again, \
     or do both steps by hand as in \"2. Allow yourself to approve\" of the getting-started \
     guide.";

/// Printed (stdout) when the fixed place holds only one of the two
/// files, or something that is not a regular file. Nothing is written.
pub const KEY_UNUSABLE_LINE: &str = "pezate-setup-root: ~/.config/pezate/approval_ed25519 and \
     approval_ed25519.pub must be two regular files, or both absent; nothing was written. \
     Move them away (pezate does not replace a key), then run the setup again.";

/// Printed when the public key cannot be read with the setup's checks because the kernel
/// lacks openat2(2) (it answered `ENOSYS`): the read needs
/// `RESOLVE_NO_XDEV`, which the fallback walk without openat2 cannot
/// give ([`crate::real::read_user_pub`]). Code `approval_key_no_openat2`.
pub const KEY_NO_OPENAT2_LINE: &str = "pezate-setup-root: this kernel does not have \
     openat2(2), so the approval key's public key cannot be read with the checks the setup \
     needs; no approval key was \
     registered and nothing was written. Do both steps by hand as in \"2. Allow yourself to \
     approve\" of the getting-started guide.";

/// Why [`crate::real::read_user_pub`] did not give the public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PubReadError {
    /// openat2(2) answered `ENOSYS` ([`KEY_NO_OPENAT2_LINE`]).
    NoOpenat2,
    /// Any other reason ([`KEY_UNUSABLE_LINE`]).
    Unusable,
}

/// Printed when the public key file is not the one of the private key.
pub const KEY_MISMATCH_LINE: &str = "pezate-setup-root: ~/.config/pezate/approval_ed25519.pub \
     is not the public key of ~/.config/pezate/approval_ed25519; it was not used and nothing \
     was written. Move both files away, or fix the pair by hand, then run the setup again.";

/// Printed when the private key is not the same file (device and inode)
/// after the public key was read as it was when ssh-keygen made it (or,
/// for an existing pair, before `ssh-keygen -y` read it).
pub const KEY_REPLACED_LINE: &str = "pezate-setup-root: ~/.config/pezate/approval_ed25519 \
     was replaced by another file while the setup was checking it; it was not used and \
     nothing was written. Run the setup again.";

/// Printed when ssh-keygen did not end with status 0 (stopped, a wrong
/// passphrase, too long a wait).
pub const KEY_FAILED_LINE: &str = "pezate-setup-root: ssh-keygen did not finish; no approval \
     key was registered and nothing was written. Run the setup again.";

/// The name of the approval key step, in its heading
/// ([`key_step_heading`]).
pub const STEP_KEY: &str = "Approval key";

/// The heading of the approval key step, its first line on a cleared
/// screen (no line of an earlier step is left above it):
/// `== Approval key ==`. The marks are not translated; the name is
/// ([`crate::texts::shown`]).
pub fn key_step_heading() -> String {
    format!("== {STEP_KEY} ==")
}

/// The first paragraph under [`key_step_heading`].
pub const KEY_STEP_HEADING: &str = "pezate setup: approval key step";

/// Printed before ssh-keygen makes a new key; [`KEY_PASSPHRASE_LINE`]
/// follows.
pub const KEY_CREATE_LINE: &str = "pezate setup: creating your approval key with ssh-keygen \
     as you (not as root), in ~/.config/pezate/approval_ed25519. pezate does not read the \
     private key or its passphrase (only ssh-keygen does).";

/// Printed after [`KEY_CREATE_LINE`].
pub const KEY_PASSPHRASE_LINE: &str = "Choose a passphrase for this key. You type it at every \
     approval, and pezate refuses an empty one. If you forget it, nobody can recover it: you \
     then make a new key and register it again (see \"2. Allow yourself to approve\" in the \
     getting-started guide).";

/// How many times ssh-keygen is run to make the key before the setup
/// gives up on a key with an empty passphrase.
pub const KEY_TRIES: u32 = 3;

/// Printed (with no line end) before the first ssh-keygen run that makes
/// a new key, after [`KEY_PASSPHRASE_LINE`]; the launcher first drops
/// what was typed ahead and then waits for a line, read with echo off
/// ([`crate::pause::wait_enter`]). Enter alone goes on; a line that is
/// not empty is asked again ([`KEY_READY_TYPED_PROMPT`]); end of file
/// stops the setup as `cancelled`. So a key press made while the
/// proposal was still on the screen cannot reach ssh-keygen's passphrase
/// question as an empty passphrase. When stdin is not a terminal, any
/// line goes on. It starts with "do not type yet", and the count it
/// says is the count of questions: two while ssh-keygen makes the key
/// and one for the check with `ssh-keygen -y` ([`KEY_RECHECK_LINE`]).
pub const KEY_READY_PROMPT: &str = "Do not type the passphrase yet. After you press Enter, \
     ssh-keygen starts and asks for it 3 times: twice to make the key and once to check it. \
     Nothing appears while you type, not even *; ssh-keygen works that way, and it does \
     receive what you type. Press Enter to start ssh-keygen > ";

/// Printed (with no line end) in place of [`KEY_READY_PROMPT`] after a
/// line that was not empty: what was typed (a passphrase meant for
/// ssh-keygen, for example) was not shown, was not kept and is in no
/// text of the setup.
pub const KEY_READY_TYPED_PROMPT: &str = "ssh-keygen has not started yet, so what you typed \
     was discarded (it was not shown). Type the passphrase only after ssh-keygen asks for it. \
     Now press Enter alone > ";

/// How many lines that are not empty the pause takes before the setup
/// stops (`too_many_tries`, as the front's questions after their third
/// refused answer).
pub const KEY_READY_TRIES: u32 = 3;

/// Printed after a new key with an empty passphrase was deleted, before
/// ssh-keygen is run again as try `next` (2 or 3) of [`KEY_TRIES`].
pub fn key_retry_line(next: u32) -> String {
    format!(
        "pezate setup: the key you just made has no passphrase, and pezate does not accept \
         an approval key without one, so the key was deleted. ssh-keygen asks again now \
         (try {next} of {KEY_TRIES}): type a passphrase that is not empty. Nothing appears \
         while you type."
    )
}

/// Printed when the last new key had an empty passphrase too (it was
/// deleted like the others). Code `approval_key_no_passphrase`.
pub const KEY_NO_PASSPHRASE_STOP_LINE: &str = "pezate setup: the key you just made still has \
     no passphrase after 3 tries, so nothing was written. Run pezate again when you are \
     ready to choose a passphrase.";

/// Printed when the pair that was already there has no passphrase: the
/// key is left as it is, nothing is written and no setup part starts.
/// Code `approval_key_no_passphrase`.
pub const KEY_EXISTING_NO_PASSPHRASE_LINE: &str = "pezate setup: your approval key \
     ~/.config/pezate/approval_ed25519 has no passphrase, and pezate does not use an \
     approval key without one. Add a passphrase with: ssh-keygen -p -f \
     ~/.config/pezate/approval_ed25519 (ssh-keygen asks for it on your terminal; pezate \
     never reads it). Then run pezate again.";

/// Printed when a new key with an empty passphrase could not be
/// deleted. Code `approval_key_failed`.
pub const KEY_NOT_DELETED_LINE: &str = "pezate-setup-root: ~/.config/pezate/approval_ed25519 \
     has no passphrase and could not be deleted; delete both files, then run pezate again.";

/// Printed when the public key is a security key's (an `sk-` type).
/// Code `approval_key_kind_not_supported`.
pub const KEY_KIND_LINE: &str = "pezate setup: your approval key \
     ~/.config/pezate/approval_ed25519.pub is a security key (sk-ssh-ed25519), and pezate \
     does not use a security key as the approval key in this version; nothing was written. \
     Move both files away, then run pezate again to make an ed25519 key with a passphrase.";

/// Printed when the private key that was already there has a permission
/// bit for group or others. The key is left as it is. Code
/// `approval_key_unusable`.
pub const KEY_OPEN_LINE: &str = "pezate-setup-root: ~/.config/pezate/approval_ed25519 has a \
     permission bit for your group or for others; nothing was written. Close it with: \
     chmod 600 ~/.config/pezate/approval_ed25519, then run pezate again.";

/// Printed after ssh-keygen made a new key, before `ssh-keygen -y`
/// checks it.
pub const KEY_RECHECK_LINE: &str = "pezate setup: the key was made. To check it, ssh-keygen -y \
     asks you for the same passphrase once more. Nothing appears while you type.";

/// Printed before ssh-keygen checks an existing pair.
pub const KEY_CHECK_LINE: &str = "pezate setup: checking your approval key \
     ~/.config/pezate/approval_ed25519 with ssh-keygen -y as you (not as root); type its \
     passphrase if ssh-keygen asks for it. pezate does not read the private key \
     (ssh-keygen reads it). Nothing appears while you type.";

/// How long `ssh-keygen -y -P ''` (and the deletion of a new key) may
/// take. ssh-keygen does not ask anything when `-P` is given; the wait
/// is a guard only.
pub const KEYPASS_TIMEOUT: Duration = Duration::from_secs(10);

/// What `ssh-keygen -y -P '' -f <key>` showed ([`keypass_result`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Passphrase {
    /// The key did not open with the empty passphrase.
    Set,
    /// The key opened with the empty passphrase: it has none.
    Empty,
}

/// How a child that talks to nobody ended (`pezate-setup-lower keypass`
/// or `keydrop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildEnd {
    /// It exited with this status.
    Exited(u32),
    /// A signal ended it.
    Signalled,
    /// It was killed after the wait ran out.
    TimedOut,
    /// It could not be started.
    NotStarted,
}

/// The device and inode of both files of a pair, as `fstatat(...,
/// AT_SYMLINK_NOFOLLOW)` showed them right after ssh-keygen made them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyIds {
    /// Of the private key.
    pub private: (u64, u64),
    /// Of the public key.
    pub public: (u64, u64),
}

/// What the deletion of a new key did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDrop {
    /// Both files this run made are gone.
    Done,
    /// A file at one of the two names is not the one this run made (or
    /// is missing): nothing was deleted.
    NotOurs,
    /// The files could not be deleted, or not both.
    Failed,
}

/// Read the end of the `keypass` child. ssh-keygen(1), `-y`: "read a
/// private OpenSSH format file and print an OpenSSH public key"; `-P`
/// "provides the (old) passphrase". Exit status 0 with the empty
/// passphrase given means the key is not encrypted
/// ([`Passphrase::Empty`]). Any other status of ssh-keygen means it has
/// a passphrase or cannot be read at all, which the `-y` that follows
/// (and asks) tells apart; what ssh-keygen wrote is not read. The
/// helper's own statuses before the exec (`lower::status::USAGE`,
/// `REFUSED` and `EXEC_FAILED`: 2, 3 and 4), a signal, the timeout and
/// a failed start are `Err`: the check did not run, so the key is not
/// taken as one with a passphrase.
pub fn keypass_result(end: ChildEnd) -> Result<Passphrase, ()> {
    use crate::lower::status::{EXEC_FAILED, REFUSED, USAGE};
    match end {
        ChildEnd::Exited(0) => Ok(Passphrase::Empty),
        ChildEnd::Exited(n)
            if [USAGE, REFUSED, EXEC_FAILED]
                .iter()
                .any(|s| u32::from(*s) == n) =>
        {
            Err(())
        }
        ChildEnd::Exited(_) => Ok(Passphrase::Set),
        ChildEnd::Signalled | ChildEnd::TimedOut | ChildEnd::NotStarted => Err(()),
    }
}

/// Read the end of the `keydrop` child (`lower::status::DROPPED`,
/// `NOT_OURS`; anything else is [`KeyDrop::Failed`]).
pub fn keydrop_result(end: ChildEnd) -> KeyDrop {
    use crate::lower::status::{DROPPED, NOT_OURS};
    match end {
        ChildEnd::Exited(n) if n == u32::from(DROPPED) => KeyDrop::Done,
        ChildEnd::Exited(n) if n == u32::from(NOT_OURS) => KeyDrop::NotOurs,
        _ => KeyDrop::Failed,
    }
}

/// What the key child does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMode {
    /// Make a new pair.
    Create,
    /// Print the public key of the existing private key.
    Check,
}

/// What the fixed place holds, by `fstatat` with no link followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    /// Neither file (nor, maybe, the directory).
    Neither,
    /// Both, regular files.
    Both,
    /// Only the private key.
    PrivateOnly,
    /// Only the public key.
    PublicOnly,
    /// A link or another kind of file at either name.
    NotRegular,
}

/// The directory and the private key's path for `home`.
pub fn key_paths(home: &str) -> (String, String) {
    let dir = format!("{}/{KEY_DIR}", home.trim_end_matches('/'));
    let private = format!("{dir}/{KEY_NAME}");
    (dir, private)
}

/// ssh-keygen's arguments to make the key: ed25519, the fixed comment,
/// the fixed file; no `-N`, so ssh-keygen asks for the passphrase.
pub fn keygen_args(private: &str) -> [&str; 6] {
    ["-t", "ed25519", "-C", KEY_COMMENT, "-f", private]
}

/// ssh-keygen's arguments to print the public key of the private key.
pub fn keycheck_args(private: &str) -> [&str; 3] {
    ["-y", "-f", private]
}

/// ssh-keygen's arguments to tell whether the private key has a
/// passphrase: `-y` with the empty passphrase given by `-P`, so that
/// ssh-keygen asks nothing. The value after `-P` is always the empty
/// string: no real passphrase is ever put on a command line (it would
/// show in `/proc/<pid>/cmdline`).
pub fn keypass_args(private: &str) -> [&str; 5] {
    ["-y", "-P", "", "-f", private]
}

/// Whether a result of [`pubkey_line`] is a security key's (its type
/// starts with `sk-`).
pub fn is_security_key(line: &str) -> bool {
    line.starts_with("sk-")
}

fn base64_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
}

/// The public key's type and key, `<type> <base64>` (the comment
/// dropped), from the bytes of a public key file or of `ssh-keygen -y`:
/// at most [`PUBKEY_MAX`] bytes, one line (one final newline allowed),
/// printable ASCII without `"` and `\`, the type `ssh-ed25519` or
/// `sk-ssh-ed25519@openssh.com`, the key base64. Anything else is
/// `None`. The writer parses the result again with
/// `pezate_approval::Signer::parse`.
pub fn pubkey_line(bytes: &[u8]) -> Option<String> {
    if bytes.len() > PUBKEY_MAX {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text.strip_suffix('\n').unwrap_or(text);
    if !line
        .bytes()
        .all(|c| (0x20..=0x7e).contains(&c) && c != b'"' && c != b'\\')
    {
        return None;
    }
    let mut f = line.split(' ');
    let (kind, key) = (f.next()?, f.next()?);
    if !matches!(kind, "ssh-ed25519" | "sk-ssh-ed25519@openssh.com") || !base64_ok(key) {
        return None;
    }
    Some(format!("{kind} {key}"))
}

/// Whether two results of [`pubkey_line`] are the same key.
pub fn same_key(a: &str, b: &str) -> bool {
    a == b
}

/// The frame `pezate-setup-launcher/1` written on fd 3: one JSON object.
/// With an approver, `signer_pubkey` (`<type> <base64>`, from
/// [`pubkey_line`]), `signer_name` and `group_user` (both the person's
/// name, which passed [`crate::account::name_ok`]); without one, the
/// schema alone. The values hold no `"` or `\` by those rules, so they
/// need no escape; a value that does is not written (`None`).
pub fn launcher_frame(approver: Option<(&str, &str)>) -> Option<String> {
    let Some((pubkey, name)) = approver else {
        return Some(format!("{{\"schema\":\"{LAUNCHER_SCHEMA}\"}}"));
    };
    if pubkey_line(pubkey.as_bytes()).as_deref() != Some(pubkey) || !crate::account::name_ok(name) {
        return None;
    }
    let s = format!(
        "{{\"schema\":\"{LAUNCHER_SCHEMA}\",\"signer_pubkey\":\"{pubkey}\",\
         \"signer_name\":\"{name}\",\"group_user\":\"{name}\"}}"
    );
    (s.len() <= LAUNCHER_MAX).then_some(s)
}
