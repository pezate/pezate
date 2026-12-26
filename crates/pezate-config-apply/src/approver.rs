// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `--from-setup`: the approval key and the `pezate-admin` group.
//!
//! `pezate-setup-root` puts the frame `pezate-setup-launcher/1` on fd 3
//! (never on fd 0 with the bundle, which the setup's unprivileged parts
//! wrote: the bundle's reader refuses these keys as unknown). The frame
//! is the launcher's own: the public key it read from the one fixed place
//! in the home of the person sudo named, and that person's name. This
//! module reads the frame ([`parse_launcher`]), checks the person again
//! against `/etc/passwd` and `SUDO_UID` ([`check_person`]), parses the
//! key with the same [`pezate_approval::Signer::parse`] as the executor,
//! looks at `signers.d` ([`signer_plan`]) and at `/etc/group`
//! ([`group_plan`]). What it finds becomes the `[APPROVER]` and `[GROUP]`
//! lines of the root screen, each asked with its own `y`; nothing is
//! written before the final `y`.
//!
//! Behaviour taken from the manual pages only: passwd(5), group(5),
//! usermod(8) (`-a -G`), gpasswd(1) (`-d`), getopt(3) (`--` ends the
//! options), sudo(8) (`SUDO_UID`).

use std::ffi::OsStr;
use std::os::fd::OwnedFd;

use pezate_approval::Signer;
use serde::Deserialize;

use crate::{fsio, Error};

/// The frame's format name.
pub const LAUNCHER_SCHEMA: &str = "pezate-setup-launcher/1";
/// The largest frame read from fd 3.
pub const LAUNCHER_MAX: usize = 4096;
/// The group whose members may use the executor's admin socket.
pub const ADMIN_GROUP: &str = "pezate-admin";
/// usermod(8), run with fixed arguments to add the person to
/// [`ADMIN_GROUP`].
pub const USERMOD: &str = "/usr/sbin/usermod";
/// gpasswd(1), run to take the person out of [`ADMIN_GROUP`] again when
/// a later write fails.
pub const GPASSWD: &str = "/usr/bin/gpasswd";
/// The largest `/etc/passwd` or `/etc/group` read.
pub const ACCOUNTS_MAX: usize = 4 * 1024 * 1024;
/// The uids of people (Debian Policy 9.2.2), as `pezate-setup-root`'s.
pub const HUMAN_IDS: std::ops::RangeInclusive<u32> = 1000..=59999;
/// The longest name, as `pezate-setup-root`'s.
pub const NAME_MAX: usize = 32;
/// The most files `signers.d` may hold, the one added counted: the
/// executor's own limit (`pezate_exec_host::config_file::
/// MAX_TRUST_ENTRIES`, which a test holds equal), so that the setup never
/// leaves a directory the executor refuses.
pub const MAX_SIGNERS: usize = 256;

/// usermod's arguments: append (`-a`) the group (`-G`), then `--` so
/// that the name can never be read as an option (it cannot start with
/// `-` either, [`name_ok`]).
pub fn usermod_args(name: &str) -> [&str; 5] {
    ["-a", "-G", ADMIN_GROUP, "--", name]
}

/// gpasswd's arguments to take `name` out of the group again.
pub fn gpasswd_args(name: &str) -> [&str; 4] {
    ["-d", name, "--", ADMIN_GROUP]
}

/// The same rule as `pezate-setup-root`'s `account::name_ok` (a test
/// holds the two equal): 1 to [`NAME_MAX`] bytes, the first a lower-case
/// ASCII letter or `_`, then lower-case letters, digits, `_`, `-`, `.`,
/// and no `..`. The name is the file name in `signers.d` and usermod's
/// argument.
pub fn name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    let Some(first) = b.first() else {
        return false;
    };
    b.len() <= NAME_MAX
        && (first.is_ascii_lowercase() || *first == b'_')
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-' | b'.')
        })
        && !name.contains("..")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLauncher {
    schema: String,
    #[serde(default)]
    signer_pubkey: Option<String>,
    #[serde(default)]
    signer_name: Option<String>,
    #[serde(default)]
    group_user: Option<String>,
}

/// The frame's key and person, not yet checked against the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// `<type> <base64>`.
    pub pubkey: String,
    /// The person's name (`signer_name`, equal to `group_user`).
    pub name: String,
}

fn launcher_invalid(detail: &'static str) -> Error {
    Error {
        code: "launcher_invalid",
        detail: Some(detail),
        field: None,
        profile: None,
    }
}

/// Read the frame on fd 3 (`None`: there is no fd 3, as when root runs
/// `--from-setup` by hand; then there is no key and no group step). One
/// JSON object, unknown and repeated keys refused, at most
/// [`LAUNCHER_MAX`] bytes, `schema` [`LAUNCHER_SCHEMA`], and either none
/// of `signer_pubkey`, `signer_name`, `group_user` or all three, with the
/// two names equal and passing [`name_ok`]. `launcher_invalid` otherwise.
pub fn parse_launcher(bytes: Option<&[u8]>) -> Result<Option<Offer>, Error> {
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    if bytes.len() > LAUNCHER_MAX {
        return Err(launcher_invalid("too_large"));
    }
    let raw: RawLauncher =
        serde_json::from_slice(bytes).map_err(|_| launcher_invalid("not_the_format"))?;
    if raw.schema != LAUNCHER_SCHEMA {
        return Err(launcher_invalid("schema"));
    }
    match (raw.signer_pubkey, raw.signer_name, raw.group_user) {
        (None, None, None) => Ok(None),
        (Some(pubkey), Some(name), Some(group)) => {
            if name != group || !name_ok(&name) {
                return Err(launcher_invalid("name"));
            }
            Ok(Some(Offer { pubkey, name }))
        }
        _ => Err(launcher_invalid("partial")),
    }
}

/// The checked person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The login name.
    pub name: String,
    /// The uid.
    pub uid: u32,
    /// The primary gid.
    pub gid: u32,
}

fn refused(detail: &'static str) -> Error {
    Error {
        code: "approver_refused",
        detail: Some(detail),
        field: None,
        profile: None,
    }
}

fn number(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Check the person of the frame again, from `passwd` (the text of
/// `/etc/passwd`, passwd(5)): the name passes [`name_ok`], is not `root`
/// nor one of [`pezate_approval::SERVICE_USERS`], has exactly one line,
/// whose uid is in [`HUMAN_IDS`] and is `SUDO_UID`, whose primary gid is
/// not 0 (`root_group`: the person's own files would be root's group),
/// and whose shell accepts logins (not `nologin` or `false`).
/// `approver_refused` with a fixed detail otherwise.
pub fn check_person(passwd: &str, name: &str, sudo_uid: Option<&OsStr>) -> Result<Person, Error> {
    if !name_ok(name) {
        return Err(refused("name"));
    }
    if name == "root" || pezate_approval::SERVICE_USERS.contains(&name) {
        return Err(refused("service_user"));
    }
    let lines: Vec<&str> = passwd
        .lines()
        .filter(|l| l.split(':').next() == Some(name))
        .collect();
    let [line] = lines.as_slice() else {
        return Err(refused("passwd"));
    };
    let f: Vec<&str> = line.split(':').collect();
    let [_, _, uid, gid, _, _, shell] = f.as_slice() else {
        return Err(refused("passwd"));
    };
    let (Some(uid), Some(gid)) = (number(uid), number(gid)) else {
        return Err(refused("passwd"));
    };
    if !HUMAN_IDS.contains(&uid) {
        return Err(refused("system_uid"));
    }
    if gid == 0 {
        return Err(refused("root_group"));
    }
    let base = shell.rsplit('/').next().unwrap_or(shell);
    if matches!(base, "nologin" | "false") {
        return Err(refused("no_login"));
    }
    let sudo = sudo_uid.and_then(OsStr::to_str).and_then(number);
    if sudo != Some(uid) {
        return Err(refused("sudo_uid"));
    }
    Ok(Person {
        name: name.to_string(),
        uid,
        gid,
    })
}

/// The key, parsed as the executor parses a signer file, and the line
/// written: `<type> <base64>` and a newline, no comment. `launcher_invalid`
/// with the parser's fixed code when it is not one allowed key.
pub fn parse_key(offer: &Offer) -> Result<(Signer, String), Error> {
    let line = format!("{}\n", offer.pubkey);
    let mut fields = offer.pubkey.split(' ');
    if fields.next().is_none() || fields.next().is_none() || fields.next().is_some() {
        return Err(launcher_invalid("signer_pubkey"));
    }
    let signer =
        Signer::parse(&signer_file(&offer.name), &line).map_err(|e| launcher_invalid(e.code()))?;
    Ok((signer, line))
}

/// The file name in `signers.d`.
pub fn signer_file(name: &str) -> String {
    format!("{name}.pub")
}

/// What happens in `signers.d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerPlan {
    /// `<name>.pub` is written (it does not exist, and no file holds the
    /// key).
    Place,
    /// The key is already in this file: nothing is written (a file is
    /// never replaced, and a second file with the same key would make the
    /// executor refuse every signature).
    Already(String),
}

/// Look at `signers.d` (`dir`, `None` when it does not exist): every
/// entry must be a regular file of `owner` with a name of
/// `[A-Za-z0-9._-]` that parses as one signer (`signers_invalid`
/// otherwise, the executor would refuse it too); `<name>.pub` holding
/// another key is `signer_exists` (never overwritten); a file holding
/// the same key, under any name, is [`SignerPlan::Already`]. With the
/// file to add, there may be at most [`MAX_SIGNERS`] files
/// (`signers_invalid` with the detail `too_many`).
pub fn signer_plan(
    dir: Option<&OwnedFd>,
    name: &str,
    signer: &Signer,
    owner: u32,
) -> Result<SignerPlan, Error> {
    let Some(dir) = dir else {
        return Ok(SignerPlan::Place);
    };
    let file = signer_file(name);
    let listed = read_signers(dir, owner)?;
    let count = listed.len();
    let fp = signer.fingerprint();
    let mut plan = SignerPlan::Place;
    for (n, other) in listed {
        let same = other.fingerprint() == fp;
        if n == file && !same {
            return Err(Error::new("signer_exists"));
        }
        if same && plan == SignerPlan::Place {
            plan = SignerPlan::Already(n);
        }
    }
    if plan == SignerPlan::Place && count + 1 > MAX_SIGNERS {
        return Err(too_many_signers());
    }
    Ok(plan)
}

fn too_many_signers() -> Error {
    Error {
        code: "signers_invalid",
        detail: Some("too_many"),
        field: None,
        profile: None,
    }
}

/// Every file of `signers.d` (`dir`), sorted by name, each parsed as one
/// signer: a regular file of `owner` with a name of `[A-Za-z0-9._-]`, at
/// most [`pezate_approval::MAX_SIGNER_FILE`] bytes, as the executor reads
/// it; at most [`MAX_SIGNERS`] files (`signers_invalid` with the detail
/// `too_many`). Anything else is `signers_invalid`: the executor would
/// refuse it too.
pub fn read_signers(dir: &OwnedFd, owner: u32) -> Result<Vec<(String, Signer)>, Error> {
    let invalid = || Error::new("signers_invalid");
    let listed = dir.try_clone().map_err(|_| invalid())?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&listed).map_err(|_| invalid())? {
        let entry = entry.map_err(|_| invalid())?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let n = std::str::from_utf8(raw).map_err(|_| invalid())?;
        if !fsio::is_name(n) {
            return Err(invalid());
        }
        names.push(n.to_string());
        if names.len() > MAX_SIGNERS {
            return Err(too_many_signers());
        }
    }
    names.sort_unstable();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        let (bytes, _) = fsio::read_file(dir, &n, owner, pezate_approval::MAX_SIGNER_FILE)
            .map_err(|_| invalid())?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let signer = Signer::parse(&n, text).map_err(|_| invalid())?;
        out.push((n, signer));
    }
    Ok(out)
}

/// What happens to the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupPlan {
    /// The person is added.
    Add,
    /// The person is a member already (listed, or the group is their
    /// primary group).
    Already,
}

/// Whether `person` is in [`ADMIN_GROUP`] by `group` (the text of
/// `/etc/group`, group(5)). `admin_group_missing` when there is not
/// exactly one such group.
pub fn group_plan(group: &str, person: &Person) -> Result<GroupPlan, Error> {
    let lines: Vec<Vec<&str>> = group
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .filter(|f| f.first() == Some(&ADMIN_GROUP))
        .collect();
    let [f] = lines.as_slice() else {
        return Err(Error::new("admin_group_missing"));
    };
    let [_, _, gid, members] = f.as_slice() else {
        return Err(Error::new("admin_group_missing"));
    };
    let gid = number(gid).ok_or(Error::new("admin_group_missing"))?;
    if gid == person.gid || members.split(',').any(|m| m == person.name) {
        Ok(GroupPlan::Already)
    } else {
        Ok(GroupPlan::Add)
    }
}

/// What the root screen and the writes need, once every check passed.
#[derive(Debug, Clone)]
pub struct ApproverPlan {
    /// The person.
    pub person: Person,
    /// The key's fingerprint, `SHA256:...`.
    pub fingerprint: String,
    /// The line written to `signers.d/<name>.pub`.
    pub line: String,
    /// What happens in `signers.d`.
    pub signer: SignerPlan,
    /// What happens to the group.
    pub group: GroupPlan,
}

/// The marked line of the key on the root screen.
pub fn approver_line(p: &ApproverPlan) -> String {
    format!(
        "+ signers.d/{} {} {} [APPROVER]",
        signer_file(&p.person.name),
        p.person.name,
        p.fingerprint
    )
}

/// The note under [`approver_line`].
pub const APPROVER_NOTE: &str = "Registers this public key in /etc/pezate/signers.d: plans \
     signed with its private key can be approved. The private key stays in the person's \
     ~/.config/pezate; pezate does not read it (ssh-keygen reads it when it signs).";

/// The second note under [`approver_line`]: where the fingerprint comes
/// from. `pezate-setup-root` registers only a public key whose type and
/// key are those `ssh-keygen -y` printed from the private key, so the
/// fingerprint shown is that key's.
pub const APPROVER_FINGERPRINT_NOTE: &str = "The fingerprint shown is that of the public key \
     ssh-keygen printed from your private key (ssh-keygen -y), not one pezate read from \
     anywhere else; when the key was just made, it should be the fingerprint ssh-keygen \
     printed then: if it is not, type n.";

/// The third note under [`approver_line`]. A constant: nothing of the
/// bundle or of fd 3 goes into it. `pezate-setup-root` hands over only a
/// key that did not open with the empty passphrase when ssh-keygen, run
/// as the person, tried it (`ssh-keygen -y -P ''`).
pub const APPROVER_PASSPHRASE_NOTE: &str = "The key has a passphrase (ssh-keygen checked it \
     as you; pezate does not read it). You type it at every approval.";

/// The marked line of the group on the root screen.
pub fn group_line(p: &ApproverPlan) -> String {
    format!("+ {ADMIN_GROUP} {} [GROUP]", p.person.name)
}

/// The note under [`group_line`].
pub const GROUP_NOTE: &str = "Adds this person to the group pezate-admin: they can then ask \
     pezate to check, approve, roll back and keep. It takes effect after they log in again.";

/// Shown (not asked) when the key is in `signers.d` already.
pub fn approver_already_line(p: &ApproverPlan, file: &str) -> String {
    format!(
        "Approval key: {} is already registered as /etc/pezate/signers.d/{file}; not written again.",
        p.fingerprint
    )
}

/// Shown (not asked) when the person is in the group already.
pub fn group_already_line(p: &ApproverPlan) -> String {
    format!(
        "Group: {} is already in pezate-admin; not changed.",
        p.person.name
    )
}

/// Printed on the final screen when the key was written.
pub fn registered_line(p: &ApproverPlan) -> String {
    format!(
        "Approval key registered: {} {} in /etc/pezate/signers.d/{}. Your private key stays \
         in ~/{}, where pezate approve, rollback and keep look for it.",
        p.person.name,
        p.fingerprint,
        signer_file(&p.person.name),
        pezate_config::approval_key::PRIVATE
    )
}

/// Printed on the final screen when the frame carried no key and no
/// person (root's own shell, a person the launcher refused, a home it
/// could not use, or no fd 3): the way to do both by hand, in one line.
pub const BY_HAND_LINE: &str = "No approval key was registered and nobody was added to \
     pezate-admin: to approve plans, do both by hand as in \"2. Allow yourself to approve\" \
     of the getting-started guide (put an ed25519 public key in /etc/pezate/signers.d/ and \
     run: sudo usermod -a -G pezate-admin <your user>, then log in again).";

/// The words of the record: `signer=<name>|- fingerprint=<SHA256:...>|-
/// signer_added=yes|already|none signer_file=<file>|-
/// group_added=<name>|already|none`. `signer_file` is the file of
/// `signers.d` that holds the key: the one written, or, for `already`,
/// the one that held it before (under any name); `-` when none. Never
/// the key itself.
pub fn record_words(p: Option<&ApproverPlan>, written: bool) -> String {
    match p {
        None => {
            " signer=- fingerprint=- signer_added=none signer_file=- group_added=none".to_string()
        }
        Some(p) => {
            let (added, file) = match (&p.signer, written) {
                (SignerPlan::Already(f), _) => ("already", f.clone()),
                (SignerPlan::Place, true) => ("yes", signer_file(&p.person.name)),
                (SignerPlan::Place, false) => ("none", "-".to_string()),
            };
            let group = match (p.group, written) {
                (GroupPlan::Already, _) => "already".to_string(),
                (GroupPlan::Add, true) => p.person.name.clone(),
                (GroupPlan::Add, false) => "none".to_string(),
            };
            format!(
                " signer={} fingerprint={} signer_added={added} signer_file={file} \
                 group_added={group}",
                p.person.name, p.fingerprint
            )
        }
    }
}
