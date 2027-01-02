// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The display language: which built-in table the fixed texts of the
//! commands are shown from.
//!
//! Only a language's name ever comes from outside: one of `en`, `zh`,
//! `fr`, `de`, `es`, `ja`, `ko`. The texts themselves are always the
//! tables compiled into the binary (`pezate_i18n`); no text is read from
//! a file, a variable or the configuration.
//!
//! # The order
//!
//! [`resolve`] decides once, and every input gives a language:
//!
//! 1. `LC_ALL` is exactly `C` or `POSIX`: English. This comes first so
//!    that a script can keep the screens in English whatever a person
//!    chose.
//! 2. The locale value that decides (the first of `LC_ALL`,
//!    `LC_MESSAGES` and `LANG` that is set and not empty) is neither
//!    `C` nor `POSIX` and not UTF-8 ([`LocaleCharset::Other`]): English,
//!    whatever the language file says, so that every byte written is
//!    ASCII on a terminal that may not show more. When no value is set,
//!    or it is `C` or `POSIX` (ssh often passes no locale), the file
//!    still decides, so that a chosen language is not lost.
//! 3. The language file, when the command does not run as root and the
//!    file holds one of the seven names.
//! 4. The locale: the first of `LC_ALL`, `LC_MESSAGES` and `LANG` that
//!    is set and not empty (POSIX Base Definitions 8.2), UTF-8 locales
//!    only, by its first two letters ([`Lang::from_locale`]).
//! 5. English.
//!
//! A language file that is missing, a link, owned by someone else, too
//! large, or that holds anything but a name is passed over without a
//! word: the command goes on to the locale and prints no warning.
//!
//! # The language file
//!
//! `<pw_dir>/.config/pezate/language`, next to the approval key: `pw_dir`
//! is the home directory of the caller's entry in `/etc/passwd`
//! (passwd(5)); the `HOME` variable is never read. It holds a name and a
//! line feed (three bytes), mode 0600, owned by the person.
//!
//! Reading: the directories are walked without following a link
//! ([`crate::home_dir`]). Below the last one the name is first opened
//! with `openat2(2)`, `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
//! RESOLVE_BENEATH` and `O_PATH | O_NOFOLLOW | O_CLOEXEC`: a descriptor
//! that only names what is there and opens nothing (open(2), `O_PATH`:
//! "the file itself is not opened"), so a link is refused, and a FIFO
//! or a device node at the name is never opened, not even once.
//! fstat(2) on that descriptor must show a regular file owned by the
//! caller, not writable by group or others, of at most [`MAX_FILE`]
//! bytes. Only then is that same file opened for reading, through
//! `/proc/self/fd/<n>` with `O_RDONLY | O_NONBLOCK | O_NOCTTY |
//! O_CLOEXEC`: the entry is a magic link, a direct reference to the
//! descriptor's file and not a path that is looked up again
//! (symlink(7), proc_pid_fd(5)), so nothing put at the name in between
//! is opened. The descriptor read from must be the file that was
//! checked (the same device and inode, and the same checks again).
//! Where `/proc` is not mounted the file is not read, and the locale
//! decides. The whole content must be a name, or a name and one line
//! feed, exactly.
//!
//! As root (`sudo pezate status`, a root shell) no file in any home
//! directory is opened at all: not the caller's, not the one `SUDO_UID`
//! names, not root's own. Root's commands follow the locale only.
//!
//! Writing ([`save`]) is done only by the setup entry, as the person,
//! right after the language menu, and by `pezate dashboard` when the
//! person has no language file ([`missing`]) and chose a language on
//! its first page; never as root. That first page is offered only when
//! the locale is UTF-8 ([`Locale::first_page_allowed`]): with no locale,
//! `C`, `POSIX` or any other value the dashboard opens in English and
//! writes nothing, so the person is asked on a UTF-8 terminal later
//! (or chooses in `pezate setup`). `.config` and
//! `.config/pezate` are made with mkdir(2) mode 0700 when missing and
//! then checked like any directory on the way. The name is written to
//! `language.new`, created with `O_WRONLY | O_CREAT | O_EXCL |
//! O_NOFOLLOW | O_CLOEXEC` and mode 0600, synced with fsync(2), and
//! moved over `language` with rename(2), which replaces a link at the
//! new name itself and never writes through it; then the directory is
//! synced. A failure leaves the old file as it was, removes the
//! temporary file, and is reported with a fixed code; the setup goes on.
//!
//! When the same person saves twice at once, the later save may report
//! a failure even though it has written the file: both use the one
//! temporary name, so one save can remove or rename the other's
//! temporary file. The language file then holds one of the two choices,
//! whole.
//!
//! A caller whose real uid is root but whose effective uid is not
//! counts as root here ([`Places::of_process`]) and writes nothing; the
//! setup entry, which decides by the effective uid, is told so with a
//! code of its own ([`save_as_person`], [`REAL_UID_ROOT`]) and prints
//! it, instead of going on as if the choice had been kept.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use pezate_config::approval_key;
use pezate_i18n::{Lang, LocaleCharset};

use crate::home_dir::{self, Owner, Refusal, NO_LINKS};

/// The directory of the language file below `pw_dir`: the approval
/// key's.
pub const DIR: &str = approval_key::DIR;
/// The language file's name in [`DIR`].
pub const FILE: &str = "language";
/// The temporary name [`save`] writes before it renames.
pub const TEMP: &str = "language.new";
/// The largest language file read, in bytes.
pub const MAX_FILE: u64 = 16;

/// The languages a language file may name: the closed list, without
/// `other`.
pub const NAMES: [Lang; 7] = [
    Lang::En,
    Lang::Zh,
    Lang::Fr,
    Lang::De,
    Lang::Es,
    Lang::Ja,
    Lang::Ko,
];

/// [`save`] refused: the caller has no home directory in `/etc/passwd`,
/// or a directory on the way is missing where it cannot be made, is a
/// link, or is not a directory owned by the caller or root and closed
/// to writes by group and others.
pub const DIR_UNTRUSTED: &str = "language_dir_untrusted";
/// [`save`] failed: a directory or the file could not be made, written,
/// synced or renamed.
pub const WRITE_FAILED: &str = "language_write_failed";
/// [`save_as_person`] wrote nothing: the caller counts as root. The
/// setup entry calls it only when the effective uid is not root, so the
/// real uid is root (a set-user-ID start, or a program that changed its
/// effective uid alone). No file is read for such a caller either.
pub const REAL_UID_ROOT: &str = "language_real_uid_root";
/// The codes of [`save`] and of [`save_as_person`].
pub const SAVE_CODES: &[&str] = &[DIR_UNTRUSTED, WRITE_FAILED, REAL_UID_ROOT];

/// Where to look, and as whom. In use: [`Places::of_process`]; tests put
/// the passwd file and the home in a temporary directory and name their
/// own uids. Nothing on the command line or in the environment changes
/// these.
#[derive(Debug, Clone, Copy)]
pub struct Places<'a> {
    /// The passwd(5) file.
    pub passwd: &'a Path,
    /// The caller's uid.
    pub uid: u32,
    /// Root's uid. A caller with this uid neither reads nor writes a
    /// language file; it is also the one other owner allowed for the
    /// directories on the way.
    pub root: u32,
}

impl Places<'static> {
    /// The places of this process: `/etc/passwd`, the real uid, and root
    /// as uid 0. When the effective uid is root the caller counts as
    /// root whatever the real uid is.
    pub fn of_process() -> Places<'static> {
        let uid = if rustix::process::geteuid().is_root() {
            0
        } else {
            rustix::process::getuid().as_raw()
        };
        Places {
            passwd: Path::new(home_dir::PASSWD),
            uid,
            root: 0,
        }
    }
}

impl Places<'_> {
    /// Whether the caller is root: no language file is opened or
    /// written.
    pub fn as_root(&self) -> bool {
        self.uid == 0 || self.uid == self.root
    }

    fn owner(&self) -> Owner {
        Owner {
            uid: self.uid,
            root: self.root,
        }
    }
}

/// The three locale variables, as they are in the environment (`None`
/// when unset). The values are only ever used to choose a table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Locale {
    /// `LC_ALL`.
    pub lc_all: Option<OsString>,
    /// `LC_MESSAGES`.
    pub lc_messages: Option<OsString>,
    /// `LANG`.
    pub lang: Option<OsString>,
}

impl Locale {
    /// The variables of this process.
    pub fn of_process() -> Locale {
        Locale {
            lc_all: std::env::var_os("LC_ALL"),
            lc_messages: std::env::var_os("LC_MESSAGES"),
            lang: std::env::var_os("LANG"),
        }
    }

    /// Whether `LC_ALL` is exactly `C` or `POSIX`: the POSIX locale
    /// asked for by name, which is English before anything else.
    pub fn pinned_to_english(&self) -> bool {
        self.lc_all
            .as_deref()
            .is_some_and(|v| v == "C" || v == "POSIX")
    }

    /// What the deciding value says about the characters
    /// ([`pezate_i18n::locale_charset`]).
    pub fn charset(&self) -> LocaleCharset {
        pezate_i18n::locale_charset(
            self.lc_all.as_deref(),
            self.lc_messages.as_deref(),
            self.lang.as_deref(),
        )
    }

    /// Whether the deciding value is set, neither `C` nor `POSIX`, and
    /// not UTF-8: English before the language file ([`resolve`]).
    pub fn not_utf8(&self) -> bool {
        self.charset() == LocaleCharset::Other
    }

    /// Whether the dashboard's first page, which asks for the display
    /// language in several scripts, may be shown: only when the
    /// deciding value is UTF-8. Otherwise the page is left out and no
    /// language file is written.
    pub fn first_page_allowed(&self) -> bool {
        self.charset() == LocaleCharset::Utf8
    }

    /// The language of the locale ([`Lang::from_locale`]).
    pub fn language(&self) -> Lang {
        Lang::from_locale(
            self.lc_all.as_deref(),
            self.lc_messages.as_deref(),
            self.lang.as_deref(),
        )
    }
}

/// The display language, by the order of the module documentation.
/// Total: it never fails, never prints and never blocks.
pub fn resolve(places: &Places<'_>, locale: &Locale) -> Lang {
    if locale.pinned_to_english() || locale.not_utf8() {
        return Lang::En;
    }
    read(places).unwrap_or_else(|| locale.language())
}

/// The language named by the caller's language file, read as the module
/// documentation says. `None` as root (nothing is opened), and whenever
/// anything on the way is not as it must be.
pub fn read(places: &Places<'_>) -> Option<Lang> {
    if places.as_root() {
        return None;
    }
    let home = home_dir::pw_dir(places.passwd, places.uid)?;
    let dir = home_dir::walk(&home, DIR, places.owner()).ok()?;
    // What is at the name, without opening it: a FIFO or a device node
    // there is looked at and never opened.
    let named = pezate_safe_open::openat2(
        &dir,
        FILE,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .ok()?;
    let seen = rustix::fs::fstat(&named).ok()?;
    if !file_ok(seen.st_mode, seen.st_uid, seen.st_size, places.uid) {
        return None;
    }
    // The file just checked, opened for reading.
    let fd = reopen_to_read(&named).ok()?;
    let st = rustix::fs::fstat(&fd).ok()?;
    if (st.st_dev, st.st_ino) != (seen.st_dev, seen.st_ino)
        || !file_ok(st.st_mode, st.st_uid, st.st_size, places.uid)
    {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    parse(&bytes)
}

/// Where the kernel lists this process's descriptors
/// (proc_pid_fd(5)).
const PROC_SELF_FD: &str = "/proc/self/fd";

/// Open for reading the file that the `O_PATH` descriptor `named`
/// refers to: `/proc/self/fd/<n>` is a magic link to that file itself
/// (symlink(7): "direct references to the kernel's own representation
/// of a file handle"), so no name is looked up again. `O_NOFOLLOW` is
/// left out on purpose: it is this one link that must be followed. The
/// caller has checked on `named` that the file is a regular file, and
/// checks again that the descriptor returned is that file.
fn reopen_to_read(named: &OwnedFd) -> Result<OwnedFd, Errno> {
    rustix::fs::open(
        format!("{PROC_SELF_FD}/{}", named.as_raw_fd()),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The check of the language file on the values fstat gave: a regular
/// file owned by `uid`, not writable by group or others, of at most
/// [`MAX_FILE`] bytes.
pub fn file_ok(mode: u32, owner: u32, size: i64, uid: u32) -> bool {
    FileType::from_raw_mode(mode) == FileType::RegularFile
        && owner == uid
        && mode & 0o022 == 0
        && u64::try_from(size).is_ok_and(|s| s <= MAX_FILE)
}

/// The language for the whole content of a language file: one of
/// [`NAMES`] exactly, with or without one line feed after it. Anything
/// else (other bytes before or after, a carriage return, capitals, a
/// locale name such as `ja_JP`, `other`, more than [`MAX_FILE`] bytes)
/// is `None`.
pub fn parse(bytes: &[u8]) -> Option<Lang> {
    if bytes.len() as u64 > MAX_FILE {
        return None;
    }
    let name = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    NAMES.into_iter().find(|l| l.tag().as_bytes() == name)
}

/// The name written for the language chosen in the setup menu. `other`
/// is written as `en`: the fixed texts are English for that person, and
/// must not change with the locale later.
pub fn name_of(lang: Lang) -> &'static str {
    match lang {
        Lang::Other => Lang::En.tag(),
        l => l.tag(),
    }
}

/// Whether the caller has no language file, so that `pezate dashboard`
/// may ask for one: `false` as root (nothing is looked at), and `true`
/// only when the caller's home directory in `/etc/passwd` is there and
/// trusted and either a directory of [`DIR`] below it or [`FILE`] in it
/// is not there at all. Whatever else is found (a file, a link, a FIFO,
/// an untrusted or unreadable directory) is `false`: a language file
/// that is there but not read is never asked for again or replaced from
/// the dashboard. Nothing is opened but directories, as [`read`] opens
/// them; the name itself is only looked at (fstatat(2) with
/// `AT_SYMLINK_NOFOLLOW`).
pub fn missing(places: &Places<'_>) -> bool {
    if places.as_root() {
        return false;
    }
    let who = places.owner();
    let Some(home) = home_dir::pw_dir(places.passwd, places.uid) else {
        return false;
    };
    let Ok(mut dir) = home_dir::open_home(&home, who) else {
        return false;
    };
    for part in DIR.split('/') {
        dir = match home_dir::open_below(&dir, part, who) {
            Ok(next) => next,
            Err(Refusal::Missing) => return true,
            Err(_) => return false,
        };
    }
    matches!(
        rustix::fs::statat(&dir, FILE, AtFlags::SYMLINK_NOFOLLOW),
        Err(Errno::NOENT)
    )
}

/// What [`save`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// The language file now holds the name.
    Written,
    /// The caller is root: nothing was opened or written.
    NotAsRoot,
}

/// [`save`] for the setup entry, which calls it only when the effective
/// uid is not root and expects the choice to be kept: a caller that
/// counts as root all the same (its real uid is root) is an error with
/// the code [`REAL_UID_ROOT`], so that the entry says that the language
/// was not saved instead of saying nothing.
pub fn save_as_person(places: &Places<'_>, lang: Lang) -> Result<(), &'static str> {
    match save(places, lang)? {
        Saved::Written => Ok(()),
        Saved::NotAsRoot => Err(REAL_UID_ROOT),
    }
}

/// Write the caller's language file for `lang`, as the module
/// documentation says. Called by the setup entry and `pezate dashboard`
/// only, through [`save_as_person`]. On an error the code is [`DIR_UNTRUSTED`] or
/// [`WRITE_FAILED`], an earlier language file is unchanged and no
/// temporary file made here is left.
pub fn save(places: &Places<'_>, lang: Lang) -> Result<Saved, &'static str> {
    if places.as_root() {
        return Ok(Saved::NotAsRoot);
    }
    let who = places.owner();
    let home = home_dir::pw_dir(places.passwd, places.uid).ok_or(DIR_UNTRUSTED)?;
    let mut dir = home_dir::open_home(&home, who).map_err(|_| DIR_UNTRUSTED)?;
    for part in DIR.split('/') {
        dir = match home_dir::open_below(&dir, part, who) {
            Ok(next) => next,
            Err(Refusal::Missing) => {
                match rustix::fs::mkdirat(&dir, part, Mode::from_raw_mode(0o700)) {
                    // Made by someone else in between: checked below all
                    // the same.
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(_) => return Err(WRITE_FAILED),
                }
                home_dir::open_below(&dir, part, who).map_err(|_| DIR_UNTRUSTED)?
            }
            Err(_) => return Err(DIR_UNTRUSTED),
        };
    }
    let temp = create_temp(&dir, places.uid).map_err(|_| WRITE_FAILED)?;
    let done = fill_and_rename(&dir, temp, name_of(lang));
    if done.is_err() {
        let _ = rustix::fs::unlinkat(&dir, TEMP, AtFlags::empty());
        return Err(WRITE_FAILED);
    }
    // The name is in place. Syncing the directory makes the rename last
    // through a crash; a file system that cannot do it does not undo
    // the choice.
    if let Ok(real) = pezate_safe_open::openat2(
        &dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    ) {
        let _ = rustix::fs::fsync(&real);
    }
    Ok(Saved::Written)
}

/// Create [`TEMP`] below `dir`, new (`O_EXCL`), mode 0600, following no
/// link. When the name is taken by a regular file of `uid` (left by an
/// earlier run that was cut short) that file is removed and the create
/// tried once more; anything else at the name is left alone.
///
/// The look (fstatat(2) with `AT_SYMLINK_NOFOLLOW`) and the removal
/// (unlinkat(2)) both name [`TEMP`] below the descriptor `dir`, never a
/// path walked again, but they are two calls, and no call removes a
/// name only if it still refers to the file that was looked at. What
/// can happen in between does no harm:
///
/// * Only the person and root can change what the name refers to:
///   `dir` was checked on its descriptor to be owned by one of them and
///   closed to writes by group and others ([`crate::home_dir`]). In
///   practice it is the same person's other save, running at once.
/// * unlinkat(2) without `AT_REMOVEDIR` removes one name in `dir`. It
///   follows no link (a link put there is removed itself, its target is
///   untouched) and fails on a directory. So the most it removes is
///   another thing called `language.new` in this directory: the other
///   save's temporary file, which then fails with [`WRITE_FAILED`] or
///   finds its own file renamed (the module documentation).
/// * Nothing is ever written through the name: the file written is the
///   one the second create made new (`O_CREAT | O_EXCL | O_NOFOLLOW`
///   fails on anything that is already there, a link included), and the
///   bytes go to its descriptor.
fn create_temp(dir: &OwnedFd, uid: u32) -> Result<OwnedFd, Errno> {
    let create = || {
        pezate_safe_open::openat2(
            dir,
            TEMP,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
            NO_LINKS,
        )
    };
    match create() {
        Err(Errno::EXIST) => {}
        other => return other,
    }
    let st = rustix::fs::statat(dir, TEMP, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != uid {
        return Err(Errno::EXIST);
    }
    rustix::fs::unlinkat(dir, TEMP, AtFlags::empty())?;
    create()
}

/// Write `name` and a line feed to `temp`, sync it, and rename
/// [`TEMP`] to [`FILE`] in `dir`.
fn fill_and_rename(dir: &OwnedFd, temp: OwnedFd, name: &str) -> std::io::Result<()> {
    let mut file = std::fs::File::from(temp);
    file.write_all(name.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    rustix::fs::renameat(dir, TEMP, dir, FILE)?;
    Ok(())
}

#[cfg(test)]
#[path = "language_tests.rs"]
mod tests;
