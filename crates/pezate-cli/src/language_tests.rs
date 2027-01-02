// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The display language, in a temporary directory with its own passwd
//! file and home directory.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

static N: AtomicUsize = AtomicUsize::new(0);

/// A temporary tree: `passwd` and `home/.config/pezate/`, removed on
/// drop. The caller is the test's user; root is said to be another uid.
struct Tree {
    root: PathBuf,
    uid: u32,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Tree {
    /// A home with an empty `.config/pezate`. `None` when the tests run
    /// as uid 0: root has no language file, so there is nothing to try.
    fn new(tag: &str) -> Option<Tree> {
        let root = std::env::temp_dir().join(format!(
            "pezate-cli-language-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home/.config/pezate")).unwrap();
        for d in ["home", "home/.config", "home/.config/pezate"] {
            fs::set_permissions(root.join(d), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let uid = fs::metadata(&root).unwrap().uid();
        let t = Tree { root, uid };
        t.passwd(t.uid, &t.home());
        (uid != 0).then_some(t)
    }

    /// A home with nothing below it.
    fn bare(tag: &str) -> Option<Tree> {
        let t = Tree::new(tag)?;
        fs::remove_dir_all(t.home().join(".config")).unwrap();
        Some(t)
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn dir(&self) -> PathBuf {
        self.home().join(DIR)
    }

    fn path(&self) -> PathBuf {
        self.dir().join(FILE)
    }

    fn temp(&self) -> PathBuf {
        self.dir().join(TEMP)
    }

    fn passwd_path(&self) -> PathBuf {
        self.root.join("passwd")
    }

    fn passwd(&self, uid: u32, home: &Path) {
        fs::write(
            self.passwd_path(),
            format!(
                "# comment\nroot:x:0:0:root:/root:/bin/sh\nperson:x:{uid}:{uid}::{}:/bin/sh\n",
                home.display()
            ),
        )
        .unwrap();
    }

    /// The language file with `bytes`, mode 0600.
    fn file(&self, bytes: &[u8]) {
        let _ = fs::remove_file(self.path());
        fs::write(self.path(), bytes).unwrap();
        fs::set_permissions(self.path(), fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// Root, for these tests: a uid that is not the test's.
    fn other(&self) -> u32 {
        self.uid.wrapping_add(1).max(1)
    }

    fn resolve_as(&self, uid: u32, root: u32, locale: &Locale) -> Lang {
        let passwd = self.passwd_path();
        resolve(
            &Places {
                passwd: &passwd,
                uid,
                root,
            },
            locale,
        )
    }

    fn resolve(&self, locale: &Locale) -> Lang {
        self.resolve_as(self.uid, self.other(), locale)
    }

    fn save_as(&self, uid: u32, root: u32, lang: Lang) -> Result<Saved, &'static str> {
        let passwd = self.passwd_path();
        save(
            &Places {
                passwd: &passwd,
                uid,
                root,
            },
            lang,
        )
    }

    fn save(&self, lang: Lang) -> Result<Saved, &'static str> {
        self.save_as(self.uid, self.other(), lang)
    }

    fn content(&self) -> Vec<u8> {
        fs::read(self.path()).unwrap()
    }
}

fn locale(all: Option<&str>, messages: Option<&str>, lang: Option<&str>) -> Locale {
    Locale {
        lc_all: all.map(OsString::from),
        lc_messages: messages.map(OsString::from),
        lang: lang.map(OsString::from),
    }
}

fn none() -> Locale {
    Locale::default()
}

fn lang_only(v: &str) -> Locale {
    locale(None, None, Some(v))
}

const FR: &str = "fr_FR.UTF-8";
const DE: &str = "de_DE.UTF-8";
const KO: &str = "ko_KR.UTF-8";

/// Contents that are not exactly one name of the closed list.
fn broken_contents() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = [
        &b""[..],
        b"\n",
        b"xx",
        b"xx\n",
        b"JA",
        b"Ja\n",
        b"ja_JP",
        b"ja_JP.UTF-8\n",
        b" ja",
        b" ja\n",
        b"ja ",
        b"ja \n",
        b"ja\r\n",
        b"ja\n\n",
        b"\nja\n",
        b"ja\nfr\n",
        b"ja\nfoo",
        b"j",
        b"jaa",
        b"other",
        b"other\n",
        b"ja\0",
        b"ja\0\n",
        b"\0ja",
        b"ja\xff",
        b"\xff\xfe",
        // The start of a multi-byte character, and a whole one.
        b"\xe6",
        b"\xe6\x97\xa5\n",
        // Sixteen bytes that start with a name.
        b"ja\n#############",
        // Seventeen and more: too large whatever they hold.
        b"ja\n##############",
        b"ja               ",
    ]
    .into_iter()
    .map(<[u8]>::to_vec)
    .collect();
    // What a translation would look like: never taken as a text.
    v.push(b"Approve this procedure? Type yes.\n".to_vec());
    v.push(vec![b'j'; 4096]);
    v
}

#[test]
fn the_file_comes_before_the_locale() {
    let Some(t) = Tree::new("order") else { return };
    t.file(b"ja\n");
    assert_eq!(t.resolve(&locale(Some(FR), None, None)), Lang::Ja);
    assert_eq!(t.resolve(&locale(Some(FR), Some(DE), Some(KO))), Lang::Ja);
    assert_eq!(t.resolve(&none()), Lang::Ja);
    // Without the file: LC_ALL, then LC_MESSAGES, then LANG; an empty
    // value is the same as an unset one.
    fs::remove_file(t.path()).unwrap();
    assert_eq!(t.resolve(&locale(Some(FR), Some(DE), Some(KO))), Lang::Fr);
    assert_eq!(t.resolve(&locale(Some(""), Some(DE), Some(KO))), Lang::De);
    assert_eq!(t.resolve(&locale(None, Some(DE), Some(KO))), Lang::De);
    assert_eq!(t.resolve(&lang_only(KO)), Lang::Ko);
    // Then English.
    for v in ["ja_JP.eucJP", "C", "POSIX", "ja_JP", "en_US.UTF-8", ""] {
        assert_eq!(t.resolve(&lang_only(v)), Lang::En, "{v:?}");
    }
    assert_eq!(t.resolve(&none()), Lang::En);
}

/// `LC_ALL=C` (or `POSIX`) is English even when the language file says
/// Japanese; nothing else pins English before the file.
#[test]
fn lc_all_c_is_english_before_the_file() {
    let Some(t) = Tree::new("pin") else { return };
    t.file(b"ja\n");
    for pin in ["C", "POSIX"] {
        assert_eq!(t.resolve(&locale(Some(pin), None, None)), Lang::En, "{pin}");
        assert_eq!(
            t.resolve(&locale(Some(pin), Some(DE), Some(KO))),
            Lang::En,
            "{pin}"
        );
        let l = locale(Some(pin), None, None);
        assert!(l.pinned_to_english());
    }
    // Only LC_ALL, and only these two values exactly. Other values
    // that are not UTF-8 are English before the file all the same
    // (the next test).
    for all in ["C.UTF-8", "en_US.UTF-8", "", FR] {
        let l = locale(Some(all), None, None);
        assert!(!l.pinned_to_english(), "{all:?}");
        assert_eq!(t.resolve(&l), Lang::Ja, "{all:?}");
    }
    for all in ["c", "posix", "POSIX "] {
        let l = locale(Some(all), None, None);
        assert!(!l.pinned_to_english(), "{all:?}");
        assert_eq!(t.resolve(&l), Lang::En, "{all:?}");
    }
    for l in [
        locale(None, Some("C"), None),
        locale(None, None, Some("C")),
        locale(None, Some("POSIX"), Some("POSIX")),
    ] {
        assert!(!l.pinned_to_english());
        assert_eq!(t.resolve(&l), Lang::Ja, "{l:?}");
    }
    // Without the file the same variable gives English by the locale.
    fs::remove_file(t.path()).unwrap();
    assert_eq!(t.resolve(&locale(Some("C"), None, Some(KO))), Lang::En);
}

/// A locale that is set and not UTF-8 is English before the file; no
/// locale, `C` and `POSIX` keep the file. The dashboard's first page is
/// offered in a UTF-8 locale only.
#[test]
fn a_locale_that_is_not_utf8_is_english_before_the_file() {
    let Some(t) = Tree::new("charset") else {
        return;
    };
    t.file(b"ja\n");
    let iso = "en_US.ISO-8859-1";
    // (locale, language with the file ja, first page allowed)
    let cases = [
        (lang_only("ja_JP.UTF-8"), Lang::Ja, true),
        (lang_only("ja_JP.utf8"), Lang::Ja, true),
        (lang_only("en_US.UTF-8"), Lang::Ja, true),
        (lang_only(iso), Lang::En, false),
        (lang_only("ja_JP.eucJP"), Lang::En, false),
        (lang_only("ja_JP"), Lang::En, false),
        (lang_only("ja_JP.UTF8"), Lang::Ja, true),
        (lang_only("ja_JP.utf-8"), Lang::Ja, true),
        (lang_only("en_US.UTF8"), Lang::Ja, true),
        (lang_only("C.UTF8"), Lang::Ja, true),
        (lang_only("C.utf-8"), Lang::Ja, true),
        (lang_only("de_DE.UTF-8@euro"), Lang::Ja, true),
        (lang_only("de_DE.ISO-8859-15@euro"), Lang::En, false),
        (lang_only("ja_JP.ISO-8859-1"), Lang::En, false),
        (lang_only("ja_JP.utf88"), Lang::En, false),
        (lang_only("ja_JP.utf"), Lang::En, false),
        (lang_only("ja_JP.UTF_8"), Lang::En, false),
        (lang_only("C"), Lang::Ja, false),
        (lang_only("POSIX"), Lang::Ja, false),
        (locale(None, Some("POSIX"), None), Lang::Ja, false),
        (none(), Lang::Ja, false),
        (locale(Some(""), Some(""), Some("")), Lang::Ja, false),
        // LC_ALL before LANG, both ways.
        (
            locale(Some(iso), None, Some("ja_JP.UTF-8")),
            Lang::En,
            false,
        ),
        (locale(Some("ja_JP.UTF-8"), None, Some(iso)), Lang::Ja, true),
        (locale(Some("C"), None, Some(iso)), Lang::En, false),
        // LC_MESSAGES before LANG, after LC_ALL.
        (
            locale(None, Some(iso), Some("ja_JP.UTF-8")),
            Lang::En,
            false,
        ),
        (locale(None, Some("ja_JP.UTF-8"), Some(iso)), Lang::Ja, true),
        (locale(None, Some("C"), Some(iso)), Lang::Ja, false),
        (
            locale(Some(iso), Some("ja_JP.UTF-8"), None),
            Lang::En,
            false,
        ),
    ];
    for (l, want, page) in &cases {
        assert_eq!(t.resolve(l), *want, "{l:?}");
        assert_eq!(l.first_page_allowed(), *page, "{l:?}");
        assert_eq!(l.not_utf8(), l.charset() == LocaleCharset::Other, "{l:?}");
    }
    // Without the file: the locale, and English where it is not UTF-8.
    fs::remove_file(t.path()).unwrap();
    assert_eq!(t.resolve(&lang_only("ja_JP.UTF-8")), Lang::Ja);
    assert_eq!(t.resolve(&lang_only("en_US.UTF-8")), Lang::En);
    assert_eq!(t.resolve(&lang_only(iso)), Lang::En);
    assert_eq!(t.resolve(&lang_only("C")), Lang::En);
    assert_eq!(t.resolve(&none()), Lang::En);
}

/// In a locale that is not UTF-8 the help of a person whose file says
/// Japanese is English and ASCII only.
#[test]
fn help_is_ascii_in_a_locale_that_is_not_utf8() {
    let Some(t) = Tree::new("chelp") else { return };
    t.file(b"ja\n");
    let usage = "Usage: pezate <command>";
    let lang = t.resolve(&lang_only("en_US.ISO-8859-1"));
    assert_eq!(lang, Lang::En);
    let text = crate::help::text_in(lang, usage);
    assert!(text.is_ascii(), "{text}");
    let ja = crate::help::text_in(t.resolve(&lang_only("ja_JP.UTF-8")), usage);
    assert!(!ja.is_ascii());
}

#[test]
fn each_name_of_the_closed_list_is_read() {
    let Some(t) = Tree::new("names") else { return };
    for lang in NAMES {
        for end in ["", "\n"] {
            t.file(format!("{}{end}", lang.tag()).as_bytes());
            // A locale of another language, so that English from the
            // file is told from English as the last resort.
            let l = if lang == Lang::De { KO } else { DE };
            assert_eq!(t.resolve(&lang_only(l)), lang, "{lang:?} {end:?}");
            assert_eq!(t.resolve(&none()), lang);
        }
    }
    assert_eq!(
        NAMES.map(Lang::tag),
        ["en", "zh", "fr", "de", "es", "ja", "ko"]
    );
    assert!(!NAMES.contains(&Lang::Other));
}

/// A broken file is passed over: the locale decides, and with no locale
/// the command runs in English.
#[test]
fn a_broken_file_goes_on_to_the_locale_then_english() {
    let Some(t) = Tree::new("broken") else { return };
    for bytes in broken_contents() {
        t.file(&bytes);
        assert_eq!(t.resolve(&lang_only(DE)), Lang::De, "{bytes:?}");
        assert_eq!(t.resolve(&locale(Some(FR), None, None)), Lang::Fr);
        assert_eq!(t.resolve(&none()), Lang::En, "{bytes:?}");
        assert_eq!(parse(&bytes), None, "{bytes:?}");
    }
}

#[test]
fn the_content_must_be_one_name_exactly() {
    assert_eq!(parse(b"ja"), Some(Lang::Ja));
    assert_eq!(parse(b"ja\n"), Some(Lang::Ja));
    assert_eq!(parse(b"en\n"), Some(Lang::En));
    assert_eq!(parse(b"other\n"), None);
    assert_eq!(MAX_FILE, 16);
    // The checks on what fstat gave.
    assert!(file_ok(0o100600, 1000, 3, 1000));
    assert!(file_ok(0o100644, 1000, 16, 1000));
    assert!(file_ok(0o100400, 1000, 0, 1000));
    assert!(!file_ok(0o100600, 1000, 17, 1000));
    assert!(!file_ok(0o100600, 1000, -1, 1000));
    assert!(!file_ok(0o100600, 0, 3, 1000));
    assert!(!file_ok(0o100600, 1001, 3, 1000));
    assert!(!file_ok(0o100620, 1000, 3, 1000));
    assert!(!file_ok(0o100602, 1000, 3, 1000));
    assert!(!file_ok(0o120777, 1000, 3, 1000));
    assert!(!file_ok(0o010600, 1000, 0, 1000));
    assert!(!file_ok(0o040700, 1000, 3, 1000));
    assert!(!file_ok(0o020600, 1000, 0, 1000));
}

/// Every hostile shape of the file or of the way to it, each with a
/// file that would say Japanese if it were followed or trusted.
fn hostile_trees() -> Vec<(&'static str, Tree, u32)> {
    let mut v = Vec::new();
    let mut add = |name: &'static str, make: &dyn Fn(&Tree) -> u32| {
        if let Some(t) = Tree::new(name) {
            let uid = make(&t);
            v.push((name, t, uid));
        }
    };
    add("missing", &|t| t.uid);
    add("link", &|t| {
        fs::write(t.dir().join("real"), b"ja\n").unwrap();
        symlink("real", t.path()).unwrap();
        t.uid
    });
    add("link-outside", &|t| {
        fs::write(t.root.join("real"), b"ja\n").unwrap();
        symlink(t.root.join("real"), t.path()).unwrap();
        t.uid
    });
    add("dangling-link", &|t| {
        symlink("nowhere", t.path()).unwrap();
        t.uid
    });
    add("fifo", &|t| {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            t.path(),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        t.uid
    });
    add("directory", &|t| {
        fs::create_dir(t.path()).unwrap();
        t.uid
    });
    add("group-writable", &|t| {
        t.file(b"ja\n");
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o620)).unwrap();
        t.uid
    });
    add("others-writable", &|t| {
        t.file(b"ja\n");
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o606)).unwrap();
        t.uid
    });
    add("too-large", &|t| {
        t.file(b"ja\n              ");
        t.uid
    });
    // Another owner: the file and the directories are the test user's,
    // the caller is said to be another uid, and the test user stands
    // for root, so the directories pass and only the file's owner is
    // wrong.
    add("wrong-owner", &|t| {
        t.file(b"ja\n");
        let caller = t.uid.wrapping_add(7).max(1);
        t.passwd(caller, &t.home());
        caller
    });
    add("config-link", &|t| {
        t.file(b"ja\n");
        fs::rename(t.home().join(".config"), t.home().join("real-config")).unwrap();
        symlink("real-config", t.home().join(".config")).unwrap();
        t.uid
    });
    add("pezate-link", &|t| {
        t.file(b"ja\n");
        fs::rename(t.dir(), t.home().join(".config/real")).unwrap();
        symlink("real", t.dir()).unwrap();
        t.uid
    });
    add("home-link", &|t| {
        t.file(b"ja\n");
        symlink(t.home(), t.root.join("home-link")).unwrap();
        t.passwd(t.uid, &t.root.join("home-link"));
        t.uid
    });
    add("dir-group-writable", &|t| {
        t.file(b"ja\n");
        fs::set_permissions(t.dir(), fs::Permissions::from_mode(0o775)).unwrap();
        t.uid
    });
    add("config-others-writable", &|t| {
        t.file(b"ja\n");
        fs::set_permissions(t.home().join(".config"), fs::Permissions::from_mode(0o757)).unwrap();
        t.uid
    });
    add("home-others-writable", &|t| {
        t.file(b"ja\n");
        fs::set_permissions(t.home(), fs::Permissions::from_mode(0o777)).unwrap();
        t.uid
    });
    add("dir-is-a-file", &|t| {
        fs::remove_dir_all(t.dir()).unwrap();
        fs::write(t.dir(), b"ja\n").unwrap();
        t.uid
    });
    add("no-passwd-entry", &|t| {
        t.file(b"ja\n");
        fs::write(t.passwd_path(), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        t.uid
    });
    add("relative-home", &|t| {
        t.file(b"ja\n");
        t.passwd(t.uid, Path::new("home"));
        t.uid
    });
    add("no-passwd-file", &|t| {
        t.file(b"ja\n");
        fs::remove_file(t.passwd_path()).unwrap();
        t.uid
    });
    v
}

/// A link, a FIFO, another owner, a file open to writes, an untrusted
/// directory: each is passed over without a word, and the command runs
/// by the locale, or in English. The FIFO does not block (this test
/// ends).
#[test]
fn a_hostile_file_or_way_runs_in_english() {
    for (name, t, uid) in hostile_trees() {
        let root = if uid == t.uid { t.other() } else { t.uid };
        assert_eq!(t.resolve_as(uid, root, &none()), Lang::En, "{name}");
        assert_eq!(t.resolve_as(uid, root, &lang_only(DE)), Lang::De, "{name}");
        assert_eq!(t.resolve_as(uid, root, &lang_only("C")), Lang::En, "{name}");
    }
}

/// The wrong-owner tree is refused for its owner alone: the same tree
/// read as its owner gives the language.
#[test]
fn the_same_file_read_as_its_owner_is_taken() {
    let Some(t) = Tree::new("owner") else { return };
    t.file(b"ja\n");
    assert_eq!(t.resolve(&none()), Lang::Ja);
    let caller = t.uid.wrapping_add(7).max(1);
    t.passwd(caller, &t.home());
    assert_eq!(t.resolve_as(caller, t.uid, &none()), Lang::En);
}

/// As root nothing below any home is opened: a file that is good in
/// every way is not read, and the locale decides.
#[test]
fn root_never_reads_a_language_file() {
    let Some(t) = Tree::new("root") else { return };
    t.file(b"ja\n");
    assert_eq!(t.resolve(&lang_only(FR)), Lang::Ja);
    // The caller is root (the test user standing for root): the same
    // good file, owned by the caller, is not looked at.
    assert_eq!(t.resolve_as(t.uid, t.uid, &lang_only(FR)), Lang::Fr);
    assert_eq!(t.resolve_as(t.uid, t.uid, &none()), Lang::En);
    // uid 0 itself, whoever root is said to be, with a passwd line that
    // names this home for uid 0.
    t.passwd(0, &t.home());
    assert_eq!(t.resolve_as(0, t.other(), &lang_only(FR)), Lang::Fr);
    assert_eq!(t.resolve_as(0, 0, &lang_only(FR)), Lang::Fr);
    let passwd = t.passwd_path();
    for (uid, root) in [(0, 0), (0, t.other()), (t.uid, t.uid)] {
        let p = Places {
            passwd: &passwd,
            uid,
            root,
        };
        assert!(p.as_root());
        assert_eq!(read(&p), None);
    }
    // Not even the passwd file is needed: a FIFO there would block a
    // read, and root's run does not touch it.
    fs::remove_file(&passwd).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &passwd,
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert_eq!(t.resolve_as(0, 0, &lang_only(FR)), Lang::Fr);
    assert_eq!(t.save_as(0, 0, Lang::Ja), Ok(Saved::NotAsRoot));
}

/// The home directory is the one of the passwd file. Another home with
/// a good file, where `HOME` might point, is not used; the module reads
/// three variables and no other.
#[test]
fn the_home_variable_is_not_read() {
    let Some(t) = Tree::new("home") else { return };
    t.file(b"ja\n");
    let decoy = t.root.join("decoy");
    fs::create_dir_all(decoy.join(DIR)).unwrap();
    fs::write(decoy.join(DIR).join(FILE), b"ko\n").unwrap();
    assert_eq!(t.resolve(&none()), Lang::Ja);
    fs::remove_file(t.path()).unwrap();
    assert_eq!(t.resolve(&none()), Lang::En);
    let src = include_str!("language.rs");
    let read: Vec<&str> = src
        .split("var_os(\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap())
        .collect();
    assert_eq!(read, ["LC_ALL", "LC_MESSAGES", "LANG"]);
    assert_eq!(src.matches("env::").count(), 3);
    assert!(!src.contains("home_dir()"));
}

/// With a broken or hostile file, `pezate help` is the English text
/// byte for byte; with a good one it is not; `LC_ALL=C` makes it English
/// again.
#[test]
fn help_is_english_with_a_broken_file() {
    let usage = "usage:\n  pezate x";
    let english = crate::help::text(usage);
    let Some(t) = Tree::new("help") else { return };
    for bytes in broken_contents() {
        t.file(&bytes);
        assert_eq!(
            crate::help::text_in(t.resolve(&none()), usage),
            english,
            "{bytes:?}"
        );
    }
    for (name, t, uid) in hostile_trees() {
        let root = if uid == t.uid { t.other() } else { t.uid };
        let lang = t.resolve_as(uid, root, &none());
        assert_eq!(crate::help::text_in(lang, usage), english, "{name}");
    }
    t.file(b"ja\n");
    let ja = crate::help::text_in(t.resolve(&none()), usage);
    assert_ne!(ja, english);
    assert_eq!(ja, crate::help::text_in(Lang::Ja, usage));
    let pinned = t.resolve(&locale(Some("C"), None, None));
    assert_eq!(crate::help::text_in(pinned, usage), english);
}

fn mode_of(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

#[test]
fn a_new_file_is_written_with_its_directories() {
    let Some(t) = Tree::bare("new") else { return };
    assert_eq!(t.save(Lang::Ja), Ok(Saved::Written));
    assert_eq!(t.content(), b"ja\n");
    let m = fs::symlink_metadata(t.path()).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.uid(), t.uid);
    // 0600, or less under a stricter umask; never open to others.
    assert_eq!(m.mode() & 0o7177, 0, "{:o}", m.mode());
    for d in [t.home().join(".config"), t.dir()] {
        let dm = fs::symlink_metadata(&d).unwrap();
        assert!(dm.file_type().is_dir());
        assert_eq!(dm.mode() & 0o7077, 0, "{:o}", dm.mode());
    }
    assert!(!t.temp().exists());
    assert_eq!(t.resolve(&lang_only(FR)), Lang::Ja);
}

#[test]
fn every_choice_of_the_menu_is_written_and_read_back() {
    let Some(t) = Tree::new("all") else { return };
    for lang in Lang::ALL {
        assert_eq!(t.save(lang), Ok(Saved::Written), "{lang:?}");
        // "other" is written as en: English, whatever the locale later.
        let want = if lang == Lang::Other { Lang::En } else { lang };
        assert_eq!(t.content(), format!("{}\n", want.tag()).as_bytes());
        assert_eq!(t.resolve(&lang_only(KO)), want, "{lang:?}");
        assert!(!t.temp().exists());
        assert_eq!(mode_of(&t.path()) & 0o177, 0);
    }
    assert_eq!(name_of(Lang::Other), "en");
    // The only names in the directory: the file itself.
    let names: Vec<_> = fs::read_dir(t.dir())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [FILE]);
}

/// An earlier file is replaced as a whole, also one that could not be
/// written in place (read-only) or that was broken.
#[test]
fn an_earlier_file_is_replaced() {
    let Some(t) = Tree::new("replace") else {
        return;
    };
    t.file(b"fr\n");
    fs::set_permissions(t.path(), fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(t.save(Lang::Ko), Ok(Saved::Written));
    assert_eq!(t.content(), b"ko\n");
    t.file(&[b'x'; 4096]);
    assert_eq!(t.save(Lang::De), Ok(Saved::Written));
    assert_eq!(t.content(), b"de\n");
}

/// A temporary file left by a run that was cut short is removed and the
/// write goes through.
#[test]
fn a_left_over_temporary_file_is_cleared() {
    let Some(t) = Tree::new("leftover") else {
        return;
    };
    t.file(b"fr\n");
    fs::write(t.temp(), b"j").unwrap();
    assert_eq!(t.save(Lang::Ja), Ok(Saved::Written));
    assert_eq!(t.content(), b"ja\n");
    assert!(!t.temp().exists());
}

/// Anything else at the temporary name is left alone: the write fails,
/// the earlier file stays, and nothing is written through a link.
#[test]
fn a_temporary_name_that_is_not_our_file_stops_the_write() {
    let Some(t) = Tree::new("temp-link") else {
        return;
    };
    t.file(b"fr\n");
    let victim = t.root.join("victim");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, t.temp()).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(WRITE_FAILED));
    assert_eq!(t.content(), b"fr\n");
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    assert!(fs::symlink_metadata(t.temp())
        .unwrap()
        .file_type()
        .is_symlink());
    // A dangling link, and a directory.
    fs::remove_file(t.temp()).unwrap();
    symlink(t.root.join("not-there"), t.temp()).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(WRITE_FAILED));
    assert!(!t.root.join("not-there").exists());
    fs::remove_file(t.temp()).unwrap();
    fs::create_dir(t.temp()).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(WRITE_FAILED));
    assert!(t.temp().is_dir());
    assert_eq!(t.content(), b"fr\n");
    // Once it is out of the way the write goes through.
    fs::remove_dir(t.temp()).unwrap();
    assert_eq!(t.save(Lang::Ja), Ok(Saved::Written));
    assert_eq!(t.content(), b"ja\n");
}

/// A link at the file's name is replaced by the file itself; what it
/// pointed to is not written.
#[test]
fn a_link_at_the_name_is_replaced_not_followed() {
    let Some(t) = Tree::new("name-link") else {
        return;
    };
    let victim = t.root.join("victim");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, t.path()).unwrap();
    assert_eq!(t.resolve(&none()), Lang::En);
    assert_eq!(t.save(Lang::Ja), Ok(Saved::Written));
    assert!(fs::symlink_metadata(t.path())
        .unwrap()
        .file_type()
        .is_file());
    assert_eq!(t.content(), b"ja\n");
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    assert_eq!(t.resolve(&none()), Lang::Ja);
}

/// A directory at the file's name cannot be replaced: the write fails
/// and leaves no temporary file.
#[test]
fn a_failed_rename_leaves_no_temporary_file() {
    let Some(t) = Tree::new("name-dir") else {
        return;
    };
    fs::create_dir(t.path()).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(WRITE_FAILED));
    assert!(t.path().is_dir());
    assert!(!t.temp().exists());
}

/// An untrusted directory on the way: nothing is written below it.
#[test]
fn an_untrusted_directory_is_not_written_below() {
    // Open to writes by group or others.
    for d in ["home", "home/.config", "home/.config/pezate"] {
        for mode in [0o775, 0o757] {
            let Some(t) = Tree::new("w-mode") else { return };
            fs::set_permissions(t.root.join(d), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED), "{d} {mode:o}");
            assert!(!t.path().exists() && !t.temp().exists());
        }
    }
    // A link in place of a directory: nothing is made behind it.
    let Some(t) = Tree::new("w-link") else { return };
    fs::rename(t.home().join(".config"), t.root.join("elsewhere")).unwrap();
    symlink(t.root.join("elsewhere"), t.home().join(".config")).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED));
    assert!(!t.root.join("elsewhere/pezate/language").exists());
    assert!(!t.root.join("elsewhere/pezate/language.new").exists());
    let Some(t) = Tree::new("w-link2") else {
        return;
    };
    fs::remove_dir(t.dir()).unwrap();
    fs::create_dir(t.root.join("elsewhere")).unwrap();
    symlink(t.root.join("elsewhere"), t.dir()).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED));
    assert_eq!(fs::read_dir(t.root.join("elsewhere")).unwrap().count(), 0);
    // A dangling link where a directory would be made: mkdir(2) does not
    // follow it.
    let Some(t) = Tree::bare("w-dangling") else {
        return;
    };
    symlink(t.root.join("not-there"), t.home().join(".config")).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED));
    assert!(!t.root.join("not-there").exists());
    // A file in place of a directory.
    let Some(t) = Tree::bare("w-file") else {
        return;
    };
    fs::write(t.home().join(".config"), b"x").unwrap();
    assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED));
    // The home itself: a link, missing, or no passwd entry at all.
    let Some(t) = Tree::bare("w-home-link") else {
        return;
    };
    symlink(t.home(), t.root.join("home-link")).unwrap();
    t.passwd(t.uid, &t.root.join("home-link"));
    assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED));
    assert!(!t.home().join(".config").exists());
    t.passwd(t.uid, &t.root.join("no-such-home"));
    assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED));
    assert!(!t.root.join("no-such-home").exists());
    fs::write(t.passwd_path(), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    assert_eq!(t.save(Lang::Ja), Err(DIR_UNTRUSTED));
    // Directories owned by neither the caller nor root.
    let Some(t) = Tree::bare("w-owner") else {
        return;
    };
    let caller = t.uid.wrapping_add(7).max(1);
    t.passwd(caller, &t.home());
    assert_eq!(
        t.save_as(caller, t.uid.wrapping_add(9).max(1), Lang::Ja),
        Err(DIR_UNTRUSTED)
    );
    assert!(!t.home().join(".config").exists());
}

/// A directory that cannot be made, or a file that cannot be created,
/// is a failed write; the earlier file stays.
#[test]
fn a_write_that_cannot_be_done_fails_with_its_code() {
    let Some(t) = Tree::bare("w-ro-home") else {
        return;
    };
    fs::set_permissions(t.home(), fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(WRITE_FAILED));
    fs::set_permissions(t.home(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!t.home().join(".config").exists());
    let Some(t) = Tree::new("w-ro-dir") else {
        return;
    };
    t.file(b"fr\n");
    fs::set_permissions(t.dir(), fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(t.save(Lang::Ja), Err(WRITE_FAILED));
    fs::set_permissions(t.dir(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(t.content(), b"fr\n");
    assert!(!t.temp().exists());
    assert_eq!(SAVE_CODES, [DIR_UNTRUSTED, WRITE_FAILED, REAL_UID_ROOT]);
    for code in SAVE_CODES {
        assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
}

/// As root nothing is made or written, not even the directories.
#[test]
fn root_never_writes_a_language_file() {
    let Some(t) = Tree::bare("w-root") else {
        return;
    };
    assert_eq!(t.save_as(t.uid, t.uid, Lang::Ja), Ok(Saved::NotAsRoot));
    t.passwd(0, &t.home());
    assert_eq!(t.save_as(0, 0, Lang::Ja), Ok(Saved::NotAsRoot));
    assert_eq!(t.save_as(0, t.other(), Lang::Ja), Ok(Saved::NotAsRoot));
    assert!(!t.home().join(".config").exists());
    assert_eq!(fs::read_dir(t.home()).unwrap().count(), 0);
}

/// The setup entry's save: a caller that counts as root (in use, one
/// whose real uid is root while its effective uid is not) gets a code
/// of its own instead of silence, and nothing is written; a person's
/// choice is written as by `save`.
#[test]
fn a_caller_counted_as_root_is_told_that_nothing_was_saved() {
    let Some(t) = Tree::bare("real-root") else {
        return;
    };
    let passwd = t.passwd_path();
    let as_root = Places {
        passwd: &passwd,
        uid: t.uid,
        root: t.uid,
    };
    assert_eq!(save_as_person(&as_root, Lang::Ja), Err(REAL_UID_ROOT));
    assert!(!t.home().join(".config").exists());
    let person = Places {
        passwd: &passwd,
        uid: t.uid,
        root: t.other(),
    };
    assert_eq!(save_as_person(&person, Lang::Ja), Ok(()));
    assert_eq!(t.content(), b"ja\n");
    assert!(SAVE_CODES.contains(&REAL_UID_ROOT));
    assert_eq!(REAL_UID_ROOT, "language_real_uid_root");
    for code in SAVE_CODES {
        assert!(
            code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{code}"
        );
    }
}

/// The descriptor read from is the file that was looked at, not
/// whatever has the name by then: with another file renamed over the
/// name after the look, the reopen still gives the first file.
#[test]
fn the_file_read_is_the_one_that_was_checked() {
    let Some(t) = Tree::new("reopen") else {
        return;
    };
    t.file(b"ja\n");
    let dir = rustix::fs::open(
        t.dir(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let named = pezate_safe_open::openat2(
        &dir,
        FILE,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .unwrap();
    let seen = rustix::fs::fstat(&named).unwrap();
    fs::write(t.dir().join("other"), b"de\n").unwrap();
    fs::rename(t.dir().join("other"), t.path()).unwrap();
    assert_eq!(t.content(), b"de\n");
    let fd = reopen_to_read(&named).unwrap();
    let st = rustix::fs::fstat(&fd).unwrap();
    assert_eq!((st.st_dev, st.st_ino), (seen.st_dev, seen.st_ino));
    let mut bytes = Vec::new();
    fs::File::from(fd).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"ja\n");
    // The name itself now gives the new file.
    assert_eq!(t.resolve(&none()), Lang::De);
}

/// A FIFO at the name is looked at through a descriptor that opens
/// nothing, and is then passed over: it is never opened for reading,
/// so a writer waiting on it is not let through.
#[test]
fn a_fifo_at_the_name_is_never_opened() {
    let Some(t) = Tree::new("fifo-closed") else {
        return;
    };
    rustix::fs::mknodat(
        rustix::fs::CWD,
        t.path(),
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert_eq!(t.resolve(&lang_only(DE)), Lang::De);
    // No reader was left behind either: a write-only open that does
    // not wait finds nobody at the other end (fifo(7): ENXIO).
    let writer = rustix::fs::open(
        t.path(),
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    );
    assert_eq!(writer.err(), Some(Errno::NXIO));
}

impl Tree {
    fn missing_as(&self, uid: u32, root: u32) -> bool {
        let passwd = self.passwd_path();
        missing(&Places {
            passwd: &passwd,
            uid,
            root,
        })
    }

    fn is_missing(&self) -> bool {
        self.missing_as(self.uid, self.other())
    }
}

#[test]
fn missing_only_when_no_file_and_no_directory_is_in_the_way() {
    // No file in a trusted directory, or no directory yet: missing.
    if let Some(t) = Tree::new("missing-file") {
        assert!(t.is_missing());
    }
    if let Some(t) = Tree::bare("missing-config") {
        assert!(t.is_missing());
        fs::create_dir(t.home().join(".config")).unwrap();
        fs::set_permissions(t.home().join(".config"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(t.is_missing());
    }
    // Whatever is at the name, read or not, is not missing.
    for (name, t, uid) in hostile_trees() {
        let root = if uid == t.uid { t.other() } else { t.uid };
        assert_eq!(t.missing_as(uid, root), name == "missing", "{name}");
    }
    if let Some(t) = Tree::new("missing-good") {
        t.file(b"en\n");
        assert!(!t.is_missing());
        t.file(b"garbage");
        assert!(!t.is_missing());
    }
}

#[test]
fn missing_is_false_where_a_save_would_refuse() {
    // A directory on the way that is a link or open to writes by others.
    if let Some(t) = Tree::bare("missing-linked") {
        fs::create_dir(t.root.join("elsewhere")).unwrap();
        symlink(t.root.join("elsewhere"), t.home().join(".config")).unwrap();
        assert!(!t.is_missing());
    }
    if let Some(t) = Tree::new("missing-open") {
        fs::set_permissions(t.dir(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!t.is_missing());
    }
    // No entry in the passwd file, or a home that is not there.
    if let Some(t) = Tree::new("missing-nobody") {
        assert!(!t.missing_as(t.uid.wrapping_add(7).max(1), t.other()));
        t.passwd(t.uid, &t.root.join("gone"));
        assert!(!t.is_missing());
    }
}

#[test]
fn root_is_never_missing_a_language_file() {
    let Some(t) = Tree::bare("missing-root") else {
        return;
    };
    // The caller counted as root: nothing is looked at, nothing asked.
    assert!(!t.missing_as(t.uid, t.uid));
    assert!(!t.missing_as(0, t.other()));
    assert!(!t.home().join(".config").exists());
}

#[test]
fn what_the_dashboard_saves_is_the_setups_file() {
    let Some(t) = Tree::bare("missing-saved") else {
        return;
    };
    let passwd = t.passwd_path();
    let places = Places {
        passwd: &passwd,
        uid: t.uid,
        root: t.other(),
    };
    assert!(missing(&places));
    save_as_person(&places, Lang::En).unwrap();
    assert_eq!(t.content(), b"en\n");
    assert_eq!(mode_of(&t.path()), 0o600);
    assert!(!missing(&places));
    // As root: nothing written, the setup's code.
    let as_root = Places {
        passwd: &passwd,
        uid: t.uid,
        root: t.uid,
    };
    assert_eq!(save_as_person(&as_root, Lang::Ja), Err(REAL_UID_ROOT));
    assert_eq!(t.content(), b"en\n");
}
