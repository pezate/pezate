// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of `--from-setup` ([`crate::from_setup`]), with a fake system
//! and a fake terminal. Every key is synthetic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::from_setup::*;
use crate::*;

/// How the diff on the root screen names `level`: the screens' name with
/// the word of the file after it.
fn level_named(level: pezate_config::ProtectionLevel) -> String {
    let word = level.as_str();
    format!("Protect-{} ({word} in the file)", &word[2..])
}

const TEMPLATE: &str = include_str!("../../../packaging/polkit-1/pezate-config.rules.in");

/// A synthetic key; it must never appear in any output.
const KEY: &str = "sk-test-SYNTHETIC-KEY-0123456789abcdef";

/// The current file of most tests.
const CURRENT: &str = "[allow]\nunits = [\"nginx.service\", \"getty@tty1.service\"]\n\
packages_all_security = true\n";

/// A proposal with every mark kind: a unit added (WIDEN) and one removed
/// (REMOVE), upgrading every security update turned off (NARROW),
/// rollback made manual (LOWER), and an AI endpoint and model
/// (DESTINATION).
const PROPOSED: &str = "[allow]\nunits = [\"nginx.service\", \"postfix.service\"]\n\
packages_all_security = false\n\
[rollback]\nmode = \"manual\"\n\
[ai]\nendpoint = \"https://ai.example.invalid/v1\"\nmodel = \"m1\"\nlanguage = \"en\"\n";

static N: AtomicUsize = AtomicUsize::new(0);

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mkdir(p: &Path, mode: u32) {
    std::fs::create_dir_all(p).unwrap();
    chmod(p, mode);
}

fn put(p: &Path, content: &str) {
    std::fs::write(p, content).unwrap();
    chmod(p, 0o644);
}

fn ids() -> (u32, u32) {
    let m = std::fs::metadata("/proc/self").unwrap();
    (m.uid(), m.gid())
}

struct Env {
    base: PathBuf,
    paths: Paths,
    spaths: SetupPaths,
}

impl Env {
    /// With `current` as pezate.toml (none if `None`) and ai.d 0700.
    fn new(current: Option<&str>) -> Env {
        let base = std::env::temp_dir().join(format!(
            "pezate-cafs-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        mkdir(&base, 0o755);
        for d in ["etc/pezate", "share", "rules.d", "needrestart", "run"] {
            mkdir(&base.join(d), 0o755);
        }
        mkdir(&base.join("etc/pezate/ai.d"), 0o700);
        if let Some(c) = current {
            put(&base.join("etc/pezate/pezate.toml"), c);
        }
        put(&base.join("share/pezate-config.rules.in"), TEMPLATE);
        let (uid, gid) = ids();
        put(&base.join("group"), "root:x:0:\n");
        let s = |p: &str| base.join(p).to_str().unwrap().to_string();
        let paths = Paths {
            config_dir: s("etc/pezate"),
            config_name: "pezate.toml".to_string(),
            applied_name: "polkit-applied".to_string(),
            template_dir: s("share"),
            template_name: "pezate-config.rules.in".to_string(),
            rules_dir: s("rules.d"),
            rules_name: "50-pezate.rules".to_string(),
            healthcheck_dir: s("etc/pezate/healthcheck.d"),
            needrestart_dir: s("needrestart"),
            needrestart_name: "pezate.conf".to_string(),
            group_file: s("group"),
            passwd_file: s("passwd"),
            login_defs_file: s("login.defs"),
            owner: uid,
            group: gid,
        };
        let spaths = SetupPaths {
            lock: s("run/pezate-setup.lock"),
            before_setup_name: "pezate.toml.before-setup".to_string(),
            passwd: s("passwd"),
            signers_name: "signers.d".to_string(),
            snapper_configs: s("snapper/configs"),
        };
        Env {
            base,
            paths,
            spaths,
        }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }

    fn key_path(&self) -> PathBuf {
        self.p("etc/pezate/ai.d/api-key")
    }

    /// Every file below the base, with its content (the lock file left
    /// out: taking the lock may create it).
    fn snapshot(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        fn walk(d: &Path, acc: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
            let mut entries: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.path());
            for e in entries {
                if e.file_name() == "pezate-setup.lock" {
                    continue;
                }
                let ft = e.file_type().unwrap();
                if ft.is_dir() {
                    acc.push((e.path(), None));
                    walk(&e.path(), acc);
                } else {
                    acc.push((e.path(), std::fs::read(e.path()).ok()));
                }
            }
        }
        let mut acc = Vec::new();
        walk(&self.base, &mut acc);
        acc
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

type Hook = Box<dyn FnMut(usize)>;

/// What the fake terminal saw and answers.
struct TermState {
    answers: Vec<Option<String>>,
    asked: usize,
    shown: String,
    opened: bool,
    on_read: Option<Hook>,
    /// How many times typed-ahead input was dropped.
    flushed: usize,
    /// Each call of set_signals, in order.
    signals: Vec<bool>,
    /// Whether writes happened while ISIG was off: checked by the hook.
    signals_off: bool,
    /// Not a terminal (isatty(3) false).
    not_tty: bool,
    /// Answers typed ahead of the question at this index: dropped by
    /// `flush_input`, else read first.
    ahead: Vec<(usize, String)>,
    /// Answers typed while the question at this index waits
    /// [`QUIET_BEFORE_READ`]: dropped by the `flush_input` after `wait`;
    /// read first by a question that does not wait.
    in_quiet: Vec<(usize, String)>,
    /// Each call on the terminal, in order: "write", "flush_input",
    /// "flush_output", "wait" and "read".
    calls: Vec<&'static str>,
    /// The terminal's width (`None`: unknown, wrapped at 72 columns).
    columns: Option<usize>,
    /// The terminal's height (`None`: unknown). Tall by default, so that
    /// root's last check is one page unless a test says otherwise.
    rows: Option<usize>,
    /// Whether the screen's sentences are left as they are, not wrapped:
    /// the tests of what is shown read whole sentences; the tests of the
    /// layout (`tests_setup_texts.rs`) turn the wrapping on.
    unwrapped: bool,
    /// How much was shown when each line was read.
    reads: Vec<usize>,
}

struct FakeTerm(Rc<RefCell<TermState>>);

impl Terminal for FakeTerm {
    fn write_str(&mut self, s: &str) -> Result<(), ()> {
        let mut st = self.0.borrow_mut();
        st.calls.push("write");
        st.shown.push_str(s);
        Ok(())
    }
    fn read_line(&mut self) -> Result<Option<String>, ()> {
        let mut st = self.0.borrow_mut();
        st.calls.push("read");
        let at = st.shown.len();
        st.reads.push(at);
        let i = st.asked;
        if let Some(at) = st.ahead.iter().position(|(n, _)| *n == i) {
            // Typed ahead and not dropped: it answers the question.
            return Ok(Some(st.ahead.remove(at).1));
        }
        if let Some(at) = st.in_quiet.iter().position(|(n, _)| *n == i) {
            // Typed just after the question, which did not wait.
            return Ok(Some(st.in_quiet.remove(at).1));
        }
        st.asked += 1;
        if let Some(h) = st.on_read.as_mut() {
            h(i);
        }
        Ok(st.answers.get(i).cloned().flatten())
    }
    fn flush_input(&mut self) -> Result<(), ()> {
        let mut st = self.0.borrow_mut();
        st.calls.push("flush_input");
        st.flushed += 1;
        let i = st.asked;
        st.ahead.retain(|(n, _)| *n != i);
        Ok(())
    }
    fn flush_output(&mut self) -> Result<(), ()> {
        self.0.borrow_mut().calls.push("flush_output");
        Ok(())
    }
    fn wait(&mut self, d: std::time::Duration) {
        // No real wait: what was typed meanwhile has now arrived.
        assert_eq!(d, QUIET_BEFORE_READ);
        let mut st = self.0.borrow_mut();
        st.calls.push("wait");
        let i = st.asked;
        let (now, later): (Vec<_>, Vec<_>) = std::mem::take(&mut st.in_quiet)
            .into_iter()
            .partition(|(n, _)| *n == i);
        st.in_quiet = later;
        st.ahead.extend(now);
    }
    fn is_terminal(&mut self) -> bool {
        !self.0.borrow().not_tty
    }
    fn set_signals(&mut self, on: bool) -> Result<(), ()> {
        let mut st = self.0.borrow_mut();
        st.signals.push(on);
        st.signals_off = !on;
        Ok(())
    }
    fn columns(&mut self) -> Option<usize> {
        self.0.borrow().columns
    }
    fn rows(&mut self) -> Option<usize> {
        self.0.borrow().rows
    }
    fn wrap_width(&mut self) -> usize {
        let st = self.0.borrow();
        if st.unwrapped {
            usize::MAX
        } else {
            pezate_i18n::wrap_width(st.columns)
        }
    }
}

struct Sys {
    env_fd: Option<OsString>,
    /// `SUDO_UID` as the fake system gives it.
    sudo_uid: Option<OsString>,
    pid: u32,
    term: Rc<RefCell<TermState>>,
    audit: RefCell<Vec<String>>,
    audit_fails: bool,
    /// The temporary file chmodded just before the rename of this name.
    chmod_before_rename: Option<(PathBuf, u32)>,
    /// A rename that fails the first time, standing for a crash.
    fail_before_rename: Option<&'static str>,
    /// A rename that fails the second time (the restore after a failure).
    fail_restore: Option<&'static str>,
    /// How many renames of each name were asked for.
    rename_calls: RefCell<Vec<String>>,
    /// Whether every rename happened with ISIG off.
    renames_with_signals: RefCell<Vec<bool>>,
    /// What [`SetupSystem::snapshot_available`] says.
    snapshot_available: bool,
    /// What [`SetupSystem::snapper_installed`] says.
    snapper_installed: bool,
    /// The frame on fd 3 (`None`: no fd 3); `Err` stands for a fd 3 that
    /// is not a pipe.
    launcher: Result<Option<Vec<u8>>, ()>,
    /// The group file the fake usermod and gpasswd edit.
    group_file: Option<PathBuf>,
    /// Whether the fake usermod succeeds.
    usermod_ok: bool,
    /// Each usermod (`add <name>`) and gpasswd (`remove <name>`) call.
    group_calls: RefCell<Vec<String>>,
    /// A file put in place (path, text) just before the file of this name
    /// gets its name: another process that won the race.
    put_before_rename: Option<(&'static str, PathBuf, String)>,
    /// A directory moved aside (to `<path>.moved`) and an empty one made
    /// in its place just before the file of this name gets its name.
    swap_dir_before_rename: Option<(&'static str, PathBuf)>,
    /// What the fake host id file says.
    host_id: Result<String, ()>,
    /// The fake random policy id.
    random_id: Result<String, ()>,
    /// What the fake ssh-keygen prints (`Err`: it failed).
    signature: Result<String, ()>,
    /// How the fake ssh-keygen's next runs end, before `signature` is
    /// used: one entry is taken by each run.
    sign_ends: RefCell<std::collections::VecDeque<pezate_approval::signing::Attempt>>,
    /// Each signing request: uid, gid, home, key, bytes, and how much of
    /// the screen was shown when it came.
    sign_calls: RefCell<Vec<SignCall>>,
    /// What the fake passphrase check finds (`Err`: it could not run).
    passphrase: Result<crate::auto_policy::Passphrase, ()>,
    /// Each passphrase check's request, as [`Sys::sign_calls`].
    passphrase_calls: RefCell<Vec<SignCall>>,
    /// The directory the fake snapper edits (`snapper/configs`).
    snapper_dir: Option<PathBuf>,
    /// Each argv the fake snapper was given.
    snapper_calls: RefCell<Vec<Vec<String>>>,
    /// The fake snapper fails, changing nothing, at the call whose last
    /// argument starts with the text, counted from 0 among those calls.
    snapper_fail: Vec<(&'static str, usize)>,
    /// The terminal cannot be opened.
    no_tty: bool,
    /// Each argv the fake systemctl was given.
    systemctl_calls: RefCell<Vec<Vec<String>>>,
    /// The fake `systemctl restart` fails.
    restart_fails: bool,
    /// The fake `systemctl start` fails.
    start_fails: bool,
    /// How many `is-active` calls answer "not active" before one answers
    /// "active" (`usize::MAX`: never).
    inactive_for: usize,
    /// How many pauses between two `is-active` calls were asked for.
    pauses: RefCell<usize>,
    /// The renames done when `systemctl restart` was asked for.
    renames_at_restart: RefCell<Option<Vec<String>>>,
    /// The draw-only role the launcher left running, given out once.
    pub(crate) draw: RefCell<Option<Box<dyn review::DrawRole>>>,
    /// What [`SetupSystem::draw_role`] says when no role is given:
    /// `Some(true)` a role was handed over and stopped (the fallback),
    /// `Some(false)` one was handed over and could not be stopped.
    pub(crate) draw_handed: std::cell::Cell<Option<bool>>,
    /// What [`SetupSystem::draw_size_env`] gives: the size before the
    /// role (tall, as the terminal's own rows are, unless a test says
    /// otherwise).
    pub(crate) draw_size: Option<OsString>,
    /// The first byte of the next nonce (each run gets another one);
    /// `None`: the system has no random bytes.
    pub(crate) nonce: std::cell::Cell<Option<u8>>,
}

/// One request to the fake signing child.
#[derive(Debug, Clone)]
struct SignCall {
    uid: u32,
    gid: u32,
    home: String,
    key: String,
    bytes: Vec<u8>,
    shown_before: String,
}

impl Sys {
    fn new(answers: &[&str]) -> Sys {
        Sys {
            env_fd: None,
            sudo_uid: None,
            pid: std::process::id(),
            term: Rc::new(RefCell::new(TermState {
                answers: answers.iter().map(|a| Some(a.to_string())).collect(),
                asked: 0,
                shown: String::new(),
                opened: false,
                on_read: None,
                flushed: 0,
                signals: Vec::new(),
                signals_off: false,
                not_tty: false,
                ahead: Vec::new(),
                in_quiet: Vec::new(),
                calls: Vec::new(),
                columns: None,
                rows: Some(10_000),
                unwrapped: true,
                reads: Vec::new(),
            })),
            audit: RefCell::new(Vec::new()),
            audit_fails: false,
            chmod_before_rename: None,
            fail_before_rename: None,
            fail_restore: None,
            rename_calls: RefCell::new(Vec::new()),
            renames_with_signals: RefCell::new(Vec::new()),
            snapshot_available: false,
            snapper_installed: false,
            launcher: Ok(None),
            group_file: None,
            usermod_ok: true,
            group_calls: RefCell::new(Vec::new()),
            put_before_rename: None,
            swap_dir_before_rename: None,
            host_id: Err(()),
            random_id: Err(()),
            signature: Err(()),
            sign_ends: RefCell::new(std::collections::VecDeque::new()),
            sign_calls: RefCell::new(Vec::new()),
            passphrase: Ok(crate::auto_policy::Passphrase::NotEmpty),
            passphrase_calls: RefCell::new(Vec::new()),
            snapper_dir: None,
            snapper_calls: RefCell::new(Vec::new()),
            snapper_fail: Vec::new(),
            no_tty: false,
            systemctl_calls: RefCell::new(Vec::new()),
            restart_fails: false,
            start_fails: false,
            inactive_for: 0,
            pauses: RefCell::new(0),
            renames_at_restart: RefCell::new(None),
            draw: RefCell::new(None),
            draw_handed: std::cell::Cell::new(None),
            draw_size: Some(OsString::from("200x9999")),
            nonce: std::cell::Cell::new(Some(1)),
        }
    }

    fn all_yes() -> Sys {
        Sys::new(&["y"; 32])
    }

    fn shown(&self) -> String {
        self.term.borrow().shown.clone()
    }

    fn asked(&self) -> usize {
        self.term.borrow().asked
    }
}

impl System for Sys {
    fn euid(&self) -> u32 {
        0
    }
    fn now(&self) -> Option<u64> {
        Some(1_790_000_000)
    }
    fn before_rename(&self, name: &str) -> Result<(), Error> {
        self.renames_with_signals
            .borrow_mut()
            .push(!self.term.borrow().signals_off);
        let seen = {
            let mut calls = self.rename_calls.borrow_mut();
            let seen = calls.iter().filter(|n| **n == name).count();
            calls.push(name.to_string());
            seen
        };
        // Before the failure below, which may be for the same name.
        if let Some((n, path)) = &self.swap_dir_before_rename {
            if *n == name && seen == 0 {
                let mut aside = path.clone().into_os_string();
                aside.push(".moved");
                std::fs::rename(path, &aside).unwrap();
                mkdir(path, 0o755);
            }
        }
        if self.fail_before_rename == Some(name) && seen == 0 {
            return Err(Error::new("crash"));
        }
        if self.fail_restore == Some(name) && seen == 1 {
            return Err(Error::new("crash"));
        }
        if let Some((n, path, text)) = &self.put_before_rename {
            if *n == name {
                put(path, text);
            }
        }
        if let Some((dir, mode)) = &self.chmod_before_rename {
            if name == "api-key" {
                chmod(
                    &dir.join(format!(".api-key.tmp-{}", std::process::id())),
                    *mode,
                );
            }
        }
        Ok(())
    }
}

impl SetupSystem for Sys {
    fn as_system(&self) -> &dyn System {
        self
    }
    fn harden(&self) -> Result<(), ()> {
        Ok(())
    }
    fn lock_fd_env(&self) -> Option<OsString> {
        self.env_fd.clone()
    }
    fn sudo_uid_env(&self) -> Option<OsString> {
        self.sudo_uid.clone()
    }
    fn terminal(&self) -> Result<Box<dyn Terminal>, ()> {
        if self.no_tty {
            return Err(());
        }
        self.term.borrow_mut().opened = true;
        Ok(Box::new(FakeTerm(self.term.clone())))
    }
    fn review_nonce(&self) -> Result<[u8; 32], ()> {
        let n = self.nonce.get().ok_or(())?;
        self.nonce.set(Some(n.wrapping_add(1)));
        Ok([n; 32])
    }
    fn draw_size_env(&self) -> Option<OsString> {
        self.draw_size.clone()
    }
    fn draw_fell_back(&self) -> bool {
        self.draw_handed.get() == Some(true)
    }
    fn draw_role(&self) -> Result<Option<Box<dyn review::DrawRole>>, ()> {
        if self.draw_handed.get() == Some(false) {
            return Err(());
        }
        Ok(self.draw.borrow_mut().take())
    }
    fn audit(&self, line: &str) -> Result<(), ()> {
        self.audit.borrow_mut().push(line.to_string());
        if self.audit_fails {
            Err(())
        } else {
            Ok(())
        }
    }
    fn pid(&self) -> u32 {
        self.pid
    }
    fn snapshot_available(&self) -> bool {
        self.snapshot_available
    }
    fn snapper_installed(&self) -> bool {
        self.snapper_installed
    }
    fn launcher_input(&self) -> Result<Option<Vec<u8>>, ()> {
        self.launcher.clone()
    }
    fn add_to_group(&self, name: &str) -> Result<(), ()> {
        self.group_calls.borrow_mut().push(format!("add {name}"));
        if !self.usermod_ok {
            return Err(());
        }
        let f = self.group_file.as_ref().unwrap();
        let text = std::fs::read_to_string(f).unwrap();
        std::fs::write(
            f,
            text.replace(
                "pezate-admin:x:990:\n",
                &format!("pezate-admin:x:990:{name}\n"),
            ),
        )
        .unwrap();
        Ok(())
    }
    fn host_id(&self) -> Result<String, ()> {
        self.host_id.clone()
    }
    fn snapper_run(&self, args: &[&str]) -> Result<(), ()> {
        let last = args.last().copied().unwrap_or_default();
        let fails = self.snapper_fail.iter().any(|(prefix, nth)| {
            last.starts_with(prefix)
                && self
                    .snapper_calls
                    .borrow()
                    .iter()
                    .filter(|c| c.last().is_some_and(|l| l.starts_with(prefix)))
                    .count()
                    == *nth
        });
        self.snapper_calls
            .borrow_mut()
            .push(args.iter().map(|a| a.to_string()).collect());
        if fails {
            return Err(());
        }
        setup_snapper_tests::fake_snapper(self.snapper_dir.as_ref().unwrap(), args);
        Ok(())
    }
    fn systemctl_run(&self, args: &[&str]) -> Result<(), ()> {
        self.systemctl_calls
            .borrow_mut()
            .push(args.iter().map(|a| a.to_string()).collect());
        match args.first().copied() {
            Some("restart") => {
                *self.renames_at_restart.borrow_mut() = Some(self.rename_calls.borrow().clone());
                if self.restart_fails {
                    Err(())
                } else {
                    Ok(())
                }
            }
            Some("is-active") => {
                let asked = self
                    .systemctl_calls
                    .borrow()
                    .iter()
                    .filter(|c| c[0] == "is-active")
                    .count();
                if asked > self.inactive_for {
                    Ok(())
                } else {
                    Err(())
                }
            }
            Some("start") => {
                if self.start_fails {
                    Err(())
                } else {
                    Ok(())
                }
            }
            _ => panic!("{args:?}"),
        }
    }
    fn pause(&self) {
        *self.pauses.borrow_mut() += 1;
    }
    fn random_id(&self) -> Result<String, ()> {
        self.random_id.clone()
    }
    fn sign_policy(
        &self,
        req: &crate::auto_policy::SignRequest<'_>,
    ) -> pezate_approval::signing::Attempt {
        use pezate_approval::signing::Attempt;
        self.sign_calls.borrow_mut().push(SignCall {
            uid: req.uid,
            gid: req.gid,
            home: req.home.to_string(),
            key: req.key.clone(),
            bytes: req.bytes.to_vec(),
            shown_before: self.term.borrow().shown.clone(),
        });
        if let Some(end) = self.sign_ends.borrow_mut().pop_front() {
            return end;
        }
        match &self.signature {
            Ok(s) => Attempt::Signed(s.clone().into_bytes()),
            Err(()) => Attempt::Stopped,
        }
    }
    fn key_passphrase(
        &self,
        req: &crate::auto_policy::SignRequest<'_>,
    ) -> Result<crate::auto_policy::Passphrase, ()> {
        self.passphrase_calls.borrow_mut().push(SignCall {
            uid: req.uid,
            gid: req.gid,
            home: req.home.to_string(),
            key: req.key.clone(),
            bytes: req.bytes.to_vec(),
            shown_before: self.term.borrow().shown.clone(),
        });
        self.passphrase
    }
    fn remove_from_group(&self, name: &str) -> Result<(), ()> {
        self.group_calls.borrow_mut().push(format!("remove {name}"));
        let f = self.group_file.as_ref().unwrap();
        let text = std::fs::read_to_string(f).unwrap();
        std::fs::write(
            f,
            text.replace(
                &format!("pezate-admin:x:990:{name}\n"),
                "pezate-admin:x:990:\n",
            ),
        )
        .unwrap();
        Ok(())
    }
}

fn read_proc_locks() -> String {
    std::fs::read_to_string("/proc/locks").unwrap_or_default()
}

fn bundle_json(base: &str, config: &str, key: Option<&str>, lang: &str) -> String {
    let mut v = serde_json::json!({
        "base_sha256": base,
        "config_toml": config,
        "language": lang,
    });
    if let Some(k) = key {
        v["ai_key"] = serde_json::Value::from(k);
    }
    v.to_string()
}

fn base_of(text: &str) -> String {
    pezate_plan_model::hash_bytes(text.as_bytes())
}

/// The file the setup writes for the proposed `text`: its values in the
/// setup's own layout.
fn rendered(text: &str) -> String {
    render_config(&pezate_config::parse(text.as_bytes()).unwrap()).unwrap()
}

struct Outcome {
    result: Result<SetupReport, Error>,
    out: String,
    /// How far the run went.
    progress: Progress,
}

fn run_with(env: &Env, sys: &Sys, bundle: &str) -> Outcome {
    let mut out = Vec::new();
    let mut input = bundle.as_bytes();
    let mut progress = Progress::default();
    let result = run_from_setup(
        &env.paths,
        &env.spaths,
        sys,
        &mut input,
        &mut read_proc_locks,
        &mut out,
        &mut progress,
    );
    Outcome {
        result,
        out: String::from_utf8(out).unwrap(),
        progress,
    }
}

/// How long a test waits for the setup lock a previous run on the same
/// [`Env`] let go of. The lock belongs to the open file description
/// (flock(2)): when another test of this binary starts a program
/// (`Command`) at that moment, the child holds copies of every open
/// descriptor, this one too, from fork(2) until its execve(2) closes the
/// close-on-exec ones, so the lock can stay taken for a moment after the
/// run closed its own descriptor. A run with an inherited descriptor
/// can also be refused for a moment: it looks for its own lock in
/// `/proc/locks`, which is read in several read(2) calls, and while the
/// other tests take and let go of their locks in between, a line can be
/// skipped (the text is made again from a position at each read).
const LOCK_FREE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// [`run_with`] on an [`Env`] an earlier run in the same test used (or
/// again in a loop), or with a descriptor it names in the variable,
/// when the test expects the run to get the lock: a
/// `setup_busy` is tried again until [`LOCK_FREE_WAIT`]. Nothing is
/// read, asked or written before the lock is taken, so a refused try
/// changes nothing. A lock that stays taken still ends in `setup_busy`.
fn run_again(env: &Env, sys: &Sys, bundle: &str) -> Outcome {
    let until = std::time::Instant::now() + LOCK_FREE_WAIT;
    loop {
        let o = run_with(env, sys, bundle);
        match &o.result {
            Err(e) if e.code == "setup_busy" && std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => return o,
        }
    }
}

fn code(o: &Outcome) -> &'static str {
    match &o.result {
        Ok(_) => panic!("accepted:\n{}", o.out),
        Err(e) => e.code,
    }
}

/// The number of marked lines of `PROPOSED` over `CURRENT`.
fn marks_of(current: Option<&str>, proposed: &str) -> usize {
    let c = current.map(|t| pezate_config::parse(t.as_bytes()).unwrap());
    let p = pezate_config::parse(proposed.as_bytes()).unwrap();
    pezate_config_diff::diff(c.as_ref(), &p)
        .unwrap()
        .marked_count()
}

// --- the bundle ---------------------------------------------------------

#[test]
fn the_bundle_is_read_strictly() {
    let good = bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en");
    let b = parse_bundle(good.as_bytes()).unwrap();
    assert_eq!(b.base_sha256, BASE_NONE);
    assert_eq!(b.language, pezate_config::Language::En);
    assert_eq!(b.ai_key.as_ref().unwrap().bytes(), KEY.as_bytes());
    assert!(!format!("{b:?}").contains(KEY));
    // Without a key, and with a null key.
    let no_key = bundle_json(BASE_NONE, PROPOSED, None, "en");
    assert!(parse_bundle(no_key.as_bytes()).unwrap().ai_key.is_none());
    let null = r#"{"base_sha256":"none","config_toml":"","language":"en","ai_key":null}"#;
    assert!(parse_bundle(null.as_bytes()).unwrap().ai_key.is_none());
    let sha = format!("sha256:{}", "0".repeat(64));
    assert!(parse_bundle(bundle_json(&sha, "", None, "en").as_bytes()).is_ok());

    for bad in [
        String::new(),
        "not json".to_string(),
        "[]".to_string(),
        format!("{good} x"),
        // A key the bundle does not have (fd 3's fields among them).
        good.replacen('{', r#"{"signer_pubkey":"x","#, 1),
        good.replacen('{', r#"{"start_fetch":true,"#, 1),
        good.replacen('{', r#"{"schema":"pezate-setup-bundle/1","#, 1),
        // A repeated key.
        good.replacen('{', r#"{"config_toml":"","#, 1),
        // A missing key.
        r#"{"base_sha256":"none","config_toml":""}"#.to_string(),
        r#"{"base_sha256":"none","language":"en"}"#.to_string(),
        // Wrong types and values.
        r#"{"base_sha256":1,"config_toml":"","language":"en"}"#.to_string(),
        bundle_json("sha256:abc", "", None, "en"),
        bundle_json(&format!("sha256:{}", "A".repeat(64)), "", None, "en"),
        bundle_json("", "", None, "en"),
        bundle_json(BASE_NONE, "", None, "EN"),
        bundle_json(BASE_NONE, "", None, "jp"),
        bundle_json(BASE_NONE, "", Some(""), "en"),
        bundle_json(BASE_NONE, "", Some("sk-test with space"), "en"),
        bundle_json(BASE_NONE, "", Some("sk-test-\u{e9}"), "en"),
        bundle_json(BASE_NONE, "", Some("sk-test-\n"), "en"),
        bundle_json(BASE_NONE, "", Some(&"k".repeat(KEY_MAX + 1)), "en"),
    ] {
        let e = parse_bundle(bad.as_bytes()).unwrap_err();
        assert_eq!(e.code, "bundle_invalid", "{bad}");
        assert!(e.detail.is_none());
    }
    assert!(
        parse_bundle(bundle_json(BASE_NONE, "", Some(&"k".repeat(KEY_MAX)), "en").as_bytes())
            .is_ok()
    );
}

#[test]
fn the_bundle_is_at_most_64_kib() {
    let mut exact: &[u8] = &[b' '; BUNDLE_MAX];
    assert_eq!(read_bundle(&mut exact).unwrap().bytes().len(), BUNDLE_MAX);
    let mut over: &[u8] = &[b' '; BUNDLE_MAX + 1];
    assert_eq!(read_bundle(&mut over).unwrap_err().code, "bundle_too_large");
    let big = vec![b' '; 10 * BUNDLE_MAX];
    let mut big: &[u8] = &big;
    assert_eq!(read_bundle(&mut big).unwrap_err().code, "bundle_too_large");
    assert_eq!(
        parse_bundle(&vec![b' '; BUNDLE_MAX + 1]).unwrap_err().code,
        "bundle_too_large"
    );
    // Through the whole run: refused, nothing written.
    let env = Env::new(None);
    let before = env.snapshot();
    let long = format!(
        "{}{}",
        bundle_json(BASE_NONE, PROPOSED, None, "en"),
        " ".repeat(BUNDLE_MAX)
    );
    let o = run_with(&env, &Sys::all_yes(), &long);
    assert_eq!(code(&o), "bundle_too_large");
    assert_eq!(env.snapshot(), before);
}

#[test]
fn a_bad_bundle_writes_nothing_and_says_nothing_of_it() {
    let env = Env::new(None);
    let before = env.snapshot();
    let bad = format!(r#"{{"ai_key":"{KEY}","extra":1}}"#);
    let sys = Sys::all_yes();
    let o = run_with(&env, &sys, &bad);
    assert_eq!(code(&o), "bundle_invalid");
    let e = o.result.unwrap_err();
    assert!(!e.to_string().contains(KEY));
    assert!(!o.out.contains(KEY));
    assert!(!sys.term.borrow().opened);
    assert_eq!(env.snapshot(), before);
}

// --- the lock -----------------------------------------------------------

fn lock_file(env: &Env) -> std::fs::File {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&env.spaths.lock)
        .unwrap();
    chmod(Path::new(&env.spaths.lock), 0o600);
    f
}

fn take(env: &Env, fd: Option<&str>, pid: u32) -> Result<lock::SetupLock, Error> {
    lock::take(
        &env.spaths.lock,
        env.paths.owner,
        fd.map(std::ffi::OsStr::new),
        pid,
        &read_proc_locks(),
    )
}

/// [`take`] by this pid, when the test expects to get the lock: once a
/// lock this test held was let go of (`fd` `None`), or with the
/// variable naming the descriptor that holds it. A `setup_busy` is
/// tried again until [`LOCK_FREE_WAIT`] (see there why either can be
/// refused for a moment).
fn take_again(env: &Env, fd: Option<&str>) -> Result<lock::SetupLock, Error> {
    let until = std::time::Instant::now() + LOCK_FREE_WAIT;
    loop {
        match take(env, fd, std::process::id()) {
            Err(e) if e.code == "setup_busy" && std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return r,
        }
    }
}

/// `LOCK_EX | LOCK_NB` on `f`, once a lock this test held on another
/// descriptor of the same file was let go of, tried again until
/// [`LOCK_FREE_WAIT`] while it answers `EWOULDBLOCK`.
fn flock_again(f: &std::fs::File) {
    let until = std::time::Instant::now() + LOCK_FREE_WAIT;
    loop {
        match rustix::fs::flock(f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Err(rustix::io::Errno::WOULDBLOCK) if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            r => return r.unwrap(),
        }
    }
}

#[test]
fn the_lock_without_the_variable() {
    let env = Env::new(None);
    // Free: taken (and the file made 0600).
    let held = take(&env, None, std::process::id()).unwrap();
    let m = std::fs::metadata(&env.spaths.lock).unwrap();
    assert_eq!(m.mode() & 0o777, 0o600);
    // Taken: busy.
    assert_eq!(
        take(&env, None, std::process::id()).unwrap_err().code,
        "setup_busy"
    );
    drop(held);
    assert!(take_again(&env, None).is_ok());
}

#[test]
fn the_lock_held_by_the_inherited_descriptor() {
    let env = Env::new(None);
    let f = lock_file(&env);
    rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let n = f.as_raw_fd().to_string();
    // The variable names the descriptor that holds it, held by this pid.
    let held = take_again(&env, Some(&n)).unwrap();
    if held.moved() {
        // The lock moved to the tool's own descriptor, which is
        // close-on-exec: the inherited one (what usermod and gpasswd
        // inherit) holds nothing any more. Once the tool's own lock is
        // gone, the file is free while the inherited descriptor is still
        // open.
        drop(held);
        flock_again(&f);
        let other = take(&env, None, std::process::id());
        assert_eq!(other.unwrap_err().code, "setup_busy", "f holds it again");
        rustix::fs::flock(&f, rustix::fs::FlockOperation::Unlock).unwrap();
        assert!(take(&env, None, std::process::id()).is_ok());
        flock_again(&f);
    } else {
        // pidfd_getfd(2) is not allowed here (an old kernel or a
        // sandbox): the inherited descriptor keeps the lock, as before.
        eprintln!("pidfd_getfd not allowed: the lock was not moved");
        drop(held);
    }
    // Held by another pid (as /proc/locks would show for another setup).
    assert_eq!(
        take(&env, Some(&n), std::process::id().wrapping_add(1))
            .unwrap_err()
            .code,
        "setup_busy"
    );
    // Without the variable, the same lock is someone else's.
    assert_eq!(
        take(&env, None, std::process::id()).unwrap_err().code,
        "setup_busy"
    );
    // The variable alone is no proof: a descriptor of another file.
    let other = std::fs::File::open(env.p("share/pezate-config.rules.in")).unwrap();
    let m = other.as_raw_fd().to_string();
    assert_eq!(
        take(&env, Some(&m), std::process::id()).unwrap_err().code,
        "lock_unsafe"
    );
    for bad in ["", "x", "-1", "0", "1", "2", "3x", "99999999999", "1234567"] {
        assert_eq!(
            take(&env, Some(bad), std::process::id()).unwrap_err().code,
            "lock_unsafe",
            "{bad:?}"
        );
    }
}

#[test]
fn the_variable_with_a_free_lock_takes_it() {
    let env = Env::new(None);
    let f = lock_file(&env);
    let n = f.as_raw_fd().to_string();
    let held = take(&env, Some(&n), std::process::id()).unwrap();
    assert_eq!(
        take(&env, None, std::process::id()).unwrap_err().code,
        "setup_busy"
    );
    drop(held);
}

#[test]
fn an_unsafe_lock_file_is_refused() {
    let env = Env::new(None);
    let _f = lock_file(&env);
    chmod(Path::new(&env.spaths.lock), 0o644);
    assert_eq!(
        take(&env, None, std::process::id()).unwrap_err().code,
        "lock_unsafe"
    );
    std::fs::remove_file(&env.spaths.lock).unwrap();
    std::os::unix::fs::symlink(env.p("group"), &env.spaths.lock).unwrap();
    assert_eq!(
        take(&env, None, std::process::id()).unwrap_err().code,
        "lock_unsafe"
    );
    std::fs::remove_file(&env.spaths.lock).unwrap();
    chmod(&env.p("run"), 0o777);
    assert_eq!(
        take(&env, None, std::process::id()).unwrap_err().code,
        "lock_unsafe"
    );
    chmod(&env.p("run"), 0o755);
}

#[test]
fn proc_locks_lines_are_read_by_the_manual_page() {
    let text = "1: POSIX  ADVISORY  WRITE 77 08:01:7864448 0 EOF\n\
2: FLOCK  ADVISORY  READ  77 08:01:7864448 0 EOF\n\
3: -> FLOCK  ADVISORY  WRITE 77 08:01:7864448 0 EOF\n\
4: FLOCK  ADVISORY  WRITE 78 08:01:7864448 0 EOF\n\
5: FLOCK  ADVISORY  WRITE 77 00:2f:32388 0 EOF\n";
    assert!(lock::held_by(text, 0, 0x2f, 32388, 77));
    assert!(!lock::held_by(text, 0, 0x2f, 32388, 78));
    assert!(lock::held_by(text, 8, 1, 7864448, 78));
    // A POSIX lock, a shared lock or a waiter is not the setup lock.
    assert!(!lock::held_by(text, 8, 1, 7864448, 77));
    assert!(!lock::held_by("", 8, 1, 7864448, 77));
}

#[test]
fn a_busy_lock_refuses_the_run() {
    let env = Env::new(None);
    let _held = take(&env, None, std::process::id()).unwrap();
    let before = env.snapshot();
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "setup_busy");
    assert_eq!(env.snapshot(), before);
}

#[test]
fn the_run_with_the_inherited_lock() {
    let env = Env::new(None);
    let f = lock_file(&env);
    rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let mut sys = Sys::all_yes();
    sys.env_fd = Some(OsString::from(f.as_raw_fd().to_string()));
    let o = run_again(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
}

// --- refusals before anything is asked ----------------------------------

#[test]
fn temporary_files_of_a_killed_run_are_reported_and_left() {
    let env = Env::new(Some(CURRENT));
    let rules = env.paths.rules_name.clone();
    for f in [
        "etc/pezate/.pezate.toml.tmp-12345".to_string(),
        "etc/pezate/.pezate.toml.before-setup.tmp-7".to_string(),
        "etc/pezate/ai.d/.api-key.tmp-99".to_string(),
        format!("rules.d/.{rules}.tmp-3"),
        // Not of that form, or another package's rules: not reported.
        "etc/pezate/.pezate.toml.tmp-".to_string(),
        "etc/pezate/.pezate.toml.tmp-1x".to_string(),
        "etc/pezate/pezate.toml.tmp-1".to_string(),
        "rules.d/.10-other.rules.tmp-3".to_string(),
    ] {
        put(&env.p(&f), "half\n");
    }
    put(&env.p("etc/pezate/polkit-applied"), "anything\n");
    let before = env.snapshot();
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    // Reported first, even when the marker then refuses the run.
    assert_eq!(code(&o), "setup_already_done");
    let cdir = env.paths.config_dir.trim_end_matches('/');
    let rdir = env.paths.rules_dir.trim_end_matches('/');
    let expected = [
        format!("{cdir}/.pezate.toml.before-setup.tmp-7"),
        format!("{cdir}/.pezate.toml.tmp-12345"),
        format!("{cdir}/ai.d/.api-key.tmp-99"),
        format!("{rdir}/.{rules}.tmp-3"),
    ]
    .iter()
    .map(|p| format!("{LEFTOVER_TEMP_LINE}{p}\n"))
    .collect::<String>();
    assert_eq!(o.out, format!("{expected}{ALREADY_DONE_LINE}\n"));
    // Nothing is removed.
    assert_eq!(env.snapshot(), before);
    assert!(LEFTOVER_TEMP_LINE.is_ascii());
}

#[test]
fn the_marker_refuses_with_the_launchers_line() {
    assert_eq!(ALREADY_DONE_LINE, pezate_setup_root::ALREADY_DONE_LINE);
    assert_eq!(LOCK_FD_ENV, pezate_setup_root::LOCK_FD_ENV);
    assert_eq!(BUNDLE_MAX, pezate_setup_root::BUNDLE_MAX);
    let env = Env::new(Some(CURRENT));
    put(&env.p("etc/pezate/polkit-applied"), "anything\n");
    let before = env.snapshot();
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "setup_already_done");
    assert_eq!(o.out, format!("{ALREADY_DONE_LINE}\n"));
    assert!(!sys.term.borrow().opened);
    assert_eq!(env.snapshot(), before);
    // Even as a link or a directory.
    std::fs::remove_file(env.p("etc/pezate/polkit-applied")).unwrap();
    std::os::unix::fs::symlink("nowhere", env.p("etc/pezate/polkit-applied")).unwrap();
    let o = run_again(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, None, "en"),
    );
    assert_eq!(code(&o), "setup_already_done");
}

#[test]
fn the_base_hash_must_be_the_current_file() {
    let env = Env::new(Some(CURRENT));
    let before = env.snapshot();
    let sys = Sys::all_yes();
    for base in [
        BASE_NONE.to_string(),
        base_of("other"),
        format!("sha256:{}", "0".repeat(64)),
    ] {
        let o = run_again(&env, &sys, &bundle_json(&base, PROPOSED, Some(KEY), "en"));
        assert_eq!(code(&o), "config_changed_since_setup", "{base}");
    }
    assert_eq!(env.snapshot(), before);
    // With no file, only the empty marker.
    let env = Env::new(None);
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(""), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "config_changed_since_setup");
    assert!(!sys.term.borrow().opened);
}

#[test]
fn the_base_is_checked_again_after_the_answers() {
    let env = Env::new(Some(CURRENT));
    let before_text = env.p("etc/pezate/pezate.toml");
    let sys = Sys::all_yes();
    let marks = marks_of(Some(CURRENT), PROPOSED);
    // At the last answer, someone changes the file.
    let path = before_text.clone();
    sys.term.borrow_mut().on_read = Some(Box::new(move |i| {
        if i == marks {
            put(&path, "[allow]\nunits = []\n");
        }
    }));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "config_changed_since_setup");
    assert!(!env.key_path().exists());
    assert!(!env.p("etc/pezate/polkit-applied").exists());
    assert!(!env.p("rules.d/50-pezate.rules").exists());
    assert_eq!(
        std::fs::read_to_string(&before_text).unwrap(),
        "[allow]\nunits = []\n"
    );
}

#[test]
fn an_ai_check_failure_is_a_refusal() {
    let env = Env::new(None);
    let before = env.snapshot();
    let sys = Sys::all_yes();
    let refused = PROPOSED.replace("ai.example.invalid/v1", "ai.example.invalid:8443/v1");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, &refused, Some(KEY), "en"),
    );
    let e = o.result.unwrap_err();
    assert_eq!(e.code, "setup_ai_refused");
    assert_eq!(e.detail, Some(pezate_config::ai::ENDPOINT_PORT));
    assert_eq!(e.field, Some("ai.endpoint"));
    assert_eq!(e.exit_code(), 4);
    assert!(!sys.term.borrow().opened);
    assert_eq!(env.snapshot(), before);
    // The hand-written apply of the same file only warns.
    put(&env.p("etc/pezate/pezate.toml"), &refused);
    let mut out = Vec::new();
    let r = run(Options::default(), &env.paths, &sys, &mut out).unwrap();
    assert_eq!(r.warnings[0].code, AI_CONFIG_REFUSED);
}

#[test]
fn a_proposal_the_parse_refuses_is_refused() {
    let env = Env::new(None);
    let sys = Sys::all_yes();
    for (text, detail) in [
        ("[allow]\nunits = [\"nginx\"]\n", None),
        ("not toml", Some("bad_toml")),
        ("[ai]\napi_key = \"sk-test-SYNTHETIC\"\n", None),
        (
            "[ai]\nendpoint = \"https://ai.example.invalid/v1?key=sk-test\"\n",
            Some(pezate_config::ai::ENDPOINT_QUERY),
        ),
    ] {
        let o = run_again(&env, &sys, &bundle_json(BASE_NONE, text, None, "en"));
        let e = o.result.unwrap_err();
        assert_eq!(e.code, "setup_config_invalid", "{text}");
        if detail.is_some() {
            assert_eq!(e.detail, detail, "{text}");
        }
    }
    // The current file is read as by hand.
    let env = Env::new(Some("not toml"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of("not toml"), PROPOSED, None, "en"),
    );
    assert_eq!(code(&o), "config_invalid");
}

#[test]
fn the_language_must_be_the_proposals() {
    let env = Env::new(None);
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "ja"),
    );
    assert_eq!(code(&o), "bundle_invalid");
}

#[test]
fn an_endpoint_without_any_key_is_refused() {
    let env = Env::new(None);
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, None, "en"),
    );
    assert_eq!(code(&o), "ai_key_not_placed");
    // A key already placed is fine.
    std::fs::write(env.key_path(), "placed-before").unwrap();
    chmod(&env.key_path(), 0o600);
    let o = run_again(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, None, "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
    assert_eq!(
        std::fs::read_to_string(env.key_path()).unwrap(),
        "placed-before"
    );
}

/// With `snapshot.backend = "diff-backup"` in the root's file, the
/// screen shows the fixed notice, with the sentence when a snapshot was
/// available; with another method, neither.
#[test]
fn a_diff_backup_host_is_shown_its_notice() {
    use pezate_plan_input::diff::{notice_text, NOTICE, SNAPSHOT_AVAILABLE_NOTICE};
    let current = format!("{CURRENT}[snapshot]\nbackend = \"diff-backup\"\n");
    for snap in [false, true] {
        let env = Env::new(Some(&current));
        let mut sys = Sys::all_yes();
        sys.snapshot_available = snap;
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(&current), &current, None, "en"),
        );
        assert!(o.result.is_ok(), "{:?}", o.result);
        let shown = sys.shown();
        assert!(
            shown.contains(&format!("\n{}\n", notice_text(snap))),
            "{shown}"
        );
        assert_eq!(shown.contains(SNAPSHOT_AVAILABLE_NOTICE), snap);
    }
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), CURRENT, None, "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
    assert!(!sys.shown().contains(NOTICE));
    // The same sentences as the executor's.
    assert_eq!(DIFF_NOTICE, NOTICE);
    assert_eq!(DIFF_SNAPSHOT_AVAILABLE, SNAPSHOT_AVAILABLE_NOTICE);
    for snap in [false, true] {
        assert_eq!(diff_notice(snap), notice_text(snap));
    }
}

#[test]
fn an_empty_diff_still_finishes_the_setup() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), CURRENT, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    assert!(r.no_change);
    let shown = sys.shown();
    assert!(shown.contains(&format!("\n{UNCHANGED_LINE}\n")), "{shown}");
    assert!(shown.contains(&format!("\n{KEY_LINE}\n")));
    assert_eq!(shown.matches(UNCHANGED_PROMPT).count(), 1);
    // Only the executor's restart is asked on its own.
    assert_eq!(shown.matches(MARK_PROMPT).count(), 1);
    assert_eq!(sys.asked(), 2);
    // The key, the rules and the marker; pezate.toml is left as it is.
    let p = |rel: &str| env.p(rel).to_str().unwrap().to_string();
    assert_eq!(
        r.written,
        vec![
            p("etc/pezate/ai.d/api-key"),
            p("rules.d/50-pezate.rules"),
            p("etc/pezate/polkit-applied"),
        ]
    );
    assert!(!env.p("etc/pezate/pezate.toml.before-setup").exists());
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        CURRENT
    );
    assert!(r.record.unwrap().contains(" changes=0 "));
    // The final screen is the usual one; the file is not named as
    // written.
    let lines: Vec<&str> = o.out.lines().collect();
    assert_eq!(&lines[lines.len() - FINAL_SCREEN.len()..], FINAL_SCREEN);
    assert!(!o
        .out
        .contains(&format!("wrote {}\n", p("etc/pezate/pezate.toml"))));
    // So the next setup stops at the marker.
    let o = run_again(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), CURRENT, None, "en"),
    );
    assert_eq!(code(&o), "setup_already_done");

    // Declined: nothing at all.
    let env = Env::new(Some(CURRENT));
    let before = env.snapshot();
    let sys = Sys::new(&["n"]);
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), CURRENT, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "declined");
    assert_eq!(env.snapshot(), before);

    // No file and a proposal of the defaults: the file is written too.
    let env = Env::new(None);
    let sys = Sys::all_yes();
    let o = run_with(&env, &sys, &bundle_json(BASE_NONE, "", None, "en"));
    let r = o.result.unwrap();
    assert!(r.no_change);
    assert!(env.p("etc/pezate/pezate.toml").exists());
    assert!(env.p("etc/pezate/polkit-applied").exists());
    // Written: the same final screen.
    let lines: Vec<&str> = o.out.lines().collect();
    assert_eq!(&lines[lines.len() - FINAL_SCREEN.len()..], FINAL_SCREEN);
    assert!(o.out.contains(&format!(
        "wrote {}\n",
        env.p("etc/pezate/pezate.toml").display()
    )));
}

#[test]
fn more_than_20_marks_are_refused() {
    let env = Env::new(None);
    let sys = Sys::all_yes();
    let names: Vec<String> = (0..=MAX_MARKED_LINES_FOR_TEST)
        .map(|i| format!("\"pkg{i:02}\""))
        .collect();
    let text = format!("[allow]\npackages = [{}]\n", names.join(", "));
    assert_eq!(marks_of(None, &text), 21);
    let before = env.snapshot();
    let o = run_with(&env, &sys, &bundle_json(BASE_NONE, &text, None, "en"));
    assert_eq!(code(&o), "too_many_marks");
    assert!(!sys.term.borrow().opened);
    assert_eq!(env.snapshot(), before);
    // The executor's restart counts too: 20 and the restart are refused.
    let text = format!("[allow]\npackages = [{}]\n", names[..20].join(", "));
    let o = run_again(&env, &sys, &bundle_json(BASE_NONE, &text, None, "en"));
    assert_eq!(code(&o), "too_many_marks");
    assert!(!sys.term.borrow().opened);
    // 19 and the restart are asked one by one.
    let text = format!("[allow]\npackages = [{}]\n", names[..19].join(", "));
    let o = run_again(&env, &sys, &bundle_json(BASE_NONE, &text, None, "en"));
    assert!(o.result.is_ok(), "{:?}", o.result);
    assert_eq!(sys.shown().matches(MARK_PROMPT).count(), 20);
}

const MAX_MARKED_LINES_FOR_TEST: usize = pezate_config_diff::MAX_MARKED_LINES;

// --- the questions ------------------------------------------------------

#[test]
fn every_marked_line_is_asked_whatever_its_mark() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    let shown = sys.shown();
    let marks = marks_of(Some(CURRENT), PROPOSED);
    assert!(marks >= 5);
    // And the executor's restart.
    assert_eq!(shown.matches(MARK_PROMPT).count(), marks + 1);
    assert_eq!(shown.matches(WHOLE_PROMPT).count(), 1);
    assert_eq!(sys.asked(), marks + 2);
    assert!(shown.contains("] + allow.units \"postfix.service\" [WIDEN]\n"));
    for label in [
        "[WIDEN]",
        "[REMOVE]",
        "[NARROW]",
        "[LOWER]",
        "[DESTINATION]",
    ] {
        // Each kind once in the diff and once in its own question.
        assert!(shown.matches(label).count() >= 2, "{label}\n{shown}");
    }
    assert!(shown.starts_with(&format!("== Review and save ==\n\n{SCREEN_HEADER}\n\n")));
    assert!(shown.contains(&format!("\n{KEY_LINE}\n")));
    let total = marks + 1;
    assert!(shown.contains(&format!("[1/{total}] ")));
    assert!(shown.contains(&format!(
        "[{total}/{total}] {}\n",
        crate::setup_restart::RESTART_LINE
    )));
    // The whole question comes after the last marked line.
    assert!(shown.rfind(MARK_PROMPT).unwrap() < shown.find(WHOLE_PROMPT).unwrap());
    // Written: key, before-setup, the file, the rules and the marker.
    assert!(r.key_written);
    let p = |rel: &str| env.p(rel).to_str().unwrap().to_string();
    assert_eq!(
        r.written,
        vec![
            p("etc/pezate/ai.d/api-key"),
            p("etc/pezate/pezate.toml.before-setup"),
            p("etc/pezate/pezate.toml"),
            p("rules.d/50-pezate.rules"),
            p("etc/pezate/polkit-applied"),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        rendered(PROPOSED)
    );
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml.before-setup")).unwrap(),
        CURRENT
    );
    let m = std::fs::metadata(env.p("etc/pezate/pezate.toml")).unwrap();
    assert_eq!(m.mode() & 0o777, 0o644);
    let rules = std::fs::read_to_string(env.p("rules.d/50-pezate.rules")).unwrap();
    assert!(rules.contains("postfix.service"));
    assert!(!rules.contains("getty@tty1.service"));
    // The hand-written apply now finds nothing to change.
    let mut out = Vec::new();
    let again = run(Options::default(), &env.paths, &sys, &mut out).unwrap();
    assert_eq!(again.applied.rules_sha256, {
        let rec = std::fs::read(env.p("etc/pezate/polkit-applied")).unwrap();
        pezate_config::applied::PolkitApplied::parse(&rec)
            .unwrap()
            .rules_sha256
    });
}

fn declined_after(answers: &[Option<&str>]) -> (Env, Sys, Outcome) {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::new(&[]);
    sys.term.borrow_mut().answers = answers.iter().map(|a| a.map(str::to_string)).collect();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    (env, sys, o)
}

/// The answers of the root screen's questions: Enter alone and `y`
/// approve; `n`, `N` and `no` write nothing; anything else asks again
/// (`Y`, `yes` and yes in another language included).
const DECLINE: &[&str] = &["n", "N", "no"];
const ASK_AGAIN: &[&str] = &[
    "Y",
    "yes",
    "YES",
    " y",
    "y ",
    "ok",
    "\u{306f}\u{3044}",
    "oui",
    "ja",
    "s\u{ed}",
    "\u{662f}",
    "\u{c608}",
    "x",
];

#[test]
fn yes_no_follows_the_acceptance_table() {
    for a in ["", "y"] {
        assert_eq!(crate::from_setup::yes_no(a), Some(true), "{a:?}");
    }
    for a in DECLINE {
        assert_eq!(crate::from_setup::yes_no(a), Some(false), "{a:?}");
    }
    for a in ASK_AGAIN {
        assert_eq!(crate::from_setup::yes_no(a), None, "{a:?}");
    }
}

#[test]
fn a_no_the_end_or_three_other_answers_write_nothing() {
    let marks = marks_of(Some(CURRENT), PROPOSED);
    // Enter alone on every marked line (yes), then the whole change.
    let yes: Vec<Option<&str>> = vec![Some(""); marks];
    let mut cases: Vec<(Vec<Option<&str>>, usize)> = Vec::new();
    for last in DECLINE.iter().map(|a| Some(*a)).chain([None]) {
        let mut a = yes.clone();
        a.push(last);
        cases.push((a, marks + 1));
    }
    // Answers that are neither yes nor no ask again, then the end of
    // input, or three of them, write nothing.
    for other in ASK_AGAIN {
        let mut a = yes.clone();
        a.extend([Some(*other), None]);
        cases.push((a, marks + 2));
        let mut a = yes.clone();
        a.extend([Some(*other), Some(*other), Some(*other)]);
        cases.push((a, marks + 3));
    }
    // A marked line: stops at once.
    cases.push((vec![Some("n")], 1));
    cases.push((vec![Some("y"), Some("no")], 2));
    cases.push((vec![Some(""), None], 2));
    cases.push((vec![Some("Y"), None], 2));
    for (answers, asked) in cases {
        let (env, sys, o) = declined_after(&answers);
        let snapshot_before = {
            let fresh = Env::new(Some(CURRENT));
            fresh
                .snapshot()
                .into_iter()
                .map(|(p, c)| (p.strip_prefix(&fresh.base).unwrap().to_path_buf(), c))
                .collect::<Vec<_>>()
        };
        assert_eq!(code(&o), "declined", "{answers:?}");
        assert_eq!(o.result.as_ref().unwrap_err().exit_code(), 14);
        assert_eq!(sys.asked(), asked, "{answers:?}");
        assert!(sys.shown().ends_with(&format!("{DECLINED_LINE}\n")));
        let now: Vec<_> = env
            .snapshot()
            .into_iter()
            .map(|(p, c)| (p.strip_prefix(&env.base).unwrap().to_path_buf(), c))
            .collect();
        assert_eq!(now, snapshot_before, "{answers:?}");
        assert!(sys.audit.borrow().is_empty());
    }
}

/// Enter alone approves each marked line and the whole change: every
/// question is still asked, one at a time, and the diff comes first.
#[test]
fn enter_alone_approves_and_every_question_is_still_asked() {
    for yes in ["", "y"] {
        let env = Env::new(Some(CURRENT));
        let sys = Sys::new(&[yes; 12]);
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert!(o.result.is_ok(), "{yes:?} {:?}", o.result);
        let marks = marks_of(Some(CURRENT), PROPOSED);
        let shown = sys.shown();
        // Each marked line and the executor's restart, then the whole.
        assert_eq!(shown.matches(MARK_PROMPT).count(), marks + 1);
        assert_eq!(shown.matches(WHOLE_PROMPT).count(), 1);
        assert_eq!(sys.asked(), marks + 2);
        let total = marks + 1;
        for k in 1..=total {
            assert_eq!(
                shown.matches(&format!("\n[{k}/{total}] ")).count(),
                1,
                "{k}"
            );
        }
        // The diff is shown before the first question.
        let first = shown.find(MARK_PROMPT).unwrap();
        assert!(shown[..first].contains("+ allow.units \"postfix.service\" [WIDEN]"));
    }
}

/// A stray Enter typed before a question is dropped (tcflush), and a
/// terminal that is not one is never read: neither approves.
#[test]
fn a_stray_enter_and_a_non_terminal_never_approve() {
    let marks = marks_of(Some(CURRENT), PROPOSED);
    // Enter typed ahead of the first marked line, and of the whole
    // change; the end of input follows each.
    for at in [0, marks] {
        let env = Env::new(Some(CURRENT));
        let sys = Sys::new(&[]);
        let mut answers: Vec<Option<String>> = vec![Some(String::new()); at];
        answers.push(None);
        sys.term.borrow_mut().answers = answers;
        sys.term.borrow_mut().ahead = vec![(at, String::new())];
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "declined", "{at}");
        assert_eq!(sys.asked(), at + 1, "{at}");
        assert!(sys.audit.borrow().is_empty());
        assert_eq!(tree(&env), tree(&Env::new(Some(CURRENT))), "{at}");
    }
    // Not a terminal: nothing is read, nothing written.
    let env = Env::new(Some(CURRENT));
    let sys = Sys::new(&[""; 12]);
    sys.term.borrow_mut().not_tty = true;
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "declined");
    assert_eq!(sys.asked(), 0);
    assert!(!sys.shown().contains(MARK_PROMPT));
    assert_eq!(tree(&env), tree(&Env::new(Some(CURRENT))));
}

/// In every language the questions keep [Y/n] and take the same
/// answers: the language changes only what is shown.
#[test]
fn the_questions_take_the_same_answers_in_every_language() {
    for lang in ["en", "zh", "fr", "de", "es", "ja", "ko"] {
        let l = pezate_i18n::Lang::from_tag(lang).unwrap();
        for p in [MARK_PROMPT, LEVEL_PROMPT, WHOLE_PROMPT, UNCHANGED_PROMPT] {
            let shown = crate::setup_texts::shown(l, p);
            assert!(shown.contains("[Y/n]"), "{lang} {shown}");
            assert!(!shown.contains("[y/N]"), "{lang} {shown}");
        }
        let proposed = PROPOSED.replace("language = \"en\"", &format!("language = \"{lang}\""));
        assert!(proposed.contains(&format!("language = \"{lang}\"")));
        for (answers, ok) in [
            (vec![Some(""); 12], true),
            (vec![Some("y"); 12], true),
            (vec![Some("Y"), None], false),
            (vec![Some("yes"), Some("oui"), Some("ja")], false),
            (vec![Some("no")], false),
        ] {
            let env = Env::new(Some(CURRENT));
            let sys = Sys::new(&[]);
            sys.term.borrow_mut().answers = answers.iter().map(|a| a.map(str::to_string)).collect();
            let o = run_with(
                &env,
                &sys,
                &bundle_json(&base_of(CURRENT), &proposed, Some(KEY), lang),
            );
            assert_eq!(o.result.is_ok(), ok, "{lang} {answers:?} {:?}", o.result);
            if !ok {
                assert_eq!(code(&o), "declined", "{lang} {answers:?}");
            }
        }
    }
}

// --- the key ------------------------------------------------------------

#[test]
fn the_key_file_is_0600_and_holds_the_key() {
    let env = Env::new(None);
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
    let m = std::fs::symlink_metadata(env.key_path()).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.mode() & 0o7777, 0o600);
    assert_eq!((m.uid(), m.gid()), (env.paths.owner, env.paths.group));
    assert_eq!(std::fs::read_to_string(env.key_path()).unwrap(), KEY);
    assert_eq!(
        pezate_config::ai_key_file::check(&env.paths.config_dir, env.paths.owner, env.paths.group),
        pezate_config::ai_key_file::KeyFile::Placed
    );
    // No file was left behind in ai.d.
    let names: Vec<_> = std::fs::read_dir(env.p("etc/pezate/ai.d"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("api-key")]);
}

#[test]
fn a_bad_key_place_is_refused_before_asking() {
    for (setup, want) in [
        (0o755u32, "ai_key_file_mode"),
        (0o750, "ai_key_file_mode"),
        (0o770, "ai_key_file_mode"),
    ] {
        let env = Env::new(None);
        chmod(&env.p("etc/pezate/ai.d"), setup);
        let sys = Sys::all_yes();
        let before = env.snapshot();
        let o = run_with(
            &env,
            &sys,
            &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), want, "{setup:o}");
        assert!(!sys.term.borrow().opened);
        assert_eq!(env.snapshot(), before);
    }
    // Missing.
    let env = Env::new(None);
    std::fs::remove_dir(env.p("etc/pezate/ai.d")).unwrap();
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "ai_key_dir_missing");
    // A link in place of the directory, or of the file.
    let env = Env::new(None);
    std::fs::rename(env.p("etc/pezate/ai.d"), env.p("etc/pezate/real.d")).unwrap();
    std::os::unix::fs::symlink("real.d", env.p("etc/pezate/ai.d")).unwrap();
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "ai_key_file_mode");
    let env = Env::new(None);
    std::os::unix::fs::symlink("/etc/hostname", env.key_path()).unwrap();
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "ai_key_file_mode");
    // Without a key in the bundle, a key file of a bad mode.
    let env = Env::new(None);
    std::fs::write(env.key_path(), "x").unwrap();
    chmod(&env.key_path(), 0o644);
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, None, "en"),
    );
    assert_eq!(code(&o), "ai_key_file_mode");
}

#[test]
fn a_key_file_of_another_mode_after_the_write_is_refused() {
    let env = Env::new(None);
    let mut sys = Sys::all_yes();
    sys.chmod_before_rename = Some((env.p("etc/pezate/ai.d"), 0o644));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "ai_key_file_mode");
    // Nothing after the key was written, and the key taken out again.
    assert!(!env.p("etc/pezate/pezate.toml").exists());
    assert!(!env.p("etc/pezate/polkit-applied").exists());
    assert!(!env.key_path().exists());
    assert!(!o.out.contains(KEY_WRITTEN_SUFFIX));
    // A fresh install, put back before any copy: the copy is not named.
    assert!(o.out.ends_with(&format!("{RESTORED_LINE}\n")), "{}", o.out);
    assert!(!o.out.contains("before-setup"), "{}", o.out);
    let audit = sys.audit.borrow();
    assert_eq!(audit.len(), 1);
    assert!(
        audit[0].starts_with("setup_failed step=key_check code=ai_key_file_mode restored=yes "),
        "{}",
        audit[0]
    );
}

#[test]
fn the_key_never_appears_in_output_or_audit() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    let record = r.record.clone().unwrap();
    for text in [
        o.out.as_str(),
        sys.shown().as_str(),
        record.as_str(),
        &sys.audit.borrow().join("\n"),
        &format!("{r:?}"),
    ] {
        assert!(!text.contains(KEY), "{text}");
        assert!(!text.contains("sk-test"), "{text}");
    }
    for f in [
        "etc/pezate/pezate.toml",
        "etc/pezate/pezate.toml.before-setup",
        "rules.d/50-pezate.rules",
        "etc/pezate/polkit-applied",
    ] {
        assert!(
            !std::fs::read_to_string(env.p(f)).unwrap().contains(KEY),
            "{f}"
        );
    }
    // Refusals do not carry it either.
    let refused = PROPOSED.replace("ai.example.invalid/v1", "ai.example.invalid:8443/v1");
    let o = run_with(
        &Env::new(None),
        &sys,
        &bundle_json(BASE_NONE, &refused, Some(KEY), "en"),
    );
    let e = o.result.unwrap_err();
    assert!(!format!("{e} {e:?}").contains(KEY));
}

// --- the record and the final screen ------------------------------------

#[test]
fn the_record_counts_the_marks_and_names_no_value() {
    let env = Env::new(Some(CURRENT));
    let mut sys = Sys::all_yes();
    sys.sudo_uid = Some(OsString::from("1000"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    let audit = sys.audit.borrow();
    assert_eq!(audit.len(), 1);
    let line = &audit[0];
    assert_eq!(Some(line), r.record.as_ref());
    assert!(line.starts_with(&format!(
        "{AUDIT_EVENT} base={} config={} changes=",
        base_of(CURRENT),
        base_of(&rendered(PROPOSED))
    )));
    assert!(
        line.contains(
            " fields=allow.packages_all_security,allow.units,rollback.mode,ai.endpoint,ai.model "
        ),
        "{line}"
    );
    for part in [
        " widen=1",
        " lower=1",
        " remove=1",
        " narrow=1",
        " destination=2",
        // The lowered key with its fixed words before and after.
        " lowered=rollback.mode:auto>manual ",
        " sudo_uid=1000 ",
        " ai_key_written=yes",
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
    for value in ["postfix", "getty", "ai.example.invalid", "m1"] {
        assert!(!line.contains(value), "{value}: {line}");
    }
    assert!(line.is_ascii() && !line.contains('\n'));
    // Without a key.
    let env = Env::new(None);
    std::fs::write(env.key_path(), "placed-before").unwrap();
    chmod(&env.key_path(), 0o600);
    let sys = Sys::all_yes();
    let o = run_with(&env, &sys, &bundle_json(BASE_NONE, PROPOSED, None, "en"));
    let rec = o.result.unwrap().record.unwrap();
    assert!(rec.contains("base=none "));
    assert!(rec.contains(" sudo_uid=- "), "{rec}");
    // The protection level last: none declared, so nothing is applied.
    assert!(
        rec.ends_with(
            " ai_key_written=no snapper_config_created=no allow_users_added=no \
             executor_restarted=yes protection_level=not_declared applies_changes=no"
        ),
        "{rec}"
    );
}

/// The lowered keys in the record: fixed words, numbers and booleans as
/// they are; a text value only as `text`; an unset one as `-`.
#[test]
fn the_record_lists_each_lowered_key_without_text_values() {
    let cur =
        pezate_config::parse(b"[host]\nprotection_level = \"PL1\"\n[snapshot]\nretain_days = 30\n")
            .unwrap();
    let new = pezate_config::parse(
        b"[host]\nprotection_level = \"PL0\"\n[snapshot]\nretain_days = 7\n\
          [healthcheck]\nignore_units = [\"secret-name.service\"]\n\
          [notify]\njournal = false\n",
    )
    .unwrap();
    let d = pezate_config_diff::diff(Some(&cur), &new).unwrap();
    let l = lowered_fields(&d);
    for part in [
        "snapshot.retain_days:30>7",
        "healthcheck.ignore_units:->text",
        "notify.journal:true>false",
        "host.protection_level:PL1>PL0",
    ] {
        assert!(l.contains(part), "{part}: {l}");
    }
    assert!(!l.contains("secret-name"), "{l}");
    assert!(l.is_ascii() && !l.contains(' '));
    let same = pezate_config_diff::diff(Some(&cur), &cur).unwrap();
    assert_eq!(lowered_fields(&same), "-");
}

#[test]
fn the_record_gives_sudo_uid_only_as_a_number() {
    let w = |s: &str| sudo_uid_word(Some(OsStr::new(s)));
    assert_eq!(sudo_uid_word(None), "-");
    assert_eq!(w("1000"), "1000");
    assert_eq!(w("0"), "0");
    assert_eq!(w("4294967295"), "4294967295");
    for bad in [
        "",
        "4294967296",
        "12345678901",
        "-1",
        "10 00",
        "1000\n",
        "x",
    ] {
        assert_eq!(w(bad), "invalid", "{bad:?}");
    }
}

#[test]
fn a_record_the_log_refuses_is_a_warning() {
    let env = Env::new(None);
    let mut sys = Sys::all_yes();
    sys.audit_fails = true;
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    assert_eq!(r.warnings.len(), 1);
    assert_eq!(r.warnings[0].code, AUDIT_NOT_SENT);
    assert!(r.warnings[0]
        .to_string()
        .starts_with("setup_record_not_sent: the record"));
}

#[test]
fn the_final_screen() {
    let env = Env::new(None);
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
    let p = |rel: &str| env.p(rel).to_str().unwrap().to_string();
    let mut want = vec![
        format!("wrote {}{KEY_WRITTEN_SUFFIX}", p("etc/pezate/ai.d/api-key")),
        format!("wrote {}", p("etc/pezate/pezate.toml")),
        crate::setup_restart::RESTARTED_LINE.to_string(),
        format!("wrote {}", p("rules.d/50-pezate.rules")),
        format!("wrote {}", p("etc/pezate/polkit-applied")),
    ];
    let lines: Vec<&str> = o.out.lines().collect();
    assert_eq!(&lines[..5], &want[..]);
    assert!(lines[5].starts_with("rules sha256:"));
    // No rules-dir-owner line for the root-owned rules directory, and
    // no line asking to restart the executor: the setup did it.
    assert_eq!(lines[6], RELOAD_HINT);
    // No fd 3 (as when root runs it by hand): the way to add the key and
    // the group by hand, then the final screen.
    assert_eq!(lines[7], crate::approver::BY_HAND_LINE);
    // Nothing on automatic approval: the final screen follows at once.
    want = FINAL_SCREEN.iter().map(|s| s.to_string()).collect();
    assert_eq!(&lines[8..], &want[..]);
    assert!(!o.out.contains("Automatic approval"));
    assert!(!o.out.contains("--auto-policy"));
    assert!(!o.out.contains(EXECUTOR_RESTART_LINE));
    assert!(!o.out.contains("systemctl start"));
    assert!(!o
        .out
        .replace(crate::approver::BY_HAND_LINE, "")
        .contains("signers.d"));
    assert!(o.out.is_ascii());
}

// --- codes, arguments, files --------------------------------------------

#[test]
fn the_setup_codes() {
    let mut seen = std::collections::BTreeSet::new();
    for (c, n) in SETUP_CODES {
        assert!(seen.insert(*c), "{c} twice");
        assert!(!CODES.iter().any(|(d, _)| d == c), "{c} in CODES");
        assert!((1..=15).contains(n) || *n == 32, "{c} {n}");
        assert_eq!(exit_code(c), *n);
        // Not one of the launcher's statuses.
        assert!(!pezate_setup_root::CODES.iter().any(|(_, m)| m == n));
    }
    for (c, n) in [
        ("bundle_invalid", 9),
        ("setup_busy", 10),
        ("setup_already_done", 11),
        ("config_changed_since_setup", 12),
        ("too_many_marks", 13),
        ("declined", 14),
        ("no_terminal", 15),
        ("executor_restart_failed", 32),
        ("setup_ai_refused", 4),
        ("ai_key_file_mode", 6),
    ] {
        assert_eq!(exit_code(c), n, "{c}");
    }
}

#[test]
fn from_setup_is_alone() {
    let a = |v: &[&str]| -> Vec<OsString> { v.iter().map(OsString::from).collect() };
    assert_eq!(
        parse_args(&a(&["--from-setup"])).unwrap(),
        Command::FromSetup
    );
    // The launcher's one form with the draw-only role.
    assert_eq!(
        parse_args(&a(&["--from-setup", "--draw-fd", "10"])).unwrap(),
        Command::FromSetupDraw(10)
    );
    for bad in [
        &["--from-setup", "--dry-run"][..],
        &["--dry-run", "--from-setup"],
        &["--from-setup", "--from-setup"],
        &["--from-setup", "--help"],
        &["--from-setup=1"],
        &["--from-setup", "--draw-fd"],
        &["--from-setup", "--draw-fd", "2"],
        &["--from-setup", "--draw-fd", "x"],
        &["--from-setup", "--draw-fd", "10", "--dry-run"],
        &["--draw-fd", "10", "--from-setup"],
        &["--draw-fd", "10"],
        &["--from-setup", "--draw-fd=10"],
    ] {
        assert_eq!(parse_args(&a(bad)).unwrap_err().code, "usage", "{bad:?}");
    }
}

#[test]
fn non_root_is_refused_first() {
    struct NotRoot(Sys);
    impl System for NotRoot {
        fn euid(&self) -> u32 {
            1000
        }
        fn now(&self) -> Option<u64> {
            self.0.now()
        }
    }
    impl SetupSystem for NotRoot {
        fn as_system(&self) -> &dyn System {
            self
        }
        fn harden(&self) -> Result<(), ()> {
            Err(())
        }
        fn lock_fd_env(&self) -> Option<OsString> {
            None
        }
        fn terminal(&self) -> Result<Box<dyn Terminal>, ()> {
            Err(())
        }
        fn audit(&self, _: &str) -> Result<(), ()> {
            Err(())
        }
    }
    let env = Env::new(None);
    let mut out = Vec::new();
    let mut input: &[u8] = b"{}";
    let mut progress = Progress::default();
    let result = run_from_setup(
        &env.paths,
        &env.spaths,
        &NotRoot(Sys::all_yes()),
        &mut input,
        &mut read_proc_locks,
        &mut out,
        &mut progress,
    );
    // Refused before anything: nothing was saved.
    assert_eq!(
        nothing_saved_lines(&result, progress),
        [NOTHING_SAVED_LINE, HAND_LINE]
    );
    let e = result.unwrap_err();
    assert_eq!(e.code, "not_root");
    assert!(!Path::new(&env.spaths.lock).exists());
}

#[test]
fn write_atomic_mode_sets_the_mode() {
    let env = Env::new(None);
    let dir = fsio::open_dir(&env.paths.config_dir, env.paths.owner).unwrap();
    let (uid, gid) = ids();
    fsio::write_atomic_mode(&dir, "k", b"x", uid, gid, 0o600, &mut || Ok(())).unwrap();
    let m = std::fs::metadata(env.p("etc/pezate/k")).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o600);
    fsio::write_atomic(&dir, "k", b"y", uid, gid, &mut || Ok(())).unwrap();
    let m = std::fs::metadata(env.p("etc/pezate/k")).unwrap();
    assert_eq!(m.mode() & 0o7777, fsio::FILE_MODE);
    assert_eq!(
        fsio::write_atomic_mode(&dir, "k", b"z", uid, gid, 0o4600, &mut || Ok(()))
            .unwrap_err()
            .code,
        "bad_value"
    );
}

#[test]
fn write_atomic_renamed_tells_whether_the_target_was_replaced() {
    let env = Env::new(None);
    let dir = fsio::open_dir(&env.paths.config_dir, env.paths.owner).unwrap();
    let (uid, gid) = ids();
    put(&env.p("etc/pezate/k"), "old");
    let mut renamed = true;
    let e = fsio::write_atomic_renamed(
        &dir,
        "k",
        b"new",
        uid,
        gid,
        0o600,
        &mut || Err(Error::new("crash")),
        &mut renamed,
    )
    .unwrap_err();
    assert_eq!(e.code, "crash");
    assert!(!renamed);
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/k")).unwrap(),
        "old"
    );
    // The temporary file was created and removed.
    assert!(!env
        .p(&format!("etc/pezate/.k.tmp-{}", std::process::id()))
        .exists());
    fsio::write_atomic_renamed(
        &dir,
        "k",
        b"new",
        uid,
        gid,
        0o600,
        &mut || Ok(()),
        &mut renamed,
    )
    .unwrap();
    assert!(renamed);
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/k")).unwrap(),
        "new"
    );
}

// --- keys the setup never changes -----------------------------------------

/// For each key of [`SETUP_FIXED`], a line that sets it to a value other
/// than the default, and the table it belongs to.
const FIXED_LINES: &[(&str, &str, &str)] = &[
    (
        "approval.signers",
        "approval",
        "signers = \"/etc/pezate/other.d/\"",
    ),
    (
        "allow.file_paths",
        "allow",
        "file_paths = [\"/etc/nginx/nginx.conf\"]",
    ),
    (
        "level_b.sources",
        "level_b",
        "sources = \"/etc/pezate/other-sources.d/\"",
    ),
    ("snapshot.backend", "snapshot", "backend = \"none\""),
    ("ai.auditor_model", "ai", "auditor_model = \"m2\""),
    ("ai.ca_file", "ai", "ca_file = \"/etc/pezate/ca.pem\""),
    ("ai.timeout_sec", "ai", "timeout_sec = 60"),
    ("ai.retries", "ai", "retries = 1"),
    ("scan.paths", "scan", "paths = [\"/opt\"]"),
    ("notify.email", "notify", "email = \"ops@example.invalid\""),
    ("notify.journal", "notify", "journal = false"),
    ("notify.spool", "notify", "spool = false"),
    (
        "notify.webhook",
        "notify",
        "webhook = true\nallowed_hosts = [\"hooks.example.invalid\"]",
    ),
    (
        "notify.webhook_url_file",
        "notify",
        "webhook_url_file = \"/etc/pezate/notify.d/other.url\"",
    ),
    (
        "notify.webhook_key_file",
        "notify",
        "webhook_key_file = \"/etc/pezate/notify.d/other.key\"",
    ),
    (
        "notify.allowed_hosts",
        "notify",
        "allowed_hosts = [\"hooks.example.invalid\"]",
    ),
    ("notify.allow_private", "notify", "allow_private = true"),
    ("notify.timeout_sec", "notify", "timeout_sec = 20"),
    ("notify.retries", "notify", "retries = 1"),
    ("notify.max_per_hour", "notify", "max_per_hour = 10"),
    ("notify.format", "notify", "format = \"slack\""),
    ("notify.include", "notify", "include = [\"packages\"]"),
    (
        "repositories.official",
        "repositories",
        "official = [\"deb.debian.org_debian_dists_bookworm\"]",
    ),
    (
        "repositories.custom_packages",
        "repositories",
        "custom_packages = \"refuse\"",
    ),
];

#[test]
fn every_fixed_key_is_in_a_fixed_section() {
    // A part of SETUP_FIXED_SECTIONS is either one key of SETUP_FIXED,
    // compared alone, or a table whose keys are all in SETUP_FIXED,
    // compared whole. Every key of SETUP_FIXED is in exactly one part.
    let table = |k: &str| k.split_once('.').map_or(k, |(t, _)| t).to_string();
    for key in SETUP_FIXED {
        let alone = SETUP_FIXED_SECTIONS.contains(key);
        let whole = SETUP_FIXED_SECTIONS.contains(&table(key).as_str());
        assert!(alone != whole, "{key}: alone {alone}, whole {whole}");
    }
    for part in SETUP_FIXED_SECTIONS {
        if part.contains('.') {
            assert!(SETUP_FIXED.contains(part), "{part}");
            continue;
        }
        let keys: Vec<&str> = pezate_config_diff::KEYS
            .iter()
            .copied()
            .filter(|k| table(k) == *part)
            .collect();
        assert!(!keys.is_empty(), "{part}: no key");
        for k in keys {
            assert!(SETUP_FIXED.contains(&k), "{part} holds {k}");
        }
    }
}

#[test]
fn the_fixed_and_changeable_keys_partition_the_diff_keys() {
    let mut all: Vec<&str> = SETUP_FIXED
        .iter()
        .chain(SETUP_MAY_CHANGE)
        .chain(SETUP_PERSON_CHOSEN)
        .copied()
        .collect();
    assert_eq!(SETUP_PERSON_CHOSEN, ["host.protection_level"]);
    let n = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), n, "a key in both lists");
    let mut keys: Vec<&str> = pezate_config_diff::KEYS.to_vec();
    keys.sort_unstable();
    assert_eq!(all, keys);
    // Every fixed key is tested below (approval.mode has no other value
    // this version accepts: the parse refuses it first).
    let mut tested: Vec<&str> = FIXED_LINES.iter().map(|(k, _, _)| *k).collect();
    tested.push("approval.mode");
    tested.sort_unstable();
    let mut fixed = SETUP_FIXED.to_vec();
    fixed.sort_unstable();
    assert_eq!(tested, fixed);
}

#[test]
fn a_change_of_a_fixed_key_is_refused() {
    for (key, table, line) in FIXED_LINES {
        // Into its table when PROPOSED has it (TOML refuses a table twice).
        let header = format!("[{table}]\n");
        let changed = if PROPOSED.contains(&header) {
            PROPOSED.replace(&header, &format!("{header}{line}\n"))
        } else {
            format!("{PROPOSED}{header}{line}\n")
        };
        assert!(
            pezate_config::parse(changed.as_bytes()).is_ok(),
            "{key}: {:?}",
            pezate_config::parse(changed.as_bytes())
        );
        // From the defaults (no file) and from a current file.
        for current in [None, Some(CURRENT)] {
            let env = Env::new(current);
            let before = env.snapshot();
            let sys = Sys::all_yes();
            let base = current.map_or(BASE_NONE.to_string(), base_of);
            let o = run_with(&env, &sys, &bundle_json(&base, &changed, Some(KEY), "en"));
            let e = o.result.unwrap_err();
            assert_eq!(e.code, "setup_field_not_allowed", "{key}");
            assert_eq!(e.detail, Some(*key));
            assert_eq!(e.exit_code(), 4);
            assert!(!sys.term.borrow().opened);
            assert_eq!(env.snapshot(), before, "{key}");
        }
        // The same value in the current file and the proposal: accepted.
        let with = |text: &str| {
            if text.contains(&header) {
                text.replace(&header, &format!("{header}{line}\n"))
            } else {
                format!("{text}{header}{line}\n")
            }
        };
        let d = pezate_config_diff::diff(
            Some(&pezate_config::parse(with(CURRENT).as_bytes()).unwrap()),
            &pezate_config::parse(changed.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(check_fixed_fields(&d).is_ok(), "{key}");
    }
    // approval.mode cannot even be written another way.
    let o = run_with(
        &Env::new(None),
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, "[approval]\nmode = \"dry-run\"\n", None, "en"),
    );
    assert!(o.result.is_err());
}

#[test]
fn the_second_signer_only_gets_stronger() {
    let other = "[approval]\nsecond_signer = \"other\"\n";
    let same = "[approval]\nsecond_signer = \"same\"\n";
    let d = |a: &str, b: &str| {
        pezate_config_diff::diff(
            Some(&pezate_config::parse(a.as_bytes()).unwrap()),
            &pezate_config::parse(b.as_bytes()).unwrap(),
        )
        .unwrap()
    };
    assert!(check_fixed_fields(&d(same, other)).is_ok());
    assert_eq!(
        check_fixed_fields(&d(other, same)).unwrap_err().detail,
        Some("approval.second_signer")
    );
}

#[test]
fn a_config_toml_with_other_bytes_is_refused() {
    for bad in [
        "[allow]\tunits = []\n",
        "# caf\u{e9}\n",
        "# \u{202e}x\n",
        "# \u{200b}\n",
        "[allow]\r\nunits = []\r\n",
        "# \u{1b}[8m\n",
    ] {
        let e = parse_bundle(bundle_json(BASE_NONE, bad, None, "en").as_bytes()).unwrap_err();
        assert_eq!(e.code, "bundle_invalid", "{bad:?}");
        assert_eq!(e.detail, Some(CONFIG_TOML_BYTES), "{bad:?}");
    }
    assert!(
        parse_bundle(bundle_json(BASE_NONE, "# ok ~!\n[allow]\n", None, "en").as_bytes()).is_ok()
    );
}

// --- the terminal while asking and writing --------------------------------

#[test]
fn typed_ahead_input_is_dropped_before_each_question() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok());
    // Once more at the last question, after its quiet time.
    assert_eq!(sys.term.borrow().flushed, sys.asked() + 1);
}

/// How many questions come before the whole change in the runs below.
fn questions_before_the_last() -> usize {
    let sys = Sys::all_yes();
    let o = run_with(
        &Env::new(Some(CURRENT)),
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok());
    sys.asked() - 1
}

/// A line that the end of input cuts before its newline is not an
/// answer: `\r` or `y` and then the end read as the end of input, which
/// writes nothing.
#[test]
fn a_line_ended_by_the_end_of_input_is_the_end_of_input() {
    use crate::from_setup::real::read_answer;
    let line = |b: &[u8]| read_answer(&mut &b[..]).unwrap();
    for cut in [&b""[..], b"\r", b"y", b"n", b"yes", b"y\r"] {
        assert_eq!(line(cut), None, "{cut:?}");
    }
    assert_eq!(line(&[b'y'; 100]), None);
    assert_eq!(line(b"\n").as_deref(), Some(""));
    assert_eq!(line(b"\r\n").as_deref(), Some(""));
    assert_eq!(line(b"y\n").as_deref(), Some("y"));
    assert_eq!(line(b"y\r\nn").as_deref(), Some("y"));
    // The end of input at the whole change: declined, nothing written.
    let marks = questions_before_the_last();
    let env = Env::new(Some(CURRENT));
    let sys = Sys::new(&[]);
    let mut answers: Vec<Option<String>> = vec![Some(String::new()); marks];
    answers.push(None);
    sys.term.borrow_mut().answers = answers;
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "declined");
    assert!(sys.shown().contains(WHOLE_PROMPT));
    assert!(sys.audit.borrow().is_empty());
    assert_eq!(tree(&env), tree(&Env::new(Some(CURRENT))));
}

/// Every question waits until it is on the screen (`flush_output`)
/// right after it is written; only the last one then waits
/// [`QUIET_BEFORE_READ`] and drops input again before it reads.
#[test]
fn the_question_is_on_the_screen_before_its_answer_is_read() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok());
    let st = sys.term.borrow();
    let calls = &st.calls;
    let reads: Vec<usize> = (0..calls.len()).filter(|&i| calls[i] == "read").collect();
    assert_eq!(reads.len(), sys.asked());
    let last = *reads.last().unwrap();
    for &r in &reads {
        match calls[..r] {
            [.., "write", "flush_output"] => assert_ne!(r, last),
            [.., "write", "flush_output", "wait", "flush_input"] => assert_eq!(r, last),
            _ => panic!("{:?}", &calls[..r]),
        }
    }
    assert_eq!(calls.iter().filter(|c| **c == "wait").count(), 1);
}

/// What is typed while the last question waits is dropped: the second
/// Enter of a double Enter at the question before writes nothing. A
/// marked line, which does not wait, reads it.
#[test]
fn input_typed_while_the_last_question_waits_is_dropped() {
    let marks = questions_before_the_last();
    // Enter in the quiet time of the whole change, then the end of input.
    let env = Env::new(Some(CURRENT));
    let sys = Sys::new(&[]);
    let mut answers: Vec<Option<String>> = vec![Some(String::new()); marks];
    answers.push(None);
    sys.term.borrow_mut().answers = answers.clone();
    sys.term.borrow_mut().in_quiet = vec![(marks, String::new())];
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "declined");
    assert_eq!(sys.asked(), marks + 1);
    assert!(sys.audit.borrow().is_empty());
    assert_eq!(tree(&env), tree(&Env::new(Some(CURRENT))));
    // The same Enter at the first marked line, which does not wait, is
    // read and answers it: with one Enter fewer typed after the
    // questions, the change is written.
    let env = Env::new(Some(CURRENT));
    let sys = Sys::new(&[]);
    sys.term.borrow_mut().answers = answers[..marks].to_vec();
    sys.term.borrow_mut().in_quiet = vec![(0, String::new())];
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok());
    assert!(sys.term.borrow().in_quiet.is_empty());
    assert_eq!(sys.asked(), marks);
}

#[test]
fn signals_are_off_while_writing_and_back_after() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok());
    assert_eq!(sys.term.borrow().signals, vec![false, true]);
    let renames = sys.renames_with_signals.borrow();
    assert_eq!(renames.len(), 5);
    assert!(renames.iter().all(|on| !on));
    // Also after a failed write.
    let env = Env::new(Some(CURRENT));
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("polkit-applied");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert_eq!(sys.term.borrow().signals, vec![false, true]);
    // A declined run never turns them off.
    let sys = Sys::new(&["n"]);
    let o = run_with(
        &Env::new(Some(CURRENT)),
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "declined");
    assert!(sys.term.borrow().signals.is_empty());
}

// --- replacing a key ------------------------------------------------------

#[test]
fn a_key_placed_now_is_said_to_be_replaced() {
    let env = Env::new(None);
    std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
    chmod(&env.key_path(), 0o600);
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
    let shown = sys.shown();
    assert!(shown.contains(&format!("\n{KEY_REPLACE_LINE}\n")));
    assert!(!shown.contains(KEY_LINE));
    assert!(!shown.contains("OLD-KEY"));
    assert_eq!(std::fs::read_to_string(env.key_path()).unwrap(), KEY);
}

#[test]
fn a_later_failure_puts_the_previous_key_back() {
    for name in ["pezate.toml", "50-pezate.rules", "polkit-applied"] {
        // A key placed before: it comes back.
        let env = Env::new(None);
        std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
        chmod(&env.key_path(), 0o600);
        let mut sys = Sys::all_yes();
        sys.fail_before_rename = Some(name);
        let o = run_with(
            &env,
            &sys,
            &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "crash", "{name}");
        assert_eq!(
            std::fs::read_to_string(env.key_path()).unwrap(),
            "sk-test-OLD-KEY",
            "{name}"
        );
        let m = std::fs::metadata(env.key_path()).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o600);
        assert!(!o.out.contains("OLD-KEY") && !o.out.contains(KEY));
        // No key before: the new one is taken out again.
        let env = Env::new(None);
        let mut sys = Sys::all_yes();
        sys.fail_before_rename = Some(name);
        let o = run_with(
            &env,
            &sys,
            &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "crash", "{name}");
        assert!(!env.key_path().exists(), "{name}");
    }
    // A failure of the key's own write leaves the old one.
    let env = Env::new(None);
    std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
    chmod(&env.key_path(), 0o600);
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("api-key");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert_eq!(
        std::fs::read_to_string(env.key_path()).unwrap(),
        "sk-test-OLD-KEY"
    );
}

// --- putting the files back after a failed write --------------------------

/// The files that matter after a failure: everything but the copy
/// `pezate.toml.before-setup`, which is kept.
fn without_copy(v: Vec<(PathBuf, Option<Vec<u8>>)>) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    v.into_iter()
        .filter(|(p, _)| !p.ends_with("pezate.toml.before-setup"))
        .collect()
}

/// The `fields=` of a record: the changed keys, in the diff's order.
fn fields_of(current: Option<&str>, proposed: &str) -> String {
    let c = current.map(|t| pezate_config::parse(t.as_bytes()).unwrap());
    let p = pezate_config::parse(proposed.as_bytes()).unwrap();
    let d = pezate_config_diff::diff(c.as_ref(), &p).unwrap();
    let mut keys: Vec<&str> = Vec::new();
    for ch in &d.changes {
        if !keys.contains(&ch.key) {
            keys.push(ch.key);
        }
    }
    keys.join(",")
}

const OLD_RULES: &str = "// rules written before the setup\n";

#[test]
fn each_failing_write_puts_every_file_back() {
    let steps = [
        ("api-key", "key"),
        ("pezate.toml.before-setup", "before_setup"),
        ("pezate.toml", "config"),
        ("50-pezate.rules", "rules"),
        ("polkit-applied", "marker"),
    ];
    for current in [Some(CURRENT), None] {
        for old_key in [true, false] {
            for old_rules in [true, false] {
                for (name, step) in steps {
                    if current.is_none() && name == "pezate.toml.before-setup" {
                        continue;
                    }
                    let what = format!("{current:?} key={old_key} rules={old_rules} {name}");
                    let env = Env::new(current);
                    if old_key {
                        std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
                        chmod(&env.key_path(), 0o600);
                    }
                    if old_rules {
                        put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
                    }
                    let before = env.snapshot();
                    let mut sys = Sys::all_yes();
                    sys.fail_before_rename = Some(name);
                    let base = current.map_or(BASE_NONE.to_string(), base_of);
                    let o = run_with(&env, &sys, &bundle_json(&base, PROPOSED, Some(KEY), "en"));
                    assert_eq!(code(&o), "crash", "{what}");
                    assert_eq!(without_copy(env.snapshot()), without_copy(before), "{what}");
                    if current.is_none() {
                        assert!(!env.p("etc/pezate/pezate.toml").exists(), "{what}");
                    }
                    if let Ok(copy) =
                        std::fs::read_to_string(env.p("etc/pezate/pezate.toml.before-setup"))
                    {
                        assert_eq!(Some(copy.as_str()), current, "{what}");
                    }
                    let m = std::fs::metadata(env.key_path());
                    if old_key {
                        assert_eq!(m.unwrap().mode() & 0o7777, 0o600, "{what}");
                    } else {
                        assert!(m.is_err(), "{what}");
                    }
                    // The key is the first write: when it fails before
                    // its rename, nothing was written.
                    let first = name == "api-key";
                    let restored = if first { "none" } else { "yes" };
                    let audit = sys.audit.borrow();
                    assert_eq!(audit.len(), 1, "{what}");
                    assert_eq!(
                        audit[0],
                        format!(
                            "setup_failed step={step} code=crash restored={restored} \
                             base={base} config={} fields={}",
                            base_of(&rendered(PROPOSED)),
                            fields_of(current, PROPOSED)
                        ),
                        "{what}"
                    );
                    // The copy is named only when this run wrote it.
                    let copy = current.is_some()
                        && matches!(name, "pezate.toml" | "50-pezate.rules" | "polkit-applied");
                    let line = if first {
                        NOTHING_WRITTEN_LINE
                    } else if copy {
                        RESTORED_COPY_KEPT_LINE
                    } else {
                        RESTORED_LINE
                    };
                    assert!(o.out.ends_with(&format!("{line}\n")), "{what}");
                    assert!(!o.out.contains(RESTORE_FAILED_LINE), "{what}");
                    assert!(!o.out.contains("OLD-KEY") && !o.out.contains(KEY), "{what}");
                    // ISIG off through the restore, back on at the end.
                    assert_eq!(sys.term.borrow().signals, vec![false, true], "{what}");
                    assert!(
                        sys.renames_with_signals.borrow().iter().all(|on| !on),
                        "{what}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_failing_restore_says_what_may_be_left() {
    // The marker fails, the marker and the rules are put back, then
    // pezate.toml cannot be: partial.
    let env = Env::new(Some(CURRENT));
    std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
    chmod(&env.key_path(), 0o600);
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("polkit-applied");
    sys.fail_restore = Some("pezate.toml");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert_eq!(o.result.as_ref().unwrap_err().exit_code(), 7);
    let p = |rel: &str| env.p(rel).to_str().unwrap().to_string();
    let expected = format!(
        "{RESTORE_FAILED_LINE}\n  {}\n  {}\n{}\n{}\n",
        p("etc/pezate/pezate.toml"),
        p("etc/pezate/ai.d/api-key"),
        RESTORE_BY_HAND.join("\n"),
        key_not_restored_line()
    );
    assert!(o.out.ends_with(&expected), "{}", o.out);
    assert!(!o.out.contains(RESTORED_LINE));
    assert!(o.out.contains(
        "  sudo cp /etc/pezate/pezate.toml.before-setup /etc/pezate/pezate.toml\n\
         then run: sudo pezate-config-apply\n"
    ));
    assert!(o.out.contains(
        "\nthe AI key was not put back to the previous one: run the setup again, \
         or remove /etc/pezate/ai.d/api-key by hand\n"
    ));
    // Stopped at the failing step: the key was not put back.
    assert_eq!(std::fs::read_to_string(env.key_path()).unwrap(), KEY);
    assert!(!env.p("etc/pezate/polkit-applied").exists());
    assert!(!env.p("rules.d/50-pezate.rules").exists());
    let audit = sys.audit.borrow();
    assert_eq!(audit.len(), 1);
    assert!(
        audit[0].starts_with("setup_failed step=marker code=crash restored=partial "),
        "{}",
        audit[0]
    );
    assert_eq!(sys.term.borrow().signals, vec![false, true]);
    assert!(!o.out.contains("OLD-KEY"));

    // The first file to put back cannot be: no. The marker failed
    // before its rename, so the rules are the first to put back.
    let env = Env::new(Some(CURRENT));
    put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("polkit-applied");
    sys.fail_restore = Some("50-pezate.rules");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert!(sys.audit.borrow()[0].starts_with("setup_failed step=marker code=crash restored=no "));
    assert!(o.out.contains(RESTORE_FAILED_LINE));
    // A write that fails before its rename is not put back: the failed
    // pezate.toml is never written back, so its restore cannot fail.
    let env = Env::new(Some(CURRENT));
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("pezate.toml");
    sys.fail_restore = Some("pezate.toml");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert!(sys.audit.borrow()[0].starts_with("setup_failed step=config code=crash restored=yes "));
    assert!(
        o.out.ends_with(&format!("{RESTORED_COPY_KEPT_LINE}\n")),
        "{}",
        o.out
    );
    assert_eq!(
        sys.rename_calls
            .borrow()
            .iter()
            .filter(|n| *n == "pezate.toml")
            .count(),
        1
    );
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        CURRENT
    );

    // A fresh install: the rules, the first file to put back (the marker
    // failed before its rename), cannot be: remove by hand.
    let env = Env::new(None);
    put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("polkit-applied");
    sys.fail_restore = Some("50-pezate.rules");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    let p = |rel: &str| env.p(rel).to_str().unwrap().to_string();
    let expected = format!(
        "{RESTORE_FAILED_LINE}\n  {}\n  {}\n  {}\n{}\n{}\n",
        p("rules.d/50-pezate.rules"),
        p("etc/pezate/pezate.toml"),
        p("etc/pezate/ai.d/api-key"),
        REMOVE_BY_HAND.join("\n"),
        key_not_restored_line()
    );
    assert!(o.out.ends_with(&expected), "{}", o.out);
    assert!(sys.audit.borrow()[0]
        .starts_with("setup_failed step=marker code=crash restored=no base=none "));
}

#[test]
fn the_failure_record_format() {
    let c = pezate_config::parse(CURRENT.as_bytes()).unwrap();
    let p = pezate_config::parse(PROPOSED.as_bytes()).unwrap();
    let d = pezate_config_diff::diff(Some(&c), &p).unwrap();
    let base = base_of(CURRENT);
    let new = base_of(PROPOSED);
    assert_eq!(
        failure_record(Step::Rules, "io", Restored::Partial, &base, &new, &d),
        format!(
            "setup_failed step=rules code=io restored=partial base={base} config={new} \
             fields=allow.packages_all_security,allow.units,rollback.mode,ai.endpoint,\
             ai.model"
        )
    );
    let empty = pezate_config_diff::diff(Some(&c), &c).unwrap();
    assert_eq!(
        failure_record(
            Step::Signals,
            "terminal_unwritable",
            Restored::Yes,
            BASE_NONE,
            &new,
            &empty
        ),
        format!(
            "setup_failed step=signals code=terminal_unwritable restored=yes base=none \
             config={new} fields=-"
        )
    );
    let names: Vec<&str> = [
        Step::Signals,
        Step::BaseCheck,
        Step::RulesRead,
        Step::Key,
        Step::KeyCheck,
        Step::BeforeSetup,
        Step::BaseRecheck,
        Step::Config,
        Step::Rules,
        Step::Marker,
    ]
    .iter()
    .map(|s| s.name())
    .collect();
    assert!(names
        .iter()
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')));
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len());
    // The closed list of `restored=`.
    let all: Vec<&str> = [
        Restored::Nothing,
        Restored::Yes,
        Restored::No,
        Restored::Partial,
    ]
    .iter()
    .map(|r| r.name())
    .collect();
    assert_eq!(all, ["none", "yes", "no", "partial"]);
}

#[test]
fn a_changed_base_before_the_writes_is_recorded() {
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let marks = marks_of(Some(CURRENT), PROPOSED);
    let path = env.p("etc/pezate/pezate.toml");
    sys.term.borrow_mut().on_read = Some(Box::new(move |i| {
        if i == marks {
            put(&path, "[allow]\nunits = []\n");
        }
    }));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "config_changed_since_setup");
    assert!(sys.audit.borrow()[0].starts_with(
        "setup_failed step=base_check code=config_changed_since_setup restored=none "
    ));
    // Nothing was written, and the output says so.
    assert!(
        o.out.ends_with(&format!("{NOTHING_WRITTEN_LINE}\n")),
        "{}",
        o.out
    );
    assert!(!o.out.contains(RESTORED_LINE));
    assert!(!o.out.contains(RESTORE_FAILED_LINE));
}

#[test]
fn a_failure_reading_the_rules_wrote_nothing() {
    let env = Env::new(Some(CURRENT));
    put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
    let sys = Sys::all_yes();
    // At the final question, the rules file becomes a directory: it
    // cannot be read back.
    let marks = marks_of(Some(CURRENT), PROPOSED);
    let rules = env.p("rules.d/50-pezate.rules");
    sys.term.borrow_mut().on_read = Some(Box::new(move |i| {
        if i == marks {
            std::fs::remove_file(&rules).unwrap();
            std::fs::create_dir(&rules).unwrap();
        }
    }));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_err());
    let audit = sys.audit.borrow();
    if audit.is_empty() {
        // Refused before the final y: not this case.
        panic!("refused before the writes: {}", code(&o));
    }
    assert!(
        audit[0].starts_with("setup_failed step=rules_read ")
            && audit[0].contains(" restored=none "),
        "{}",
        audit[0]
    );
    assert!(
        o.out.ends_with(&format!("{NOTHING_WRITTEN_LINE}\n")),
        "{}",
        o.out
    );
    assert!(!o.out.contains(RESTORED_LINE));
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        CURRENT
    );
    assert!(!env.p("etc/pezate/pezate.toml.before-setup").exists());
    assert!(!env.key_path().exists());
    assert!(!env.p("etc/pezate/polkit-applied").exists());
}

/// When the key cannot be put back, the by-hand advice names the copy
/// `pezate.toml.before-setup` only when this run wrote it; a stale copy
/// of an earlier run is never named.
#[test]
fn the_by_hand_advice_matches_what_was_written() {
    const STALE: &str = "# a copy of an earlier run\n";
    // (the failing rename, this run wrote the copy, restored=)
    // A step that failed before its rename is not put back, so the key
    // is the first file to put back up to pezate.toml.
    let steps = [
        // The copy itself is never put back: the key is the first.
        ("pezate.toml.before-setup", false, "no"),
        ("pezate.toml", true, "no"),
        ("50-pezate.rules", true, "partial"),
        ("polkit-applied", true, "partial"),
    ];
    for (name, copy, restored) in steps {
        let env = Env::new(Some(CURRENT));
        std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
        chmod(&env.key_path(), 0o600);
        put(&env.p("etc/pezate/pezate.toml.before-setup"), STALE);
        let mut sys = Sys::all_yes();
        sys.fail_before_rename = Some(name);
        sys.fail_restore = Some("api-key");
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "crash", "{name}");
        let p = |rel: &str| env.p(rel).to_str().unwrap().to_string();
        let advice = if copy {
            RESTORE_BY_HAND
        } else {
            CONFIG_KEPT_BY_HAND
        };
        let expected = format!(
            "{RESTORE_FAILED_LINE}\n  {}\n{}\n{}\n",
            p("etc/pezate/ai.d/api-key"),
            advice.join("\n"),
            key_not_restored_line()
        );
        assert!(o.out.ends_with(&expected), "{name}: {}", o.out);
        if !copy {
            assert!(!o.out.contains("before-setup"), "{name}: {}", o.out);
            assert!(!o.out.contains(RESTORED_LINE), "{name}");
            // The configuration is as it was, the stale copy untouched.
            assert_eq!(
                std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
                CURRENT,
                "{name}"
            );
            assert_eq!(
                std::fs::read_to_string(env.p("etc/pezate/pezate.toml.before-setup")).unwrap(),
                STALE,
                "{name}"
            );
        } else {
            assert_eq!(
                std::fs::read_to_string(env.p("etc/pezate/pezate.toml.before-setup")).unwrap(),
                CURRENT,
                "{name}"
            );
        }
        let audit = sys.audit.borrow();
        assert!(
            audit[0].contains(&format!(" restored={restored} ")),
            "{name}: {}",
            audit[0]
        );
    }

    // An unchanged configuration: pezate.toml and the copy are not
    // written, the rules cannot be put back.
    let env = Env::new(Some(CURRENT));
    put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
    put(&env.p("etc/pezate/pezate.toml.before-setup"), STALE);
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("polkit-applied");
    sys.fail_restore = Some("50-pezate.rules");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), CURRENT, None, "en"),
    );
    assert_eq!(code(&o), "crash");
    let p = |rel: &str| env.p(rel).to_str().unwrap().to_string();
    let expected = format!(
        "{RESTORE_FAILED_LINE}\n  {}\n{}\n",
        p("rules.d/50-pezate.rules"),
        CONFIG_KEPT_BY_HAND.join("\n")
    );
    assert!(o.out.ends_with(&expected), "{}", o.out);
    assert!(!o.out.contains("before-setup"), "{}", o.out);
}

#[test]
fn a_failure_record_the_log_refuses_is_a_notice() {
    assert!(AUDIT_FAILED_NOT_SENT_LINE
        .starts_with(&format!("pezate-config-apply: warning: {AUDIT_NOT_SENT}: ")));
    assert!(AUDIT_FAILED_NOT_SENT_LINE.is_ascii());
    for audit_fails in [false, true] {
        let env = Env::new(Some(CURRENT));
        let mut sys = Sys::all_yes();
        sys.audit_fails = audit_fails;
        sys.fail_before_rename = Some("pezate.toml");
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "crash");
        assert_eq!(o.result.as_ref().unwrap_err().exit_code(), 7);
        assert_eq!(sys.audit.borrow().len(), 1);
        let tail = if audit_fails {
            format!("{RESTORED_COPY_KEPT_LINE}\n{AUDIT_FAILED_NOT_SENT_LINE}\n")
        } else {
            format!("{RESTORED_COPY_KEPT_LINE}\n")
        };
        assert!(o.out.ends_with(&tail), "{}", o.out);
        assert_eq!(o.out.contains(AUDIT_NOT_SENT), audit_fails);
    }
}

/// The by-hand commands name the installed paths, the same ones the
/// program writes, so the advice cannot drift from the real files.
#[test]
fn the_by_hand_commands_name_the_installed_paths() {
    let p = Paths::production();
    let s = SetupPaths::production();
    let config = format!("{}/{}", p.config_dir, p.config_name);
    let copy = format!("{}/{}", p.config_dir, s.before_setup_name);
    assert!(RESTORE_BY_HAND.contains(&format!("  sudo cp {copy} {config}").as_str()));
    // The key advice names the key file the program writes, below the
    // installed configuration directory.
    let key = format!(
        "{}/{}/{}",
        p.config_dir,
        pezate_config::ai_key_file::AI_KEY_DIR,
        pezate_config::ai_key_file::AI_KEY_FILE
    );
    assert_eq!(
        key_not_restored_line(),
        format!(
            "the AI key was not put back to the previous one: run the setup again, \
             or remove {key} by hand"
        )
    );
    assert_eq!(
        key_not_restored_line(),
        format!("{KEY_NOT_RESTORED_START}{key}{KEY_NOT_RESTORED_END}")
    );
    assert!(key_not_restored_line().is_ascii());
}

/// A key_check failure with a configuration in place: the key is put
/// back before the copy is written, so the copy (here a stale one of an
/// earlier run) is not named.
#[test]
fn a_key_check_failure_does_not_name_the_copy() {
    let env = Env::new(Some(CURRENT));
    put(
        &env.p("etc/pezate/pezate.toml.before-setup"),
        "# a copy of an earlier run\n",
    );
    let mut sys = Sys::all_yes();
    sys.chmod_before_rename = Some((env.p("etc/pezate/ai.d"), 0o644));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "ai_key_file_mode");
    assert!(o.out.ends_with(&format!("{RESTORED_LINE}\n")), "{}", o.out);
    assert!(!o.out.contains("before-setup"), "{}", o.out);
    assert!(!o.out.contains(RESTORED_COPY_KEPT_LINE));
    assert!(sys.audit.borrow()[0]
        .starts_with("setup_failed step=key_check code=ai_key_file_mode restored=yes "));
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        CURRENT
    );
}

/// The VM case: the key's write fails before its rename, and writing the
/// previous key back would fail the same way. The previous key was never
/// replaced, so nothing is put back and the run says nothing was written.
#[test]
fn a_key_write_failing_before_its_rename_wrote_nothing() {
    for (current, old_key) in [
        (Some(CURRENT), true),
        (Some(CURRENT), false),
        (None, true),
        (None, false),
    ] {
        let what = format!("{current:?} key={old_key}");
        let env = Env::new(current);
        if old_key {
            std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
            chmod(&env.key_path(), 0o600);
        }
        let before = env.snapshot();
        let mut sys = Sys::all_yes();
        sys.fail_before_rename = Some("api-key");
        sys.fail_restore = Some("api-key");
        let base = current.map_or(BASE_NONE.to_string(), base_of);
        let o = run_with(&env, &sys, &bundle_json(&base, PROPOSED, Some(KEY), "en"));
        assert_eq!(code(&o), "crash", "{what}");
        // Every file as it was, the copy included, no temporary file left.
        assert_eq!(env.snapshot(), before, "{what}");
        // The key was asked to be renamed once: no restore was tried.
        assert_eq!(*sys.rename_calls.borrow(), vec!["api-key"], "{what}");
        assert!(
            o.out.ends_with(&format!("{NOTHING_WRITTEN_LINE}\n")),
            "{what}: {}",
            o.out
        );
        assert!(!o.out.contains(RESTORE_FAILED_LINE), "{what}");
        assert!(!o.out.contains(KEY_NOT_RESTORED_START), "{what}");
        assert!(!o.out.contains("OLD-KEY") && !o.out.contains(KEY), "{what}");
        let audit = sys.audit.borrow();
        assert_eq!(audit.len(), 1, "{what}");
        assert!(
            audit[0].starts_with("setup_failed step=key code=crash restored=none "),
            "{what}: {}",
            audit[0]
        );
        assert_eq!(sys.term.borrow().signals, vec![false, true], "{what}");
    }
}

/// Every write step that fails before its rename is not put back: the
/// restore never writes that file again, so a restore of it that would
/// fail cannot make the run report a failed restore.
#[test]
fn a_step_failing_before_its_rename_is_not_put_back() {
    // (the failing rename, the step, restored=)
    let steps = [
        ("api-key", "key", "none"),
        ("pezate.toml", "config", "yes"),
        ("50-pezate.rules", "rules", "yes"),
        ("polkit-applied", "marker", "yes"),
    ];
    for (name, step, restored) in steps {
        let env = Env::new(Some(CURRENT));
        std::fs::write(env.key_path(), "sk-test-OLD-KEY").unwrap();
        chmod(&env.key_path(), 0o600);
        put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
        let before = env.snapshot();
        let mut sys = Sys::all_yes();
        sys.fail_before_rename = Some(name);
        sys.fail_restore = Some(name);
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "crash", "{name}");
        assert_eq!(without_copy(env.snapshot()), without_copy(before), "{name}");
        let calls = sys.rename_calls.borrow();
        assert_eq!(calls.iter().filter(|n| *n == name).count(), 1, "{name}");
        assert!(!o.out.contains(RESTORE_FAILED_LINE), "{name}: {}", o.out);
        let audit = sys.audit.borrow();
        assert!(
            audit[0].starts_with(&format!(
                "setup_failed step={step} code=crash restored={restored} "
            )),
            "{name}: {}",
            audit[0]
        );
        assert!(!env.p("etc/pezate/polkit-applied").exists(), "{name}");
    }
}

/// A rules file the restore could not read back is refused before the
/// first question, with the code the `rules_read` step gives, and
/// nothing is written.
#[test]
fn a_dangerous_rules_file_is_refused_before_asking() {
    // Writable by others.
    let env = Env::new(Some(CURRENT));
    put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
    chmod(&env.p("rules.d/50-pezate.rules"), 0o666);
    let before = env.snapshot();
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "writable_by_others");
    let up_front = o.result.as_ref().unwrap_err().exit_code();
    assert_eq!(sys.asked(), 0);
    assert!(!sys.term.borrow().opened);
    assert!(sys.audit.borrow().is_empty());
    assert_eq!(env.snapshot(), before);
    assert!(sys.rename_calls.borrow().is_empty());

    // Too large to keep in memory.
    let env = Env::new(Some(CURRENT));
    put(
        &env.p("rules.d/50-pezate.rules"),
        &"/".repeat(1024 * 1024 + 1),
    );
    let before = env.snapshot();
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "too_large");
    assert_eq!(sys.asked(), 0);
    assert!(sys.audit.borrow().is_empty());
    assert_eq!(env.snapshot(), before);

    // Changed between the two reads: safe when asked, writable by
    // others at the final question. The read just before the first
    // write refuses it with the same code and exit status.
    let env = Env::new(Some(CURRENT));
    put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
    let sys = Sys::all_yes();
    let marks = marks_of(Some(CURRENT), PROPOSED);
    let rules = env.p("rules.d/50-pezate.rules");
    // After the marked lines and the restart's line.
    sys.term.borrow_mut().on_read = Some(Box::new(move |i| {
        if i == marks + 1 {
            chmod(&rules, 0o666);
        }
    }));
    let before = {
        let mut b = env.snapshot();
        // Only the mode changes; the contents are the same.
        b.sort();
        b
    };
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "writable_by_others");
    assert_eq!(o.result.as_ref().unwrap_err().exit_code(), up_front);
    assert_eq!(sys.asked(), marks + 2);
    let audit = sys.audit.borrow();
    assert_eq!(audit.len(), 1);
    assert!(
        audit[0].starts_with("setup_failed step=rules_read code=writable_by_others restored=none "),
        "{}",
        audit[0]
    );
    assert!(
        o.out.ends_with(&format!("{NOTHING_WRITTEN_LINE}\n")),
        "{}",
        o.out
    );
    let mut after = env.snapshot();
    after.sort();
    assert_eq!(after, before);
    assert!(sys.rename_calls.borrow().is_empty());
}

// --- fixed parts compared whole --------------------------------------------

/// Every name of [`SETUP_FIXED_SECTIONS`] with a proposal that changes it,
/// from the defaults.
fn fixed_section_changes() -> Vec<(&'static str, pezate_config::Config)> {
    let base = pezate_config::parse(b"").unwrap();
    let with = |f: &dyn Fn(&mut pezate_config::Config)| {
        let mut c = base.clone();
        f(&mut c);
        c
    };
    vec![
        (
            "approval.mode",
            with(&|c| c.approval.mode = pezate_config::Mode::AutoKev),
        ),
        (
            "approval.signers",
            with(&|c| c.approval.signers = "/etc/pezate/other.d/".into()),
        ),
        (
            "allow.file_paths",
            with(&|c| c.allow.file_paths = vec!["/etc/nginx/nginx.conf".into()]),
        ),
        (
            "level_b.sources",
            with(&|c| c.level_b.sources = "/etc/pezate/other-sources.d/".into()),
        ),
        (
            "snapshot.backend",
            with(&|c| c.snapshot.backend = pezate_config::SnapshotBackend::None),
        ),
        (
            "ai.auditor_model",
            with(&|c| c.ai.auditor_model = "m2".into()),
        ),
        (
            "ai.ca_file",
            with(&|c| c.ai.ca_file = Some("/etc/pezate/ca.pem".into())),
        ),
        ("ai.timeout_sec", with(&|c| c.ai.timeout_sec += 1)),
        ("ai.retries", with(&|c| c.ai.retries += 1)),
        ("scan", with(&|c| c.scan.paths.push("/srv/q".into()))),
        ("notify", with(&|c| c.notify.max_per_hour += 1)),
        (
            "repositories",
            with(&|c| c.repositories.official = Some(vec!["r1".into()])),
        ),
    ]
}

#[test]
fn every_fixed_section_is_compared_whole() {
    let base = pezate_config::parse(b"").unwrap();
    let cases = fixed_section_changes();
    let names: Vec<&str> = cases.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, SETUP_FIXED_SECTIONS);
    for (name, proposed) in &cases {
        // From the defaults (no file) and from a current file.
        for current in [None, Some(&base)] {
            let e = check_fixed_sections(current, proposed).unwrap_err();
            assert_eq!(e.code, "setup_field_not_allowed", "{name}");
            assert_eq!(e.detail, Some(*name));
            assert_eq!(e.exit_code(), 4);
        }
        // The same value on both sides is accepted.
        check_fixed_sections(Some(proposed), proposed).unwrap();
    }
    check_fixed_sections(None, &base).unwrap();
    // The keys the setup may change are not part of it.
    let mut may = base.clone();
    may.allow.units.push("nginx.service".into());
    may.rollback.mode = pezate_config::RollbackMode::Manual;
    may.ai.model = "m1".into();
    may.approval.second_signer = pezate_config::SecondSigner::Other;
    check_fixed_sections(Some(&base), &may).unwrap();
}

#[test]
fn a_fixed_change_the_diff_does_not_show_is_still_refused() {
    // Stands for a field added to the configuration but not to the diff:
    // the diff given to the key check has no line for it.
    let base = pezate_config::parse(b"").unwrap();
    for (name, proposed) in fixed_section_changes() {
        let mut d = pezate_config_diff::diff(Some(&base), &proposed).unwrap();
        assert!(!d.is_empty(), "{name}");
        d.changes.clear();
        check_fixed_fields(&d).unwrap();
        let e = check_fixed_sections(Some(&base), &proposed).unwrap_err();
        assert_eq!(e.detail, Some(name));
    }
}

#[test]
fn a_fixed_list_in_another_order_is_not_a_change() {
    let mut b = pezate_config::parse(b"").unwrap();
    b.allow.file_paths = vec!["/etc/a.conf".into(), "/etc/b.conf".into()];
    b.scan.paths = vec!["/opt".into(), "/srv".into()];
    b.repositories.official = Some(vec!["r1".into(), "r2".into()]);
    b.notify.include = vec![
        pezate_config::NotifyInclude::Packages,
        pezate_config::NotifyInclude::Cves,
    ];
    let mut p = b.clone();
    p.allow.file_paths.reverse();
    p.scan.paths.reverse();
    p.repositories.official.as_mut().unwrap().reverse();
    p.notify.include.reverse();
    assert!(pezate_config_diff::diff(Some(&b), &p).unwrap().is_empty());
    check_fixed_sections(Some(&b), &p).unwrap();
}

// --- the previous key ------------------------------------------------------

#[test]
fn the_previous_key_is_read_into_one_buffer_allocated_first() {
    let env = Env::new(Some(CURRENT));
    let dir_path = env.base.join("etc/pezate/ai.d");
    let file = dir_path.join(pezate_config::ai_key_file::AI_KEY_FILE);
    std::fs::write(&file, KEY).unwrap();
    chmod(&file, 0o600);
    let (uid, _) = ids();
    let dir = fsio::open_dir(dir_path.to_str().unwrap(), uid).unwrap();
    let key = crate::from_setup::read_previous_key(&dir, uid).unwrap();
    assert_eq!(key.bytes(), KEY.as_bytes());
    // The buffer of the cap plus one byte, allocated before the read, is
    // the one kept: shortening it did not reallocate.
    assert_eq!(key.capacity(), 64 * 1024 + 1);

    // One byte over the cap is refused; the cap itself is read.
    let mut buf = vec![0; 8];
    std::fs::write(&file, b"12345678").unwrap();
    chmod(&file, 0o600);
    let e = fsio::read_file_into(&dir, pezate_config::ai_key_file::AI_KEY_FILE, uid, &mut buf)
        .unwrap_err();
    assert_eq!(e.code, "too_large");
    std::fs::write(&file, b"1234567").unwrap();
    chmod(&file, 0o600);
    let (n, _) =
        fsio::read_file_into(&dir, pezate_config::ai_key_file::AI_KEY_FILE, uid, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"1234567");
    assert_eq!(buf.capacity(), 8);
    // A link is refused as read_file refuses it.
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &file).unwrap();
    assert!(
        fsio::read_file_into(&dir, pezate_config::ai_key_file::AI_KEY_FILE, uid, &mut buf).is_err()
    );
}

// --- the setup's own proposal of the diff backup ----------------------------

/// A host declared `PL0`, with the units of [`CURRENT`].
const PL0: &str = "[host]\nprotection_level = \"PL0\"\n[allow]\n\
units = [\"nginx.service\", \"getty@tty1.service\"]\npackages_all_security = true\n";

fn cfg(text: &str) -> pezate_config::Config {
    pezate_config::parse(text.as_bytes()).unwrap()
}

/// Proposed on a host declared `PL0` whose `/` is not btrfs, whatever
/// the shape of the `[snapshot]` table; never when `/` is btrfs, nor on a
/// host declared otherwise or not declared, nor over another method.
#[test]
fn the_offer_needs_pl0_and_a_root_that_is_not_btrfs() {
    let machine = "[host]\nprotection_level = \"PL0\"\n[snapshot]\nbackend = \"snapper\"\n\
config = \"root\"\nretain_days = 30\n[rollback]\nmode = \"auto\"\n";
    let header_only = "[snapshot]\nretain_days = 30\n[host]\nprotection_level = \"PL0\"\n";
    for text in [PL0, machine, header_only] {
        let (out, read) = diff_backup_offer(&cfg(text), text, false).unwrap();
        assert_eq!(
            read.snapshot.backend,
            pezate_config::SnapshotBackend::DiffBackup
        );
        let mut expected = cfg(text);
        expected.snapshot.backend = pezate_config::SnapshotBackend::DiffBackup;
        assert_eq!(read, expected, "{out}");
        assert_eq!(cfg(&out), expected);
        assert_eq!(out.matches("backend = \"diff-backup\"").count(), 1, "{out}");
        assert!(!out.contains("snapper\""), "{out}");
        assert!(out
            .bytes()
            .all(|b| b == b'\n' || (b' '..=b'~').contains(&b)));
        // `/` is btrfs: snapper is used there.
        assert!(diff_backup_offer(&cfg(text), text, true).is_none());
    }
    for level in ["PL1", "PL2", "PL3"] {
        let text = PL0.replace("PL0", level);
        assert!(
            diff_backup_offer(&cfg(&text), &text, false).is_none(),
            "{level}"
        );
    }
    assert!(diff_backup_offer(&cfg(CURRENT), CURRENT, false).is_none());
    // Another method chosen by hand is never replaced.
    for m in ["diff-backup", "none"] {
        let text = format!("{PL0}[snapshot]\nbackend = \"{m}\"\n");
        assert!(
            diff_backup_offer(&cfg(&text), &text, false).is_none(),
            "{m}"
        );
    }
    // A shape the edit cannot hold (a dotted key) gives no proposal
    // rather than a file that reads back otherwise.
    let dotted = format!("snapshot.backend = \"snapper\"\n{PL0}");
    assert!(diff_backup_offer(&cfg(&dotted), &dotted, false).is_none());
}

/// The answers of a run with the proposal: the proposal, each marked
/// line, the whole change.
fn offered_run(current: &str, answers: &[&str], snap: bool) -> (Env, Sys, Outcome) {
    let env = Env::new(Some(current));
    let mut sys = Sys::new(answers);
    sys.snapshot_available = snap;
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(current), current, None, "en"),
    );
    (env, sys, o)
}

#[test]
fn an_ext4_pl0_host_is_proposed_the_diff_backup() {
    let (env, sys, o) = offered_run(PL0, &["y", "y", "y", "y"], false);
    let r = o.result.unwrap();
    assert!(!r.no_change);
    let shown = sys.shown();
    // The proposal first, on its own, then the diff with the line marked
    // [LOWER] and asked again with the same sentence, and the notice.
    let line = "~ snapshot.backend snapper -> diff-backup [LOWER]";
    let offer = format!(
        "== Review and save ==\n\n{DIFF_BACKUP_OFFER_HEADER}\n\n{line}\n    {DIFF_BACKUP_OFFER_RISK}\n\n{DIFF_BACKUP_OFFER_PROMPT}"
    );
    assert!(shown.starts_with(&offer), "{shown}");
    // The heading once: the review after the offer does not repeat it.
    assert_eq!(shown.matches("== Review and save ==").count(), 1, "{shown}");
    assert!(
        shown.contains(&format!("\n[1/2] {line}\n    {DIFF_BACKUP_OFFER_RISK}\n")),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("\n{}\n", diff_notice(false))),
        "{shown}"
    );
    // The line, then the executor's restart.
    assert_eq!(shown.matches(MARK_PROMPT).count(), 2);
    assert_eq!(sys.asked(), 4);
    let written = std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap();
    assert_eq!(
        cfg(&written).snapshot.backend,
        pezate_config::SnapshotBackend::DiffBackup
    );
    // The record names the lowering and hashes the file written.
    let record = r.record.unwrap();
    assert!(
        record.contains("snapshot.backend:snapper>diff-backup"),
        "{record}"
    );
    assert!(record.contains(&base_of(&written)), "{record}");
    // The sentence as the legal role wrote it, word for word.
    assert_eq!(
        DIFF_BACKUP_OFFER_RISK,
        "The diff backup (experimental) takes no snapshot. It saves only the earlier \
         versions of the packages an update upgrades, and their conffiles, and reinstalls \
         them on rollback. Nothing else is saved, so a rollback cannot undo every change, \
         and the rollback itself can fail. Steps it cannot cover are handed over for you \
         to run. If the earlier versions cannot be saved after you approve, pezate stops \
         before it changes any package and does not apply the update."
    );
    // The sentence holds the experimental note's facts, in ASCII.
    for fact in [
        "takes no snapshot",
        "saves only the earlier versions of the packages an update upgrades, and their conffiles",
        "reinstalls them on rollback",
        "Nothing else is saved, so a rollback cannot undo every change",
        "the rollback itself can fail",
        "handed over for you to run",
        "If the earlier versions cannot be saved after you approve, pezate stops before it changes any package and does not apply the update.",
    ] {
        assert!(DIFF_BACKUP_OFFER_RISK.contains(fact), "{fact}");
    }
    for s in [
        DIFF_BACKUP_OFFER_HEADER,
        DIFF_BACKUP_OFFER_RISK,
        DIFF_BACKUP_OFFER_PROMPT,
        DIFF_BACKUP_OFFER_KEPT_LINE,
    ] {
        assert!(s.is_ascii());
    }
}

/// Any answer but `y` keeps the method and finishes the setup with the
/// proposed values as they are; the end of input writes nothing.
#[test]
fn the_offer_declined_keeps_snapper() {
    let (env, sys, o) = offered_run(PL0, &["n", "y", "y"], false);
    let r = o.result.unwrap();
    assert!(r.no_change);
    let shown = sys.shown();
    assert!(shown.contains(DIFF_BACKUP_OFFER_KEPT_LINE), "{shown}");
    // Only the executor's restart is asked on its own.
    assert_eq!(shown.matches(MARK_PROMPT).count(), 1);
    assert!(!shown.contains(DIFF_NOTICE));
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        PL0
    );

    let (env, _, o) = offered_run(PL0, &[], false);
    let before_marker = env.p("etc/pezate/polkit-applied");
    assert_eq!(code(&o), "declined");
    assert!(!before_marker.exists());
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        PL0
    );
    // `y` to the proposal but not to its marked line: nothing written.
    let (env, _, o) = offered_run(PL0, &["y", "n"], false);
    assert_eq!(code(&o), "declined");
    assert!(!env.p("etc/pezate/polkit-applied").exists());
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        PL0
    );
}

/// No proposal on a btrfs `/`, nor on a host declared other than `PL0`
/// or not declared: the first question is the executor's restart.
#[test]
fn no_offer_on_btrfs_or_without_pl0() {
    let pl = |l: &str| PL0.replace("PL0", l);
    for (current, snap) in [
        (PL0.to_string(), true),
        (pl("PL1"), false),
        (pl("PL2"), false),
        (CURRENT.to_string(), false),
    ] {
        let (env, sys, o) = offered_run(&current, &["y", "y"], snap);
        assert!(o.result.is_ok(), "{current}: {:?}", o.result);
        let shown = sys.shown();
        assert!(!shown.contains(DIFF_BACKUP_OFFER_HEADER), "{current}");
        assert!(!shown.contains(DIFF_BACKUP_OFFER_RISK), "{current}");
        // The executor's restart, then the whole change.
        assert_eq!(sys.asked(), 2, "{current}");
        let written = std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap();
        assert!(!written.contains("diff-backup"), "{current}");
    }
}

// --- the protection level, chosen by the person ----------------------------

/// `text` with `[host] protection_level = <value>` added (`value` as
/// written in TOML).
fn with_level(text: &str, value: &str) -> String {
    format!("{text}[host]\nprotection_level = {value}\n")
}

/// A run of `proposed` over `current` (no file for `None`), on a server
/// root reads as `btrfs` (statfs of `/`) and `snapper` (the program).
fn level_run(
    current: Option<&str>,
    proposed: &str,
    (btrfs, snapper): (bool, bool),
    answers: &[Option<&str>],
) -> (Env, Sys, Outcome) {
    let env = Env::new(current);
    let sys = Sys::new(&[]);
    sys.term.borrow_mut().answers = answers.iter().map(|a| a.map(str::to_string)).collect();
    let mut sys = sys;
    sys.snapshot_available = btrfs;
    sys.snapper_installed = snapper;
    let base = current.map_or(BASE_NONE.to_string(), base_of);
    let o = run_with(&env, &sys, &bundle_json(&base, proposed, None, "en"));
    (env, sys, o)
}

const YES: &[Option<&str>] = &[Some("y"); 8];

/// The level written to `pezate.toml`.
fn level_written(env: &Env) -> pezate_config::Declaration {
    cfg(&std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap())
        .host
        .protection_level
}

fn declared(l: pezate_config::ProtectionLevel) -> pezate_config::Declaration {
    pezate_config::Declaration::Declared(l)
}

/// Every file below the base as [`Env::snapshot`] gives it, by its path
/// below the base, so that two environments can be compared.
fn tree(env: &Env) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    env.snapshot()
        .into_iter()
        .map(|(p, c)| (p.strip_prefix(&env.base).unwrap().to_path_buf(), c))
        .collect()
}

/// Refused before anything is asked, with nothing written: the tree is
/// the one a fresh environment with `current` has.
fn assert_refused(
    env: &Env,
    sys: &Sys,
    o: Outcome,
    current: Option<&str>,
    (code, detail): (&str, Option<&str>),
) {
    let e = o.result.unwrap_err();
    assert_eq!((e.code, e.detail), (code, detail), "{}", o.out);
    assert_eq!(e.exit_code(), if code == "too_many_marks" { 13 } else { 4 });
    assert!(!sys.term.borrow().opened);
    assert!(sys.audit.borrow().is_empty());
    assert_eq!(tree(env), tree(&Env::new(current)));
}

/// No level declared (no file, or a file without the line), `/` btrfs
/// and snapper installed: Protect-0 and Protect-1 are taken, each asked
/// with its own `y`, and written. The level goes to the record with
/// whether pezate applies changes at it.
#[test]
fn no_declaration_on_btrfs_with_snapper_takes_pl0_and_pl1() {
    use pezate_config::ProtectionLevel::{Pl0, Pl1};
    for current in [None, Some(CURRENT)] {
        for level in [Pl0, Pl1] {
            let proposed = with_level(current.unwrap_or(""), &format!("\"{}\"", level.as_str()));
            let (env, sys, o) = level_run(current, &proposed, (true, true), YES);
            let r = o
                .result
                .unwrap_or_else(|e| panic!("{level:?} {current:?}: {e}"));
            assert_eq!(level_written(&env), declared(level));
            let shown = sys.shown();
            // The line is marked LOWER (from the effective Protect-2) and
            // asked alone, with the level's sentence as its note.
            let line = format!("+ host.protection_level {} [LOWER]", level_named(level));
            assert!(
                shown.contains(&format!("\n[1/2] {line}\n    {}\n", level_note(level))),
                "{shown}"
            );
            assert_eq!(shown.matches(LEVEL_PROMPT).count(), 1, "{shown}");
            // The executor's restart only.
            assert_eq!(shown.matches(MARK_PROMPT).count(), 1, "{shown}");
            assert_eq!(sys.asked(), 3);
            for l in level_lines(pezate_config::Declaration::NotDeclared, declared(level)) {
                assert!(shown.contains(&format!("\n{l}\n")), "{l}\n{shown}");
            }
            let record = r.record.unwrap();
            assert!(
                record.ends_with(&format!(
                    " ai_key_written=no snapper_config_created=no allow_users_added=no \
                     executor_restarted=yes protection_level={} applies_changes=yes",
                    level.as_str()
                )),
                "{record}"
            );
            assert_eq!(sys.audit.borrow().as_slice(), [record]);
        }
    }
}

/// Root does not find snapper: Protect-1 is refused by name, before
/// anything is asked, even though `/` is btrfs. Protect-0 is still taken.
#[test]
fn without_snapper_pl1_is_refused() {
    for current in [None, Some(CURRENT)] {
        let proposed = with_level(current.unwrap_or(""), "\"PL1\"");
        let (env, sys, o) = level_run(current, &proposed, (true, false), YES);
        assert_refused(
            &env,
            &sys,
            o,
            current,
            ("protection_level_not_offered", Some("PL1")),
        );
        let proposed = with_level(current.unwrap_or(""), "\"PL0\"");
        let (env, _, o) = level_run(current, &proposed, (true, false), YES);
        assert!(o.result.is_ok(), "{:?}", o.result);
        assert_eq!(
            level_written(&env),
            declared(pezate_config::ProtectionLevel::Pl0)
        );
    }
}

/// `/` is not btrfs: Protect-1 is refused by name, with snapper or
/// without. Protect-0, Protect-2 and Protect-3 are taken (Protect-0 with
/// the setup's own diff-backup question first, here answered `n`).
#[test]
fn not_btrfs_pl1_is_refused() {
    for snapper in [true, false] {
        for current in [None, Some(CURRENT)] {
            let proposed = with_level(current.unwrap_or(""), "\"PL1\"");
            let (env, sys, o) = level_run(current, &proposed, (false, snapper), YES);
            assert_refused(
                &env,
                &sys,
                o,
                current,
                ("protection_level_not_offered", Some("PL1")),
            );
        }
        for level in ["PL0", "PL2", "PL3"] {
            let proposed = with_level("", &format!("\"{level}\""));
            let answers: &[Option<&str>] = if level == "PL0" {
                &[Some("n"), Some("y"), Some("y"), Some("y")]
            } else {
                YES
            };
            let (env, sys, o) = level_run(None, &proposed, (false, snapper), answers);
            assert!(o.result.is_ok(), "{level}: {:?}\n{}", o.result, sys.shown());
            assert_eq!(level_written(&env).code(), level);
        }
    }
}

/// A level declared in the current file (valid or not) is the person's
/// earlier choice: the setup keeps it. Changing it, raising it, lowering
/// it or taking it out is refused by name before anything is asked,
/// whatever root reads of the server. Kept as it is: accepted, with the
/// line saying so and no question of its own.
#[test]
fn with_a_declaration_a_change_is_refused() {
    let pl = |l: &str| with_level(CURRENT, &format!("\"{l}\""));
    let cases = [
        (pl("PL1"), pl("PL0")),
        (pl("PL0"), pl("PL1")),
        (pl("PL2"), pl("PL3")),
        (pl("PL3"), pl("PL1")),
        (pl("PL2"), pl("PL0")),
        // Taken out: back to not declared.
        (pl("PL1"), CURRENT.to_string()),
        // A line whose value is not valid counts as declared.
        (with_level(CURRENT, "\"pl1\""), pl("PL1")),
        (with_level(CURRENT, "1"), pl("PL0")),
        (with_level(CURRENT, "\"pl1\""), CURRENT.to_string()),
        // One value that is not valid for another: the raw text differs.
        (
            with_level(CURRENT, "\"pl1\""),
            with_level(CURRENT, "\"bogus\""),
        ),
        (with_level(CURRENT, "\"pl1\""), with_level(CURRENT, "1")),
    ];
    for (current, proposed) in &cases {
        for facts in [(true, true), (false, false)] {
            let (env, sys, o) = level_run(Some(current), proposed, facts, YES);
            assert_refused(
                &env,
                &sys,
                o,
                Some(current),
                ("setup_field_not_allowed", Some("host.protection_level")),
            );
        }
    }
    // Kept as it is: accepted; the line says it is kept and whether
    // pezate applies changes, and it is not asked on its own.
    for (l, applies) in [("PL1", true), ("PL2", false)] {
        let (env, sys, o) = level_run(Some(&pl(l)), &pl(l), (true, true), YES);
        let r = o.result.unwrap();
        assert!(r.no_change);
        let shown = sys.shown();
        let level = pezate_config::ProtectionLevel::parse(l).unwrap();
        assert!(
            shown.contains(&format!(
                "\nProtection level: {} (declared in /etc/pezate/pezate.toml; the setup keeps it).\n    {}\n",
                level.public_name(),
                level_note(level)
            )),
            "{shown}"
        );
        assert_eq!(shown.matches(LEVEL_PROMPT).count(), 0);
        // The executor's restart, then the whole change.
        assert_eq!(sys.asked(), 2);
        assert!(r.record.unwrap().ends_with(&format!(
            " protection_level={l} applies_changes={}",
            if applies { "yes" } else { "no" }
        )));
        drop(env);
    }
}

/// With no level declared, a value that is not one of the four names is
/// refused by name (`invalid`), wherever it comes from; with no file as
/// well. The same invalid value kept as it is passes the check, but no
/// value can be written for it, so the run is refused before anything is
/// asked (the dialogue stops earlier on such a file, with its own code).
#[test]
fn an_invalid_level_is_refused() {
    for current in [None, Some(CURRENT)] {
        for value in ["\"pl1\"", "\"bogus\"", "1", "\"PL1 \"", "\"Protect-1\""] {
            let proposed = with_level(current.unwrap_or(""), value);
            assert_eq!(
                cfg(&proposed).host.protection_level,
                pezate_config::Declaration::Invalid,
                "{value}"
            );
            let (env, sys, o) = level_run(current, &proposed, (true, true), YES);
            assert_refused(
                &env,
                &sys,
                o,
                current,
                ("protection_level_not_offered", Some("invalid")),
            );
            assert_eq!(env.p("etc/pezate/pezate.toml").exists(), current.is_some());
        }
    }
    let current = with_level(CURRENT, "\"pl1\"");
    let proposed = format!("{current}[snapshot]\nretain_days = 30\n");
    let (env, sys, o) = level_run(Some(&current), &proposed, (true, true), YES);
    let e = o.result.unwrap_err();
    assert_eq!(
        (e.code, e.detail, e.field),
        (
            "setup_config_invalid",
            Some(RENDER_DIFFERS),
            Some("host.protection_level")
        )
    );
    assert!(!sys.term.borrow().opened);
    assert_eq!(tree(&env), tree(&Env::new(Some(&current))));
}

/// Protect-2 and Protect-3 lower nothing (an undeclared host is treated
/// as Protect-2), so their line carries no mark: it is still asked on
/// its own, with the sentence that pezate does not apply changes there.
#[test]
fn an_unmarked_pl2_still_asks_y() {
    use pezate_config::ProtectionLevel::{Pl2, Pl3};
    for level in [Pl2, Pl3] {
        let proposed = with_level(CURRENT, &format!("\"{}\"", level.as_str()));
        assert_eq!(marks_of(Some(CURRENT), &proposed), 0);
        let (env, sys, o) = level_run(Some(CURRENT), &proposed, (true, true), YES);
        let r = o.result.unwrap();
        let shown = sys.shown();
        let line = format!("+ host.protection_level {}", level_named(level));
        let note = level_note(level);
        assert!(note.ends_with(LEVEL_DOES_NOT_APPLY), "{note}");
        assert!(
            shown.contains(&format!("\n[1/2] {line}\n    {note}\n\n{LEVEL_PROMPT}")),
            "{shown}"
        );
        assert_eq!(sys.asked(), 3);
        assert_eq!(level_written(&env), declared(level));
        assert!(r.record.unwrap().ends_with(&format!(
            " protection_level={} applies_changes=no",
            level.as_str()
        )));
    }
}

/// The change the setup's front adds itself, `allow.packages_all_security
/// = true`, is one of the keys a setup may change: root takes it like any
/// change of the bundle (it cannot tell who proposed a change, and does
/// not need to), shows it as a marked line with the diff's note and asks
/// `y` for it on its own. With or without a current file.
#[test]
fn the_setups_own_all_security_change_is_a_marked_line_asked_on_its_own() {
    const KEY_NAME: &str = "allow.packages_all_security";
    const NOW: &str = "[allow]\npackages = [\"nginx\"]\n";
    const WITH: &str = "[allow]\npackages = [\"nginx\"]\npackages_all_security = true\n";
    assert!(SETUP_MAY_CHANGE.contains(&KEY_NAME));
    assert!(!SETUP_FIXED.contains(&KEY_NAME));
    assert!(!SETUP_PERSON_CHOSEN.contains(&KEY_NAME));
    for current in [None, Some(NOW)] {
        let c = current.map(cfg);
        let d = pezate_config_diff::diff(c.as_ref(), &cfg(WITH)).unwrap();
        check_fixed_fields(&d).unwrap();
        let line = d.changes.iter().find(|c| c.key == KEY_NAME).unwrap();
        assert_eq!(line.mark, Some(pezate_config_diff::Mark::Widen));
        assert_eq!(line.note(), Some(pezate_config_diff::NOTE_ALL_SECURITY));

        let (env, sys, o) = level_run(current, WITH, (true, true), YES);
        o.result.unwrap();
        let shown = sys.shown();
        assert!(
            shown.contains(&format!(
                " {KEY_NAME} false -> true [WIDEN]\n    {}\n\n{MARK_PROMPT}",
                pezate_config_diff::NOTE_ALL_SECURITY
            )),
            "{shown}"
        );
        let written = std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap();
        assert!(
            written.contains("packages_all_security = true\n"),
            "{written}"
        );
        assert!(cfg(&written).allow.packages_all_security);

        // A no to its own question writes nothing.
        let (env, _, o) = level_run(current, WITH, (true, true), &[Some("n")]);
        assert_eq!(code(&o), "declined");
        assert_eq!(
            std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).ok(),
            current.map(str::to_string)
        );
    }
}

/// At the level's own question, and at the whole change after it, a
/// no, the end of input or three answers that are neither write
/// nothing: `declined`, nothing changed, no record.
#[test]
fn a_no_to_the_level_writes_nothing() {
    for level in ["PL1", "PL2"] {
        let proposed = with_level(CURRENT, &format!("\"{level}\""));
        for answers in [
            vec![Some("n")],
            vec![Some("N")],
            vec![Some("no")],
            vec![None],
            vec![Some("Y"), None],
            vec![Some("yes"), Some("Y"), Some(" y")],
            vec![Some("y"), Some("n")],
            vec![Some(""), None],
        ] {
            let (env, sys, o) = level_run(Some(CURRENT), &proposed, (true, true), &answers);
            assert_eq!(code(&o), "declined", "{level} {answers:?}");
            assert_eq!(sys.asked(), answers.len());
            assert!(sys.shown().contains(LEVEL_PROMPT));
            assert!(sys.audit.borrow().is_empty());
            assert_eq!(
                tree(&env),
                tree(&Env::new(Some(CURRENT))),
                "{level} {answers:?}"
            );
        }
    }
}

/// The level's lines on the root screen: fixed text, the level's public
/// name, and always whether pezate applies changes at it.
#[test]
fn the_level_lines() {
    use pezate_config::Declaration::{Invalid, NotDeclared};
    use pezate_config::ProtectionLevel::{Pl0, Pl1, Pl2, Pl3};
    assert_eq!(
        level_lines(NotDeclared, declared(Pl1)),
        [
            "Protection level: Protect-1 (chosen by you in this setup; pezate cannot tell how important this server is).",
            "    Protect-1: your own machine, where a problem affects only you. pezate applies changes here.",
        ]
    );
    assert_eq!(
        level_lines(declared(Pl0), declared(Pl0)),
        [
            "Protection level: Protect-0 (declared in /etc/pezate/pezate.toml; the setup keeps it).",
            "    Protect-0: a test machine, where a problem affects nobody. pezate applies changes here.",
        ]
    );
    assert_eq!(
        level_note(Pl2),
        "Protect-2: other people depend on this server. pezate does not apply changes here \
         in this version: it collects advisories and reports only."
    );
    assert_eq!(
        level_note(Pl3),
        "Protect-3: critical or regulated. pezate does not apply changes here in this \
         version: it collects advisories and reports only."
    );
    assert_eq!(
        level_lines(NotDeclared, NotDeclared),
        [
            "Protection level: not declared, so pezate treats this server as Protect-2.",
            "    pezate does not apply changes on this server until Protect-0 or Protect-1 is declared.",
        ]
    );
    assert_eq!(
        level_lines(Invalid, Invalid)[1],
        level_lines(NotDeclared, NotDeclared)[1]
    );
    // Every case says, in plain words, whether pezate applies changes.
    let mut all = vec![NotDeclared, Invalid];
    all.extend([Pl0, Pl1, Pl2, Pl3].map(declared));
    for before in &all {
        for after in &all {
            let lines = level_lines(*before, *after);
            assert_eq!(lines.len(), 2);
            let says = if after.applies() {
                "pezate applies changes"
            } else {
                "pezate does not apply changes"
            };
            assert!(lines[1].contains(says), "{lines:?}");
            assert!(lines
                .iter()
                .all(|l| l.bytes().all(|b| (b' '..=b'~').contains(&b))));
        }
    }
    assert_eq!(
        level_words(declared(Pl1)),
        " protection_level=PL1 applies_changes=yes"
    );
    assert_eq!(
        level_words(NotDeclared),
        " protection_level=not_declared applies_changes=no"
    );
    assert_eq!(
        level_words(Invalid),
        " protection_level=invalid applies_changes=no"
    );
    // The screen's order: the key's line, then the level's, then the
    // notice and the information lines.
    let (_, sys, o) = level_run(
        Some(CURRENT),
        &with_level(CURRENT, "\"PL1\""),
        (true, true),
        YES,
    );
    o.result.unwrap();
    let shown = sys.shown();
    let level_at = shown.find("\nProtection level: Protect-1").unwrap();
    assert!(
        shown
            .find("\n+ host.protection_level Protect-1 (PL1 in the file)")
            .unwrap()
            < level_at
    );
    assert!(level_at < shown.find(approver::BY_HAND_LINE).unwrap());
    assert!(level_at < shown.find(LEVEL_PROMPT).unwrap());
}

/// The diff names the protection level as the screens do, with the word
/// of the file after it, on the level's line only.
#[test]
fn the_diff_names_the_protection_level_with_the_word_of_the_file() {
    assert_eq!(
        level_named_line("~ host.protection_level PL1 -> PL0 [LOWER]"),
        "~ host.protection_level Protect-1 (PL1 in the file) -> Protect-0 (PL0 in the file) \
         [LOWER]"
    );
    assert_eq!(
        level_named_line("+ host.protection_level PL3"),
        "+ host.protection_level Protect-3 (PL3 in the file)"
    );
    assert_eq!(
        level_named_line("- host.protection_level (not set)"),
        "- host.protection_level (not set)"
    );
    // Another key's line is kept as it is, even with the same word.
    for line in [
        "+ allow.packages \"PL0\"",
        "+ allow.packages PL0",
        "PL0",
        "",
    ] {
        assert_eq!(level_named_line(line), line);
    }
}

/// Before the first question one line says what the m of [n/m] counts:
/// the lines of the list asked one at a time and the changes outside
/// pezate.toml, which add up to m.
#[test]
fn the_count_line_comes_before_the_first_question_and_adds_up() {
    assert_eq!(
        count_line(6, 3),
        "pezate now asks about 9 lines, one at a time: 6 from the list above and 3 changes \
         to this server outside pezate.toml."
    );
    let (_, sys, o) = level_run(
        Some(CURRENT),
        &with_level(CURRENT, "\"PL1\""),
        (true, true),
        YES,
    );
    o.result.unwrap();
    let shown = sys.shown();
    let at = shown.find("\npezate now asks about ").unwrap();
    let first = shown.find("\n[1/").unwrap();
    assert!(at < first, "{shown}");
    let line = shown[at + 1..].lines().next().unwrap();
    let numbers: Vec<usize> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|w| w.parse().ok())
        .collect();
    assert_eq!(numbers.len(), 3, "{line}");
    assert_eq!(numbers[0], numbers[1] + numbers[2], "{line}");
    assert!(shown.contains(&format!("\n[1/{}] ", numbers[0])), "{shown}");
    assert!(
        shown.contains(&format!("\n[{0}/{0}] ", numbers[0])),
        "{shown}"
    );
    assert_eq!(shown.matches("pezate now asks about ").count(), 1);
}

/// The Japanese texts of the setup say "apply" (tekiyou) for applying
/// changes, never the older word (ateru).
#[test]
fn the_japanese_texts_say_apply() {
    let ja = include_str!("../../pezate-i18n/ja.txt");
    assert!(!ja.contains("\u{5f53}\u{3066}"), "ateru is left in ja.txt");
    let applies = pezate_i18n::tr(
        pezate_i18n::Lang::Ja,
        "apply.level_pl0",
        crate::setup_texts::LEVEL_NOTES[0],
    );
    assert!(applies.contains("\u{9069}\u{7528}"), "{applies}");
}

/// The level's line counts toward the 20 lines asked one at a time.
#[test]
fn the_level_line_counts_among_the_asked_lines() {
    let names: Vec<String> = (0..MAX_MARKED_LINES_FOR_TEST)
        .map(|i| format!("\"pkg{i:02}\""))
        .collect();
    let text = format!("[allow]\npackages = [{}]\n", names.join(", "));
    assert_eq!(marks_of(None, &text), 20);
    for level in ["PL1", "PL2"] {
        let proposed = with_level(&text, &format!("\"{level}\""));
        let (env, sys, o) = level_run(None, &proposed, (true, true), YES);
        assert_refused(&env, &sys, o, None, ("too_many_marks", None));
    }
}

/// Root's own look at the snapper program agrees with the launcher's
/// check of ssh-keygen: the same modes are taken.
#[test]
fn the_program_check_is_the_launchers() {
    use crate::from_setup::real::{program_mode_ok, program_ok};
    for kind in [0o100000u32, 0o040000, 0o120000, 0o020000] {
        for perm in 0..0o1000u32 {
            for uid in [0u32, 1000] {
                let mode = kind | perm;
                assert_eq!(
                    program_mode_ok(uid, mode),
                    pezate_setup_root::real::program_mode_ok(uid, mode),
                    "{uid} {mode:o}"
                );
            }
        }
    }
    assert_eq!(SNAPPER_PROGRAM, "/usr/bin/snapper");
    assert!(!program_ok("usr/bin/env"));
    assert!(!program_ok("/"));
    assert!(!program_ok("/usr/bin/"));
    assert!(!program_ok("/usr/bin/../bin/env"));
    // Fixtures the test makes are refused whoever runs it: not root's,
    // or not executable, or a link, or in a directory others may write.
    let env = Env::new(None);
    let dir = env.p("bin");
    mkdir(&dir, 0o755);
    let prog = dir.join("snapper");
    let at = |p: &Path| program_ok(p.to_str().unwrap());
    assert!(!at(&prog));
    std::fs::write(&prog, "").unwrap();
    chmod(&prog, 0o644);
    assert!(!at(&prog));
    chmod(&prog, 0o775);
    assert!(!at(&prog));
    chmod(&prog, 0o755);
    let link = dir.join("link");
    std::os::unix::fs::symlink(&prog, &link).unwrap();
    assert!(!at(&link));
    chmod(&dir, 0o777);
    assert!(!at(&prog));
    chmod(&dir, 0o755);
    if std::fs::metadata(&prog).unwrap().uid() != 0 {
        assert!(!at(&prog));
    }
}

/// The bundle cannot raise it: a proposed file that sets the method is
/// refused by name, even where the setup itself would propose it, and
/// nothing is asked or written.
#[test]
fn a_bundle_that_sets_the_diff_backup_is_refused() {
    for m in ["diff-backup", "none", "snapper"] {
        let proposed = format!("{PL0}[snapshot]\nbackend = \"{m}\"\n");
        let env = Env::new(Some(PL0));
        let before = env.snapshot();
        let sys = Sys::all_yes();
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(PL0), &proposed, None, "en"),
        );
        if m == "snapper" {
            // The default spelled out: no change, so the proposal is
            // still the setup's own.
            assert!(o.result.is_ok(), "{:?}", o.result);
            continue;
        }
        let e = o.result.unwrap_err();
        assert_eq!(
            (e.code, e.detail),
            ("setup_field_not_allowed", Some("snapshot.backend"))
        );
        assert!(!sys.term.borrow().opened);
        assert_eq!(env.snapshot(), before);
    }
}

/// Automatic approval plays no part: with `approval.mode =
/// "auto-low-risk"` in the current file, the proposal is still asked on
/// the terminal, and nothing is written without the answers.
#[test]
fn automatic_approval_does_not_apply_the_offer() {
    let current = format!("[approval]\nmode = \"auto-low-risk\"\n{PL0}");
    let (env, sys, o) = offered_run(&current, &[], false);
    assert_eq!(code(&o), "declined");
    assert!(sys.shown().starts_with(&format!(
        "{}\n\n{DIFF_BACKUP_OFFER_HEADER}",
        review_heading()
    )));
    assert!(!env.p("etc/pezate/polkit-applied").exists());
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        current
    );
    let (env, sys, o) = offered_run(&current, &["y", "y", "y", "y"], false);
    assert!(o.result.is_ok(), "{:?}", o.result);
    assert_eq!(sys.asked(), 4);
    let written = cfg(&std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap());
    assert_eq!(
        written.snapshot.backend,
        pezate_config::SnapshotBackend::DiffBackup
    );
    // The configuration then runs every procedure as manual.
    assert!(written.snapshot.auto_restore_partial(written.approval.mode));
}

// --- the approval key and the group (fd 3) -------------------------------

use crate::approver;

/// Synthetic ed25519 public keys (32 bytes of 0x01 and of 0x02).
const PUB1: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
const PUB2: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC";
/// The text of a private key, as a canary: it must appear nowhere.
const PRIVATE_CANARY: &str = "PRIVATE-KEY-CANARY-b3BlbnNzaC1rZXktdjEAAAAA";

fn frame(pubkey: &str, name: &str) -> Vec<u8> {
    serde_json::json!({
        "schema": approver::LAUNCHER_SCHEMA,
        "signer_pubkey": pubkey,
        "signer_name": name,
        "group_user": name,
    })
    .to_string()
    .into_bytes()
}

const PASSWD_LINES: &str = "root:x:0:0:root:/root:/bin/bash\n\
alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
nolog:x:1001:1001::/home/nolog:/usr/sbin/nologin\n\
sysu:x:999:999::/home/sysu:/bin/bash\n";

/// An environment with a passwd (alice and others, and every service
/// user with a person's uid and shell, so that only the list refuses
/// them) and a group file with pezate-admin; and a system that gives
/// `frame` on fd 3 and SUDO_UID 1000.
fn approver_env(current: Option<&str>) -> Env {
    let env = Env::new(current);
    let mut passwd = PASSWD_LINES.to_string();
    for (i, name) in pezate_approval::SERVICE_USERS.iter().enumerate() {
        passwd.push_str(&format!(
            "{name}:x:{}:{}::/home/{name}:/bin/bash\n",
            2000 + i,
            2000 + i
        ));
    }
    put(&env.p("passwd"), &passwd);
    put(
        &env.p("group"),
        "root:x:0:\npezate-admin:x:990:\nalice:x:1000:\n",
    );
    env
}

fn approver_sys(env: &Env, answers: &[&str], frame: Vec<u8>) -> Sys {
    let mut sys = Sys::new(answers);
    sys.launcher = Ok(Some(frame));
    sys.sudo_uid = Some(OsString::from("1000"));
    sys.group_file = Some(env.p("group"));
    sys
}

fn pub1_fingerprint() -> String {
    pezate_approval::Signer::parse("x", PUB1)
        .unwrap()
        .fingerprint()
}

#[test]
fn the_launcher_frame_is_read_strictly() {
    use approver::{parse_launcher, Offer};
    assert_eq!(parse_launcher(None).unwrap(), None);
    assert_eq!(
        parse_launcher(Some(br#"{"schema":"pezate-setup-launcher/1"}"#)).unwrap(),
        None
    );
    assert_eq!(
        parse_launcher(Some(&frame(PUB1, "alice"))).unwrap(),
        Some(Offer {
            pubkey: PUB1.to_string(),
            name: "alice".to_string()
        })
    );
    let detail = |b: &[u8]| {
        let e = parse_launcher(Some(b)).unwrap_err();
        assert_eq!(e.code, "launcher_invalid");
        e.detail.unwrap()
    };
    let good = String::from_utf8(frame(PUB1, "alice")).unwrap();
    for bad in [
        String::new(),
        "{}".to_string(),
        good.replacen('{', r#"{"start_fetch":true,"#, 1),
        good.replacen('{', r#"{"ai_key":"x","#, 1),
        good.replacen('{', r#"{"signer_name":"bob","#, 1),
        r#"{"schema":"pezate-setup-launcher/2"}"#.to_string(),
        r#"{"schema":"pezate-setup-launcher/1","group_user":"alice"}"#.to_string(),
        format!("{good}{}", " ".repeat(approver::LAUNCHER_MAX)),
    ] {
        let _ = detail(bad.as_bytes());
    }
    // The two names must be the same and pass the name rule: no leading
    // -, no /, no ..
    let two = serde_json::json!({
        "schema": approver::LAUNCHER_SCHEMA,
        "signer_pubkey": PUB1, "signer_name": "alice", "group_user": "bob",
    })
    .to_string();
    assert_eq!(detail(two.as_bytes()), "name");
    for name in [
        "-alice", "--help", "/etc/x", "a/b", "..", "a..b", ".x", "Alice", "",
    ] {
        assert_eq!(detail(&frame(PUB1, name)), "name", "{name:?}");
    }
}

#[test]
fn the_name_rule_is_the_launchers() {
    let mut corpus: Vec<String> = [
        "alice",
        "_x",
        "a.b",
        "a-b",
        "a_b",
        "a1",
        "-a",
        "/a",
        "..",
        "a..b",
        ".a",
        "A",
        "1a",
        "a b",
        "a$",
        "",
        "pezate-exec",
        "root",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    corpus.push("a".repeat(32));
    corpus.push("a".repeat(33));
    for n in &corpus {
        assert_eq!(
            approver::name_ok(n),
            pezate_setup_root::account::name_ok(n),
            "{n:?}"
        );
    }
    assert_eq!(approver::HUMAN_IDS, pezate_setup_root::account::HUMAN_IDS);
    assert_eq!(approver::NAME_MAX, pezate_setup_root::account::NAME_MAX);
    assert_eq!(
        approver::LAUNCHER_SCHEMA,
        pezate_setup_root::approver::LAUNCHER_SCHEMA
    );
    assert_eq!(
        approver::LAUNCHER_MAX,
        pezate_setup_root::approver::LAUNCHER_MAX
    );
    // The launcher's frame is read here as it is written there.
    let f = pezate_setup_root::approver::launcher_frame(Some((PUB1, "alice"))).unwrap();
    assert!(approver::parse_launcher(Some(f.as_bytes()))
        .unwrap()
        .is_some());
    let f = pezate_setup_root::approver::launcher_frame(None).unwrap();
    assert!(approver::parse_launcher(Some(f.as_bytes()))
        .unwrap()
        .is_none());
}

#[test]
fn usermod_and_gpasswd_get_fixed_arguments() {
    assert_eq!(
        approver::usermod_args("alice"),
        ["-a", "-G", "pezate-admin", "--", "alice"]
    );
    assert_eq!(
        approver::gpasswd_args("alice"),
        ["-d", "alice", "--", "pezate-admin"]
    );
    assert_eq!(approver::USERMOD, "/usr/sbin/usermod");
    assert_eq!(approver::GPASSWD, "/usr/bin/gpasswd");
}

#[test]
fn the_key_is_registered_and_the_person_added_after_their_own_y() {
    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    let fp = pub1_fingerprint();
    let shown = sys.shown();
    let marks = marks_of(Some(CURRENT), PROPOSED);
    // The approver, the group, then the executor's restart.
    let total = marks + 3;
    assert!(
        shown.contains(&format!(
            "[{}/{total}] + signers.d/alice.pub alice {fp} [APPROVER]",
            marks + 1
        )),
        "{shown}"
    );
    assert!(shown.contains(&format!(
        "[{}/{total}] + pezate-admin alice [GROUP]",
        marks + 2
    )));
    assert!(shown.contains(approver::APPROVER_NOTE));
    assert!(shown.contains(approver::GROUP_NOTE));
    // The fingerprint's source, on its own line right under the note.
    assert!(shown.contains(&format!(
        "    {}\n    {}\n",
        approver::APPROVER_NOTE,
        approver::APPROVER_FINGERPRINT_NOTE
    )));
    // The passphrase, as the last note of the line: a fixed sentence.
    assert!(shown.contains(&format!(
        "    {}\n    {}\n",
        approver::APPROVER_FINGERPRINT_NOTE,
        approver::APPROVER_PASSPHRASE_NOTE
    )));
    assert_eq!(
        approver::APPROVER_PASSPHRASE_NOTE,
        "The key has a passphrase (ssh-keygen checked it as you; pezate does not read it). \
         You type it at every approval."
    );
    assert_eq!(shown.matches(approver::APPROVER_PASSPHRASE_NOTE).count(), 1);
    // Each its own y, then the whole change.
    assert_eq!(sys.asked(), total + 1);
    // Written: the key only (no comment), root's file, 0644.
    let f = env.p("etc/pezate/signers.d/alice.pub");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), format!("{PUB1}\n"));
    assert_eq!(std::fs::metadata(&f).unwrap().mode() & 0o7777, 0o644);
    assert_eq!(
        std::fs::metadata(env.p("etc/pezate/signers.d"))
            .unwrap()
            .mode()
            & 0o7777,
        0o755
    );
    assert_eq!(*sys.group_calls.borrow(), ["add alice"]);
    // The record names the person and the fingerprint.
    let record = r.record.unwrap();
    for part in [
        " signer=alice ",
        &format!(" fingerprint={fp} "),
        " signer_added=yes signer_file=alice.pub ",
        " group_added=alice ",
        " sudo_uid=1000 ",
    ] {
        assert!(record.contains(part), "{part}: {record}");
    }
    assert!(!record.contains("AAAAC3"), "never the key: {record}");
    // The final screen: the key, then the new login only.
    assert!(o.out.contains(&format!(
        "Approval key registered: alice {fp} in /etc/pezate/signers.d/alice.pub."
    )));
    assert!(o
        .out
        .ends_with(&format!("{}\n", FINAL_SCREEN_GROUP.join("\n"))));
    assert!(o.out.contains("wrote ") && o.out.contains("signers.d/alice.pub\n"));
    assert!(!o.out.contains(approver::BY_HAND_LINE));
}

#[test]
fn the_key_and_the_group_are_never_written_without_their_y() {
    let marks = marks_of(Some(CURRENT), PROPOSED);
    // n at [APPROVER], then n at [GROUP] (after y at [APPROVER]).
    for extra_y in [0, 1] {
        let env = approver_env(Some(CURRENT));
        let before = env.snapshot();
        let mut answers = vec!["y"; marks + extra_y];
        answers.push("n");
        let sys = approver_sys(&env, &answers, frame(PUB1, "alice"));
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        assert_eq!(code(&o), "declined");
        assert_eq!(env.snapshot(), before, "nothing written");
        assert!(sys.group_calls.borrow().is_empty(), "never added");
        assert!(sys.audit.borrow().is_empty());
    }
}

#[test]
fn a_signer_of_the_same_name_is_never_replaced() {
    // Another key under the name: refused before anything is asked.
    let env = approver_env(Some(CURRENT));
    mkdir(&env.p("etc/pezate/signers.d"), 0o755);
    put(
        &env.p("etc/pezate/signers.d/alice.pub"),
        &format!("{PUB2}\n"),
    );
    let before = env.snapshot();
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "signer_exists");
    assert_eq!(sys.asked(), 0);
    assert_eq!(env.snapshot(), before);
    assert!(sys.group_calls.borrow().is_empty());

    // The same key, under this name or another: not written again, no
    // [APPROVER] line; the group is still asked.
    for file in ["alice.pub", "alice-laptop.pub"] {
        let env = approver_env(Some(CURRENT));
        mkdir(&env.p("etc/pezate/signers.d"), 0o755);
        let path = env.p(&format!("etc/pezate/signers.d/{file}"));
        put(&path, &format!("{PUB1} by-hand\n"));
        let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        let r = o.result.unwrap();
        assert!(!sys.shown().contains("[APPROVER]"));
        assert!(sys.shown().contains(&format!(
            "already registered as /etc/pezate/signers.d/{file}"
        )));
        assert!(sys.shown().contains("[GROUP]"));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{PUB1} by-hand\n")
        );
        let names: Vec<_> = std::fs::read_dir(env.p("etc/pezate/signers.d"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
        // The record names the file that already held the key.
        assert!(r
            .record
            .unwrap()
            .contains(&format!(" signer_added=already signer_file={file} ")));
    }

    // A signers.d the executor would refuse is refused here too.
    let env = approver_env(Some(CURRENT));
    mkdir(&env.p("etc/pezate/signers.d"), 0o755);
    std::os::unix::fs::symlink("/etc/hostname", env.p("etc/pezate/signers.d/x.pub")).unwrap();
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "signers_invalid");
}

#[test]
fn only_the_person_of_sudo_uid_is_accepted() {
    let run_for = |name: &str, sudo: Option<&str>| {
        let env = approver_env(Some(CURRENT));
        let before = env.snapshot();
        let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, name));
        sys.sudo_uid = sudo.map(OsString::from);
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        let e = o.result.as_ref().err().cloned();
        assert_eq!(env.snapshot(), before, "{name}");
        assert!(sys.group_calls.borrow().is_empty());
        assert_eq!(sys.asked(), 0);
        e.map(|e| (e.code, e.detail))
    };
    // root and every service user of the package, whatever their line.
    assert_eq!(
        run_for("root", Some("0")),
        Some(("approver_refused", Some("service_user")))
    );
    for (i, name) in pezate_approval::SERVICE_USERS.iter().enumerate() {
        let uid = (2000 + i).to_string();
        assert_eq!(
            run_for(name, Some(&uid)),
            Some(("approver_refused", Some("service_user"))),
            "{name}"
        );
    }
    assert_eq!(
        run_for("alice", Some("1001")),
        Some(("approver_refused", Some("sudo_uid")))
    );
    assert_eq!(
        run_for("alice", None),
        Some(("approver_refused", Some("sudo_uid")))
    );
    assert_eq!(
        run_for("nolog", Some("1001")),
        Some(("approver_refused", Some("no_login")))
    );
    assert_eq!(
        run_for("sysu", Some("999")),
        Some(("approver_refused", Some("system_uid")))
    );
    assert_eq!(
        run_for("mallory", Some("1000")),
        Some(("approver_refused", Some("passwd")))
    );
    assert_eq!(
        run_for("-alice", Some("1000")),
        Some(("launcher_invalid", Some("name")))
    );
    assert_eq!(
        run_for("..", Some("1000")),
        Some(("launcher_invalid", Some("name")))
    );
}

#[test]
fn the_key_must_be_one_allowed_signer_key() {
    for (pubkey, detail) in [
        (
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQC",
            "key_type_not_allowed",
        ),
        ("ssh-ed25519 AAAA", "bad_signer_file"),
        (&format!("{PUB1} comment") as &str, "signer_pubkey"),
        (PRIVATE_CANARY, "signer_pubkey"),
        (
            &format!("ssh-ed25519 {PRIVATE_CANARY}") as &str,
            "bad_signer_file",
        ),
    ] {
        let env = approver_env(Some(CURRENT));
        let sys = approver_sys(&env, &["y"; 32], frame(pubkey, "alice"));
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
        );
        let e = o.result.as_ref().unwrap_err();
        assert_eq!(
            (e.code, e.detail),
            ("launcher_invalid", Some(detail)),
            "{pubkey}"
        );
        // The canary is nowhere: not in the error, the screen, the output
        // or the record.
        for text in [
            format!("{e} {e:?}"),
            o.out.clone(),
            sys.shown(),
            sys.audit.borrow().join("\n"),
        ] {
            assert!(!text.contains(PRIVATE_CANARY), "{text}");
        }
    }
    // A fd 3 that is not a pipe.
    let env = approver_env(Some(CURRENT));
    let mut sys = approver_sys(&env, &["y"; 32], Vec::new());
    sys.launcher = Err(());
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "launcher_invalid");
}

#[test]
fn a_member_already_is_not_added_and_a_missing_group_refuses() {
    let env = approver_env(Some(CURRENT));
    put(&env.p("group"), "root:x:0:\npezate-admin:x:990:bob,alice\n");
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    assert!(!sys.shown().contains("[GROUP]"));
    assert!(sys
        .shown()
        .contains("Group: alice is already in pezate-admin"));
    assert!(sys.group_calls.borrow().is_empty());
    assert!(r.record.unwrap().contains(" group_added=already "));

    let env = approver_env(Some(CURRENT));
    put(&env.p("group"), "root:x:0:\n");
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "admin_group_missing");
    assert_eq!(sys.asked(), 0);
}

#[test]
fn a_failed_write_takes_the_key_and_the_group_back() {
    // The rules fail after the person was added: everything goes back.
    let env = approver_env(Some(CURRENT));
    let before = env.snapshot();
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.fail_before_rename = Some("50-pezate.rules");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_err());
    assert_eq!(*sys.group_calls.borrow(), ["add alice", "remove alice"]);
    assert!(!env.p("etc/pezate/signers.d").exists(), "made and removed");
    let after: Vec<_> = env
        .snapshot()
        .into_iter()
        .filter(|(p, _)| !p.ends_with("pezate.toml.before-setup"))
        .collect();
    assert_eq!(after, before);
    assert!(o.out.contains(RESTORED_COPY_KEPT_LINE), "{}", o.out);
    let audit = sys.audit.borrow();
    assert!(
        audit[0].starts_with("setup_failed step=rules "),
        "{audit:?}"
    );

    // usermod fails: the key file is removed again, nothing is left.
    let env = approver_env(Some(CURRENT));
    let before = env.snapshot();
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.usermod_ok = false;
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "group_add_failed");
    let after: Vec<_> = env
        .snapshot()
        .into_iter()
        .filter(|(p, _)| !p.ends_with("pezate.toml.before-setup"))
        .collect();
    assert_eq!(after, before);
    assert!(sys.audit.borrow()[0].starts_with("setup_failed step=group "));
}

#[test]
fn no_person_on_fd_3_means_no_key_step_and_the_by_hand_line() {
    for launcher in [
        None,
        Some(br#"{"schema":"pezate-setup-launcher/1"}"#.to_vec()),
    ] {
        let env = approver_env(None);
        let mut sys = Sys::all_yes();
        sys.launcher = Ok(launcher);
        let o = run_with(
            &env,
            &sys,
            &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
        );
        let r = o.result.unwrap();
        assert!(sys.shown().contains(approver::BY_HAND_LINE));
        assert!(!sys.shown().contains("[APPROVER]") && !sys.shown().contains("[GROUP]"));
        assert!(o.out.contains(approver::BY_HAND_LINE));
        assert!(!env.p("etc/pezate/signers.d").exists());
        assert!(r
            .record
            .unwrap()
            .contains(" signer=- fingerprint=- signer_added=none signer_file=- group_added=none "));
    }
}

#[test]
fn a_person_whose_primary_group_is_root_is_refused() {
    let env = approver_env(Some(CURRENT));
    let mut passwd = std::fs::read_to_string(env.p("passwd")).unwrap();
    passwd.push_str("rootgrp:x:1002:0::/home/rootgrp:/bin/bash\n");
    put(&env.p("passwd"), &passwd);
    let before = env.snapshot();
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "rootgrp"));
    sys.sudo_uid = Some(OsString::from("1002"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    let e = o.result.as_ref().unwrap_err();
    assert_eq!((e.code, e.detail), ("approver_refused", Some("root_group")));
    assert_eq!(env.snapshot(), before);
    assert!(sys.group_calls.borrow().is_empty());
}

#[test]
fn a_failure_never_takes_out_a_member_this_run_did_not_add() {
    // alice is in pezate-admin already; the rules fail after the key was
    // written: the key goes, gpasswd is never run.
    let env = approver_env(Some(CURRENT));
    put(&env.p("group"), "root:x:0:\npezate-admin:x:990:alice\n");
    let before = env.snapshot();
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.fail_before_rename = Some("50-pezate.rules");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_err());
    assert!(
        sys.group_calls.borrow().is_empty(),
        "no usermod, no gpasswd"
    );
    let after: Vec<_> = env
        .snapshot()
        .into_iter()
        .filter(|(p, _)| !p.ends_with("pezate.toml.before-setup"))
        .collect();
    assert_eq!(after, before);
}

#[test]
fn a_signers_d_that_was_there_keeps_its_other_files_when_put_back() {
    let env = approver_env(Some(CURRENT));
    mkdir(&env.p("etc/pezate/signers.d"), 0o755);
    put(&env.p("etc/pezate/signers.d/bob.pub"), &format!("{PUB2}\n"));
    let before = env.snapshot();
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.fail_before_rename = Some("50-pezate.rules");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_err());
    assert_eq!(*sys.group_calls.borrow(), ["add alice", "remove alice"]);
    // alice.pub is gone, bob.pub and the directory stay as they were.
    assert!(!env.p("etc/pezate/signers.d/alice.pub").exists());
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/signers.d/bob.pub")).unwrap(),
        format!("{PUB2}\n")
    );
    let after: Vec<_> = env
        .snapshot()
        .into_iter()
        .filter(|(p, _)| !p.ends_with("pezate.toml.before-setup"))
        .collect();
    assert_eq!(after, before);
}

#[test]
fn a_signer_file_that_appears_while_the_key_is_written_is_kept() {
    // Between the last check and the link, another process puts
    // signers.d/alice.pub there: it is not replaced, nothing else stays.
    let env = approver_env(Some(CURRENT));
    mkdir(&env.p("etc/pezate/signers.d"), 0o755);
    let target = env.p("etc/pezate/signers.d/alice.pub");
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.put_before_rename = Some(("alice.pub", target.clone(), format!("{PUB2}\n")));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "signer_exists");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        format!("{PUB2}\n")
    );
    let names: Vec<_> = std::fs::read_dir(env.p("etc/pezate/signers.d"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["alice.pub"], "no temporary file");
    assert!(sys.group_calls.borrow().is_empty());
    assert_eq!(
        std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
        CURRENT
    );
}

#[test]
fn a_made_signers_d_is_taken_back_after_any_later_failure_only_when_still_that_one() {
    // Made by this run, the config write fails after the key was
    // placed: signers.d is removed again (still that one, empty once the
    // key is taken back).
    let env = approver_env(Some(CURRENT));
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.fail_before_rename = Some("pezate.toml");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert!(sys.audit.borrow()[0].starts_with("setup_failed step=config "));
    assert!(!env.p("etc/pezate/signers.d").exists(), "made and removed");

    // Another empty directory put in its place before the rules fail:
    // not this run's, so it is left (and nothing is reported as left).
    let env = approver_env(Some(CURRENT));
    let d = env.p("etc/pezate/signers.d");
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.fail_before_rename = Some("50-pezate.rules");
    sys.swap_dir_before_rename = Some(("50-pezate.rules", d.clone()));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert!(sys.audit.borrow()[0].starts_with("setup_failed step=rules "));
    assert!(d.is_dir(), "the directory put in its place stays");
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
    // The one this run made was moved away: not followed, not touched.
    assert!(env.p("etc/pezate/signers.d.moved/alice.pub").exists());
    assert!(o.out.contains(RESTORED_COPY_KEPT_LINE), "{}", o.out);
}

#[test]
fn a_crash_before_the_key_is_named_leaves_nothing_in_signers_d() {
    // signers.d made by this run: taken away again although the key never
    // got its name.
    let env = approver_env(Some(CURRENT));
    let before = env.snapshot();
    let mut sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.fail_before_rename = Some("alice.pub");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert!(!env.p("etc/pezate/signers.d").exists());
    // Nor a temporary file anywhere else.
    assert_eq!(env.snapshot(), before);
    assert!(sys.audit.borrow()[0].starts_with("setup_failed step=signer "));
}

#[test]
fn a_new_file_never_replaces_and_leaves_no_temporary_name() {
    use crate::fsio::{write_new_moved, write_new_unnamed, Unnamed};
    let env = Env::new(None);
    let (uid, gid) = ids();
    let d = env.p("etc/pezate/signers.d");
    mkdir(&d, 0o755);
    let dir = fsio::open_dir(d.to_str().unwrap(), uid).unwrap();
    let spare = fsio::open_dir(&env.paths.config_dir, uid).unwrap();
    let listing = |p: &Path| {
        let mut v: Vec<String> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let mut named = false;
    // The unnamed way, where the file system has O_TMPFILE (tmpfs, ext4,
    // xfs, btrfs).
    match write_new_unnamed(
        &dir,
        "a.pub",
        b"one\n",
        uid,
        gid,
        0o644,
        &mut || Ok(()),
        &mut named,
    ) {
        Ok(()) => {
            assert!(named);
            assert_eq!(std::fs::read_to_string(d.join("a.pub")).unwrap(), "one\n");
            assert_eq!(
                std::fs::metadata(d.join("a.pub")).unwrap().mode() & 0o777,
                0o644
            );
            match write_new_unnamed(
                &dir,
                "a.pub",
                b"two\n",
                uid,
                gid,
                0o644,
                &mut || Ok(()),
                &mut named,
            ) {
                Err(Unnamed::Failed(e)) => assert_eq!(e.code, "target_exists"),
                other => panic!("{other:?}"),
            }
            assert!(!named);
            assert_eq!(std::fs::read_to_string(d.join("a.pub")).unwrap(), "one\n");
        }
        Err(Unnamed::NotSupported) => eprintln!("no O_TMPFILE here"),
        Err(Unnamed::Failed(e)) => panic!("{e:?}"),
    }
    // The moved way: the temporary file is in the other directory only.
    write_new_moved(
        &dir,
        &spare,
        "b.pub",
        b"three\n",
        uid,
        gid,
        0o644,
        &mut || {
            assert!(listing(&d).iter().all(|n| !n.starts_with('.')));
            assert!(listing(&env.p("etc/pezate"))
                .iter()
                .any(|n| n.starts_with(".b.pub.tmp-")));
            Ok(())
        },
        &mut named,
    )
    .unwrap();
    assert!(named);
    assert_eq!(std::fs::read_to_string(d.join("b.pub")).unwrap(), "three\n");
    let e = write_new_moved(
        &dir,
        &spare,
        "b.pub",
        b"four\n",
        uid,
        gid,
        0o644,
        &mut || Ok(()),
        &mut named,
    )
    .unwrap_err();
    assert_eq!(e.code, "target_exists");
    assert!(!named);
    assert_eq!(std::fs::read_to_string(d.join("b.pub")).unwrap(), "three\n");
    // A failure before the name: nothing left in either directory.
    let e = write_new_moved(
        &dir,
        &spare,
        "c.pub",
        b"five\n",
        uid,
        gid,
        0o644,
        &mut || Err(Error::new("crash")),
        &mut named,
    )
    .unwrap_err();
    assert_eq!(e.code, "crash");
    assert!(!d.join("c.pub").exists());
    assert!(listing(&env.p("etc/pezate"))
        .iter()
        .all(|n| !n.starts_with('.')));
    assert!(listing(&d).iter().all(|n| !n.starts_with('.')));
}

#[test]
fn signers_d_never_holds_more_than_the_executor_reads() {
    // The executor's own limit (its source, read here as text: the crate
    // is not linked).
    let exec_host = include_str!("../../pezate-exec-host/src/config_file.rs");
    assert!(
        exec_host.contains(&format!(
            "pub const MAX_TRUST_ENTRIES: usize = {};",
            approver::MAX_SIGNERS
        )),
        "MAX_SIGNERS must be the executor's MAX_TRUST_ENTRIES"
    );
    let fill = |n: usize| {
        let env = approver_env(Some(CURRENT));
        mkdir(&env.p("etc/pezate/signers.d"), 0o755);
        for i in 0..n {
            put(
                &env.p(&format!("etc/pezate/signers.d/k{i}.pub")),
                &format!("{PUB2}\n"),
            );
        }
        env
    };
    // 255 files and the new one: the executor's limit, accepted.
    let env = fill(approver::MAX_SIGNERS - 1);
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok(), "{}", o.out);
    // 256 files: one more would be refused by the executor.
    let env = fill(approver::MAX_SIGNERS);
    let before = env.snapshot();
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    let e = o.result.as_ref().unwrap_err();
    assert_eq!((e.code, e.detail), ("signers_invalid", Some("too_many")));
    assert_eq!(env.snapshot(), before);
    assert_eq!(sys.asked(), 0);
}

#[test]
fn the_approver_note_does_not_say_pezate_never_reads_the_key() {
    assert!(!approver::APPROVER_NOTE.contains("never read"));
    assert!(approver::APPROVER_NOTE.contains("pezate does not read it"));
    let n = approver::APPROVER_FINGERPRINT_NOTE;
    assert!(n.is_ascii() && !n.contains("never") && n.contains("ssh-keygen -y"));
}

#[test]
fn a_signers_dir_this_run_made_is_removed_only_when_it_is_still_that_one() {
    use std::os::fd::OwnedFd;
    let base = std::env::temp_dir().join(format!("pezate-made-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir(&base).unwrap();
    let parent: OwnedFd = std::fs::File::open(&base).unwrap().into();
    let d = base.join("signers.d");
    // Made by this run and still that one, empty: removed.
    std::fs::create_dir(&d).unwrap();
    let id = dir_id(&parent, "signers.d");
    assert!(id.is_some());
    remove_made_dir(&parent, "signers.d", id).unwrap();
    assert!(!d.exists());
    // Not empty: left.
    std::fs::create_dir(&d).unwrap();
    let id = dir_id(&parent, "signers.d");
    std::fs::write(d.join("k.pub"), "x").unwrap();
    assert!(remove_made_dir(&parent, "signers.d", id).is_err());
    assert!(d.join("k.pub").exists());
    std::fs::remove_dir_all(&d).unwrap();
    // Another directory put in its place: left, even when empty.
    std::fs::create_dir(&d).unwrap();
    let id = dir_id(&parent, "signers.d");
    let other = base.join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::rename(&other, &d).unwrap();
    assert_ne!(dir_id(&parent, "signers.d"), id);
    remove_made_dir(&parent, "signers.d", id).unwrap();
    assert!(d.exists());
    // Not made by this run (no id): left.
    remove_made_dir(&parent, "signers.d", None).unwrap();
    assert!(d.exists());
    // A link is not a directory of its own.
    std::fs::remove_dir(&d).unwrap();
    std::os::unix::fs::symlink(&base, &d).unwrap();
    assert_eq!(dir_id(&parent, "signers.d"), None);
    std::fs::remove_dir_all(&base).unwrap();
}

// --- the file written is rendered from the checked values ---------------

/// `PROPOSED` with comments, blank lines, spacing and an order of its
/// own: the same values.
const PROPOSED_WITH_TEXT: &str = "# A note at the top of the proposal.\n\
\n\
[ai]   # a note after a header\n\
language = \"en\"\n\
model = \"m1\"     # a note after a value\n\
endpoint = \"https://ai.example.invalid/v1\"\n\
\n\
# A note between tables.\n\
[rollback]\n\
mode = \"manual\"\n\
[allow]\n\
packages_all_security = false\n\
units = [\n\
  \"nginx.service\", # a note inside a list\n\
  \"postfix.service\",\n\
]\n\
# A note at the end.\n";

#[test]
fn a_proposal_with_other_text_writes_only_the_rendered_values() {
    assert_eq!(cfg(PROPOSED_WITH_TEXT), cfg(PROPOSED));
    let env = Env::new(Some(CURRENT));
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED_WITH_TEXT, Some(KEY), "en"),
    );
    let r = o.result.unwrap();
    let written = std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap();
    // Only the values, in the setup's layout: the same bytes as for the
    // proposal without the other text.
    assert_eq!(written, rendered(PROPOSED));
    assert_eq!(
        written,
        pezate_setup_proposal::write_toml(&cfg(PROPOSED)).unwrap()
    );
    assert!(!written.contains("note"), "{written}");
    let comments: Vec<&str> = written.lines().filter(|l| l.contains('#')).collect();
    assert_eq!(comments, [pezate_setup_proposal::SETUP_HEADER]);
    assert_eq!(cfg(&written), cfg(PROPOSED));
    // The record hashes the file written, not the bundle's text.
    let record = r.record.unwrap();
    assert!(
        record.contains(&format!("config={} ", base_of(&written))),
        "{record}"
    );
    assert!(!record.contains(&base_of(PROPOSED_WITH_TEXT)), "{record}");
    // Nothing of the other text was shown either.
    assert!(!sys.shown().contains("note"));
}

/// A key the configuration does not know is not dropped silently: the
/// parse refuses it, and nothing is asked or written.
#[test]
fn a_proposal_with_an_unknown_key_is_refused() {
    let proposed = format!("{PROPOSED}[allow.extra]\nsomething = \"x\"\n");
    let env = Env::new(Some(CURRENT));
    let before = env.snapshot();
    let sys = Sys::all_yes();
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), &proposed, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "setup_config_invalid");
    assert!(!sys.term.borrow().opened);
    assert_eq!(env.snapshot(), before);
}

/// A normal run: the front sends the file its own writer made, and the
/// file written is that file, byte for byte (also with no file before).
#[test]
fn a_normal_setup_writes_the_fronts_file_unchanged() {
    for current in [Some(CURRENT), None] {
        let front = pezate_setup_proposal::write_toml(&cfg(PROPOSED)).unwrap();
        let base = current.map_or(BASE_NONE.to_string(), base_of);
        let env = Env::new(current);
        let sys = Sys::all_yes();
        let o = run_with(&env, &sys, &bundle_json(&base, &front, Some(KEY), "en"));
        let r = o.result.unwrap();
        let written = std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap();
        assert_eq!(written, front, "{current:?}");
        assert!(written.starts_with(&format!(
            "{}\n\n[approval]\n",
            pezate_setup_proposal::SETUP_HEADER
        )));
        for part in [
            "\n[allow]\n",
            "units = [\n    \"nginx.service\",\n    \"postfix.service\",\n]\n",
            "packages_all_security = false\n",
            "\n[rollback]\nmode = \"manual\"\n",
            "endpoint = \"https://ai.example.invalid/v1\"\nmodel = \"m1\"\n",
            "language = \"en\"\n",
        ] {
            assert!(written.contains(part), "{part}\n{written}");
        }
        let m = std::fs::metadata(env.p("etc/pezate/pezate.toml")).unwrap();
        assert_eq!(m.mode() & 0o777, 0o644);
        assert!(r
            .record
            .unwrap()
            .contains(&format!("config={} ", base_of(&front))));
    }
}

/// The values in the file written are the values the diff showed: the
/// diff from the current file to the file written is the diff on the
/// terminal, line for line.
#[test]
fn the_values_written_are_the_values_shown() {
    for proposed in [PROPOSED, PROPOSED_WITH_TEXT] {
        let env = Env::new(Some(CURRENT));
        let sys = Sys::all_yes();
        let o = run_with(
            &env,
            &sys,
            &bundle_json(&base_of(CURRENT), proposed, Some(KEY), "en"),
        );
        o.result.unwrap();
        let written = cfg(&std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap());
        assert_eq!(written, cfg(proposed));
        let d = pezate_config_diff::diff(Some(&cfg(CURRENT)), &written).unwrap();
        assert!(!d.is_empty());
        assert!(sys.shown().contains(&d.to_text()), "{}", sys.shown());
    }
}

/// The setup's own proposal of the diff backup is written in the same
/// layout: the rendered values with only the method changed.
#[test]
fn the_offered_diff_backup_is_written_from_the_values() {
    let (env, _, o) = offered_run(PL0, &["y", "y", "y", "y"], false);
    o.result.unwrap();
    let written = std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap();
    let mut expected = cfg(PL0);
    expected.snapshot.backend = pezate_config::SnapshotBackend::DiffBackup;
    assert_eq!(written, render_config(&expected).unwrap());
    assert_eq!(
        written,
        rendered(PL0).replace("backend = \"snapper\"", "backend = \"diff-backup\"")
    );
}

/// The rendering reads back as exactly the values it was made from, for
/// the built-in defaults and the proposals of these tests.
#[test]
fn the_rendering_reads_back_as_the_same_values() {
    for text in ["", CURRENT, PROPOSED, PROPOSED_WITH_TEXT, PL0] {
        let c = cfg(text);
        let r = render_config(&c).unwrap();
        assert_eq!(cfg(&r), c, "{text}");
        assert!(r.bytes().all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)));
        // Rendering what was rendered gives the same bytes.
        assert_eq!(render_config(&cfg(&r)).unwrap(), r);
    }
}

#[path = "tests_auto_policy.rs"]
mod auto_policy_tests;

#[path = "tests_setup_snapper.rs"]
mod setup_snapper_tests;

#[path = "tests_setup_restart.rs"]
mod setup_restart_tests;

#[path = "tests_setup_texts.rs"]
mod setup_texts_tests;

#[path = "tests_setup_review.rs"]
mod setup_review_tests;

// --- the line that nothing of the setup was saved -------------------------

#[test]
fn the_nothing_saved_lines_are_the_launchers() {
    assert_eq!(
        NOTHING_SAVED_LINE,
        pezate_setup_root::last_lines::NOTHING_SAVED_LINE
    );
    assert_eq!(HAND_LINE, pezate_setup_root::last_lines::HAND_LINE);
    assert_eq!(KEY_KEPT_LINE, pezate_setup_root::last_lines::KEY_KEPT_LINE);
    assert_eq!(
        NOTHING_SAVED_LINE,
        "pezate did not change anything in /etc/pezate during this setup, so there is nothing \
         to remove or undo. Run pezate again to start over."
    );
    assert_eq!(
        HAND_LINE,
        "To configure pezate by hand instead, see pezate help."
    );
    assert_eq!(
        KEY_KEPT_LINE,
        "Your approval key stays in ~/.config/pezate; the next run checks it and asks \
         for its passphrase."
    );
}

#[test]
fn nothing_saved_only_before_the_first_write() {
    let lines = |o: &Outcome| nothing_saved_lines(&o.result, o.progress);
    // The decline on the root screen (exit 14): nothing was written.
    let env = Env::new(Some(CURRENT));
    let before = env.snapshot();
    let o = run_with(
        &env,
        &Sys::new(&["n"]),
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "declined");
    assert_eq!(o.result.as_ref().unwrap_err().exit_code(), 14);
    assert!(!o.progress.began);
    assert_eq!(lines(&o), [NOTHING_SAVED_LINE, HAND_LINE]);
    assert_eq!(env.snapshot(), before);
    // A refusal before anything is asked or written.
    let env = Env::new(Some(CURRENT));
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(BASE_NONE, PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "config_changed_since_setup");
    assert_eq!(lines(&o), [NOTHING_SAVED_LINE, HAND_LINE]);
    // A failure after the writing began: not these lines.
    let env = Env::new(Some(CURRENT));
    let mut sys = Sys::all_yes();
    sys.fail_before_rename = Some("polkit-applied");
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "crash");
    assert!(o.progress.began && lines(&o).is_empty());
    // A success: not these lines.
    let env = Env::new(Some(CURRENT));
    let o = run_with(
        &env,
        &Sys::all_yes(),
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert!(o.result.is_ok(), "{:?}", o.result);
    assert!(o.progress.began && lines(&o).is_empty());
    // An earlier setup was saved: not these lines either.
    let already: Result<SetupReport, Error> = Err(Error::new("setup_already_done"));
    assert!(nothing_saved_lines(&already, Progress::default()).is_empty());
}

#[test]
fn a_decline_with_an_approver_says_the_key_stays() {
    // The launcher hands off with an approver only after its key step:
    // the key is in the person's home.
    let env = approver_env(Some(CURRENT));
    let before = env.snapshot();
    let sys = approver_sys(&env, &["n"], frame(PUB1, "alice"));
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "declined");
    assert!(o.progress.approver && !o.progress.began);
    assert_eq!(
        nothing_saved_lines(&o.result, o.progress),
        [NOTHING_SAVED_LINE, HAND_LINE, KEY_KEPT_LINE]
    );
    assert_eq!(env.snapshot(), before);
}
