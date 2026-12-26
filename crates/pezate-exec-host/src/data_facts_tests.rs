// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

use super::*;

pub(crate) fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// A temporary directory, removed with its contents on drop.
pub(crate) struct TmpDir(pub(crate) PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!("pezate-datafacts-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

pub(crate) fn write(p: &Path, s: &str) {
    std::fs::write(p, s).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// A file system of entries by path. Root's uid is 0 in it.
#[derive(Default)]
pub(crate) struct FakeTree {
    nodes: BTreeMap<String, Node>,
    denied: Vec<String>,
    pub(crate) steps: Vec<String>,
}

impl FakeTree {
    /// `/`, and the usual directories above the data locations, all
    /// root's.
    pub(crate) fn usual() -> FakeTree {
        let mut t = FakeTree::default();
        for d in [
            "/",
            "/var",
            "/var/lib",
            "/var/cache",
            "/var/spool",
            "/var/opt",
            "/var/www",
            "/srv",
            "/home",
            "/root",
        ] {
            t.dir(d, 0, 0o755);
        }
        // As on a real host: root's, writable by the group `mail`.
        t.dir("/var/mail", 0, 0o2775);
        t
    }
    pub(crate) fn put(&mut self, path: &str, kind: Kind, uid: u32, mode: u32) -> &mut FakeTree {
        self.nodes
            .insert(path.to_string(), Node { kind, uid, mode });
        self
    }
    pub(crate) fn dir(&mut self, path: &str, uid: u32, mode: u32) -> &mut FakeTree {
        self.put(path, Kind::Dir, uid, mode)
    }
    pub(crate) fn file(&mut self, path: &str, uid: u32, mode: u32) -> &mut FakeTree {
        self.put(path, Kind::File, uid, mode)
    }
    /// Entering `path` is refused (`EACCES`).
    pub(crate) fn deny(&mut self, path: &str) -> &mut FakeTree {
        self.denied.push(path.to_string());
        self
    }
}

impl Tree for FakeTree {
    type At = String;
    fn root(&mut self) -> Result<(String, Node), StepError> {
        self.nodes
            .get("/")
            .map(|n| ("/".to_string(), *n))
            .ok_or(StepError::Absent)
    }
    fn step(&mut self, at: &String, name: &OsStr) -> Result<(String, Node), StepError> {
        let name = name.to_string_lossy();
        let path = if at == "/" {
            format!("/{name}")
        } else {
            format!("{at}/{name}")
        };
        self.steps.push(path.clone());
        if self.denied.iter().any(|d| d == at) {
            return Err(StepError::Failed);
        }
        match self.nodes.get(&path) {
            Some(n) => Ok((path, *n)),
            None => Err(StepError::Absent),
        }
    }
}

/// One unit as the fake systemd has it.
#[derive(Clone)]
pub(crate) struct FakeUnit {
    /// Whether `GetUnit` knows it (else `LoadUnit` is needed).
    pub(crate) in_memory: bool,
    pub(crate) load_state: &'static str,
    pub(crate) reload: bool,
    pub(crate) user: &'static str,
    pub(crate) dynamic: bool,
    pub(crate) state_dirs: Vec<String>,
    pub(crate) rw: Vec<String>,
}

impl Default for FakeUnit {
    fn default() -> FakeUnit {
        FakeUnit {
            in_memory: true,
            load_state: "loaded",
            reload: false,
            user: "",
            dynamic: false,
            state_dirs: Vec::new(),
            rw: Vec::new(),
        }
    }
}

pub(crate) fn root_unit() -> FakeUnit {
    FakeUnit::default()
}

pub(crate) fn user_unit(user: &'static str) -> FakeUnit {
    FakeUnit {
        user,
        ..FakeUnit::default()
    }
}

impl FakeUnit {
    pub(crate) fn state_dir(mut self, v: &str) -> FakeUnit {
        self.state_dirs.push(v.to_string());
        self
    }
    pub(crate) fn rw(mut self, v: &str) -> FakeUnit {
        self.rw.push(v.to_string());
        self
    }
    pub(crate) fn load(mut self, state: &'static str) -> FakeUnit {
        self.load_state = state;
        self
    }
    pub(crate) fn on_disk(mut self) -> FakeUnit {
        self.in_memory = false;
        self
    }
}

/// A systemd of scripted units. Every call is recorded by its method.
pub(crate) struct FakeBus {
    pub(crate) uid: Result<u32, BusError>,
    pub(crate) units: BTreeMap<String, FakeUnit>,
    /// A method that fails.
    pub(crate) fail: Option<&'static str>,
    pub(crate) calls: Vec<&'static str>,
    pub(crate) loaded: Vec<String>,
    /// The object path given, instead of a proper one.
    pub(crate) odd_path: Option<&'static str>,
}

impl Default for FakeBus {
    fn default() -> FakeBus {
        FakeBus {
            uid: Ok(0),
            units: BTreeMap::new(),
            fail: None,
            calls: Vec::new(),
            loaded: Vec::new(),
            odd_path: None,
        }
    }
}

const UNIT_PATH: &str = "/org/freedesktop/systemd1/unit/";

fn path_of(name: &str) -> String {
    let mut p = UNIT_PATH.to_string();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() {
            p.push(b as char);
        } else {
            p.push_str(&format!("_{b:02x}"));
        }
    }
    p
}

impl FakeBus {
    pub(crate) fn unit(&mut self, name: &str, u: FakeUnit) -> &mut FakeBus {
        self.units.insert(name.to_string(), u);
        self
    }
    fn called(&mut self, method: &'static str) -> Result<(), BusError> {
        self.calls.push(method);
        if self.fail == Some(method) {
            Err(BusError)
        } else {
            Ok(())
        }
    }
    /// The unit behind an object path; one with no unit file is
    /// `not-found`, as `LoadUnit` answers for any name.
    fn at(&self, path: &str) -> FakeUnit {
        self.units
            .iter()
            .find(|(n, _)| path_of(n) == path)
            .map(|(_, u)| u.clone())
            .unwrap_or_else(|| FakeUnit::default().load("not-found"))
    }
}

impl UnitBus for FakeBus {
    fn manager_uid(&mut self, _: Duration) -> Result<u32, BusError> {
        self.called("manager_uid")?;
        self.uid
    }
    fn get_unit(&mut self, name: &str, _: Duration) -> Result<Option<String>, BusError> {
        self.called("get_unit")?;
        Ok(self
            .units
            .get(name)
            .filter(|u| u.in_memory)
            .map(|_| self.odd_path.map_or(path_of(name), str::to_string)))
    }
    fn load_unit(&mut self, name: &str, _: Duration) -> Result<String, BusError> {
        self.called("load_unit")?;
        self.loaded.push(name.to_string());
        Ok(path_of(name))
    }
    fn list_units(
        &mut self,
        pattern: &str,
        _: Duration,
    ) -> Result<Vec<(String, String)>, BusError> {
        self.called("list_units")?;
        let (head, tail) = pattern.split_once('*').unwrap();
        Ok(self
            .units
            .iter()
            .filter(|(n, u)| u.in_memory && n.starts_with(head) && n.ends_with(tail))
            .map(|(n, _)| (n.clone(), path_of(n)))
            .collect())
    }
    fn load_state(&mut self, unit: &str, _: Duration) -> Result<String, BusError> {
        self.called("load_state")?;
        Ok(self.at(unit).load_state.to_string())
    }
    fn need_daemon_reload(&mut self, unit: &str, _: Duration) -> Result<bool, BusError> {
        self.called("need_daemon_reload")?;
        Ok(self.at(unit).reload)
    }
    fn user(&mut self, unit: &str, _: Duration) -> Result<String, BusError> {
        self.called("user")?;
        Ok(self.at(unit).user.to_string())
    }
    fn dynamic_user(&mut self, unit: &str, _: Duration) -> Result<bool, BusError> {
        self.called("dynamic_user")?;
        Ok(self.at(unit).dynamic)
    }
    fn state_directory(&mut self, unit: &str, _: Duration) -> Result<Vec<String>, BusError> {
        self.called("state_directory")?;
        Ok(self.at(unit).state_dirs)
    }
    fn read_write_paths(&mut self, unit: &str, _: Duration) -> Result<Vec<String>, BusError> {
        self.called("read_write_paths")?;
        Ok(self.at(unit).rw)
    }
}

pub(crate) const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
    systemd-timesync:x:996:996:systemd Time Synchronization:/:/usr/sbin/nologin\n\
    polkitd:x:990:990:User for polkitd:/:/usr/sbin/nologin\n\
    fwupd-refresh:x:989:989:Firmware update daemon:/var/lib/fwupd:/usr/sbin/nologin\n\
    uuidd:x:106:112::/run/uuidd:/usr/sbin/nologin\n\
    man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n\
    twice:x:1:1::/var/lib/twice:/bin/sh\n\
    twice:x:2:2::/var/lib/twice:/bin/sh\n\
    short:x:3:3::/var/lib/short\n";

/// A host made of a dpkg info directory of this user's, a fake file
/// system and a fake systemd.
pub(crate) struct Fx {
    pub(crate) dir: TmpDir,
    pub(crate) tree: FakeTree,
    pub(crate) bus: FakeBus,
    pub(crate) limits: Limits,
    /// What the clock says at each asking (the last one stays).
    pub(crate) times: Vec<Duration>,
}

impl Fx {
    pub(crate) fn new(tag: &str) -> Fx {
        let dir = tmp(tag);
        write(&dir.0.join("passwd"), PASSWD);
        Fx {
            dir,
            tree: FakeTree::usual(),
            bus: FakeBus::default(),
            limits: Limits::default(),
            times: vec![Duration::ZERO],
        }
    }
    /// The file list of a package: `/.` and the lines given.
    pub(crate) fn list(&mut self, name: &str, lines: &[&str]) -> &mut Fx {
        let mut s = String::from("/.\n");
        for l in lines {
            s.push_str(l);
            s.push('\n');
        }
        write(&self.dir.0.join(format!("{name}.list")), &s);
        self
    }
    pub(crate) fn session(&self) -> Session {
        let mut times = self.times.clone().into_iter();
        let mut last = Duration::ZERO;
        Session::with(
            self.limits,
            Box::new(move || {
                if let Some(t) = times.next() {
                    last = t;
                }
                last
            }),
        )
    }
    pub(crate) fn read_in(
        &mut self,
        session: &mut Session,
        name: &str,
        source: Option<&str>,
    ) -> PackageFacts {
        let passwd = self.dir.0.join("passwd");
        let mut src = Sources {
            dpkg_info: &self.dir.0,
            dpkg_owner: me(),
            tree: &mut self.tree,
            tree_owner: 0,
            bus: &mut self.bus,
            passwd: &passwd,
        };
        let pkg = Package {
            name,
            arch: "amd64",
            source,
            installed: true,
        };
        read_package(&mut src, session, &pkg)
    }
    /// The facts of an installed package whose source has its own name.
    pub(crate) fn read(&mut self, name: &str) -> PackageFacts {
        let mut s = self.session();
        self.read_in(&mut s, name, Some(name))
    }
}

const SVC: &str = "/usr/lib/systemd/system/";

/// The facts of a package read to its end with nothing found.
fn none() -> PackageFacts {
    PackageFacts {
        complete: true,
        ..PackageFacts::default()
    }
}

#[test]
fn a_library_and_a_tool_have_no_facts() {
    let mut x = Fx::new("plain");
    x.list(
        "openssl",
        &["/usr/bin/openssl", "/etc/ssl/openssl.cnf", "/var/lib"],
    );
    assert_eq!(x.read("openssl"), none());
    // No unit: systemd is not asked at all.
    assert!(x.bus.calls.is_empty());
    // The four search-name places and the one under /var/cache were
    // looked at, and nothing else.
    assert_eq!(
        x.tree
            .steps
            .iter()
            .filter(|s| s.ends_with("/openssl"))
            .count(),
        5
    );
}

#[test]
fn a_root_service_without_state() {
    let mut x = Fx::new("ssh");
    x.list(
        "openssh-server",
        &["/usr/sbin/sshd", "/usr/lib/systemd/system/ssh.service"],
    );
    x.bus.unit("ssh.service", root_unit());
    let f = x.read("openssh-server");
    assert_eq!(f, PackageFacts { units: 1, ..none() });
    assert_eq!(
        x.bus.calls,
        [
            "manager_uid",
            "get_unit",
            "load_state",
            "need_daemon_reload",
            "user",
            "dynamic_user",
            "state_directory",
            "read_write_paths"
        ]
    );
    // `User=root` and `User=0` are root too.
    for user in ["root", "0"] {
        x.bus.unit("ssh.service", user_unit(user));
        assert!(!x.read("openssh-server").account_unit);
    }
}

#[test]
fn a_service_account_and_its_state() {
    let mut x = Fx::new("account");
    // StateDirectory (systemd-timesyncd).
    x.list(
        "systemd-timesyncd",
        &["/lib/systemd/system/systemd-timesyncd.service"],
    );
    x.bus.unit(
        "systemd-timesyncd.service",
        user_unit("systemd-timesync").state_dir("systemd/timesync"),
    );
    let f = x.read("systemd-timesyncd");
    assert!(f.account_unit && f.account_state && f.unit_state && !f.unreadable);
    // ReadWritePaths below a data location (uuid-runtime).
    x.list("uuid-runtime", &["/usr/lib/systemd/system/uuidd.service"]);
    x.bus
        .unit("uuidd.service", user_unit("uuidd").rw("/var/lib/libuuid"));
    let f = x.read("uuid-runtime");
    assert!(f.account_unit && f.account_state && !f.unreadable);
    // The user's home below a data location (fwupd).
    x.list("fwupd", &["/usr/lib/systemd/system/fwupd-refresh.service"]);
    x.bus
        .unit("fwupd-refresh.service", user_unit("fwupd-refresh"));
    let f = x.read("fwupd");
    assert!(f.account_unit && f.account_state && !f.unit_state && !f.unreadable);
    // A user whose home is elsewhere and no place for state (polkitd).
    x.list("polkitd", &["/usr/lib/systemd/system/polkit.service"]);
    x.bus.unit("polkit.service", user_unit("polkitd"));
    let f = x.read("polkitd");
    assert_eq!(
        f,
        PackageFacts {
            units: 1,
            account_unit: true,
            ..none()
        }
    );
    // The same, with a directory named after the user that the user
    // owns: found by the search names.
    x.tree.dir("/var/lib/polkitd", 990, 0o700);
    let f = x.read("polkitd");
    assert!(f.search_dir && f.search_dir_owned && f.owned_dir && !f.account_state);
    // DynamicUser: an account with no name and no passwd line.
    x.list("dyn", &["/usr/lib/systemd/system/dyn.service"]);
    x.bus.unit(
        "dyn.service",
        FakeUnit {
            dynamic: true,
            ..root_unit()
        }
        .state_dir("dyn"),
    );
    let f = x.read("dyn");
    assert!(f.account_unit && f.account_state && !f.unreadable);
    x.bus.unit(
        "dyn.service",
        FakeUnit {
            dynamic: true,
            ..user_unit("dyn-user")
        },
    );
    let f = x.read("dyn");
    assert!(f.account_unit && !f.account_state && !f.unreadable);
}

#[test]
fn a_user_that_cannot_be_looked_up_is_unreadable() {
    let mut x = Fx::new("nouser");
    x.list("pk", &["/usr/lib/systemd/system/p.service"]);
    for (user, unreadable) in [
        ("nosuch", true),
        // Twice in the file, and a line of six fields.
        ("twice", true),
        ("short", true),
        ("man", false),
        // Not a plain user name: the answer is not of its shape.
        ("a b", true),
        ("-x", true),
        ("../x", true),
    ] {
        x.bus.unit("p.service", user_unit(user));
        assert_eq!(x.read("pk").unreadable, unreadable, "{user}");
    }
    // No passwd file at all.
    std::fs::remove_file(x.dir.0.join("passwd")).unwrap();
    x.bus.unit("p.service", user_unit("man"));
    assert!(x.read("pk").unreadable);
}

#[test]
fn units_that_are_not_read() {
    let mut x = Fx::new("unread");
    x.list("sudo", &["/usr/lib/systemd/system/sudo.service"]);
    // Masked (the package ships it so), not found, or any other state.
    for state in ["masked", "not-found", "error", "bad-setting", "stub"] {
        x.bus.unit("sudo.service", root_unit().load(state));
        let f = x.read("sudo");
        assert!(f.unit_unread && !f.unreadable, "{state}");
        // Its other properties (defaults then) are not read.
        assert!(!x.bus.calls.contains(&"user"));
        x.bus.calls.clear();
    }
    // A word that is no state.
    for state in ["", "Loaded", "loaded now"] {
        x.bus.unit("sudo.service", root_unit().load(state));
        assert!(x.read("sudo").unreadable, "{state:?}");
    }
    // Not in memory: loaded from disk, then read.
    x.bus.calls.clear();
    x.bus.unit("sudo.service", root_unit().on_disk());
    assert_eq!(x.read("sudo"), PackageFacts { units: 1, ..none() });
    assert_eq!(x.bus.loaded, ["sudo.service"]);
    // A name with no unit file behind it: LoadUnit still answers, and
    // LoadState tells.
    x.bus.units.clear();
    let f = x.read("sudo");
    assert!(f.unit_unread && !f.unreadable);
    // Changed on disk and not reloaded.
    x.bus.unit(
        "sudo.service",
        FakeUnit {
            reload: true,
            ..user_unit("man").state_dir("x")
        },
    );
    let f = x.read("sudo");
    assert!(f.unit_unread && !f.account_unit && !f.unit_state);
}

#[test]
fn templates_and_their_instances() {
    let mut x = Fx::new("template");
    // No loaded instance (e2fsprogs): not read, and never "no unit".
    x.list(
        "e2fsprogs",
        &["/usr/lib/systemd/system/e2scrub@.service", "/sbin/e2fsck"],
    );
    let f = x.read("e2fsprogs");
    assert_eq!(
        f,
        PackageFacts {
            unit_unread: true,
            ..none()
        }
    );
    assert_eq!(x.bus.calls, ["manager_uid", "list_units"]);
    // Instances are read like units; another template's are not taken.
    x.bus
        .unit("e2scrub@a.service", user_unit("man").state_dir("e2"))
        .unit("e2scrub@b.service", root_unit())
        .unit("e2scrub-other@c.service", root_unit().load("masked"));
    let f = x.read("e2fsprogs");
    assert_eq!(f.units, 2);
    assert!(!f.unit_unread && f.account_unit && f.account_state);
    // The stem of the template is a search name.
    assert!(x.tree.steps.iter().any(|s| s == "/var/lib/e2scrub"));
    // More instances than the limit.
    x.limits.instances = 1;
    assert!(x.read("e2fsprogs").unreadable);
    x.limits.instances = MAX_INSTANCES;
    // Plain units and instances together over the unit limit.
    x.limits.units = 2;
    x.list(
        "e2fsprogs",
        &[
            "/usr/lib/systemd/system/e2scrub@.service",
            "/usr/lib/systemd/system/e2scrub_all.service",
        ],
    );
    x.bus.unit("e2scrub_all.service", root_unit());
    assert!(x.read("e2fsprogs").unreadable);
    // A template name that is not a plain unit name.
    x.limits.units = MAX_UNITS;
    x.list("odd", &["/usr/lib/systemd/system/a\\x2db@.service"]);
    assert!(x.read("odd").unreadable);
}

#[test]
fn the_unit_limit_is_not_read_past() {
    let mut x = Fx::new("systemd");
    // The systemd package ships about a hundred services.
    let lines: Vec<String> = (0..110)
        .map(|i| format!("{SVC}systemd-part{i}.service"))
        .collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    x.list("systemd", &lines);
    let f = x.read("systemd");
    assert!(f.unreadable);
    // None of them was asked about.
    assert!(x.bus.calls.is_empty());
    // Exactly the limit is read.
    x.list("many", &lines[..MAX_UNITS]);
    for l in &lines[..MAX_UNITS] {
        x.bus.unit(l.strip_prefix(SVC).unwrap(), root_unit());
    }
    x.limits.looks = 1024;
    let f = x.read("many");
    assert!(!f.unreadable);
    assert_eq!(f.units, MAX_UNITS);
    // With the usual limit on places, the stems of that many units are
    // too many search names.
    x.limits.looks = MAX_LOOKS;
    assert!(x.read("many").unreadable);
}

#[test]
fn every_bus_failure_is_unreadable() {
    for method in [
        "manager_uid",
        "get_unit",
        "load_unit",
        "list_units",
        "load_state",
        "need_daemon_reload",
        "user",
        "dynamic_user",
        "state_directory",
        "read_write_paths",
    ] {
        let mut x = Fx::new("busfail");
        x.list(
            "pk",
            &[
                "/usr/lib/systemd/system/p.service",
                "/usr/lib/systemd/system/q.service",
                "/usr/lib/systemd/system/t@.service",
            ],
        );
        x.bus
            .unit("p.service", root_unit())
            .unit("q.service", root_unit().on_disk())
            .unit("t@1.service", root_unit());
        assert!(!x.read("pk").unreadable);
        x.bus.fail = Some(method);
        assert!(x.read("pk").unreadable, "{method}");
    }
}

#[test]
fn systemd_s_name_must_be_root_s() {
    let mut x = Fx::new("owner");
    x.list("pk", &["/usr/lib/systemd/system/p.service"]);
    x.list("lib", &["/usr/lib/x.so"]);
    x.bus.unit("p.service", root_unit());
    x.bus.uid = Ok(1000);
    let mut s = x.session();
    assert!(x.read_in(&mut s, "pk", Some("pk")).unreadable);
    // Asked once in a judgement; no unit is asked about after it.
    assert!(x.read_in(&mut s, "pk", Some("pk")).unreadable);
    assert_eq!(x.bus.calls, ["manager_uid"]);
    // A package with no unit does not need systemd.
    assert!(!x.read_in(&mut s, "lib", Some("lib")).unreadable);
    x.bus.uid = Err(BusError);
    assert!(x.read("pk").unreadable);
    // An object path that is not one of systemd's units.
    x.bus.uid = Ok(0);
    assert!(!x.read("pk").unreadable);
    for odd in [
        "/org/freedesktop/other/unit/p",
        "",
        "/org/freedesktop/systemd1/unit/p.service",
    ] {
        x.bus.odd_path = Some(odd);
        assert!(x.read("pk").unreadable, "{odd:?}");
    }
}

#[test]
fn read_write_paths_values() {
    use Writes::*;
    for (value, want) in [
        ("/var/lib/x", Some(Below)),
        ("-/var/lib/x", Some(Below)),
        ("+/var/lib/x", Some(Below)),
        ("-+/var/lib/x", Some(Below)),
        ("/var/lib/x/", Some(Below)),
        ("/srv/www/site", Some(Below)),
        ("/home/app", Some(Below)),
        ("/var/spool/x", Some(Below)),
        // A path that contains a data location.
        ("/", Some(Above)),
        ("-/", Some(Above)),
        ("/var", Some(Above)),
        ("/var/", Some(Above)),
        ("/var/lib", Some(Above)),
        ("/var/lib/", Some(Above)),
        ("/srv", Some(Above)),
        ("/home", Some(Above)),
        // Neither.
        ("/var/log/x", Some(Elsewhere)),
        ("/var/cache/x", Some(Elsewhere)),
        ("/etc/x", Some(Elsewhere)),
        ("/run/x", Some(Elsewhere)),
        ("/var/library", Some(Elsewhere)),
        ("/varnish", Some(Elsewhere)),
        // Not a clean absolute path of plain characters.
        ("", None),
        ("-", None),
        ("var/lib/x", None),
        ("/var/lib/../x", None),
        ("/var/./lib", None),
        ("/var//lib", None),
        ("//", None),
        ("/var/lib/x y", None),
        ("/var/lib/x\n", None),
        ("/var/lib/%i", None),
        ("/var/lib/\u{e9}", None),
    ] {
        assert_eq!(read_write_path(value), want, "{value:?}");
    }
    assert_eq!(
        read_write_path(&format!("/var/lib/{}", "x".repeat(300))),
        None
    );

    let mut x = Fx::new("rw");
    x.list("pk", &["/usr/lib/systemd/system/p.service"]);
    // A root unit: below is a place for state, above is kept apart.
    x.bus.unit("p.service", root_unit().rw("-/var/lib/x"));
    let f = x.read("pk");
    assert!(f.unit_state && !f.unit_writes_above && !f.account_unit);
    for above in ["/var", "/", "+/var/lib"] {
        x.bus.unit("p.service", root_unit().rw(above));
        let f = x.read("pk");
        assert!(!f.unit_state && f.unit_writes_above, "{above}");
    }
    x.bus.unit("p.service", root_unit().rw("/var/log/p"));
    assert_eq!(x.read("pk"), PackageFacts { units: 1, ..none() });
    // A value that cannot be read, also after good ones.
    x.bus.unit(
        "p.service",
        root_unit().rw("/var/log/p").rw("/var/lib/../x"),
    );
    assert!(x.read("pk").unreadable);
    // More values than the limits.
    let mut many = root_unit();
    for i in 0..=MAX_READ_WRITE_PATHS {
        many = many.rw(&format!("/var/log/p{i}"));
    }
    x.bus.unit("p.service", many.clone());
    assert!(x.read("pk").unreadable);
    many.rw.pop();
    x.bus.unit("p.service", many);
    assert!(!x.read("pk").unreadable);
    let mut many = root_unit();
    for i in 0..=MAX_STATE_DIRECTORIES {
        many = many.state_dir(&format!("p{i}"));
    }
    x.bus.unit("p.service", many);
    assert!(x.read("pk").unreadable);
    // A StateDirectory that is not a plain relative path.
    for bad in ["/var/lib/p", "../p", "p//q", "", "p q", "p/./q"] {
        x.bus.unit("p.service", root_unit().state_dir(bad));
        assert!(x.read("pk").unreadable, "{bad:?}");
    }
}

#[test]
fn a_state_directory_that_is_a_link_is_unreadable() {
    let mut x = Fx::new("statedir");
    x.list("pk", &["/usr/lib/systemd/system/p.service"]);
    x.bus.unit("p.service", root_unit().state_dir("pstate/sub"));
    // Not there yet, or a directory of anyone's: read.
    assert!(!x.read("pk").unreadable);
    x.tree.dir("/var/lib/pstate", 0, 0o755);
    x.tree.dir("/var/lib/pstate/sub", 990, 0o700);
    let f = x.read("pk");
    assert!(f.unit_state && !f.unreadable && !f.owned_dir);
    // Moved to another disk behind a link.
    x.tree.put("/var/lib/pstate", Kind::Link, 0, 0o777);
    let f = x.read("pk");
    assert!(f.unit_state && f.unreadable);
}

#[test]
fn listed_paths_below_the_data_locations() {
    let mut x = Fx::new("listed");
    // Root's directory, nothing that runs (git).
    x.list("git", &["/usr/bin/git", "/var/lib/git"]);
    x.tree.dir("/var/lib/git", 0, 0o755);
    assert_eq!(
        x.read("git"),
        PackageFacts {
            listed_data: true,
            search_dir: true,
            ..none()
        }
    );
    // A directory of another user (rsyslog's spool), two deep at most.
    x.list(
        "rsyslog",
        &[
            "/var/spool/rsyslog",
            "/usr/lib/systemd/system/rsyslog.service",
        ],
    );
    x.bus.unit("rsyslog.service", root_unit());
    x.tree.dir("/var/spool/rsyslog", 104, 0o700);
    let f = x.read("rsyslog");
    assert!(f.listed_data && f.listed_not_root && f.owned_dir && !f.unreadable);
    x.list("deep", &["/var/lib/a", "/var/lib/a/b", "/var/lib/a/b/c"]);
    x.tree
        .dir("/var/lib/a", 0, 0o755)
        .dir("/var/lib/a/b", 0, 0o755)
        .dir("/var/lib/a/b/c", 104, 0o700);
    let f = x.read("deep");
    assert!(f.listed_not_root && !f.owned_dir && !f.unreadable);
    x.tree.dir("/var/lib/a/b", 104, 0o700);
    let f = x.read("deep");
    // Two deep counts; what lies below another user's directory cannot
    // be told.
    assert!(f.owned_dir && f.unreadable);
    // A file of another user is not a directory of theirs.
    x.list("file", &["/var/lib/f/data"]);
    x.tree
        .dir("/var/lib/f", 0, 0o755)
        .file("/var/lib/f/data", 104, 0o600);
    let f = x.read("file");
    assert!(f.listed_not_root && !f.owned_dir && !f.unreadable);
    // The locations themselves are not below a location.
    x.list(
        "base-files",
        &["/var/lib", "/srv", "/home", "/root", "/var/mail"],
    );
    assert_eq!(x.read("base-files"), none());
    // Cache, logs, settings and /run are not data locations.
    x.list(
        "elsewhere",
        &[
            "/var/cache/e/x",
            "/var/log/e",
            "/etc/e.conf",
            "/run/e",
            "/opt/e/x",
        ],
    );
    assert_eq!(x.read("elsewhere"), none());
}

#[test]
fn listed_paths_that_cannot_be_told() {
    let mut x = Fx::new("untold");
    let listed = PackageFacts {
        listed_data: true,
        unreadable: true,
        ..none()
    };
    // Listed, and not on the host.
    x.list("gone", &["/var/lib/gone-data"]);
    assert_eq!(x.read("gone"), listed);
    // A link, a device, root's but writable by a group or by others.
    x.list("odd", &["/var/lib/odd-data"]);
    for (kind, mode) in [
        (Kind::Link, 0o777),
        (Kind::Other, 0o644),
        (Kind::Dir, 0o775),
        (Kind::Dir, 0o1777),
        (Kind::File, 0o664),
    ] {
        x.tree.put("/var/lib/odd-data", kind, 0, mode);
        assert_eq!(x.read("odd"), listed, "{kind:?} {mode:o}");
    }
    x.tree.dir("/var/lib/odd-data", 0, 0o755);
    assert!(!x.read("odd").unreadable);
    // Below a directory of root's that others may not enter
    // (packagekit under polkit's directory).
    x.list(
        "packagekit",
        &["/var/lib/polkit-1", "/var/lib/polkit-1/localauthority"],
    );
    x.tree
        .dir("/var/lib/polkit-1", 0, 0o700)
        .deny("/var/lib/polkit-1");
    assert_eq!(x.read("packagekit"), listed);
    // /var/mail is writable by its group: what is below cannot be told.
    x.list("mailish", &["/var/mail/box"]);
    x.tree.file("/var/mail/box", 0, 0o600);
    assert_eq!(x.read("mailish"), listed);
    // A path that is not UTF-8 or not clean.
    std::fs::write(x.dir.0.join("raw.list"), b"/var/lib/\xff/x\n/var/lib//y\n").unwrap();
    std::fs::set_permissions(
        x.dir.0.join("raw.list"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_eq!(x.read("raw"), listed);
}

#[test]
fn a_link_on_the_way_is_unreadable() {
    let mut x = Fx::new("chain");
    x.list("pk", &["/var/lib/p/data"]);
    x.tree
        .dir("/var/lib/p", 0, 0o755)
        .dir("/var/lib/p/data", 0, 0o755);
    assert!(!x.read("pk").unreadable);
    for (path, kind, uid, mode) in [
        // /var/lib moved behind a link.
        ("/var/lib", Kind::Link, 0, 0o777),
        // A directory on the way of another user, or writable by others.
        ("/var/lib", Kind::Dir, 104, 0o755),
        ("/var", Kind::Dir, 0, 0o757),
        ("/var/lib/p", Kind::Dir, 0, 0o775),
        ("/var/lib/p", Kind::File, 0, 0o644),
        ("/", Kind::Dir, 0, 0o777),
        ("/", Kind::Dir, 5, 0o755),
    ] {
        let mut t = FakeTree::usual();
        t.dir("/var/lib/p", 0, 0o755)
            .dir("/var/lib/p/data", 0, 0o755)
            .put(path, kind, uid, mode);
        x.tree = t;
        assert!(x.read("pk").unreadable, "{path} {kind:?}");
    }
    // The same for a search name: a link where the name would be, or on
    // the way to it, is never "not there".
    x.list("qq", &["/usr/bin/q"]);
    x.tree = FakeTree::usual();
    assert_eq!(x.read("qq"), none());
    x.tree.put("/var/lib/qq", Kind::Link, 0, 0o777);
    assert!(x.read("qq").unreadable);
    x.tree = FakeTree::usual();
    x.tree.file("/srv/qq", 0, 0o644);
    assert!(x.read("qq").unreadable);
    x.tree = FakeTree::usual();
    x.tree.put("/var/opt", Kind::Link, 0, 0o777);
    assert!(x.read("qq").unreadable);
    // A location that does not exist at all is "not there".
    let mut t = FakeTree::default();
    t.dir("/", 0, 0o755)
        .dir("/var", 0, 0o755)
        .dir("/var/lib", 0, 0o755);
    x.tree = t;
    assert_eq!(x.read("qq"), none());
}

#[test]
fn home_root_and_run_user_are_judged_by_text_only() {
    let mut x = Fx::new("home");
    x.list(
        "homey",
        &["/home/app/data", "/root/.config/x", "/usr/bin/homey"],
    );
    let f = x.read("homey");
    assert_eq!(
        f,
        PackageFacts {
            unusual_path: true,
            listed_data: true,
            ..none()
        }
    );
    // Nothing below /home, /root or /run/user was asked of the host.
    assert!(!x
        .tree
        .steps
        .iter()
        .any(|s| s.starts_with("/home") || s.starts_with("/root") || s.starts_with("/run")));
    // /srv is unusual too, and may be looked at.
    x.list("srvy", &["/srv/app"]);
    x.tree.dir("/srv/app", 0, 0o755);
    let f = x.read("srvy");
    assert!(f.unusual_path && f.listed_data && !f.unreadable);
    // `look` itself refuses such a path without a step.
    let mut t = FakeTree::usual();
    t.dir("/home/u", 1000, 0o755);
    for p in ["/home/u", "/home", "/root/x", "/run/user/1000", "/run/user"] {
        assert_eq!(look(&mut t, 0, p.as_bytes()), Look::Unreadable, "{p}");
    }
    assert!(t.steps.is_empty());
    // Paths that are not clean and absolute.
    for p in [
        "",
        "/",
        "var/lib",
        "/var/../x",
        "/var//lib",
        "/var/lib/",
        "/var/./x",
    ] {
        assert_eq!(look(&mut t, 0, p.as_bytes()), Look::Unreadable, "{p:?}");
    }
    assert_eq!(look(&mut t, 0, b"/var/lib/x\0y"), Look::Unreadable);
}

#[test]
fn things_that_run_outside_the_services() {
    let mut x = Fx::new("runnable");
    for line in [
        "/lib/systemd/system/p.timer",
        "/usr/lib/systemd/system/p.socket",
        "/usr/lib/systemd/system/p.path",
        "/usr/lib/systemd/system/p@.timer",
        "/usr/lib/systemd/user/p.service",
        "/etc/systemd/user/p.service",
        "/etc/systemd/system/p.service",
        "/usr/share/dbus-1/system-services/org.example.P.service",
        "/usr/share/dbus-1/services/org.example.P.service",
        "/etc/xinetd.d/p",
        "/lib/udev/rules.d/60-p.rules",
        "/usr/lib/udev/rules.d/60-p.rules",
        "/etc/udev/rules.d/60-p.rules",
        "/etc/init.d/p",
        "/etc/cron.d/p",
        "/etc/cron.hourly/p",
        "/etc/cron.daily/p",
        "/etc/cron.weekly/p",
        "/etc/cron.monthly/p",
        "/etc/cron.yearly/p",
    ] {
        x.list("pk", &[line]);
        let f = x.read("pk");
        assert_eq!(
            f,
            PackageFacts {
                runnable: true,
                ..none()
            },
            "{line}"
        );
    }
    // The directories themselves, and files that start nothing.
    x.list(
        "pk",
        &[
            "/etc/cron.d",
            "/etc/init.d",
            "/usr/lib/systemd/system",
            "/usr/lib/systemd/system/p.target",
            "/usr/lib/systemd/system/p.mount",
            "/etc/crontabs-doc/p",
            "/usr/share/doc/p/p.timer",
        ],
    );
    assert_eq!(x.read("pk"), none());
}

#[test]
fn search_names() {
    // A package that runs nothing and lists no data path is searched
    // for by its binary name only (libsystemd0 of the source systemd).
    let mut x = Fx::new("names");
    x.list(
        "libsystemd0",
        &["/usr/lib/x86_64-linux-gnu/libsystemd.so.0"],
    );
    x.tree.dir("/var/lib/systemd", 0, 0o755);
    let mut s = x.session();
    assert_eq!(x.read_in(&mut s, "libsystemd0", Some("systemd")), none());
    assert!(!x.tree.steps.iter().any(|s| s.ends_with("/systemd")));
    // One that runs something is searched for by its source name too.
    for line in [
        "/etc/cron.d/x",
        "/usr/lib/systemd/system/x.service",
        "/var/lib/other",
    ] {
        x.list("systemd-extra", &[line]);
        x.bus.unit("x.service", root_unit());
        x.tree.dir("/var/lib/other", 0, 0o755);
        let mut s = x.session();
        let f = x.read_in(&mut s, "systemd-extra", Some("systemd"));
        assert!(f.search_dir && !f.search_dir_owned, "{line}");
    }
    // One that runs something is also searched for by its binary and
    // its source name without the version characters at their end.
    x.list("postgresql-16", &["/usr/lib/systemd/system/pg.service"]);
    x.bus.unit("pg.service", root_unit());
    assert!(!x.read("postgresql-16").search_dir);
    x.tree.dir("/var/lib/postgresql", 108, 0o700);
    let f = x.read("postgresql-16");
    assert!(f.search_dir && f.search_dir_owned && f.owned_dir);
    x.tree = FakeTree::usual();
    x.tree.dir("/var/spool/postgresql-16", 108, 0o700);
    let f = x.read("postgresql-16");
    assert!(f.search_dir && f.search_dir_owned && f.owned_dir);
    x.tree = FakeTree::usual();
    x.tree.dir("/var/lib/pgsrc", 0, 0o755);
    let mut s = x.session();
    assert!(
        !x.read_in(&mut s, "postgresql-16", Some("pgsrc-other"))
            .search_dir
    );
    for source in ["pgsrc-16", "pgsrc3.2", "pgsrc-1.0-2", "pgsrc"] {
        let mut s = x.session();
        let f = x.read_in(&mut s, "postgresql-16", Some(source));
        assert!(f.search_dir && !f.search_dir_owned, "{source}");
    }
    // The same under /var/cache.
    x.tree = FakeTree::usual();
    x.tree.dir("/var/cache/postgresql", 108, 0o700);
    assert!(x.read("postgresql-16").cache_owned);
    // By a listed data path too, with nothing that runs.
    x.tree = FakeTree::usual();
    x.list("datafmt2", &["/var/lib/datafmt-files"]);
    x.tree
        .dir("/var/lib/datafmt-files", 0, 0o755)
        .dir("/var/lib/datafmt", 104, 0o755);
    assert!(x.read("datafmt2").search_dir_owned);
    // A package that runs nothing and lists no data path is not: its
    // name is taken as written.
    x.tree = FakeTree::usual();
    x.list("libpq5", &["/usr/lib/libpq.so.5"]);
    x.tree
        .dir("/var/lib/libpq", 108, 0o700)
        .dir("/var/lib/postgresql", 108, 0o700)
        .dir("/var/cache/libpq", 108, 0o700);
    let mut s = x.session();
    assert_eq!(x.read_in(&mut s, "libpq5", Some("postgresql-16")), none());
    assert!(!x.tree.steps.iter().any(|s| s.ends_with("/libpq")));
    // What the cut leaves: nothing for a name with no version at its
    // end or made of version characters only.
    assert_eq!(without_version("postgresql-16"), Some("postgresql"));
    assert_eq!(without_version("python3.12"), Some("python"));
    assert_eq!(without_version("libfoo1.2-3"), Some("libfoo"));
    assert_eq!(without_version("e2fsprogs"), None);
    assert_eq!(without_version("389-ds-base"), None);
    assert_eq!(without_version("0.1-2"), None);
    assert_eq!(without_version(""), None);
    // The stem of a unit and the unit's user, in each location.
    for place in ["/var/lib/pg", "/srv/pg", "/var/spool/pg", "/var/opt/pg"] {
        x.tree = FakeTree::usual();
        x.tree.dir(place, 0, 0o755);
        assert!(x.read("postgresql-16").search_dir, "{place}");
    }
    x.tree = FakeTree::usual();
    x.tree.dir("/var/lib/man", 6, 0o755);
    x.bus.unit("pg.service", user_unit("man"));
    let f = x.read("postgresql-16");
    assert!(f.search_dir_owned && f.account_unit);
    // Only directly under the locations, and not under /var/www or
    // /var/mail. Under /var/cache it is not a search-name directory.
    x.tree = FakeTree::usual();
    x.tree
        .dir("/var/www/pg", 6, 0o755)
        .dir("/var/cache", 0, 0o755)
        .dir("/var/cache/pg", 6, 0o755)
        .dir("/var/lib/x", 0, 0o755)
        .dir("/var/lib/x/pg", 6, 0o755);
    let f = x.read("postgresql-16");
    assert!(!f.search_dir && !f.search_dir_owned && !f.owned_dir);
}

#[test]
fn a_search_name_directory_the_list_does_not_name() {
    let mut x = Fx::new("unlisted");
    x.list("git", &["/usr/bin/git", "/var/lib/git"]);
    x.tree.dir("/var/lib/git", 0, 0o755);
    let f = x.read("git");
    assert!(f.search_dir && !f.search_dir_unlisted && f.complete);
    x.tree.dir("/var/spool/git", 0, 0o755);
    let f = x.read("git");
    assert!(f.search_dir && f.search_dir_unlisted && !f.search_dir_owned);
    // Whoever owns it.
    x.tree.dir("/var/spool/git", 1000, 0o755);
    let f = x.read("git");
    assert!(f.search_dir_unlisted && f.search_dir_owned);
    // A package that lists nothing there.
    x.list("nginx", &["/usr/sbin/nginx"]);
    x.tree.dir("/var/lib/nginx", 0, 0o755);
    let f = x.read("nginx");
    assert!(f.search_dir && f.search_dir_unlisted);
    // Listing something below it does not name the directory itself.
    x.list("deep", &["/var/lib/deep/file"]);
    x.tree
        .dir("/var/lib/deep", 0, 0o755)
        .file("/var/lib/deep/file", 0, 0o644);
    assert!(x.read("deep").search_dir_unlisted);
}

#[test]
fn an_entry_under_the_cache_location() {
    let mut x = Fx::new("cache");
    x.list("man-db", &["/usr/bin/man", "/etc/cron.daily/man-db"]);
    x.list("libplain1", &["/usr/lib/libplain.so.1"]);
    x.tree.dir("/var/cache", 0, 0o755);
    // Nothing there, or root's alone: not counted.
    assert_eq!(x.read("libplain1"), none());
    x.tree
        .dir("/var/cache/libplain1", 0, 0o755)
        .file("/var/cache/man-db", 0, 0o644);
    assert_eq!(x.read("libplain1"), none());
    assert!(!x.read("man-db").cache_owned);
    // Another user's, a directory or a file, whatever its mode: by the
    // binary name of a package that runs nothing,
    for mode in [0o755, 0o700, 0o777] {
        x.tree.dir("/var/cache/libplain1", 6, mode);
        let f = x.read("libplain1");
        assert_eq!(
            f,
            PackageFacts {
                cache_owned: true,
                ..none()
            },
            "{mode:o}"
        );
    }
    x.tree.file("/var/cache/libplain1", 6, 0o644);
    assert!(x.read("libplain1").cache_owned);
    // and by every search name of one that runs something: the source
    // name, a unit's stem, a unit's user (man-db's cache is the home of
    // the user `man`).
    let mut s = x.session();
    assert!(!x.read_in(&mut s, "man-db", Some("mansrc")).cache_owned);
    x.tree.dir("/var/cache/mansrc", 6, 0o755);
    let mut s = x.session();
    assert!(x.read_in(&mut s, "man-db", Some("mansrc")).cache_owned);
    x.list("mand", &["/usr/lib/systemd/system/mandb.service"]);
    x.bus.unit("mandb.service", user_unit("man"));
    assert!(!x.read("mand").cache_owned);
    x.tree.dir("/var/cache/man", 6, 0o2755);
    assert!(x.read("mand").cache_owned);
    x.tree = FakeTree::usual();
    x.tree
        .dir("/var/cache", 0, 0o755)
        .dir("/var/cache/mandb", 6, 0o755);
    assert!(x.read("mand").cache_owned);
    // The source name of a package that runs nothing is not searched.
    x.tree.dir("/var/cache/plain", 6, 0o755);
    let mut s = x.session();
    assert_eq!(x.read_in(&mut s, "libplain1", Some("plain")), none());
    // Only directly under it.
    x.tree = FakeTree::usual();
    x.tree
        .dir("/var/cache", 0, 0o755)
        .dir("/var/cache/x", 0, 0o755)
        .dir("/var/cache/x/libplain1", 6, 0o755);
    assert_eq!(x.read("libplain1"), none());
    // What cannot be told is unreadable, never "nothing there": a link,
    // root's but writable by its group, a cache location that is not
    // root's alone, or one that cannot be entered.
    x.tree.put("/var/cache/libplain1", Kind::Link, 0, 0o777);
    assert!(x.read("libplain1").unreadable);
    x.tree.dir("/var/cache/libplain1", 0, 0o775);
    assert!(x.read("libplain1").unreadable);
    x.tree = FakeTree::usual();
    x.tree.dir("/var/cache", 0, 0o777);
    assert!(x.read("libplain1").unreadable);
    x.tree.put("/var/cache", Kind::Link, 0, 0o777);
    assert!(x.read("libplain1").unreadable);
    x.tree.dir("/var/cache", 0, 0o755).deny("/var/cache");
    assert!(x.read("libplain1").unreadable);
    // The cache entries are not counted against the limit on places.
    x.tree = FakeTree::usual();
    x.tree.dir("/var/cache", 0, 0o755);
    x.limits.looks = 4;
    assert_eq!(x.read("libplain1"), none());
}

#[test]
fn the_limit_on_places_looked_at() {
    let mut x = Fx::new("looks");
    // 60 listed paths and the 4 places of the one search name: exactly
    // the limit.
    let lines: Vec<String> = (0..61).map(|i| format!("/var/lib/big/f{i}")).collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    x.tree.dir("/var/lib/big", 0, 0o755);
    for l in &lines {
        x.tree.file(l, 0, 0o644);
    }
    x.list("big", &lines[..60]);
    let f = x.read("big");
    assert!(f.listed_data && !f.unreadable && !f.listed_not_root);
    // One more: nothing is looked at.
    x.tree.steps.clear();
    x.list("big", &lines);
    let f = x.read("big");
    assert!(f.listed_data && f.unreadable);
    assert!(x.tree.steps.is_empty());
    // Far more than the limit is not kept either.
    let lines: Vec<String> = (0..5000).map(|i| format!("/var/lib/big/f{i}")).collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    x.list("big", &lines);
    assert!(x.read("big").unreadable);
    assert!(x.tree.steps.is_empty());
}

#[test]
fn the_judgement_s_calls_and_time_run_out() {
    let mut x = Fx::new("budget");
    x.list("aa", &["/usr/lib/systemd/system/a.service"]);
    x.list("bb", &["/usr/lib/systemd/system/b.service"]);
    x.list("lib", &["/usr/lib/lib.so"]);
    x.bus
        .unit("a.service", root_unit())
        .unit("b.service", root_unit());
    // manager_uid and seven calls for one unit.
    x.limits.bus_calls = 8;
    let mut s = x.session();
    assert!(!x.read_in(&mut s, "aa", Some("aa")).unreadable);
    assert_eq!(s.bus_calls(), 8);
    // The next unit is over the limit, and so is every package after
    // it, also one that needs no call.
    assert!(x.read_in(&mut s, "bb", Some("bb")).unreadable);
    assert!(x.read_in(&mut s, "lib", Some("lib")).unreadable);
    assert_eq!(x.bus.calls.len(), 8);
    // One call short: the package it ran out in is unreadable.
    x.limits.bus_calls = 7;
    let mut s = x.session();
    assert!(x.read_in(&mut s, "aa", Some("aa")).unreadable);
    assert!(s.spent());
    // The time: out before the first package.
    x.limits = Limits::default();
    x.times = vec![MAX_TIME];
    x.bus.calls.clear();
    x.tree.steps.clear();
    let mut s = x.session();
    assert_eq!(
        x.read_in(&mut s, "lib", Some("lib")),
        PackageFacts::unread()
    );
    assert_eq!(x.read_in(&mut s, "aa", Some("aa")), PackageFacts::unread());
    assert!(x.bus.calls.is_empty() && x.tree.steps.is_empty());
    // Out in the middle of a unit's calls.
    x.times = vec![
        Duration::ZERO,
        Duration::ZERO,
        Duration::ZERO,
        Duration::from_secs(29),
        Duration::from_secs(31),
    ];
    let mut s = x.session();
    assert!(x.read_in(&mut s, "aa", Some("aa")).unreadable);
    assert!(x.read_in(&mut s, "lib", Some("lib")).unreadable);
    // Out while the last package's places were looked at: it was not
    // read to its end in time.
    x.times = vec![Duration::ZERO, Duration::from_secs(30)];
    let mut s = x.session();
    assert!(x.read_in(&mut s, "lib", Some("lib")).unreadable);
    // Each call is given the time that is left.
    x.times = vec![Duration::from_secs(10)];
    let mut s = x.session();
    assert!(!x.read_in(&mut s, "aa", Some("aa")).unreadable);
}

#[test]
fn what_is_not_installed_or_not_dpkg_s_is_not_read() {
    let mut x = Fx::new("notread");
    x.list("pk", &["/usr/lib/systemd/system/p.service"]);
    x.bus.unit("p.service", root_unit());
    let passwd = x.dir.0.join("passwd");
    let dir = x.dir.0.clone();
    let read = |x: &mut Fx, pkg: Package<'_>, owner: u32, dir: &Path| {
        let mut s = x.session();
        let mut src = Sources {
            dpkg_info: dir,
            dpkg_owner: owner,
            tree: &mut x.tree,
            tree_owner: 0,
            bus: &mut x.bus,
            passwd: &passwd,
        };
        read_package(&mut src, &mut s, &pkg)
    };
    let p = Package {
        name: "pk",
        arch: "amd64",
        source: Some("pk"),
        installed: true,
    };
    assert!(!read(&mut x, p, me(), &dir).unreadable);
    x.bus.calls.clear();
    x.tree.steps.clear();
    for (pkg, owner) in [
        // Not `install ok installed`.
        (
            Package {
                installed: false,
                ..p
            },
            me(),
        ),
        // No list.
        (
            Package {
                name: "nosuch",
                ..p
            },
            me(),
        ),
        // Names that are not names.
        (Package { name: "../p", ..p }, me()),
        (Package { arch: "../x", ..p }, me()),
        (
            Package {
                source: Some("a/b"),
                ..p
            },
            me(),
        ),
        // The list is not the dpkg owner's.
        (p, me().wrapping_add(1)),
    ] {
        assert_eq!(
            read(&mut x, pkg, owner, &dir),
            PackageFacts::unread(),
            "{pkg:?}"
        );
    }
    // The info directory is missing.
    assert_eq!(
        read(&mut x, p, me(), &dir.join("nosuch")),
        PackageFacts::unread()
    );
    // A list others can write, a link, a line too long.
    std::fs::set_permissions(dir.join("pk.list"), std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(read(&mut x, p, me(), &dir), PackageFacts::unread());
    std::os::unix::fs::symlink(dir.join("pk.list"), dir.join("ll.list")).unwrap();
    assert_eq!(
        read(&mut x, Package { name: "ll", ..p }, me(), &dir),
        PackageFacts::unread()
    );
    assert!(x.bus.calls.is_empty() && x.tree.steps.is_empty());
    let long = format!("/usr/{}", "x".repeat(5000));
    x.list("long", &[&long]);
    assert!(read(&mut x, Package { name: "long", ..p }, me(), &dir).unreadable);
    // An architecture's own list comes first.
    write(&dir.join("mm:amd64.list"), "/etc/cron.d/m\n");
    write(&dir.join("mm.list"), "/usr/bin/m\n");
    assert!(read(&mut x, Package { name: "mm", ..p }, me(), &dir).runnable);
    // No source name: the binary name is searched for.
    x.list("nosrc", &["/etc/cron.d/nosrc"]);
    let f = read(
        &mut x,
        Package {
            name: "nosrc",
            source: None,
            ..p
        },
        me(),
        &dir,
    );
    assert!(f.runnable && !f.unreadable);
}

#[test]
fn nothing_is_remembered_between_judgements() {
    let mut x = Fx::new("again");
    x.list("pk", &["/usr/lib/systemd/system/p.service"]);
    x.bus.unit("p.service", root_unit());
    assert!(!x.read("pk").account_unit);
    let (calls, steps) = (x.bus.calls.len(), x.tree.steps.len());
    // Everything changed on the host is seen by the next judgement.
    x.bus.unit("p.service", user_unit("fwupd-refresh"));
    x.tree.dir("/var/lib/pk", 989, 0o700);
    let f = x.read("pk");
    assert!(f.account_unit && f.account_state && f.owned_dir);
    assert_eq!(x.bus.calls.len(), 2 * calls);
    assert!(x.tree.steps.len() >= 2 * steps);
    write(&x.dir.0.join("passwd"), "root:x:0:0:root:/root:/bin/sh\n");
    assert!(x.read("pk").unreadable);
}

#[test]
fn passwd_homes() {
    let p = PASSWD.as_bytes();
    assert_eq!(home_of(p, "fwupd-refresh"), Some("/var/lib/fwupd"));
    assert_eq!(home_of(p, "polkitd"), Some("/"));
    assert_eq!(home_of(p, "nosuch"), None);
    assert_eq!(home_of(p, "twice"), None);
    assert_eq!(home_of(p, "short"), None);
    assert_eq!(home_of(b"\xff:x:1:1::/h:/s\n", "a"), None);
    let long = format!("a:x:1:1::/{}:/s\n", "h".repeat(300));
    assert_eq!(home_of(long.as_bytes(), "a"), None);
}

/// The real file system, in a directory of this user's standing for
/// `/` (root's uid is then this user's).
#[test]
fn the_real_tree() {
    let d = tmp("tree");
    let root = d.0.join("root");
    let mk = |p: &str, mode: u32| {
        let p = root.join(p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mk("", 0o755);
    mk("var", 0o755);
    mk("var/lib", 0o755);
    mk("var/lib/p", 0o755);
    mk("var/lib/open", 0o777);
    mk("var/lib/shut", 0o755);
    mk("var/lib/shut/in", 0o755);
    write(&root.join("var/lib/file"), "x");
    std::os::unix::fs::symlink(root.join("var/lib/p"), root.join("var/lib/link")).unwrap();
    std::os::unix::fs::symlink("/nonexistent", root.join("var/lib/dangling")).unwrap();
    std::os::unix::fs::symlink(root.join("var/lib"), root.join("var/moved")).unwrap();
    let mut t = FsTree::new(root.clone());
    let own = Look::Dir { root_owned: true };
    let look_at = |t: &mut FsTree, owner: u32, p: &str| look(t, owner, p.as_bytes());
    assert_eq!(look_at(&mut t, me(), "/var/lib/p"), own);
    assert_eq!(
        look_at(&mut t, me(), "/var/lib/file"),
        Look::File { root_owned: true }
    );
    assert_eq!(look_at(&mut t, me(), "/var/lib/nosuch"), Look::Absent);
    assert_eq!(look_at(&mut t, me(), "/var/nosuch/x"), Look::Absent);
    // Links are never followed, at the end or on the way.
    assert_eq!(look_at(&mut t, me(), "/var/lib/link"), Look::Unreadable);
    assert_eq!(look_at(&mut t, me(), "/var/lib/dangling"), Look::Unreadable);
    assert_eq!(look_at(&mut t, me(), "/var/moved/p"), Look::Unreadable);
    // Below a file.
    assert_eq!(look_at(&mut t, me(), "/var/lib/file/x"), Look::Unreadable);
    // Root's, writable by others; and what lies below it.
    assert_eq!(look_at(&mut t, me(), "/var/lib/open"), Look::Unreadable);
    assert_eq!(look_at(&mut t, me(), "/var/lib/open/x"), Look::Unreadable);
    // Seen from another root, everything is another user's: the entry
    // directly below the root cannot be reached (the root is not
    // root's).
    assert_eq!(
        look_at(&mut t, me().wrapping_add(1), "/var"),
        Look::Unreadable
    );
    // A directory that may not be entered (not for root, who may).
    if me() != 0 {
        std::fs::set_permissions(
            root.join("var/lib/shut"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        assert_eq!(look_at(&mut t, me(), "/var/lib/shut"), own);
        assert_eq!(look_at(&mut t, me(), "/var/lib/shut/in"), Look::Unreadable);
        std::fs::set_permissions(
            root.join("var/lib/shut"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    // A root that is a link or missing.
    let mut t = FsTree::new(root.join("var/moved"));
    assert_eq!(look_at(&mut t, me(), "/p"), Look::Unreadable);
    let mut t = FsTree::new(root.join("nosuch"));
    assert_eq!(look_at(&mut t, me(), "/p"), Look::Unreadable);
    // On the real `/`, a place owned by another user than this one is
    // seen as such, when this user is not root.
    if me() != 0 {
        let mut t = FsTree::new(PathBuf::from("/"));
        assert_eq!(look_at(&mut t, me(), "/usr"), Look::Unreadable);
    }
}

/// Reads only. Skipped without a system bus unless PEZATE_REQUIRE_DBUS.
#[test]
fn the_real_bus_reads_a_unit() {
    let mut bus = crate::systemd::DataBus::new();
    let left = Duration::from_secs(10);
    let uid = match bus.manager_uid(left) {
        Ok(uid) => uid,
        Err(_) if std::env::var_os("PEZATE_REQUIRE_DBUS").is_none() => {
            eprintln!("skipped: no system bus");
            return;
        }
        Err(e) => panic!("{e:?}"),
    };
    assert_eq!(uid, 0);
    let path = bus.get_unit("dbus.service", left).unwrap().unwrap();
    assert!(is_object_path(&path), "{path}");
    assert_eq!(bus.load_state(&path, left).unwrap(), "loaded");
    let _ = bus.need_daemon_reload(&path, left).unwrap();
    let _ = bus.user(&path, left).unwrap();
    let _ = bus.dynamic_user(&path, left).unwrap();
    let _ = bus.state_directory(&path, left).unwrap();
    let _ = bus.read_write_paths(&path, left).unwrap();
    assert_eq!(
        bus.get_unit("pezate-no-such-unit.service", left).unwrap(),
        None
    );
    // Nothing that matches: an empty list, not an error.
    assert!(bus
        .list_units("pezate-no-such-unit@*.service", left)
        .unwrap()
        .is_empty());
}
