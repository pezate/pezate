// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::data_facts::tests::{me, root_unit, tmp, user_unit, write, FakeTree, FakeUnit, Fx};
use crate::data_facts::{Kind, MAX_TIME};

const SVC: &str = "/usr/lib/systemd/system/";

fn subject(name: &str, source: Option<&str>) -> DataSubject {
    DataSubject {
        name: name.to_string(),
        arch: "amd64".to_string(),
        source: source.map(str::to_string),
    }
}

/// A dpkg status entry of an installed package.
fn installed(name: &str) -> String {
    format!(
        "Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n\n"
    )
}

/// Judge the packages `(binary, source)` on the host `x`, all of them
/// installed.
fn judge_all(x: &mut Fx, declared: &[&str], packages: &[(&str, Option<&str>)]) -> Vec<Rule> {
    let status: String = packages.iter().map(|(n, _)| installed(n)).collect();
    let db = Status::parse(status.as_bytes()).unwrap();
    judge_status(x, Some(&db), declared, packages)
}

fn judge_status(
    x: &mut Fx,
    db: Option<&Status>,
    declared: &[&str],
    packages: &[(&str, Option<&str>)],
) -> Vec<Rule> {
    let declared: Vec<String> = declared.iter().map(|d| d.to_string()).collect();
    let subjects: Vec<DataSubject> = packages.iter().map(|(n, s)| subject(n, *s)).collect();
    let passwd = x.dir.0.join("passwd");
    let mut session = x.session();
    let mut src = Sources {
        dpkg_info: &x.dir.0,
        dpkg_owner: me(),
        tree: &mut x.tree,
        tree_owner: 0,
        bus: &mut x.bus,
        passwd: &passwd,
    };
    judge_with(&mut src, &mut session, db, &declared, &subjects)
}

/// The rule of one installed package whose source has its own name.
fn judge_one(x: &mut Fx, name: &str) -> Rule {
    judge_all(x, &[], &[(name, Some(name))])[0]
}

/// A service of the package, as its only listed file.
fn service(x: &mut Fx, package: &str, unit: &str, u: FakeUnit) {
    let line = format!("{SVC}{unit}");
    x.list(package, &[&line]);
    x.bus.unit(unit, u);
}

#[test]
fn listed_by_binary_or_source_name() {
    let mut x = Fx::new("j-listed");
    // Clients and libraries of a listed source hold nothing themselves,
    // and are listed all the same.
    x.list("bind9-host", &["/usr/bin/host"]);
    x.list("postgresql-16", &["/usr/lib/postgresql/16/bin/postgres"]);
    x.list("dovecot-core", &["/usr/sbin/dovecot"]);
    assert_eq!(
        judge_all(
            &mut x,
            &[],
            &[
                ("bind9-host", Some("bind9")),
                ("postgresql-16", Some("postgresql-16")),
                ("dovecot-core", Some("dovecot")),
            ]
        ),
        [Rule::Listed; 3]
    );
    // The name alone decides: also with no list, not installed, no
    // source name, and no status database at all.
    assert_eq!(
        judge_status(
            &mut x,
            None,
            &[],
            &[("slapd", None), ("libnothing", Some("postfix"))]
        ),
        [Rule::Listed; 2]
    );
}

#[test]
fn declared_by_root() {
    let mut x = Fx::new("j-declared");
    x.list("myapp-server", &["/usr/bin/myapp"]);
    x.list("myapp-libs", &["/usr/lib/myapp.so"]);
    x.list("other", &["/usr/bin/other"]);
    let pk = [
        ("myapp-server", Some("myapp")),
        ("myapp-libs", Some("myapp")),
        ("other", Some("other")),
    ];
    assert_eq!(judge_all(&mut x, &[], &pk), [Rule::NoState; 3]);
    // An exact name, of the binary or of the source.
    assert_eq!(
        judge_all(&mut x, &["myapp-server"], &pk),
        [Rule::Declared, Rule::NoState, Rule::NoState]
    );
    assert_eq!(
        judge_all(&mut x, &["myapp"], &pk),
        [Rule::Declared, Rule::Declared, Rule::NoState]
    );
    // A prefix.
    assert_eq!(
        judge_all(&mut x, &["myapp-l*"], &pk),
        [Rule::NoState, Rule::Declared, Rule::NoState]
    );
    // The fixed list comes first.
    x.list("postfix", &["/usr/sbin/postfix"]);
    assert_eq!(
        judge_all(&mut x, &["postfix"], &[("postfix", Some("postfix"))]),
        [Rule::Listed]
    );
}

#[test]
fn service_account() {
    let mut x = Fx::new("j-account");
    service(
        &mut x,
        "systemd-timesyncd",
        "systemd-timesyncd.service",
        user_unit("systemd-timesync").state_dir("systemd/timesync"),
    );
    service(
        &mut x,
        "uuid-runtime",
        "uuidd.service",
        user_unit("uuidd").rw("/var/lib/libuuid"),
    );
    service(
        &mut x,
        "fwupd",
        "fwupd-refresh.service",
        user_unit("fwupd-refresh"),
    );
    // A directory the maintainer script made for the unit's user, with
    // no StateDirectory in the unit.
    service(&mut x, "appd", "appd.service", user_unit("man"));
    x.tree.dir("/var/lib/appd", 6, 0o750);
    assert_eq!(
        judge_all(
            &mut x,
            &[],
            &[
                ("systemd-timesyncd", Some("systemd")),
                ("uuid-runtime", Some("util-linux")),
                ("fwupd", Some("fwupd")),
                ("appd", Some("appd")),
            ]
        ),
        [Rule::ServiceAccount; 4]
    );
    // Holds comes before unknown: the state directory moved behind a
    // link, a masked second unit, a listed /srv path.
    x.tree.put("/var/lib/systemd", Kind::Link, 0, 0o777);
    x.list(
        "systemd-timesyncd",
        &[
            "/usr/lib/systemd/system/systemd-timesyncd.service",
            "/usr/lib/systemd/system/masked.service",
            "/srv/odd",
        ],
    );
    x.bus.unit("masked.service", root_unit().load("masked"));
    assert_eq!(
        judge_all(&mut x, &[], &[("systemd-timesyncd", Some("systemd"))]),
        [Rule::ServiceAccount]
    );
}

#[test]
fn owned_dir() {
    let mut x = Fx::new("j-owned");
    // A listed directory of another user (rsyslog's spool).
    x.list(
        "rsyslog",
        &[
            "/var/spool/rsyslog",
            "/usr/lib/systemd/system/rsyslog.service",
        ],
    );
    x.bus.unit("rsyslog.service", root_unit());
    x.tree.dir("/var/spool/rsyslog", 104, 0o700);
    assert_eq!(judge_one(&mut x, "rsyslog"), Rule::OwnedDir);
    // A directory named after the package, with no unit at all.
    x.list("landscape-common", &["/usr/bin/landscape-sysinfo"]);
    x.tree.dir("/var/lib/landscape-common", 108, 0o755);
    assert_eq!(judge_one(&mut x, "landscape-common"), Rule::OwnedDir);
    // A listed path in another package's user's directory.
    x.list(
        "packagekit",
        &[
            "/var/lib/polkit-1",
            "/var/lib/polkit-1/localauthority",
            "/var/lib/polkit-1/localauthority/10-vendor.d",
            "/var/lib/polkit-1/localauthority/10-vendor.d/x.pkla",
        ],
    );
    x.tree
        .dir("/var/lib/polkit-1", 995, 0o700)
        .dir("/var/lib/polkit-1/localauthority", 995, 0o700);
    assert_eq!(judge_one(&mut x, "packagekit"), Rule::OwnedDir);
    // Root's 0700 directory instead: what is below cannot be told.
    x.tree = FakeTree::usual();
    x.tree
        .dir("/var/lib/polkit-1", 0, 0o700)
        .deny("/var/lib/polkit-1");
    assert_eq!(judge_one(&mut x, "packagekit"), Rule::Unreadable);
}

#[test]
fn unreadable() {
    let mut x = Fx::new("j-unreadable");
    x.list("openssl", &["/usr/bin/openssl"]);
    assert_eq!(judge_one(&mut x, "openssl"), Rule::NoState);
    // The source name is not known.
    assert_eq!(
        judge_all(&mut x, &[], &[("openssl", None)]),
        [Rule::Unreadable]
    );
    // Not installed, or installed for another architecture only; no
    // status database.
    let db = Status::parse(
        b"Package: openssl\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1.0-1\n\n\
          Package: libfoo1\nStatus: install ok installed\nArchitecture: i386\nVersion: 1.0-1\n\n\
          Package: half\nStatus: install ok half-configured\nArchitecture: amd64\nVersion: 1.0-1\n\n",
    )
    .unwrap();
    x.list("libfoo1", &["/usr/lib/libfoo.so.1"]);
    x.list("half", &["/usr/bin/half"]);
    let pk = [
        ("openssl", Some("openssl")),
        ("libfoo1", Some("foo")),
        ("half", Some("half")),
    ];
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &pk),
        [Rule::Unreadable; 3]
    );
    assert_eq!(judge_status(&mut x, None, &[], &pk), [Rule::Unreadable; 3]);
    // No file list.
    assert_eq!(judge_one(&mut x, "nolist"), Rule::Unreadable);
    // More units than the limit (the systemd package).
    let lines: Vec<String> = (0..110)
        .map(|i| format!("{SVC}systemd-part{i}.service"))
        .collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    x.list("systemd", &lines);
    assert_eq!(judge_one(&mut x, "systemd"), Rule::Unreadable);
    // systemd cannot be asked.
    service(&mut x, "sshd", "ssh.service", root_unit());
    assert_eq!(judge_one(&mut x, "sshd"), Rule::NoState);
    x.bus.fail = Some("user");
    assert_eq!(judge_one(&mut x, "sshd"), Rule::Unreadable);
    x.bus.fail = None;
    x.bus.uid = Ok(1000);
    assert_eq!(judge_one(&mut x, "sshd"), Rule::Unreadable);
    x.bus.uid = Ok(0);
    // A unit's user that is in no passwd file.
    service(&mut x, "ldapd", "ldapd.service", user_unit("ldap-only"));
    assert_eq!(judge_one(&mut x, "ldapd"), Rule::Unreadable);
    // A ReadWritePaths value that cannot be read.
    service(
        &mut x,
        "rwodd",
        "rwodd.service",
        root_unit().rw("/var/lib/../etc"),
    );
    assert_eq!(judge_one(&mut x, "rwodd"), Rule::Unreadable);
    // /var/lib moved behind a link: nothing below it can be told.
    x.tree.put("/var/lib", Kind::Link, 0, 0o777);
    assert_eq!(judge_one(&mut x, "openssl"), Rule::Unreadable);
}

/// A package whose error flag is not `ok` counts as not installed,
/// whatever its package state; the wanted state does not matter.
#[test]
fn a_package_dpkg_flagged_is_not_installed() {
    let mut x = Fx::new("j-flag");
    let names = ["good", "held", "going", "flagged", "caps", "last"];
    for n in names {
        x.list(n, &["/usr/bin/tool"]);
    }
    let text = "Package: good\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n\n\
        Package: held\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1.0-1\n\n\
        Package: going\nStatus:  deinstall\tok  installed \nArchitecture: amd64\nVersion: 1.0-1\n\n\
        Package: flagged\nStatus: install reinstreq installed\nArchitecture: amd64\nVersion: 1.0-1\n\
        Description: a tool\n Status: install ok installed\n\n\
        package: caps\nSTATUS: install ok installed\narchitecture: amd64\nVersion: 1.0-1\n\n\
        Package: last\nArchitecture: amd64\nVersion: 1.0-1\nStatus: install ok installed";
    let status = Status::parse(text.as_bytes()).unwrap();
    for (n, want) in [
        ("good", true),
        ("held", true),
        ("going", true),
        ("flagged", false),
        ("caps", true),
        ("last", true),
        ("absent", false),
    ] {
        assert_eq!(status.installed(n, "amd64"), want, "{n}");
        assert!(!status.installed(n, "i386"), "{n}");
    }
    let pk: Vec<(&str, Option<&str>)> = names.iter().map(|n| (*n, Some(*n))).collect();
    assert_eq!(
        judge_status(&mut x, Some(&status), &[], &pk),
        [
            Rule::NoState,
            Rule::NoState,
            Rule::NoState,
            Rule::Unreadable,
            Rule::NoState,
            Rule::NoState
        ]
    );
    // Its facts are not read at all, and a name of the list still
    // holds.
    x.tree.steps.clear();
    let flagged = "Package: postfix\nStatus: install reinstreq installed\nArchitecture: amd64\nVersion: 1.0-1\n\n\
        Package: tool\nStatus: hold reinstreq installed\nArchitecture: amd64\nVersion: 1.0-1\n\n";
    let status = Status::parse(flagged.as_bytes()).unwrap();
    x.list("postfix", &["/usr/sbin/postfix"]);
    x.list("tool", &["/usr/bin/tool"]);
    assert_eq!(
        judge_status(
            &mut x,
            Some(&status),
            &[],
            &[("postfix", Some("postfix")), ("tool", Some("tool"))]
        ),
        [Rule::Listed, Rule::Unreadable]
    );
    assert!(x.tree.steps.is_empty());
    // Bytes that are not a status database give no status.
    assert!(Status::parse(b"Package: x\nStatus: install ok\n\n").is_none());
    assert!(flag_ok(b"").is_empty());
    assert!(flag_ok(b"Package: x\nArchitecture: amd64\n\n").is_empty());
    // A field named twice, or a value that is not UTF-8, leaves the
    // stanza out (the status parser refuses such a file anyway).
    assert!(flag_ok(
        b"Package: x\nStatus: install reinstreq installed\nStatus: install ok installed\nArchitecture: amd64\n\n"
    )
    .is_empty());
    assert!(
        flag_ok(b"Package: x\nStatus: install ok installed\nArchitecture: \xff\n\n").is_empty()
    );
}

/// Facts nobody read are never "not": the default, the facts of a
/// package that was not read, and facts cut short by the limits.
#[test]
fn facts_that_are_not_complete_are_never_not() {
    let unknown = |f: &PackageFacts| rule("libplain1", Some("plain"), &[], f);
    assert!(!PackageFacts::default().complete);
    assert_eq!(unknown(&PackageFacts::default()), Rule::Unreadable);
    assert!(!PackageFacts::unread().complete);
    assert_eq!(unknown(&PackageFacts::unread()), Rule::Unreadable);
    let read = PackageFacts {
        complete: true,
        ..PackageFacts::default()
    };
    assert_eq!(unknown(&read), Rule::NoState);
    let listed = PackageFacts {
        listed_data: true,
        ..read
    };
    assert_eq!(unknown(&listed), Rule::StaticDir);
    assert_eq!(
        unknown(&PackageFacts {
            complete: false,
            ..listed
        }),
        Rule::Unreadable
    );
    // Holding is still seen in facts that are not complete.
    assert_eq!(
        unknown(&PackageFacts {
            owned_dir: true,
            ..PackageFacts::default()
        }),
        Rule::OwnedDir
    );
    // What the reader gives: complete only when read to the end.
    let mut x = Fx::new("j-complete");
    x.list("libplain1", &["/usr/lib/libplain.so.1"]);
    assert!(x.read("libplain1").complete);
    assert!(!x.read("nolist").complete);
    x.times = vec![Duration::ZERO, MAX_TIME];
    let cut = x.read("libplain1");
    assert!(!cut.complete && cut.unreadable);
    x.times = vec![MAX_TIME];
    assert_eq!(x.read("libplain1"), PackageFacts::unread());
    x.times = vec![Duration::ZERO];
    x.limits.looks = 3;
    let over = x.read("libplain1");
    assert!(!over.complete && over.unreadable);
}

#[test]
fn no_rule_applies_is_unreadable() {
    let mut x = Fx::new("j-norule");
    // Only a directory named after the package, root's, made by a
    // maintainer script; nothing listed, nothing that runs (nginx).
    x.list("nginx", &["/usr/sbin/nginx"]);
    x.tree.dir("/var/lib/nginx", 0, 0o755);
    assert_eq!(judge_one(&mut x, "nginx"), Rule::Unreadable);
    // A root unit that may write all of /var, and nothing else.
    service(&mut x, "wide", "wide.service", root_unit().rw("/var"));
    assert_eq!(judge_one(&mut x, "wide"), Rule::Unreadable);
    service(&mut x, "wide", "wide.service", root_unit().rw("-/"));
    assert_eq!(judge_one(&mut x, "wide"), Rule::Unreadable);
    // Nothing runs, and a listed file is another user's (not a
    // directory of theirs).
    x.list("filey", &["/var/lib/filey-data/db"]);
    x.tree
        .dir("/var/lib/filey-data", 0, 0o755)
        .file("/var/lib/filey-data/db", 104, 0o600);
    assert_eq!(judge_one(&mut x, "filey"), Rule::Unreadable);
}

#[test]
fn unit_unread() {
    let mut x = Fx::new("j-unread");
    // A unit the package itself ships masked (sudo).
    service(&mut x, "sudo", "sudo.service", root_unit().load("masked"));
    assert_eq!(judge_one(&mut x, "sudo"), Rule::UnitUnread);
    x.bus.units.clear();
    assert_eq!(judge_one(&mut x, "sudo"), Rule::UnitUnread);
    // Changed and not reloaded.
    service(
        &mut x,
        "edited",
        "edited.service",
        FakeUnit {
            reload: true,
            ..root_unit()
        },
    );
    assert_eq!(judge_one(&mut x, "edited"), Rule::UnitUnread);
    // A template with no loaded instance, before the storage tools'
    // rule and never "no unit".
    x.list(
        "lxd-installer",
        &["/usr/lib/systemd/system/lxd-installer@.service"],
    );
    x.list("e2fsprogs", &["/usr/lib/systemd/system/e2scrub@.service"]);
    assert_eq!(
        judge_all(
            &mut x,
            &[],
            &[
                ("lxd-installer", Some("lxd-installer")),
                ("e2fsprogs", Some("e2fsprogs"))
            ]
        ),
        [Rule::UnitUnread; 2]
    );
    // Once an instance is loaded, it is read.
    x.bus
        .unit("lxd-installer@1.service", user_unit("man").state_dir("lxd"));
    assert_eq!(judge_one(&mut x, "lxd-installer"), Rule::ServiceAccount);
    // Unreadable comes before it.
    x.list(
        "both",
        &[
            "/usr/lib/systemd/system/both@.service",
            "/var/lib/both-gone",
        ],
    );
    assert_eq!(judge_one(&mut x, "both"), Rule::Unreadable);
}

#[test]
fn unusual_path() {
    let mut x = Fx::new("j-unusual");
    for line in ["/srv/app/data", "/home/app/.profile", "/root/.apprc"] {
        x.list("app", &[line]);
        x.tree.dir("/srv/app", 0, 0o755);
        x.tree.file("/srv/app/data", 0, 0o644);
        assert_eq!(judge_one(&mut x, "app"), Rule::UnusualPath, "{line}");
    }
    // Before the rules of the units.
    x.list(
        "app",
        &["/srv/app/data", "/usr/lib/systemd/system/app.service"],
    );
    x.bus.unit("app.service", user_unit("man"));
    assert_eq!(judge_one(&mut x, "app"), Rule::UnusualPath);
}

#[test]
fn off_snapshot_state() {
    let mut x = Fx::new("j-storage");
    for name in OFF_SNAPSHOT_TOOLS {
        let name = name.trim_end_matches('*');
        x.list(name, &["/usr/sbin/tool"]);
        assert_eq!(judge_one(&mut x, name), Rule::OffSnapshotState, "{name}");
    }
    // By prefix, and by the source name (the libraries too).
    x.list("cryptsetup-bin", &["/usr/sbin/cryptsetup"]);
    x.list("libdevmapper1.02.1", &["/usr/lib/libdevmapper.so.1.02.1"]);
    x.list("lvm2-like", &["/usr/sbin/tool"]);
    assert_eq!(
        judge_all(
            &mut x,
            &[],
            &[
                ("cryptsetup-bin", Some("cryptsetup")),
                ("libdevmapper1.02.1", Some("lvm2")),
                ("lvm2-like", Some("lvm2-like")),
            ]
        ),
        [
            Rule::OffSnapshotState,
            Rule::OffSnapshotState,
            Rule::NoState
        ]
    );
    // Before the other rules of the facts.
    x.list(
        "mdadm",
        &[
            "/usr/lib/systemd/system/mdmonitor.service",
            "/etc/cron.d/mdadm",
        ],
    );
    x.bus.unit("mdmonitor.service", user_unit("man"));
    assert_eq!(judge_one(&mut x, "mdadm"), Rule::OffSnapshotState);
}

/// The binary packages of the storage tools and the source each is
/// built from, as the package index of Ubuntu 24.04 names them: every
/// one is caught, by its own name or by its source name, and so are the
/// libraries and daemons built from the same source.
#[test]
fn the_storage_tools_are_caught_by_binary_or_source_name() {
    let caught = [
        ("lvm2", "lvm2"),
        ("dmeventd", "lvm2"),
        ("dmsetup", "lvm2"),
        ("libdevmapper1.02.1", "lvm2"),
        ("libdevmapper-event1.02.1", "lvm2"),
        ("liblvm2cmd2.03", "lvm2"),
        ("thin-provisioning-tools", "thin-provisioning-tools"),
        ("mdadm", "mdadm"),
        ("cryptsetup", "cryptsetup"),
        ("cryptsetup-bin", "cryptsetup"),
        ("cryptsetup-initramfs", "cryptsetup"),
        ("libcryptsetup12", "cryptsetup"),
        ("open-iscsi", "open-iscsi"),
        ("multipath-tools", "multipath-tools"),
        ("multipath-tools-boot", "multipath-tools"),
        ("kpartx", "multipath-tools"),
        ("xfsprogs", "xfsprogs"),
        ("e2fsprogs", "e2fsprogs"),
        ("libext2fs2t64", "e2fsprogs"),
        ("btrfs-progs", "btrfs-progs"),
        ("nvme-cli", "nvme-cli"),
        ("zfsutils-linux", "zfs-linux"),
        ("zfs-zed", "zfs-linux"),
        ("zfs-initramfs", "zfs-linux"),
        ("zfs-dkms", "zfs-linux"),
        ("libzfs4linux", "zfs-linux"),
        ("libzpool5linux", "zfs-linux"),
        ("libnvpair3linux", "zfs-linux"),
        ("libuutil3linux", "zfs-linux"),
        ("parted", "parted"),
        ("libparted2t64", "parted"),
        ("gdisk", "gdisk"),
        ("gdisk", "gptfdisk"),
        ("fdisk", "util-linux"),
        ("libfdisk1", "util-linux"),
        ("dosfstools", "dosfstools"),
    ];
    let read = PackageFacts {
        complete: true,
        ..PackageFacts::default()
    };
    for (binary, source) in caught {
        assert_eq!(
            rule(binary, Some(source), &[], &read),
            Rule::OffSnapshotState,
            "{binary} of {source}"
        );
    }
    // The source of fdisk is not on the list: what else it builds is
    // judged by its own facts.
    for binary in [
        "util-linux",
        "mount",
        "libuuid1",
        "uuid-runtime",
        "libblkid1",
    ] {
        assert_eq!(
            rule(binary, Some("util-linux"), &[], &read),
            Rule::NoState,
            "{binary}"
        );
    }
    // Every name the list had before is still on it.
    for name in [
        "lvm2",
        "dmeventd",
        "dmsetup",
        "thin-provisioning-tools",
        "mdadm",
        "cryptsetup*",
        "open-iscsi",
        "multipath-tools*",
        "kpartx",
        "xfsprogs",
        "e2fsprogs",
        "btrfs-progs",
        "nvme-cli",
        "zfsutils-linux",
        "parted",
        "gdisk",
        "fdisk",
    ] {
        assert!(OFF_SNAPSHOT_TOOLS.contains(&name), "{name}");
    }
}

#[test]
fn account_no_state() {
    let mut x = Fx::new("j-nostate");
    // Homes at `/` and below /var/cache (polkitd, man-db).
    service(&mut x, "polkitd", "polkit.service", user_unit("polkitd"));
    service(&mut x, "man-db", "man-db.service", user_unit("man"));
    assert_eq!(
        judge_all(
            &mut x,
            &[],
            &[("polkitd", Some("policykit-1")), ("man-db", Some("man-db"))]
        ),
        [Rule::AccountNoState; 2]
    );
    // May write all of /var: still no place that was found.
    x.bus
        .unit("polkit.service", user_unit("polkitd").rw("/var"));
    assert_eq!(judge_one(&mut x, "polkitd"), Rule::AccountNoState);
    // A second unit of root's does not change it.
    x.list(
        "polkitd",
        &[
            "/usr/lib/systemd/system/polkit.service",
            "/usr/lib/systemd/system/polkit-helper.service",
        ],
    );
    x.bus.unit("polkit-helper.service", root_unit());
    assert_eq!(judge_one(&mut x, "polkitd"), Rule::AccountNoState);
}

#[test]
fn root_service_state() {
    let mut x = Fx::new("j-rootstate");
    // A listed path below a data location (dpkg, nginx-common).
    x.list(
        "dpkg",
        &[
            "/var/lib/dpkg",
            "/usr/lib/systemd/system/dpkg-db-backup.service",
        ],
    );
    x.tree.dir("/var/lib/dpkg", 0, 0o755);
    x.bus.unit("dpkg-db-backup.service", root_unit());
    assert_eq!(judge_one(&mut x, "dpkg"), Rule::RootServiceState);
    // A search-name directory (cron's spool).
    service(&mut x, "cron", "cron.service", root_unit());
    x.tree.dir("/var/spool/cron", 0, 0o755);
    assert_eq!(judge_one(&mut x, "cron"), Rule::RootServiceState);
    // StateDirectory (bolt), ReadWritePaths below a data location.
    service(
        &mut x,
        "bolt",
        "bolt.service",
        root_unit().state_dir("boltd"),
    );
    assert_eq!(judge_one(&mut x, "bolt"), Rule::RootServiceState);
    service(
        &mut x,
        "rooty",
        "rooty.service",
        root_unit().rw("-/var/lib/rooty-data"),
    );
    assert_eq!(judge_one(&mut x, "rooty"), Rule::RootServiceState);
    // A directory named after the source (found because the package
    // runs something).
    service(&mut x, "udev", "systemd-udevd.service", root_unit());
    x.tree.dir("/var/lib/systemd", 0, 0o755);
    assert_eq!(
        judge_all(&mut x, &[], &[("udev", Some("systemd"))]),
        [Rule::RootServiceState]
    );
}

#[test]
fn scheduled_state() {
    let mut x = Fx::new("j-scheduled");
    // cron files and a spool (cron-daemon-common).
    x.list(
        "cron-daemon-common",
        &["/etc/cron.d/e2scrub_all", "/var/spool/cron"],
    );
    x.tree.dir("/var/spool/cron", 0, 0o755);
    assert_eq!(
        judge_one(&mut x, "cron-daemon-common"),
        Rule::ScheduledState
    );
    // Whether or not there is a place for state: a user unit, a udev
    // rule, a timer alone.
    for line in [
        "/usr/lib/systemd/user/gpg-agent.service",
        "/usr/lib/udev/rules.d/60-x.rules",
        "/usr/lib/systemd/system/x.timer",
    ] {
        x.list("sched", &[line]);
        assert_eq!(judge_one(&mut x, "sched"), Rule::ScheduledState, "{line}");
    }
    // An init script only, and a directory its maintainer script made:
    // never "not".
    x.list("oldd", &["/etc/init.d/oldd"]);
    x.tree.dir("/var/lib/oldd", 0, 0o755);
    assert_eq!(judge_one(&mut x, "oldd"), Rule::ScheduledState);
    x.tree.dir("/var/lib/oldd", 120, 0o755);
    assert_eq!(judge_one(&mut x, "oldd"), Rule::OwnedDir);
}

#[test]
fn owned_cache() {
    let mut x = Fx::new("j-cache");
    x.tree.dir("/var/cache", 0, 0o755);
    // A library, and root's unit with no place for state: "not" until a
    // cache entry of their name belongs to another user.
    x.list("libplain1", &["/usr/lib/libplain.so.1"]);
    service(&mut x, "pollinate", "pollinate.service", root_unit());
    x.tree
        .dir("/var/cache/libplain1", 0, 0o755)
        .dir("/var/cache/pollinate", 0, 0o755);
    assert_eq!(judge_one(&mut x, "libplain1"), Rule::NoState);
    assert_eq!(judge_one(&mut x, "pollinate"), Rule::NoState);
    x.tree
        .dir("/var/cache/libplain1", 104, 0o755)
        .dir("/var/cache/pollinate", 104, 0o755);
    assert_eq!(judge_one(&mut x, "libplain1"), Rule::OwnedCache);
    assert_eq!(judge_one(&mut x, "pollinate"), Rule::OwnedCache);
    // Static directories of root's are not "not" with it either.
    x.list("git", &["/usr/bin/git", "/var/lib/git"]);
    x.tree.dir("/var/lib/git", 0, 0o755);
    assert_eq!(judge_one(&mut x, "git"), Rule::StaticDir);
    x.tree.file("/var/cache/git", 1000, 0o644);
    assert_eq!(judge_one(&mut x, "git"), Rule::OwnedCache);
    // The other rules come first.
    service(&mut x, "pollinate", "pollinate.service", user_unit("man"));
    assert_eq!(judge_one(&mut x, "pollinate"), Rule::AccountNoState);
    // A cache entry that cannot be told is unreadable.
    x.tree.put("/var/cache/libplain1", Kind::Link, 0, 0o777);
    assert_eq!(judge_one(&mut x, "libplain1"), Rule::Unreadable);
}

#[test]
fn no_state() {
    let mut x = Fx::new("j-none");
    x.list("openssl", &["/usr/bin/openssl", "/etc/ssl/openssl.cnf"]);
    x.list("libssl3t64", &["/usr/lib/x86_64-linux-gnu/libssl.so.3"]);
    x.list("libc6", &["/usr/lib/x86_64-linux-gnu/libc.so.6"]);
    // Root's units with no place for state (openssh-server, cloud-init).
    service(&mut x, "openssh-server", "ssh.service", root_unit());
    service(
        &mut x,
        "cloud-init",
        "cloud-init.service",
        root_unit().rw("/var/log/cloud-init").rw("/run/cloud-init"),
    );
    // A library of a source whose directory exists (libsystemd0).
    x.list(
        "libsystemd0",
        &["/usr/lib/x86_64-linux-gnu/libsystemd.so.0"],
    );
    x.tree.dir("/var/lib/systemd", 0, 0o755);
    assert_eq!(
        judge_all(
            &mut x,
            &[],
            &[
                ("openssl", Some("openssl")),
                ("libssl3t64", Some("openssl")),
                ("libc6", Some("glibc")),
                ("openssh-server", Some("openssh")),
                ("cloud-init", Some("cloud-init")),
                ("libsystemd0", Some("systemd")),
            ]
        ),
        [Rule::NoState; 6]
    );
    // A root unit with a timer beside it is still read by its unit.
    x.list(
        "openssh-server",
        &[
            "/usr/lib/systemd/system/ssh.service",
            "/usr/lib/systemd/system/ssh.socket",
        ],
    );
    assert_eq!(judge_one(&mut x, "openssh-server"), Rule::NoState);
}

#[test]
fn static_dir() {
    let mut x = Fx::new("j-static");
    x.list("git", &["/usr/bin/git", "/var/lib/git"]);
    x.tree.dir("/var/lib/git", 0, 0o755);
    assert_eq!(judge_one(&mut x, "git"), Rule::StaticDir);
    x.list(
        "ucf",
        &["/var/lib/ucf", "/var/lib/ucf/cache", "/usr/bin/ucf"],
    );
    x.tree
        .dir("/var/lib/ucf", 0, 0o755)
        .dir("/var/lib/ucf/cache", 0, 0o755);
    assert_eq!(judge_one(&mut x, "ucf"), Rule::StaticDir);
    // A search-name directory the list does not name, root's alone,
    // beside the listed one: something made it after the unpack, so
    // the package cannot be told about.
    for place in ["/var/spool/git", "/srv/git", "/var/opt/git"] {
        x.tree.dir(place, 0, 0o755);
        assert_eq!(judge_one(&mut x, "git"), Rule::Unreadable, "{place}");
        x.tree = FakeTree::usual();
        x.tree.dir("/var/lib/git", 0, 0o755);
    }
    // By the source name and the unversioned names too (a package that
    // lists a data path is searched for by them).
    x.tree.dir("/var/lib/gitsrc", 0, 0o755);
    assert_eq!(
        judge_all(&mut x, &[], &[("git", Some("gitsrc-2"))]),
        [Rule::Unreadable]
    );
    assert_eq!(
        judge_all(&mut x, &[], &[("git", Some("other"))]),
        [Rule::StaticDir]
    );
    // The same directory named by the list is static.
    x.list("git", &["/usr/bin/git", "/var/lib/git", "/var/lib/gitsrc"]);
    assert_eq!(
        judge_all(&mut x, &[], &[("git", Some("gitsrc-2"))]),
        [Rule::StaticDir]
    );
    x.list("git", &["/usr/bin/git", "/var/lib/git"]);
    x.tree = FakeTree::usual();
    x.tree.dir("/var/lib/git", 0, 0o755);
    // With something that runs, a unit, another owner, a wider mode or
    // a link, it is not.
    x.list("git", &["/var/lib/git", "/etc/cron.daily/git"]);
    assert_eq!(judge_one(&mut x, "git"), Rule::ScheduledState);
    x.list(
        "git",
        &["/var/lib/git", "/usr/lib/systemd/system/git-daemon.service"],
    );
    x.bus.unit("git-daemon.service", root_unit());
    assert_eq!(judge_one(&mut x, "git"), Rule::RootServiceState);
    x.list("git", &["/usr/bin/git", "/var/lib/git"]);
    x.tree.dir("/var/lib/git", 1000, 0o755);
    assert_eq!(judge_one(&mut x, "git"), Rule::OwnedDir);
    x.tree.dir("/var/lib/git", 0, 0o775);
    assert_eq!(judge_one(&mut x, "git"), Rule::Unreadable);
    x.tree.put("/var/lib/git", Kind::Link, 0, 0o777);
    assert_eq!(judge_one(&mut x, "git"), Rule::Unreadable);
}

#[test]
fn the_limits_of_a_judgement() {
    let mut x = Fx::new("j-limits");
    service(&mut x, "aa", "aa.service", root_unit());
    service(&mut x, "bb", "bb.service", root_unit());
    x.list("lib", &["/usr/lib/lib.so"]);
    x.list("postfix", &["/usr/sbin/postfix"]);
    let pk = [
        ("aa", Some("aa")),
        ("bb", Some("bb")),
        ("lib", Some("lib")),
        ("postfix", Some("postfix")),
    ];
    assert_eq!(
        judge_all(&mut x, &[], &pk),
        [Rule::NoState, Rule::NoState, Rule::NoState, Rule::Listed]
    );
    // The D-Bus calls run out in the second package: it and every one
    // after it is unreadable (a listed name still holds).
    x.limits.bus_calls = 10;
    assert_eq!(
        judge_all(&mut x, &[], &pk),
        [
            Rule::NoState,
            Rule::Unreadable,
            Rule::Unreadable,
            Rule::Listed
        ]
    );
    // The time is over before the first.
    x.limits.bus_calls = 2048;
    x.times = vec![MAX_TIME];
    assert_eq!(
        judge_all(&mut x, &[], &pk),
        [
            Rule::Unreadable,
            Rule::Unreadable,
            Rule::Unreadable,
            Rule::Listed
        ]
    );
    // It runs out during the first.
    x.times = vec![
        Duration::ZERO,
        Duration::ZERO,
        Duration::from_secs(29),
        Duration::from_secs(30),
    ];
    assert_eq!(
        judge_all(&mut x, &[], &pk)[..3],
        [Rule::Unreadable, Rule::Unreadable, Rule::Unreadable]
    );
}

#[test]
fn one_rule_for_each_package_in_order_and_never_not_ready() {
    let mut x = Fx::new("j-order");
    x.list("openssl", &["/usr/bin/openssl"]);
    service(&mut x, "sudo", "sudo.service", root_unit().load("masked"));
    let pk = [
        ("sudo", Some("sudo")),
        ("openssl", Some("openssl")),
        ("nolist", Some("nolist")),
        ("sudo", Some("sudo")),
    ];
    let rules = judge_all(&mut x, &[], &pk[..3]);
    assert_eq!(rules, [Rule::UnitUnread, Rule::NoState, Rule::Unreadable]);
    assert!(judge_all(&mut x, &[], &[]).is_empty());
    // Read again each time: a change on the host is seen.
    x.bus.unit("sudo.service", root_unit());
    assert_eq!(judge_all(&mut x, &[], &pk[..1]), [Rule::NoState]);
}

/// A dpkg status entry of an installed package built from `source`.
fn built_from(name: &str, arch: &str, source: &str) -> String {
    format!(
        "Package: {name}\nStatus: install ok installed\nArchitecture: {arch}\nSource: {source}\nVersion: 1.0-1\n\n"
    )
}

/// The host of the util-linux packages: the library `libuuid1` holds
/// nothing itself; `uuid-runtime`, built from the same source, runs a
/// daemon as its own user with a place for its state.
fn util_linux(tag: &str) -> (Fx, String) {
    let mut x = Fx::new(tag);
    x.list("libuuid1", &["/usr/lib/x86_64-linux-gnu/libuuid.so.1"]);
    x.list(
        "uuid-runtime",
        &[
            "/usr/sbin/uuidd",
            "/usr/lib/systemd/system/uuidd.service",
            "/usr/lib/systemd/system/uuidd.socket",
        ],
    );
    x.bus
        .unit("uuidd.service", user_unit("uuidd").rw("/var/lib/libuuid"));
    x.list("util-linux", &["/usr/bin/lsblk"]);
    x.list("mount", &["/usr/bin/mount"]);
    x.list("openssl", &["/usr/bin/openssl"]);
    let status = [
        built_from("libuuid1", "amd64", "util-linux"),
        built_from("uuid-runtime", "amd64", "util-linux"),
        built_from("mount", "amd64", "util-linux (2.39.3-9ubuntu6)"),
        // No Source field: the source has the binary's name.
        installed("util-linux"),
        installed("openssl"),
    ]
    .concat();
    (x, status)
}

/// A transaction that upgrades only libuuid1 lands on the answer of
/// uuid-runtime, the installed package of the same source that keeps
/// state as its own user: `service_account`, so it waits for a person.
#[test]
fn a_library_is_judged_with_the_daemon_of_its_source() {
    let (mut x, status) = util_linux("j-sibling");
    let db = Status::parse(status.as_bytes()).unwrap();
    let lib = [("libuuid1", Some("util-linux"))];
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &lib),
        [Rule::ServiceAccount]
    );
    // By its own facts alone the library holds nothing: without the
    // daemon installed it is "not".
    let alone = [
        built_from("libuuid1", "amd64", "util-linux"),
        built_from("mount", "amd64", "util-linux"),
        installed("util-linux"),
        installed("openssl"),
    ]
    .concat();
    let alone = Status::parse(alone.as_bytes()).unwrap();
    assert_eq!(
        judge_status(&mut x, Some(&alone), &[], &lib),
        [Rule::NoState]
    );
    // A daemon that is in the transaction is judged as itself, and the
    // library by the siblings left: nothing is carried over twice.
    assert_eq!(
        judge_status(
            &mut x,
            Some(&db),
            &[],
            &[
                ("libuuid1", Some("util-linux")),
                ("uuid-runtime", Some("util-linux")),
            ]
        ),
        [Rule::NoState, Rule::ServiceAccount]
    );
    // A package of another source is not touched by it.
    assert_eq!(
        judge_status(
            &mut x,
            Some(&db),
            &[],
            &[
                ("openssl", Some("openssl")),
                ("libuuid1", Some("util-linux")),
            ]
        ),
        [Rule::NoState, Rule::ServiceAccount]
    );
    // The source dpkg's status names for the installed library counts
    // too, when the one given with the package is another or none.
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &[("libuuid1", Some("renamed"))]),
        [Rule::ServiceAccount]
    );
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &[("libuuid1", None)]),
        [Rule::ServiceAccount]
    );
    // The binary package named like the source is a sibling as well.
    x.list(
        "util-linux",
        &["/usr/bin/lsblk", "/usr/lib/systemd/system/fstrim.service"],
    );
    x.bus
        .unit("fstrim.service", root_unit().state_dir("fstrim"));
    assert_eq!(
        judge_status(&mut x, Some(&alone), &[], &lib),
        [Rule::RootServiceState]
    );
}

/// The stricter answer wins: holds before unknown before not. A sibling
/// never makes an answer milder, and one equally strict leaves the
/// package its own rule.
#[test]
fn the_strictest_answer_of_a_package_and_its_siblings_wins() {
    let mut x = Fx::new("j-strict");
    x.list("libapp1", &["/usr/lib/libapp.so.1"]);
    x.list("app-tools", &["/usr/bin/app"]);
    x.list("app-cron", &["/etc/cron.d/app"]);
    service(&mut x, "app-daemon", "appd.service", user_unit("man"));
    x.tree.dir("/var/lib/appd", 6, 0o750);
    let status = |names: &[&str]| {
        let text: String = names
            .iter()
            .map(|n| built_from(n, "amd64", "app"))
            .collect();
        Status::parse(text.as_bytes()).unwrap()
    };
    let lib = [("libapp1", Some("app"))];
    // Not, with a sibling that is not.
    let db = status(&["libapp1", "app-tools"]);
    assert_eq!(judge_status(&mut x, Some(&db), &[], &lib), [Rule::NoState]);
    // Unknown beats not.
    let db = status(&["libapp1", "app-tools", "app-cron"]);
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &lib),
        [Rule::ScheduledState]
    );
    // Holds beats unknown, whatever the order of the names.
    let db = status(&["libapp1", "app-tools", "app-cron", "app-daemon"]);
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &lib),
        [Rule::ServiceAccount]
    );
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &[("app-cron", Some("app"))]),
        [Rule::ServiceAccount]
    );
    // A package that is unknown itself keeps its own rule beside an
    // unknown sibling, and one that holds keeps its own beside any.
    let db = status(&["libapp1", "app-tools", "app-cron", "nolist"]);
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &[("app-cron", Some("app"))]),
        [Rule::ScheduledState]
    );
    let db = status(&["app-daemon", "app-cron", "postfix"]);
    x.list("postfix", &["/usr/sbin/postfix"]);
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &[("app-daemon", Some("app"))]),
        [Rule::ServiceAccount]
    );
    // A sibling on the fixed list or declared by root holds by its
    // name.
    let db = status(&["libapp1", "postfix"]);
    assert_eq!(judge_status(&mut x, Some(&db), &[], &lib), [Rule::Listed]);
    let db = status(&["libapp1", "app-tools"]);
    assert_eq!(
        judge_status(&mut x, Some(&db), &["app-t*"], &lib),
        [Rule::Declared]
    );
    // A sibling that is a storage tool.
    x.list("kpartx", &["/usr/sbin/kpartx"]);
    let db = status(&["libapp1", "kpartx"]);
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &lib),
        [Rule::OffSnapshotState]
    );
}

/// A sibling that cannot be read is unknown, never passed over: one
/// dpkg flagged, one with no file list, the same name installed for
/// another architecture, an installed package whose source dpkg's
/// status does not tell, and whatever the limits cut off.
#[test]
fn a_sibling_that_cannot_be_read_is_unknown() {
    let mut x = Fx::new("j-sibling-unread");
    x.list("libapp1", &["/usr/lib/libapp.so.1"]);
    x.list("app-tools", &["/usr/bin/app"]);
    let lib = [("libapp1", Some("app"))];
    let base = built_from("libapp1", "amd64", "app");
    let judge = |x: &mut Fx, more: &str| {
        let db = Status::parse(format!("{base}{more}").as_bytes()).unwrap();
        judge_status(x, Some(&db), &[], &lib)
    };
    assert_eq!(
        judge(&mut x, &built_from("app-tools", "amd64", "app")),
        [Rule::NoState]
    );
    // Flagged by dpkg.
    assert_eq!(
        judge(
            &mut x,
            "Package: app-tools\nStatus: install reinstreq installed\nArchitecture: amd64\nSource: app\nVersion: 1.0-1\n\n"
        ),
        [Rule::Unreadable]
    );
    // No file list.
    assert_eq!(
        judge(&mut x, &built_from("app-gone", "amd64", "app")),
        [Rule::Unreadable]
    );
    // The library itself for another architecture, not upgraded, is a
    // sibling: its own list, `<name>:<arch>.list`, is the one read.
    assert_eq!(
        judge(&mut x, &built_from("libapp1", "i386", "app")),
        [Rule::NoState]
    );
    write(
        &x.dir.0.join("libapp1:i386.list"),
        "/.\n/usr/lib/i386-linux-gnu/libapp.so.1\n/etc/cron.d/app32\n",
    );
    assert_eq!(
        judge(&mut x, &built_from("libapp1", "i386", "app")),
        [Rule::ScheduledState]
    );
    // A sibling for all architectures.
    x.list("app-doc", &["/usr/share/doc/app/README"]);
    assert_eq!(
        judge(&mut x, &built_from("app-doc", "all", "app")),
        [Rule::NoState]
    );
    // A package of some other source: not a sibling, not read.
    x.tree.steps.clear();
    assert_eq!(
        judge(&mut x, &built_from("other-gone", "amd64", "other")),
        [Rule::NoState]
    );
    assert!(!x.tree.steps.iter().any(|s| s.ends_with("/other-gone")));
    // An installed package whose Source field cannot be read could be
    // built from any source: every package is unknown with it (or
    // holds, when its name is on a list).
    let odd = "Package: odd\nStatus: install ok installed\nArchitecture: amd64\nSource: not a source\nVersion: 1.0-1\n\n";
    assert_eq!(judge(&mut x, odd), [Rule::Unreadable]);
    let odd = "Package: postfix\nStatus: install ok installed\nArchitecture: amd64\nSource: not a source\nVersion: 1.0-1\n\n";
    assert_eq!(judge(&mut x, odd), [Rule::Listed]);
    // The time runs out after the library was read: the sibling is not.
    // (The clock is asked twice for a package with no unit.)
    x.times = vec![Duration::ZERO, Duration::ZERO, MAX_TIME];
    assert_eq!(
        judge(&mut x, &built_from("app-tools", "amd64", "app")),
        [Rule::Unreadable]
    );
    x.times = vec![Duration::ZERO, Duration::ZERO, Duration::ZERO, MAX_TIME];
    assert_eq!(
        judge(&mut x, &built_from("app-tools", "amd64", "app")),
        [Rule::Unreadable]
    );
    x.times = vec![Duration::ZERO];
    // More siblings than are read in one judgement: the rest are
    // unknown.
    let mut many = String::new();
    for i in 0..MAX_SIBLINGS {
        let name = format!("app-part{i:03}");
        x.list(&name, &["/usr/bin/part"]);
        many.push_str(&built_from(&name, "amd64", "app"));
    }
    assert_eq!(judge(&mut x, &many), [Rule::NoState]);
    x.list("app-zlast", &["/usr/bin/part"]);
    many.push_str(&built_from("app-zlast", "amd64", "app"));
    x.tree.steps.clear();
    assert_eq!(judge(&mut x, &many), [Rule::Unreadable]);
    assert!(!x.tree.steps.iter().any(|s| s.ends_with("/app-zlast")));
    // Without a status database nothing tells the siblings: every
    // package is unreadable already.
    assert_eq!(judge_status(&mut x, None, &[], &lib), [Rule::Unreadable]);
}

/// The architecture given with a package is the one the resolution
/// reports, as the package manager named it; the resolution does not
/// compare it with dpkg's status. The judge does: it looks the package
/// up in dpkg's status by exactly that name and architecture (`all`
/// for a package of every architecture, the architecture's name
/// otherwise), and reads `<name>:<arch>.list` when there is one (a
/// package installed for several architectures) and `<name>.list`
/// otherwise. An architecture dpkg's status does not have for the name
/// is not installed: were the package manager ever to spell one another
/// way, the package would be unknown, never "not".
#[test]
fn the_architecture_is_the_one_of_dpkg_s_status() {
    let mut x = Fx::new("j-arch");
    // For every architecture: `<name>.list`.
    x.list("tzdata", &["/usr/share/zoneinfo/UTC"]);
    // For one architecture among several possible: `<name>:<arch>.list`
    // only.
    write(
        &x.dir.0.join("libssl3t64:amd64.list"),
        "/.\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n",
    );
    // For one architecture, not co-installable: `<name>.list`.
    x.list("openssl", &["/usr/bin/openssl"]);
    let text = [
        built_from("tzdata", "all", "tzdata"),
        built_from("libssl3t64", "amd64", "openssl"),
        built_from("openssl", "amd64", "openssl"),
    ]
    .concat();
    let db = Status::parse(text.as_bytes()).unwrap();
    let mut judge = |name: &str, arch: &str, source: &str| {
        let subjects = [DataSubject {
            name: name.to_string(),
            arch: arch.to_string(),
            source: Some(source.to_string()),
        }];
        let passwd = x.dir.0.join("passwd");
        let mut session = x.session();
        let mut src = Sources {
            dpkg_info: &x.dir.0,
            dpkg_owner: me(),
            tree: &mut x.tree,
            tree_owner: 0,
            bus: &mut x.bus,
            passwd: &passwd,
        };
        judge_with(&mut src, &mut session, Some(&db), &[], &subjects)
    };
    assert_eq!(judge("tzdata", "all", "tzdata"), [Rule::NoState]);
    assert_eq!(judge("libssl3t64", "amd64", "openssl"), [Rule::NoState]);
    assert_eq!(judge("openssl", "amd64", "openssl"), [Rule::NoState]);
    // Another spelling of the architecture is another package: the
    // native name for a package of every architecture, `all` or another
    // architecture for a native one, or a name that is none.
    for (name, arch) in [
        ("tzdata", "amd64"),
        ("openssl", "all"),
        ("openssl", "i386"),
        ("libssl3t64", "x86_64"),
        ("libssl3t64", "AMD64"),
        ("libssl3t64", ""),
    ] {
        assert_eq!(
            judge(name, arch, "openssl"),
            [Rule::Unreadable],
            "{name}:{arch}"
        );
    }
}

/// A sibling is not read when the package holds data already.
#[test]
fn a_sibling_of_a_package_that_holds_is_not_read() {
    let mut x = Fx::new("j-sibling-skip");
    x.list("postfix", &["/usr/sbin/postfix"]);
    x.list("postfix-doc", &["/usr/share/doc/postfix/README"]);
    let text = [
        built_from("postfix", "amd64", "postfix"),
        built_from("postfix-doc", "all", "postfix"),
    ]
    .concat();
    let db = Status::parse(text.as_bytes()).unwrap();
    x.tree.steps.clear();
    assert_eq!(
        judge_status(&mut x, Some(&db), &[], &[("postfix", Some("postfix"))]),
        [Rule::Listed]
    );
    assert!(!x.tree.steps.iter().any(|s| s.ends_with("/postfix-doc")));
}

/// The judge of the real host makes at most `MAX_JUDGEMENTS` in any
/// `JUDGEMENT_WINDOW`: one more reads nothing and is unknown for every
/// package (a name on a list still holds), and an hour after the first
/// it judges again.
#[test]
fn the_host_judge_makes_only_so_many_judgements() {
    let d = tmp("j-pace");
    let root = d.0.join("root");
    for p in ["", "var", "var/lib", "var/cache"] {
        std::fs::create_dir_all(root.join(p)).unwrap();
        std::fs::set_permissions(root.join(p), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let info = d.0.join("info");
    std::fs::create_dir(&info).unwrap();
    std::fs::set_permissions(&info, std::fs::Permissions::from_mode(0o755)).unwrap();
    write(&info.join("openssl.list"), "/.\n/usr/bin/openssl\n");
    write(&info.join("postfix.list"), "/.\n/usr/sbin/postfix\n");
    let status = d.0.join("status");
    write(
        &status,
        &[installed("openssl"), installed("postfix")].concat(),
    );
    write(&d.0.join("passwd"), "root:x:0:0:root:/root:/bin/sh\n");
    let mut judge = HostDataJudge::new(status.clone(), info, me())
        .with_root(root, me(), d.0.join("passwd"))
        .with_declared(vec!["decl*".to_string()]);
    let subjects = [
        subject("openssl", Some("openssl")),
        subject("postfix", Some("postfix")),
        subject("declared", Some("declared")),
    ];
    let read = [Rule::NoState, Rule::Listed, Rule::Declared];
    let not_read = [Rule::Unreadable, Rule::Listed, Rule::Declared];
    let t0 = Instant::now();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    assert_eq!(MAX_JUDGEMENTS, 16);
    assert_eq!(JUDGEMENT_WINDOW, Duration::from_secs(3600));
    // Asking about no package is not a judgement.
    for _ in 0..100 {
        assert!(judge.judge_at(at(0), &[]).is_empty());
    }
    for i in 0..16 {
        assert_eq!(judge.judge_at(at(i * 60), &subjects), read, "{i}");
    }
    // The 17th within the hour reads nothing: the status file is not
    // even opened (removing it changes nothing).
    let moved = d.0.join("status.away");
    std::fs::rename(&status, &moved).unwrap();
    assert_eq!(judge.judge_at(at(16 * 60), &subjects), not_read);
    assert_eq!(judge.judge_at(at(3599), &subjects), not_read);
    std::fs::rename(&moved, &status).unwrap();
    // Refused judgements are not counted: an hour after the first, one
    // more is made, and only one.
    assert_eq!(judge.judge_at(at(3600), &subjects), read);
    assert_eq!(judge.judge_at(at(3601), &subjects), not_read);
    assert_eq!(judge.judge_at(at(3660), &subjects), read);
    // A clock that seems to go back does not open the window.
    assert_eq!(judge.judge_at(t0, &subjects), not_read);
    // The trait's call counts the same way.
    let mut fresh = judge.clone();
    fresh.recent.clear();
    for _ in 0..16 {
        assert_eq!(fresh.judge(&subjects), read);
    }
    assert_eq!(fresh.judge(&subjects), not_read);
}

/// Every combination of the facts: "not" is given only when nothing was
/// left unread, nothing runs as another user, nothing is another user's,
/// and the two "not" rules' own conditions hold. Stated here on its own,
/// not through `rule`.
#[test]
fn not_is_given_only_for_what_was_read_and_holds_nothing() {
    let mut not = 0;
    let mut seen = std::collections::BTreeSet::new();
    for bits in 0u32..(1 << 16) {
        for units in [0usize, 1, 3] {
            let b = |i: u32| bits & (1 << i) != 0;
            let f = PackageFacts {
                unreadable: b(0),
                unit_unread: b(1),
                unusual_path: b(2),
                units,
                runnable: b(3),
                account_unit: b(4),
                account_state: b(5),
                unit_state: b(6),
                unit_writes_above: b(7),
                listed_data: b(8),
                listed_not_root: b(9),
                owned_dir: b(10),
                search_dir: b(11),
                search_dir_owned: b(12),
                cache_owned: b(13),
                complete: b(14),
                search_dir_unlisted: b(15),
            };
            let r = rule("libplain1", Some("plain"), &[], &f);
            seen.insert(r.code());
            assert_ne!(r, Rule::NotReady);
            if r.verdict() != Verdict::Not {
                continue;
            }
            not += 1;
            assert!(
                f.complete
                    && !f.unreadable
                    && !f.unit_unread
                    && !f.unusual_path
                    && !f.account_unit
                    && !f.owned_dir
                    && !(f.account_unit && f.search_dir_owned)
                    && !f.listed_not_root
                    && !f.unit_state
                    && !f.unit_writes_above
                    && !f.account_state
                    && !f.search_dir_owned
                    && !f.cache_owned
                    && !f.search_dir_unlisted
                    && !(units == 0 && f.runnable),
                "{f:?} {r:?}"
            );
            match r {
                Rule::NoState => {
                    assert!(!f.listed_data && !f.search_dir, "{f:?}");
                    assert!(units == 0 || !f.unit_writes_above, "{f:?}");
                }
                Rule::StaticDir => assert!(f.listed_data && units == 0, "{f:?}"),
                _ => panic!("{r:?}"),
            }
            // With no source name, or a name of the lists, the same
            // facts are never "not".
            for (name, source) in [
                ("libplain1", None),
                ("postfix", Some("postfix")),
                ("libplain1", Some("bind9")),
                ("lvm2", Some("lvm2")),
                ("libplain1", Some("cryptsetup")),
            ] {
                assert_ne!(rule(name, source, &[], &f).verdict(), Verdict::Not);
            }
            assert_eq!(
                rule("libplain1", Some("plain"), &["plain".to_string()], &f),
                Rule::Declared
            );
        }
    }
    assert!(not > 0);
    // Every rule of the facts was given by some combination.
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [
            "account_no_state",
            "no_state",
            "owned_cache",
            "owned_dir",
            "root_service_state",
            "scheduled_state",
            "service_account",
            "static_dir",
            "unit_unread",
            "unreadable",
            "unusual_path",
        ]
    );
}

/// The judge on the real files: a dpkg database, file lists and a tree
/// of this user's standing for the host. Packages with a unit are not
/// judged here (that would ask the real systemd).
#[test]
fn the_host_judge_reads_real_files() {
    let d = tmp("j-host");
    let root = d.0.join("root");
    for p in ["", "var", "var/lib", "var/lib/git", "var/lib/owned"] {
        std::fs::create_dir_all(root.join(p)).unwrap();
        std::fs::set_permissions(root.join(p), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::os::unix::fs::symlink("/nonexistent", root.join("var/lib/moved")).unwrap();
    std::fs::create_dir(d.0.join("state")).unwrap();
    std::fs::set_permissions(d.0.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let info = d.0.join("info");
    std::fs::create_dir(&info).unwrap();
    std::fs::set_permissions(&info, std::fs::Permissions::from_mode(0o755)).unwrap();
    write(&info.join("openssl.list"), "/.\n/usr/bin/openssl\n");
    write(&info.join("git.list"), "/.\n/usr/bin/git\n/var/lib/git\n");
    write(&info.join("moved.list"), "/.\n/usr/bin/moved\n");
    write(&info.join("crony.list"), "/.\n/etc/cron.d/crony\n");
    write(&info.join("bind9-host.list"), "/.\n/usr/bin/host\n");
    let status = d.0.join("status");
    let names = ["openssl", "git", "moved", "crony", "bind9-host"];
    write(
        &status,
        &names.iter().map(|n| installed(n)).collect::<String>(),
    );
    write(&d.0.join("passwd"), "root:x:0:0:root:/root:/bin/sh\n");
    let host = crate::host::RealHost::new(
        crate::fs::Fs::open(root.to_str().unwrap(), vec![], me()).unwrap(),
        crate::state::StateFile::new(d.0.join("state"), "state.json", me()).unwrap(),
        status.clone(),
        me(),
    );
    let mut judge = {
        let mut host = host;
        host.set_dpkg_info(info.clone());
        host.data_judge()
            .with_root(root.clone(), me(), d.0.join("passwd"))
    };
    let subjects = [
        subject("openssl", Some("openssl")),
        subject("git", Some("git")),
        subject("moved", Some("moved")),
        subject("crony", Some("crony")),
        subject("bind9-host", Some("bind9")),
        subject("absent", Some("absent")),
    ];
    let want = [
        Rule::NoState,
        Rule::StaticDir,
        Rule::Unreadable,
        Rule::ScheduledState,
        Rule::Listed,
        Rule::Unreadable,
    ];
    assert_eq!(judge.judge(&subjects), want);
    // Read again on the next call: a directory that appeared is seen.
    std::fs::create_dir(root.join("var/lib/openssl")).unwrap();
    std::fs::set_permissions(
        root.join("var/lib/openssl"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(judge.judge(&subjects)[0], Rule::Unreadable);
    // Declared names add.
    let mut judge = judge.with_declared(vec!["cron*".to_string()]);
    assert_eq!(judge.judge(&subjects)[3], Rule::Declared);
    // A status file that is not the dpkg owner's: nothing can be "not".
    std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        judge.judge(&subjects),
        [
            Rule::Unreadable,
            Rule::Unreadable,
            Rule::Unreadable,
            Rule::Declared,
            Rule::Listed,
            Rule::Unreadable
        ]
    );
    // The judge of the real paths looks at `/` as root's.
    let real = HostDataJudge::new(status, info, me());
    assert_eq!(real.root, std::path::Path::new("/"));
    assert_eq!(real.root_owner, 0);
    assert_eq!(real.passwd, std::path::Path::new(PASSWD));
}

/// What a user other than root can change on the host, each on its own,
/// never turns a package into "holds no data": a link, a directory or
/// a file of theirs where the judge looks for the package's state or
/// cache, an entry that is neither a directory nor a regular file, a
/// directory on the way that is theirs, writable by a group or others,
/// or a link, and a daemon's place for state that was removed. The same
/// host without the change gives "no data".
#[test]
fn no_change_a_user_can_make_leads_to_no_data() {
    const USER: u32 = 1000;
    type Edit = fn(&mut Fx);
    let base = |x: &mut Fx| {
        x.list("demo-tool", &["/usr/bin/demo-tool"]);
    };
    let cases: Vec<(&str, Edit)> = vec![
        ("a link named after the package", |x| {
            x.tree.put("/var/lib/demo-tool", Kind::Link, USER, 0o777);
        }),
        ("a directory of theirs named after the package", |x| {
            x.tree.dir("/var/lib/demo-tool", USER, 0o700);
        }),
        ("a file of theirs named after the package", |x| {
            x.tree.file("/var/lib/demo-tool", USER, 0o600);
        }),
        ("neither a directory nor a file", |x| {
            x.tree.put("/var/lib/demo-tool", Kind::Other, USER, 0o600);
        }),
        ("a directory of theirs below /srv", |x| {
            x.tree.dir("/srv/demo-tool", USER, 0o755);
        }),
        ("a link below /var/spool", |x| {
            x.tree.put("/var/spool/demo-tool", Kind::Link, USER, 0o777);
        }),
        ("a directory of theirs below /var/opt", |x| {
            x.tree.dir("/var/opt/demo-tool", USER, 0o755);
        }),
        ("a cache directory of theirs", |x| {
            x.tree.dir("/var/cache/demo-tool", USER, 0o700);
        }),
        ("a cache file of theirs", |x| {
            x.tree.file("/var/cache/demo-tool", USER, 0o644);
        }),
        ("a cache link", |x| {
            x.tree.put("/var/cache/demo-tool", Kind::Link, USER, 0o777);
        }),
        ("a directory on the way writable by its group", |x| {
            x.tree.dir("/var/lib", 0, 0o775);
        }),
        ("a directory on the way writable by others", |x| {
            x.tree.dir("/var/lib", 0, 0o757);
        }),
        ("a directory on the way of theirs", |x| {
            x.tree.dir("/var/lib", USER, 0o755);
        }),
        ("a directory on the way replaced by a link", |x| {
            x.tree.put("/var/lib", Kind::Link, USER, 0o777);
        }),
        ("the top directory writable by others", |x| {
            x.tree.dir("/", 0, 0o777);
        }),
        ("a listed directory replaced by a link", |x| {
            x.list("demo-tool", &["/usr/bin/demo-tool", "/var/lib/demo-tool"]);
            x.tree.put("/var/lib/demo-tool", Kind::Link, USER, 0o777);
        }),
        ("a listed directory given to them", |x| {
            x.list("demo-tool", &["/usr/bin/demo-tool", "/var/lib/demo-tool"]);
            x.tree.dir("/var/lib/demo-tool", USER, 0o755);
        }),
        ("a daemon's place for state removed", |x| {
            service(
                x,
                "demo-tool",
                "demo-daemon.service",
                user_unit("man").state_dir("demo-tool"),
            );
        }),
        ("a daemon's directory given to them", |x| {
            service(x, "demo-tool", "demo-daemon.service", root_unit());
            x.tree.dir("/var/lib/demo-tool", USER, 0o700);
        }),
    ];
    let mut x = Fx::new("j-user-moves");
    base(&mut x);
    assert_eq!(judge_one(&mut x, "demo-tool"), Rule::NoState, "the pair");
    for (what, edit) in cases {
        let mut x = Fx::new("j-user-moves");
        base(&mut x);
        edit(&mut x);
        let r = judge_one(&mut x, "demo-tool");
        assert_ne!(r.verdict(), Verdict::Not, "{what}: {}", r.code());
    }
}

/// KNOWN GAP, today: the judge reads only the entries of the packages it
/// is asked about (and their siblings) in dpkg's status, and not dpkg's
/// record of an interrupted run. A package of the transaction that is
/// installed cleanly is judged "no data" while other packages are left
/// part-way (half-configured, unpacked, with an error flag) and a run
/// was interrupted. Expected after the coming change: every package of
/// such a host is "cannot tell", and this test is turned around.
#[test]
fn known_gap_a_clean_package_is_no_data_while_others_are_part_way() {
    let mut x = Fx::new("j-part-way");
    x.list("demo-tool", &["/usr/bin/demo-tool"]);
    let text = [
        installed("demo-tool"),
        "Package: demo-daemon\nStatus: install ok half-configured\nArchitecture: amd64\nVersion: 1.0-1\n\n".to_string(),
        "Package: libdemo1\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 1.0-1\n\n".to_string(),
        "Package: demo-db\nStatus: install reinstreq installed\nArchitecture: amd64\nVersion: 1.0-1\n\n".to_string(),
    ]
    .concat();
    let status = Status::parse(text.as_bytes()).unwrap();
    assert!(status.installed("demo-tool", "amd64"));
    assert!(!status.installed("demo-daemon", "amd64"));
    assert_eq!(
        judge_status(
            &mut x,
            Some(&status),
            &[],
            &[("demo-tool", Some("demo-tool"))]
        ),
        [Rule::NoState]
    );

    // The judge of the real files, with an entry in the directory dpkg
    // keeps for a run that did not finish (`updates/` beside `status`,
    // dpkg(1)): the same answer today.
    let d = tmp("j-part-way-real");
    let root = d.0.join("root");
    for p in ["", "var", "var/lib"] {
        std::fs::create_dir_all(root.join(p)).unwrap();
        std::fs::set_permissions(root.join(p), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::create_dir(d.0.join("state")).unwrap();
    std::fs::set_permissions(d.0.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let info = d.0.join("info");
    std::fs::create_dir(&info).unwrap();
    std::fs::set_permissions(&info, std::fs::Permissions::from_mode(0o755)).unwrap();
    write(&info.join("demo-tool.list"), "/.\n/usr/bin/demo-tool\n");
    let updates = d.0.join("updates");
    std::fs::create_dir(&updates).unwrap();
    std::fs::set_permissions(&updates, std::fs::Permissions::from_mode(0o755)).unwrap();
    write(
        &updates.join("0001"),
        "Package: demo-daemon\nStatus: install ok unpacked\n\n",
    );
    let status_file = d.0.join("status");
    write(&status_file, &text);
    write(&d.0.join("passwd"), "root:x:0:0:root:/root:/bin/sh\n");
    let host = crate::host::RealHost::new(
        crate::fs::Fs::open(root.to_str().unwrap(), vec![], me()).unwrap(),
        crate::state::StateFile::new(d.0.join("state"), "state.json", me()).unwrap(),
        status_file,
        me(),
    );
    let mut judge = {
        let mut host = host;
        host.set_dpkg_info(info);
        host.data_judge().with_root(root, me(), d.0.join("passwd"))
    };
    assert_eq!(
        judge.judge(&[subject("demo-tool", Some("demo-tool"))]),
        [Rule::NoState]
    );
}
