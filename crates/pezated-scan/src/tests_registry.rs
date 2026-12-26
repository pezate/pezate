// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Synthetic dpkg registries in a temporary directory. Every package
//! name and path is made up.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::codes as c;
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

pub(crate) fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// A temporary root, removed on drop.
pub(crate) struct Root {
    pub dir: PathBuf,
}

impl Drop for Root {
    fn drop(&mut self) {
        // Give back permissions taken away by a test, then remove.
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(&self.dir)
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Root {
    pub fn new(tag: &str) -> Root {
        let dir = std::env::temp_dir().join(format!("pezated-scan-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        Root { dir }
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    /// A directory (and its parents) with mode 0755.
    pub fn mkdir(&self, rel: &str) -> PathBuf {
        let p = self.path(rel);
        std::fs::create_dir_all(&p).unwrap();
        let mut cur = p.clone();
        while cur != self.dir {
            std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o755)).unwrap();
            if !cur.pop() {
                break;
            }
        }
        p
    }

    pub fn write(&self, rel: &str, content: &[u8], mode: u32) -> PathBuf {
        let p = self.path(rel);
        if let Some(d) = p.parent() {
            if !d.exists() {
                self.mkdir(d.strip_prefix(&self.dir).unwrap().to_str().unwrap());
            }
        }
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    pub fn chmod(&self, rel: &str, mode: u32) {
        std::fs::set_permissions(self.path(rel), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    pub fn link(&self, target: &str, rel: &str) {
        std::os::unix::fs::symlink(target, self.path(rel)).unwrap();
    }

    pub fn list(&self, name: &str, content: &[u8]) {
        self.write(&format!("var/lib/dpkg/info/{name}"), content, 0o644);
    }

    pub fn registry(&self) -> Registry {
        self.registry_with(&RegistryLimits::default())
    }

    pub fn registry_with(&self, limits: &RegistryLimits) -> Registry {
        Registry::read(&self.dir, Path::new("/var/lib/dpkg"), me(), limits)
    }
}

fn problems(r: &Registry) -> Vec<(&'static str, u64)> {
    r.problems.iter().map(|(k, v)| (*k, *v)).collect()
}

#[test]
fn reads_lists_and_skips_the_root_line() {
    let root = Root::new("reg-basic");
    root.list("toolbox.list", b"/.\n/usr\n/usr/bin\n/usr/bin/toolbox\n");
    root.list("libthing1:amd64.list", b"/usr/lib/libthing.so.1");
    let r = root.registry();
    assert!(r.complete, "{:?}", r.problems);
    assert_eq!(r.lists_read, 2);
    assert!(r.contains(b"/usr/bin/toolbox"));
    assert!(r.contains(b"/usr/bin"));
    // The last line has no newline and still counts.
    assert!(r.contains(b"/usr/lib/libthing.so.1"));
    assert!(!r.contains(b"/."));
    assert!(!r.contains(b"/"));
    assert_eq!(r.len(), 4);
}

#[test]
fn broken_lines_are_counted_by_code() {
    let root = Root::new("reg-broken");
    let mut body = Vec::new();
    body.extend_from_slice(b"/usr/bin/good\n");
    body.extend_from_slice(b"usr/bin/relative\n");
    body.extend_from_slice(b"/usr/../etc/shadowed\n");
    body.extend_from_slice(b"/usr/bin/..\n");
    body.extend_from_slice(b"/usr/bin/a");
    body.push(0);
    body.extend_from_slice(b"b\n");
    body.extend_from_slice(b"\n");
    body.extend_from_slice(b"/usr//bin/double\n");
    body.extend_from_slice(b"/usr/./bin/dot\n");
    body.extend_from_slice(b"/usr/bin/trailing/\n");
    body.extend_from_slice(b"/");
    body.extend(std::iter::repeat_n(b'x', 5000));
    body.extend_from_slice(b"\n/usr/bin/after-long\n");
    root.list("toolbox.list", &body);
    let r = root.registry();
    assert!(!r.complete);
    assert_eq!(
        problems(&r),
        vec![
            (c::DPKG_LINE_MALFORMED, 4),
            (c::DPKG_LINE_TOO_LONG, 1),
            (c::DPKG_PATH_DOTDOT, 2),
            (c::DPKG_PATH_NUL, 1),
            (c::DPKG_PATH_RELATIVE, 1),
        ]
    );
    assert_eq!(r.len(), 2);
    assert!(r.contains(b"/usr/bin/good"));
    assert!(r.contains(b"/usr/bin/after-long"));
    // The list was still read to the end.
    assert_eq!(r.lists_read, 1);
}

#[test]
fn diversion_targets_count_as_registered() {
    let root = Root::new("reg-div");
    root.list("toolbox.list", b"/usr/bin/toolbox\n/usr/bin/helper\n");
    root.write(
        "var/lib/dpkg/diversions",
        b"/usr/bin/helper\n/usr/bin/helper.distrib\ntoolbox-extra\n\
          /usr/bin/local-one\n/usr/bin/local-one.orig\n:\n\
          /usr/bin/bad\n/usr/bin/bad.orig\nNot A Package\n\
          /usr/bin/x\nrelative\n:\n\
          /usr/bin/cut\n/usr/bin/cut.orig\n",
        0o644,
    );
    let r = root.registry();
    assert!(r.contains(b"/usr/bin/helper.distrib"));
    assert!(r.contains(b"/usr/bin/local-one.orig"));
    assert!(!r.contains(b"/usr/bin/bad.orig"));
    assert!(!r.contains(b"/usr/bin/cut.orig"));
    assert_eq!(r.diversions, 2);
    assert_eq!(
        problems(&r),
        vec![
            (c::DPKG_DIVERSIONS_MALFORMED, 2),
            (c::DPKG_PATH_RELATIVE, 1)
        ]
    );
}

#[test]
fn no_diversions_file_is_fine() {
    let root = Root::new("reg-nodiv");
    root.list("toolbox.list", b"/usr/bin/toolbox\n");
    let r = root.registry();
    assert!(r.complete, "{:?}", r.problems);
    assert_eq!(r.diversions, 0);
}

#[test]
fn merged_usr_folds_only_on_a_merged_root() {
    let merged = Root::new("reg-merged");
    merged.mkdir("usr/bin");
    merged.mkdir("usr/sbin");
    merged.link("usr/bin", "bin");
    // A link to somewhere else is not the merged layout.
    merged.mkdir("elsewhere/sbin");
    merged.link("elsewhere/sbin", "sbin");
    merged.list(
        "oldtool.list",
        b"/bin\n/bin/oldtool\n/sbin/oldadmin\n/binary/x\n",
    );
    let r = merged.registry();
    assert!(r.contains(b"/usr/bin/oldtool"));
    assert!(r.contains(b"/usr/bin"));
    assert!(!r.contains(b"/bin/oldtool"));
    assert!(r.contains(b"/sbin/oldadmin"));
    assert!(r.contains(b"/binary/x"));

    let split = Root::new("reg-split");
    split.mkdir("bin");
    split.list("oldtool.list", b"/bin/oldtool\n");
    let r = split.registry();
    assert!(r.contains(b"/bin/oldtool"));
    assert!(!r.contains(b"/usr/bin/oldtool"));
}

#[test]
fn bad_names_and_untrusted_files_are_skipped() {
    let root = Root::new("reg-untrusted");
    root.list("good.list", b"/usr/bin/good\n");
    root.list("Bad_Name.list", b"/usr/bin/bad-name\n");
    root.list("thing:AMD64.list", b"/usr/bin/bad-arch\n");
    root.write("var/lib/dpkg/info/open.list", b"/usr/bin/open\n", 0o666);
    root.write("var/lib/dpkg/info/real-target", b"/usr/bin/linked\n", 0o644);
    root.link("real-target", "var/lib/dpkg/info/linked.list");
    root.mkdir("var/lib/dpkg/info/dir.list");
    // Other files of the info directory are not lists.
    root.list("good.md5sums", b"00  usr/bin/good\n");
    let r = root.registry();
    assert!(r.contains(b"/usr/bin/good"));
    for p in ["bad-name", "bad-arch", "open", "linked"] {
        assert!(!r.contains(format!("/usr/bin/{p}").as_bytes()), "{p}");
    }
    assert_eq!(
        problems(&r),
        vec![(c::DPKG_LIST_BAD_NAME, 2), (c::DPKG_LIST_UNTRUSTED, 3)]
    );
    assert_eq!(r.lists_read, 1);
}

#[test]
fn an_untrusted_info_directory_is_not_read() {
    let root = Root::new("reg-infodir");
    root.list("good.list", b"/usr/bin/good\n");
    root.chmod("var/lib/dpkg/info", 0o777);
    let r = root.registry();
    assert!(r.is_empty());
    assert_eq!(problems(&r), vec![(c::DPKG_INFO_UNTRUSTED, 1)]);

    let none = Root::new("reg-none");
    let r = none.registry();
    assert_eq!(problems(&r), vec![(c::DPKG_INFO_UNREADABLE, 1)]);
}

#[test]
fn a_linked_admin_directory_is_not_followed() {
    let root = Root::new("reg-adminlink");
    root.write("real/info/good.list", b"/usr/bin/good\n", 0o644);
    root.mkdir("var/lib");
    root.link("../../real", "var/lib/dpkg");
    let r = root.registry();
    assert!(r.is_empty());
    assert_eq!(problems(&r), vec![(c::DPKG_INFO_UNREADABLE, 1)]);
}

#[test]
fn caps_are_counted() {
    let root = Root::new("reg-caps");
    root.list("aa.list", b"/usr/bin/a1\n/usr/bin/a2\n/usr/bin/a3\n");
    root.list("bb.list", b"/usr/bin/b1\n");
    root.list("cc.list", b"/usr/bin/c1\n");
    root.list("dd.list", &[b'/'; 200]);

    let limits = RegistryLimits {
        max_entries: 2,
        ..RegistryLimits::default()
    };
    let r = root.registry_with(&limits);
    assert_eq!(r.len(), 2);
    assert_eq!(r.problems.get(c::DPKG_TOO_MANY_ENTRIES), Some(&3));

    let limits = RegistryLimits {
        max_lists: 2,
        ..RegistryLimits::default()
    };
    let r = root.registry_with(&limits);
    assert_eq!(r.problems.get(c::DPKG_TOO_MANY_LISTS), Some(&1));
    assert!(r.contains(b"/usr/bin/b1"));
    assert!(!r.contains(b"/usr/bin/c1"));

    let limits = RegistryLimits {
        max_list_bytes: 100,
        ..RegistryLimits::default()
    };
    let r = root.registry_with(&limits);
    assert_eq!(r.problems.get(c::DPKG_LIST_TOO_LARGE), Some(&1));
    assert!(r.contains(b"/usr/bin/c1"));
}

#[test]
fn every_code_is_listed_once() {
    let mut all = c::ALL.to_vec();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), c::ALL.len());
    assert!(all.iter().all(|s| s.starts_with("dpkg_")));
}
