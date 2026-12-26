// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The journal laid on top of the status file, on synthetic admin
//! directories. The records are written from dpkg(1) ("Package states")
//! and dpkg-query(1) (the `Status` field) only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pezate_exec::{Host, PartwayState as P};

use super::*;
use crate::fs::Fs;
use crate::host::RealHost;
use crate::state::StateFile;

struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!("pezate-journal-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("root")).unwrap();
    std::fs::create_dir_all(d.join("state")).unwrap();
    std::fs::create_dir_all(d.join("admin")).unwrap();
    std::fs::set_permissions(d.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(d.join("admin"), std::fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn host(d: &Path) -> RealHost {
    let fs = Fs::open(d.join("root").to_str().unwrap(), vec![], me()).unwrap();
    let state = StateFile::new(d.join("state"), "state.json", me()).unwrap();
    RealHost::new(fs, state, status_path(d), me())
}

fn status_path(d: &Path) -> PathBuf {
    d.join("admin").join("status")
}

fn updates(d: &Path) -> PathBuf {
    d.join("admin").join("updates")
}

/// Write `content` with `mode`, whatever the umask is.
fn write(p: &Path, content: &[u8], mode: u32) {
    std::fs::write(p, content).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn make_updates(d: &Path) {
    std::fs::create_dir_all(updates(d)).unwrap();
    std::fs::set_permissions(updates(d), std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn journal(d: &Path, name: &str, content: &str) {
    write(&updates(d).join(name), content.as_bytes(), 0o644);
}

fn record(name: &str, state: &str) -> String {
    format!("Package: {name}\nStatus: install ok {state}\nArchitecture: amd64\nVersion: 1.24.0-2\n")
}

const BASE: &str = "Package: openssl\nStatus: hold ok installed\nArchitecture: amd64\n\
    Version: 3.0.15-1\n\n\
    Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:1.3-1\n\n\
    Package: nginx\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 1.24.0-2\n";

/// The status file `BASE` with nginx `unpacked`, and an updates
/// directory with no file.
fn admin(tag: &str) -> TmpDir {
    let d = tmp(tag);
    write(&status_path(&d.0), BASE.as_bytes(), 0o644);
    make_updates(&d.0);
    d
}

fn read(d: &Path) -> Result<Overlay, HostError> {
    let bytes = std::fs::read(status_path(d)).unwrap();
    let db = pezate_pkgdb::parse_dpkg_status(&bytes).unwrap();
    overlay(&db, &status_path(d), me())
}

fn partway(d: &Path) -> BTreeMap<String, P> {
    host(d).packages().unwrap().partway
}

/// The `after_state` of nginx after an apply that found it installed.
fn after_state(d: &Path) -> Option<P> {
    let mut before = host(d).packages().unwrap();
    before.installed.insert("nginx".into(), "1.22.1-9".into());
    let after = host(d).packages().unwrap();
    let res = pezate_exec::Resolution::default();
    let (changes, _) = pezate_exec::package_deltas(&before, &after, &res);
    let nginx = changes.iter().find(|c| c.name == "nginx").unwrap();
    assert_eq!(nginx.after, None);
    nginx.after_state
}

/// Refused: the fixed code, nothing laid on top, and no `after_state`
/// at all (not the `unpacked` of the status file).
fn assert_unread(d: &Path) {
    assert_eq!(read(d).unwrap_err().code, AFTER_STATE_UNREAD);
    assert!(partway(d).is_empty());
    assert_eq!(after_state(d), None);
    assert_eq!(
        journal_line(&read(d)).unwrap(),
        "<4>pezated-exec dpkg_updates code=after_state_unread"
    );
}

#[test]
fn a_journal_record_moves_unpacked_to_half_configured() {
    let d = admin("half-configured");
    assert_eq!(partway(&d.0), [("nginx".to_string(), P::Unpacked)].into());
    assert_eq!(after_state(&d.0), Some(P::Unpacked));
    journal(&d.0, "0", &record("nginx", "half-configured"));
    assert_eq!(
        partway(&d.0),
        [("nginx".to_string(), P::HalfConfigured)].into()
    );
    assert_eq!(after_state(&d.0), Some(P::HalfConfigured));
    let o = read(&d.0).unwrap();
    assert_eq!((o.read, o.skipped), (1, 0));
    assert_eq!(journal_line(&Ok(o)), None);
}

#[test]
fn a_missing_updates_directory_holds_no_record() {
    let d = admin("missing");
    std::fs::remove_dir(updates(&d.0)).unwrap();
    assert_eq!(partway(&d.0), [("nginx".to_string(), P::Unpacked)].into());
}

/// 1, 2 and 10 apply in that order; in byte order (1, 10, 2) the last
/// word would be `triggers-awaited`.
#[test]
fn files_apply_in_numeric_order() {
    let d = admin("order");
    journal(&d.0, "10", &record("nginx", "half-configured"));
    journal(&d.0, "2", &record("nginx", "triggers-awaited"));
    journal(&d.0, "1", &record("nginx", "half-installed"));
    assert_eq!(
        partway(&d.0),
        [("nginx".to_string(), P::HalfConfigured)].into()
    );
    // A later record finishing the package drops it.
    journal(&d.0, "11", &record("nginx", "installed"));
    assert!(partway(&d.0).is_empty());
    assert_eq!(read(&d.0).unwrap().read, 4);
}

#[test]
fn other_names_are_skipped_and_counted() {
    let d = admin("skipped");
    journal(&d.0, "0", &record("nginx", "half-configured"));
    // Not read: their bytes would not parse.
    for name in ["tmp.i", "0001.new", "12345678901", "-1", "+1", " 1"] {
        journal(&d.0, name, "not a record\n");
    }
    std::fs::create_dir(updates(&d.0).join("sub")).unwrap();
    let o = read(&d.0).unwrap();
    assert_eq!((o.read, o.skipped), (1, 7));
    assert_eq!(
        journal_line(&Ok(o.clone())).unwrap(),
        "<5>pezated-exec dpkg_updates read=1 skipped=7"
    );
    assert_eq!(o.partway, [("nginx".to_string(), P::HalfConfigured)].into());
    assert_eq!(after_state(&d.0), Some(P::HalfConfigured));
}

#[test]
fn a_name_of_ten_digits_is_read() {
    let d = admin("ten-digits");
    journal(&d.0, "0000000007", &record("nginx", "half-configured"));
    assert_eq!(read(&d.0).unwrap().read, 1);
}

#[test]
fn two_names_of_one_number_are_refused() {
    let d = admin("same-number");
    journal(&d.0, "1", &record("nginx", "half-configured"));
    journal(&d.0, "01", &record("nginx", "half-installed"));
    assert_unread(&d.0);
}

#[test]
fn a_symlinked_file_is_refused() {
    let d = admin("symlink-file");
    write(
        &d.0.join("elsewhere"),
        record("nginx", "half-configured").as_bytes(),
        0o644,
    );
    std::os::unix::fs::symlink(d.0.join("elsewhere"), updates(&d.0).join("0")).unwrap();
    assert_unread(&d.0);
}

#[test]
fn a_symlinked_updates_directory_is_refused() {
    let d = admin("symlink-dir");
    std::fs::remove_dir(updates(&d.0)).unwrap();
    let real = d.0.join("real-updates");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    write(
        &real.join("0"),
        record("nginx", "half-configured").as_bytes(),
        0o644,
    );
    std::os::unix::fs::symlink(&real, updates(&d.0)).unwrap();
    assert_unread(&d.0);
}

#[test]
fn a_group_or_other_writable_file_is_refused() {
    for mode in [0o664, 0o646] {
        let d = admin(&format!("writable-{mode:o}"));
        journal(&d.0, "0", &record("nginx", "half-configured"));
        std::fs::set_permissions(
            updates(&d.0).join("0"),
            std::fs::Permissions::from_mode(mode),
        )
        .unwrap();
        assert_unread(&d.0);
    }
}

#[test]
fn a_group_writable_updates_directory_is_refused() {
    let d = admin("writable-dir");
    journal(&d.0, "0", &record("nginx", "half-configured"));
    std::fs::set_permissions(updates(&d.0), std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_unread(&d.0);
}

#[test]
fn a_file_of_another_owner_is_refused() {
    let d = admin("owner");
    journal(&d.0, "0", &record("nginx", "half-configured"));
    let bytes = std::fs::read(status_path(&d.0)).unwrap();
    let db = pezate_pkgdb::parse_dpkg_status(&bytes).unwrap();
    let other = me().wrapping_add(1);
    assert_eq!(
        overlay(&db, &status_path(&d.0), other).unwrap_err().code,
        AFTER_STATE_UNREAD
    );
}

#[test]
fn a_directory_with_a_digit_name_is_refused() {
    let d = admin("digit-dir");
    std::fs::create_dir(updates(&d.0).join("0")).unwrap();
    assert_unread(&d.0);
}

#[test]
fn a_parse_error_gives_no_after_state() {
    let d = admin("parse");
    journal(&d.0, "0", &record("nginx", "half-configured"));
    journal(&d.0, "1", "Package: nginx\nStatus: install ok sideways\n");
    assert_unread(&d.0);
    journal(&d.0, "1", "no colon here\n");
    assert_unread(&d.0);
}

/// A record of `size` bytes in all: nginx half-configured, padded with
/// continuation lines of a field that is not kept.
fn padded(size: usize) -> Vec<u8> {
    let mut out = record("nginx", "half-configured").into_bytes();
    out.extend_from_slice(b"Description: x\n");
    while out.len() + 2 <= size {
        let line = (size - out.len() - 2).min(999);
        out.push(b' ');
        out.extend(std::iter::repeat_n(b'y', line));
        out.push(b'\n');
    }
    assert_eq!(out.len(), size);
    out
}

#[test]
fn the_size_cap_of_a_file() {
    let d = admin("file-cap");
    write(&updates(&d.0).join("0"), &padded(MAX_JOURNAL_FILE), 0o644);
    assert_eq!(
        partway(&d.0),
        [("nginx".to_string(), P::HalfConfigured)].into()
    );
    write(
        &updates(&d.0).join("0"),
        &padded(MAX_JOURNAL_FILE + 1),
        0o644,
    );
    assert_unread(&d.0);
}

#[test]
fn the_total_size_cap() {
    let d = admin("total-cap");
    let n = MAX_JOURNAL_TOTAL / MAX_JOURNAL_FILE;
    let big = padded(MAX_JOURNAL_FILE);
    for i in 0..n {
        write(&updates(&d.0).join(i.to_string()), &big, 0o644);
    }
    assert_eq!(read(&d.0).unwrap().read, n);
    journal(&d.0, &n.to_string(), "\n");
    assert_unread(&d.0);
}

#[test]
fn the_count_cap() {
    let d = admin("count-cap");
    for i in 0..MAX_JOURNAL_ENTRIES {
        journal(&d.0, &format!("t{i}"), "");
    }
    assert_eq!(read(&d.0).unwrap().skipped, MAX_JOURNAL_ENTRIES);
    journal(&d.0, "0", &record("nginx", "half-configured"));
    assert_unread(&d.0);
}

/// Everything but the part-way states is the status file alone, with
/// the journal present and saying otherwise: the installed versions, the
/// holds and the inventory hash that the checks, the automatic decisions
/// and the rollback read, and the bytes the diff backup takes.
#[test]
fn checks_and_rollback_still_read_the_status_file_only() {
    let d = admin("status-only");
    let plain = host(&d.0).packages().unwrap();
    let bytes = host(&d.0).dpkg_status_bytes().unwrap();
    journal(
        &d.0,
        "0",
        "Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.24.0-2\n\n\
         Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.16-1\n\n\
         Package: zlib1g\nStatus: install ok half-configured\nArchitecture: amd64\n\
         Version: 1:1.3-2\n\n\
         Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.0-1\n",
    );
    assert_eq!(read(&d.0).unwrap().read, 1);
    let with = host(&d.0).packages().unwrap();
    assert_eq!(
        (
            &with.inventory_hash,
            &with.installed,
            &with.ambiguous,
            &with.held
        ),
        (
            &plain.inventory_hash,
            &plain.installed,
            &plain.ambiguous,
            &plain.held
        )
    );
    assert_eq!(with.version("zlib1g").unwrap(), Some("1:1.3-1"));
    assert_eq!(with.version("nginx").unwrap(), None);
    assert_eq!(with.version("curl").unwrap(), None);
    assert_eq!(host(&d.0).dpkg_status_bytes().unwrap(), bytes);
    // Only the reported states moved.
    assert_eq!(
        with.partway,
        [("zlib1g".to_string(), P::HalfConfigured)].into()
    );
    assert_eq!(plain.partway, [("nginx".to_string(), P::Unpacked)].into());
    // A journal that cannot be read leaves them as they were too.
    journal(&d.0, "1", "not a record\n");
    let unread = host(&d.0).packages().unwrap();
    assert_eq!(
        (
            &unread.inventory_hash,
            &unread.installed,
            &unread.ambiguous,
            &unread.held
        ),
        (
            &plain.inventory_hash,
            &plain.installed,
            &plain.ambiguous,
            &plain.held
        )
    );
    assert!(unread.partway.is_empty());
}
