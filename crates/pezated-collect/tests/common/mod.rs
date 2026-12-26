// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Shared helpers for the collector's tests.

#![allow(dead_code, clippy::unwrap_used)]

use std::path::{Path, PathBuf};

pub mod gz;

pub const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
/// The planner's fixtures: the test host and the feed the collector must
/// produce from `ubuntu-usn.json`.
pub const PLAN_FIX: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../pezated-plan/tests/fixtures"
);

pub fn fixture(name: &str) -> PathBuf {
    Path::new(FIX).join(name)
}

pub fn plan_fixture(name: &str) -> PathBuf {
    Path::new(PLAN_FIX).join(name)
}

/// A temporary directory with `input/`, `feeds/` and `status/`, removed
/// on drop.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("pezated-collect-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("input")).unwrap();
        std::fs::create_dir_all(d.join("feeds")).unwrap();
        std::fs::create_dir_all(d.join("status")).unwrap();
        std::fs::create_dir_all(d.join("fetch")).unwrap();
        // The collector refuses a state directory (the audit log's, here
        // this one) that group or others can write, whatever the umask.
        std::fs::set_permissions(&d, std::os::unix::fs::PermissionsExt::from_mode(0o750)).unwrap();
        // The planner refuses a feed directory others can write.
        std::fs::set_permissions(
            d.join("feeds"),
            std::os::unix::fs::PermissionsExt::from_mode(0o750),
        )
        .unwrap();
        Dir(d)
    }

    pub fn input(&self) -> PathBuf {
        self.0.join("input")
    }

    pub fn feeds(&self) -> PathBuf {
        self.0.join("feeds")
    }

    pub fn status(&self) -> PathBuf {
        self.0.join("status")
    }

    /// The fetcher's state directory.
    pub fn fetch(&self) -> PathBuf {
        self.0.join("fetch")
    }

    /// Write the fetcher's state file: `ubuntu-usn` with `last_success`
    /// (seconds since 1970) and `last_attempt`, mode 0600.
    pub fn fetch_state(&self, last_attempt: Option<u64>, last_success: Option<u64>) {
        let mut st = pezated_collect::fetch_files::State::default();
        st.sources.insert(
            "ubuntu-usn".to_string(),
            pezated_collect::fetch_files::SourceState {
                last_attempt,
                last_success,
                ..Default::default()
            },
        );
        self.write_private(
            &self.fetch().join("fetch-state.json"),
            &st.encode().unwrap(),
        );
    }

    /// Write the fetcher's state file for `ubuntu-usn` with `failures`
    /// in a row and `last_failure`, mode 0600.
    pub fn fetch_state_failing(
        &self,
        last_attempt: Option<u64>,
        last_success: Option<u64>,
        failures: u32,
        last_failure: Option<&str>,
    ) {
        let mut st = pezated_collect::fetch_files::State::default();
        st.sources.insert(
            "ubuntu-usn".to_string(),
            pezated_collect::fetch_files::SourceState {
                last_attempt,
                last_success,
                failures,
                last_failure: last_failure.map(str::to_string),
                ..Default::default()
            },
        );
        self.write_private(
            &self.fetch().join("fetch-state.json"),
            &st.encode().unwrap(),
        );
    }

    /// Write the record of the input file as it is now, fetched at
    /// `fetched`, mode 0600.
    pub fn fetch_record(&self, fetched: &str) {
        let input = std::fs::read(self.input().join("ubuntu-usn.json")).unwrap();
        self.fetch_record_sha(fetched, &pezate_plan_model::hash_bytes(&input));
    }

    /// Write a record naming `sha256`, mode 0600.
    pub fn fetch_record_sha(&self, fetched: &str, sha256: &str) {
        let input = self.input().join("ubuntu-usn.json");
        let rec = pezated_collect::fetch_files::Record {
            schema: "pezate-fetch-record/1".to_string(),
            source: "ubuntu-usn".to_string(),
            url: "https://usn.ubuntu.com/usn-db/database.json".to_string(),
            file: "ubuntu-usn.json".to_string(),
            fetched: fetched.to_string(),
            bytes: std::fs::metadata(input).map_or(0, |m| m.len()),
            sha256: sha256.to_string(),
        };
        self.write_private(
            &self.input().join("ubuntu-usn.fetch.json"),
            &rec.encode().unwrap(),
        );
    }

    /// What a good fetch at `fetched` leaves: fixture `name` as the
    /// input, its record, and a state whose last attempt and last success
    /// are that time.
    pub fn fetched(&self, name: &str, fetched: &str) {
        self.put(name);
        let t = u64::try_from(pezated_collect::time::parse_time(fetched).unwrap()).unwrap();
        self.fetch_record(fetched);
        self.fetch_state(Some(t), Some(t));
    }

    fn write_private(&self, path: &Path, bytes: &[u8]) {
        let _ = std::fs::remove_file(path);
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
    }

    /// Put fixture `name` in the input directory as the USN database.
    pub fn put(&self, name: &str) {
        std::fs::copy(fixture(name), self.input().join("ubuntu-usn.json")).unwrap();
    }
}

/// An os-release root below `dir`: `os-root/etc/os-release` holding
/// `bytes`, mode 0644 and this process's (the owner the tests give), with
/// an empty `os-root/usr/lib`. Returns the root.
pub fn os_root(dir: &Path, bytes: &[u8]) -> PathBuf {
    let root = dir.join("os-root");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    let p = root.join("etc/os-release");
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    root
}

/// The noble fixture as an os-release root below `dir` ([`os_root`]).
pub fn noble_root(dir: &Path) -> PathBuf {
    os_root(dir, &std::fs::read(fixture("os-release-noble")).unwrap())
}

/// This process's uid, the owner of everything the tests create.
pub fn me() -> u32 {
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap())
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
