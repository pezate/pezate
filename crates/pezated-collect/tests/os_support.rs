// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The OS support fact from synthetic os-release files and distro-info
//! tables: each status, Ubuntu with and without `eol-server`, Debian, and
//! the refusals of a malformed table.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use common::{me, Dir};
use pezate_plan_model::os_support::OsSupport;
use pezated_collect::collect::run_os_support;
use pezated_collect::event_kind;
use pezated_collect::os_support::{check, OsReleaseAt, MAX_TABLE_BYTES, MAX_TABLE_ROWS, WARN_DAYS};

const UBUNTU_HEADER: &str =
    "version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy\n";
const DEBIAN_HEADER: &str = "version,codename,series,created,release,eol,eol-lts,eol-elts\n";
const TODAY: &str = "2026-11-24";
/// The window most cases below use (not the default, to show it is a
/// setting).
const WINDOW: i64 = 180;

struct Host {
    d: Dir,
}

impl Host {
    fn new(tag: &str, os_release: &str) -> Self {
        let d = Dir::new(&format!("os-{tag}"));
        std::fs::create_dir_all(d.0.join("distro-info")).unwrap();
        common::os_root(&d.0, os_release.as_bytes());
        Host { d }
    }

    fn table(&self, name: &str, bytes: impl AsRef<[u8]>) -> &Self {
        std::fs::write(self.d.0.join("distro-info").join(name), bytes).unwrap();
        self
    }

    /// `etc/os-release` below the root.
    fn os_release(&self) -> PathBuf {
        self.root().join("etc/os-release")
    }

    fn root(&self) -> PathBuf {
        self.d.0.join("os-root")
    }

    fn dir(&self) -> PathBuf {
        self.d.0.join("distro-info")
    }

    fn check(&self) -> OsSupport {
        self.check_on(TODAY, WINDOW)
    }

    fn check_on(&self, today: &str, warn_days: i64) -> OsSupport {
        let f = check(
            OsReleaseAt {
                root: &self.root(),
                owner: me(),
            },
            &self.dir(),
            today,
            warn_days,
        );
        // Every fact, whatever the input, encodes.
        assert_eq!(OsSupport::parse(&f.encode().unwrap()).unwrap(), f);
        f
    }
}

fn ubuntu(codename: &str) -> String {
    format!("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_CODENAME={codename}\n")
}

fn ubuntu_table(rows: &str) -> String {
    format!("{UBUNTU_HEADER}{rows}")
}

fn status(f: &OsSupport) -> (&str, Option<&str>) {
    (f.status.as_str(), f.reason.as_deref())
}

#[test]
fn ubuntu_supported_with_eol_server() {
    let h = Host::new("supported", &ubuntu("noble"));
    h.table(
        "ubuntu.csv",
        ubuntu_table(
            "22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2027-06-01,2027-06-01,2032-04-09\n\
             24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2026-12-01,2029-05-31,2034-04-25,2036-04-25\n",
        ),
    );
    let f = h.check();
    assert_eq!(status(&f), ("supported", None));
    assert_eq!(f.os.as_deref(), Some("ubuntu"));
    assert_eq!(f.release.as_deref(), Some("noble"));
    // eol is within 180 days, but eol-server decides.
    assert_eq!(f.eol.as_deref(), Some("2026-12-01"));
    assert_eq!(f.eol_server.as_deref(), Some("2029-05-31"));
    assert_eq!(f.eol_esm.as_deref(), Some("2034-04-25"));
    assert_eq!(f.checked, TODAY);
}

#[test]
fn ubuntu_without_eol_server_uses_eol() {
    // An interim release: no eol-server, no eol-esm (short row).
    let h = Host::new("interim", &ubuntu("questing"));
    h.table(
        "ubuntu.csv",
        ubuntu_table("25.10,Questing Quokka,questing,2025-04-17,2025-10-09,2026-07-09\n"),
    );
    let f = h.check();
    assert_eq!(status(&f), ("ended", None));
    assert_eq!(
        (
            f.eol.as_deref(),
            f.eol_server.as_deref(),
            f.eol_esm.as_deref()
        ),
        (Some("2026-07-09"), None, None)
    );

    // Empty cells are unknown too, and eol alone is near: ending_soon.
    let h = Host::new("interim-soon", &ubuntu("resolute"));
    h.table(
        "ubuntu.csv",
        ubuntu_table("26.04 LTS,Resolute Raccoon,resolute,2025-10-16,2026-04-23,2027-01-15,,,\n"),
    );
    let f = h.check();
    assert_eq!(status(&f), ("ending_soon", None));
    assert_eq!(f.eol_server, None);
}

#[test]
fn ending_soon_and_ended_by_eol_server() {
    let row = |server: &str| {
        ubuntu_table(&format!(
            "22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2029-01-01,{server},2032-04-09\n"
        ))
    };
    let h = Host::new("soon", &ubuntu("jammy"));
    h.table("ubuntu.csv", row("2027-05-23"));
    assert_eq!(status(&h.check()), ("ending_soon", None));
    h.table("ubuntu.csv", row("2026-11-24"));
    assert_eq!(status(&h.check()), ("ending_soon", None), "the last day");
    h.table("ubuntu.csv", row("2026-11-23"));
    let f = h.check();
    assert_eq!(status(&f), ("ended", None));
    // ESM is information only: still in the future, still ended.
    assert_eq!(f.eol_esm.as_deref(), Some("2032-04-09"));
    h.table("ubuntu.csv", row("2027-05-24"));
    assert_eq!(status(&h.check()), ("supported", None));
}

#[test]
fn debian_row() {
    let h = Host::new(
        "debian",
        "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nID=debian\n",
    );
    h.table(
        "debian.csv",
        format!(
            "{DEBIAN_HEADER}12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30,2033-06-30\n\
             13,Trixie,trixie,2023-06-10,2025-08-09,2028-08-09,2030-06-30,2035-06-30\n\
             14,Forky,forky,2025-08-09\n\
             ,Sid,sid,1993-08-16\n"
        ),
    );
    let f = h.check();
    assert_eq!(status(&f), ("supported", None));
    assert_eq!(
        (f.os.as_deref(), f.release.as_deref(), f.eol.as_deref()),
        (Some("debian"), Some("trixie"), Some("2028-08-09"))
    );
    // Debian has no server or ESM columns; eol-lts is read, eol-elts not.
    assert_eq!((f.eol_server, f.eol_esm), (None, None));
    assert_eq!(f.eol_lts.as_deref(), Some("2030-06-30"));

    // bookworm: eol has passed, but Debian LTS still supports it.
    std::fs::write(h.os_release(), "ID=debian\nVERSION_CODENAME=bookworm\n").unwrap();
    let f = h.check();
    assert_eq!(status(&f), ("supported", None));
    assert_eq!(
        (f.eol.as_deref(), f.eol_lts.as_deref()),
        (Some("2026-07-11"), Some("2028-06-30"))
    );
    assert_eq!(
        status(&h.check_on("2028-03-01", WINDOW)),
        ("ending_soon", None)
    );
    assert_eq!(
        status(&h.check_on("2028-06-30", WINDOW)),
        ("ending_soon", None)
    );
    assert_eq!(status(&h.check_on("2028-07-01", WINDOW)), ("ended", None));
    // eol-elts (2033) never decides.
    assert_eq!(status(&h.check_on("2030-01-01", WINDOW)), ("ended", None));

    // A Debian table without eol-lts: eol decides.
    let h2 = Host::new("debian-nolts", "ID=debian\nVERSION_CODENAME=bookworm\n");
    h2.table(
        "debian.csv",
        "version,codename,series,created,release,eol\n\
         12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11\n",
    );
    let f = h2.check();
    assert_eq!(status(&f), ("ended", None));
    assert_eq!(f.eol_lts, None);
    // An empty eol-lts cell: eol decides too.
    h2.table(
        "debian.csv",
        format!(
            "{DEBIAN_HEADER}12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,,2033-06-30\n"
        ),
    );
    assert_eq!(status(&h2.check()), ("ended", None));
    // A bad eol-lts date refuses the table.
    h2.table(
        "debian.csv",
        format!("{DEBIAN_HEADER}12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-6-30\n"),
    );
    assert_eq!(status(&h2.check()), ("unknown", Some("table_bad_date")));
    // testing has no eol yet.
    std::fs::write(h.os_release(), "ID=debian\nVERSION_CODENAME=forky\n").unwrap();
    let f = h.check();
    assert_eq!(status(&f), ("unknown", Some("eol_unknown")));
    assert_eq!(f.release.as_deref(), Some("forky"));
    // sid usually sets no codename.
    std::fs::write(h.os_release(), "ID=debian\n").unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("no_codename")));
}

#[test]
fn unknown_os_and_os_release() {
    let h = Host::new("fedora", "ID=fedora\nVERSION_ID=41\n");
    let f = h.check();
    assert_eq!(status(&f), ("unknown", Some("os_not_supported")));
    assert_eq!(f.os, None);
    std::fs::write(h.os_release(), "NAME=x\n").unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("os_not_supported")));
    std::fs::write(h.os_release(), "ID=ubuntu\nVERSION_CODENAME=\"$(x)\"\n").unwrap();
    assert_eq!(
        status(&h.check()),
        ("unknown", Some("os_release_malformed"))
    );
    std::fs::write(h.os_release(), vec![b'#'; 64 * 1024 + 1]).unwrap();
    assert_eq!(
        status(&h.check()),
        ("unknown", Some("os_release_too_large"))
    );
    std::fs::remove_file(h.os_release()).unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("os_release_missing")));

    // As on Debian and Ubuntu: etc/os-release is a link to
    // ../usr/lib/os-release, which is read without following the link.
    let usr = h.root().join("usr/lib/os-release");
    std::fs::write(&usr, ubuntu("noble")).unwrap();
    std::fs::set_permissions(&usr, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink("../usr/lib/os-release", h.os_release()).unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("table_missing")));
    h.table(
        "ubuntu.csv",
        ubuntu_table("22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2027-06-01\n"),
    );
    let f = h.check();
    assert_eq!(status(&f), ("unknown", Some("release_not_found")));
    assert_eq!(f.release.as_deref(), Some("noble"));
}

#[test]
fn malformed_tables() {
    let good =
        "24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,2029-05-31,2034-04-25\n";
    let cases: Vec<(&str, String)> = vec![
        // Header.
        ("table_bad_header", good.to_string()),
        (
            "table_bad_header",
            format!("version,series,codename,created,release,eol\n{good}"),
        ),
        (
            "table_bad_header",
            format!("version,codename,series,created,release,eol,eol,eol-esm\n{good}"),
        ),
        (
            "table_bad_header",
            format!("Version,codename,series,created,release,eol\n{good}"),
        ),
        ("table_bad_header", String::new()),
        // Dates.
        (
            "table_bad_date",
            ubuntu_table(
                "24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-02-30,2029-05-31\n",
            ),
        ),
        (
            "table_bad_date",
            ubuntu_table("24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,soon\n"),
        ),
        (
            "table_bad_date",
            ubuntu_table(&format!(
                "22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,27-06-01\n{good}"
            )),
        ),
        // Rows.
        (
            "table_bad_row",
            ubuntu_table(&format!("{good}24.04 LTS,Noble Numbat,noble\n")),
        ),
        ("table_bad_row", ubuntu_table("24.04,Noble\n")),
        (
            "table_bad_row",
            ubuntu_table(
                "24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,,,,extra\n",
            ),
        ),
        (
            "table_bad_row",
            ubuntu_table("24.04 LTS,Noble Numbat,No ble,2023-10-12,2024-04-25,2029-05-31\n"),
        ),
        // Bytes.
        ("table_malformed", ubuntu_table(&format!("\n{good}"))),
        ("table_malformed", ubuntu_table(&good.replace('\n', "\r\n"))),
        (
            "table_malformed",
            ubuntu_table(&good.replace("Noble Numbat", "\"Noble, Numbat\"")),
        ),
        (
            "table_malformed",
            ubuntu_table(&good.replace("Noble", "N\u{f6}ble")),
        ),
    ];
    let h = Host::new("malformed", &ubuntu("noble"));
    for (code, table) in cases {
        h.table("ubuntu.csv", &table);
        let f = h.check();
        assert_eq!(status(&f), ("unknown", Some(code)), "{table:?}");
    }
    // The good row alone is fine.
    h.table("ubuntu.csv", ubuntu_table(good));
    assert_eq!(status(&h.check()), ("supported", None));
}

#[test]
fn size_and_row_limits() {
    let h = Host::new("limits", &ubuntu("noble"));
    let row = |i: usize| format!("{i},X,r{i},2020-01-01,2020-01-01,2020-01-01\n");
    let mut rows: String = (0..MAX_TABLE_ROWS - 1).map(row).collect();
    rows.push_str("24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31\n");
    h.table("ubuntu.csv", ubuntu_table(&rows));
    assert_eq!(status(&h.check()), ("supported", None), "exactly the limit");
    rows.push_str(&row(MAX_TABLE_ROWS));
    h.table("ubuntu.csv", ubuntu_table(&rows));
    assert_eq!(status(&h.check()), ("unknown", Some("table_too_many_rows")));

    let mut big = ubuntu_table("24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31\n");
    let pad = usize::try_from(MAX_TABLE_BYTES).unwrap() + 1 - big.len();
    big.push_str(&"a".repeat(pad));
    assert_eq!(big.len() as u64, MAX_TABLE_BYTES + 1);
    h.table("ubuntu.csv", &big);
    assert_eq!(status(&h.check()), ("unknown", Some("table_too_large")));

    // A directory where the table should be.
    std::fs::remove_file(h.dir().join("ubuntu.csv")).unwrap();
    std::fs::create_dir(h.dir().join("ubuntu.csv")).unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("table_unreadable")));
}

/// The run writes `os-support.json` and logs `os_support_checked` with the
/// status and dates, even when the input is missing.
#[test]
fn run_writes_fact_and_audit_event() {
    let h = Host::new("run", &ubuntu("noble"));
    h.table(
        "ubuntu.csv",
        ubuntu_table(
            "24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2027-01-31,2027-01-31,2034-04-25\n",
        ),
    );
    let mut events = Vec::new();
    let f = run_os_support(
        OsReleaseAt {
            root: &h.root(),
            owner: me(),
        },
        &h.dir(),
        &h.d.feeds(),
        TODAY,
        WINDOW,
        &mut |k, v| {
            assert!(event_kind::is_known(k));
            events.push((k, v));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(status(&f), ("ending_soon", None));
    let bytes = std::fs::read(h.d.feeds().join("os-support.json")).unwrap();
    assert_eq!(OsSupport::parse(&bytes).unwrap(), f);
    assert_eq!(events.len(), 1);
    let (k, v) = &events[0];
    assert_eq!(*k, event_kind::OS_SUPPORT_CHECKED);
    assert_eq!(
        v,
        &serde_json::json!({"status": "ending_soon", "os": "ubuntu", "release": "noble",
            "eol": "2027-01-31", "eol_lts": null, "eol_server": "2027-01-31",
            "eol_esm": "2034-04-25", "reason": null, "warn_days": 180, "file": "os-support.json",
            "sha256": pezate_plan_model::hash_bytes(&bytes)})
    );
    assert_eq!(
        pezated_collect::os_support::warning_line(&f, true).as_deref(),
        Some("<4>pezated-collect os_support status=ending_soon os=ubuntu release=noble eol=2027-01-31")
    );

    // A feed directory that is not there: feed_failed, then Err.
    let mut events = Vec::new();
    let err = run_os_support(
        OsReleaseAt {
            root: &h.root(),
            owner: me(),
        },
        &h.dir(),
        &h.d.0.join("missing"),
        TODAY,
        WINDOW,
        &mut |k, v| {
            events.push((k, v));
            Ok(())
        },
    )
    .unwrap_err();
    assert!(err.contains("feed_dir_not_dir"), "{err}");
    assert_eq!(
        events,
        [(
            event_kind::FEED_FAILED,
            serde_json::json!({"source": "os-support", "code": "feed_dir_not_dir"})
        )]
    );
    // Not near the end: no warning.
    let fine = check(
        OsReleaseAt {
            root: &h.root(),
            owner: me(),
        },
        &h.dir(),
        "2020-01-01",
        WINDOW,
    );
    assert_eq!(pezated_collect::os_support::warning_line(&fine, true), None);
    // The default window, 90 days: 2027-01-31 is 68 days away.
    assert_eq!(WARN_DAYS, 90);
    assert_eq!(status(&h.check_on(TODAY, WARN_DAYS)), ("ending_soon", None));
    assert_eq!(status(&h.check_on(TODAY, 60)), ("supported", None));
}

/// The os-release file is read as the planner reads it
/// (`pezate_safe_open::os_release`): a link elsewhere is not followed, and
/// a file that is not root's (here: this process's) or is writable by
/// group or others is refused with a stable reason.
#[test]
fn os_release_is_read_without_links_and_checked() {
    let h = Host::new("checked", &ubuntu("noble"));
    let with = |owner: u32| {
        check(
            OsReleaseAt {
                root: &h.root(),
                owner,
            },
            &h.dir(),
            TODAY,
            WINDOW,
        )
    };
    assert_eq!(status(&h.check()), ("unknown", Some("table_missing")));
    assert_eq!(
        status(&with(me().wrapping_add(1))),
        ("unknown", Some("os_release_wrong_owner"))
    );
    std::fs::set_permissions(h.os_release(), std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("os_release_writable")));
    // A link to a file elsewhere: its target is not read, and with no
    // usr/lib/os-release the release is unknown.
    std::fs::rename(h.os_release(), h.d.0.join("elsewhere")).unwrap();
    std::fs::set_permissions(
        h.d.0.join("elsewhere"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::os::unix::fs::symlink("../../elsewhere", h.os_release()).unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("os_release_missing")));
    // usr/lib/os-release a link too: refused.
    std::os::unix::fs::symlink("../../../elsewhere", h.root().join("usr/lib/os-release")).unwrap();
    assert_eq!(status(&h.check()), ("unknown", Some("os_release_link")));
}

/// `openat2_fallback` is logged once, with its code, when the component
/// walk was used (`pezate_safe_open::fallback_used`), and not otherwise.
#[test]
fn openat2_fallback_is_logged_only_when_the_walk_was_used() {
    use pezated_collect::collect::run_openat2_fallback;
    let mut events = Vec::new();
    run_openat2_fallback(false, &mut |k, v| {
        events.push((k, v));
        Ok(())
    })
    .unwrap();
    assert!(events.is_empty());
    run_openat2_fallback(true, &mut |k, v| {
        assert!(event_kind::is_known(k));
        events.push((k, v));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        events,
        [(
            event_kind::OPENAT2_FALLBACK,
            serde_json::json!({"code": "openat2_fallback"})
        )]
    );
}
