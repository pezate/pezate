// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

// Synthetic lists only, written to a temporary directory: no test reads
// the host's /var/lib/apt/lists. The expected values were worked out
// from Debian Policy 5.6.12 (version ordering) and the Debian
// repository format, not taken from another tool's tests.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::*;
use crate::tests::{temp_dir, TmpDir};

const BASE: &str = "repo.example.invalid_debian_dists_stable_";
const SEC: &str = "sec.example.invalid_debian-security_dists_stable-security_";
const BPO: &str = "repo.example.invalid_debian_dists_stable-backports_";

pub(crate) fn uid_of(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().uid()
}

pub(crate) fn put(dir: &Path, name: &str, text: &str) {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// One stanza, with fields the reader does not look at around the three.
pub(crate) fn stanza(name: &str, arch: &str, version: &str) -> String {
    format!(
        "Package: {name}\nSource: src-{name}\nVersion: {version}\nInstalled-Size: 12\n\
         Architecture: {arch}\nDepends: libc6 (>= 2.36)\nDescription: synthetic entry\n \
         a continuation line\nSHA256: {}\n\n",
        "0".repeat(64)
    )
}

/// [`stanza`] with a `Phased-Update-Percentage` field of value `pct`.
pub(crate) fn phased_stanza(name: &str, arch: &str, version: &str, pct: &str) -> String {
    stanza(name, arch, version).replacen(
        "Installed-Size: 12\n",
        &format!("Installed-Size: 12\nPhased-Update-Percentage: {pct}\n"),
        1,
    )
}

pub(crate) const RELEASE: &str = "Origin: Example\nSuite: stable\nCodename: stable\nSHA256:\n \
     0000000000000000000000000000000000000000000000000000000000000000 10 main/binary-amd64/Packages\n";

pub(crate) fn inrelease(body: &str) -> String {
    format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{body}\
         -----BEGIN PGP SIGNATURE-----\n\nnot-a-real-signature\n-----END PGP SIGNATURE-----\n"
    )
}

fn wanted_of(pairs: &[(&str, &[&str])]) -> Wanted {
    pairs
        .iter()
        .map(|(n, archs)| {
            (
                n.to_string(),
                archs.iter().map(|a| a.to_string()).collect::<BTreeSet<_>>(),
            )
        })
        .collect()
}

fn archs(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|a| a.to_string()).collect()
}

/// A lists directory with the base repository's release file and one
/// amd64 list holding `stanzas`.
fn lists(stanzas: &str) -> TmpDir {
    let d = temp_dir();
    put(&d, &format!("{BASE}InRelease"), &inrelease(RELEASE));
    put(&d, &format!("{BASE}main_binary-amd64_Packages"), stanzas);
    d
}

fn scan(d: &Path, w: &Wanted) -> Scan {
    read(d, uid_of(d), w)
}

fn known(v: &str) -> AptNewest {
    AptNewest::Known(v.to_string())
}

#[test]
fn the_newest_version_over_all_lists_is_found() {
    let d = lists(
        &[
            stanza("nginx", "amd64", "1.22.1-9"),
            stanza("zlib1g", "amd64", "1.0"),
        ]
        .concat(),
    );
    put(&d, &format!("{SEC}InRelease"), &inrelease(RELEASE));
    put(
        &d,
        &format!("{SEC}main_binary-amd64_Packages"),
        &[
            stanza("nginx", "amd64", "1.22.1-9+deb12u2"),
            stanza("nginx", "amd64", "1.22.1-9+deb12u1"),
        ]
        .concat(),
    );
    let w = wanted_of(&[("nginx", &["amd64"]), ("curl", &["amd64"])]);
    let s = scan(&d, &w);
    assert_eq!(s.code, None);
    assert!(s.usable() && s.complete);
    assert_eq!(
        (s.lists_used, s.lists_skipped, s.lists_not_automatic),
        (2, 0, 0)
    );
    assert!(s.bytes > 0);
    assert_eq!(
        s.newest("nginx", &archs(&["amd64"])),
        known("1.22.1-9+deb12u2")
    );
    // Read in full and not there.
    assert_eq!(s.newest("curl", &archs(&["amd64"])), AptNewest::NotListed);
    // A package nobody asked for is not kept.
    assert_eq!(s.newest("zlib1g", &archs(&["amd64"])), AptNewest::NotListed);
    // Installed for no architecture the database knows: not known.
    assert_eq!(s.newest("nginx", &archs(&[])), AptNewest::Unknown);
}

#[test]
fn only_the_installed_architecture_and_all_count() {
    let d = lists(
        &[
            stanza("tool", "amd64", "1.0-1"),
            stanza("tool", "all", "1.0-2"),
            stanza("data", "all", "2.0-1"),
            stanza("only-arm", "arm64", "3.0-1"),
            stanza("moved", "all", "1.0"),
            stanza("moved", "amd64", "2.0"),
            stanza("both", "amd64", "1.0-1"),
            stanza("twice", "amd64", "1.0-1"),
        ]
        .concat(),
    );
    put(
        &d,
        &format!("{BASE}main_binary-i386_Packages"),
        &[
            stanza("tool", "i386", "9.0-1"),
            stanza("both", "i386", "1.0-1"),
            stanza("twice", "i386", "1.0-2"),
        ]
        .concat(),
    );
    let w = wanted_of(&[
        ("tool", &["amd64"]),
        ("data", &["all"]),
        ("only-arm", &["amd64"]),
        ("moved", &["all"]),
        ("both", &["amd64", "i386"]),
        ("twice", &["amd64", "i386"]),
    ]);
    let s = scan(&d, &w);
    assert_eq!(s.code, None);
    // amd64 and all count; i386's 9.0-1 does not.
    assert_eq!(s.newest("tool", &archs(&["amd64"])), known("1.0-2"));
    assert_eq!(s.newest("tool", &archs(&["i386"])), known("9.0-1"));
    assert_eq!(s.newest("data", &archs(&["all"])), known("2.0-1"));
    assert_eq!(s.newest("data", &archs(&["amd64"])), known("2.0-1"));
    // Listed for another architecture only: not listed for this one.
    assert_eq!(
        s.newest("only-arm", &archs(&["amd64"])),
        AptNewest::NotListed
    );
    assert_eq!(s.newest("only-arm", &archs(&["arm64"])), known("3.0-1"));
    // Installed as `all`, newer for an architecture: which one apt
    // takes is not known here.
    assert_eq!(s.newest("moved", &archs(&["all"])), AptNewest::Unknown);
    assert_eq!(s.newest("only-arm", &archs(&["all"])), AptNewest::Unknown);
    // Installed for two architectures: the same answer for both, or none.
    assert_eq!(s.newest("both", &archs(&["amd64", "i386"])), known("1.0-1"));
    assert_eq!(
        s.newest("twice", &archs(&["amd64", "i386"])),
        AptNewest::Unknown
    );
}

/// Debian Policy 5.6.12: the epoch first, `~` before everything (the end
/// too), digits by number, `+` after the end. None of these is the order
/// of the texts.
#[test]
fn versions_are_ordered_as_debian_versions() {
    for (lower, higher) in [
        ("9.9-1", "1:1.0-1"),
        ("1.0~rc1-1", "1.0-1"),
        ("1.0-1~bpo12+1", "1.0-1"),
        ("1.0-1", "1.0-1+b1"),
        ("1.0-1+b1", "1.0-1+deb12u1"),
        ("1.9-1", "1.10-1"),
        ("3.2.8-0ubuntu0.24.04.1", "3.2.8-0ubuntu0.24.04.2"),
        ("2:1.0-1", "10:0.1-1"),
    ] {
        for order in [[lower, higher], [higher, lower]] {
            let d = lists(
                &[
                    stanza("pkg", "amd64", order[0]),
                    stanza("pkg", "amd64", order[1]),
                ]
                .concat(),
            );
            let s = scan(&d, &wanted_of(&[("pkg", &["amd64"])]));
            assert_eq!(
                s.newest("pkg", &archs(&["amd64"])),
                known(higher),
                "{order:?}"
            );
        }
    }
    // The same version with and without epoch 0: the first text stays.
    let d = lists(
        &[
            stanza("pkg", "amd64", "0:1.0-1"),
            stanza("pkg", "amd64", "1.0-1"),
        ]
        .concat(),
    );
    let s = scan(&d, &wanted_of(&[("pkg", &["amd64"])]));
    assert_eq!(s.newest("pkg", &archs(&["amd64"])), known("0:1.0-1"));
}

#[test]
fn a_link_is_never_followed() {
    let d = lists(&stanza("nginx", "amd64", "1.0-1"));
    let outside = temp_dir();
    put(&outside, "Packages", &stanza("nginx", "amd64", "9.0-1"));
    std::os::unix::fs::symlink(
        outside.join("Packages"),
        d.join(format!("{BASE}contrib_binary-amd64_Packages")),
    )
    .unwrap();
    let w = wanted_of(&[("nginx", &["amd64"]), ("curl", &["amd64"])]);
    let s = scan(&d, &w);
    assert_eq!(s.code, None);
    assert_eq!((s.lists_used, s.lists_skipped), (1, 1));
    assert!(!s.complete);
    // The link's 9.0-1 is not seen.
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), known("1.0-1"));
    // A list was left out, so "not there" is not known.
    assert_eq!(s.newest("curl", &archs(&["amd64"])), AptNewest::Unknown);

    // Only a link: no list can be used.
    let only = temp_dir();
    put(&only, &format!("{BASE}InRelease"), &inrelease(RELEASE));
    std::os::unix::fs::symlink(
        outside.join("Packages"),
        only.join(format!("{BASE}main_binary-amd64_Packages")),
    )
    .unwrap();
    let s = scan(&only, &w);
    assert_eq!(s.code, Some(LISTS_NO_USABLE_LIST));
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), AptNewest::Unknown);

    // A link as the release file: its list is not used.
    let rel = temp_dir();
    put(&outside, "InRelease", &inrelease(RELEASE));
    std::os::unix::fs::symlink(
        outside.join("InRelease"),
        rel.join(format!("{BASE}InRelease")),
    )
    .unwrap();
    put(
        &rel,
        &format!("{BASE}main_binary-amd64_Packages"),
        &stanza("nginx", "amd64", "1.0-1"),
    );
    assert_eq!(scan(&rel, &w).code, Some(LISTS_NO_USABLE_LIST));

    // The directory itself as a link.
    let link = outside.join("lists");
    std::os::unix::fs::symlink(&*d, &link).unwrap();
    assert_eq!(read(&link, uid_of(&d), &w).code, Some(LISTS_NOT_TRUSTED));
}

#[test]
fn owner_and_mode_are_checked() {
    let d = lists(&stanza("nginx", "amd64", "1.0-1"));
    let w = wanted_of(&[("nginx", &["amd64"])]);
    let me = uid_of(&d);
    let contrib = d.join(format!("{BASE}contrib_binary-amd64_Packages"));
    let main = d.join(format!("{BASE}main_binary-amd64_Packages"));
    assert_eq!(read(&d, me, &w).code, None);
    // Another owner than the expected one: nothing is used.
    let s = read(&d, me + 1, &w);
    assert_eq!(s.code, Some(LISTS_NOT_TRUSTED));
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), AptNewest::Unknown);

    // A list group or others can write is left out; the rest counts.
    put(
        &d,
        &format!("{BASE}contrib_binary-amd64_Packages"),
        &stanza("nginx", "amd64", "9.0-1"),
    );
    for mode in [0o664, 0o646, 0o666] {
        chmod(&contrib, mode);
        let s = read(&d, me, &w);
        assert_eq!(
            (s.code, s.lists_used, s.lists_skipped),
            (None, 1, 1),
            "{mode:o}"
        );
        assert!(!s.complete);
        assert_eq!(
            s.newest("nginx", &archs(&["amd64"])),
            known("1.0-1"),
            "{mode:o}"
        );
    }
    chmod(&contrib, 0o644);
    assert_eq!(
        read(&d, me, &w).newest("nginx", &archs(&["amd64"])),
        known("9.0-1")
    );

    // Every list writable: no list can be used.
    chmod(&contrib, 0o664);
    chmod(&main, 0o664);
    assert_eq!(read(&d, me, &w).code, Some(LISTS_NO_USABLE_LIST));
    chmod(&main, 0o644);

    // A release file others can write: its lists are not used.
    chmod(&d.join(format!("{BASE}InRelease")), 0o646);
    assert_eq!(read(&d, me, &w).code, Some(LISTS_NO_USABLE_LIST));
    chmod(&d.join(format!("{BASE}InRelease")), 0o644);

    // A directory group or others can write.
    for mode in [0o775, 0o757] {
        chmod(&d, mode);
        assert_eq!(read(&d, me, &w).code, Some(LISTS_NOT_TRUSTED), "{mode:o}");
    }
    chmod(&d, 0o755);

    // Not a regular file under the name of a list.
    std::fs::create_dir(d.join(format!("{BASE}extra_binary-amd64_Packages"))).unwrap();
    let s = read(&d, me, &w);
    assert_eq!(s.code, None);
    assert!(!s.complete);
}

#[test]
fn a_missing_directory_is_unknown() {
    let d = temp_dir();
    let w = wanted_of(&[("nginx", &["amd64"])]);
    let s = read(&d.join("none"), uid_of(&d), &w);
    assert_eq!(s.code, Some(LISTS_MISSING));
    assert!(!s.usable());
    // An empty directory: no list.
    assert_eq!(scan(&d, &w).code, Some(LISTS_NO_USABLE_LIST));
    // A file in its place.
    put(&d, "file", "x");
    assert_eq!(
        read(&d.join("file"), uid_of(&d), &w).code,
        Some(LISTS_NOT_TRUSTED)
    );
    for c in CODES {
        assert!(c.starts_with("apt_lists_"), "{c}");
    }
}

#[test]
fn each_limit_makes_everything_unknown() {
    let text = [
        stanza("nginx", "amd64", "1.0-1"),
        stanza("curl", "amd64", "1.0-1"),
    ]
    .concat();
    let d = lists(&text);
    put(&d, &format!("{SEC}InRelease"), &inrelease(RELEASE));
    put(&d, &format!("{SEC}main_binary-amd64_Packages"), &text);
    let w = wanted_of(&[("nginx", &["amd64"])]);
    let me = uid_of(&d);
    let all = Limits::DEFAULT;
    assert_eq!(read_with(&d, me, &w, &all).code, None);
    let list = text.len() as u64;
    let release = inrelease(RELEASE).len() as u64;
    let total = 2 * list + 2 * release;
    let lines = (text.lines().count() as u64).max(inrelease(RELEASE).lines().count() as u64);
    // Exactly at each limit: read. The directory holds four files and
    // its two own entries.
    let exact = Limits {
        dir_entries: 6,
        packages_files: 2,
        release_files: 2,
        packages_bytes: list,
        release_bytes: release,
        total_bytes: total,
        lines,
        stanzas: 2,
    };
    let s = read_with(&d, me, &w, &exact);
    assert_eq!(s.code, None);
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), known("1.0-1"));
    // One under each: unknown, with the code, for every package.
    let under = [
        (
            Limits {
                dir_entries: 5,
                ..exact
            },
            LISTS_TOO_MANY_NAMES,
        ),
        (
            Limits {
                packages_files: 1,
                ..exact
            },
            LISTS_TOO_MANY_FILES,
        ),
        (
            Limits {
                release_files: 1,
                ..exact
            },
            LISTS_TOO_MANY_FILES,
        ),
        (
            Limits {
                packages_bytes: list - 1,
                ..exact
            },
            LISTS_FILE_TOO_LARGE,
        ),
        (
            Limits {
                release_bytes: release - 1,
                ..exact
            },
            LISTS_FILE_TOO_LARGE,
        ),
        (
            Limits {
                total_bytes: total - 1,
                ..exact
            },
            LISTS_TOTAL_TOO_LARGE,
        ),
        (
            Limits {
                lines: lines - 1,
                ..exact
            },
            LISTS_FILE_TOO_LARGE,
        ),
        (
            Limits {
                stanzas: 1,
                ..exact
            },
            LISTS_FILE_TOO_LARGE,
        ),
    ];
    for (limits, code) in under {
        let s = read_with(&d, me, &w, &limits);
        assert_eq!(s.code, Some(code), "{limits:?}");
        assert!(!s.usable() && !s.complete);
        assert_eq!(
            s.newest("nginx", &archs(&["amd64"])),
            AptNewest::Unknown,
            "{code}"
        );
    }
    // The planner's limits are the parsers' own where they have one.
    assert_eq!(all.packages_bytes, pezate_pkgdb::apt::MAX_PACKAGES as u64);
    assert_eq!(all.release_bytes, pezate_pkgdb::apt::MAX_RELEASE as u64);
    assert_eq!(all.stanzas, pezate_pkgdb::apt::MAX_PACKAGES_STANZAS as u64);
    assert!(all.total_bytes >= all.packages_bytes);
}

#[test]
fn a_not_automatic_archive_is_not_used() {
    let d = lists(&stanza("nginx", "amd64", "1.0-1"));
    let backports = format!("{RELEASE}NotAutomatic: yes\nButAutomaticUpgrades: yes\n");
    put(&d, &format!("{BPO}InRelease"), &inrelease(&backports));
    put(
        &d,
        &format!("{BPO}main_binary-amd64_Packages"),
        &[
            stanza("nginx", "amd64", "9.0-1~bpo12+1"),
            stanza("curl", "amd64", "9.0-1~bpo12+1"),
        ]
        .concat(),
    );
    let w = wanted_of(&[("nginx", &["amd64"]), ("curl", &["amd64"])]);
    let s = scan(&d, &w);
    assert_eq!(s.code, None);
    assert_eq!(
        (s.lists_used, s.lists_not_automatic, s.lists_skipped),
        (1, 1, 0)
    );
    // Left out on purpose: the reading is still complete.
    assert!(s.complete);
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), known("1.0-1"));
    // curl is only in the archive left out: the fix may be there, so
    // it is not said to have none. Only the names are kept of it.
    assert_eq!(s.newest("curl", &archs(&["amd64"])), AptNewest::Unknown);
    assert!(s.in_not_automatic("curl") && s.in_not_automatic("nginx"));
    assert!(!s.in_not_automatic("rsync"));
    assert_eq!(
        s.listed("nginx", &archs(&["amd64"])),
        Some(vec!["1.0-1".to_string()])
    );
    assert_eq!(s.listed("curl", &archs(&["amd64"])), Some(Vec::new()));
    // A package in no list at all is still "not listed".
    let more = wanted_of(&[("nginx", &["amd64"]), ("rsync", &["amd64"])]);
    let s = scan(&d, &more);
    assert_eq!(s.newest("rsync", &archs(&["amd64"])), AptNewest::NotListed);

    // The field in any letter case; `no` and no field are automatic.
    for (field, automatic) in [
        ("notautomatic: YES\n", false),
        ("NotAutomatic: no\n", true),
        ("NotAutomatic:yes\n", false),
        ("", true),
    ] {
        put(
            &d,
            &format!("{BPO}InRelease"),
            &inrelease(&format!("{field}{RELEASE}")),
        );
        let s = scan(&d, &w);
        let want = if automatic {
            known("9.0-1~bpo12+1")
        } else {
            known("1.0-1")
        };
        assert_eq!(s.newest("nginx", &archs(&["amd64"])), want, "{field:?}");
    }
    // A plain `Release` file (not clearsigned) is read the same way.
    std::fs::remove_file(d.join(format!("{BPO}InRelease"))).unwrap();
    put(&d, &format!("{BPO}Release"), &backports);
    let s = scan(&d, &w);
    assert_eq!(
        (s.lists_used, s.lists_not_automatic, s.lists_skipped),
        (1, 1, 0)
    );
    // `InRelease` goes before `Release` of the same repository.
    put(&d, &format!("{BPO}InRelease"), &inrelease(RELEASE));
    assert_eq!(
        scan(&d, &w).newest("nginx", &archs(&["amd64"])),
        known("9.0-1~bpo12+1")
    );
    // Only a not-automatic archive: nothing to go by.
    let only = temp_dir();
    put(&only, &format!("{BPO}InRelease"), &inrelease(&backports));
    put(
        &only,
        &format!("{BPO}main_binary-amd64_Packages"),
        &stanza("nginx", "amd64", "9.0-1"),
    );
    let s = scan(&only, &w);
    assert_eq!(s.code, Some(LISTS_NO_USABLE_LIST));
    assert_eq!(s.lists_not_automatic, 1);
}

#[test]
fn only_the_signed_part_of_an_inrelease_is_read() {
    let d = lists(&stanza("nginx", "amd64", "1.0-1"));
    let w = wanted_of(&[("nginx", &["amd64"])]);
    let name = format!("{BASE}InRelease");
    let used = |text: &str| {
        put(&d, &name, text);
        let s = scan(&d, &w);
        (s.lists_used, s.lists_not_automatic, s.lists_skipped)
    };
    // In the armor headers and after the signature: not the signed text.
    let outside = format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nNotAutomatic: yes\nHash: SHA512\n\n{RELEASE}\
         -----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\nNotAutomatic: yes\n"
    );
    assert_eq!(used(&outside), (1, 0, 0));
    // Dash-escaped inside the signed text: read.
    let escaped = inrelease(&format!("{RELEASE}- NotAutomatic: yes\n"));
    assert_eq!(used(&escaped), (0, 1, 0));
    // Refused, so the list is left out: the field twice, a value that is
    // neither yes nor no, a continuation line, a line without a colon, a
    // signed message that never ends, a field cut for its length.
    let long = format!("NotAutomatic: {}yes\n", " ".repeat(600));
    for bad in [
        inrelease(&format!("NotAutomatic: no\n{RELEASE}NotAutomatic: yes\n")),
        inrelease(&format!("NotAutomatic: yes\n{RELEASE}notautomatic: yes\n")),
        inrelease(&format!("{RELEASE}NotAutomatic: maybe\n")),
        inrelease(&format!("{RELEASE}NotAutomatic:\n")),
        inrelease(&format!("{RELEASE}NotAutomatic: no\n yes\n")),
        inrelease(&format!("{RELEASE}no colon here\n")),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{RELEASE}"),
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n".to_string(),
        inrelease(&format!("{RELEASE}{long}")),
    ] {
        assert_eq!(used(&bad), (0, 0, 1), "{bad}");
    }
    // CR LF line ends.
    let crlf = inrelease(&format!("{RELEASE}NotAutomatic: yes\n")).replace('\n', "\r\n");
    assert_eq!(used(&crlf), (0, 1, 0));
}

#[test]
fn a_list_without_its_release_file_is_not_used() {
    let d = lists(&stanza("nginx", "amd64", "1.0-1"));
    // Another repository's list, with no release file of its own.
    put(
        &d,
        &format!("{SEC}main_binary-amd64_Packages"),
        &stanza("nginx", "amd64", "9.0-1"),
    );
    let w = wanted_of(&[("nginx", &["amd64"]), ("curl", &["amd64"])]);
    let s = scan(&d, &w);
    assert_eq!((s.code, s.lists_used, s.lists_skipped), (None, 1, 1));
    assert!(!s.complete);
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), known("1.0-1"));
    assert_eq!(s.newest("curl", &archs(&["amd64"])), AptNewest::Unknown);
    // With it, the list counts.
    put(&d, &format!("{SEC}Release"), RELEASE);
    let s = scan(&d, &w);
    assert!(s.complete);
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), known("9.0-1"));
    assert_eq!(s.newest("curl", &archs(&["amd64"])), AptNewest::NotListed);
    // No release file at all.
    let none = temp_dir();
    put(
        &none,
        &format!("{BASE}main_binary-amd64_Packages"),
        &stanza("nginx", "amd64", "1.0-1"),
    );
    assert_eq!(scan(&none, &w).code, Some(LISTS_NO_USABLE_LIST));
}

#[test]
fn the_release_file_is_the_one_of_the_same_repository() {
    let all: BTreeSet<String> = [
        "h_debian_dists_stable_InRelease",
        "h_debian_dists_stable_Release",
        "h_debian_dists_stable-updates_InRelease",
        "h_debian_dists_stable_updates_Release",
        "h_flat_InRelease",
        "h_debian_InRelease",
        "other_dists_stable_InRelease",
    ]
    .iter()
    .map(|n| n.to_string())
    .collect();
    for (list, want) in [
        (
            "h_debian_dists_stable_main_binary-amd64_Packages",
            Some("h_debian_dists_stable_InRelease"),
        ),
        (
            "h_debian_dists_stable_non-free-firmware_binary-all_Packages",
            Some("h_debian_dists_stable_InRelease"),
        ),
        (
            "h_debian_dists_stable-updates_main_binary-amd64_Packages",
            Some("h_debian_dists_stable-updates_InRelease"),
        ),
        // A suite with a `/` in it: the longest start wins.
        (
            "h_debian_dists_stable_updates_main_binary-amd64_Packages",
            Some("h_debian_dists_stable_updates_Release"),
        ),
        // A flat repository.
        ("h_flat_Packages", Some("h_flat_InRelease")),
        // A flat repository's release file is not one of a suite below it.
        ("h_debian_dists_testing_main_binary-amd64_Packages", None),
        ("h_flat_main_binary-amd64_Packages", None),
        // Another host.
        ("x_debian_dists_stable_main_binary-amd64_Packages", None),
        // Not the name of a list of that suite.
        ("h_debian_dists_stable_main_source_Packages", None),
        ("h_debian_dists_stable_main_binary-AMD64_Packages", None),
    ] {
        assert_eq!(release_of(list, &all), want, "{list}");
    }
}

#[test]
fn a_bad_stanza_refuses_its_whole_list() {
    let good = stanza("nginx", "amd64", "1.0-1");
    let w = wanted_of(&[("nginx", &["amd64"])]);
    let long_version = format!(
        "Package: other\nArchitecture: amd64\nVersion: {}\n\n",
        "1".repeat(257)
    );
    let cut_field = format!(
        "Package: other\nArchitecture: amd64\nVersion: {}1.0\n\n",
        " ".repeat(600)
    );
    for bad in [
        // A version that is not one, in a package nobody asked for.
        "Package: other\nArchitecture: amd64\nVersion: 1.0 beta\n\n".to_string(),
        "Package: other\nArchitecture: amd64\nVersion: a:1.0\n\n".to_string(),
        "Package: other\nArchitecture: amd64\nVersion: 1.0_1\n\n".to_string(),
        "Package: other\nArchitecture: amd64\nVersion:\n\n".to_string(),
        long_version,
        cut_field,
        // A name or an architecture that is not one.
        "Package: Other\nArchitecture: amd64\nVersion: 1.0\n\n".to_string(),
        "Package: other\nArchitecture: AMD64\nVersion: 1.0\n\n".to_string(),
        // A field missing, a field twice, not a stanza.
        "Package: other\nVersion: 1.0\n\n".to_string(),
        "Package: other\nArchitecture: amd64\n\n".to_string(),
        "Architecture: amd64\nVersion: 1.0\n\n".to_string(),
        "Package: other\nArchitecture: amd64\nVersion: 1.0\nVersion: 2.0\n\n".to_string(),
        "Package: other\nArchitecture: amd64\nVersion: 1.0\nnot a field\n\n".to_string(),
        " a continuation first\n\n".to_string(),
        "Package: oth\u{e9}r\nArchitecture: amd64\nVersion: 1.0\n\n".to_string(),
    ] {
        for text in [format!("{good}{bad}"), format!("{bad}{good}")] {
            let d = lists(&text);
            let s = scan(&d, &w);
            assert_eq!(s.code, Some(LISTS_NO_USABLE_LIST), "{bad:?}");
            assert_eq!(s.lists_skipped, 1, "{bad:?}");
            assert_eq!(s.newest("nginx", &archs(&["amd64"])), AptNewest::Unknown);
        }
    }
    // Accepted: no final empty line, CR LF, field names in any case,
    // long lines of other fields, empty lines between stanzas.
    let long_other = format!("Depends: {}\n", "x ".repeat(4000));
    for ok in [
        "Package: nginx\nArchitecture: amd64\nVersion: 1.0-1".to_string(),
        "Package: nginx\r\nArchitecture: amd64\r\nVersion: 1.0-1\r\n\r\n".to_string(),
        "PACKAGE: nginx\narchitecture: amd64\nversion: 1.0-1\n\n".to_string(),
        format!("Package: nginx\n{long_other}Architecture: amd64\nVersion: 1.0-1\n\n"),
        format!("\n\n{good}\n\n\n"),
        "Package:nginx\nArchitecture:\tamd64\nVersion:  1.0-1  \n".to_string(),
    ] {
        let d = lists(&ok);
        let s = scan(&d, &w);
        assert_eq!(s.code, None, "{ok:?}");
        assert_eq!(
            s.newest("nginx", &archs(&["amd64"])),
            known("1.0-1"),
            "{ok:?}"
        );
    }
    // An empty list is a list: read, and the package is not there.
    let d = lists("");
    assert_eq!(
        scan(&d, &w).newest("nginx", &archs(&["amd64"])),
        AptNewest::NotListed
    );
}

#[test]
fn subdirectories_and_compressed_lists_are_not_read() {
    let d = lists(&stanza("nginx", "amd64", "1.0-1"));
    let w = wanted_of(&[("nginx", &["amd64"]), ("curl", &["amd64"])]);
    for sub in ["partial", "auxfiles"] {
        std::fs::create_dir(d.join(sub)).unwrap();
        chmod(&d.join(sub), 0o755);
        put(
            &d.join(sub),
            &format!("{BASE}InRelease"),
            &inrelease(RELEASE),
        );
        put(
            &d.join(sub),
            &format!("{BASE}main_binary-amd64_Packages"),
            &stanza("nginx", "amd64", "9.0-1"),
        );
    }
    put(&d, "lock", "");
    let s = scan(&d, &w);
    assert_eq!((s.code, s.lists_used, s.lists_skipped), (None, 1, 0));
    assert!(s.complete);
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), known("1.0-1"));
    assert_eq!(s.newest("curl", &archs(&["amd64"])), AptNewest::NotListed);
    // A compressed list is not unpacked: the reading is not complete.
    put(
        &d,
        &format!("{BASE}contrib_binary-amd64_Packages.lz4"),
        "not text",
    );
    let s = scan(&d, &w);
    assert_eq!((s.code, s.lists_used, s.lists_skipped), (None, 1, 1));
    assert!(!s.complete);
    assert_eq!(s.newest("nginx", &archs(&["amd64"])), known("1.0-1"));
    assert_eq!(s.newest("curl", &archs(&["amd64"])), AptNewest::Unknown);
}

/// The event holds counts and fixed codes only.
#[test]
fn the_event_holds_no_text_from_the_lists() {
    let d = lists(&stanza("nginx", "amd64", "1.22.1-9+deb12u7"));
    let db =
        pezate_pkgdb::parse_dpkg_status(include_bytes!("../tests/fixtures/dpkg-status")).unwrap();
    let mut facts = crate::tests::facts();
    let w = wanted(&facts, &db);
    assert_eq!(w["nginx"], archs(&["amd64"]));
    let s = scan(&d, &w);
    facts.set_apt_newest(&db, &s);
    let e = s.event("pp-1", &facts);
    assert_eq!(
        e,
        serde_json::json!({
            "plan_id": "pp-1", "state": "read", "code": null, "complete": true,
            "lists_used": 1, "lists_not_automatic": 0, "lists_skipped": 0,
            "bytes": s.bytes,
            "packages_known": 1, "packages_not_listed": 2, "packages_unknown": 0,
        })
    );
    assert!(!e.to_string().contains("deb12u7"));
    let e = Scan::unknown(LISTS_MISSING).event("pp-1", &facts);
    assert_eq!(e["state"], "unknown");
    assert_eq!(e["code"], LISTS_MISSING);
}

/// apt_preferences(5), "Phased Updates": a version with
/// `Phased-Update-Percentage` below 100 is offered to a share of the
/// machines only. It is never the newest version here.
#[test]
fn a_phased_version_is_not_the_newest() {
    let w = wanted_of(&[("rsync", &["amd64"]), ("curl", &["amd64"])]);
    let amd64 = archs(&["amd64"]);
    // The newest is phased at 30: the newest that is not phased counts.
    let d = lists(
        &[
            stanza("rsync", "amd64", "3.2.7-1"),
            stanza("rsync", "amd64", "3.2.7-2"),
            phased_stanza("rsync", "amd64", "3.2.7-3", "30"),
        ]
        .concat(),
    );
    let s = scan(&d, &w);
    assert_eq!((s.code, s.lists_used, s.lists_skipped), (None, 1, 0));
    assert_eq!(s.newest("rsync", &amd64), known("3.2.7-2"));
    assert!(s.phased_above("rsync", &amd64));
    assert!(!s.phased_above("curl", &amd64));
    // At 0 and at 99 the same; at 100 the version is a normal one.
    for (pct, want, above) in [
        ("0", "3.2.7-2", true),
        ("99", "3.2.7-2", true),
        ("100", "3.2.7-3", false),
        (" 100 ", "3.2.7-3", false),
    ] {
        let d = lists(
            &[
                stanza("rsync", "amd64", "3.2.7-2"),
                phased_stanza("rsync", "amd64", "3.2.7-3", pct),
            ]
            .concat(),
        );
        let s = scan(&d, &w);
        assert_eq!(s.newest("rsync", &amd64), known(want), "{pct}");
        assert_eq!(s.phased_above("rsync", &amd64), above, "{pct}");
    }
    // A phased version below the newest one that is not phased changes
    // nothing.
    let d = lists(
        &[
            phased_stanza("rsync", "amd64", "3.2.7-1", "10"),
            stanza("rsync", "amd64", "3.2.7-2"),
        ]
        .concat(),
    );
    let s = scan(&d, &w);
    assert_eq!(s.newest("rsync", &amd64), known("3.2.7-2"));
    assert!(!s.phased_above("rsync", &amd64));
    // Only phased versions: not known, never "not listed".
    let d = lists(&phased_stanza("rsync", "amd64", "3.2.7-3", "30"));
    let s = scan(&d, &w);
    assert!(s.complete);
    assert_eq!(s.newest("rsync", &amd64), AptNewest::Unknown);
    assert!(s.phased_above("rsync", &amd64));
    assert_eq!(s.newest("curl", &amd64), AptNewest::NotListed);
    // A phased `all` version counts for the installed architecture too.
    let d = lists(
        &[
            stanza("rsync", "amd64", "3.2.7-2"),
            phased_stanza("rsync", "all", "3.2.7-3", "50"),
        ]
        .concat(),
    );
    let s = scan(&d, &w);
    assert_eq!(s.newest("rsync", &amd64), known("3.2.7-2"));
    assert!(s.phased_above("rsync", &amd64));
}

/// A version is not phased when any list carries it without the field
/// or at 100: on Ubuntu the security pocket is not phased while the
/// updates pocket may be.
#[test]
fn a_version_not_phased_in_any_list_is_not_phased() {
    let w = wanted_of(&[("rsync", &["amd64"])]);
    let amd64 = archs(&["amd64"]);
    for (updates, security) in [
        (
            phased_stanza("rsync", "amd64", "3.2.7-3", "30"),
            stanza("rsync", "amd64", "3.2.7-3"),
        ),
        (
            phased_stanza("rsync", "amd64", "3.2.7-3", "30"),
            phased_stanza("rsync", "amd64", "3.2.7-3", "100"),
        ),
        (
            stanza("rsync", "amd64", "3.2.7-3"),
            phased_stanza("rsync", "amd64", "3.2.7-3", "0"),
        ),
        // The same version written with epoch 0.
        (
            phased_stanza("rsync", "amd64", "0:3.2.7-3", "30"),
            stanza("rsync", "amd64", "3.2.7-3"),
        ),
    ] {
        let d = lists(&[stanza("rsync", "amd64", "3.2.7-2"), updates].concat());
        put(&d, &format!("{SEC}InRelease"), &inrelease(RELEASE));
        put(&d, &format!("{SEC}main_binary-amd64_Packages"), &security);
        let s = scan(&d, &w);
        assert_eq!(s.lists_used, 2);
        assert_eq!(s.newest("rsync", &amd64), known("3.2.7-3"));
        assert!(!s.phased_above("rsync", &amd64));
    }
    // In one list twice: the same.
    let d = lists(
        &[
            phased_stanza("rsync", "amd64", "3.2.7-3", "30"),
            stanza("rsync", "amd64", "3.2.7-3"),
        ]
        .concat(),
    );
    assert_eq!(scan(&d, &w).newest("rsync", &amd64), known("3.2.7-3"));
    // Not phased for another architecture only: still phased for this.
    let d = lists(
        &[
            stanza("rsync", "amd64", "3.2.7-2"),
            phased_stanza("rsync", "amd64", "3.2.7-3", "30"),
            stanza("rsync", "i386", "3.2.7-3"),
        ]
        .concat(),
    );
    let s = scan(&d, &w);
    assert_eq!(s.newest("rsync", &amd64), known("3.2.7-2"));
    assert!(s.phased_above("rsync", &amd64));
}

/// A percentage that is not an integer from 0 to 100 makes its entry
/// phased, so that entry is not used; the list still is.
#[test]
fn a_malformed_percentage_leaves_out_its_entry_only() {
    let w = wanted_of(&[("rsync", &["amd64"]), ("curl", &["amd64"])]);
    let amd64 = archs(&["amd64"]);
    let long = " ".repeat(600);
    for bad in [
        "", "abc", "101", "1000", "-1", "+30", "30%", "3 0", "30.0", "0x10", "100 100", &long,
    ] {
        let d = lists(
            &[
                stanza("rsync", "amd64", "3.2.7-2"),
                phased_stanza("rsync", "amd64", "3.2.7-3", bad),
                stanza("curl", "amd64", "8.0-1"),
            ]
            .concat(),
        );
        let s = scan(&d, &w);
        assert_eq!(
            (s.code, s.lists_used, s.lists_skipped),
            (None, 1, 0),
            "{bad:?}"
        );
        assert!(s.complete, "{bad:?}");
        assert_eq!(s.newest("rsync", &amd64), known("3.2.7-2"), "{bad:?}");
        assert!(s.phased_above("rsync", &amd64), "{bad:?}");
        // The entries after it are read.
        assert_eq!(s.newest("curl", &amd64), known("8.0-1"), "{bad:?}");
    }
    // The field twice, whatever it says.
    let twice = stanza("rsync", "amd64", "3.2.7-3").replacen(
        "Installed-Size: 12\n",
        "Phased-Update-Percentage: 100\nphased-update-percentage: 100\n",
        1,
    );
    let d = lists(&[stanza("rsync", "amd64", "3.2.7-2"), twice].concat());
    let s = scan(&d, &w);
    assert_eq!((s.code, s.lists_used, s.lists_skipped), (None, 1, 0));
    assert_eq!(s.newest("rsync", &amd64), known("3.2.7-2"));
}

/// Every version text of the installed architecture and `all` is kept,
/// phased or not, up to a fixed count; beyond it nothing is told.
#[test]
fn the_listed_versions_are_kept_up_to_a_limit() {
    let d = lists(
        &[
            stanza("nginx", "amd64", "1.0-1"),
            phased_stanza("nginx", "amd64", "1.0-3", "10"),
            stanza("nginx", "all", "1.0-2"),
            stanza("nginx", "i386", "1.0-9"),
        ]
        .concat(),
    );
    put(
        &d,
        &format!("{SEC}main_binary-amd64_Packages"),
        &stanza("nginx", "amd64", "1.0-1+deb12u1"),
    );
    put(&d, &format!("{SEC}InRelease"), &inrelease(RELEASE));
    let w = wanted_of(&[("nginx", &["amd64"])]);
    let s = scan(&d, &w);
    assert_eq!(s.code, None);
    let listed = s.listed("nginx", &archs(&["amd64"])).unwrap();
    assert_eq!(listed, ["1.0-1", "1.0-1+deb12u1", "1.0-2", "1.0-3"]);
    // Not read: nothing listed is known.
    assert_eq!(
        Scan::unknown(LISTS_MISSING).listed("nginx", &archs(&["amd64"])),
        None
    );

    // One more version than is kept.
    let many: String = (0..=MAX_LISTED_VERSIONS)
        .map(|i| stanza("nginx", "amd64", &format!("2.0-{i}")))
        .collect();
    let d = lists(&many);
    let s = scan(&d, &w);
    assert_eq!(s.code, None);
    assert_eq!(s.listed("nginx", &archs(&["amd64"])), None);
    let at_limit: String = (0..MAX_LISTED_VERSIONS)
        .map(|i| stanza("nginx", "amd64", &format!("2.0-{i}")))
        .collect();
    let d = lists(&at_limit);
    let s = scan(&d, &w);
    assert_eq!(
        s.listed("nginx", &archs(&["amd64"])).map(|l| l.len()),
        Some(MAX_LISTED_VERSIONS)
    );
}
