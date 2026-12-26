// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Synthetic apt lists, dpkg status and md5sums in a temporary directory.
//! Every name is made up.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::os::unix::fs::PermissionsExt;

const OFFICIAL: &str = "deb.example_debian_dists_stable_";
const SECURITY: &str = "deb.example_debian_dists_stable-security_";
const OTHER: &str = "repo.example_apt_dists_stable_";

fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

struct Fx {
    dir: PathBuf,
    check: CustomCheck,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write(p: &Path, content: &[u8]) {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(p, content).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

impl Fx {
    fn new(tag: &str) -> Fx {
        let dir = std::env::temp_dir().join(format!("pezate-custom-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["lists", "info", "root", "etc/sources.list.d", "state"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::fs::set_permissions(dir.join("state"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let paths = AptPaths {
            lists: dir.join("lists"),
            dpkg_info: dir.join("info"),
            root: dir.join("root"),
            sources_list: dir.join("etc/sources.list"),
            sources_d: dir.join("etc/sources.list.d"),
            preferences: dir.join("etc/preferences"),
            preferences_d: dir.join("etc/preferences.d"),
        };
        let check = CustomCheck {
            paths,
            official: Some(vec![
                "deb.example_debian_dists_stable".to_string(), // covers -security too
            ]),
            owner: me(),
            ledger: Some(StateFile::new(dir.join("state"), LEDGER_NAME, me()).unwrap()),
            max_files: MAX_FILES_PER_PACKAGE,
            max_bytes: MAX_BYTES_PER_PLAN,
            use_openat2: true,
        };
        Fx { dir, check }
    }

    /// A repository: `InRelease` for `prefix` listing one `Packages` list
    /// per `(component/binary-arch, content)`.
    fn repo(&self, prefix: &str, lists: &[(&str, &str)]) {
        self.repo_as(prefix, lists, Form::Clearsigned);
    }

    /// The same, with the release file in the given form.
    fn repo_as(&self, prefix: &str, lists: &[(&str, &str)], form: Form) {
        let mut body = String::from("Origin: anything\nSuite: stable\nSHA256:\n");
        for (path, content) in lists {
            body.push_str(&format!(
                " {} {} {path}/Packages\n",
                apt::sha256_hex(content.as_bytes()),
                content.len()
            ));
            let name = format!("{prefix}{}_Packages", path.replace('/', "_"));
            write(&self.check.paths.lists.join(name), content.as_bytes());
        }
        let lists_dir = &self.check.paths.lists;
        match form {
            Form::Clearsigned => {
                let signed = format!(
                    "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{body}\
                     -----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n"
                );
                write(
                    &lists_dir.join(format!("{prefix}InRelease")),
                    signed.as_bytes(),
                );
            }
            Form::PlainInRelease => {
                write(
                    &lists_dir.join(format!("{prefix}InRelease")),
                    body.as_bytes(),
                );
            }
            Form::Release { gpg } => {
                write(&lists_dir.join(format!("{prefix}Release")), body.as_bytes());
                if gpg {
                    write(&lists_dir.join(format!("{prefix}Release.gpg")), b"sig");
                }
            }
        }
    }

    fn info(&self, name: &str, content: &str) {
        write(&self.check.paths.dpkg_info.join(name), content.as_bytes());
    }

    fn file(&self, rel: &str, content: &[u8]) {
        write(&self.check.paths.root.join(rel), content);
    }
}

/// The form of a repository's release file.
#[derive(Clone, Copy)]
enum Form {
    /// An `InRelease` with the clearsigned header.
    Clearsigned,
    /// An `InRelease` that is a plain release file (no header).
    PlainInRelease,
    /// A `Release`, with or without a `Release.gpg` beside it.
    Release { gpg: bool },
}

fn pkg(name: &str, arch: &str, version: &str) -> String {
    format!("Package: {name}\nArchitecture: {arch}\nVersion: {version}\nDescription: x\n\n")
}

fn status(entries: &[(&str, &str, &str)]) -> Db {
    let mut s = String::new();
    for (n, a, v) in entries {
        s.push_str(&format!(
            "Package: {n}\nStatus: install ok installed\nArchitecture: {a}\nVersion: {v}\n\n"
        ));
    }
    pezate_pkgdb::parse_dpkg_status(s.as_bytes()).unwrap()
}

fn upgrade(name: &str, arch: &str, from: &str, to: &str) -> Change {
    Change {
        name: name.into(),
        arch: arch.into(),
        from: Some(from.into()),
        to: Some(to.into()),
        origin: None,
        files: None,
    }
}

fn res(changes: Vec<Change>) -> Resolution {
    Resolution {
        changes,
        pins_by_pattern: false,
    }
}

fn kind(fx: &Fx, db: &Db, c: Change) -> OriginKind {
    let r = fx.check.annotate(db, res(vec![c])).unwrap();
    r.changes[0].origin.as_ref().unwrap().kind
}

/// The official suite has the old version, security the new one.
fn standard(fx: &Fx) {
    fx.repo(
        OFFICIAL,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3"))],
    );
    fx.repo(
        SECURITY,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3+sec1"))],
    );
}

#[test]
fn official_build_is_archive() {
    let fx = Fx::new("archive");
    standard(&fx);
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let r = fx
        .check
        .annotate(
            &db,
            res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
        )
        .unwrap();
    let o = r.changes[0].origin.clone().unwrap();
    assert_eq!(o.kind, OriginKind::Archive);
    assert_eq!(o.installed_in, vec![OFFICIAL.to_string()]);
    assert_eq!(o.target_in, vec![SECURITY.to_string()]);
    pezate_exec::origin::check_facts(&r).unwrap();
}

/// An official prefix whose release file is not signed (a source apt was
/// told to trust unsigned) holds the only copy: not the archive, marked.
#[test]
fn unsigned_official_prefix_is_not_the_archive() {
    let cases = [
        ("plain-inrelease", Form::PlainInRelease, false),
        ("release-no-gpg", Form::Release { gpg: false }, false),
        ("release-gpg", Form::Release { gpg: true }, true),
        ("clearsigned", Form::Clearsigned, true),
    ];
    for (tag, form, archive) in cases {
        let fx = Fx::new(&format!("unsigned-{tag}"));
        fx.repo_as(
            OFFICIAL,
            &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3"))],
            form,
        );
        let db = status(&[("libfoo1", "amd64", "1.2-3")]);
        let r = fx
            .check
            .annotate(
                &db,
                res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
            )
            .unwrap();
        pezate_exec::origin::check_facts(&r).unwrap();
        let o = r.changes[0].origin.clone().unwrap();
        let marked = pezate_exec::marks::fact_marks(&r.changes[0])
            .contains(&pezate_exec::marks::Reason::CustomPackage);
        if archive {
            assert_eq!(o.kind, OriginKind::Archive, "{tag}");
            assert!(!marked, "{tag}");
        } else {
            // No signed official list for the arch: unknown.
            assert_eq!(o.kind, OriginKind::Unknown, "{tag}");
            assert!(marked, "{tag}");
        }
        // Only versions seen in a signed official list enter the ledger.
        let ledger = fx.check.load_ledger();
        assert_eq!(!ledger.is_empty(), archive, "{tag}");
    }
}

/// With a signed official list for the arch beside it, a version found
/// only in the unsigned one is from another repository, marked.
#[test]
fn unsigned_official_prefix_beside_a_signed_one() {
    for (tag, form) in [
        ("plain-inrelease", Form::PlainInRelease),
        ("release-no-gpg", Form::Release { gpg: false }),
    ] {
        let fx = Fx::new(&format!("unsigned-beside-{tag}"));
        fx.repo(
            OFFICIAL,
            &[("main/binary-amd64", &pkg("libbar1", "amd64", "2.0-1"))],
        );
        fx.repo_as(
            SECURITY,
            &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3"))],
            form,
        );
        let db = status(&[("libfoo1", "amd64", "1.2-3")]);
        let r = fx
            .check
            .annotate(
                &db,
                res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
            )
            .unwrap();
        let o = r.changes[0].origin.clone().unwrap();
        assert_eq!(o.kind, OriginKind::OtherRepository, "{tag}");
        assert_eq!(o.installed_in, vec![SECURITY.to_string()], "{tag}");
        assert!(
            pezate_exec::marks::fact_marks(&r.changes[0])
                .contains(&pezate_exec::marks::Reason::CustomPackage),
            "{tag}"
        );
    }
}

#[test]
fn build_only_in_the_dpkg_status() {
    let fx = Fx::new("notin");
    standard(&fx);
    let db = status(&[("libfoo1", "amd64", "1.2-3+local1")]);
    let c = upgrade("libfoo1", "amd64", "1.2-3+local1", "1.2-3+sec1");
    assert_eq!(kind(&fx, &db, c), OriginKind::NotInRepository);
}

#[test]
fn build_only_in_another_repository() {
    let fx = Fx::new("other");
    standard(&fx);
    fx.repo(
        OTHER,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3+corp1"))],
    );
    let db = status(&[("libfoo1", "amd64", "1.2-3+corp1")]);
    let r = fx
        .check
        .annotate(
            &db,
            res(vec![upgrade(
                "libfoo1",
                "amd64",
                "1.2-3+corp1",
                "1.2-3+sec1",
            )]),
        )
        .unwrap();
    let o = r.changes[0].origin.clone().unwrap();
    assert_eq!(o.kind, OriginKind::OtherRepository);
    assert_eq!(o.installed_in, vec![OTHER.to_string()]);
}

#[test]
fn no_official_list_for_the_arch_is_unknown() {
    let fx = Fx::new("unknown");
    standard(&fx);
    let db = status(&[("libfoo1", "i386", "1.2-3")]);
    let c = upgrade("libfoo1", "i386", "1.2-3", "1.2-3+sec1");
    assert_eq!(kind(&fx, &db, c.clone()), OriginKind::Unknown);
    // No lists at all.
    let fx = Fx::new("nolists");
    let c = upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1");
    assert_eq!(kind(&fx, &db, c), OriginKind::Unknown);
}

#[test]
fn architecture_independent_packages() {
    let fx = Fx::new("all");
    fx.repo(
        OFFICIAL,
        &[("main/binary-amd64", &pkg("foo-data", "all", "2.0-1"))],
    );
    let db = status(&[("foo-data", "all", "2.0-1")]);
    assert_eq!(
        kind(&fx, &db, upgrade("foo-data", "all", "2.0-1", "2.0-2")),
        OriginKind::Archive
    );
}

#[test]
fn a_list_whose_hash_differs_refuses() {
    let fx = Fx::new("hash");
    standard(&fx);
    let name = format!("{OFFICIAL}main_binary-amd64_Packages");
    write(
        &fx.check.paths.lists.join(name),
        pkg("libfoo1", "amd64", "1.2-4").as_bytes(),
    );
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let e = fx
        .check
        .annotate(
            &db,
            res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
        )
        .unwrap_err();
    assert_eq!(e.code, "apt_lists_inconsistent");
}

#[test]
fn untrusted_or_unlisted_lists_are_not_used() {
    let fx = Fx::new("untrusted");
    standard(&fx);
    let p = fx
        .check
        .paths
        .lists
        .join(format!("{OFFICIAL}main_binary-amd64_Packages"));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let c = upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1");
    // The security list still covers amd64, so the version is just not
    // found: marked either way.
    assert_eq!(kind(&fx, &db, c.clone()), OriginKind::NotInRepository);
    // Owned by someone else.
    let mut other = fx.check.clone();
    other.owner = me().wrapping_add(1);
    let r = other.annotate(&db, res(vec![c.clone()])).unwrap();
    assert_eq!(
        r.changes[0].origin.as_ref().unwrap().kind,
        OriginKind::Unknown
    );
    // A Packages list its InRelease does not name.
    let fx = Fx::new("unlisted");
    fx.repo(OFFICIAL, &[]);
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{OFFICIAL}main_binary-amd64_Packages")),
        pkg("libfoo1", "amd64", "1.2-3").as_bytes(),
    );
    assert_eq!(kind(&fx, &db, c.clone()), OriginKind::Unknown);
    // A compressed list is not read.
    let fx = Fx::new("compressed");
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{OFFICIAL}main_binary-amd64_Packages.lz4")),
        b"\x04\x22\x4d\x18",
    );
    assert_eq!(kind(&fx, &db, c), OriginKind::Unknown);
}

const PPA: &str = "ppa.example_team_dists_stable_";

/// The verdict and whether it is a second-stage mark, for libfoo1
/// installed as `from` and upgraded to the security version.
fn verdict(fx: &Fx, from: &str) -> (OriginKind, bool) {
    let db = status(&[("libfoo1", "amd64", from)]);
    let r = fx
        .check
        .annotate(
            &db,
            res(vec![upgrade("libfoo1", "amd64", from, "1.2-3+sec1")]),
        )
        .unwrap();
    let marked = pezate_exec::marks::fact_marks(&r.changes[0])
        .contains(&pezate_exec::marks::Reason::CustomPackage);
    (r.changes[0].origin.as_ref().unwrap().kind, marked)
}

/// The stock official lists and one more repository that is not
/// official, whose list holds another package only.
fn with_ppa(tag: &str) -> Fx {
    let fx = Fx::new(tag);
    standard(&fx);
    fx.repo(
        PPA,
        &[("main/binary-amd64", &pkg("libbar1", "amd64", "3.0-1"))],
    );
    fx
}

const DPKG_ONLY: (OriginKind, bool) = (OriginKind::NotInRepository, false);
const NOT_MEASURED: (OriginKind, bool) = (OriginKind::Unknown, true);

/// Every list read as verified: a version in none of them is only in the
/// dpkg status, a fact and not a mark.
#[test]
fn dpkg_only_with_every_list_verified_is_not_marked() {
    let fx = with_ppa("m1-verified");
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), DPKG_ONLY);
    // Read as verified, the same list shows the version: marked as that
    // of another repository.
    let fx = Fx::new("m1-seen");
    standard(&fx);
    fx.repo(
        PPA,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3+ppa1"))],
    );
    assert_eq!(
        verdict(&fx, "1.2-3+ppa1"),
        (OriginKind::OtherRepository, true)
    );
}

/// A compressed list of a repository that is not official is not read,
/// so the installed version may be that repository's: not measured.
#[test]
fn a_compressed_list_of_another_repository_is_not_measured() {
    for suffix in [".xz", ".gz", ".lz4", ".bz2", ".zst"] {
        let fx = with_ppa("m1-compressed");
        write(
            &fx.check
                .paths
                .lists
                .join(format!("{PPA}universe_binary-amd64_Packages{suffix}")),
            b"x",
        );
        assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED, "{suffix}");
        // A version found in an official list is still the archive's,
        // and one found in a verified list of the repository is that
        // repository's.
        assert_eq!(verdict(&fx, "1.2-3"), (OriginKind::Archive, false));
    }
    // Only compressed lists, of another architecture too.
    let fx = Fx::new("m1-compressed-only");
    standard(&fx);
    fx.repo(PPA, &[]);
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{PPA}main_binary-i386_Packages.xz")),
        b"x",
    );
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
    // The same compressed list of an official, signed repository hides
    // no other source's version.
    let fx = with_ppa("m1-compressed-official");
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{OFFICIAL}contrib_binary-amd64_Packages.xz")),
        b"x",
    );
    assert_eq!(verdict(&fx, "1.2-3+local1"), DPKG_ONLY);
    // Under an official prefix whose release file is not signed, it is
    // not official.
    let fx = Fx::new("m1-compressed-unsigned");
    standard(&fx);
    fx.repo_as(
        "deb.example_debian_dists_stable-extra_",
        &[],
        Form::Release { gpg: false },
    );
    write(
        &fx.check
            .paths
            .lists
            .join("deb.example_debian_dists_stable-extra_main_binary-amd64_Packages.xz"),
        b"x",
    );
    assert_eq!(verdict(&fx, "1.2-3+local1"), NOT_MEASURED);
}

/// A list its release file does not name has no hash to check it with,
/// and a list with no release file at all belongs to no known
/// repository: neither is read.
#[test]
fn a_list_missing_from_the_release_file_is_not_measured() {
    let fx = with_ppa("m1-unlisted");
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{PPA}universe_binary-amd64_Packages")),
        pkg("libfoo1", "amd64", "1.2-3+ppa1").as_bytes(),
    );
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
    // No release file for it.
    let fx = Fx::new("m1-no-release");
    standard(&fx);
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{PPA}main_binary-amd64_Packages")),
        pkg("libfoo1", "amd64", "1.2-3+ppa1").as_bytes(),
    );
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
    // A release file that does not parse.
    let fx = Fx::new("m1-bad-release");
    standard(&fx);
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{PPA}main_binary-amd64_Packages")),
        pkg("libfoo1", "amd64", "1.2-3+ppa1").as_bytes(),
    );
    write(
        &fx.check.paths.lists.join(format!("{PPA}InRelease")),
        b"\xff\xfe not a release file",
    );
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
    // Named by its release file, but it does not parse.
    let fx = Fx::new("m1-bad-list");
    standard(&fx);
    fx.repo(PPA, &[("main/binary-amd64", "Package: libx1\n\n")]);
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
}

/// A list, or its release file, that cannot be trusted is not read.
#[test]
fn an_untrusted_list_of_another_repository_is_not_measured() {
    let ppa = |tag: &str| {
        let fx = Fx::new(tag);
        standard(&fx);
        fx.repo(
            PPA,
            &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3+ppa1"))],
        );
        fx
    };
    // Writable by others.
    let fx = ppa("m1-untrusted-list");
    let list = fx
        .check
        .paths
        .lists
        .join(format!("{PPA}main_binary-amd64_Packages"));
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        verdict(&fx, "1.2-3+ppa1"),
        (OriginKind::OtherRepository, true)
    );
    // A link to the list.
    let fx = ppa("m1-untrusted-link");
    let list = fx
        .check
        .paths
        .lists
        .join(format!("{PPA}main_binary-amd64_Packages"));
    let real = fx.dir.join("real-packages");
    std::fs::rename(&list, &real).unwrap();
    std::os::unix::fs::symlink(&real, &list).unwrap();
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
    // The release file is the one that cannot be trusted.
    let fx = ppa("m1-untrusted-release");
    std::fs::set_permissions(
        fx.check.paths.lists.join(format!("{PPA}InRelease")),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
    // The ledger does not clear it: the version may be the other
    // repository's, as when its list is read.
    let fx = ppa("m1-untrusted-ledger");
    let list = fx
        .check
        .paths
        .lists
        .join(format!("{PPA}main_binary-amd64_Packages"));
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o666)).unwrap();
    write(
        &fx.dir.join("state").join(LEDGER_NAME),
        format!(
            "{}\nlibfoo1\tamd64\t1.2-3+ppa1\t{OFFICIAL}\n",
            apt::LEDGER_HEADER
        )
        .as_bytes(),
    );
    assert_eq!(verdict(&fx, "1.2-3+ppa1"), NOT_MEASURED);
}

#[test]
fn ledger_remembers_official_versions_only() {
    let fx = Fx::new("ledger");
    standard(&fx);
    let db = status(&[
        ("libfoo1", "amd64", "1.2-3"),
        ("libbar2", "amd64", "9.9+mine"),
    ]);
    let c = upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1");
    assert_eq!(kind(&fx, &db, c.clone()), OriginKind::Archive);
    let saved = fx.check.ledger.as_ref().unwrap().load().unwrap().unwrap();
    let seen = apt::parse_ledger(&saved).unwrap();
    assert!(seen.contains(&(
        "libfoo1".into(),
        "amd64".into(),
        "1.2-3".into(),
        OFFICIAL.into()
    )));
    // The target seen in the security list is kept as well.
    assert!(seen
        .iter()
        .any(|(_, _, v, p)| v == "1.2-3+sec1" && p == SECURITY));
    // A hand-installed version never enters.
    assert!(!seen.iter().any(|(n, _, _, _)| n == "libbar2"));
    // The old version leaves the archive: seen before, not marked.
    fx.repo(
        OFFICIAL,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-4"))],
    );
    assert_eq!(kind(&fx, &db, c.clone()), OriginKind::SeenBefore);
    // A broken ledger counts as absent.
    write(
        &fx.dir.join("state").join(LEDGER_NAME),
        format!("{}\ngarbage\n", apt::LEDGER_HEADER).as_bytes(),
    );
    assert_eq!(kind(&fx, &db, c.clone()), OriginKind::NotInRepository);
    // Without a ledger at all.
    let mut none = fx.check.clone();
    none.ledger = None;
    let r = none.annotate(&db, res(vec![c])).unwrap();
    assert_eq!(
        r.changes[0].origin.as_ref().unwrap().kind,
        OriginKind::NotInRepository
    );
}

/// A ledger written before only signed lists were recorded (format 1)
/// may hold versions from unsigned repositories: it is not used, so the
/// version stays marked, and the next write replaces it. A ledger in the
/// current format is still honoured.
#[test]
fn ledger_from_before_signed_only_recording_is_not_used() {
    let fx = Fx::new("ledger-old");
    // The official list no longer has 1.2-3; security has the target.
    fx.repo(
        OFFICIAL,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-4"))],
    );
    fx.repo(
        SECURITY,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3+sec1"))],
    );
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let c = upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1");
    let path = fx.dir.join("state").join(LEDGER_NAME);
    let entry = format!("libfoo1\tamd64\t1.2-3\t{OFFICIAL}\n");
    let annotate = || {
        let r = fx.check.annotate(&db, res(vec![c.clone()])).unwrap();
        let marked = pezate_exec::marks::fact_marks(&r.changes[0])
            .contains(&pezate_exec::marks::Reason::CustomPackage);
        (r.changes[0].origin.as_ref().unwrap().kind, marked)
    };

    write(
        &path,
        format!("pezate-seen-versions: 1\n{entry}").as_bytes(),
    );
    assert_eq!(annotate(), (OriginKind::NotInRepository, false));
    // Rewritten in the current format, without the old entry.
    let saved = fx.check.ledger.as_ref().unwrap().load().unwrap().unwrap();
    let seen = apt::parse_ledger(&saved).unwrap();
    assert!(!seen.iter().any(|(_, _, v, _)| v == "1.2-3"));
    assert!(seen
        .iter()
        .any(|(_, _, v, p)| v == "1.2-3+sec1" && p == SECURITY));
    // Still only in the dpkg status on the next run (a fact, not a mark).
    assert_eq!(annotate(), (OriginKind::NotInRepository, false));

    // The same entry in the current format is honoured.
    write(&path, format!("{}\n{entry}", apt::LEDGER_HEADER).as_bytes());
    assert_eq!(annotate(), (OriginKind::SeenBefore, false));
}

#[test]
fn default_official_is_what_the_os_installed() {
    let fx = Fx::new("sources");
    write(
        &fx.check.paths.sources_list,
        b"deb http://deb.example/debian stable main\n",
    );
    write(
        &fx.check.paths.sources_d.join("debian.sources"),
        b"Types: deb\nURIs: http://deb.example/debian\nSuites: stable-security\nComponents: main\n",
    );
    write(
        &fx.check.paths.sources_d.join("vendor.list"),
        b"deb http://repo.example/apt stable main\n",
    );
    assert_eq!(
        default_official(&fx.check.paths, me()),
        vec![SECURITY.to_string(), OFFICIAL.to_string()]
    );
    let mut c = fx.check.clone();
    c.official = None;
    standard(&fx);
    fx.repo(
        OTHER,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3+corp1"))],
    );
    let db = status(&[("libfoo1", "amd64", "1.2-3+corp1")]);
    let r = c
        .annotate(
            &db,
            res(vec![upgrade(
                "libfoo1",
                "amd64",
                "1.2-3+corp1",
                "1.2-3+sec1",
            )]),
        )
        .unwrap();
    assert_eq!(
        r.changes[0].origin.as_ref().unwrap().kind,
        OriginKind::OtherRepository
    );
}

fn md5hex(b: &[u8]) -> String {
    apt::hex(&pezate_pkgdb::md5::md5(b))
}

fn files(fx: &Fx, db: &Db) -> FilesCheck {
    let r = fx
        .check
        .annotate(
            db,
            res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
        )
        .unwrap();
    r.changes[0].files.clone().unwrap()
}

#[test]
fn installed_files_against_md5sums() {
    let fx = Fx::new("md5");
    standard(&fx);
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    fx.file("usr/share/doc/libfoo1/README", b"doc");
    fx.file("etc/foo.conf", b"edited by the admin");
    fx.info(
        "libfoo1:amd64.md5sums",
        &format!(
            "{}  usr/lib/libfoo.so.1\n{}  usr/share/doc/libfoo1/README\n{}  etc/foo.conf\n{}  usr/bin/gone\n",
            md5hex(b"shipped"),
            md5hex(b"doc"),
            md5hex(b"original"),
            md5hex(b"x"),
        ),
    );
    fx.info("libfoo1:amd64.conffiles", "/etc/foo.conf\n");
    let f = files(&fx, &db);
    assert_eq!(f.kind, FilesKind::Unchanged, "{f:?}");
    assert_eq!((f.changed, f.missing, f.unreadable), (0, 1, 0));
    // The configuration file is listed (from dpkg's list only), in the
    // shape the CLI's check accepts, and is never a mark.
    assert_eq!(f.conffiles, 1);
    assert_eq!(f.conffiles_first, vec!["/etc/foo.conf".to_string()]);
    let r = fx
        .check
        .annotate(
            &db,
            res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
        )
        .unwrap();
    assert_eq!(pezate_exec::origin::check_facts(&r), Ok(()));
    let mut without = r.changes[0].clone();
    if let Some(f) = without.files.as_mut() {
        f.conffiles = 0;
        f.conffiles_first.clear();
    }
    assert_eq!(
        pezate_exec::marks::fact_marks(&r.changes[0]),
        pezate_exec::marks::fact_marks(&without)
    );
    assert_eq!(f.conffiles_unread, 0);
    // Lines of the list that cannot be read are counted and passed on,
    // never listed as paths.
    fx.info(
        "libfoo1:amd64.conffiles",
        "/etc/foo.conf\n/etc/foo.d/old remove-on-upgrade\nodd-flag /etc/bar\n",
    );
    let f = files(&fx, &db);
    assert_eq!(f.conffiles_first, vec!["/etc/foo.conf".to_string()]);
    assert_eq!(f.conffiles_unread, 2);
    let r = fx
        .check
        .annotate(
            &db,
            res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
        )
        .unwrap();
    assert_eq!(pezate_exec::origin::check_facts(&r), Ok(()));
    assert_eq!(r.changes[0].files.as_ref().unwrap().conffiles_unread, 2);
    assert!(!f.conffiles_unreadable);
    // A list over the size limit: no paths, no count, and said to be
    // unreadable, in the shape the CLI's check accepts.
    let mut big = String::from("/etc/foo.conf\n");
    big.push_str(&"\n".repeat(pezate_pkgdb::apt::MAX_SMALL));
    fx.info("libfoo1:amd64.conffiles", &big);
    let r = fx
        .check
        .annotate(
            &db,
            res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]),
        )
        .unwrap();
    assert_eq!(pezate_exec::origin::check_facts(&r), Ok(()));
    let f = r.changes[0].files.as_ref().unwrap();
    assert_eq!(
        (f.conffiles, f.conffiles_first.len(), f.conffiles_unread),
        (0, 0, 0)
    );
    assert!(f.conffiles_unreadable);
    fx.info("libfoo1:amd64.conffiles", "/etc/foo.conf\n");
    // Edit a shipped file.
    fx.file("usr/lib/libfoo.so.1", b"patched by hand");
    let f = files(&fx, &db);
    assert_eq!(f.kind, FilesKind::Changed);
    assert_eq!(f.changed, 1);
    assert_eq!(f.first, vec!["/usr/lib/libfoo.so.1".to_string()]);
    // A link at the last component is not followed: counted, not marked.
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    std::fs::remove_file(fx.check.paths.root.join("usr/share/doc/libfoo1/README")).unwrap();
    std::os::unix::fs::symlink(
        fx.check.paths.root.join("usr/lib/libfoo.so.1"),
        fx.check.paths.root.join("usr/share/doc/libfoo1/README"),
    )
    .unwrap();
    let f = files(&fx, &db);
    assert_eq!(f.kind, FilesKind::Unchanged);
    assert_eq!(f.unreadable, 1);
}

/// Whether this kernel opens files under `root` with `openat2` (not in a
/// sandbox that refuses it, nor on a kernel without it).
fn have_openat2(root: &Path) -> bool {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    !matches!(
        rustix::fs::openat2(
            rustix::fs::CWD,
            root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::empty(),
        ),
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM)
    )
}

#[test]
fn md5sums_through_merged_usr_and_links() {
    let fx = Fx::new("md5links");
    standard(&fx);
    let root = fx.check.paths.root.clone();
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    fx.file("usr/lib/libfoo.so.1", b"shipped");
    fx.file("usr/share/real/README", b"doc");
    fx.file("usr/bin/foo", b"tool");
    std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
    std::os::unix::fs::symlink("real", root.join("usr/share/doc")).unwrap();
    std::os::unix::fs::symlink("foo", root.join("usr/bin/foo-link")).unwrap();
    fx.info(
        "libfoo1:amd64.md5sums",
        &format!(
            "{}  usr/lib/libfoo.so.1\n{}  lib/libfoo.so.1\n{}  usr/share/doc/README\n{}  usr/bin/foo-link\n",
            md5hex(b"shipped"),
            md5hex(b"shipped"),
            md5hex(b"doc"),
            md5hex(b"tool"),
        ),
    );
    let f = files(&fx, &db);
    // The middle link and the final link are counted, not marked.
    assert_eq!(f.kind, FilesKind::Unchanged, "{f:?}");
    assert_eq!((f.changed, f.missing, f.unreadable), (0, 0, 2));
    // Opened by openat2: none walked (where the kernel has it).
    let two = have_openat2(&root);
    assert_eq!(f.walked, if two { 0 } else { 2 }, "{f:?}");
    // Forced to the walk: the same verdict, and both opened files counted.
    let mut walk = Fx::new("md5links-walk");
    walk.check = CustomCheck {
        paths: fx.check.paths.clone(),
        use_openat2: false,
        ..walk.check.clone()
    };
    let w = files(&walk, &db);
    assert_eq!(
        (w.kind, w.changed, w.missing, w.unreadable, w.walked),
        (FilesKind::Unchanged, 0, 0, 2, 2),
        "{w:?}"
    );
    // A change seen through the merged /lib is a change.
    fx.file("usr/lib/libfoo.so.1", b"patched");
    let f = files(&fx, &db);
    assert_eq!(f.kind, FilesKind::Changed);
    assert_eq!(f.changed, 2);
}

/// The executor's comparison is the shared one
/// ([`pezate_pkgverify::check_package`]), which the discovery scanner
/// also calls: what `annotate` records is exactly what the shared
/// function answers, under every setting the executor passes, and this
/// module keeps no copy of the reading, opening or hashing.
#[test]
fn md5sums_use_the_shared_function() {
    let fx = Fx::new("md5shared");
    standard(&fx);
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    fx.file("usr/lib/libfoo.so.1", b"patched");
    fx.file("usr/lib/b", b"bbbb");
    std::os::unix::fs::symlink("libfoo.so.1", fx.check.paths.root.join("usr/lib/link")).unwrap();
    fx.info(
        "libfoo1:amd64.md5sums",
        &format!(
            "{}  usr/lib/libfoo.so.1\n{}  usr/lib/b\n{}  usr/lib/link\n{}  usr/lib/gone\n",
            md5hex(b"shipped"),
            md5hex(b"bbbb"),
            md5hex(b"shipped"),
            md5hex(b"x"),
        ),
    );
    let base = fx.check.clone();
    let settings = [
        base.clone(),
        CustomCheck {
            use_openat2: false,
            ..base.clone()
        },
        CustomCheck {
            max_files: 1,
            ..base.clone()
        },
        CustomCheck {
            max_bytes: 9,
            ..base.clone()
        },
        CustomCheck {
            ledger: None,
            ..base
        },
    ];
    let mut kinds = BTreeSet::new();
    for check in settings {
        let mut walk = Fx::new("md5shared-x");
        walk.check = check.clone();
        let got = files(&walk, &db);
        let mut budget = check.max_bytes;
        let want =
            pezate_pkgverify::check_package(&check.verify(), "libfoo1", "amd64", &mut budget);
        let kind = match want.verdict {
            Verdict::Unchanged => FilesKind::Unchanged,
            Verdict::Changed => FilesKind::Changed,
            Verdict::Unknown => FilesKind::Unknown,
        };
        assert_eq!(
            (
                got.kind,
                got.changed,
                got.missing,
                got.unreadable,
                got.walked,
                &got.first
            ),
            (
                kind,
                want.changed,
                want.missing,
                want.unreadable,
                want.walked,
                &want.first
            ),
        );
        assert!(got.first.len() <= MAX_FIRST);
        kinds.insert(got.kind);
    }
    // The settings above reach both a measured and an unmeasured answer.
    assert!(kinds.contains(&FilesKind::Changed) && kinds.contains(&FilesKind::Unknown));
    // No second copy here.
    let src = include_str!("custom.rs");
    for copy in [
        "parse_md5sums",
        "parse_conffiles",
        "read_conffiles",
        "parse_conffile_line",
        "Md5::new",
        "fn open_installed",
        "fn digest",
        "fn read_trusted",
        "openat2_route",
        "safe_open::walk(",
    ] {
        assert!(!src.contains(copy), "custom.rs has its own {copy}");
    }
}

#[test]
fn md5sums_limits_and_absence() {
    let fx = Fx::new("md5lim");
    standard(&fx);
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    // Neither md5sums nor a file list: not measured.
    assert_eq!(files(&fx, &db).kind, FilesKind::Unknown);
    // A file list but no md5sums: nothing to compare.
    fx.info("libfoo1.list", "/usr\n");
    assert_eq!(files(&fx, &db).kind, FilesKind::Unchanged);
    fx.file("usr/lib/a", b"aaaa");
    fx.file("usr/lib/b", b"bbbb");
    fx.info(
        "libfoo1.md5sums",
        &format!(
            "{}  usr/lib/a\n{}  usr/lib/b\n",
            md5hex(b"aaaa"),
            md5hex(b"bbbb")
        ),
    );
    assert_eq!(files(&fx, &db).kind, FilesKind::Unchanged);
    let mut few = Fx::new("md5lim2");
    few.check = CustomCheck {
        paths: fx.check.paths.clone(),
        max_files: 1,
        ..few.check.clone()
    };
    assert_eq!(files(&few, &db).kind, FilesKind::Unknown);
    let mut small = Fx::new("md5lim3");
    small.check = CustomCheck {
        paths: fx.check.paths.clone(),
        max_bytes: 6,
        ..small.check.clone()
    };
    assert_eq!(files(&small, &db).kind, FilesKind::Unknown);
    // A path climbing out is not followed: not measured.
    fx.info(
        "libfoo1.md5sums",
        &format!("{}  usr/../../outside\n", md5hex(b"aaaa")),
    );
    assert_eq!(files(&fx, &db).kind, FilesKind::Unknown);
}

#[test]
fn pins() {
    let fx = Fx::new("pins");
    standard(&fx);
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let c = upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1");
    let r = fx.check.annotate(&db, res(vec![c.clone()])).unwrap();
    assert!(!r.pins_by_pattern);
    write(
        &fx.check.paths.preferences_d.join("keep"),
        b"Package: libfoo1\nPin: version 1.2-3\nPin-Priority: 1001\n",
    );
    let e = fx.check.annotate(&db, res(vec![c.clone()])).unwrap_err();
    assert_eq!(e.code, "pinned_package_in_transaction");
    write(
        &fx.check.paths.preferences_d.join("keep"),
        b"Package: libother*\nPin: release a=stable\nPin-Priority: 900\n",
    );
    // Only official repositories match, at a priority in range: not
    // counted.
    let r = fx.check.annotate(&db, res(vec![c.clone()])).unwrap();
    assert!(!r.pins_by_pattern);
    // Another repository in the same suite: counted.
    fx.repo(
        OTHER,
        &[("main/binary-amd64", &pkg("libbar1", "amd64", "1"))],
    );
    let r = fx.check.annotate(&db, res(vec![c.clone()])).unwrap();
    assert!(r.pins_by_pattern);
    // A preferences file that cannot be trusted: not known, marked.
    write(
        &fx.check.paths.preferences_d.join("keep"),
        b"Package: libzz\n",
    );
    std::fs::set_permissions(
        fx.check.paths.preferences_d.join("keep"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let r = fx.check.annotate(&db, res(vec![c])).unwrap();
    assert!(r.pins_by_pattern);
}

#[test]
fn new_packages_get_no_facts() {
    let fx = Fx::new("new");
    standard(&fx);
    let db = status(&[]);
    let c = Change {
        from: None,
        ..upgrade("libnew1", "amd64", "", "1.0")
    };
    let r = fx.check.annotate(&db, res(vec![c])).unwrap();
    assert_eq!(r.changes[0].origin, None);
    assert_eq!(r.changes[0].files, None);
}

// Pattern pins against the release files. Expected results are written
// from apt_preferences(5): a `Pin: release` selector selects the
// repositories whose release file fields match it.

const UB_SEC: &str = "deb.example_debian_dists_stable-security_";
const ESM: &str = "esm.example_apps_ubuntu_dists_noble-apps-security_";
const ESM_INFRA: &str = "esm.example_infra_ubuntu_dists_noble-infra-security_";

const STOCK_ESM_APPS: &[u8] = b"# Written by a tool\n\
Package: *\n\
Pin: release o=UbuntuESMApps\n\
Pin-Priority: 510\n";
const STOCK_ESM_INFRA: &[u8] = b"Explanation: kept\n\
Package: *\n\
Pin: release o=UbuntuESM\n\
Pin-Priority: 510\n";

impl Fx {
    /// A clearsigned `InRelease` for `prefix` with these header lines and
    /// no lists.
    fn release(&self, prefix: &str, header: &str) {
        let signed = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{header}SHA256:\n\
             -----BEGIN PGP SIGNATURE-----\nx\n-----END PGP SIGNATURE-----\n"
        );
        write(
            &self.check.paths.lists.join(format!("{prefix}InRelease")),
            signed.as_bytes(),
        );
    }

    fn prefs(&self, name: &str, content: &[u8]) {
        write(&self.check.paths.preferences_d.join(name), content);
    }

    /// The official stable-security release, as on a stock machine.
    fn stock(&self) {
        self.release(
            UB_SEC,
            "Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble-security\nCodename: noble\n\
             Components: main universe\n",
        );
        self.prefs("ubuntu-pro-esm-apps", STOCK_ESM_APPS);
        self.prefs("ubuntu-pro-esm-infra", STOCK_ESM_INFRA);
    }

    /// Whether the pins mark a resolution.
    fn counted(&self) -> bool {
        let db = status(&[("libfoo1", "amd64", "1.2-3")]);
        let c = upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1");
        self.check
            .annotate(&db, res(vec![c]))
            .unwrap()
            .pins_by_pattern
    }

    fn counted_now(&self) -> Vec<(String, &'static str)> {
        self.counted_for(&status(&[]), &res(vec![]))
    }

    /// The counted pins for the transaction `r` on a host with `db`, as
    /// `annotate` computes them.
    fn counted_for(&self, db: &Db, r: &Resolution) -> Vec<(String, &'static str)> {
        let lists = read_lists(&self.check, &self.check.official(), &wanted(db, r)).unwrap();
        let pins = read_pins(&self.check.paths, self.check.owner);
        let origin = self.check.origin_facts(&pins, &lists, r);
        pins_counted(&pins, lists.repos.as_deref(), &origin)
    }
}

#[test]
fn stock_esm_pins_without_esm_are_not_counted() {
    let fx = Fx::new("pin-stock");
    fx.stock();
    assert!(!fx.counted());
    assert!(fx.counted_now().is_empty());
    // No release file at all, but a readable lists directory: nothing
    // matches either.
    let fx = Fx::new("pin-stock-empty");
    fx.prefs("ubuntu-pro-esm-apps", STOCK_ESM_APPS);
    assert!(!fx.counted());
}

#[test]
fn a_repository_named_like_esm_that_is_not_official_is_counted() {
    let mut fx = Fx::new("pin-esm-other");
    fx.stock();
    fx.release(
        ESM,
        "Origin: UbuntuESMApps\nSuite: noble-apps-security\nComponents: main\n",
    );
    assert!(fx.counted());
    assert_eq!(
        fx.counted_now(),
        vec![(
            "preferences.d/ubuntu-pro-esm-apps".to_string(),
            "not_official"
        )]
    );
    // The same repository made official by its prefix: not counted.
    fx.check.official = Some(vec![
        "deb.example_debian_dists_stable".to_string(),
        "esm.example_apps_ubuntu_".to_string(),
    ]);
    assert!(!fx.counted());
    // The other ESM pin against an infra repository not made official.
    fx.release(
        ESM_INFRA,
        "Origin: UbuntuESM\nSuite: noble-infra-security\nComponents: main\n",
    );
    assert_eq!(
        fx.counted_now(),
        vec![(
            "preferences.d/ubuntu-pro-esm-infra".to_string(),
            "not_official"
        )]
    );
    // Case does not hide a match.
    let fx = Fx::new("pin-case");
    fx.release(ESM, "Origin: UbuntuESM\nSuite: x\n");
    fx.prefs(
        "p",
        b"Package: *\nPin: release o=ubuntuesm\nPin-Priority: 510\n",
    );
    assert!(fx.counted());
}

#[test]
fn official_matches_count_only_out_of_range_priorities() {
    let fx = Fx::new("pin-prio");
    fx.stock();
    for (prio, want) in [
        (-1, true),
        (0, true),
        (50, true),
        (499, true),
        (500, false),
        (510, false),
        (999, false),
        (1000, true),
        (1001, true),
    ] {
        fx.prefs(
            "admin",
            format!("Package: *\nPin: release a=noble-security\nPin-Priority: {prio}\n").as_bytes(),
        );
        assert_eq!(fx.counted(), want, "{prio}");
        if want {
            assert_eq!(
                fx.counted_now(),
                vec![("preferences.d/admin".to_string(), "priority_out_of_range")]
            );
        }
    }
    // Two terms, both matching official only, at 510.
    fx.prefs(
        "admin",
        b"Package: *\nPin: release o=Ubuntu, n=noble\nPin-Priority: 510\n",
    );
    assert!(!fx.counted());
    // A selector matching nothing is not counted at any priority.
    fx.prefs(
        "admin",
        b"Package: *\nPin: release a=nowhere\nPin-Priority: -1\n",
    );
    assert!(!fx.counted());
}

#[test]
fn unsigned_release_is_never_official() {
    let fx = Fx::new("pin-unsigned");
    // An official prefix, but a plain Release and no signature beside it.
    write(
        &fx.check.paths.lists.join(format!("{UB_SEC}Release")),
        b"Origin: Ubuntu\nSuite: noble-security\nSHA256:\n",
    );
    fx.prefs(
        "p",
        b"Package: *\nPin: release o=Ubuntu\nPin-Priority: 510\n",
    );
    assert_eq!(
        fx.counted_now(),
        vec![("preferences.d/p".to_string(), "not_official")]
    );
    // A trusted signature beside it: official.
    write(
        &fx.check.paths.lists.join(format!("{UB_SEC}Release.gpg")),
        b"sig",
    );
    assert!(!fx.counted());
    // A signature beside it that cannot be trusted: not official.
    std::fs::set_permissions(
        fx.check.paths.lists.join(format!("{UB_SEC}Release.gpg")),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert!(fx.counted());
}

#[test]
fn inrelease_without_clearsign_header_is_never_official() {
    let fx = Fx::new("pin-inrelease-plain");
    let header = "Origin: Ubuntu\nSuite: noble-security\nCodename: noble\n";
    fx.prefs(
        "p",
        b"Package: *\nPin: release o=Ubuntu\nPin-Priority: 510\n",
    );
    // An official prefix, but an InRelease that is a plain release file.
    write(
        &fx.check.paths.lists.join(format!("{UB_SEC}InRelease")),
        format!("{header}SHA256:\n").as_bytes(),
    );
    assert_eq!(
        fx.counted_now(),
        vec![("preferences.d/p".to_string(), "not_official")]
    );
    assert!(fx.counted());
    // A Release.gpg beside it does not make an InRelease signed.
    write(
        &fx.check.paths.lists.join(format!("{UB_SEC}Release.gpg")),
        b"sig",
    );
    assert!(fx.counted());
    // With the clearsigned header: official, as before.
    fx.release(UB_SEC, header);
    assert!(fx.counted_now().is_empty());
    assert!(!fx.counted());
}

#[test]
fn pins_outside_the_subset_are_counted() {
    let fx = Fx::new("pin-subset");
    fx.stock();
    for pin in [
        "release v=24.04",
        "release 12",
        "release a=stable, a=testing",
        "origin \"\"",
        "origin /example/",
        "origin *.example.org",
        "origin ftp.example.org:8080",
        "version 1.*",
        "release n=noble*",
        "release o=\"Ubuntu\"",
    ] {
        fx.prefs(
            "admin",
            format!("Package: *\nPin: {pin}\nPin-Priority: 510\n").as_bytes(),
        );
        assert_eq!(
            fx.counted_now(),
            vec![("preferences.d/admin".to_string(), "unknown_pin")],
            "{pin}"
        );
    }
    // An origin pin that does not keep versions out is counted by its
    // own word.
    fx.prefs(
        "admin",
        b"Package: *\nPin: origin \"ftp.example.org\"\nPin-Priority: 510\n",
    );
    assert_eq!(
        fx.counted_now(),
        vec![("preferences.d/admin".to_string(), "origin_pin_not_negative")]
    );
    for bad in [
        "Package: *\nPin: release o=Ubuntu\n",
        "Package: *\nPin: release o=Ubuntu\nPin: release o=Ubuntu\nPin-Priority: 510\n",
        "Package: *\nPin: release o=Ubuntu\nPin-Priority: 510\nOther: x\n",
        "Package: *\n more\nPin: release o=Ubuntu\nPin-Priority: 510\n",
        "Package: *\nPin: release o=Ubuntu\nPin-Priority: high\n",
    ] {
        fx.prefs("admin", bad.as_bytes());
        assert!(fx.counted(), "{bad:?}");
    }
    // Explanation and comments around a stock record are fine.
    fx.prefs(
        "admin",
        b"# note\nExplanation: a\nPackage: *\nPin: release o=Ubuntu\nPin-Priority: 510\n",
    );
    assert!(!fx.counted());
    // Too large a file, or too many words in Package:.
    let words = vec!["lib*"; apt::MAX_PACKAGE_WORDS + 1].join(" ");
    fx.prefs(
        "admin",
        format!("Package: {words}\nPin: release o=Ubuntu\nPin-Priority: 510\n").as_bytes(),
    );
    assert!(fx.counted());
    fx.prefs("admin", &vec![b'#'; apt::MAX_SMALL + 1]);
    assert_eq!(
        fx.counted_now(),
        vec![("preferences.d/admin".to_string(), "unreadable_file")]
    );
}

#[test]
fn untrusted_pin_files_are_counted() {
    let fx = Fx::new("pin-untrusted");
    fx.stock();
    let p = fx.check.paths.preferences_d.join("ubuntu-pro-esm-apps");
    for mode in [0o664, 0o646] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            fx.counted_now(),
            vec![(
                "preferences.d/ubuntu-pro-esm-apps".to_string(),
                "untrusted_file"
            )],
            "{mode:o}"
        );
    }
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!fx.counted());
    // A link, even to a good file.
    std::os::unix::fs::symlink(&p, fx.check.paths.preferences_d.join("link")).unwrap();
    assert_eq!(
        fx.counted_now(),
        vec![("preferences.d/link".to_string(), "untrusted_file")]
    );
    std::fs::remove_file(fx.check.paths.preferences_d.join("link")).unwrap();
    // A directory inside is skipped; /etc/apt/preferences is read too.
    std::fs::create_dir(fx.check.paths.preferences_d.join("sub")).unwrap();
    assert!(!fx.counted());
    write(
        &fx.check.paths.preferences,
        b"Package: *\nPin: release o=Other\nPin-Priority: 510\n",
    );
    std::fs::set_permissions(
        &fx.check.paths.preferences,
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(
        fx.counted_now(),
        vec![("preferences".to_string(), "untrusted_file")]
    );
}

#[test]
fn release_files_not_known_count_release_pins() {
    // No lists directory.
    let fx = Fx::new("pin-nolists");
    fx.stock();
    std::fs::remove_dir_all(&fx.check.paths.lists).unwrap();
    assert_eq!(fx.counted_now().len(), 2);
    assert!(fx.counted_now().iter().all(|(_, r)| *r == "lists_unknown"));
    // Without a pattern record, nothing is counted.
    std::fs::remove_dir_all(&fx.check.paths.preferences_d).unwrap();
    assert!(!fx.counted());
    // A release file that is not trusted, or broken.
    let fx = Fx::new("pin-badrel");
    fx.stock();
    fx.release(OTHER, "Origin: Other\n");
    let rel = fx.check.paths.lists.join(format!("{OTHER}InRelease"));
    std::fs::set_permissions(&rel, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(fx.counted());
    write(&rel, b"Origin: Other\nOrigin: Again\nSHA256:\n");
    assert!(fx.counted());
    write(&rel, b"-----BEGIN PGP SIGNED MESSAGE-----\n\nOrigin: x\n");
    assert!(fx.counted());
    // A release file with no SHA256 is not one apt uses as it is.
    write(&rel, b"Origin: Other\n");
    assert!(fx.counted());
    write(&rel, b"Origin: Other\nSHA256:\n");
    assert!(!fx.counted());
    // A Packages list (compressed) no release file covers.
    write(
        &fx.check
            .paths
            .lists
            .join("nowhere.example_dists_x_main_binary-amd64_Packages.lz4"),
        b"x",
    );
    assert_eq!(
        fx.counted_now(),
        vec![
            (
                "preferences.d/ubuntu-pro-esm-apps".to_string(),
                "lists_unknown"
            ),
            (
                "preferences.d/ubuntu-pro-esm-infra".to_string(),
                "lists_unknown"
            ),
        ]
    );
}

#[test]
fn component_selectors_match_per_component() {
    let fx = Fx::new("pin-comp");
    fx.stock();
    fx.release(OTHER, "Origin: Other\nSuite: stable\nComponents: contrib\n");
    fx.prefs("c", b"Package: *\nPin: release c=main\nPin-Priority: 510\n");
    assert!(!fx.counted());
    fx.release(
        OTHER,
        "Origin: Other\nSuite: stable\nComponents: contrib main\n",
    );
    assert!(fx.counted());
    // A release file without Components matches any c=.
    fx.release(OTHER, "Origin: Other\nSuite: stable\n");
    assert!(fx.counted());
}

#[test]
fn mixed_names_and_patterns() {
    let fx = Fx::new("pin-mixed");
    fx.stock();
    fx.prefs(
        "m",
        b"Package: libbar1 *\nPin: release o=Ubuntu\nPin-Priority: 510\n",
    );
    // The pattern is checked; it matches official only.
    assert!(!fx.counted());
    // The name is still refused in a transaction.
    let db = status(&[("libbar1", "amd64", "1")]);
    let e = fx
        .check
        .annotate(&db, res(vec![upgrade("libbar1", "amd64", "1", "2")]))
        .unwrap_err();
    assert_eq!(e.code, "pinned_package_in_transaction");
}

#[test]
fn journal_line_names_counted_files() {
    assert_eq!(pins_line(&[]), None);
    assert_eq!(
        pins_line(&[
            ("preferences.d/a".to_string(), "not_official"),
            ("preferences".to_string(), "untrusted_file"),
        ])
        .unwrap(),
        "<5>pezated-exec pattern_pins_counted \
         files=preferences.d/a:not_official,preferences:untrusted_file"
    );
    let many: Vec<(String, &'static str)> = (0..MAX_PIN_FILES_SHOWN + 2)
        .map(|i| (format!("preferences.d/f{i}"), "unknown_pin"))
        .collect();
    let line = pins_line(&many).unwrap();
    assert!(
        line.ends_with("preferences.d/f7:unknown_pin more=2"),
        "{line}"
    );
    // Names that are not plain are not written.
    assert_eq!(pin_label("ok.pref"), "preferences.d/ok.pref");
    assert_eq!(pin_label("bad name"), "preferences.d/?");
    assert_eq!(pin_label("a\u{1b}[1m"), "preferences.d/?");
    assert_eq!(pin_label(&"a".repeat(65)), "preferences.d/?");
}

// A `Pin: origin <host>` record, as the installer writes for its own
// repository. Expected results are written from apt_preferences(5): a
// negative priority keeps the versions the named host offers from being
// installed, and does nothing else.

const PZ_HOST: &str = "repo.example.invalid";
const PZ: &str = "repo.example.invalid_apt_dists_stable_";

/// The preferences file the installer writes for `host`.
fn installer_prefs(host: &str) -> Vec<u8> {
    format!(
        "Explanation: Added by the installer. From the pezate repository only the\n\
         Explanation: package pezate may be installed; any other package from it is refused.\n\
         Package: pezate\n\
         Pin: origin \"{host}\"\n\
         Pin-Priority: 500\n\
         \n\
         Explanation: Every other package from the pezate repository.\n\
         Package: *\n\
         Pin: origin \"{host}\"\n\
         Pin-Priority: -1\n"
    )
    .into_bytes()
}

/// One record: every package, an origin pin on `host`, `priority`.
fn origin_pin(host: &str, priority: i32) -> Vec<u8> {
    format!("Package: *\nPin: origin \"{host}\"\nPin-Priority: {priority}\n").into_bytes()
}

impl Fx {
    /// The stock official lists, the pezate repository's own list under
    /// `prefix`, and the sources that name them.
    fn with_pezate_repo(tag: &str, prefix: &str, uri: &str) -> Fx {
        let fx = Fx::new(tag);
        standard(&fx);
        fx.repo(
            prefix,
            &[("main/binary-amd64", &pkg("pezate", "amd64", "0.5.1"))],
        );
        write(
            &fx.check.paths.sources_list,
            b"deb http://deb.example/debian stable main\n\
              deb http://deb.example/debian stable-security main\n",
        );
        write(
            &fx.check.paths.sources_d.join("pezate.list"),
            format!("deb [signed-by=/usr/share/keyrings/pezate.gpg] {uri} stable main\n")
                .as_bytes(),
        );
        fx
    }

    /// As on a host set up by the installer.
    fn installed(tag: &str) -> Fx {
        let fx = Fx::with_pezate_repo(tag, PZ, "https://repo.example.invalid/apt");
        fx.prefs("pezate", &installer_prefs(PZ_HOST));
        fx
    }

    /// The counted pins for the stock upgrade of libfoo1 from the
    /// official lists.
    fn counted_stock(&self) -> Vec<(String, &'static str)> {
        let db = status(&[("libfoo1", "amd64", "1.2-3")]);
        let r = res(vec![upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1")]);
        self.counted_for(&db, &r)
    }
}

fn one_counted(label: &str, reason: &'static str) -> Vec<(String, &'static str)> {
    vec![(format!("preferences.d/{label}"), reason)]
}

#[test]
fn the_installers_own_pin_is_not_counted() {
    let fx = Fx::installed("opin-installer");
    assert!(fx.counted_stock().is_empty());
    assert_eq!(pins_line(&fx.counted_stock()), None);
    // Through `annotate`: no mark on the resolution.
    assert!(!fx.counted());
    // The same content under another name: the name plays no part.
    let fx = Fx::with_pezate_repo("opin-other-name", PZ, "https://repo.example.invalid/apt");
    fx.prefs("zz-admin", &installer_prefs(PZ_HOST));
    assert!(fx.counted_stock().is_empty());
    assert!(!fx.counted());
    // In /etc/apt/preferences itself.
    let fx = Fx::with_pezate_repo("opin-main-file", PZ, "https://repo.example.invalid/apt");
    write(&fx.check.paths.preferences, &installer_prefs(PZ_HOST));
    assert!(fx.counted_stock().is_empty());
    // Unquoted, and any negative priority.
    for text in [
        "Package: *\nPin: origin repo.example.invalid\nPin-Priority: -1\n",
        "Package: *\nPin: origin \"repo.example.invalid\"\nPin-Priority: -32768\n",
    ] {
        let fx = Fx::with_pezate_repo("opin-forms", PZ, "https://repo.example.invalid/apt");
        fx.prefs("pezate", text.as_bytes());
        assert!(fx.counted_stock().is_empty(), "{text:?}");
    }
    // A host that offers nothing here at all (no list, no source).
    let fx = Fx::new("opin-no-list");
    standard(&fx);
    fx.prefs("pezate", &installer_prefs(PZ_HOST));
    assert!(fx.counted_stock().is_empty());
    // A transaction with nothing to install (removals only).
    let fx = Fx::installed("opin-removal");
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let mut gone = upgrade("libfoo1", "amd64", "1.2-3", "");
    gone.to = None;
    assert!(fx.counted_for(&db, &res(vec![gone])).is_empty());
}

/// The file name gives nothing: a file called as the installer's that
/// holds another pin is counted like any other.
#[test]
fn a_file_named_like_the_installers_is_judged_by_its_records() {
    let fx = Fx::installed("opin-name-only");
    fx.release(OTHER, "Origin: Evil\nSuite: stable\n");
    fx.prefs(
        "pezate",
        b"Package: *\nPin: release o=Evil\nPin-Priority: 990\n",
    );
    assert_eq!(fx.counted_stock(), one_counted("pezate", "not_official"));
    assert!(fx.counted());
    fx.prefs("pezate", &origin_pin(PZ_HOST, 990));
    assert_eq!(
        fx.counted_stock(),
        one_counted("pezate", "origin_pin_not_negative")
    );
    // A second record in the installer's file that is counted.
    let mut two = installer_prefs(PZ_HOST);
    two.extend_from_slice(b"\nPackage: *\nPin: version 1.*\nPin-Priority: -1\n");
    fx.prefs("pezate", &two);
    assert_eq!(fx.counted_stock(), one_counted("pezate", "unknown_pin"));
}

#[test]
fn an_origin_pin_that_is_not_negative_is_counted() {
    let fx = Fx::installed("opin-priority");
    for priority in [0, 1, 100, 500, 990, 1000, 1001, i32::MAX] {
        fx.prefs("pezate", &origin_pin(PZ_HOST, priority));
        assert_eq!(
            fx.counted_stock(),
            one_counted("pezate", "origin_pin_not_negative"),
            "{priority}"
        );
        assert!(fx.counted(), "{priority}");
    }
    fx.prefs(
        "pezate",
        b"Package: *\nPin: origin \"repo.example.invalid\"\nPin-Priority: +1\n",
    );
    assert_eq!(
        fx.counted_stock(),
        one_counted("pezate", "origin_pin_not_negative")
    );
    for priority in [-1, -500, i32::MIN] {
        fx.prefs("pezate", &origin_pin(PZ_HOST, priority));
        assert!(fx.counted_stock().is_empty(), "{priority}");
    }
}

#[test]
fn an_origin_pin_on_some_packages_only_is_counted() {
    let fx = Fx::installed("opin-package");
    for package in [
        "lib*",
        "* libzz1",
        "libzz1 *",
        "/^lib/",
        "src:libzz",
        "*:amd64",
        "* *",
    ] {
        fx.prefs(
            "pezate",
            format!("Package: {package}\nPin: origin \"{PZ_HOST}\"\nPin-Priority: -1\n").as_bytes(),
        );
        assert_eq!(
            fx.counted_stock(),
            one_counted("pezate", "origin_pin_not_any_package"),
            "{package}"
        );
    }
}

/// Every other selector stays counted as before.
#[test]
fn other_selectors_with_a_negative_priority_are_counted() {
    let fx = Fx::installed("opin-selectors");
    fx.release(OTHER, "Origin: Other\nSuite: stable\n");
    for (pin, reason) in [
        ("release o=Other", "not_official"),
        ("release a=stable", "not_official"),
        ("release v=1", "unknown_pin"),
        ("version 1.*", "unknown_pin"),
        ("origin /repo\\.example\\.invalid/", "unknown_pin"),
        ("origin *.example.invalid", "unknown_pin"),
        ("origin repo.example.?nvalid", "unknown_pin"),
        ("origin \"\"", "unknown_pin"),
        ("origin repo.example.invalid:443", "unknown_pin"),
        ("origin user@repo.example.invalid", "unknown_pin"),
        ("origin https://repo.example.invalid", "unknown_pin"),
        ("origin \"repo.example.invalid\" x", "unknown_pin"),
        ("origin repo.example.invalid, a=stable", "unknown_pin"),
    ] {
        fx.prefs(
            "pezate",
            format!("Package: *\nPin: {pin}\nPin-Priority: -1\n").as_bytes(),
        );
        assert_eq!(fx.counted_stock(), one_counted("pezate", reason), "{pin}");
    }
}

#[test]
fn an_origin_pin_on_a_host_that_serves_a_target_is_counted() {
    let want = one_counted("pezate", "origin_pin_in_transaction");
    // The target is only in that host's list.
    let fx = Fx::installed("opin-target");
    let db = status(&[("pezate", "amd64", "0.5.0"), ("libfoo1", "amd64", "1.2-3")]);
    fx.prefs("pezate", &origin_pin(PZ_HOST, -1));
    let r = res(vec![
        upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1"),
        upgrade("pezate", "amd64", "0.5.0", "0.5.1"),
    ]);
    assert_eq!(fx.counted_for(&db, &r), want);
    assert!(fx.check.annotate(&db, r).unwrap().pins_by_pattern);
    // The same version is in an official list too.
    let fx = Fx::new("opin-target-both");
    standard(&fx);
    fx.repo(
        PZ,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "1.2-3+sec1"))],
    );
    fx.prefs("pezate", &installer_prefs(PZ_HOST));
    assert_eq!(fx.counted_stock(), want);
    // An architecture-independent build of it there.
    let fx = Fx::new("opin-target-all");
    standard(&fx);
    fx.repo(
        PZ,
        &[("main/binary-all", &pkg("libfoo1", "all", "1.2-3+sec1"))],
    );
    fx.prefs("pezate", &installer_prefs(PZ_HOST));
    assert_eq!(fx.counted_stock(), want);
    // The change is a new package from that host.
    let fx = Fx::installed("opin-target-new");
    fx.repo(
        PZ,
        &[("main/binary-amd64", &pkg("libnew1", "amd64", "1.0"))],
    );
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let new = Change {
        from: None,
        ..upgrade("libnew1", "amd64", "", "1.0")
    };
    let r = res(vec![
        upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1"),
        new,
    ]);
    assert_eq!(fx.counted_for(&db, &r), want);
    // Another version of a package of the transaction there, which is
    // not the target: the pin is not about this transaction.
    let fx = Fx::new("opin-other-version");
    standard(&fx);
    fx.repo(
        PZ,
        &[("main/binary-amd64", &pkg("libfoo1", "amd64", "9.9"))],
    );
    fx.prefs("pezate", &installer_prefs(PZ_HOST));
    assert!(fx.counted_stock().is_empty());
}

#[test]
fn an_origin_pin_is_counted_when_a_target_is_in_no_verified_list() {
    let fx = Fx::installed("opin-target-nowhere");
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    let r = res(vec![upgrade("libfoo1", "amd64", "1.2-3", "7.7-not-listed")]);
    assert_eq!(
        fx.counted_for(&db, &r),
        one_counted("pezate", "origin_pin_in_transaction")
    );
    // One known target and one unknown: counted.
    let new = Change {
        from: None,
        ..upgrade("libnowhere1", "amd64", "", "1.0")
    };
    let r = res(vec![
        upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+sec1"),
        new,
    ]);
    assert_eq!(
        fx.counted_for(&db, &r),
        one_counted("pezate", "origin_pin_in_transaction")
    );
    // The target is in a list for another architecture only.
    let r = res(vec![upgrade("libfoo1", "arm64", "1.2-3", "1.2-3+sec1")]);
    assert_eq!(
        fx.counted_for(&db, &r),
        one_counted("pezate", "origin_pin_in_transaction")
    );
}

/// Hosts are compared byte for byte. The same host written in another
/// case, with a port or with a user part, in a list file name or in a
/// sources file, counts the pin.
#[test]
fn an_origin_pin_is_counted_when_the_host_is_written_another_way() {
    let want = one_counted("pezate", "origin_pin_host_unclear");
    // In the list file names.
    for prefix in [
        "Repo.Example.invalid_apt_dists_stable_",
        "REPO.EXAMPLE.INVALID_apt_dists_stable_",
        "repo.example.invalid:8080_apt_dists_stable_",
        "repo.example.invalid._apt_dists_stable_",
    ] {
        let fx = Fx::with_pezate_repo("opin-list-host", prefix, "https://other.invalid/apt");
        fx.prefs("pezate", &installer_prefs(PZ_HOST));
        assert_eq!(fx.counted_stock(), want, "{prefix}");
        assert!(fx.counted(), "{prefix}");
    }
    // In the sources, where a user part is kept (a list file name has
    // none).
    for uri in [
        "https://Repo.Example.invalid/apt",
        "https://repo.example.invalid:8443/apt",
        "https://repo.example.invalid:/apt",
        "https://user@repo.example.invalid/apt",
        "https://user:secret@repo.example.invalid/apt",
        "https://user:secret@repo.example.invalid:443/apt",
        "https://repo.example.invalid./apt",
        // No plain host can be read: not known.
        "https://[2001:db8::1]/apt",
        "https://repo%2eexample.invalid/apt",
    ] {
        let fx = Fx::with_pezate_repo("opin-source-host", PZ, uri);
        fx.prefs("pezate", &installer_prefs(PZ_HOST));
        assert_eq!(fx.counted_stock(), want, "{uri}");
        assert!(fx.counted(), "{uri}");
    }
    // In a commented-out line and in a deb822 file: scanned too.
    let fx = Fx::installed("opin-source-comment");
    write(
        &fx.check.paths.sources_d.join("old.list"),
        b"# deb https://user@repo.example.invalid/apt stable main\n",
    );
    assert_eq!(fx.counted_stock(), want);
    let fx = Fx::installed("opin-source-deb822");
    write(
        &fx.check.paths.sources_d.join("extra.sources"),
        b"Types: deb\nURIs: https://x.invalid/a https://REPO.example.invalid/apt\nSuites: stable\n",
    );
    assert_eq!(fx.counted_stock(), want);
    // The pin's own case is not folded: it differs from the lists.
    let fx = Fx::installed("opin-pin-case");
    fx.prefs("pezate", &installer_prefs("Repo.Example.Invalid"));
    assert_eq!(fx.counted_stock(), want);
    // Another host with a port or a user part is another host.
    let fx = Fx::installed("opin-other-host");
    write(
        &fx.check.paths.sources_d.join("corp.list"),
        b"deb https://user:secret@mirror.invalid:8443/apt stable main\n",
    );
    assert!(fx.counted_stock().is_empty());
}

#[test]
fn an_origin_pin_is_counted_when_the_sources_are_not_known() {
    let want = one_counted("pezate", "sources_unknown");
    let fx = Fx::installed("opin-sources-mode");
    let p = fx.check.paths.sources_d.join("pezate.list");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(fx.counted_stock(), want);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(fx.counted_stock().is_empty());
    // A link in sources.list.d, even to a good file.
    std::os::unix::fs::symlink(&p, fx.check.paths.sources_d.join("link.list")).unwrap();
    assert_eq!(fx.counted_stock(), want);
    std::fs::remove_file(fx.check.paths.sources_d.join("link.list")).unwrap();
    // Too large a file.
    write(
        &fx.check.paths.sources_d.join("big.list"),
        &vec![b'#'; apt::MAX_SMALL + 1],
    );
    assert_eq!(fx.counted_stock(), want);
    std::fs::remove_file(fx.check.paths.sources_d.join("big.list")).unwrap();
    // A directory inside is skipped; no sources at all is known (empty).
    std::fs::create_dir(fx.check.paths.sources_d.join("sub")).unwrap();
    assert!(fx.counted_stock().is_empty());
    std::fs::remove_file(&p).unwrap();
    std::fs::remove_file(&fx.check.paths.sources_list).unwrap();
    assert!(fx.counted_stock().is_empty());
    // The sources are not read at all without an origin pin.
    let fx = Fx::installed("opin-sources-unused");
    fx.prefs(
        "pezate",
        b"Package: pezate\nPin: version 0.5.1\nPin-Priority: 500\n",
    );
    std::fs::set_permissions(
        fx.check.paths.sources_d.join("pezate.list"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert!(fx.counted_stock().is_empty());
}

/// Whether `sources.list.d` or `preferences.d` is there must be known:
/// only "not found" means absent.
#[test]
fn a_directory_that_cannot_be_looked_at_is_not_absent() {
    // No sources.list.d at all: absent, nothing to read.
    let mut fx = Fx::installed("opin-sources-d-gone");
    std::fs::remove_dir_all(&fx.check.paths.sources_d).unwrap();
    assert!(fx.counted_stock().is_empty());
    // Looking at it fails with something other than "not found" (here
    // its parent is a regular file): the sources are not known.
    fx.check.paths.sources_d = fx.check.paths.sources_list.join("sources.list.d");
    assert!(!dir_absent(&fx.check.paths.sources_d));
    assert_eq!(fx.counted_stock(), one_counted("pezate", "sources_unknown"));
    // A link that leads nowhere is not "absent" either.
    let mut fx = Fx::installed("opin-sources-d-link");
    std::fs::remove_dir_all(&fx.check.paths.sources_d).unwrap();
    std::os::unix::fs::symlink(fx.dir.join("nowhere"), &fx.check.paths.sources_d).unwrap();
    assert_eq!(fx.counted_stock(), one_counted("pezate", "sources_unknown"));
    fx.check.paths.sources_d = fx.dir.join("etc/none");
    assert!(dir_absent(&fx.check.paths.sources_d));
    assert!(fx.counted_stock().is_empty());

    // The same for preferences.d: its pins are not known.
    let mut fx = Fx::new("pins-d-unknown");
    fx.stock();
    assert!(!fx.counted());
    write(&fx.check.paths.sources_list, b"");
    fx.check.paths.preferences_d = fx.check.paths.sources_list.join("preferences.d");
    assert_eq!(
        fx.counted_now(),
        vec![("preferences.d".to_string(), "unreadable_dir")]
    );
    assert!(fx.counted());
    fx.check.paths.preferences_d = fx.dir.join("etc/none");
    assert!(fx.counted_now().is_empty());
}

/// A URI of http, https, tor+http, tor+https or ftp names the one
/// server the packages come from, and one of file, copy or cdrom names
/// none. Any other scheme in a sources file leaves the hosts not known.
#[test]
fn an_origin_pin_is_counted_when_a_source_has_another_scheme() {
    let want = one_counted("pezate", "sources_unknown");
    for line in [
        "deb mirror://mirrors.example.invalid/mirrors.txt stable main",
        "deb mirror+file:/etc/apt/mirrors/debian.list stable main",
        "deb mirror+http://mirrors.example.invalid/mirrors.txt stable main",
        "deb mirror+https://mirrors.example.invalid/mirrors.txt stable main",
        "deb mirror+copy:/etc/apt/mirrors/debian.list stable main",
        "deb File:/srv/repo stable main",
        "deb ssh://user@other.example.invalid/srv/repo stable main",
        "deb rsh://other.example.invalid/srv/repo stable main",
        "deb s3://bucket.example.invalid/apt stable main",
        "deb unknown-scheme://other.example.invalid/apt stable main",
        "deb HTTP://other.example.invalid/apt stable main",
        "deb http:/other.example.invalid/apt stable main",
        "Types: deb\nURIs: mirror+file:/etc/apt/mirrors/debian.list\nSuites: stable",
        "Types: deb\nURIs: http://deb.example/debian mirror+file:/srv/list\nSuites: stable",
        "Types: deb\nURIs:mirror://mirrors.example.invalid/m.txt\nSuites: stable",
        "Types: deb\nURIs:\n mirror://mirrors.example.invalid/m.txt\nSuites: stable",
        " # deb mirror+file:/srv/list stable main",
    ] {
        // In a file of sources.list.d.
        let fx = Fx::installed("opin-scheme-d");
        write(
            &fx.check.paths.sources_d.join("extra.sources"),
            format!("{line}\n").as_bytes(),
        );
        assert_eq!(fx.counted_stock(), want, "{line:?}");
        // In sources.list itself.
        let fx = Fx::installed("opin-scheme-main");
        write(
            &fx.check.paths.sources_list,
            format!("deb http://deb.example/debian stable main\n{line}\n").as_bytes(),
        );
        assert_eq!(fx.counted_stock(), want, "{line:?}");
    }
    // The schemes that name the server, those of a local archive (no
    // site, so not the pin's host), and lines that are comments in both
    // styles, leave the pin not counted.
    for line in [
        "deb file:/srv/repo stable main",
        "deb file:///srv/repo ./",
        "deb [trusted=yes] copy:/srv/repo ./",
        "deb cdrom:[Example 1.0 _Stable_ - amd64]/ stable main",
        "Types: deb\nURIs: http://deb.example/debian file:/srv/repo\nSuites: stable",
        "Types: deb\nURIs:\n cdrom:[Example]/\nSuites: stable",
        "# deb mirror://mirrors.example.invalid/mirrors.txt stable main",
        "deb http://other.example.invalid/apt stable main",
        "deb https://user:pw@other.example.invalid:8443/apt stable main",
        "deb tor+http://other.example.invalid/apt stable main",
        "deb tor+https://other.example.invalid/apt stable main",
        "deb ftp://other.example.invalid/apt stable main",
        "deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] http://other.example.invalid/apt x main",
        "Types: deb\nURIs: https://other.example.invalid/apt http://b.example.invalid/\n\
         Suites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/x.gpg",
        "# deb cdrom:[Example 1.0 _Stable_ - amd64]/ stable main",
        "#deb file:/srv/repo stable main",
    ] {
        let fx = Fx::installed("opin-scheme-plain");
        write(
            &fx.check.paths.sources_d.join("extra.sources"),
            format!("{line}\n").as_bytes(),
        );
        assert!(fx.counted_stock().is_empty(), "{line:?}");
    }
}

/// A `Packages` file of that host that was not read as a verified list
/// may offer a target unseen.
#[test]
fn an_origin_pin_is_counted_when_a_list_of_its_host_was_not_read() {
    let want = one_counted("pezate", "origin_pin_in_transaction");
    let extra = format!("{PZ}extra_binary-amd64_Packages");
    // Compressed.
    for suffix in [".xz", ".gz", ".lz4", ".diff_Index"] {
        let fx = Fx::installed("opin-unread-compressed");
        write(&fx.check.paths.lists.join(format!("{extra}{suffix}")), b"x");
        assert_eq!(fx.counted_stock(), want, "{suffix}");
    }
    // Not in the release file (no hash to check it with).
    let fx = Fx::installed("opin-unread-unlisted");
    write(
        &fx.check.paths.lists.join(&extra),
        pkg("libfoo1", "amd64", "1.2-3+sec1").as_bytes(),
    );
    assert_eq!(fx.counted_stock(), want);
    // Listed, but not to be trusted (writable by others).
    let fx = Fx::installed("opin-unread-untrusted");
    let list = fx
        .check
        .paths
        .lists
        .join(format!("{PZ}main_binary-amd64_Packages"));
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(fx.counted_stock(), want);
    // Listed, but it does not parse.
    let fx = Fx::new("opin-unread-bad");
    standard(&fx);
    fx.repo(PZ, &[("main/binary-amd64", "Package: libx1\n\n")]);
    fx.prefs("pezate", &installer_prefs(PZ_HOST));
    assert_eq!(fx.counted_stock(), want);
    // A list whose host cannot be read from its name.
    let fx = Fx::installed("opin-unread-odd-host");
    fx.release(
        "re%70o.example.invalid_apt_dists_stable_",
        "Suite: stable\n",
    );
    write(
        &fx.check
            .paths
            .lists
            .join("re%70o.example.invalid_apt_dists_stable_main_binary-amd64_Packages.xz"),
        b"x",
    );
    assert_eq!(fx.counted_stock(), want);
    // A compressed list of another host that has a release file changes
    // nothing for this pin.
    let fx = Fx::installed("opin-unread-other-host");
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{OFFICIAL}contrib_binary-amd64_Packages.xz")),
        b"x",
    );
    assert!(fx.counted_stock().is_empty());
}

const LOCAL: &str = "_srv_repo_dists_stable_";

/// A local archive (a `file:` source) has the empty site, which only
/// `Pin: origin ""` selects: a pin on a host name is not about it.
#[test]
fn a_local_archive_is_not_the_host_of_an_origin_pin() {
    let local = |tag: &str, lists: &[(&str, &str)]| {
        let fx = Fx::installed(tag);
        fx.repo(LOCAL, lists);
        write(
            &fx.check.paths.sources_d.join("local.list"),
            b"deb [trusted=yes] file:/srv/repo stable main\n",
        );
        fx
    };
    let db = status(&[("libfoo1", "amd64", "1.2-3")]);
    // It serves the target, which the official list has too.
    let sec = pkg("libfoo1", "amd64", "1.2-3+sec1");
    let fx = local("opin-local-target", &[("main/binary-amd64", &sec)]);
    assert!(fx.counted_stock().is_empty());
    assert!(!fx.counted());
    // It alone serves the target, of an upgrade and of a new package.
    let only = pkg("libfoo1", "amd64", "1.2-3+local2") + &pkg("libnew1", "amd64", "1.0");
    let fx = local("opin-local-only", &[("main/binary-amd64", &only)]);
    let mut new = upgrade("libnew1", "amd64", "", "1.0");
    new.from = None;
    let r = res(vec![
        upgrade("libfoo1", "amd64", "1.2-3", "1.2-3+local2"),
        new,
    ]);
    assert!(fx.counted_for(&db, &r).is_empty());
    // One of its Packages files was not read as a verified list.
    let fx = local("opin-local-unread", &[("main/binary-amd64", &sec)]);
    write(
        &fx.check
            .paths
            .lists
            .join(format!("{LOCAL}contrib_binary-amd64_Packages.xz")),
        b"x",
    );
    assert!(fx.counted_stock().is_empty());
    // A flat local archive, as "deb file:/srv/flat ./" names its list.
    let fx = Fx::installed("opin-local-flat");
    fx.release("_srv_flat_._", "Suite: stable\n");
    write(&fx.check.paths.lists.join("_srv_flat_._Packages.xz"), b"x");
    write(
        &fx.check.paths.sources_d.join("flat.list"),
        b"deb [trusted=yes] file:/srv/flat ./\n",
    );
    assert!(fx.counted_stock().is_empty());
    // The pin's own host serving the target is still counted, with the
    // local archive beside it.
    let fx = local("opin-local-and-host", &[("main/binary-amd64", &sec)]);
    let r = res(vec![upgrade("pezate", "amd64", "0.5.0", "0.5.1")]);
    assert_eq!(
        fx.counted_for(&status(&[("pezate", "amd64", "0.5.0")]), &r),
        one_counted("pezate", "origin_pin_in_transaction")
    );
    // A pin on the empty site itself is not of the uncounted shape.
    for text in [
        "Package: *\nPin: origin \"\"\nPin-Priority: -1\n",
        "Package: *\nPin: origin\nPin-Priority: -1\n",
        "Package: *\nPin: origin \nPin-Priority: -1\n",
    ] {
        let fx = local("opin-local-empty-pin", &[("main/binary-amd64", &sec)]);
        fx.prefs("pezate", text.as_bytes());
        assert_eq!(
            fx.counted_stock(),
            one_counted("pezate", "unknown_pin"),
            "{text:?}"
        );
        assert!(fx.counted());
    }
    // A mirror list beside the local archive still leaves the hosts not
    // known.
    for line in [
        "deb mirror+file:/etc/apt/mirrors/debian.list stable main",
        "deb mirror://mirrors.example.invalid/mirrors.txt stable main",
        "deb mirror+http://mirrors.example.invalid/mirrors.txt stable main",
    ] {
        let fx = local("opin-local-mirror", &[("main/binary-amd64", &sec)]);
        write(
            &fx.check.paths.sources_d.join("mirror.list"),
            format!("{line}\n").as_bytes(),
        );
        assert_eq!(
            fx.counted_stock(),
            one_counted("pezate", "sources_unknown"),
            "{line:?}"
        );
    }
}

#[test]
fn an_origin_pin_is_counted_when_the_lists_are_not_known() {
    // A Packages list with no release file: what the lists say is not
    // fully known.
    let fx = Fx::installed("opin-lists-orphan");
    write(
        &fx.check
            .paths
            .lists
            .join("orphan.invalid_dists_x_main_binary-amd64_Packages"),
        b"",
    );
    assert_eq!(fx.counted_stock(), one_counted("pezate", "lists_unknown"));
    // No lists directory at all.
    let fx = Fx::installed("opin-lists-gone");
    std::fs::remove_dir_all(&fx.check.paths.lists).unwrap();
    assert_ne!(fx.counted_stock(), vec![]);
    assert!(fx.counted());
}

#[test]
fn an_untrusted_file_with_the_installers_content_is_counted() {
    let fx = Fx::installed("opin-untrusted");
    let p = fx.check.paths.preferences_d.join("pezate");
    for mode in [0o664, 0o646] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            fx.counted_stock(),
            one_counted("pezate", "untrusted_file"),
            "{mode:o}"
        );
    }
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(fx.counted_stock().is_empty());
    std::os::unix::fs::symlink(&p, fx.check.paths.preferences_d.join("link")).unwrap();
    assert_eq!(fx.counted_stock(), one_counted("link", "untrusted_file"));
}

#[test]
fn only_the_counted_file_is_on_the_journal_line() {
    let fx = Fx::installed("opin-journal");
    fx.prefs("admin", b"Package: *\nPin: version 1.*\nPin-Priority: 50\n");
    let counted = fx.counted_stock();
    assert_eq!(counted, one_counted("admin", "unknown_pin"));
    assert_eq!(
        pins_line(&counted).unwrap(),
        "<5>pezated-exec pattern_pins_counted files=preferences.d/admin:unknown_pin"
    );
}

/// The installer's first record names pezate itself: no pattern record,
/// and, as before, a transaction that changes pezate is refused.
#[test]
fn the_name_only_record_is_no_pattern_and_still_refuses_its_package() {
    let fx = Fx::with_pezate_repo("opin-name-record", PZ, "https://repo.example.invalid/apt");
    fx.prefs(
        "pezate",
        b"Package: pezate\nPin: origin \"repo.example.invalid\"\nPin-Priority: 500\n",
    );
    assert!(fx.counted_stock().is_empty());
    assert!(!fx.counted());
    let db = status(&[("pezate", "amd64", "0.5.0")]);
    let e = fx
        .check
        .annotate(&db, res(vec![upgrade("pezate", "amd64", "0.5.0", "0.5.1")]))
        .unwrap_err();
    assert_eq!(e.code, "pinned_package_in_transaction");
}
