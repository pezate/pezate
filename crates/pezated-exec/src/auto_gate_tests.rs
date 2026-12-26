// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's gate over a made-up source: the codes and details of
//! refusals, the facts and their hash, the `.deb` and dpkg reads, a gate
//! that is not ready, and an OS the gate does not know. The reads
//! themselves (the lists, gpgv, the cache, dpkg's status) are tested in
//! `pezate-apt-index` with fixtures.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::rc::Rc;

use pezate_apt_index::autogate::{CachedDeb, Found, GateRead, Installed as AiInstalled};
use pezate_apt_index::lists::OriginFacts;
use pezate_apt_index::packages::Key;
use pezate_apt_index::{Code, Refusal as AiRefusal};
use pezate_exec::auto::{self, AutoPackage, SecurityGate};
use pezate_exec::{Change, Resolution};

use super::*;

const DEB: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const OTHER: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

#[derive(Default)]
struct Fake {
    refuse: Option<AiRefusal>,
    sha: Option<String>,
    date: Option<i64>,
    leftovers: u64,
    /// Answer for another key than asked (a source that answers wrong).
    wrong_key: bool,
    /// Answer one package less than asked.
    short: bool,
    cached: Option<CachedDeb>,
    cache_refuse: Option<AiRefusal>,
    dpkg_refuse: Option<AiRefusal>,
    source_after: Option<String>,
    asked: Vec<Vec<Key>>,
    reads: Rc<Cell<u32>>,
}

fn origin() -> OriginFacts {
    OriginFacts {
        inrelease_file: Some("archive.test_ubuntu_dists_noble-security_InRelease".into()),
        inrelease_sha256: "1".repeat(64),
        body_sha256: "2".repeat(64),
        primary_fingerprint: "3".repeat(40),
        primary_fingerprints: vec!["3".repeat(40)],
        ignored_signatures: Vec::new(),
        origin: Some("Ubuntu".into()),
        suite: Some("noble-security".into()),
        codename: Some("noble".into()),
        packages_file: "archive.test_ubuntu_dists_noble-security_main_binary-amd64_Packages".into(),
        packages_sha256: "4".repeat(64),
    }
}

impl Source for Fake {
    fn check(&mut self, keys: &[Key]) -> Result<GateRead, AiRefusal> {
        self.reads.set(self.reads.get() + 1);
        self.asked.push(keys.to_vec());
        if let Some(r) = &self.refuse {
            return Err(r.clone());
        }
        let mut found: Vec<Found> = keys
            .iter()
            .map(|k| Found {
                key: if self.wrong_key {
                    Key::new(&k.name, "9", &k.arch)
                } else {
                    k.clone()
                },
                source: "openssl".into(),
                sha256: self.sha.clone().unwrap_or_else(|| DEB.into()),
                size: 1234,
                origin: origin(),
                date: self.date,
            })
            .collect();
        if self.short {
            found.pop();
        }
        Ok(GateRead {
            found,
            keyring_sha256: "5".repeat(64),
            native_arch: "amd64",
            distro: &pezate_apt_index::DISTROS[0],
            homedir_leftovers: self.leftovers,
        })
    }
    fn cached_deb(&mut self, _key: &Key) -> Result<Option<CachedDeb>, AiRefusal> {
        self.reads.set(self.reads.get() + 1);
        match &self.cache_refuse {
            Some(r) => Err(r.clone()),
            None => Ok(self.cached.clone()),
        }
    }
    fn installed(&mut self, wanted: &[(String, String)]) -> Result<Vec<AiInstalled>, AiRefusal> {
        self.reads.set(self.reads.get() + 1);
        if let Some(r) = &self.dpkg_refuse {
            return Err(r.clone());
        }
        Ok(wanted
            .iter()
            .map(|(n, a)| AiInstalled {
                name: n.clone(),
                arch: a.clone(),
                version: "3.0.13-0ubuntu3.5".into(),
                source: self
                    .source_after
                    .clone()
                    .unwrap_or_else(|| "openssl".into()),
            })
            .collect())
    }
}

fn res() -> Resolution {
    Resolution {
        changes: vec![Change {
            name: "openssl".into(),
            arch: "amd64".into(),
            from: Some("3.0.13-0ubuntu3.4".into()),
            to: Some("3.0.13-0ubuntu3.5".into()),
            origin: None,
            files: None,
        }],
        ..Resolution::default()
    }
}

fn gate(f: Fake) -> Gate<Fake> {
    Gate::with_source(Some(f), Ok(()))
}

fn ai(code: Code, detail: &str) -> AiRefusal {
    AiRefusal {
        code,
        detail: detail.into(),
    }
}

fn cached(sha: &str) -> CachedDeb {
    CachedDeb {
        file: "openssl_3.0.13-0ubuntu3.5_amd64.deb".into(),
        size: 1234,
        sha256: sha.into(),
    }
}

#[test]
fn a_security_package_gives_its_facts() {
    let mut g = gate(Fake {
        leftovers: 3,
        date: Some(1_795_000_000),
        ..Fake::default()
    });
    assert!(g.ready());
    let f = g.check(&res()).unwrap();
    assert_eq!(
        f.packages,
        [AutoPackage {
            name: "openssl".into(),
            source: "openssl".into(),
            version: "3.0.13-0ubuntu3.5".into(),
            arch: "amd64".into(),
            sha256: DEB.into(),
            size: 1234,
            date: Some(1_795_000_000),
        }]
    );
    assert_eq!((f.native_arch.as_str(), f.homedir_leftovers), ("amd64", 3));
    assert!(f.facts_sha256.starts_with("sha256:"));
    assert_eq!(f.facts_sha256.len(), 7 + 64);
    let asked = &g.src.as_ref().unwrap().asked[0];
    assert_eq!(asked, &[Key::new("openssl", "3.0.13-0ubuntu3.5", "amd64")]);

    // The same facts give the same hash, whatever is left in gpgv's
    // homes; another `.deb` SHA-256 or another InRelease Date gives
    // another hash.
    let base = Fake {
        date: Some(1_795_000_000),
        ..Fake::default()
    };
    let again = gate(base).check(&res()).unwrap();
    assert_eq!(again.facts_sha256, f.facts_sha256);
    for other in [
        Fake {
            sha: Some(OTHER.into()),
            date: Some(1_795_000_000),
            ..Fake::default()
        },
        Fake {
            date: Some(1_795_000_001),
            ..Fake::default()
        },
        Fake::default(),
    ] {
        let o = gate(other).check(&res()).unwrap();
        assert_ne!(o.facts_sha256, f.facts_sha256);
    }
}

#[test]
fn an_answer_that_does_not_match_the_transaction_is_refused() {
    for f in [
        Fake {
            short: true,
            ..Fake::default()
        },
        Fake {
            wrong_key: true,
            ..Fake::default()
        },
    ] {
        let r = gate(f).check(&res()).unwrap_err();
        assert_eq!(r, Refusal::new(auto::AUTO_NOT_SECURITY_ORIGIN));
    }
}

#[test]
fn each_refusal_of_the_lists_has_its_fixed_code() {
    let key = "openssl=3.0.13-0ubuntu3.5:amd64";
    let cases = [
        (
            Code::NotSecurityOrigin,
            key,
            auto::AUTO_NOT_SECURITY_ORIGIN,
            Some("openssl"),
        ),
        (
            Code::NoStanza,
            key,
            auto::AUTO_NOT_SECURITY_ORIGIN,
            Some("openssl"),
        ),
        (
            Code::InreleaseNotSigned,
            "no_pubkey",
            auto::AUTO_NOT_SECURITY_ORIGIN,
            Some("no_pubkey"),
        ),
        (
            Code::OtherOriginSameVersion,
            key,
            auto::AUTO_OTHER_ORIGIN_SAME_VERSION,
            Some("openssl"),
        ),
        (
            Code::OtherOriginSameVersion,
            "openssl:version_unreadable",
            auto::AUTO_OTHER_ORIGIN_SAME_VERSION,
            Some("version_unreadable"),
        ),
        (
            Code::Sha256Mismatch,
            "x_Packages",
            auto::AUTO_SHA256_MISMATCH,
            None,
        ),
        (
            Code::Sha256Mismatch,
            "openssl:deb_wrong_owner",
            auto::AUTO_SHA256_MISMATCH,
            Some("deb_wrong_owner"),
        ),
        (
            Code::ListsUnreadable,
            "x_Packages.gz:compressed_or_unknown_name",
            auto::AUTO_LISTS_UNREADABLE,
            Some("compressed_or_unknown_name"),
        ),
        // A list file name with `=` is never read as a package.
        (
            Code::ListsUnreadable,
            "mirror_a=b_Packages:too_large",
            auto::AUTO_LISTS_UNREADABLE,
            None,
        ),
        (
            Code::InreleaseMalformed,
            "x_InRelease:two_headers",
            auto::AUTO_INRELEASE_MALFORMED,
            Some("two_headers"),
        ),
        (
            Code::KeyringUnsafe,
            "missing",
            auto::AUTO_KEYRING_UNSAFE,
            Some("missing"),
        ),
        (
            Code::GpgvFailed,
            "x_InRelease:program_missing",
            auto::AUTO_GPGV_FAILED,
            Some("program_missing"),
        ),
        (
            Code::GpgvFailed,
            "x_InRelease:timeout",
            auto::AUTO_GPGV_FAILED,
            Some("timeout"),
        ),
        (
            Code::OsNotSupported,
            "os_release",
            auto::OS_NOT_SUPPORTED,
            Some("os_release"),
        ),
        (
            Code::ReleaseNotMeasured,
            "resolute",
            "release_not_measured",
            Some("resolute"),
        ),
        // A key whose name is not a package name: no detail.
        (
            Code::NoStanza,
            "Not A Name=1:amd64",
            auto::AUTO_NOT_SECURITY_ORIGIN,
            None,
        ),
    ];
    for (code, detail, want, want_detail) in cases {
        let mut g = gate(Fake {
            refuse: Some(ai(code, detail)),
            ..Fake::default()
        });
        let got = g.check(&res()).unwrap_err();
        assert_eq!(got.code, want, "{code:?}");
        assert_eq!(got.detail.as_deref(), want_detail, "{code:?} {detail}");
    }
}

/// A gate that is not ready refuses every read at once, before asking its
/// source: what `status` shows is what is decided.
#[test]
fn a_gate_that_is_not_ready_refuses_every_read() {
    let p = gate(Fake::default()).check(&res()).unwrap().packages;
    for (src, roots, want) in [
        (false, Ok(()), auto::OS_NOT_SUPPORTED),
        (
            true,
            Err(auto::AUTO_KEYRING_UNSAFE),
            auto::AUTO_KEYRING_UNSAFE,
        ),
        (true, Err(auto::AUTO_GPGV_FAILED), auto::AUTO_GPGV_FAILED),
        // Ubuntu 26.04: known, not measured (see `absent_code`).
        (false, Err("release_not_measured"), "release_not_measured"),
    ] {
        let reads = Rc::new(Cell::new(0));
        let f = Fake {
            reads: reads.clone(),
            cached: Some(cached(DEB)),
            ..Fake::default()
        };
        let mut g = Gate::with_source(src.then_some(f), roots);
        assert!(!g.ready(), "{want}");
        assert_eq!(g.check(&res()).unwrap_err().code, want);
        assert_eq!(g.debs(&p).unwrap_err().code, want);
        assert_eq!(g.installed(&p).unwrap_err().code, want);
        assert_eq!(reads.get(), 0, "{want}: the source was not asked");
    }
}

#[test]
fn a_removal_is_never_a_security_update() {
    let mut r = res();
    r.changes[0].to = None;
    let mut g = gate(Fake::default());
    assert_eq!(g.check(&r).unwrap_err().code, auto::AUTO_REMOVAL);
    assert!(g.src.as_ref().unwrap().asked.is_empty());
}

/// The cache is read for the approval's own packages, with no scan in
/// between: another plan's check before it changes nothing.
#[test]
fn the_cache_and_dpkg_are_handed_to_the_executor() {
    let mut g = gate(Fake {
        cached: Some(cached(DEB)),
        source_after: Some("openssl-other".into()),
        ..Fake::default()
    });
    let p = g.check(&res()).unwrap().packages;
    // Another plan's check in between.
    let mut other = res();
    other.changes[0].name = "libfoo1".into();
    g.check(&other).unwrap();
    let seen = g.debs(&p).unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].file, "openssl_3.0.13-0ubuntu3.5_amd64.deb");
    assert!(auto::check_debs(&p, &seen).is_ok());
    let inst = g.installed(&p).unwrap();
    assert_eq!(auto::check_installed(&p, &inst), Err(auto::POST_FACTS));

    // Another file, or none: the executor refuses.
    for c in [Some(cached(OTHER)), None] {
        let mut g = gate(Fake {
            cached: c,
            ..Fake::default()
        });
        let seen = g.debs(&p).unwrap();
        assert!(auto::check_debs(&p, &seen).is_err());
    }
}

#[test]
fn errors_of_the_cache_and_of_dpkg_are_refusals() {
    let p = gate(Fake::default()).check(&res()).unwrap().packages;
    let mut g = gate(Fake {
        cache_refuse: Some(ai(Code::Sha256Mismatch, "openssl:deb_wrong_owner")),
        dpkg_refuse: Some(ai(Code::ListsUnreadable, "dpkg_status:writable")),
        ..Fake::default()
    });
    assert_eq!(
        g.debs(&p).unwrap_err(),
        Refusal::at(auto::AUTO_SHA256_MISMATCH, "deb_wrong_owner")
    );
    assert_eq!(
        g.installed(&p).unwrap_err(),
        Refusal::at(auto::AUTO_LISTS_UNREADABLE, "writable")
    );
}

#[test]
fn the_trusted_roots_are_constants() {
    // The keyring of every distribution the gate knows, and gpgv, are on
    // the fixed list; nothing else.
    for d in pezate_apt_index::DISTROS {
        assert!(pezate_apt_index::TRUSTED_ROOTS.contains(&d.keyring));
    }
    assert!(pezate_apt_index::TRUSTED_ROOTS.contains(&GPGV));
    assert_eq!(
        pezate_apt_index::TRUSTED_ROOTS,
        [
            "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
            "/usr/share/keyrings/debian-archive-keyring.gpg",
            "/usr/share/keyrings/debian-archive-keyring.pgp",
            "/usr/bin/gpgv",
        ]
    );
}

/// The production gate on the host running the tests: it has a source
/// exactly when os-release names a row of `DISTROS`, and when it is not ready
/// it refuses with one of the fixed codes.
#[test]
fn the_production_gate_says_what_it_decides() {
    let mut g = Gate::system(Settings { homedir_owner: 0 });
    let known = pezate_apt_index::autogate::system_distro().is_ok();
    assert_eq!(g.src.is_some(), known);
    if !g.ready() {
        let code = g.debs(&[]).unwrap_err().code;
        assert!(
            [
                auto::OS_NOT_SUPPORTED,
                "release_not_measured",
                auto::AUTO_KEYRING_UNSAFE,
                auto::AUTO_GPGV_FAILED
            ]
            .contains(&code),
            "{code}"
        );
    }
}

/// Why os-release gave no distribution decides the code of a gate with no
/// source: a known release that is not measured (Ubuntu 26.04) is
/// `release_not_measured`, anything else `os_not_supported`. Neither is
/// ever a pass.
#[test]
fn a_release_not_measured_has_its_own_code() {
    assert_eq!(
        absent_code(&ai(Code::ReleaseNotMeasured, "os_release")),
        "release_not_measured"
    );
    for c in [Code::OsNotSupported, Code::KeyringUnsafe, Code::GpgvFailed] {
        assert_eq!(absent_code(&ai(c, "os_release")), auto::OS_NOT_SUPPORTED);
    }
}
