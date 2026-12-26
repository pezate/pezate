// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Written from os-release(5), gpgv(1), dpkg-query(1), deb822(5) and the
//! Debian repository format (DebianRepository/Format) only.
//!
//! The executor's security-update gate for automatic approval
//! ([`pezate_exec::auto::SecurityGate`]) over `pezate-apt-index`
//! ([`pezate_apt_index::autogate`]): the signed apt lists checked with
//! the fixed `gpgv` call against the distribution's fixed keyring, the
//! `.deb` files of apt's cache, and dpkg's status file.
//!
//! # The distribution
//!
//! Read once at start from os-release ([`autogate::system_distro`]): only
//! a measured row of [`pezate_apt_index::DISTROS`] (Debian 12 and 13,
//! Ubuntu 24.04 in this version) has a gate. On Ubuntu 26.04, a row that
//! is known but not measured, the gate is not ready and every
//! transaction is refused with `release_not_measured`; on any other OS
//! with `os_not_supported`: nothing is approved automatically there.
//!
//! # The trusted roots
//!
//! The keyring of that row and `gpgv`, both constants of
//! [`pezate_apt_index::TRUSTED_ROOTS`]; never from the configuration,
//! the environment or an argument. Whether both are root's regular
//! files, reached with no link, is looked at again by
//! [`SecurityGate::ready`] and at the start of every read
//! ([`SecurityGate::check`], [`SecurityGate::debs`],
//! [`SecurityGate::installed`]): a gate that is not ready refuses at once
//! (`os_not_supported`, `release_not_measured`, `auto_keyring_unsafe`,
//! `auto_gpgv_failed`), so
//! what `status` shows and what is decided are the same. Each `gpgv`
//! call checks them once more.
//!
//! # The facts
//!
//! `facts_sha256` is the SHA-256 of a JSON object with sorted keys: the
//! distribution, its codename, the native architecture, the keyring's
//! path and SHA-256, and for each package its name, version,
//! architecture, source name, `.deb` SHA-256 and size, and the origin of
//! the pass (the `InRelease` file and its SHA-256, its `Date`, the
//! SHA-256 of the signed text `gpgv` printed, the primary key
//! fingerprint of the first good signature, `Origin`, `Suite`,
//! `Codename`, the `Packages` file and its SHA-256; and when the
//! `InRelease` has more than one good signature or a signature not
//! counted, the primary key fingerprints of every good signature and
//! every signature not counted, in order). The count of `gpgv` home entries
//! left unremoved is recorded beside it, not in it.

use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use pezate_apt_index::autogate::{self, AutoGate, CachedDeb, GateRead};
use pezate_apt_index::gpgv::{SystemRunner, GPGV, GPGV_HOMEDIR};
use pezate_apt_index::packages::Key;
use pezate_apt_index::Code;
use pezate_exec::auto::{self, AutoPackage, DebSeen, GateFacts, Installed, Refusal, SecurityGate};
use pezate_exec::Resolution;
use serde_json::{json, Value};

/// What the production gate needs from the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// The executor's uid: the owner of `gpgv`'s home base
    /// ([`GPGV_HOMEDIR`]).
    pub homedir_owner: u32,
}

/// What the gate reads, so that tests can give made-up answers.
pub trait Source {
    /// [`AutoGate::check`].
    fn check(&mut self, keys: &[Key]) -> Result<GateRead, pezate_apt_index::Refusal>;
    /// [`AutoGate::cached_deb`].
    fn cached_deb(&mut self, key: &Key) -> Result<Option<CachedDeb>, pezate_apt_index::Refusal>;
    /// [`AutoGate::installed`].
    fn installed(
        &mut self,
        wanted: &[(String, String)],
    ) -> Result<Vec<autogate::Installed>, pezate_apt_index::Refusal>;
}

/// The production source: [`AutoGate::system`], with `gpgv`'s home base
/// made (mode `0700`) when missing before each check.
#[derive(Debug)]
pub struct System {
    gate: AutoGate<SystemRunner>,
    base: PathBuf,
}

impl Source for System {
    fn check(&mut self, keys: &[Key]) -> Result<GateRead, pezate_apt_index::Refusal> {
        // Below the executor's own runtime directory; the gpgv call
        // checks the owner, the mode and that no link is on the way.
        let _ = std::fs::DirBuilder::new().mode(0o700).create(&self.base);
        self.gate.check(keys)
    }
    fn cached_deb(&mut self, key: &Key) -> Result<Option<CachedDeb>, pezate_apt_index::Refusal> {
        self.gate.cached_deb(key)
    }
    fn installed(
        &mut self,
        wanted: &[(String, String)],
    ) -> Result<Vec<autogate::Installed>, pezate_apt_index::Refusal> {
        self.gate.installed(wanted)
    }
}

/// Whether the trusted roots are in place: `Err` with the refusal's code.
type Roots = Box<dyn Fn() -> Result<(), &'static str>>;

/// The gate: a source, or none on an OS no row of
/// [`pezate_apt_index::DISTROS`] names, and the look at its roots.
pub struct Gate<S> {
    src: Option<S>,
    roots: Roots,
}

impl<S> std::fmt::Debug for Gate<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate")
            .field("src", &self.src.is_some())
            .finish()
    }
}

impl Gate<System> {
    /// The production gate (see the module documentation).
    pub fn system(s: Settings) -> Gate<System> {
        let distro = match autogate::system_distro() {
            Ok(d) => d,
            Err(r) => {
                let code = absent_code(&r);
                return Gate {
                    src: None,
                    roots: Box::new(move || Err(code)),
                };
            }
        };
        let keyring = distro.keyring;
        Gate {
            src: Some(System {
                gate: AutoGate::system(distro, s.homedir_owner),
                base: PathBuf::from(GPGV_HOMEDIR),
            }),
            roots: Box::new(move || {
                use pezate_apt_index::fsread::check_path;
                check_path(Path::new(keyring), 0).map_err(|_| auto::AUTO_KEYRING_UNSAFE)?;
                check_path(Path::new(GPGV), 0).map_err(|_| auto::AUTO_GPGV_FAILED)
            }),
        }
    }
}

impl<S: Source> Gate<S> {
    /// A gate over `src` (`None`: an OS the gate does not know) whose
    /// roots answer `roots`; for this crate's tests only (production uses
    /// [`Gate::system`], whose roots are the fixed ones).
    #[cfg(test)]
    pub(crate) fn with_source(src: Option<S>, roots: Result<(), &'static str>) -> Gate<S> {
        Gate {
            src,
            roots: Box::new(move || roots),
        }
    }

    /// The source, when the gate is ready (see the module
    /// documentation); else the refusal.
    fn usable(&mut self) -> Result<&mut S, Refusal> {
        let Some(src) = self.src.as_mut() else {
            // No source: the roots say why (`release_not_measured` on a
            // known release that is not measured), else the OS is not
            // known.
            let code = (self.roots)().err().unwrap_or(auto::OS_NOT_SUPPORTED);
            return Err(Refusal::new(code));
        };
        (self.roots)().map_err(Refusal::new)?;
        Ok(src)
    }
}

/// The code of a gate with no source, from why os-release gave no
/// distribution: `release_not_measured` for a known release that is not
/// measured ([`pezate_apt_index::Distro::measured`]), `os_not_supported`
/// for anything else.
fn absent_code(r: &pezate_apt_index::Refusal) -> &'static str {
    match r.code {
        Code::ReleaseNotMeasured => Code::ReleaseNotMeasured.auto_word(),
        _ => auto::OS_NOT_SUPPORTED,
    }
}

/// Whether `w` is a fixed word: a lowercase letter, then lowercase
/// letters, digits and `_`, at most 48 bytes.
fn fixed_word(w: &str) -> bool {
    (1..=48).contains(&w.len())
        && w.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && w.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Whether `n` is a package name as Debian Policy 5.6.1 writes one: at
/// least two characters, lowercase letters, digits, `+`, `-` and `.`,
/// starting with a letter or a digit.
fn package_name(n: &str) -> bool {
    n.len() >= 2
        && n.len() <= 128
        && n.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
}

/// The codes whose detail may name a package as a key (`name=version:arch`).
const KEY_CODES: &[Code] = &[
    Code::NotSecurityOrigin,
    Code::NoStanza,
    Code::OtherOriginSameVersion,
    Code::Sha256Mismatch,
];

/// The automatic-approval refusal of a refusal of the lists: the code's
/// [`pezate_apt_index::Code::auto_word`], and as the detail:
///
/// - for a code of [`KEY_CODES`] whose detail is a key
///   (`name=version:arch`) with a Debian Policy 5.6.1 package name before
///   the `=`: that name;
/// - else the part after the last `:`, when it is a fixed word
///   (`bad_date`, `missing`, `version_unreadable`, `deb_wrong_owner`);
/// - else none.
///
/// No other text of a file (a list file name, a version) reaches a
/// detail.
pub fn refusal(r: &pezate_apt_index::Refusal) -> Refusal {
    let d = r.detail.as_str();
    let key_name = d
        .split_once('=')
        .map(|(n, _)| n)
        .filter(|n| KEY_CODES.contains(&r.code) && package_name(n));
    let detail = match key_name {
        Some(n) => Some(n.to_string()),
        None => d
            .rsplit(':')
            .next()
            .filter(|w| !d.contains('=') && fixed_word(w))
            .map(str::to_string),
    };
    Refusal {
        code: r.code.auto_word(),
        detail,
    }
}

/// The facts object (see the module documentation) and its hash.
pub fn facts_sha256(read: &GateRead) -> String {
    let packages: Vec<Value> = read
        .found
        .iter()
        .map(|f| {
            let o = &f.origin;
            let mut m = BTreeMap::new();
            m.insert("name", json!(f.key.name));
            m.insert("version", json!(f.key.version));
            m.insert("arch", json!(f.key.arch));
            m.insert("source", json!(f.source));
            m.insert("sha256", json!(f.sha256));
            m.insert("size", json!(f.size));
            m.insert("inrelease_file", json!(o.inrelease_file));
            m.insert("inrelease_sha256", json!(o.inrelease_sha256));
            m.insert("inrelease_date", json!(f.date));
            m.insert("body_sha256", json!(o.body_sha256));
            m.insert("primary_fingerprint", json!(o.primary_fingerprint));
            // Every signature, when the file has more than the one good
            // one (a file with one signature hashes as before).
            if o.primary_fingerprints.len() > 1 || !o.ignored_signatures.is_empty() {
                m.insert("primary_fingerprints", json!(o.primary_fingerprints));
                let ignored: Vec<Value> = o
                    .ignored_signatures
                    .iter()
                    .map(|i| json!({"kind": i.kind.word(), "fingerprint": i.fingerprint}))
                    .collect();
                m.insert("ignored_signatures", Value::Array(ignored));
            }
            m.insert("origin", json!(o.origin));
            m.insert("suite", json!(o.suite));
            m.insert("codename", json!(o.codename));
            m.insert("packages_file", json!(o.packages_file));
            m.insert("packages_sha256", json!(o.packages_sha256));
            json!(m)
        })
        .collect();
    let mut top = BTreeMap::new();
    top.insert(
        "distro",
        json!(format!("{} {}", read.distro.id, read.distro.version_id)),
    );
    top.insert("codename", json!(read.distro.codename));
    top.insert("native_arch", json!(read.native_arch));
    top.insert("keyring", json!(read.distro.keyring));
    top.insert("keyring_sha256", json!(read.keyring_sha256));
    top.insert("packages", Value::Array(packages));
    let bytes = serde_json::to_vec(&top).unwrap_or_default();
    format!("sha256:{}", pezate_apt_index::sha256_hex(&bytes))
}

impl<S: Source> SecurityGate for Gate<S> {
    fn check(&mut self, res: &Resolution) -> Result<GateFacts, Refusal> {
        let src = self.usable()?;
        let mut keys = Vec::with_capacity(res.changes.len());
        for c in &res.changes {
            let Some(to) = &c.to else {
                return Err(Refusal::at(auto::AUTO_REMOVAL, &c.name));
            };
            keys.push(Key::new(&c.name, to, &c.arch));
        }
        let read = src.check(&keys).map_err(|r| refusal(&r))?;
        // One answer per package of the transaction, in order.
        if read.found.len() != keys.len() || read.found.iter().zip(&keys).any(|(f, k)| &f.key != k)
        {
            return Err(Refusal::new(auto::AUTO_NOT_SECURITY_ORIGIN));
        }
        let packages = read
            .found
            .iter()
            .map(|f| AutoPackage {
                name: f.key.name.clone(),
                source: f.source.clone(),
                version: f.key.version.clone(),
                arch: f.key.arch.clone(),
                sha256: f.sha256.clone(),
                size: f.size,
                date: f.date,
            })
            .collect();
        Ok(GateFacts {
            packages,
            facts_sha256: facts_sha256(&read),
            native_arch: read.native_arch.to_string(),
            homedir_leftovers: read.homedir_leftovers,
        })
    }

    fn debs(&mut self, packages: &[AutoPackage]) -> Result<Vec<DebSeen>, Refusal> {
        let src = self.usable()?;
        let mut out = Vec::new();
        for p in packages {
            let key = Key::new(&p.name, &p.version, &p.arch);
            if let Some(d) = src.cached_deb(&key).map_err(|r| refusal(&r))? {
                out.push(DebSeen {
                    file: d.file,
                    size: d.size,
                    name: p.name.clone(),
                    version: p.version.clone(),
                    arch: p.arch.clone(),
                    sha256: d.sha256,
                });
            }
        }
        Ok(out)
    }

    fn installed(&mut self, packages: &[AutoPackage]) -> Result<Vec<Installed>, Refusal> {
        let src = self.usable()?;
        let wanted: Vec<(String, String)> = packages
            .iter()
            .map(|p| (p.name.clone(), p.arch.clone()))
            .collect();
        let got = src.installed(&wanted).map_err(|r| refusal(&r))?;
        Ok(got
            .into_iter()
            .map(|i| Installed {
                name: i.name,
                arch: i.arch,
                version: i.version,
                source: i.source,
            })
            .collect())
    }

    fn ready(&self) -> bool {
        self.src.is_some() && (self.roots)().is_ok()
    }
}

#[cfg(test)]
#[path = "auto_gate_tests.rs"]
mod tests;
