// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The signed apt lists, through `pezate-apt-index`: one scan of the
//! lists directory (each `InRelease` read once, its bytes hashed and
//! piped to `gpgv`, every `Packages` list read in full, a list that
//! cannot be read failing the whole scan), and the chain check on kept
//! bytes. A trait so that tests can give a scan made from fixtures.

use std::collections::BTreeSet;
use std::path::PathBuf;

use pezate_apt_index::gpgv::{DroppedRunner, Gpgv};
use pezate_apt_index::lists::{self, Deb, Evidence, ListsIndex, ScanOptions};
use pezate_apt_index::packages::Key;
use pezate_apt_index::release::ValidUntil;
use pezate_apt_index::{Code, Distro, Refusal};

use crate::gpgv_home::{self, GpgvBase};

/// The signed lists.
pub trait ListsSource {
    /// Scan the lists, keeping the bytes of every file and the stanzas
    /// of `names`.
    fn scan(&self, names: &BTreeSet<String>) -> Result<ListsIndex, Refusal>;
    /// The chain check on kept `InRelease` and `Packages` bytes, with the
    /// keyring of now.
    fn verify_kept(
        &self,
        inrelease: &[u8],
        packages: &[u8],
        packages_path: &str,
        key: &Key,
        deb: Deb<'_>,
    ) -> Result<Evidence, Refusal>;
}

/// The real lists: `/var/lib/apt/lists`, the distribution's fixed
/// keyring, root as the owner of every file, and `gpgv` run as its own
/// unprivileged user below this plan's base ([`crate::gpgv_home`]).
#[derive(Debug, Clone)]
pub struct SystemLists {
    /// The lists directory.
    pub dir: PathBuf,
    /// The distribution.
    pub distro: &'static Distro,
    /// [`crate::gpgv_home::RUN_DIR`].
    pub run_dir: PathBuf,
    /// `/etc/passwd`, where [`crate::gpgv_home::GPGV_USER`] is looked up.
    pub passwd: PathBuf,
    /// `/etc/group`, where the group of the same name is looked up.
    pub group: PathBuf,
    /// The checked plan id of this run (from the arguments); `None`
    /// refuses every `gpgv` call.
    pub plan_id: Option<String>,
}

impl SystemLists {
    /// The `gpgv` call and its base for this thread: the account, the
    /// drop checked to be permitted
    /// ([`gpgv_home::check_drop_permitted`]), this thread's
    /// supplementary groups emptied
    /// ([`gpgv_home::drop_supplementary_groups`]), the base made. The
    /// call must run on this same thread.
    fn gpgv(&self) -> Result<(Gpgv<DroppedRunner>, GpgvBase), Refusal> {
        let fail = |d: &'static str| Refusal {
            code: Code::GpgvFailed,
            detail: d.to_string(),
        };
        let user = gpgv_home::account(&self.passwd, &self.group).map_err(fail)?;
        // The child forked by this thread starts from its credentials:
        // the drop must be permitted, and no group is passed on.
        gpgv_home::check_drop_permitted().map_err(fail)?;
        gpgv_home::drop_supplementary_groups().map_err(fail)?;
        let id = self.plan_id.as_deref().ok_or(fail("gpgv_base_plan_id"))?;
        let base = GpgvBase::make(&self.run_dir, 0, user.gid, id).map_err(fail)?;
        let g = Gpgv::system_dropped(
            self.distro,
            &base.path,
            0,
            Some(user.gid),
            gpgv_home::BASE_MODE,
            user,
        );
        Ok((g, base))
    }

    /// Remove the call's base; a failure refuses the call
    /// ([`gpgv_home::CLEANUP_FAILED`]) whatever `gpgv` said.
    fn finish(&self, base: GpgvBase) -> Result<(), Refusal> {
        base.finish().map_err(|d| Refusal {
            code: Code::GpgvFailed,
            detail: d.to_string(),
        })
    }
}

impl ListsSource for SystemLists {
    fn scan(&self, names: &BTreeSet<String>) -> Result<ListsIndex, Refusal> {
        let mut o = ScanOptions::new(0);
        o.keep_bytes = true;
        o.names = Some(names.clone());
        let (g, base) = self.gpgv()?;
        let out = lists::scan(&self.dir, &g, &o);
        self.finish(base)?;
        out
    }

    fn verify_kept(
        &self,
        inrelease: &[u8],
        packages: &[u8],
        packages_path: &str,
        key: &Key,
        deb: Deb<'_>,
    ) -> Result<Evidence, Refusal> {
        let (g, base) = self.gpgv()?;
        let out = lists::verify_chain_bytes(
            &g,
            inrelease,
            packages,
            packages_path,
            key,
            deb,
            ValidUntil::Ignore,
        );
        self.finish(base)?;
        out
    }
}

/// The codes whose refusal detail ends in a fixed word worth keeping
/// (see [`refusal_detail`]).
const DETAILED: &[Code] = &[
    Code::GpgvFailed,
    Code::InreleaseMalformed,
    Code::InreleaseNotSigned,
    Code::InreleaseExpired,
    Code::KeyringUnsafe,
    Code::ListsUnreadable,
];

/// The longest fixed word kept by [`refusal_detail`].
pub const MAX_DETAIL_WORD: usize = 48;

/// The detail a refusal of the lists leaves in the save or restore
/// result and the journal: the code's word, and for the codes of
/// [`DETAILED`] the fixed word that says why, as `<code>:<word>`
/// (`gpgv_failed:spawn`, `gpgv_failed:gpgv_diverted`,
/// `inrelease_malformed:bad_date`, `lists_unreadable:bad_filename`).
///
/// `pezate-apt-index` gives that word last, after the name of the file
/// it concerns (`<file>:<word>`); only the part after the last `:` is
/// taken, and only when it is a fixed word: a lowercase letter, then
/// lowercase letters, digits and `_`, at most [`MAX_DETAIL_WORD`] bytes.
/// Anything else (a file name, a package, a version) is dropped and the
/// code's word stands alone. No text `gpgv` printed ever reaches a
/// detail: its status lines are mapped to fixed words in
/// `pezate_apt_index::gpgv::judge`.
pub fn refusal_detail(r: &Refusal) -> String {
    let code = r.code.word();
    if !DETAILED.contains(&r.code) {
        return code.to_string();
    }
    let word = r.detail.rsplit(':').next().unwrap_or("");
    if is_fixed_word(word) {
        format!("{code}:{word}")
    } else {
        code.to_string()
    }
}

/// Whether `w` is a fixed word (see [`refusal_detail`]).
pub fn is_fixed_word(w: &str) -> bool {
    (1..=MAX_DETAIL_WORD).contains(&w.len())
        && w.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && w.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The distribution of os-release's `ID` and `VERSION_ID` (unquoted or
/// in double quotes), when `pezate-apt-index` knows it.
pub fn distro_of(os_release: &[u8]) -> Option<&'static Distro> {
    let text = std::str::from_utf8(os_release).ok()?;
    let field = |k: &str| {
        text.lines().find_map(|l| {
            let v = l.strip_prefix(k)?.strip_prefix('=')?;
            Some(v.trim_matches('"').to_string())
        })
    };
    pezate_apt_index::distro(&field("ID")?, &field("VERSION_ID")?)
}
