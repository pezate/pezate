// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `save <plan_id>`: the checks, in order. The first that fails ends the
//! run with its code and nothing is left of the copy.
//!
//! 1. The accounts (`accounts_invalid`), the result directory
//!    (`result_dir_invalid`), the store (`store_misplaced`) and its lock
//!    (`busy`). From the lock on, every end writes the result file; none
//!    before it does.
//! 2. The input ([`crate::input`]; `input_mismatch`).
//! 3. dpkg's front-end lock, held to the end ([`crate::frontend`];
//!    `busy`), then the status file (`status_unreadable`; also while
//!    dpkg's `updates/` holds a record not merged yet,
//!    `dpkg_updates_pending`).
//! 4. A complete copy of this plan already there (`input_mismatch`,
//!    `already_saved`).
//! 5. Keeping from the previous copy and removing old copies
//!    ([`crate::kept`]).
//! 6. The resolution against the status file: every package installed
//!    at its `from` version and architecture (`input_mismatch`), within
//!    [`crate::MAX_BINARIES`] and [`crate::MAX_SOURCES`]; then every
//!    rule of [`crate::classify`], the added and removed packages and
//!    the boot parts of the installed versions. Every word that applies
//!    is given. Then the last net of the boot check: a host with dracut
//!    is not saved, and the listing of `/boot` is taken for the record
//!    ([`crate::boot_list`]; `diff_kernel_boot`).
//! 7. One scan of the signed lists; the new versions' stanzas through
//!    the same rules.
//! 8. The limits and the free space ([`crate::codes::DIFF_STORE_FULL`]).
//! 9. The copies: the previous `.deb` files, the new ones, what the new
//!    ones hold (boot parts, new triggers or maintainer scripts, the
//!    bytes shipped at each conffile path), the conffiles.
//! 10. The record (`saved`), then `latest`, then the removal of the
//!     copy `latest` named before.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;

use pezate_apt_index::packages::Key;
use rustix::fs::{self as rfs, Mode, OFlags};

use crate::classify::{self, Facts};
use crate::codes::{
    DIFF_ADDED_REMOVED, DIFF_CONFFILE_UNSUPPORTED, DIFF_KERNEL_BOOT, DIFF_PREVIOUS_DEB_MISSING,
    DIFF_STORE_FULL, SAVED,
};
use crate::conffiles::{self, Found, MAX_CONFFILES};
use crate::debs::{IndexCopies, Search};
use crate::dpkg_status::{self, Status};
use crate::info::{self, InfoDir, SCRIPTS};
use crate::input::Approved;
use crate::kept::{self, LEDGER_FILE};
use crate::ledger::{ConffileRow, Ledger, LedgerState, PackageRow, LEDGER_SCHEMA};
use crate::result::{ResultDir, SaveResult, RESULT_VERSION};
use crate::store::{self, Store};
use crate::{Deps, Fail, Options, Outcome};

/// Why a run stopped: a failure, or the words of a plan not covered.
#[derive(Debug)]
enum Stop {
    Fail(Fail),
    Words(Vec<&'static str>, Option<String>),
}

impl From<Fail> for Stop {
    fn from(f: Fail) -> Stop {
        Stop::Fail(f)
    }
}

fn words(w: Vec<&'static str>) -> Stop {
    Stop::Words(w, None)
}

fn one(w: &'static str, detail: &str) -> Stop {
    Stop::Words(vec![w], Some(detail.to_string()))
}

/// What a complete save gives.
struct Saved {
    ledger_sha256: String,
    debs: u32,
    conffiles: u32,
    kept_none: Vec<String>,
    unreadable_kept: bool,
}

pub(crate) struct Accounts {
    pub(crate) exec_uid: u32,
    pub(crate) exec_gid: u32,
    pub(crate) apt_uid: Option<u32>,
}

pub(crate) fn accounts(o: &Options) -> Result<Accounts, Fail> {
    let read = |p: &std::path::Path| {
        pezate_rollback_host::accounts::read_accounts(p)
            .map_err(|_| Fail::with("accounts_invalid", "unreadable"))
    };
    let passwd = read(&o.passwd)?;
    let groups = read(&o.group)?;
    let missing = || Fail::with("accounts_invalid", "missing");
    let (exec_uid, _) =
        pezate_rollback_core::accounts::user(&passwd, crate::EXEC_USER).ok_or(missing())?;
    let exec_gid =
        pezate_rollback_core::accounts::group(&groups, crate::EXEC_USER).ok_or(missing())?;
    if exec_uid == 0 {
        return Err(missing());
    }
    let apt_uid = pezate_rollback_core::accounts::user(&passwd, crate::APT_USER)
        .map(|(u, _)| u)
        .filter(|u| *u != exec_uid);
    Ok(Accounts {
        exec_uid,
        exec_gid,
        apt_uid,
    })
}

/// Run a save of `plan_id`.
pub fn run(plan_id: &str, o: &Options, deps: Deps<'_>, now: u64) -> Outcome {
    let end = |f: Fail| Outcome {
        code: f.code,
        detail: f.detail,
        words: Vec::new(),
        wrote_result: false,
        names: Vec::new(),
        notes: Vec::new(),
    };
    let acc = match accounts(o) {
        Ok(a) => a,
        Err(f) => return end(f),
    };
    let dir = match ResultDir::open(&o.result_dir, o.owner, acc.exec_gid) {
        Ok(d) => d,
        Err(f) => return end(f),
    };
    let mut st = match Store::open(&o.store_dir, o.owner, o.group_id) {
        Ok(s) => s,
        Err(f) => return end(f),
    };
    if let Err(f) = st.lock() {
        return end(f);
    }
    let mut res = SaveResult {
        v: RESULT_VERSION,
        plan_id: plan_id.to_string(),
        code: String::new(),
        detail: None,
        words: Vec::new(),
        ledger_sha256: None,
        debs: 0,
        conffiles: 0,
        kept_none: Vec::new(),
        at: pezate_plan_model::time::utc(now),
    };
    let mut out = Outcome {
        code: SAVED,
        detail: None,
        words: Vec::new(),
        wrote_result: false,
        names: Vec::new(),
        notes: Vec::new(),
    };
    match go(plan_id, o, deps, &st, &acc, now) {
        Ok(s) => {
            res.ledger_sha256 = Some(s.ledger_sha256);
            res.debs = s.debs;
            res.conffiles = s.conffiles;
            res.kept_none = s.kept_none;
            if s.unreadable_kept {
                out.notes.push(kept::LEDGER_UNREADABLE_KEPT);
            }
        }
        Err(Stop::Fail(f)) => {
            out.code = f.code;
            out.detail = f.detail;
        }
        Err(Stop::Words(w, d)) => {
            out.code = w.first().copied().unwrap_or(DIFF_STORE_FULL);
            out.detail = d;
            out.words = w;
        }
    }
    res.code = out.code.to_string();
    res.detail = out.detail.clone();
    res.words = out.words.iter().map(|w| w.to_string()).collect();
    match dir.write(&res) {
        Ok(()) => out.wrote_result = true,
        Err(f) => return end(f),
    }
    out
}

fn installed_archs(status: &Status, name: &str) -> Vec<String> {
    status
        .iter()
        .filter(|((n, _), p)| n == name && p.installed())
        .map(|((_, a), _)| a.clone())
        .collect()
}

/// One package to copy.
struct Change {
    name: String,
    arch: String,
    from: String,
    to: String,
}

/// Step 6: the resolution against the status file.
fn check_changes(
    ap: &Approved,
    status: &Status,
    info: &InfoDir,
) -> Result<(Vec<Change>, Vec<String>), Stop> {
    let bad = |d| Stop::Fail(Fail::with("input_mismatch", d));
    let mut w = Vec::new();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut sources = BTreeSet::new();
    for c in &ap.resolution.changes {
        if !seen.insert((c.name.clone(), c.arch.clone())) {
            return Err(bad("resolution_repeats"));
        }
        let (Some(from), Some(to)) = (&c.from, &c.to) else {
            classify::add(&mut w, DIFF_ADDED_REMOVED);
            continue;
        };
        let Some(p) = status
            .get(&(c.name.clone(), c.arch.clone()))
            .filter(|p| p.installed())
        else {
            return Err(bad("not_installed"));
        };
        if &p.version != from {
            return Err(bad("version_mismatch"));
        }
        sources.insert(p.facts.source.clone());
        for x in classify::words(&c.name, &p.facts) {
            classify::add(&mut w, x);
        }
        out.push(Change {
            name: c.name.clone(),
            arch: c.arch.clone(),
            from: from.clone(),
            to: to.clone(),
        });
    }
    if ap.resolution.changes.len() > crate::MAX_BINARIES || sources.len() > crate::MAX_SOURCES {
        return Err(bad("too_many_packages"));
    }
    let interest = info::initramfs_interest(info, &|n| installed_archs(status, n));
    match &interest {
        Err(_) => classify::add(&mut w, DIFF_KERNEL_BOOT),
        Ok(i) => {
            if out
                .iter()
                .any(|c| info::installed_boot(info, &c.name, &c.arch, i))
            {
                classify::add(&mut w, DIFF_KERNEL_BOOT);
            }
        }
    }
    if !w.is_empty() {
        return Err(words(w));
    }
    Ok((out, interest.unwrap_or_default()))
}

fn go(
    plan_id: &str,
    o: &Options,
    deps: Deps<'_>,
    st: &Store,
    acc: &Accounts,
    now: u64,
) -> Result<Saved, Stop> {
    // 2. The input.
    let ap = crate::input::check(o, plan_id, acc.exec_uid, now)?;
    // 3. dpkg's front-end lock, held to the end of the copy.
    let _held = deps.frontend.take(&o.root, &o.lock_frontend, o.owner)?;
    let status = dpkg_status::read(&o.dpkg_status, o.owner)
        .map_err(|d| Fail::with("status_unreadable", d))?;
    // 4. This plan's own copy.
    if let Ok(Some(l)) = kept::read_ledger(st, plan_id) {
        if l.state != LedgerState::Saving {
            return Err(Fail::with("input_mismatch", "already_saved").into());
        }
    }
    // 5. Keeping and removing.
    let kept_none = kept::promote(st, &status, o.max_kept_bytes, now)?;
    let previous = kept::latest(st)?;
    let mut unreadable_kept =
        !kept::remove_old(st, previous.as_deref(), now, crate::RETAIN_SECS)?.is_empty();
    // 6. The resolution and the fixed rules.
    let info =
        InfoDir::open(&o.dpkg_info, o.owner).map_err(|d| Fail::with("status_unreadable", d))?;
    let (changes, interest) = check_changes(&ap, &status, &info)?;
    // The last net of the boot check (crate::boot_list).
    if crate::boot_list::dracut_present(&o.root, &status) {
        return Err(one(DIFF_KERNEL_BOOT, "dracut"));
    }
    let boot_sha256 =
        crate::boot_list::listing_sha256(&o.root).map_err(|d| one(DIFF_KERNEL_BOOT, d))?;
    if crate::boot_list::esp_entries(&o.root).map_err(|d| one(DIFF_KERNEL_BOOT, d))? {
        return Err(one(DIFF_KERNEL_BOOT, "esp_entries"));
    }
    let rendered = dpkg_status::render(&status);
    // 7. The signed lists.
    let names: BTreeSet<String> = changes.iter().map(|c| c.name.clone()).collect();
    let lists = deps
        .lists
        .scan(&names)
        .map_err(|r| one(DIFF_PREVIOUS_DEB_MISSING, &crate::index::refusal_detail(&r)))?;
    let mut w = Vec::new();
    let mut planned = 0u64;
    for c in &changes {
        for (v, is_new) in [(&c.from, false), (&c.to, true)] {
            let key = Key::new(&c.name, v, &c.arch);
            let hits = lists.hits(&key);
            if let Some(h) = hits.iter().find(|h| h.signed.is_some()) {
                planned = planned.saturating_add(h.info.size);
                if is_new {
                    let f = Facts {
                        source: h.info.source.clone(),
                        essential: h.info.essential,
                        protected: h.info.protected,
                        priority: h.info.priority.clone(),
                    };
                    for x in classify::words(&c.name, &f) {
                        classify::add(&mut w, x);
                    }
                }
            }
        }
    }
    if !w.is_empty() {
        return Err(words(w));
    }
    // 8. The limits and the free space, before anything is written.
    let kept_bytes = store::open_dir_in(&st.fd, store::KEPT_DIR, st.owner)?.map_or(0, store::usage);
    let used = store::usage(&st.fd).saturating_sub(kept_bytes);
    let free = st.free_bytes()?;
    if planned > o.max_plan_bytes
        || used.saturating_add(planned) > o.max_store_bytes
        || free.saturating_sub(planned) < o.min_free_bytes
    {
        return Err(one(DIFF_STORE_FULL, "limit"));
    }
    // 9. The copies; any end removes the plan's directory.
    let pdir = store::make_dir_in(&st.fd, plan_id, st.owner)?;
    let r = copy_all(
        plan_id,
        o,
        &deps,
        st,
        acc,
        now,
        &ap,
        &info,
        &changes,
        &interest,
        &lists,
        &pdir,
        rendered,
        boot_sha256,
    );
    match r {
        Ok(sha) => {
            drop(pdir);
            // 10. latest, then the removal of the copy it named before.
            kept::set_latest(st, plan_id)?;
            unreadable_kept |=
                !kept::remove_old(st, Some(plan_id), now, crate::RETAIN_SECS)?.is_empty();
            Ok(Saved {
                ledger_sha256: sha.0,
                debs: sha.1,
                conffiles: sha.2,
                kept_none,
                unreadable_kept,
            })
        }
        Err(e) => {
            drop(pdir);
            let _ = store::remove_tree(&st.fd, plan_id);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_all(
    plan_id: &str,
    o: &Options,
    deps: &Deps<'_>,
    st: &Store,
    acc: &Accounts,
    now: u64,
    ap: &Approved,
    info: &InfoDir,
    changes: &[Change],
    interest: &[String],
    lists: &pezate_apt_index::lists::ListsIndex,
    pdir: &OwnedFd,
    rendered: String,
    boot_sha256: String,
) -> Result<(String, u32, u32), Stop> {
    let installed: Vec<String> = rendered.lines().map(str::to_string).collect();
    let mut ledger = Ledger {
        schema: LEDGER_SCHEMA.to_string(),
        plan_id: plan_id.to_string(),
        plan_hash: ap.plan_hash.clone(),
        host_id: ap.host_id.clone(),
        approval_id: ap.first.approval_id.clone(),
        stage1_sha256: ap.stage1_sha256.clone(),
        txn_hash: ap.txn_hash.clone(),
        created_secs: now,
        created_at: pezate_plan_model::time::utc(now),
        notice_sha256: pezate_apt_index::sha256_hex(crate::NOTICE.as_bytes()),
        state: LedgerState::Saving,
        installed_sha256: pezate_apt_index::sha256_hex(rendered.as_bytes()),
        installed,
        boot_sha256,
        packages: Vec::new(),
        conffiles: Vec::new(),
        restore_set: Vec::new(),
        diff_restore_begun: None,
        restored_at: None,
        closed_at: None,
        closed_word: None,
        by_hand: None,
    };
    let write = |l: &Ledger| -> Result<String, Fail> {
        let b = l
            .to_bytes()
            .ok_or(Fail::with("store_write_failed", "ledger"))?;
        store::write_atomic(pdir, LEDGER_FILE, &b, st.owner, st.group, store::FILE_MODE)?;
        Ok(pezate_apt_index::sha256_hex(&b))
    };
    write(&ledger)?;
    let sub = |n: &str| store::make_dir_in(pdir, n, st.owner);
    let (debs, next, conf, index) = (sub("debs")?, sub("next")?, sub("conf")?, sub("index")?);
    let archives = pezate_apt_index::fsread::open_dir(&o.archives, o.owner, None).ok();
    let mut owners = vec![o.owner];
    owners.extend(acc.apt_uid);
    let search = Search {
        store: st,
        index_dir: &index,
        lists,
        source: deps.lists,
        archives: archives.as_ref(),
        cache_owners: &owners,
        min_free: o.min_free_bytes,
    };
    let (kdir, kidx) = kept::open(st)?;
    let mut ix = IndexCopies::default();
    let store_err = |e: &'static str| -> Stop {
        if e == "store_full" {
            one(DIFF_STORE_FULL, "free_space")
        } else {
            Fail::with("store_write_failed", e).into()
        }
    };
    let mut w = Vec::new();
    let mut rows = Vec::new();
    for (i, c) in changes.iter().enumerate() {
        let n = u32::try_from(i).unwrap_or(u32::MAX);
        let kept = kept::find(&kidx, &c.name, &c.arch, &c.from).map(|k| (k, &kdir));
        let prev = search
            .copy(
                &Key::new(&c.name, &c.from, &c.arch),
                &debs,
                n,
                kept,
                &mut ix,
            )
            .map_err(store_err)?;
        let new = search
            .copy(&Key::new(&c.name, &c.to, &c.arch), &next, n, None, &mut ix)
            .map_err(store_err)?;
        match (prev, new) {
            (Some(p), Some(nx)) => rows.push((c, p, nx)),
            (p, nx) => {
                if p.is_none() {
                    classify::add(&mut w, DIFF_PREVIOUS_DEB_MISSING);
                }
                if nx.is_none() {
                    classify::add(&mut w, DIFF_KERNEL_BOOT);
                }
            }
        }
    }
    if !w.is_empty() {
        return Err(words(w));
    }
    // What the new versions hold.
    let mut wanted: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut count = 0usize;
    for (c, _, _) in &rows {
        let paths = info
            .conffiles(&c.name, &c.arch)
            .map_err(|d| one(DIFF_CONFFILE_UNSUPPORTED, d))?;
        count += paths.len();
        wanted.insert((c.name.clone(), c.arch.clone()), paths);
    }
    if count > MAX_CONFFILES {
        return Err(one(DIFF_CONFFILE_UNSUPPORTED, "too_many"));
    }
    let mut shipped = BTreeMap::new();
    for (c, _, nx) in &rows {
        let path = o
            .store_dir
            .join(plan_id)
            .join("next")
            .join(format!("{}.deb", nx.copy));
        let boot = |_: &'static str| one(DIFF_KERNEL_BOOT, "not_measured");
        let ctl = crate::debfile::control_facts(deps.deb, &path).map_err(boot)?;
        let mut new_part = ctl.triggers_too_large;
        for s in SCRIPTS.iter().copied().chain(["triggers"]) {
            if ctl.names.contains(s) && !info.has(&c.name, &c.arch, s).map_err(boot)? {
                new_part = true;
            }
        }
        if let Some(t) = &ctl.triggers {
            new_part |=
                pezate_plan_input::boot::parse_triggers(t).map_or(true, |t| t.activates_initramfs);
        }
        let key = (c.name.clone(), c.arch.clone());
        let empty = BTreeSet::new();
        let paths = wanted.get(&key).unwrap_or(&empty);
        let data = crate::debfile::data_facts(deps.deb, &path, paths, interest).map_err(boot)?;
        if new_part || data.boot {
            classify::add(&mut w, DIFF_KERNEL_BOOT);
        }
        shipped.insert(key, data.shipped);
    }
    if !w.is_empty() {
        return Err(words(w));
    }
    // The conffiles.
    let root = rfs::open(
        &o.root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Fail::with("status_unreadable", "root"))?;
    let mut seq = 0u32;
    for ((name, arch), paths) in &wanted {
        for p in paths {
            let found = conffiles::copy(&root, p, o.owner, &conf, &seq.to_string())
                .map_err(|d| one(DIFF_CONFFILE_UNSUPPORTED, d))?;
            let next_sha256 = shipped
                .get(&(name.clone(), arch.clone()))
                .and_then(|m| m.get(p).cloned())
                .flatten();
            let mut row = ConffileRow {
                package: name.clone(),
                arch: arch.clone(),
                path: p.clone(),
                existed: false,
                owner: None,
                group: None,
                mode: None,
                sha256: None,
                copy: None,
                next_sha256,
            };
            if let Found::Copied {
                owner,
                group,
                mode,
                sha256,
                ..
            } = found
            {
                row.existed = true;
                row.owner = Some(owner);
                row.group = Some(group);
                row.mode = Some(mode);
                row.sha256 = Some(sha256);
                row.copy = Some(seq);
                seq += 1;
                if st.free_bytes()? < o.min_free_bytes {
                    return Err(one(DIFF_STORE_FULL, "free_space"));
                }
            }
            ledger.conffiles.push(row);
        }
    }
    if store::usage(pdir) > o.max_plan_bytes {
        return Err(one(DIFF_STORE_FULL, "limit"));
    }
    let debs_n = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    for (c, p, nx) in rows {
        ledger.packages.push(PackageRow {
            name: c.name.clone(),
            arch: c.arch.clone(),
            from: c.from.clone(),
            to: c.to.clone(),
            previous: p,
            next: nx,
        });
    }
    let conf_n = u32::try_from(ledger.conffiles.len()).unwrap_or(u32::MAX);
    ledger.state = LedgerState::Saved;
    let sha = write(&ledger)?;
    Ok((sha, debs_n, conf_n))
}
