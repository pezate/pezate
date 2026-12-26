// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `restore <plan_id>` and `restore --by-hand <plan_id>`: the checks, in
//! order. The first that fails ends the run with its code; nothing is
//! changed before step 11.
//!
//! 1. The accounts, the result directory, the store and its lock (as for
//!    a save). From the lock on, every end writes the result file; every
//!    end, from the start, sends the fixed journal line
//!    ([`crate::journal`]).
//! 2. By hand only: not inside a unit (`INVOCATION_ID`), real uid 0,
//!    standard input a terminal ([`crate::codes::BY_HAND_REFUSED`]).
//! 3. The plan is the one `latest` names (`diff_state_moved`,
//!    `not_latest`); its record is open (`not_open`).
//! 4. From the unit, a record whose earlier restore started and never
//!    ended is refused ([`crate::codes::DIFF_RESTORE_INCOMPLETE`]); by
//!    hand it is taken (once more, from where it stopped).
//! 5. The record is younger than [`crate::RETAIN_SECS`] by root's clock
//!    (`expired`), unless step 4 took it by hand.
//! 6. dpkg's front-end lock, held to the end; the status file.
//! 7. Every package of the record against the fixed rules of
//!    [`crate::classify`] with what the status file says of it now
//!    ([`crate::codes::DIFF_LEDGER_REJECTED`]).
//! 8. Every package of the record is at its new or its previous version
//!    and architecture, in a state of an install or of an interrupted
//!    one (`diff_state_moved`, `state`). All at the previous version and
//!    installed: [`crate::codes::NOTHING_CHANGED`], nothing written.
//! 9. What changed since the copy (version, architecture or state of
//!    any package, added or removed) is within the record's packages
//!    (`diff_state_moved`, `outside_ledger`, with the names).
//!    Then `/boot` is listed again and must be as the copy listed it
//!    (`diff_state_moved`, `boot_changed`; [`crate::boot_list`]).
//! 10. Each previous `.deb` to install: its digest is in a signed stanza
//!     of the lists of now, or (no stanza there) in the stored index
//!     bytes checked again with the keyring of now
//!     ([`crate::codes::DIFF_PREVIOUS_DEB_MISSING`]). Then the stored
//!     copies against the record ([`crate::codes::DIFF_COPY_MISMATCH`]).
//!     Then each conffile of those packages is measured: it is written
//!     back only when its bytes are those the new version shipped (or
//!     the new version ships none and the path is empty); one with other
//!     bytes is left ([`crate::codes::CONFFILE_EDITED_AFTER_SAVE`]).
//! 11. The record gets `diff_restore_begun` and the set to write back; dpkg
//!     installs the previous `.deb` files once
//!     ([`crate::dpkg_run`]; `dpkg_failed`, `timeout`); the set is
//!     written back.
//! 12. The status file and the conffiles are read again: every package
//!     at its previous version and installed, every conffile as decided
//!     (else [`crate::codes::DIFF_RESTORE_INCOMPLETE`]). The record gets
//!     `restored_at`.
//!
//! A refusal for the state (steps 5, 7, 8 and 9, `/boot` included) and `nothing_changed`
//! close the record for good, unless a restore of it had started (that
//! record is kept for the restore by hand). `busy`, a copy mismatch and a
//! missing previous `.deb` leave it open.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use pezate_apt_index::lists::{Deb, OriginFacts};
use pezate_apt_index::packages::Key;
use pezate_apt_index::Code;
use rustix::fs::{self as rfs, Mode, OFlags};

use crate::classify::{self, Facts};
use crate::codes::{
    self, BY_HAND_REFUSED, CONFFILE_EDITED_AFTER_SAVE, CONFFILE_PATH_CHANGED, DIFF_COPY_MISMATCH,
    DIFF_LEDGER_REJECTED, DIFF_PREVIOUS_DEB_MISSING, DIFF_RESTORE_INCOMPLETE, DIFF_STATE_MOVED,
    DPKG_FAILED, NOTHING_CHANGED, RESTORED,
};
use crate::conffiles::{self, MAX_CONFFILE};
use crate::dpkg_run::InstallError;
use crate::dpkg_status::{self, Installed, Status};
use crate::journal::RestoreLine;
use crate::kept::{self, LEDGER_FILE};
use crate::ledger::{ByHand, ConffileRow, Ledger, LedgerState, Origin, PackageRow, MAX_LEDGER};
use crate::result::{RestoreResult, ResultDir, RESULT_VERSION};
use crate::store::{self, Store};
use crate::{Deps, Fail, Options, Outcome};

/// The states dpkg(1) names for a package installed or part way through
/// an install.
const TAKEN_STATES: &[&str] = &["installed", "unpacked", "half-configured", "half-installed"];

/// What a run found, for the result and the journal.
#[derive(Debug, Default)]
struct Run {
    ledger_sha256: Option<String>,
    packages: u32,
    written: u32,
    kept: u32,
    verified: bool,
    words: Vec<&'static str>,
    names: Vec<String>,
    notes: Vec<&'static str>,
}

/// The note of a restore whose previous `.deb` is named by an
/// `InRelease` whose good signatures, checked with the keyring of now,
/// are by another set of primary keys than when the copy was made (the
/// keyring or the archive's keys changed in between). The restore goes
/// on: at least one good signature by a key of the keyring of now is
/// still required.
pub const INRELEASE_SIGNERS_CHANGED: &str = "inrelease_signers_changed";

/// Run a restore of `plan_id`.
pub fn run(plan_id: &str, by_hand: bool, o: &Options, mut deps: Deps<'_>, now: u64) -> Outcome {
    let mut run = Run::default();
    let mut out = Outcome {
        code: RESTORED,
        detail: None,
        words: Vec::new(),
        wrote_result: false,
        names: Vec::new(),
        notes: Vec::new(),
    };
    let (dir, code) = match prepare(o) {
        Err(f) => (None, Err(f)),
        Ok((d, st)) => (
            Some(d),
            go(plan_id, by_hand, o, &mut deps, &st, &mut run, now),
        ),
    };
    match code {
        Ok(c) => out.code = c,
        Err(f) => {
            out.code = f.code;
            out.detail = f.detail;
        }
    }
    let line = RestoreLine {
        plan_id: plan_id.to_string(),
        outcome: out.code,
        by_hand,
        packages: run.packages,
        conffiles_kept: run.kept,
    };
    let prio = if codes::group(out.code) == codes::Group::Success {
        6
    } else {
        3
    };
    let journal = deps.journal.send(&line, prio);
    if let Some(dir) = dir {
        let res = RestoreResult {
            v: RESULT_VERSION,
            plan_id: plan_id.to_string(),
            code: out.code.to_string(),
            detail: out.detail.clone(),
            words: run.words.iter().map(|w| w.to_string()).collect(),
            by_hand,
            uid: by_hand.then_some(deps.caller.uid),
            sudo_uid: if by_hand {
                deps.caller.sudo_uid.clone()
            } else {
                None
            },
            ledger_sha256: run.ledger_sha256.clone(),
            packages: run.packages,
            conffiles_written: run.written,
            conffiles_kept: run.kept,
            verified: run.verified,
            names: run.names.clone(),
            journal,
            at: pezate_plan_model::time::utc(now),
        };
        match dir.write_restore(&res) {
            Ok(()) => out.wrote_result = true,
            Err(f) => {
                out.code = f.code;
                out.detail = f.detail;
            }
        }
    }
    out.words = run.words;
    out.names = run.names;
    out.notes = run.notes;
    out
}

fn prepare(o: &Options) -> Result<(ResultDir, Store), Fail> {
    let acc = crate::save::accounts(o)?;
    let dir = ResultDir::open(&o.result_dir, o.owner, acc.exec_gid)?;
    let mut st = Store::open(&o.store_dir, o.owner, o.group_id)?;
    st.lock()?;
    Ok((dir, st))
}

/// The record's file, its bytes and its parsed form.
struct Record {
    pdir: OwnedFd,
    ledger: Ledger,
}

impl Record {
    fn write(&self, st: &Store) -> Result<(), Fail> {
        let b = self
            .ledger
            .to_bytes()
            .ok_or(Fail::with("store_write_failed", "ledger"))?;
        store::write_atomic(
            &self.pdir,
            LEDGER_FILE,
            &b,
            st.owner,
            st.group,
            store::FILE_MODE,
        )
    }

    /// Close the record with `word`, unless a restore of it started.
    fn close(&mut self, st: &Store, word: &'static str, now: u64) -> Result<(), Fail> {
        if self.ledger.diff_restore_begun.is_some() {
            return Ok(());
        }
        self.ledger.state = LedgerState::Closed;
        self.ledger.closed_at = Some(pezate_plan_model::time::utc(now));
        self.ledger.closed_word = Some(word.to_string());
        self.write(st)
    }
}

fn read_record(st: &Store, plan_id: &str, run: &mut Run) -> Result<Record, Fail> {
    let bad = |d| Fail::with("ledger_invalid", d);
    let pdir = store::open_dir_in(&st.fd, plan_id, st.owner)?.ok_or(bad("missing"))?;
    let b = store::read_in(&pdir, LEDGER_FILE, st.owner, MAX_LEDGER)?.ok_or(bad("missing"))?;
    let ledger = Ledger::parse(&b).ok_or(bad("parse"))?;
    if ledger.plan_id != plan_id {
        return Err(bad("plan_id"));
    }
    run.ledger_sha256 = Some(pezate_apt_index::sha256_hex(&b));
    Ok(Record { pdir, ledger })
}

fn by_hand_check(deps: &Deps<'_>) -> Result<(), Fail> {
    let c = &deps.caller;
    if c.in_unit {
        return Err(Fail::with(BY_HAND_REFUSED, "in_unit"));
    }
    if c.uid != 0 {
        return Err(Fail::with(BY_HAND_REFUSED, "uid"));
    }
    if !c.tty {
        return Err(Fail::with(BY_HAND_REFUSED, "tty"));
    }
    Ok(())
}

fn state_moved(d: &'static str) -> Fail {
    Fail::with(DIFF_STATE_MOVED, d)
}

/// The words of the fixed rules for the record's packages, with what the
/// status file says of each now.
fn rejected(packages: &[PackageRow], status: &Status) -> Vec<&'static str> {
    let mut w = Vec::new();
    for p in packages {
        let facts = status
            .get(&(p.name.clone(), p.arch.clone()))
            .map(|i| i.facts.clone())
            .unwrap_or_else(|| Facts {
                source: p.name.clone(),
                ..Facts::default()
            });
        for x in classify::words(&p.name, &facts) {
            classify::add(&mut w, x);
        }
    }
    w
}

/// Whether `i` is at `v` in a state of an install or of an interrupted
/// one.
fn taken(i: &Installed, v: &str) -> bool {
    let w: Vec<&str> = i.status.split(' ').collect();
    i.version == v
        && matches!(
            w.as_slice(),
            [want, flag, state]
                if matches!(*want, "install" | "hold")
                    && matches!(*flag, "ok" | "reinstreq")
                    && TAKEN_STATES.contains(state)
        )
}

/// `name:arch` to `version status` of rendered status lines.
fn lines_map(lines: &[String]) -> Result<BTreeMap<String, String>, Fail> {
    let mut m = BTreeMap::new();
    for l in lines {
        let (k, v) = l
            .split_once(' ')
            .ok_or(Fail::with("ledger_invalid", "installed"))?;
        if m.insert(k.to_string(), v.to_string()).is_some() {
            return Err(Fail::with("ledger_invalid", "installed"));
        }
    }
    Ok(m)
}

fn version_of(v: Option<&String>) -> &str {
    v.and_then(|s| s.split(' ').next()).unwrap_or("none")
}

/// Step 9: the packages that changed since the copy and are not in the
/// record, as `outside_ledger: <name>:<arch> <then>-><now>` lines.
fn outside(ledger: &Ledger, status: &Status) -> Result<Vec<String>, Fail> {
    let mut joined = String::new();
    for l in &ledger.installed {
        joined.push_str(l);
        joined.push('\n');
    }
    if pezate_apt_index::sha256_hex(joined.as_bytes()) != ledger.installed_sha256 {
        return Err(Fail::with("ledger_invalid", "installed_sha256"));
    }
    let then = lines_map(&ledger.installed)?;
    let now_lines: Vec<String> = dpkg_status::render(status)
        .lines()
        .map(str::to_string)
        .collect();
    let now = lines_map(&now_lines)?;
    let mine: BTreeSet<String> = ledger
        .packages
        .iter()
        .map(|p| format!("{}:{}", p.name, p.arch))
        .collect();
    let keys: BTreeSet<&String> = then.keys().chain(now.keys()).collect();
    let mut out = Vec::new();
    for k in keys {
        let (a, b) = (then.get(k), now.get(k));
        if a != b && !mine.contains(k) {
            out.push(format!(
                "outside_ledger: {k} {}->{}",
                version_of(a),
                version_of(b)
            ));
        }
    }
    Ok(out)
}

/// Whether the good signatures of `now` are by another set of primary
/// keys than those recorded in `saved`.
fn signers_changed(saved: &Origin, now: &OriginFacts) -> bool {
    let then: BTreeSet<String> = saved.signers().into_iter().collect();
    let now: BTreeSet<String> = if now.primary_fingerprints.is_empty() {
        BTreeSet::from([now.primary_fingerprint.clone()])
    } else {
        now.primary_fingerprints.iter().cloned().collect()
    };
    then != now
}

/// Step 10, first part: the previous `.deb` of `p` is named by a signed
/// stanza of now, or by its stored index bytes checked with the keyring
/// of now (one good signature or more by a key of that keyring, as
/// `pezate_apt_index::gpgv::judge` requires). `Ok(true)`: the good
/// signatures are by other keys than recorded ([`INRELEASE_SIGNERS_CHANGED`]).
fn check_chain(
    deps: &Deps<'_>,
    rec: &Record,
    st: &Store,
    lists: &pezate_apt_index::lists::ListsIndex,
    p: &PackageRow,
) -> Result<bool, Fail> {
    let key = Key::new(&p.name, &p.from, &p.arch);
    let deb = Deb::Sha256 {
        sha256: &p.previous.sha256,
        size: Some(p.previous.size),
    };
    let o = &p.previous.origin;
    match lists.chain(&key, deb) {
        Ok(ev) => return Ok(signers_changed(o, &ev.origin)),
        Err(r) if r.code != Code::NoStanza => {
            return Err(Fail::with(
                DIFF_PREVIOUS_DEB_MISSING,
                crate::index::refusal_detail(&r),
            ))
        }
        Err(_) => {}
    }
    let index = store::open_dir_in(&rec.pdir, "index", st.owner)?
        .ok_or(Fail::with(DIFF_COPY_MISMATCH, "index"))?;
    let read = |n: u32, sha: &str| -> Result<Vec<u8>, Fail> {
        let b = store::read_in(&index, &n.to_string(), st.owner, crate::MAX_PLAN_BYTES)?
            .ok_or(Fail::with(DIFF_COPY_MISMATCH, "index"))?;
        if pezate_apt_index::sha256_hex(&b) != sha {
            return Err(Fail::with(DIFF_COPY_MISMATCH, "index"));
        }
        Ok(b)
    };
    let ir = read(o.inrelease_copy, &o.inrelease_sha256)?;
    let pk = read(o.packages_copy, &o.packages_sha256)?;
    deps.lists
        .verify_kept(&ir, &pk, &o.packages_path, &key, deb)
        .map(|ev| signers_changed(o, &ev.origin))
        .map_err(|r| Fail::with(DIFF_PREVIOUS_DEB_MISSING, crate::index::refusal_detail(&r)))
}

/// One conffile row and what step 10 decided for it.
struct Decided<'a> {
    row: &'a ConffileRow,
    /// The copied bytes, checked against the record (written back).
    bytes: Option<Vec<u8>>,
    /// The digest expected after the re-install (`None`: no file).
    expect: Option<String>,
}

fn go(
    plan_id: &str,
    by_hand: bool,
    o: &Options,
    deps: &mut Deps<'_>,
    st: &Store,
    run: &mut Run,
    now: u64,
) -> Result<&'static str, Fail> {
    // 2. By hand.
    if by_hand {
        by_hand_check(deps)?;
    }
    // 3. The newest copy, open.
    if kept::latest(st)?.as_deref() != Some(plan_id) {
        return Err(state_moved("not_latest"));
    }
    let mut rec = read_record(st, plan_id, run)?;
    if !rec.ledger.open() {
        return Err(state_moved("not_open"));
    }
    // 4. An earlier restore that stopped.
    let again = rec.ledger.diff_restore_begun.is_some();
    if again && !by_hand {
        return Err(Fail::with(DIFF_RESTORE_INCOMPLETE, "diff_restore_begun"));
    }
    if by_hand {
        rec.ledger.by_hand = Some(ByHand {
            uid: deps.caller.uid,
            sudo_uid: deps.caller.sudo_uid.clone(),
        });
    }
    // 5. The age, by root's clock (a clock behind the copy is refused
    // and leaves the record open).
    if rec.ledger.created_secs > now {
        return Err(Fail::with("clock_invalid", "before_copy"));
    }
    if !again && now.saturating_sub(rec.ledger.created_secs) >= crate::RETAIN_SECS {
        rec.close(st, DIFF_STATE_MOVED, now)?;
        return Err(state_moved("expired"));
    }
    // 6. dpkg's front-end lock, held to the end.
    let held = deps.frontend.take(&o.root, &o.lock_frontend, o.owner)?;
    let status = read_status(o).map_err(|d| Fail::with("status_unreadable", d))?;
    // 7. The fixed rules.
    let w = rejected(&rec.ledger.packages, &status);
    if !w.is_empty() {
        run.words.clone_from(&w);
        rec.close(st, DIFF_LEDGER_REJECTED, now)?;
        return Err(Fail::with(DIFF_LEDGER_REJECTED, w[0]));
    }
    // 8. New, previous or a mix of the two.
    let mut todo = Vec::new();
    for p in &rec.ledger.packages {
        let cur = status.get(&(p.name.clone(), p.arch.clone()));
        match cur {
            Some(i) if i.version == p.from && i.installed() => {}
            Some(i) if taken(i, &p.from) || taken(i, &p.to) => todo.push(p.clone()),
            _ => {
                rec.close(st, DIFF_STATE_MOVED, now)?;
                return Err(state_moved("state"));
            }
        }
    }
    if todo.is_empty() && !again {
        rec.close(st, NOTHING_CHANGED, now)?;
        return Ok(NOTHING_CHANGED);
    }
    // 9. What changed is within the record.
    let outside = outside(&rec.ledger, &status)?;
    if !outside.is_empty() {
        run.names = outside.into_iter().take(crate::MAX_NAMES).collect();
        rec.close(st, DIFF_STATE_MOVED, now)?;
        return Err(state_moved("outside_ledger"));
    }
    // 9b. /boot is as listed when copied (crate::boot_list).
    if crate::boot_list::listing_sha256(&o.root).ok().as_deref()
        != Some(rec.ledger.boot_sha256.as_str())
    {
        rec.close(st, DIFF_STATE_MOVED, now)?;
        return Err(state_moved("boot_changed"));
    }
    // 9c. The ESP is still not one the kernel and initrd boot from, as
    // when copied (the save refuses one that is); one that cannot be
    // read counts as one.
    if crate::boot_list::esp_entries(&o.root) != Ok(false) {
        rec.close(st, DIFF_STATE_MOVED, now)?;
        return Err(state_moved("esp_entries"));
    }
    // 10. The signed lists, the copies, the conffiles.
    if !todo.is_empty() {
        let names: BTreeSet<String> = todo.iter().map(|p| p.name.clone()).collect();
        let lists = deps
            .lists
            .scan(&names)
            .map_err(|r| Fail::with(DIFF_PREVIOUS_DEB_MISSING, crate::index::refusal_detail(&r)))?;
        for p in &todo {
            if check_chain(deps, &rec, st, &lists, p)?
                && !run.notes.contains(&INRELEASE_SIGNERS_CHANGED)
            {
                run.notes.push(INRELEASE_SIGNERS_CHANGED);
            }
        }
    }
    let debs = store::open_dir_in(&rec.pdir, "debs", st.owner)?
        .ok_or(Fail::with(DIFF_COPY_MISMATCH, "debs"))?;
    let mut paths = Vec::new();
    for p in &todo {
        let name = format!("{}.deb", p.previous.copy);
        let got = store::hash_in(&debs, &name, st.owner, crate::MAX_PLAN_BYTES)
            .map_err(|_| Fail::with(DIFF_COPY_MISMATCH, "deb"))?;
        if got != Some((p.previous.sha256.clone(), p.previous.size)) {
            return Err(Fail::with(DIFF_COPY_MISMATCH, "deb"));
        }
        paths.push(o.store_dir.join(plan_id).join("debs").join(name));
    }
    let root = rfs::open(
        &o.root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Fail::with("status_unreadable", "root"))?;
    let ledger = rec.ledger.clone();
    let decided = decide(o, st, &rec, &ledger, &todo, &root, again, run)?;
    // 11. The record, then dpkg, then the conffiles.
    if !again {
        rec.ledger.diff_restore_begun = Some(pezate_plan_model::time::utc(now));
        rec.ledger.restore_set = decided
            .iter()
            .filter(|d| d.bytes.is_some())
            .map(|d| d.row.path.clone())
            .collect();
    }
    rec.write(st)?;
    run.packages = u32::try_from(paths.len()).unwrap_or(u32::MAX);
    if !paths.is_empty() {
        install(deps, &held, &paths)?;
    }
    for d in &decided {
        let (Some(bytes), r) = (&d.bytes, d.row) else {
            continue;
        };
        let (Some(uid), Some(gid), Some(mode)) = (r.owner, r.group, r.mode) else {
            return Err(Fail::with(DIFF_RESTORE_INCOMPLETE, "conffile_row"));
        };
        conffiles::write_back(&root, &r.path, o.owner, bytes, uid, gid, mode)
            .map_err(|_| Fail::with(DIFF_RESTORE_INCOMPLETE, CONFFILE_PATH_CHANGED))?;
        run.written += 1;
    }
    // 12. Read everything again.
    let after = read_status(o).map_err(|_| Fail::with(DIFF_RESTORE_INCOMPLETE, "after_status"))?;
    for p in &rec.ledger.packages {
        let ok = after
            .get(&(p.name.clone(), p.arch.clone()))
            .is_some_and(|i| i.version == p.from && i.installed());
        if !ok {
            return Err(Fail::with(DIFF_RESTORE_INCOMPLETE, "after_packages"));
        }
    }
    for d in &decided {
        let m = conffiles::measure(&root, &d.row.path, o.owner)
            .map_err(|_| Fail::with(DIFF_RESTORE_INCOMPLETE, "after_conffiles"))?;
        if m != d.expect {
            return Err(Fail::with(DIFF_RESTORE_INCOMPLETE, "after_conffiles"));
        }
    }
    run.verified = true;
    drop(held);
    rec.ledger.restored_at = Some(pezate_plan_model::time::utc(now));
    rec.write(st)?;
    if run.kept > 0 {
        run.words.push(CONFFILE_EDITED_AFTER_SAVE);
    }
    Ok(RESTORED)
}

fn read_status(o: &Options) -> Result<Status, &'static str> {
    dpkg_status::read(&o.dpkg_status, o.owner)
}

fn install(deps: &Deps<'_>, held: &crate::frontend::Held, paths: &[PathBuf]) -> Result<(), Fail> {
    deps.installer.install(held, paths).map_err(|e| match e {
        InstallError::Spawn => Fail::with(DPKG_FAILED, "spawn"),
        InstallError::Failed => Fail::new(DPKG_FAILED),
        InstallError::Timeout => Fail::new(codes::TIMEOUT),
        InstallError::GroupLeft => Fail::with(DPKG_FAILED, "group_left"),
    })
}

/// Step 10, last part: check the copied conffiles and decide, for each
/// conffile of the packages to install, whether it is written back.
#[allow(clippy::too_many_arguments)]
fn decide<'a>(
    o: &Options,
    st: &Store,
    rec: &Record,
    ledger: &'a Ledger,
    todo: &[PackageRow],
    root: &OwnedFd,
    again: bool,
    run: &mut Run,
) -> Result<Vec<Decided<'a>>, Fail> {
    let conf = store::open_dir_in(&rec.pdir, "conf", st.owner)?;
    let copied = |r: &ConffileRow| -> Result<Vec<u8>, Fail> {
        let bad = || Fail::with(DIFF_COPY_MISMATCH, "conffile");
        let (Some(n), Some(sha), Some(conf)) = (r.copy, &r.sha256, conf.as_ref()) else {
            return Err(bad());
        };
        let b = store::read_in(conf, &n.to_string(), st.owner, MAX_CONFFILE)
            .map_err(|_| bad())?
            .ok_or_else(bad)?;
        if &pezate_apt_index::sha256_hex(&b) != sha {
            return Err(bad());
        }
        Ok(b)
    };
    // Every stored conffile copy must still be the record's.
    let mut bytes: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for r in ledger.conffiles.iter().filter(|r| r.existed) {
        bytes.insert(r.path.as_str(), copied(r)?);
    }
    let mine: BTreeSet<(&str, &str)> = todo
        .iter()
        .map(|p| (p.name.as_str(), p.arch.as_str()))
        .collect();
    let set: BTreeSet<&str> = ledger.restore_set.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for r in &ledger.conffiles {
        if again {
            // The earlier run measured before dpkg; use its decision.
            if set.contains(r.path.as_str()) {
                out.push(Decided {
                    row: r,
                    bytes: bytes.remove(r.path.as_str()),
                    expect: r.sha256.clone(),
                });
            }
            continue;
        }
        if !r.existed || !mine.contains(&(r.package.as_str(), r.arch.as_str())) {
            continue;
        }
        let now = conffiles::measure(root, &r.path, o.owner)
            .map_err(|d| Fail::with(CONFFILE_PATH_CHANGED, d))?;
        let shipped = match (&now, &r.next_sha256) {
            (Some(n), Some(s)) => n == s,
            (None, None) => true,
            _ => false,
        };
        // The shipped bytes first: a file a person had already set back
        // to the copied bytes, which are also what the new version
        // ships, is written back like any other shipped one.
        if shipped {
            out.push(Decided {
                row: r,
                bytes: bytes.remove(r.path.as_str()),
                expect: r.sha256.clone(),
            });
        } else if now == r.sha256 {
            out.push(Decided {
                row: r,
                bytes: None,
                expect: now,
            });
        } else {
            run.kept += 1;
            out.push(Decided {
                row: r,
                bytes: None,
                expect: now,
            });
        }
    }
    Ok(out)
}
