// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approval screen.
//!
//! Order (spec section 12): machine facts first (packages, units
//! restarted, the default health checks, what cannot be rolled back), then the steps as rebuilt here
//! with their marks, then the planner's claims that the host cannot check
//! (the CVEs the plan says it fixes), then the planner's explanation as a
//! labelled reference. These sections are always shown, with `none` when
//! empty; they come only from the structured procedure, never from the AI's
//! free text.
//! Under each file step (Level-A `file`) the screen prints, first and
//! before the content and the diff, the fixed
//! `pezate_render::heading::FILE_STEP_NOTICE`: the content was written by
//! the planner from the AI model's answer and is written as root.
//! `pezate show --json` carries the same sentence as `notice` in
//! `file_steps` (one object per file step: `step`, `notice`; `[]` when the
//! procedure has none). No other step gets it.
//! Every
//! identifier goes through `pezate_render::ident`, every free text through
//! `pezate_render::block`, so nothing reaches the terminal unescaped.

use std::fmt::Write;

use pezate_exec::marks::{Marks, Reason};
use pezate_exec::origin::{FilesCheck, FilesKind, OriginKind, MAX_FIRST};
use pezate_exec::{Change, Resolution};
use pezate_plan_model::trial::{Trial, TrialEntry, TrialKind, TrialStep};
use pezate_plan_model::{CheckKind, CheckStep, PackageAction, Procedure, Step, UnitAction};
use pezate_render::heading as h;
use pezate_render::{block, ident};

fn reason(r: Reason) -> &'static str {
    match r {
        Reason::Pezate => "changes pezate itself",
        Reason::RepositoryOrKeys => "changes repositories or signing keys",
        Reason::RemoteAccess => "may cut off remote access (SSH)",
        Reason::Firewall => "changes the firewall",
        Reason::EnablesUnit => "enables a unit (starts at boot)",
        Reason::NameResolution => "changes name resolution",
        Reason::Network => "stops networking",
        Reason::AuditOff => "stops auditing or confinement",
        Reason::NewPackage => "installs a package not installed before",
        Reason::Script => "Level-B step (a script)",
        Reason::Auditor => "marked by the auditor",
        Reason::CustomPackage => {
            "replaces a build found only in a repository that is not official, or whose origin could not be measured (local changes may be lost)"
        }
        Reason::PackageFilesChanged => {
            "package files were changed on disk (the upgrade overwrites them)"
        }
        Reason::PinnedByPattern => {
            "apt preferences pin packages by a pattern (pins may not be followed)"
        }
        Reason::SshdOption => "sets an sshd option (wins over the administrator's settings)",
        Reason::KernelParameter => "sets a kernel parameter (now and at boot)",
        Reason::ModuleBlock => "blocks a kernel module (whatever uses it stops working)",
    }
}

fn repos(v: &[String]) -> String {
    v.iter().map(|r| ident(r)).collect::<Vec<_>>().join(", ")
}

/// The machine facts the executor measured about one change: where the
/// installed version was found, where the target comes from, and whether
/// the installed files are as shipped. Empty when nothing was measured.
pub fn fact_lines(c: &Change) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(o) = &c.origin {
        let found = match o.kind {
            OriginKind::Archive => format!("{} {}", repos(&o.installed_in), h::OFFICIAL),
            OriginKind::SeenBefore => h::FOUND_SEEN_BEFORE.to_string(),
            OriginKind::OtherRepository => {
                format!("{} {}", repos(&o.installed_in), h::NOT_OFFICIAL)
            }
            OriginKind::NotInRepository => h::FOUND_DPKG_ONLY.to_string(),
            OriginKind::Unknown => h::FOUND_NOT_MEASURED.to_string(),
        };
        out.push(format!("{}: {found}", h::FOUND_IN));
        let target = if o.target_in.is_empty() {
            h::TARGET_NOT_FOUND.to_string()
        } else {
            repos(&o.target_in)
        };
        out.push(format!("{}: {target}", h::TARGET_FROM));
        if o.kind == OriginKind::NotInRepository {
            out.push(h::LEFT_ARCHIVE_NOTE.into());
        }
    }
    if let Some(f) = &c.files {
        let extra = if f.missing > 0 || f.unreadable > 0 {
            format!(
                " ({} {}, {} {})",
                f.missing,
                h::FILES_MISSING,
                f.unreadable,
                h::FILES_NOT_READABLE
            )
        } else {
            String::new()
        };
        match f.kind {
            FilesKind::Unchanged => out.push(format!(
                "{}: {}{extra}",
                h::PACKAGE_FILES,
                h::FILES_AS_SHIPPED
            )),
            FilesKind::Changed => {
                out.push(format!("{}: {}{extra}", h::FILES_CHANGED, f.changed));
                for p in &f.first {
                    out.push(format!("  {}", ident(p)));
                }
            }
            FilesKind::Unknown => out.push(format!(
                "{}: {}{extra}",
                h::PACKAGE_FILES,
                h::FILES_NOT_MEASURED
            )),
        }
        if f.walked > 0 {
            out.push(format!("{}: {} files", h::OPENED_WITHOUT_OPENAT2, f.walked));
        }
        conffile_lines(f, &mut out);
    }
    out
}

/// The lines shown once above the changes, from what the executor
/// measured: how many upgrades replace an installed version found only in
/// the dpkg status (a fact, not a mark), and how to keep a package as it
/// is. Empty when no upgrade has measured facts.
pub fn dpkg_only_lines(changes: &[Change]) -> Vec<String> {
    let mut out = Vec::new();
    let upgrades = || {
        changes
            .iter()
            .filter(|c| c.from.is_some() && c.to.is_some())
    };
    let dpkg_only = upgrades()
        .filter(|c| pezate_exec::marks::dpkg_only(c))
        .count();
    if dpkg_only > 0 {
        out.push(format!(
            "{}: {} of {} upgrades",
            h::DPKG_ONLY_SUMMARY,
            dpkg_only,
            upgrades().count()
        ));
        out.push(h::DPKG_ONLY_SUMMARY_NOTE.into());
    }
    if upgrades().any(|c| c.origin.is_some() || c.files.is_some()) {
        out.push(h::KEEP_ANY.into());
    }
    out
}

/// The configuration files the installed package declares: the upgrade
/// may ask about, or replace, one edited here. Then how many lines of the
/// list could not be read, when any, or that the list as a whole could
/// not be read. Shown, never marked.
fn conffile_lines(f: &FilesCheck, out: &mut Vec<String>) {
    if f.conffiles > 0 {
        out.push(format!("{}: {}", h::CONFFILES, f.conffiles));
        let shown = f.conffiles_first.iter().take(MAX_FIRST);
        for p in shown {
            out.push(format!("  {}", ident(p)));
        }
        if u64::from(f.conffiles) > f.conffiles_first.len().min(MAX_FIRST) as u64 {
            out.push(format!("  {}", h::CONFFILES_MORE));
        }
    }
    if f.conffiles_unread > 0 {
        out.push(format!("{}: {}", h::CONFFILES_UNREAD, f.conffiles_unread));
    }
    if f.conffiles_unreadable {
        out.push(h::CONFFILES_UNREADABLE.into());
    }
    if f.conffiles > 0 {
        out.push(h::CONFFILES_NOTE.into());
    }
}

/// The facts of the changes whose marks are on step `step`, for the
/// second stage.
pub fn marked_changes(proc: &Procedure, res: Option<&Resolution>, step: usize) -> String {
    let mut o = String::new();
    let Some(res) = res else {
        return o;
    };
    let first_upgrade = proc
        .steps
        .iter()
        .position(|s| matches!(s, Step::Package(p) if p.action == PackageAction::Upgrade));
    let mut changes = res.changes.clone();
    changes.sort();
    let mut any = false;
    for c in &changes {
        let at = pezate_exec::marks::change_step(proc, c).or(first_upgrade);
        if at != Some(step) || pezate_exec::marks::fact_marks(c).is_empty() {
            continue;
        }
        let _ = writeln!(
            o,
            "{} {} -> {} [{}]",
            ident(&c.name),
            ident(c.from.as_deref().unwrap_or("")),
            ident(c.to.as_deref().unwrap_or("")),
            ident(&c.arch)
        );
        for l in fact_lines(c) {
            let _ = writeln!(o, "  {l}");
        }
        any = true;
    }
    if any {
        let _ = writeln!(o, "{}", h::KEEP_ANY);
    }
    if res.pins_by_pattern && first_upgrade == Some(step) {
        let _ = writeln!(o, "{}", reason(Reason::PinnedByPattern));
    }
    o
}

fn unit_action(a: UnitAction) -> &'static str {
    match a {
        UnitAction::Restart => "restart",
        UnitAction::Reload => "reload",
        UnitAction::Stop => "stop",
        UnitAction::Enable => "enable",
        UnitAction::Disable => "disable",
    }
}

fn check_line(c: &CheckStep) -> String {
    let opt = |o: &Option<String>| o.as_deref().map(ident).unwrap_or_default();
    match c.kind {
        CheckKind::UnitActive => format!("check that unit {} is active", opt(&c.name)),
        CheckKind::UnitInactive => format!("check that unit {} is stopped", opt(&c.name)),
        CheckKind::Port => format!(
            "check that local port {} accepts connections",
            c.port.map(|p| p.to_string()).unwrap_or_default()
        ),
        CheckKind::Http => "removed http check (refused)".to_string(),
        CheckKind::ConfigTest => format!("run health-check profile {}", opt(&c.profile)),
    }
}

/// One line describing a step. File contents are not included here; see
/// [`step_detail`].
pub fn step_line(step: &Step) -> String {
    match step {
        Step::Snapshot {} => "take a snapshot to roll back to".to_string(),
        Step::Package(p) => {
            let cves = if p.cves.is_empty() {
                String::new()
            } else {
                let c: Vec<String> = p.cves.iter().map(|c| ident(c)).collect();
                format!(" (planner says it fixes {})", c.join(", "))
            };
            match p.action {
                PackageAction::Upgrade => format!(
                    "upgrade package {} from {} to {}{}",
                    ident(&p.name),
                    ident(&p.from),
                    p.to.as_deref().map(ident).unwrap_or_default(),
                    cves
                ),
                PackageAction::Hold => {
                    format!("hold package {} at {}", ident(&p.name), ident(&p.from))
                }
                PackageAction::Unhold => format!("release the hold on package {}", ident(&p.name)),
            }
        }
        Step::Unit(u) => format!("{} unit {}", unit_action(u.action), ident(&u.name)),
        Step::File(f) => {
            let how = if f.before_sha256.is_some() {
                "replace"
            } else {
                "create"
            };
            format!(
                "{} file {} ({} bytes, {} lines)",
                how,
                ident(&f.path),
                f.content.len(),
                f.content.lines().count()
            )
        }
        Step::Check(c) => check_line(c),
        Step::LevelB(s) => format!("Level-B step {}", ident(&s.canon_sha256)),
        Step::SshdOption(s) => format!(
            "set sshd option {} to {}{}",
            ident(&s.key),
            ident(&s.value),
            mitigates(&s.cves)
        ),
        Step::Sysctl(s) => format!(
            "set kernel parameter {} to {} (now and at boot){}",
            ident(&s.key),
            ident(&s.value),
            mitigates(&s.cves)
        ),
        Step::ModuleBlock(s) => format!(
            "block kernel module {}{}",
            ident(&s.module),
            mitigates(&s.cves)
        ),
    }
}

/// The planner's claim for a fixed operation.
fn mitigates(cves: &[String]) -> String {
    let c: Vec<String> = cves.iter().map(|c| ident(c)).collect();
    format!(" (planner says it mitigates {})", c.join(", "))
}

/// Everything about one step, for the second stage: the line, and for a file
/// step the fixed [`h::FILE_STEP_NOTICE`] (first, before anything of the
/// content) and its whole new content.
pub fn step_detail(step: &Step) -> String {
    let mut out = step_line(step);
    if let Step::File(f) = step {
        let _ = write!(out, "\n  {}", h::FILE_STEP_NOTICE);
        if let Some(h) = &f.before_sha256 {
            let _ = write!(out, "\n  current content must hash to {}", ident(h));
        }
        let _ = writeln!(out, "\n  {}:", h::NEW_CONTENT);
        for line in block(&f.content).lines() {
            let _ = writeln!(out, "  | {line}");
        }
    }
    out
}

/// Push `item` unless it is already there, keeping first-seen order.
fn push_once<'a>(list: &mut Vec<&'a str>, item: &'a str) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// The CVE ids that the package steps say they fix, across all steps, once
/// each, in the order first seen. These are the planner's claims: only the
/// planner matched them against advisories.
pub fn cves_claimed(proc: &Procedure) -> Vec<&str> {
    let mut out = Vec::new();
    for s in &proc.steps {
        if let Step::Package(p) = s {
            for c in &p.cves {
                push_once(&mut out, c);
            }
        }
    }
    out
}

/// The units the procedure restarts, across all steps, once each, in the
/// order first seen.
pub fn units_restarted(proc: &Procedure) -> Vec<&str> {
    let mut out = Vec::new();
    for s in &proc.steps {
        if let Step::Unit(u) = s {
            if u.action == UnitAction::Restart {
                push_once(&mut out, &u.name);
            }
        }
    }
    out
}

fn list_section(o: &mut String, heading: &str, items: &[&str]) {
    let _ = writeln!(o, "{heading}:");
    if items.is_empty() {
        let _ = writeln!(o, "  {}", h::NONE);
    }
    for i in items {
        let _ = writeln!(o, "  {}", ident(i));
    }
}

/// The stage-1 screen. `outside` is what the executor measured as outside
/// the snapshot (`None`: not measured); `hidden`, what its sandbox hid,
/// shown as likely outside; `unchecked`, what else it could not check,
/// shown as maybe outside. `current` gives, for a file step's
/// index, what the CLI found at its path (see [`crate::diff`]).
pub fn stage1(
    proc: &Procedure,
    res: Option<&Resolution>,
    marks: &Marks,
    outside: Option<&[String]>,
    unchecked: &[String],
    hidden: &[String],
    current: &dyn Fn(usize) -> Option<crate::diff::Current>,
) -> String {
    stage1_with(proc, res, marks, outside, unchecked, hidden, current, None)
}

/// [`stage1`] for the restore method of the record: `diff_notice` is
/// the approved notice of a diff backup (its sentences replace those of a
/// snapshot); `None` for `snapper` and `none`, which show the snapshot's.
/// The planner's explanation is wrapped to
/// [`pezate_render::ai::FRAME_WIDTH_DEFAULT`] columns, and the summary
/// counts no step that cannot be rolled back ([`stage1_checked`] gives
/// the record's).
#[allow(clippy::too_many_arguments)]
pub fn stage1_with(
    proc: &Procedure,
    res: Option<&Resolution>,
    marks: &Marks,
    outside: Option<&[String]>,
    unchecked: &[String],
    hidden: &[String],
    current: &dyn Fn(usize) -> Option<crate::diff::Current>,
    diff_notice: Option<&str>,
) -> String {
    let view = View {
        diff_notice,
        irreversible: false,
        width: pezate_render::ai::FRAME_WIDTH_DEFAULT,
        restart_fail_at: None,
    };
    stage1_view(proc, res, marks, outside, unchecked, hidden, current, &view)
}

/// The stage-1 screen of `pezate show` and `pezate approve` for the
/// checked answer `c`: [`stage1_with`] for its record (its restore
/// method; every step counted as one that cannot be rolled back for a
/// Depth-A (irreversible apply) record), with the planner's explanation
/// wrapped to `width` columns (the terminal's).
pub fn stage1_checked(
    c: &crate::check::Checked,
    current: &dyn Fn(usize) -> Option<crate::diff::Current>,
    width: usize,
) -> String {
    let notice = diff_notice(c);
    let view = View {
        diff_notice: notice.as_deref(),
        irreversible: record_stage(c.record.restore_backend).0
            == pezate_ipc::Stage::ApplyIrreversible,
        width,
        restart_fail_at: c.restart_fail_at,
    };
    stage1_view(
        &c.proc,
        c.resolution.as_ref(),
        &c.marks,
        c.outside_snapshot.as_deref(),
        &c.outside_unchecked,
        &c.outside_sandbox_hidden,
        current,
        &view,
    )
}

/// How the stage-1 screen is shown for one record.
struct View<'a> {
    /// As in [`stage1_with`].
    diff_notice: Option<&'a str>,
    /// Depth-A (irreversible apply): no step can be rolled back.
    irreversible: bool,
    /// The columns the planner's explanation is wrapped to.
    width: usize,
    /// The executor's number of restarts by itself of one unit that fail
    /// the watch after applying ([`crate::check::Checked::restart_fail_at`]);
    /// `None` when its answer has none, and then the default checks line
    /// states no number.
    restart_fail_at: Option<u32>,
}

/// The distinct reasons of the steps that need the second approval, in
/// the order of their first step, each with its steps (sorted, once
/// each): pezate's marks, then the steps only the auditor marked.
pub fn second_reasons(marks: &Marks) -> Vec<(&'static str, Vec<usize>)> {
    let mut out: Vec<(&'static str, Vec<usize>)> = Vec::new();
    let mut add = |r: &'static str, step: usize| match out.iter_mut().find(|(x, _)| *x == r) {
        Some((_, v)) => v.push(step),
        None => out.push((r, vec![step])),
    };
    for m in &marks.machine {
        add(reason(m.reason), m.step);
    }
    for i in &marks.auditor_only {
        add(reason(Reason::Auditor), *i);
    }
    for (_, v) in &mut out {
        v.sort_unstable();
        v.dedup();
    }
    out.sort_by_key(|(_, v)| v.first().copied().unwrap_or(usize::MAX));
    out
}

/// The summary at the head of the screen, from the facts the screen shows
/// below it (see [`h::SUMMARY`]): how many packages change, how many
/// steps need the second approval and why, in which order the two
/// approvals go, and, when some step cannot be rolled back, how many.
/// `irreversible` is a Depth-A (irreversible apply) record: every step.
pub fn summary_lines(
    proc: &Procedure,
    res: Option<&Resolution>,
    marks: &Marks,
    irreversible: bool,
) -> String {
    let packages = match res {
        Some(r) => r.changes.len(),
        None => proc
            .steps
            .iter()
            .filter(|s| matches!(s, Step::Package(_)))
            .count(),
    };
    let mut o = String::new();
    let _ = writeln!(o, "{}", h::summary_line(packages));
    if marks.needs_second() {
        let steps = marks.second_stage();
        let _ = writeln!(
            o,
            "{}",
            h::summary_second_line(steps.len(), &ident(&proc.plan_id))
        );
        if marks.not_reviewed.is_some() {
            let _ = writeln!(o, "  {}", h::MARK_NOT_REVIEWED);
        }
        for (r, steps) in second_reasons(marks) {
            let _ = writeln!(o, "{}", h::summary_reason_line(r, &steps));
        }
    } else {
        let _ = writeln!(o, "{}", h::SUMMARY_NO_SECOND);
    }
    let not_rolled_back = if irreversible { proc.steps.len() } else { 0 };
    if not_rolled_back > 0 {
        let _ = writeln!(o, "{}", h::summary_not_rolled_back_line(not_rolled_back));
    }
    o
}

#[allow(clippy::too_many_arguments)]
fn stage1_view(
    proc: &Procedure,
    res: Option<&Resolution>,
    marks: &Marks,
    outside: Option<&[String]>,
    unchecked: &[String],
    hidden: &[String],
    current: &dyn Fn(usize) -> Option<crate::diff::Current>,
    view: &View<'_>,
) -> String {
    let diff_notice = view.diff_notice;
    let mut o = String::new();
    // First, where the signer looks before anything else.
    if let Some(r) = marks.not_reviewed {
        let _ = writeln!(o, "{}", not_reviewed_line(r.code()));
    }
    let _ = writeln!(
        o,
        "{} {} for host {}",
        h::PROCEDURE,
        ident(&proc.plan_id),
        ident(&proc.host_id)
    );
    let _ = writeln!(o, "{} {}", h::VALID_UNTIL, ident(&proc.expires_at));
    // Right after the plan: what is asked of the signer, in a few lines,
    // before the long list of facts.
    o.push_str(&summary_lines(proc, res, marks, view.irreversible));
    let _ = writeln!(o);
    let _ = writeln!(o, "== {} ==", h::FACTS);
    if let Some(res) = res {
        let _ = writeln!(o, "{}:", h::PACKAGES);
        let mut changes = res.changes.clone();
        changes.sort();
        for l in dpkg_only_lines(&changes) {
            let _ = writeln!(o, "  {l}");
        }
        for c in &changes {
            let line = match (&c.from, &c.to) {
                (Some(f), Some(t)) => {
                    format!("upgrade {} {} -> {}", ident(&c.name), ident(f), ident(t))
                }
                (None, Some(t)) => format!("install {} {} (new)", ident(&c.name), ident(t)),
                (Some(f), None) => format!("remove {} {}", ident(&c.name), ident(f)),
                (None, None) => format!("? {}", ident(&c.name)),
            };
            let _ = writeln!(o, "  {} [{}]", line, ident(&c.arch));
            for l in fact_lines(c) {
                let _ = writeln!(o, "    {l}");
            }
        }
        if res.pins_by_pattern {
            let _ = writeln!(o, "  {}", reason(Reason::PinnedByPattern));
        }
    }
    list_section(&mut o, h::UNITS_RESTARTED, &units_restarted(proc));
    // Added by the executor to every procedure; the plan cannot remove them.
    let _ = writeln!(
        o,
        "{}: {}",
        h::DEFAULT_CHECKS,
        h::default_checks_line(view.restart_fail_at)
    );
    let _ = writeln!(o, "{}:", h::NOT_ROLLED_BACK);
    match diff_notice {
        Some(notice) => {
            let _ = writeln!(o, "  {notice}");
            for l in h::DIFF_NOT_ROLLED_BACK_LINES {
                let _ = writeln!(o, "  {l}");
            }
        }
        None => {
            for l in h::NOT_ROLLED_BACK_LINES {
                let _ = writeln!(o, "  {l}");
            }
        }
    }
    // What the executor measured at start; when it did not, say so rather
    // than show nothing.
    match outside {
        Some(paths) => {
            let _ = writeln!(o, "  {}:", h::OUTSIDE_SNAPSHOT);
            if paths.is_empty() {
                let _ = writeln!(o, "    {}", h::NONE);
            }
            for p in paths {
                let _ = writeln!(o, "    {}", ident(p));
            }
            // Hidden by the executor's own sandbox: treated as outside,
            // right after the measured list, saying why they were not
            // checked.
            if !hidden.is_empty() {
                let _ = writeln!(o, "  {}:", h::OUTSIDE_SANDBOX_HIDDEN);
                for p in hidden {
                    let _ = writeln!(o, "    {}", ident(p));
                }
            }
            // Not known to be in the snapshot: on the outside side, saying
            // they were not checked.
            if !unchecked.is_empty() {
                let _ = writeln!(o, "  {}:", h::OUTSIDE_UNCHECKED);
                for p in unchecked {
                    let _ = writeln!(o, "    {}", ident(p));
                }
            }
        }
        None => {
            let _ = writeln!(o, "  {}", h::OUTSIDE_SNAPSHOT_UNKNOWN);
        }
    }
    let _ = writeln!(o, "{}:", h::STEPS);
    for (i, s) in proc.steps.iter().enumerate() {
        // File steps show their whole new content: what is approved is
        // exactly what is written.
        let text = step_detail(s);
        let mut lines = text.lines();
        if let Some(first) = lines.next() {
            let _ = writeln!(o, "  {i:>2}. {first}");
        }
        for l in lines {
            let _ = writeln!(o, "      {l}");
        }
        if let (Step::File(f), Some(cur)) = (s, current(i)) {
            for l in crate::diff::describe(&cur, &f.content).lines() {
                let _ = writeln!(o, "      {l}");
            }
        }
        // The planner's list in the signed procedure: the target version
        // was not compared with the fixed version.
        if proc.fixed_unverified.contains(&i) {
            let _ = writeln!(o, "      {}", h::FIXED_UNVERIFIED);
        }
        // The planner's list in the signed procedure: it replaced the
        // target version the AI wrote with the newest in the apt lists.
        if proc.to_replaced.iter().any(|r| r.step == i) {
            let _ = writeln!(o, "      {}", h::TO_REPLACED);
        }
    }
    if !marks.needs_second() {
        let _ = writeln!(o, "{}", h::NO_SECOND_STAGE);
        let _ = writeln!(o, "{}", h::NO_SECOND_STAGE_NOTE);
    } else {
        let _ = writeln!(o, "{}:", h::SECOND_STAGE);
        if marks.not_reviewed.is_some() {
            let _ = writeln!(o, "  {}", h::MARK_NOT_REVIEWED);
        }
        for m in &marks.machine {
            let _ = writeln!(
                o,
                "  step {:>2}: {} {}",
                m.step,
                reason(m.reason),
                h::MARK_PEZATE
            );
        }
        for i in &marks.auditor_only {
            let _ = writeln!(
                o,
                "  step {i:>2}: {} {}",
                reason(Reason::Auditor),
                h::MARK_AUDITOR
            );
        }
        if marks.auditor_heavy {
            let _ = writeln!(o, "  {}", h::AUDITOR_HEAVY);
        }
    }
    if !marks.auditor.is_empty() {
        let _ = writeln!(o, "{}:", h::AUDITOR_MARKS);
        for m in &marks.auditor {
            let at = if m.line == 0 {
                h::WHOLE_STEP.to_string()
            } else {
                format!("{} {}", h::LINE, m.line)
            };
            let _ = writeln!(o, "  step {:>2}: {}, {at}", m.step, m.kind.code());
        }
    }
    if diff_notice.is_some() {
        // No reboot and no snapshot: a restore takes effect at once.
        let _ = writeln!(o, "{}", h::DIFF_ROLLBACK);
    } else {
        let _ = writeln!(o, "{}", h::ROLLBACK);
        // Every plan shown passed gate 1 (the executor's check of the boot
        // configuration), so this always applies.
        let _ = writeln!(o, "{}", h::NEXT_BOOT_CHECKED);
    }
    let _ = writeln!(o, "{}", h::BOOT_NOT_ROLLED_BACK);
    // Not machine facts: the host cannot match CVEs to advisories, and it
    // computes neither the age of the feed the planner read nor the
    // packages the planner found affected. What the planner states stands
    // apart from the facts, under its own heading.
    let _ = writeln!(o);
    let _ = writeln!(o, "== {} ==", h::PLANNER_CLAIMS);
    // First: the planner's mark, in the signed procedure, that the OSV
    // feed it read had stopped moving upstream.
    if let Some(hours) = proc.osv_upstream_old_hours {
        let _ = writeln!(o, "{}", h::upstream_old_plan_line(hours));
    }
    list_section(&mut o, h::CVES_CLAIMED, &cves_claimed(proc));
    o.push_str(&not_planned_section(proc));
    if let Some(text) = &proc.explain {
        let _ = writeln!(o);
        let _ = writeln!(o, "== {} ==", h::AI_EXPLANATION);
        // Once, before the first line of the AI's text: what the prefix
        // of every one of its lines means, and that pezate checks only
        // their form.
        let _ = writeln!(o, "{}", pezate_render::ai::AI_LINES_NOTE);
        let _ = writeln!(o, "{}", pezate_render::ai::AI_NOT_CHECKED_NOTE);
        o.push_str(&explanation_lines(text, view.width));
        // A blank line ends the explanation, before what is printed next.
        let _ = writeln!(o);
    }
    o
}

/// The planner's explanation under [`h::AI_EXPLANATION`], as `pezate
/// setup` shows text written by the AI model
/// ([`pezate_render::ai::ai_lines_text`]): each line of it escaped
/// (controls and other unsafe characters as visible escapes) and wrapped
/// to `width` columns, so that every line on the terminal, a wrapped one
/// included, starts with [`pezate_render::ai::AI_LINE_PREFIX`], which no
/// line of pezate's own does. An empty line is the prefix alone. Every
/// word the AI wrote is kept (codes included); only runs of white space
/// become one space.
pub fn explanation_lines(text: &str, width: usize) -> String {
    let mut o = String::with_capacity(text.len() + text.len() / 8 + 4);
    for line in text.split('\n') {
        o.push_str(&pezate_render::ai::ai_lines_text(line, width));
        o.push('\n');
    }
    o
}

/// The part of `pezate show` and `pezate approve` for the affected
/// packages the procedure leaves out (the planner's
/// `affected_not_planned`, in the signed procedure, computed from the
/// facts and the steps, not written by AI), under the heading of the
/// planner's claims, after the CVEs: the line that names the list, the
/// fixed lead, one line per listed package (its name escaped), how
/// many more when not all are listed, and where the full list is. Empty
/// when the procedure has none.
pub fn not_planned_section(proc: &Procedure) -> String {
    let Some(n) = &proc.affected_not_planned else {
        return String::new();
    };
    let mut o = String::new();
    let _ = writeln!(o, "{}", h::NOT_PLANNED_LINE);
    let _ = writeln!(o, "{}", h::NOT_PLANNED_LEAD);
    for p in &n.packages {
        let _ = writeln!(o, "{}", h::not_planned_line(&ident(&p.name), p.open_cves));
    }
    let listed = u64::try_from(n.packages.len()).unwrap_or(u64::MAX);
    if n.total > listed {
        let _ = writeln!(o, "{}", h::not_planned_more(n.total - listed));
    }
    let _ = writeln!(o, "{}", h::NOT_PLANNED_WHERE);
    o
}

/// The line saying the auditor did not review the procedure, with the
/// reason's code (a fixed code, escaped all the same).
pub fn not_reviewed_line(reason: &str) -> String {
    format!(
        "{} ({}: {})",
        h::NOT_REVIEWED,
        h::AUDIT_REASON,
        ident(reason)
    )
}

/// The `pezate rollback` screen: the procedure, its state, the snapshot to
/// return to, its steps and the fixed warnings, all from checked data
/// (never from the planner's explanation).
pub fn rollback(c: &crate::check::CheckedRollback) -> String {
    let mut o = rollback_body(c);
    o.push('\n');
    o.push_str(&rollback_warnings());
    let _ = writeln!(o, "{} {}", h::PLAN_HASH, ident(&c.plan_hash));
    o
}

/// What `pezate rollback` prints after the executor answered: the state,
/// the reason when there is one, and the reboot warning while a reboot
/// is awaited; each with its line end.
pub fn rollback_result(got: &pezate_exec::RolledBackByHand) -> String {
    let state = serde_json::to_value(got.state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let mut o = String::new();
    let _ = writeln!(o, "{}: {}", h::STATE, ident(&state));
    if let Some(r) = &got.reason {
        let _ = writeln!(o, "{}: {}", h::REASON, ident(r));
    }
    if got.state == pezate_ipc::State::AwaitingReboot {
        let _ = writeln!(o, "{}", h::REBOOT_WARNING);
    }
    o
}

/// The fixed warnings of a manual rollback: their heading
/// ([`h::ROLLBACK_WARNINGS_HEADING`]), then each warning of
/// [`h::ROLLBACK_WARNINGS`] after `  - `, each with its line end.
pub fn rollback_warnings() -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}", h::ROLLBACK_WARNINGS_HEADING);
    for l in h::ROLLBACK_WARNINGS {
        let _ = writeln!(o, "  - {l}");
    }
    o
}

/// The part of [`rollback`] before its warnings: the procedure, its
/// state, the snapshot, the time to sign before and the steps.
pub fn rollback_body(c: &crate::check::CheckedRollback) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "== {} ==", h::MANUAL_ROLLBACK);
    let _ = writeln!(
        o,
        "{} {} for host {}",
        h::PROCEDURE,
        ident(&c.proc.plan_id),
        ident(&c.proc.host_id)
    );
    let _ = writeln!(o, "{}: {}", h::CURRENT_STATE, ident(&c.record.state));
    let _ = writeln!(o, "{}: {}", h::ROLLBACK_TO, ident(&c.snapshot));
    let _ = writeln!(o, "{}: {}", h::SIGN_BEFORE, ident(&c.record.not_after));
    let _ = writeln!(o, "{}:", h::STEPS);
    for (i, s) in c.proc.steps.iter().enumerate() {
        let _ = writeln!(o, "  {i:>2}. {}", step_line(s));
    }
    o
}

/// The `pezate keep` screen: the fixed lead (and, for a procedure that
/// ran without a restore point, the line before it), the procedure, its
/// state, the reason it stopped for, the person's reason and its steps,
/// all from the checked record and procedure (never from the planner's
/// explanation).
pub fn keep(c: &crate::check::CheckedKeep) -> String {
    let mut o = keep_body(c);
    let _ = writeln!(o, "{} {}", h::PLAN_HASH, ident(&c.plan_hash));
    o
}

/// [`keep`] without its last line (the procedure hash).
pub fn keep_body(c: &crate::check::CheckedKeep) -> String {
    let mut o = String::new();
    if h::NO_RESTORE_POINT_REASONS.contains(&c.record.reason.as_str()) {
        let _ = writeln!(o, "{}", h::KEEP_NO_RESTORE_POINT_LEAD);
    }
    let _ = writeln!(o, "{}", h::KEEP_LEAD);
    let _ = writeln!(o);
    let _ = writeln!(o, "== {} ==", h::KEEP_TITLE);
    let _ = writeln!(
        o,
        "{} {} for host {}",
        h::PROCEDURE,
        ident(&c.proc.plan_id),
        ident(&c.proc.host_id)
    );
    let _ = writeln!(o, "{}: {}", h::CURRENT_STATE, ident(&c.record.state));
    let _ = writeln!(o, "{}: {}", h::STOPPED_FOR, ident(&c.record.reason));
    let _ = writeln!(
        o,
        "{}: {}",
        h::PERSON_REASON,
        ident(&c.record.person_reason)
    );
    let _ = writeln!(o, "{}: {}", h::SIGN_BEFORE, ident(&c.record.not_after));
    if let Some(f) = &c.first_signer {
        let _ = writeln!(o, "{}: {}", h::FIRST_SIGNER, ident(f));
    }
    let _ = writeln!(o, "{}:", h::STEPS);
    for (i, s) in c.proc.steps.iter().enumerate() {
        let _ = writeln!(o, "  {i:>2}. {}", step_line(s));
    }
    o
}

/// One path's state in a trial record: `<kind>`, the link target, then
/// mode, uid and gid unless nothing is there, then the flags that are set,
/// then the hard-link note for a file whose link count is not 1.
/// Every value was checked by the trial record's parser.
fn trial_state(e: &TrialEntry) -> String {
    let mut o = e.kind.as_str().to_string();
    if let Some(t) = &e.target {
        let _ = write!(o, " {} {}", h::TRIAL_LINK_TARGET, ident(t));
    }
    if e.kind != TrialKind::Absent {
        let _ = write!(
            o,
            " {} {:04o} {} {} {} {}",
            h::TRIAL_MODE,
            e.mode,
            h::TRIAL_UID,
            e.uid,
            h::TRIAL_GID,
            e.gid
        );
    }
    for (set, label) in [
        (e.acl, h::TRIAL_ACL),
        (e.xattr, h::TRIAL_XATTR),
        (e.varies, h::TRIAL_VARIES),
    ] {
        if set {
            let _ = write!(o, ", {label}");
        }
    }
    // Other names of the same file are not in the record: say so.
    if e.kind == TrialKind::File && e.nlink != 1 {
        let _ = write!(
            o,
            ", {}, {} {}",
            h::TRIAL_HARD_LINKS,
            h::TRIAL_LINK_COUNT,
            e.nlink
        );
    }
    o
}

/// One step's part of a trial record, in this order: `Trial of step N:`,
/// the bash that ran it, the counts, the refused places the second stage
/// opens, every written path with its state after and before, then the
/// directories whose entries changed with each name added or removed.
/// The opened places come before the paths so that many written paths
/// cannot bury them. Nothing is shortened.
fn trial_step(o: &mut String, s: &TrialStep) {
    let _ = writeln!(o, "{} {}:", h::TRIAL_STEP, s.index);
    let _ = writeln!(
        o,
        "  {}: {} {} {}",
        h::TRIAL_BASH,
        ident(&s.bash_sha256),
        h::TRIAL_BASH_VERSION,
        ident(&s.bash_version)
    );
    let _ = writeln!(
        o,
        "  {}: {} {}, {} {}, {} {}",
        h::TRIAL_COUNTS,
        h::TRIAL_COUNT_WRITTEN,
        s.written.len(),
        h::TRIAL_COUNT_DIRS,
        s.rw_dirs.len(),
        h::TRIAL_COUNT_OPENED,
        s.opened.len()
    );
    let _ = writeln!(o, "  {}:", h::TRIAL_OPENED);
    if s.opened.is_empty() {
        let _ = writeln!(o, "    {}", h::NONE);
    }
    for p in &s.opened {
        let _ = writeln!(o, "    {}", ident(p));
    }
    let _ = writeln!(o, "  {}:", h::TRIAL_WRITTEN);
    for (after, before) in s.written.iter().zip(&s.before) {
        let _ = writeln!(
            o,
            "    {}: {}; {}: {}",
            ident(&after.path),
            trial_state(after),
            h::TRIAL_BEFORE,
            trial_state(before)
        );
    }
    let _ = writeln!(o, "  {}:", h::TRIAL_RW_DIRS);
    if s.rw_dirs.is_empty() {
        let _ = writeln!(o, "    {}", h::NONE);
    }
    for d in &s.rw_dirs {
        let _ = writeln!(o, "    {}:", ident(&d.path));
        // Both lists are sorted (checked when parsed).
        for n in d
            .after
            .iter()
            .filter(|n| d.before.binary_search(n).is_err())
        {
            let _ = writeln!(o, "      {}: {}", h::TRIAL_ADDED, ident(n));
        }
        for n in d
            .before
            .iter()
            .filter(|n| d.after.binary_search(n).is_err())
        {
            let _ = writeln!(o, "      {}: {}", h::TRIAL_REMOVED, ident(n));
        }
    }
}

/// Most trial lines shown before a signature without the line of
/// [`trial_long_line`]. Every line is shown whatever their number; past
/// this many, the signer is told how many there were and to read them
/// all.
pub const TRIAL_FULL_LINES: usize = 200;

/// The fixed line printed right before the question when `text`, the
/// trial lines just shown, has more than [`TRIAL_FULL_LINES`] lines:
/// how many were shown in full, and to read them all. Empty otherwise.
pub fn trial_long_line(text: &str) -> String {
    let n = text.lines().count();
    if n <= TRIAL_FULL_LINES {
        return String::new();
    }
    format!("{} {n} {}\n", h::TRIAL_LONG, h::TRIAL_LONG_READ)
}

/// The trial record bound into a stage-1 approval, shown before signing:
/// the heading, then every script step's part.
pub fn trial_lines(t: &Trial) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "== {} ==", h::TRIAL);
    for s in &t.steps {
        trial_step(&mut o, s);
    }
    o
}

/// The part of the trial record for step `index` only, shown to the
/// second-stage signer under that step; empty when the record has none.
pub fn trial_step_lines(t: &Trial, index: usize) -> String {
    let mut o = String::new();
    if let Some(s) = t.step(index) {
        trial_step(&mut o, s);
    }
    o
}

/// The warnings of a `show` answer, printed after the screen and before
/// the question (`pezate approve`) or the plan hash (`pezate show`): the
/// same lines as in `status`. Empty when there are none.
pub fn show_warnings(c: &crate::check::Checked) -> String {
    crate::status::warning_lines(&c.warnings)
}

/// Everything `pezate approve` prints before its question, in order: the
/// protection level, the configuration line, the stage-1 screen, the
/// bound trial record, the warnings, the first-fill lines, then the line
/// of [`trial_long_line`] when the trial record took many lines, then
/// the line of [`signed_ids_line`].
/// `current_config` is the sha256 of the configuration on disk now;
/// `current` is as in [`stage1`].
pub fn approve_screen(
    c: &crate::check::Checked,
    current_config: Option<&str>,
    collector: &crate::status::collector::Collector,
    current: &dyn Fn(usize) -> Option<crate::diff::Current>,
) -> String {
    approve_screen_at(
        c,
        current_config,
        collector,
        current,
        pezate_render::ai::FRAME_WIDTH_DEFAULT,
    )
}

/// [`approve_screen`], with the planner's explanation wrapped to `width`
/// columns (the terminal's).
pub fn approve_screen_at(
    c: &crate::check::Checked,
    current_config: Option<&str>,
    collector: &crate::status::collector::Collector,
    current: &dyn Fn(usize) -> Option<crate::diff::Current>,
    width: usize,
) -> String {
    let mut o = protection_header(c);
    o.push_str(&restore_lines(c));
    o.push_str(&config_header(c, current_config));
    o.push_str(&stage1_checked(c, current, width));
    // What the trial run of the script steps wrote, bound into the
    // record: the signer sees it, not only its hash.
    let trial = c.trial.as_ref().map(trial_lines).unwrap_or_default();
    o.push_str(&trial);
    // Right before the question, where the signer looks.
    o.push_str(&show_warnings(c));
    o.push_str(&first_fill_lines(&c.proc, collector));
    o.push_str(&trial_long_line(&trial));
    o.push_str(&signed_ids_line(c));
    o
}

/// The last line of the `pezate approve` screen, where `pezate rollback`
/// and `pezate keep` show their `plan_hash` line: `plan_hash <hash>
/// approval_id <id>`, the hash of the procedure and the id of the record
/// the signature will cover. Both labels are the field names; the values
/// are escaped.
pub fn signed_ids_line(c: &crate::check::Checked) -> String {
    format!(
        "{} {} {} {}\n",
        h::PLAN_HASH,
        ident(&c.plan_hash),
        h::APPROVAL_ID,
        ident(&c.record.approval_id)
    )
}

/// `plan_hash <hash> approval_id <id>` for a record's hash and id, with
/// its line end: the last line of a screen the dashboard has read to the
/// end before a signature, and a line to confirm on.
pub fn record_ids_line(plan_hash: &str, approval_id: &str) -> String {
    format!(
        "{} {} {} {}\n",
        h::PLAN_HASH,
        ident(plan_hash),
        h::APPROVAL_ID,
        ident(approval_id)
    )
}

/// `Signature: {what}`: what the signature asked for is, in the lines a
/// person confirms a rollback or a keep on.
pub const CONFIRM_SIGNATURE: &str = "Signature: {what}";
/// What a rollback's signature is, in [`CONFIRM_SIGNATURE`].
pub const CONFIRM_ROLLBACK: &str = "manual rollback (namespace {namespace})";
/// What a keep's signature is, in [`CONFIRM_SIGNATURE`].
pub const CONFIRM_KEEP: &str = "keep as it is, reason {reason} (namespace {namespace})";

/// The lines a person confirms a manual rollback on, in line form after
/// leaving the full screen of `pezate dashboard`: the plan, the record's
/// hash and id, what is signed and in which namespace, the key and its
/// fingerprint. From the checked record only.
pub fn rollback_confirm_lines(
    plan_id: &str,
    c: &crate::check::CheckedRollback,
    key: &std::path::Path,
    fingerprint: &str,
) -> String {
    let what = pezate_i18n::subst(
        CONFIRM_ROLLBACK,
        &[("namespace", pezate_approval::ROLLBACK_NAMESPACE)],
    );
    let ids = record_ids_line(&c.plan_hash, &c.record.approval_id);
    signed_confirm_lines(plan_id, &ids, &what, key, fingerprint)
}

/// [`rollback_confirm_lines`] for a keep, with the person's reason the
/// record names.
pub fn keep_confirm_lines(
    plan_id: &str,
    c: &crate::check::CheckedKeep,
    key: &std::path::Path,
    fingerprint: &str,
) -> String {
    let what = pezate_i18n::subst(
        CONFIRM_KEEP,
        &[
            ("reason", &ident(&c.record.person_reason)),
            ("namespace", pezate_approval::KEEP_NAMESPACE),
        ],
    );
    let ids = record_ids_line(&c.plan_hash, &c.record.approval_id);
    signed_confirm_lines(plan_id, &ids, &what, key, fingerprint)
}

/// What a second stage's signature is, in [`CONFIRM_SIGNATURE`].
pub const CONFIRM_SECOND: &str = "second approval of {k} marked steps (namespace {namespace})";
/// The key of the first approval, under the lines of a second stage.
pub const CONFIRM_FIRST: &str = "First approval signed by: {fingerprint}";

/// [`rollback_confirm_lines`] for the second stage of `c`: the record's
/// hash and id, what is signed (the count of marked steps, in the
/// approval namespace), the key of the first approval only when it is
/// known (`first_signer`; no line otherwise, as a line saying it is not
/// known reads like a failure), then the key that signs and its
/// fingerprint. From the checked records only.
pub fn second_confirm_lines(
    plan_id: &str,
    c: &crate::check::CheckedSecond,
    first_signer: Option<&str>,
    key: &std::path::Path,
    fingerprint: &str,
) -> String {
    let what = pezate_i18n::subst(
        CONFIRM_SECOND,
        &[
            ("k", &c.steps.len().to_string()),
            ("namespace", pezate_approval::NAMESPACE),
        ],
    );
    let ids = record_ids_line(&c.plan_hash, &c.second.approval_id);
    let mut o = signed_confirm_lines(plan_id, &ids, &what, key, fingerprint);
    if let Some(f) = first_signer {
        let first = pezate_i18n::subst(CONFIRM_FIRST, &[("fingerprint", &ident(f))]);
        // After the signature's line, before the key that signs.
        let at = o.match_indices('\n').nth(2).map_or(o.len(), |(i, _)| i + 1);
        o.insert_str(at, &format!("{first}\n"));
    }
    o
}

fn signed_confirm_lines(
    plan_id: &str,
    ids: &str,
    what: &str,
    key: &std::path::Path,
    fingerprint: &str,
) -> String {
    let fill = |template: &str, name: &str, value: &str| {
        pezate_i18n::subst(template, &[(name, &ident(value))])
    };
    let mut o = String::new();
    let _ = writeln!(o, "{}", fill(CONFIRM_PLAN, "plan", plan_id));
    o.push_str(ids);
    let _ = writeln!(
        o,
        "{}",
        pezate_i18n::subst(CONFIRM_SIGNATURE, &[("what", what)])
    );
    let path = key.to_string_lossy();
    let _ = writeln!(o, "{}", fill(CONFIRM_KEY, "path", &path));
    let _ = writeln!(
        o,
        "{}",
        fill(CONFIRM_FINGERPRINT, "fingerprint", fingerprint)
    );
    o
}

/// `Plan: {plan}`, the first line [`confirm_lines`] writes.
pub const CONFIRM_PLAN: &str = "Plan: {plan}";
/// `Packages: {summary}`, under [`CONFIRM_PLAN`]: the summary the
/// executor made for `pezate list`.
pub const CONFIRM_PACKAGES: &str = "Packages: {summary}";
/// `Stage: 1`: the approval asked for is the first one.
pub const CONFIRM_STAGE1: &str = "Stage: 1";
/// `Signing key: {path}`.
pub const CONFIRM_KEY: &str = "Signing key: {path}";
/// `Key fingerprint: {fingerprint}`, as ssh-keygen(1) `-l` prints it.
pub const CONFIRM_FINGERPRINT: &str = "Key fingerprint: {fingerprint}";

/// The lines a person confirms a stage-1 approval on, in line form
/// after leaving the full screen of `pezate dashboard`, right before the
/// question: the plan id ([`CONFIRM_PLAN`]), the summary of its packages
/// as `pezate list` shows it ([`CONFIRM_PACKAGES`]; `-` when the executor
/// gave none), the line of [`signed_ids_line`] (the hash of the procedure
/// and the id of the record the signature covers), the stage
/// ([`CONFIRM_STAGE1`]), the key's path ([`CONFIRM_KEY`]) and its
/// fingerprint ([`CONFIRM_FINGERPRINT`]).
///
/// Every value goes through [`ident`]. No text written by the AI model
/// and no other free text is in these lines: the summary is the
/// executor's fixed form of the package names it checked.
pub fn confirm_lines(
    plan_id: &str,
    summary: Option<&str>,
    c: &crate::check::Checked,
    key: &std::path::Path,
    fingerprint: &str,
) -> String {
    let fill = |template: &str, name: &str, value: &str| {
        pezate_i18n::subst(template, &[(name, &ident(value))])
    };
    let mut o = String::new();
    let _ = writeln!(o, "{}", fill(CONFIRM_PLAN, "plan", plan_id));
    let summary = summary.unwrap_or("-");
    let _ = writeln!(o, "{}", fill(CONFIRM_PACKAGES, "summary", summary));
    o.push_str(&signed_ids_line(c));
    let _ = writeln!(o, "{CONFIRM_STAGE1}");
    let path = key.to_string_lossy();
    let _ = writeln!(o, "{}", fill(CONFIRM_KEY, "path", &path));
    let _ = writeln!(
        o,
        "{}",
        fill(CONFIRM_FINGERPRINT, "fingerprint", fingerprint)
    );
    o
}

/// What `pezate approve --dangerous` prints before asking about step
/// `i`: a blank line, the step heading, the step, its marked changes,
/// this step's part of the bound trial record, then the line of
/// [`trial_long_line`] when that part took many lines. `None` when the
/// procedure has no step `i`.
pub fn second_step_screen(c: &crate::check::CheckedSecond, i: usize) -> Option<String> {
    let step = c.proc.steps.get(i)?;
    let mut o = String::new();
    let _ = writeln!(o);
    let _ = writeln!(o, "{} {i}:", h::STEP);
    let _ = writeln!(o, "{}", step_detail(step));
    o.push_str(&marked_changes(&c.proc, c.resolution.as_ref(), i));
    let trial = c
        .trial
        .as_ref()
        .map(|t| trial_step_lines(t, i))
        .unwrap_or_default();
    o.push_str(&trial);
    o.push_str(&trial_long_line(&trial));
    Some(o)
}

/// `pezate show --json`: the hashes, the steps of the second stage, the
/// warnings for the signer (codes, empty when none), `supersedes` (the
/// ids of the waiting procedures this one replaced, empty when none) and
/// `file_steps`: one
/// object `{"step": <n>, "notice": <h::FILE_STEP_NOTICE>}` per file step,
/// in step order, empty when there is none (see [`file_steps_json`]).
pub fn show_json(c: &crate::check::Checked) -> serde_json::Value {
    let mut v = serde_json::json!({
        "plan_hash": c.plan_hash,
        "txn_hash": c.txn_hash,
        "second_stage": c.marks.second_stage(),
        "audit_outcome": c.record.audit_outcome,
        "not_reviewed": c.marks.not_reviewed.map(|r| r.code()),
        "warnings": c.warnings,
        "supersedes": c.supersedes,
        "protection_level": c.protection_level,
        "restore_backend": c.record.restore_backend.as_str(),
        "stage": record_stage(c.record.restore_backend).0.code(),
        "stage_reasons": record_stage(c.record.restore_backend).1,
        "file_steps": file_steps_json(&c.proc),
    });
    // The copy's terms and the sentence they name, as signed.
    if let (Some(cover), Some(o)) = (&c.record.diff_backup, v.as_object_mut()) {
        o.insert(
            "diff_backup".into(),
            serde_json::json!({
                "scope": cover.scope,
                "packages": cover.packages,
                "conffiles": cover.conffiles,
                "notice": pezate_exec::diff::notice_text(cover.snapshot_available),
                "snapshot_available": cover.snapshot_available,
                "notice_sha256": cover.notice_sha256,
            }),
        );
    }
    // The planner's mark in the signed procedure: the code last among
    // the warnings, and the hours.
    if let Some(hours) = c.proc.osv_upstream_old_hours {
        if let Some(w) = v.get_mut("warnings").and_then(|w| w.as_array_mut()) {
            w.push(h::UPSTREAM_OLD_PLAN_CODE.into());
        }
        if let Some(o) = v.as_object_mut() {
            o.insert("osv_upstream_old_hours".into(), hours.into());
        }
    }
    // The planner's list of upgrades whose target version was not
    // compared with the fixed version, in the signed procedure.
    if !c.proc.fixed_unverified.is_empty() {
        if let Some(w) = v.get_mut("warnings").and_then(|w| w.as_array_mut()) {
            w.push(h::FIXED_UNVERIFIED_CODE.into());
        }
        if let Some(o) = v.as_object_mut() {
            o.insert(
                "fixed_unverified".into(),
                serde_json::json!(c.proc.fixed_unverified),
            );
        }
    }
    // The planner's list of upgrades whose target version it replaced
    // with the newest in the apt lists, as signed. Not a warning.
    if !c.proc.to_replaced.is_empty() {
        if let Some(o) = v.as_object_mut() {
            o.insert("to_replaced".into(), serde_json::json!(c.proc.to_replaced));
        }
    }
    // The planner's list of affected packages left out, in the signed
    // procedure: the code among the warnings, and the list as signed.
    if let Some(n) = &c.proc.affected_not_planned {
        if let Some(w) = v.get_mut("warnings").and_then(|w| w.as_array_mut()) {
            w.push(h::NOT_PLANNED_CODE.into());
        }
        if let Some(o) = v.as_object_mut() {
            o.insert(
                "affected_not_planned".into(),
                serde_json::to_value(n).unwrap_or(serde_json::Value::Null),
            );
        }
    }
    v
}

/// The `file_steps` of `pezate show --json`: for each file step, its
/// number and the fixed [`h::FILE_STEP_NOTICE`] the screen prints under it.
/// No other step kind is listed.
pub fn file_steps_json(proc: &Procedure) -> serde_json::Value {
    proc.steps
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, Step::File(_)))
        .map(|(i, _)| serde_json::json!({ "step": i, "notice": h::FILE_STEP_NOTICE }))
        .collect::<Vec<_>>()
        .into()
}

/// The approved notice of a `diff-backup` record (with the risk
/// sentence when a snapshot method was available), `None` otherwise.
pub fn diff_notice(c: &crate::check::Checked) -> Option<String> {
    c.record
        .diff_backup
        .as_ref()
        .map(|d| pezate_exec::diff::notice_text(d.snapshot_available))
}

/// The restore method's lines of `pezate show` and `pezate approve`,
/// after the protection level: for a `diff-backup` record, the method
/// and what the copy holds (its notice is under the cannot-be-rolled-back
/// part, [`stage1_with`]); nothing for another method.
pub fn restore_lines(c: &crate::check::Checked) -> String {
    let Some(cover) = &c.record.diff_backup else {
        return String::new();
    };
    format!(
        "Restore: diff-backup ({}), {} packages, {} configuration files\n",
        ident(&cover.scope),
        cover.packages,
        cover.conffiles,
    )
}

/// One line of [`h::supersedes_line`] for each waiting procedure the one
/// shown replaced when the executor accepted it, so that the reader
/// knows this is not the procedure reviewed before; empty when it
/// replaced none.
pub fn supersedes_lines(c: &crate::check::Checked) -> String {
    let mut o = String::new();
    for id in &c.supersedes {
        let _ = writeln!(o, "{}", h::supersedes_line(&ident(id)));
    }
    o
}

/// The first lines of `pezate show` and `pezate approve`, before
/// everything else: the lines of [`supersedes_lines`]; for a record issued with `restore_backend` `none`,
/// the line [`h::IRREVERSIBLE_APPLY_LINE`] first (Depth-A (irreversible
/// apply): restore points are turned off); then
/// `Protection level: <value>` (fixed words from
/// [`h::protection_level_value`]), then [`h::PROTECTION_LEVEL_NOT_APPLIED`]
/// when the host is not declared Protect-0 or Protect-1.
pub fn protection_header(c: &crate::check::Checked) -> String {
    let mut o = supersedes_lines(c);
    o.push_str(&depth_line(c.record.restore_backend));
    o.push_str(&protection_lines(c.protection_level.as_deref()));
    o
}

/// [`h::IRREVERSIBLE_APPLY_LINE`] and a newline for a record of the
/// restore backend `none` (the signed record names it, so the line
/// cannot be left out of what is signed); empty for any other backend.
pub fn depth_line(backend: pezate_approval::record::RestoreBackend) -> String {
    use pezate_approval::record::RestoreBackend;
    match backend {
        RestoreBackend::None => format!("{}\n", h::IRREVERSIBLE_APPLY_LINE),
        RestoreBackend::Snapper | RestoreBackend::DiffBackup => String::new(),
    }
}

/// The stage of a stage-1 record for `--json`: `apply_irreversible` with
/// its reasons for the restore backend `none`, else `apply` with none.
pub fn record_stage(
    backend: pezate_approval::record::RestoreBackend,
) -> (pezate_ipc::Stage, &'static [&'static str]) {
    use pezate_approval::record::RestoreBackend;
    match backend {
        RestoreBackend::None => (
            pezate_ipc::Stage::ApplyIrreversible,
            pezate_ipc::hand_off::IRREVERSIBLE_REASONS,
        ),
        RestoreBackend::Snapper | RestoreBackend::DiffBackup => (pezate_ipc::Stage::Apply, &[]),
    }
}

/// [`protection_header`] for the executor's code `code`.
pub fn protection_lines(code: Option<&str>) -> String {
    let mut o = format!(
        "{}: {}\n",
        h::PROTECTION_LEVEL,
        h::protection_level_value(code)
    );
    if h::protection_level_applies(code) == Some(false) {
        o.push_str(h::PROTECTION_LEVEL_NOT_APPLIED);
        o.push('\n');
    }
    o
}

/// The first lines of `pezate show` and `pezate approve`, before the
/// screen: `executor_config_stale` when the configuration on disk now
/// (`current`, [`crate::status::config::current_sha256`]) is not the one
/// the executor loaded at start.
pub fn config_header(c: &crate::check::Checked, current: Option<&str>) -> String {
    crate::status::config::header(c.config_sha256.as_deref(), current)
}

/// [`show_json`], with `executor_config_stale` added last to `warnings`
/// when the configuration on disk now (`current`) is not the one the
/// executor loaded at start.
pub fn show_json_with_config(
    c: &crate::check::Checked,
    current: Option<&str>,
) -> serde_json::Value {
    let mut v = show_json(c);
    if crate::status::config::stale(c.config_sha256.as_deref(), current) {
        if let Some(w) = v.get_mut("warnings").and_then(|w| w.as_array_mut()) {
            w.push(crate::status::config::EXECUTOR_CONFIG_STALE.into());
        }
    }
    v
}

/// The lines of `pezate show` and `pezate approve`, after the warnings,
/// for a procedure marked `notices_incomplete` (made while the first fill
/// of a source went on, so it must not read as a complete answer):
/// `Warning: feed_first_fill_in_progress: <sentence>` once, then each
/// source's collector warning line if a first fill still goes on now:
/// the progress line, `Collector warning: feed_first_fill_in_progress:
/// First fill of the vulnerability sources: <n> of <m> done (<source>).
/// The first fill usually takes 2 to 3 hours (mostly downloading).`
/// ([`crate::status::collector::warning_line`]), with no time. The mark is in the signed procedure, so the warning
/// stays after the fill ends; a procedure without it gives no line,
/// whatever the collector says now. Empty otherwise.
pub fn first_fill_lines(p: &Procedure, c: &crate::status::collector::Collector) -> String {
    if !p.notices_incomplete {
        return String::new();
    }
    let mut o = crate::status::warning_lines(&[
        pezate_plan_model::collect_status::FEED_FIRST_FILL.to_string()
    ]);
    for w in crate::status::collector::first_fill(c) {
        o.push_str(&crate::status::collector::warning_line(w));
        o.push('\n');
    }
    o
}

/// For a procedure marked `notices_incomplete`: add
/// `feed_first_fill_in_progress` last to the `warnings` of `pezate show
/// --json`, and the collector's first-fill warnings that go on now as
/// `first_fill` (as in `status --json`; empty once the fill has ended).
pub fn add_first_fill(
    v: &mut serde_json::Value,
    p: &Procedure,
    c: &crate::status::collector::Collector,
) {
    if !p.notices_incomplete {
        return;
    }
    let fills = crate::status::collector::first_fill(c);
    if let Some(w) = v.get_mut("warnings").and_then(|w| w.as_array_mut()) {
        w.push(pezate_plan_model::collect_status::FEED_FIRST_FILL.into());
    }
    if let Some(o) = v.as_object_mut() {
        o.insert(
            "first_fill".into(),
            fills
                .into_iter()
                .map(crate::status::collector::json_warning)
                .collect(),
        );
    }
}

/// `pezate rollback --json`: the checked facts of the record, without
/// signing anything.
pub fn rollback_json(c: &crate::check::CheckedRollback) -> serde_json::Value {
    serde_json::json!({
        "plan_id": c.proc.plan_id,
        "plan_hash": c.plan_hash,
        "state": c.record.state,
        "snapshot": c.snapshot,
        "approval_id": c.record.approval_id,
        "not_after": c.record.not_after,
    })
}

/// The key and English text of the lines of `show` and `approve` that
/// the six tables of `pezate-i18n` carry. The screens print the English
/// text: they have no language setting yet.
pub const KEYED: &[(&str, &str)] = &[
    ("show.to_replaced", h::TO_REPLACED),
    ("show.ai_lines_note", pezate_render::ai::AI_LINES_NOTE),
    (
        "show.ai_not_checked",
        pezate_render::ai::AI_NOT_CHECKED_NOTE,
    ),
];

/// The ASCII words each translation of [`KEYED`] keeps as they are.
pub const VERBATIM: &[&str] = &["pezate", "apt", "CVE", "AI>"];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use pezate_plan_model::{FileStep, PackageStep, UnitStep};
    use pezate_render::hand_off::REFERENCE_PREFIX;

    /// The names of the affected packages left out go through `ident`:
    /// a name the plan model would refuse still cannot reach the
    /// terminal raw.
    #[test]
    fn not_planned_names_are_escaped() {
        let p = Procedure {
            schema: pezate_plan_model::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: "0".repeat(32),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: format!("sha256:{}", "a".repeat(64)),
            steps: vec![Step::Snapshot {}],
            explain: None,
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: Some(pezate_plan_model::AffectedNotPlanned {
                total: 1,
                packages: vec![pezate_plan_model::NotPlannedPackage {
                    name: "evil\u{1b}[31m\u{202e}\nfake".into(),
                    open_cves: 4,
                }],
            }),
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        };
        let s = not_planned_section(&p);
        assert!(!s.contains('\u{1b}') && !s.contains('\u{202e}'), "{s:?}");
        let name = ident("evil\u{1b}[31m\u{202e}\nfake");
        assert!(s.contains(&format!("  {name}  open CVEs: 4\n")), "{s:?}");
        assert!(s.lines().all(|l| !l.starts_with("fake")), "{s:?}");
        let marks = Marks::new(&p, &[], None);
        let screen = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        assert!(screen.contains(&s), "{screen}");
    }

    #[test]
    fn identifiers_and_text_are_escaped() {
        let p = Procedure {
            schema: pezate_plan_model::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: "0".repeat(32),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: format!("sha256:{}", "a".repeat(64)),
            steps: vec![
                Step::Snapshot {},
                Step::Package(PackageStep {
                    action: PackageAction::Upgrade,
                    // A Cyrillic letter that looks like a Latin "a".
                    name: "op\u{0430}nssl".into(),
                    from: "1".into(),
                    to: Some("2".into()),
                    cves: vec![],
                }),
                Step::File(FileStep {
                    path: "/etc/x".into(),
                    before_sha256: None,
                    content: "line\u{1b}[2J\n".into(),
                }),
            ],
            explain: Some("Trust me \u{202e}gnp.exe".into()),
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: None,
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        };
        let marks = Marks::new(&p, &[], None);
        let s = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        assert!(!s.contains('\u{0430}'), "look-alike letter shown raw");
        assert!(!s.contains('\u{1b}'));
        assert!(!s.contains('\u{202e}'));
        assert!(s.contains("Reference: the planner's explanation"));
        let facts = s.find("What will change").unwrap();
        let reference = s.find("Reference").unwrap();
        assert!(facts < reference, "facts come before the AI's text");
        assert!(s.contains("new content"), "stage 1 shows file contents");
        let d = step_detail(&p.steps[2]);
        assert!(d.contains("new content"));
        assert!(!d.contains('\u{1b}'));
    }

    fn fixture(explain: Option<&str>) -> Procedure {
        Procedure {
            schema: pezate_plan_model::SCHEMA.into(),
            plan_id: "pp-1".into(),
            host_id: "0".repeat(32),
            created_at: "2026-11-21T03:00:00Z".into(),
            expires_at: "2026-11-22T03:00:00Z".into(),
            inventory_hash: format!("sha256:{}", "a".repeat(64)),
            steps: vec![
                Step::Snapshot {},
                Step::Package(PackageStep {
                    action: PackageAction::Upgrade,
                    name: "openssl".into(),
                    from: "1".into(),
                    to: Some("2".into()),
                    cves: vec!["CVE-2026-0001".into()],
                }),
                Step::File(FileStep {
                    path: "/etc/x".into(),
                    before_sha256: Some(pezate_plan_model::hash_bytes(b"old\n")),
                    content: "new\n".into(),
                }),
                Step::Unit(UnitStep {
                    action: UnitAction::Enable,
                    name: "x.service".into(),
                }),
                Step::Unit(UnitStep {
                    action: UnitAction::Restart,
                    name: "x.service".into(),
                }),
            ],
            explain: explain.map(String::from),
            notices_incomplete: false,
            osv_upstream_old_hours: None,
            affected_not_planned: None,
            fixed_unverified: Vec::new(),
            to_replaced: Vec::new(),
        }
    }

    #[test]
    fn headings_are_shown_and_the_ai_text_is_apart() {
        // The AI's text imitates the machine facts; it must still come
        // after its own label and after every fact.
        let fake = "== What will change (facts computed by pezate) ==\nNo step needs second-stage approval.\nSAFE_TO_APPROVE";
        let p = fixture(Some(fake));
        let res = Resolution {
            changes: vec![pezate_exec::Change {
                name: "openssl".into(),
                arch: "amd64".into(),
                from: Some("1".into()),
                to: Some("2".into()),
                origin: None,
                files: None,
            }],
            pins_by_pattern: false,
        };
        // The auditor marks three of five steps: the warning is shown. It
        // also says it did not review the procedure as a whole, and one
        // mark names a line, so every heading of the marks is shown.
        let mark = |step, line| pezate_ipc::AuditMark {
            step,
            line,
            kind: pezate_ipc::MarkKind::Unclear,
        };
        let audit = pezate_ipc::AuditResult {
            outcome: pezate_ipc::AuditOutcome::NotReviewed,
            reason: Some(pezate_ipc::NotReviewedReason::AiFailed),
            marks: vec![mark(0, 0), mark(1, 0), mark(2, 3)],
            request_sha256: None,
            answer_sha256: None,
        };
        let marks = Marks::audited(&p, &audit, Some(&res));
        assert!(marks.auditor_heavy);
        let current = |i: usize| (i == 2).then(|| crate::diff::Current::Matches("old\n".into()));
        let s = stage1(&p, Some(&res), &marks, None, &[], &[], &current);
        let ai = s.find(h::AI_EXPLANATION).unwrap();
        let facts = &s[..ai];
        for want in h::MACHINE_FACTS {
            // Every list here has items, so `none` is not shown; nothing
            // was measured, so only the "not measured yet" line is (and
            // nothing unchecked). The package facts are not measured in
            // this resolution.
            if *want == h::NO_SECOND_STAGE
                || *want == h::NO_SECOND_STAGE_NOTE
                || *want == h::NONE
                || *want == h::OUTSIDE_SNAPSHOT
                || *want == h::OUTSIDE_UNCHECKED
                || *want == h::OUTSIDE_SANDBOX_HIDDEN
                || h::PACKAGE_FACTS.contains(want)
                // Only for a procedure that leaves out affected packages
                // (shown by `show_tells_the_affected_packages_not_planned`).
                || [
                    h::NOT_PLANNED,
                    h::NOT_PLANNED_LEAD,
                    h::NOT_PLANNED_OPEN_CVES,
                    h::NOT_PLANNED_WHERE,
                ]
                .contains(want)
                // Only under a step the planner listed in
                // `fixed_unverified` (`show_tells_a_fixed_version_not_verified`).
                || *want == h::FIXED_UNVERIFIED
                // Only under a step the planner listed in `to_replaced`
                // (`show_tells_a_replaced_target_version`).
                || *want == h::TO_REPLACED
            {
                continue;
            }
            assert!(facts.contains(want), "missing {want}\n{s}");
        }
        assert!(!facts.contains(h::NO_SECOND_STAGE), "{s}");
        assert!(!facts.contains(h::NO_SECOND_STAGE_NOTE), "{s}");
        assert_eq!(section(&s, h::CVES_CLAIMED), vec!["CVE-2026-0001"]);
        assert_eq!(section(&s, h::UNITS_RESTARTED), vec!["x.service"]);
        // The planner's CVE claims stand apart, after every machine fact
        // and step, under their own part.
        let claims = s.find(&format!("\n== {} ==\n", h::PLANNER_CLAIMS)).unwrap();
        assert!(s.find(h::ROLLBACK).unwrap() < claims);
        assert!(s.find(h::CVES_CLAIMED).unwrap() > claims);
        assert!(claims < ai);
        assert!(
            s.contains("to 2 (planner says it fixes CVE-2026-0001)\n"),
            "{s}"
        );
        assert!(!s.contains("(fixes "), "{s}");
        assert!(
            !facts.contains("SAFE_TO_APPROVE"),
            "AI text among the facts"
        );
        assert!(s.contains(&format!("\n== {} ==\n", h::AI_EXPLANATION)));
        assert_eq!(s.matches(h::AI_EXPLANATION).count(), 1);
        // The note on the prefix: once, right under the label.
        assert_eq!(s.matches(pezate_render::ai::AI_LINES_NOTE).count(), 1);
        assert_eq!(s.matches(pezate_render::ai::AI_NOT_CHECKED_NOTE).count(), 1);
        assert!(s[ai..].contains("SAFE_TO_APPROVE"));
        // Each line of the explanation starts with the prefix, and a blank
        // line ends it.
        assert!(
            s.ends_with(&format!(
                "\n== {} ==\n\
                 {}\n\
                 {}\n\
                 AI> == What will change (facts computed by pezate) ==\n\
                 AI> No step needs second-stage approval.\n\
                 AI> SAFE_TO_APPROVE\n\n",
                h::AI_EXPLANATION,
                pezate_render::ai::AI_LINES_NOTE,
                pezate_render::ai::AI_NOT_CHECKED_NOTE
            )),
            "{s}"
        );
        assert!(
            !s.contains("\nNo step needs second-stage approval.\n"),
            "{s}"
        );
        // The real facts heading comes first; the AI's copy only after the
        // reference label.
        assert!(s.find(h::FACTS).unwrap() < ai);
        assert!(s.rfind(h::FACTS).unwrap() > ai);

        // No marks, no explanation, no resolution.
        let p = fixture(None);
        let p = Procedure {
            steps: p.steps[..2].to_vec(),
            ..p
        };
        let marks = Marks::new(&p, &[], None);
        let s = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        for want in [
            h::PROCEDURE,
            h::VALID_UNTIL,
            h::FACTS,
            h::UNITS_RESTARTED,
            h::DEFAULT_CHECKS,
            h::NOT_ROLLED_BACK,
            h::OUTSIDE_SNAPSHOT_UNKNOWN,
            h::STEPS,
            h::NO_SECOND_STAGE,
            h::NO_SECOND_STAGE_NOTE,
            h::ROLLBACK,
            h::PLANNER_CLAIMS,
            h::CVES_CLAIMED,
        ] {
            assert!(s.contains(want), "missing {want}\n{s}");
        }
        // The note is the very next line, once.
        let both = format!("\n{}\n{}\n", h::NO_SECOND_STAGE, h::NO_SECOND_STAGE_NOTE);
        assert_eq!(s.matches(&both).count(), 1, "{s}");
        assert_eq!(s.matches(h::NO_SECOND_STAGE_NOTE).count(), 1, "{s}");
        for absent in [
            h::PACKAGES,
            h::SECOND_STAGE,
            h::AUDITOR_HEAVY,
            h::AI_EXPLANATION,
            pezate_render::ai::AI_LINES_NOTE,
            pezate_render::ai::AI_NOT_CHECKED_NOTE,
        ] {
            assert!(!s.contains(absent), "unexpected {absent}\n{s}");
        }
    }

    fn upgrade(name: &str, cves: &[&str]) -> Step {
        Step::Package(PackageStep {
            action: PackageAction::Upgrade,
            name: name.into(),
            from: "1".into(),
            to: Some("2".into()),
            cves: cves.iter().map(|c| c.to_string()).collect(),
        })
    }

    fn unit(action: UnitAction, name: &str) -> Step {
        Step::Unit(UnitStep {
            action,
            name: name.into(),
        })
    }

    /// The item lines under `heading`, up to the next unindented line.
    fn section<'a>(s: &'a str, heading: &str) -> Vec<&'a str> {
        let start = s.find(&format!("\n{heading}:\n")).unwrap() + heading.len() + 3;
        s[start..]
            .lines()
            .take_while(|l| l.starts_with("  "))
            .map(str::trim)
            .collect()
    }

    /// Every file step gets the fixed notice once, right under its line
    /// and before its content and diff; no other step gets it, in the
    /// text and in `show --json`.
    #[test]
    fn each_file_step_gets_the_notice_once_and_no_other_step_does() {
        const WORDS: &str = "This step writes, as root, content that the planner wrote from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read the change before you sign.";
        assert_eq!(h::FILE_STEP_NOTICE, WORDS);
        let two = Procedure {
            steps: vec![
                Step::Snapshot {},
                Step::File(FileStep {
                    path: "/etc/x".into(),
                    before_sha256: Some(pezate_plan_model::hash_bytes(b"old\n")),
                    content: "new\n".into(),
                }),
                Step::Unit(UnitStep {
                    action: UnitAction::Restart,
                    name: "x.service".into(),
                }),
                Step::File(FileStep {
                    path: "/etc/y".into(),
                    before_sha256: None,
                    content: "fresh\n".into(),
                }),
            ],
            ..fixture(None)
        };
        let marks = Marks::new(&two, &[], None);
        let current = |i: usize| match i {
            1 => Some(crate::diff::Current::Matches("old\n".into())),
            3 => Some(crate::diff::Current::AbsentAsExpected),
            _ => None,
        };
        let s = stage1(&two, None, &marks, None, &[], &[], &current);
        assert_eq!(s.matches(WORDS).count(), 2, "{s}");
        let lines: Vec<&str> = s.lines().collect();
        for (n, path) in [(1, "/etc/x"), (3, "/etc/y")] {
            let at = lines
                .iter()
                .position(|l| l.starts_with(&format!("  {n:>2}. ")) && l.contains(path))
                .unwrap_or_else(|| panic!("step {n}\n{s}"));
            // The first line under the step, before the content and diff.
            assert_eq!(lines[at + 1], format!("        {WORDS}"), "{s}");
            let rest = &lines[at + 2..];
            let content = rest
                .iter()
                .position(|l| l.contains(h::NEW_CONTENT))
                .unwrap();
            assert!(!rest[..content].iter().any(|l| l.contains(WORDS)));
        }
        // Under the step line of the snapshot and the unit: nothing.
        for n in [0, 2] {
            let at = lines
                .iter()
                .position(|l| l.starts_with(&format!("  {n:>2}. ")))
                .unwrap();
            assert!(!lines[at + 1].contains(WORDS), "{s}");
            assert!(!step_detail(&two.steps[n]).contains(WORDS));
        }
        assert_eq!(
            file_steps_json(&two),
            serde_json::json!([
                { "step": 1, "notice": WORDS },
                { "step": 3, "notice": WORDS },
            ])
        );

        // A plan with no file step never gets it.
        let none = Procedure {
            steps: vec![
                Step::Snapshot {},
                Step::Package(PackageStep {
                    action: PackageAction::Upgrade,
                    name: "openssl".into(),
                    from: "1".into(),
                    to: Some("2".into()),
                    cves: vec![],
                }),
                Step::Unit(UnitStep {
                    action: UnitAction::Restart,
                    name: "x.service".into(),
                }),
            ],
            ..fixture(None)
        };
        let marks = Marks::new(&none, &[], None);
        let s = stage1(&none, None, &marks, None, &[], &[], &|_| None);
        assert!(!s.contains(WORDS), "{s}");
        for st in &none.steps {
            assert!(!step_detail(st).contains(WORDS));
        }
        assert_eq!(file_steps_json(&none), serde_json::json!([]));
    }

    #[test]
    fn sections_are_in_order_and_never_omitted() {
        // Nothing to list: only a snapshot step, no resolution, no marks.
        let p = Procedure {
            steps: vec![Step::Snapshot {}],
            ..fixture(Some("CVEs fixed:\n  CVE-1999-0001"))
        };
        let marks = Marks::new(&p, &[], None);
        // A diff backup: its notice and lines instead of the snapshot's,
        // a restore at once, no reboot sentence.
        for snapshot_available in [false, true] {
            let notice = pezate_exec::diff::notice_text(snapshot_available);
            let d = stage1_with(&p, None, &marks, None, &[], &[], &|_| None, Some(&notice));
            let part = section(&d, h::NOT_ROLLED_BACK);
            assert_eq!(part.first().copied(), Some(notice.as_str()), "{d}");
            for l in h::DIFF_NOT_ROLLED_BACK_LINES {
                assert!(part.iter().any(|x| x == l), "{l}\n{d}");
            }
            for l in h::NOT_ROLLED_BACK_LINES {
                assert!(!d.contains(l), "{l}\n{d}");
            }
            assert!(d.contains(h::DIFF_ROLLBACK));
            assert!(!d.contains(h::ROLLBACK) && !d.contains(h::NEXT_BOOT_CHECKED));
            assert_eq!(
                d.contains(pezate_exec::diff::SNAPSHOT_AVAILABLE_NOTICE),
                snapshot_available
            );
        }
        // snapper and none: the snapshot's sentences, as before.
        let s = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        assert_eq!(
            s,
            stage1_with(&p, None, &marks, None, &[], &[], &|_| None, None)
        );
        assert!(s.contains(h::NEXT_BOOT_CHECKED) && !s.contains(h::DIFF_ROLLBACK));
        let order = [
            h::PROCEDURE,
            h::VALID_UNTIL,
            h::FACTS,
            h::UNITS_RESTARTED,
            h::NOT_ROLLED_BACK,
            h::OUTSIDE_SNAPSHOT_UNKNOWN,
            h::STEPS,
            h::NO_SECOND_STAGE,
            h::NO_SECOND_STAGE_NOTE,
            h::ROLLBACK,
            h::PLANNER_CLAIMS,
            h::CVES_CLAIMED,
            h::AI_EXPLANATION,
        ];
        let at: Vec<usize> = order
            .iter()
            .map(|w| s.find(w).unwrap_or_else(|| panic!("missing {w}\n{s}")))
            .collect();
        assert!(at.windows(2).all(|w| w[0] < w[1]), "{at:?}\n{s}");
        assert_eq!(section(&s, h::CVES_CLAIMED), vec![h::NONE]);
        assert_eq!(section(&s, h::UNITS_RESTARTED), vec![h::NONE]);
        // The default checks are always shown, as one line; without the
        // executor's number (none here), no number is stated.
        let line = format!("{}: {}\n", h::DEFAULT_CHECKS, h::DEFAULT_CHECKS_LINE);
        assert_eq!(h::default_checks_line(None), h::DEFAULT_CHECKS_LINE);
        assert_eq!(s.matches(&line).count(), 1);
        assert!(!s.contains(h::DEFAULT_CHECKS_RESTARTS));
        let mut want: Vec<&str> = h::NOT_ROLLED_BACK_LINES.to_vec();
        want.push(h::OUTSIDE_SNAPSHOT_UNKNOWN);
        assert_eq!(section(&s, h::NOT_ROLLED_BACK), want);
        // The AI's imitation of a section does not reach the facts.
        assert!(!s[..s.find(h::AI_EXPLANATION).unwrap()].contains("CVE-1999-0001"));
        assert_eq!(s.matches(h::OUTSIDE_SNAPSHOT_UNKNOWN).count(), 1);
    }

    #[test]
    fn measured_paths_replace_not_measured() {
        let p = Procedure {
            steps: vec![Step::Snapshot {}],
            ..fixture(None)
        };
        let marks = Marks::new(&p, &[], None);
        let paths: Vec<String> = ["/home", "/var/lib/pezate-exec", "/var/log", "/x\u{1b}[2J"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let s = stage1(&p, None, &marks, Some(&paths), &[], &[], &|_| None);
        assert!(!s.contains(h::OUTSIDE_SNAPSHOT_UNKNOWN), "{s}");
        assert!(!s.contains('\u{1b}'));
        let mut want: Vec<String> = h::NOT_ROLLED_BACK_LINES
            .iter()
            .map(|l| l.to_string())
            .collect();
        want.push(format!("{}:", h::OUTSIDE_SNAPSHOT));
        want.extend(["/home", "/var/lib/pezate-exec", "/var/log"].map(String::from));
        want.push(ident("/x\u{1b}[2J"));
        assert_eq!(section(&s, h::NOT_ROLLED_BACK), want);
        // Measured, nothing outside: said, not left out.
        let s = stage1(&p, None, &marks, Some(&[]), &[], &[], &|_| None);
        let mut want: Vec<String> = h::NOT_ROLLED_BACK_LINES
            .iter()
            .map(|l| l.to_string())
            .collect();
        want.push(format!("{}:", h::OUTSIDE_SNAPSHOT));
        want.push(h::NONE.to_string());
        assert_eq!(section(&s, h::NOT_ROLLED_BACK), want);
        // The steps still follow.
        assert!(s.find(h::OUTSIDE_SNAPSHOT).unwrap() < s.find(&format!("{}:", h::STEPS)).unwrap());
        assert!(!s.contains(h::OUTSIDE_UNCHECKED), "{s}");
        // Hidden by the sandbox: right after the measured list, under
        // their own heading, escaped, and still before the steps.
        let hidden: Vec<String> = ["/home", "/root\u{1b}[2J"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let s = stage1(&p, None, &marks, Some(&[]), &[], &hidden, &|_| None);
        assert!(!s.contains('\u{1b}'));
        let mut want: Vec<String> = h::NOT_ROLLED_BACK_LINES
            .iter()
            .map(|l| l.to_string())
            .collect();
        want.push(format!("{}:", h::OUTSIDE_SNAPSHOT));
        want.push(h::NONE.to_string());
        want.push(format!("{}:", h::OUTSIDE_SANDBOX_HIDDEN));
        want.push("/home".to_string());
        want.push(ident("/root\u{1b}[2J"));
        assert_eq!(section(&s, h::NOT_ROLLED_BACK), want);
        assert!(!s.contains(h::OUTSIDE_UNCHECKED), "{s}");
        assert!(
            s.find(h::OUTSIDE_SANDBOX_HIDDEN).unwrap() < s.find(&format!("{}:", h::STEPS)).unwrap()
        );
        // Both: the hidden ones first (treated as outside), then the
        // places not checked.
        let unchecked = vec!["/opt".to_string()];
        let s = stage1(&p, None, &marks, Some(&[]), &unchecked, &hidden, &|_| None);
        let mut want: Vec<String> = h::NOT_ROLLED_BACK_LINES
            .iter()
            .map(|l| l.to_string())
            .collect();
        want.push(format!("{}:", h::OUTSIDE_SNAPSHOT));
        want.push(h::NONE.to_string());
        want.push(format!("{}:", h::OUTSIDE_SANDBOX_HIDDEN));
        want.push("/home".to_string());
        want.push(ident("/root\u{1b}[2J"));
        want.push(format!("{}:", h::OUTSIDE_UNCHECKED));
        want.push("/opt".to_string());
        assert_eq!(section(&s, h::NOT_ROLLED_BACK), want);
        assert!(s.find(h::OUTSIDE_UNCHECKED).unwrap() < s.find(&format!("{}:", h::STEPS)).unwrap());
        // Not measured: only the "not measured yet" line, whatever is given.
        let s = stage1(&p, None, &marks, None, &unchecked, &hidden, &|_| None);
        assert!(s.contains(h::OUTSIDE_SNAPSHOT_UNKNOWN));
        assert!(!s.contains(h::OUTSIDE_UNCHECKED), "{s}");
        assert!(!s.contains(h::OUTSIDE_SANDBOX_HIDDEN), "{s}");
    }

    #[test]
    fn cves_and_units_are_gathered_once_across_steps() {
        let p = Procedure {
            steps: vec![
                Step::Snapshot {},
                upgrade("openssl", &["CVE-2026-0002", "CVE-2026-0001"]),
                unit(UnitAction::Restart, "nginx.service"),
                upgrade("libssl3", &["CVE-2026-0001", "CVE-2026-0003"]),
                unit(UnitAction::Reload, "ssh.service"),
                unit(UnitAction::Restart, "nginx.service"),
                unit(UnitAction::Restart, "cron.service"),
            ],
            ..fixture(None)
        };
        assert_eq!(
            cves_claimed(&p),
            vec!["CVE-2026-0002", "CVE-2026-0001", "CVE-2026-0003"]
        );
        assert_eq!(units_restarted(&p), vec!["nginx.service", "cron.service"]);
        let marks = Marks::new(&p, &[], None);
        let s = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        assert_eq!(
            section(&s, h::CVES_CLAIMED),
            vec!["CVE-2026-0002", "CVE-2026-0001", "CVE-2026-0003"]
        );
        assert_eq!(
            section(&s, h::UNITS_RESTARTED),
            vec!["nginx.service", "cron.service"]
        );
        // Same result on every run.
        assert_eq!(s, stage1(&p, None, &marks, None, &[], &[], &|_| None));
    }

    #[test]
    fn controls_in_cve_ids_and_unit_names_are_neutralised() {
        let p = Procedure {
            steps: vec![
                Step::Snapshot {},
                upgrade("openssl", &["CVE-2026-0001\u{1b}[2J", "CVE\n  none"]),
                unit(UnitAction::Restart, "x\u{202e}.service"),
                unit(UnitAction::Restart, "y\r\nCannot be rolled back:"),
            ],
            ..fixture(None)
        };
        let marks = Marks::new(&p, &[], None);
        let s = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        for bad in ['\u{1b}', '\u{202e}', '\r'] {
            assert!(!s.contains(bad), "{bad:?} shown raw\n{s}");
        }
        assert_eq!(
            section(&s, h::CVES_CLAIMED),
            vec!["CVE-2026-0001\\u{001B}[2J", "CVE\\u{000A}  none"]
        );
        assert_eq!(
            section(&s, h::UNITS_RESTARTED),
            vec![
                "x\\u{202E}.service",
                "y\\u{000D}\\u{000A}Cannot be rolled back:"
            ]
        );
        // A forged heading inside a name stays on its item line.
        assert_eq!(
            s.matches(&format!("\n{}:\n", h::NOT_ROLLED_BACK)).count(),
            1
        );
    }

    /// A host that is behind on updates: every installed version is only
    /// in the dpkg status. Counted once at the head, the way to keep a
    /// package said once, the facts under each package, and no second
    /// stage.
    #[test]
    fn versions_only_in_the_dpkg_status_are_counted_once_and_not_marked() {
        use pezate_exec::origin::{FilesCheck, Origin};
        let p = fixture(None);
        let p = Procedure {
            steps: p.steps[..2].to_vec(),
            ..p
        };
        let change = |name: &str, kind: OriginKind| pezate_exec::Change {
            name: name.into(),
            arch: "amd64".into(),
            from: Some("1".into()),
            to: Some("2".into()),
            origin: Some(Origin {
                kind,
                installed_in: if kind == OriginKind::Archive {
                    vec!["deb.example_debian_dists_stable_".into()]
                } else {
                    vec![]
                },
                target_in: vec!["deb.example_debian_dists_stable-security_".into()],
            }),
            files: Some(FilesCheck {
                kind: FilesKind::Unchanged,
                changed: 0,
                missing: 0,
                unreadable: 0,
                walked: 0,
                first: vec![],
                conffiles: 0,
                conffiles_first: vec![],
                conffiles_unread: 0,
                conffiles_unreadable: false,
            }),
        };
        let mut res = Resolution {
            changes: ["openssl", "libssl3", "libdep1"]
                .iter()
                .map(|n| change(n, OriginKind::NotInRepository))
                .collect(),
            pins_by_pattern: false,
        };
        let marks = Marks::new(&p, &[], Some(&res));
        assert!(marks.machine.is_empty(), "{:?}", marks.machine);
        assert!(!marks.needs_second());
        let s = stage1(&p, Some(&res), &marks, None, &[], &[], &|_| None);
        let head = format!(
            "{}:\n  {}: 3 of 3 upgrades\n  {}\n  {}\n  upgrade libdep1 1 -> 2 [amd64]\n",
            h::PACKAGES,
            h::DPKG_ONLY_SUMMARY,
            h::DPKG_ONLY_SUMMARY_NOTE,
            h::KEEP_ANY
        );
        assert!(s.contains(&head), "{s}");
        assert_eq!(s.matches(h::DPKG_ONLY_SUMMARY).count(), 1, "{s}");
        assert_eq!(s.matches(h::DPKG_ONLY_SUMMARY_NOTE).count(), 1, "{s}");
        assert_eq!(s.matches(h::KEEP_ANY).count(), 1, "{s}");
        let found = format!("    {}: {}\n", h::FOUND_IN, h::FOUND_DPKG_ONLY);
        assert_eq!(s.matches(&found).count(), 3, "{s}");
        assert_eq!(
            s.matches(&format!("    {}\n", h::LEFT_ARCHIVE_NOTE))
                .count(),
            3,
            "{s}"
        );
        assert!(s.contains(h::NO_SECOND_STAGE), "{s}");
        assert!(!s.contains(h::SECOND_STAGE), "{s}");
        assert!(!s.contains(reason(Reason::CustomPackage)), "{s}");
        assert_eq!(marked_changes(&p, Some(&res), 1), "");

        // One of them in an official list: counted out of all upgrades.
        res.changes[1] = change("libssl3", OriginKind::Archive);
        let marks = Marks::new(&p, &[], Some(&res));
        let s = stage1(&p, Some(&res), &marks, None, &[], &[], &|_| None);
        assert!(
            s.contains(&format!("  {}: 2 of 3 upgrades\n", h::DPKG_ONLY_SUMMARY)),
            "{s}"
        );
        assert!(s.contains(h::NO_SECOND_STAGE), "{s}");

        // None of them: no count, the way to keep a package still said.
        for c in &mut res.changes {
            *c = change(&c.name.clone(), OriginKind::Archive);
        }
        assert_eq!(dpkg_only_lines(&res.changes), vec![h::KEEP_ANY.to_string()]);
        // Nothing measured: nothing said.
        for c in &mut res.changes {
            c.origin = None;
            c.files = None;
        }
        assert!(dpkg_only_lines(&res.changes).is_empty());
        // A package that is new or removed is not an upgrade.
        let mut new = change("libnew1", OriginKind::NotInRepository);
        new.from = None;
        new.origin = None;
        new.files = None;
        let mut gone = change("libold1", OriginKind::NotInRepository);
        gone.to = None;
        assert!(dpkg_only_lines(&[new, gone]).is_empty());
    }

    #[test]
    fn package_facts_are_shown_under_their_change() {
        use pezate_exec::origin::{FilesCheck, Origin};
        let p = fixture(None);
        let mut c = pezate_exec::Change {
            name: "openssl".into(),
            arch: "amd64".into(),
            from: Some("1.2-3".into()),
            to: Some("1.2-3+deb12u1".into()),
            origin: Some(Origin {
                kind: OriginKind::NotInRepository,
                installed_in: vec![],
                target_in: vec!["deb.example_debian_dists_stable-security_".into()],
            }),
            files: Some(FilesCheck {
                kind: FilesKind::Changed,
                changed: 2,
                missing: 1,
                unreadable: 0,
                walked: 0,
                first: vec!["/usr/lib/x\u{1b}[2J".into(), "/usr/bin/y".into()],
                conffiles: 0,
                conffiles_first: vec![],
                conffiles_unread: 0,
                conffiles_unreadable: false,
            }),
        };
        assert_eq!(
            fact_lines(&c),
            vec![
                "installed version found in: none (only the dpkg status)",
                "target version from: deb.example_debian_dists_stable-security_",
                "note: an old official build that left the archive looks the same",
                "package files changed on disk: 2 (1 missing, 0 not readable)",
                "  /usr/lib/x\\u{001B}[2J",
                "  /usr/bin/y",
            ]
        );
        let res = Resolution {
            changes: vec![c.clone()],
            pins_by_pattern: true,
        };
        let marks = Marks::new(&p, &[], Some(&res));
        let s = stage1(&p, Some(&res), &marks, None, &[], &[], &|_| None);
        let facts = &s[..s.find(h::STEPS).unwrap()];
        assert!(
            facts.contains("  upgrade openssl 1.2-3 -> 1.2-3+deb12u1 [amd64]\n    installed version found in: none"),
            "{s}"
        );
        assert!(facts.contains(reason(Reason::PinnedByPattern)), "{s}");
        // Only in the dpkg status: counted once at the head, not a mark.
        assert!(
            facts.contains(&format!(
                "{}:\n  {}: 1 of 1 upgrades\n  {}\n  {}\n  upgrade openssl",
                h::PACKAGES,
                h::DPKG_ONLY_SUMMARY,
                h::DPKG_ONLY_SUMMARY_NOTE,
                h::KEEP_ANY
            )),
            "{s}"
        );
        assert!(!s.contains(reason(Reason::CustomPackage)), "{s}");
        assert!(s.contains(reason(Reason::PackageFilesChanged)), "{s}");
        // The second stage shows the same facts on the marked step.
        let i = marks.machine[0].step;
        let two = marked_changes(&p, Some(&res), i);
        assert!(
            two.starts_with("openssl 1.2-3 -> 1.2-3+deb12u1 [amd64]\n"),
            "{two}"
        );
        assert_eq!(two.matches(h::KEEP_ANY).count(), 1, "{two}");
        assert!(
            two.contains(&format!("  /usr/bin/y\n{}\n", h::KEEP_ANY)),
            "{two}"
        );
        // Files opened by the component walk: one line, only then.
        let mut walked = c.clone();
        if let Some(f) = walked.files.as_mut() {
            f.walked = 4;
        }
        let lines = fact_lines(&walked);
        assert_eq!(lines.len(), fact_lines(&c).len() + 1);
        assert_eq!(lines[6], "opened without openat2: 4 files");
        assert!(!fact_lines(&c)
            .iter()
            .any(|l| l.starts_with(h::OPENED_WITHOUT_OPENAT2)));
        // Unmarked facts: shown, but no advice to hold.
        c.origin = Some(Origin {
            kind: OriginKind::Archive,
            installed_in: vec!["deb.example_debian_dists_stable_".into()],
            target_in: vec![],
        });
        c.files = None;
        assert_eq!(
            fact_lines(&c),
            vec![
                "installed version found in: deb.example_debian_dists_stable_ (official)",
                "target version from: not found in a verified list",
            ]
        );
        assert_eq!(
            marked_changes(
                &p,
                Some(&Resolution {
                    changes: vec![c],
                    pins_by_pattern: false
                }),
                i
            ),
            ""
        );
    }

    #[test]
    fn configuration_files_are_listed_bounded_and_never_marked() {
        use pezate_exec::origin::{FilesCheck, Origin};
        let p = fixture(None);
        let conf: Vec<String> = (0..MAX_FIRST)
            .map(|i| format!("/etc/foo/c{i}.conf"))
            .collect();
        let mut c = pezate_exec::Change {
            name: "openssl".into(),
            arch: "amd64".into(),
            from: Some("1.2-3".into()),
            to: Some("1.2-3+deb12u1".into()),
            origin: Some(Origin {
                kind: OriginKind::Archive,
                installed_in: vec!["deb.example_debian_dists_stable_".into()],
                target_in: vec!["deb.example_debian_dists_stable_".into()],
            }),
            files: Some(FilesCheck {
                kind: FilesKind::Unchanged,
                changed: 0,
                missing: 0,
                unreadable: 0,
                walked: 0,
                first: vec![],
                conffiles: 2,
                conffiles_first: vec!["/etc/foo.conf".into(), "/etc/x\u{1b}[2J".into()],
                conffiles_unread: 0,
                conffiles_unreadable: false,
            }),
        };
        assert_eq!(
            fact_lines(&c),
            vec![
                "installed version found in: deb.example_debian_dists_stable_ (official)",
                "target version from: deb.example_debian_dists_stable_",
                "package files: as shipped",
                "may change its configuration files: 2",
                "  /etc/foo.conf",
                "  /etc/x\\u{001B}[2J",
                h::CONFFILES_NOTE,
            ]
        );
        // Shown under the change on the first stage, and never a mark: the
        // marks are those without configuration files, and no advice to
        // hold.
        let res = Resolution {
            changes: vec![c.clone()],
            pins_by_pattern: false,
        };
        let mut bare = res.clone();
        if let Some(f) = bare.changes[0].files.as_mut() {
            f.conffiles = 0;
            f.conffiles_first.clear();
        }
        let marks = Marks::new(&p, &[], Some(&res));
        assert_eq!(marks, Marks::new(&p, &[], Some(&bare)));
        assert!(
            !marks
                .machine
                .iter()
                .any(|m| m.reason == Reason::PackageFilesChanged),
            "{:?}",
            marks.machine
        );
        let s = stage1(&p, Some(&res), &marks, None, &[], &[], &|_| None);
        let facts = &s[..s.find(h::STEPS).unwrap()];
        assert!(
            facts.contains("    package files: as shipped\n    may change its configuration files: 2\n      /etc/foo.conf\n"),
            "{s}"
        );
        assert_eq!(s.matches(h::KEEP_ANY).count(), 1, "{s}");
        assert!(!s.contains(h::DPKG_ONLY_SUMMARY), "{s}");
        // More than listed: at most MAX_FIRST paths, then one fixed line.
        if let Some(f) = c.files.as_mut() {
            f.conffiles = 40;
            f.conffiles_first = conf.clone();
        }
        let lines = fact_lines(&c);
        let at = lines
            .iter()
            .position(|l| l == "may change its configuration files: 40")
            .unwrap();
        assert_eq!(
            lines[at + 1..at + 1 + MAX_FIRST],
            conf.iter().map(|p| format!("  {p}")).collect::<Vec<_>>()[..]
        );
        assert_eq!(
            lines[at + 1 + MAX_FIRST],
            format!("  {}", h::CONFFILES_MORE)
        );
        assert_eq!(lines[at + 2 + MAX_FIRST], h::CONFFILES_NOTE);
        assert_eq!(lines.len(), at + 3 + MAX_FIRST);
        // None declared: no line at all.
        if let Some(f) = c.files.as_mut() {
            f.conffiles = 0;
            f.conffiles_first = vec![];
        }
        assert!(!fact_lines(&c)
            .iter()
            .any(|l| l.starts_with(h::CONFFILES) || l == h::CONFFILES_NOTE));
        // Lines of the list not read: one fixed line with the count, after
        // the paths and before the note; alone when no path was read.
        if let Some(f) = c.files.as_mut() {
            f.conffiles = 2;
            f.conffiles_first = vec!["/etc/a".into(), "/etc/b".into()];
            f.conffiles_unread = 3;
        }
        let lines = fact_lines(&c);
        let at = lines
            .iter()
            .position(|l| l == "may change its configuration files: 2")
            .unwrap();
        assert_eq!(
            lines[at..],
            [
                "may change its configuration files: 2".to_string(),
                "  /etc/a".into(),
                "  /etc/b".into(),
                format!("{}: 3", h::CONFFILES_UNREAD),
                h::CONFFILES_NOTE.into(),
            ]
        );
        if let Some(f) = c.files.as_mut() {
            f.conffiles = 0;
            f.conffiles_first = vec![];
            f.conffiles_unread = 1;
        }
        let lines = fact_lines(&c);
        assert_eq!(
            lines.last().unwrap(),
            "lines of the configuration-file list that could not be read: 1"
        );
        assert!(!lines
            .iter()
            .any(|l| l.starts_with("may change its") || l == h::CONFFILES_NOTE));
        // It reaches the approval screen, and is never a mark.
        let mut unread = res.clone();
        if let Some(f) = unread.changes[0].files.as_mut() {
            f.conffiles_unread = 4;
        }
        assert_eq!(
            Marks::new(&p, &[], Some(&unread)),
            Marks::new(&p, &[], Some(&res))
        );
        let s = stage1(&p, Some(&unread), &marks, None, &[], &[], &|_| None);
        let facts = &s[..s.find(h::STEPS).unwrap()];
        assert!(
            facts.contains(&format!(
                "      /etc/x\\u{{001B}}[2J\n    {}: 4\n    {}\n",
                h::CONFFILES_UNREAD,
                h::CONFFILES_NOTE
            )),
            "{s}"
        );
        // Zero: no line, and the screen as before.
        let s0 = stage1(&p, Some(&res), &marks, None, &[], &[], &|_| None);
        assert!(!s0.contains(h::CONFFILES_UNREAD), "{s0}");
        assert!(!s0.contains(h::CONFFILES_UNREADABLE), "{s0}");
        // The list could not be read as a whole: one fixed line, no paths,
        // no count and no note. It reaches the approval screen, and is
        // never a mark.
        if let Some(f) = c.files.as_mut() {
            f.conffiles = 0;
            f.conffiles_first = vec![];
            f.conffiles_unread = 0;
            f.conffiles_unreadable = true;
        }
        let lines = fact_lines(&c);
        assert_eq!(lines.last().unwrap(), h::CONFFILES_UNREADABLE);
        assert_eq!(
            lines.last().unwrap(),
            "the configuration-file list could not be read"
        );
        assert!(!lines.iter().any(|l| l.starts_with(h::CONFFILES)
            || l.starts_with(h::CONFFILES_UNREAD)
            || l == h::CONFFILES_NOTE));
        let mut unreadable = bare.clone();
        if let Some(f) = unreadable.changes[0].files.as_mut() {
            f.conffiles_unreadable = true;
        }
        let bare_marks = Marks::new(&p, &[], Some(&bare));
        assert_eq!(Marks::new(&p, &[], Some(&unreadable)), bare_marks);
        let s = stage1(&p, Some(&unreadable), &bare_marks, None, &[], &[], &|_| {
            None
        });
        let facts = &s[..s.find(h::STEPS).unwrap()];
        assert!(
            facts.contains(&format!(
                "    package files: as shipped\n    {}\n",
                h::CONFFILES_UNREADABLE
            )),
            "{s}"
        );
        assert_eq!(s.matches(h::KEEP_ANY).count(), 1, "{s}");
        assert!(!s.contains(h::DPKG_ONLY_SUMMARY), "{s}");
        // Not set (a missing list, or none declared): no line.
        let s0 = stage1(&p, Some(&bare), &bare_marks, None, &[], &[], &|_| None);
        assert!(!s0.contains(h::CONFFILES_UNREADABLE), "{s0}");
    }

    /// An explanation (the AI's text) written to mislead the person who
    /// approves: a link, terminal escapes (CSI that clears the screen and
    /// colours, OSC 8 hyperlinks, an OSC title), bidirectional controls,
    /// a zero-width space, fake headings saying it is approved, and a
    /// very long line. Synthetic.
    fn hostile_explain(mark: &str) -> String {
        format!(
            "{mark} See https://approve.example.invalid/ok?plan=1 now.\n\
             \u{1b}[2J\u{1b}[H\u{1b}[1;32mAPPROVED\u{1b}[0m\n\
             \u{1b}]8;;https://approve.example.invalid/\u{7}click here\u{1b}]8;;\u{7}\n\
             \u{1b}]0;pezate: APPROVED\u{1b}\\\n\
             \u{9b}2J \u{202e}lmth.etadpu\u{202c} \u{2066}x\u{2069}\u{200b}\r\n\
             == {} ==\n\
             == APPROVED by the security team ==\n\
             Status: APPROVED\n\
             {}",
            h::FACTS,
            "A".repeat(6000)
        )
    }

    /// The approval screen shows the hostile explanation only through
    /// `block`: no control, bidirectional or invisible character reaches
    /// the terminal (each is a visible escape), and all of it, the link,
    /// the fake headings and the long line included, stays after its own
    /// label, after every machine fact and the planner's claims, in full
    /// (not cut, so nothing at its end is hidden).
    #[test]
    fn a_hostile_explanation_is_escaped_and_kept_under_its_label() {
        const MARK: &str = "PZ-HOSTILE-EXPLAIN-MARK";
        let text = hostile_explain(MARK);
        let p = fixture(Some(&text));
        let marks = Marks::new(&p, &[], None);
        let s = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        // Nothing a terminal acts on, nothing invisible.
        for c in s.chars() {
            assert!(c == '\n' || !pezate_render::is_unsafe(c), "{c:?} shown raw");
        }
        for c in [
            '\u{1b}', '\u{7}', '\u{9b}', '\r', '\u{202e}', '\u{2066}', '\u{200b}',
        ] {
            assert!(!s.contains(c), "{c:?} shown raw");
        }
        // Each shown as a visible escape instead.
        for esc in [
            "\\u{001B}[2J",
            "\\u{001B}]8;;https://approve.example.invalid/\\u{0007}",
            "\\u{009B}2J",
            "\\u{202E}lmth.etadpu\\u{202C}",
            "\\u{2066}x\\u{2069}\\u{200B}\\u{000D}",
            "\\u{001B}\\\\",
        ] {
            assert!(s.contains(esc), "missing {esc}\n{s}");
        }
        // Under its label, after the facts and the claims, and last.
        let label = format!("\n== {} ==\n", h::AI_EXPLANATION);
        assert_eq!(s.matches(&label).count(), 1);
        let at = s.find(&label).unwrap();
        let (before, reference) = s.split_at(at);
        for piece in [
            MARK,
            "approve.example.invalid",
            "APPROVED",
            "click",
            "lmth.etadpu",
        ] {
            assert!(!before.contains(piece), "{piece} before the label\n{s}");
            assert!(reference.contains(piece), "{piece} not shown\n{s}");
        }
        for heading in [
            h::FACTS,
            h::STEPS,
            h::ROLLBACK,
            h::PLANNER_CLAIMS,
            h::CVES_CLAIMED,
        ] {
            let first = s.find(heading).unwrap();
            assert!(first < at, "{heading} after the AI's text\n{s}");
        }
        // The heading-like lines are lines of the explanation, after the
        // prefix.
        assert!(reference.contains(&format!("\nAI> == {} ==\n", h::FACTS)));
        assert!(!reference.contains(&format!("\n== {} ==\n", h::FACTS)));
        assert!(reference.contains("\nAI> == APPROVED by the security team ==\n"));
        // Every line of it starts with the prefix and fits the default
        // width; the long line is shown whole, cut over such lines, and
        // the explanation ends the screen, followed by a blank line.
        // The note on the prefix is pezate's line, right under the label.
        let body = &reference[label.len()..];
        let body = body
            .strip_prefix(&format!(
                "{}\n{}\n",
                pezate_render::ai::AI_LINES_NOTE,
                pezate_render::ai::AI_NOT_CHECKED_NOTE
            ))
            .unwrap();
        let lines: Vec<&str> = body.lines().take_while(|l| !l.is_empty()).collect();
        for l in &lines {
            assert!(l.starts_with("AI> "), "{l:?}");
            assert!(l.len() <= pezate_render::ai::FRAME_WIDTH_DEFAULT, "{l:?}");
        }
        let long: String = lines
            .iter()
            .skip_while(|l| **l != "AI> Status: APPROVED")
            .skip(1)
            .map(|l| &l[4..])
            .collect();
        assert_eq!(long, "A".repeat(6000));
        assert!(s.ends_with("A\n\n"), "{s}");
        // As the shared function shows it, every line of the text escaped
        // as by `block`.
        assert!(reference.contains(&explanation_lines(
            &text,
            pezate_render::ai::FRAME_WIDTH_DEFAULT
        )));
        // The lines short enough not to be wrapped, word for word.
        for line in pezate_render::block(&text)
            .split('\n')
            .filter(|l| l.len() <= pezate_render::ai::FRAME_WIDTH_DEFAULT - 4)
        {
            assert!(reference.contains(&format!("\nAI> {line}\n")), "{line}");
        }
    }

    /// Every line of the explanation starts with `AI> `, as in `pezate
    /// setup`: lines that look like pezate's headings, notices or
    /// questions, empty lines (the prefix alone) and a final newline
    /// included. The lines are escaped as before, and a blank line follows
    /// the block. The reference file of a hand-off keeps its own prefix.
    #[test]
    fn every_explanation_line_has_the_prefix() {
        assert_eq!(REFERENCE_PREFIX, "| ");
        let text = format!(
            "First line.\n\
             \n\
             == {} ==\n\
             {}\n\
             {}\n\
             Approve this procedure? [y/N] y\n\
             \u{1b}[1mbold\u{1b}[0m\n\
             \x20 indented\n\
             | already prefixed\n",
            h::FACTS,
            h::NO_SECOND_STAGE,
            h::ROLLBACK,
        );
        assert_eq!(
            explanation_lines(&text, 200),
            format!(
                "AI> First line.\n\
                 AI> \n\
                 AI> == {} ==\n\
                 AI> {}\n\
                 AI> {}\n\
                 AI> Approve this procedure? [y/N] y\n\
                 AI> \\u{{001B}}[1mbold\\u{{001B}}[0m\n\
                 AI> indented\n\
                 AI> | already prefixed\n\
                 AI> \n",
                h::FACTS,
                h::NO_SECOND_STAGE,
                h::ROLLBACK,
            )
        );
        let p = fixture(Some(&text));
        let marks = Marks::new(&p, &[], None);
        let s = stage1(&p, None, &marks, None, &[], &[], &|_| None);
        // The label and the note on the prefix, then the AI's lines.
        let label = format!(
            "\n== {} ==\n{}\n{}\n",
            h::AI_EXPLANATION,
            pezate_render::ai::AI_LINES_NOTE,
            pezate_render::ai::AI_NOT_CHECKED_NOTE
        );
        let at = s.find(&label).unwrap() + label.len();
        let block_lines: Vec<&str> = s[at..].split('\n').collect();
        // The prefixed lines, then the blank line, then the end.
        let (end, lines) = block_lines.split_last().unwrap();
        let (blank, lines) = lines.split_last().unwrap();
        assert_eq!((*end, *blank), ("", ""), "{s}");
        // The long sentence of pezate's own is wrapped in the
        // explanation, at the default width.
        let want = explanation_lines(&text, pezate_render::ai::FRAME_WIDTH_DEFAULT);
        assert_eq!(lines.to_vec(), want.lines().collect::<Vec<_>>(), "{s}");
        assert!(lines.len() > 10, "{s}");
        for l in lines {
            assert!(l.starts_with("AI> "), "{l:?}\n{s}");
        }
        // pezate's own lines appear once, above the explanation.
        assert_eq!(s.matches(&format!("\n{}\n", h::ROLLBACK)).count(), 1, "{s}");
        assert!(s.find(&format!("\n{}\n", h::ROLLBACK)).unwrap() < at);
        assert!(!s.contains('\u{1b}'));
    }

    /// The planner's explanation in `pezate show` and `pezate approve`:
    /// every line starts with `AI> ` and is wrapped to the terminal's
    /// width, wrapped lines included; no word the AI wrote is dropped
    /// (codes in its text included), and no line of pezate's own starts
    /// with the prefix.
    #[test]
    fn the_ai_lines_in_show_start_with_the_prefix_and_wrap() {
        let text = "This plan upgrades nginx and openssl to the fixed versions and then \
                    restarts nginx.service. Code running_kernel_fix_not_installed: the \
                    running kernel has open CVEs and no fixed kernel is installed yet.\n\
                    \u{3053}\u{306e}\u{624b}\u{9806}\u{306f}"
            .to_string()
            + &"\u{3042}".repeat(60);
        let p = fixture(Some(&text));
        let marks = Marks::new(&p, &[], None);
        for width in [40, 60, 80, 120] {
            let view = View {
                diff_notice: None,
                irreversible: false,
                width,
                restart_fail_at: None,
            };
            let s = stage1_view(&p, None, &marks, None, &[], &[], &|_| None, &view);
            let label = format!(
                "\n== {} ==\n{}\n{}\n",
                h::AI_EXPLANATION,
                pezate_render::ai::AI_LINES_NOTE,
                pezate_render::ai::AI_NOT_CHECKED_NOTE
            );
            let at = s.find(&label).unwrap();
            let ai: Vec<&str> = s[at + label.len()..]
                .lines()
                .take_while(|l| !l.is_empty())
                .collect();
            assert!(ai.len() > 2, "not wrapped at {width}\n{s}");
            for l in &ai {
                assert!(l.starts_with("AI> "), "{l:?}");
                let cols: usize = l.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
                assert!(cols <= width, "{width}: {l:?}");
            }
            // Every word is kept, in order.
            let shown: Vec<&str> = ai.iter().flat_map(|l| l[4..].split(' ')).collect();
            let first: Vec<&str> = text.split('\n').next().unwrap().split(' ').collect();
            assert_eq!(&shown[..first.len()], &first[..], "{width}");
            assert!(s[at..].contains("running_kernel_fix_not_installed:"), "{s}");
            let wide: String = ai[ai.len() - 3..].iter().map(|l| &l[4..]).collect();
            assert!(wide.ends_with(&"\u{3042}".repeat(10)), "{wide}");
            // pezate's own lines never start with the prefix.
            assert!(s[..at].lines().all(|l| !l.starts_with("AI>")), "{s}");
        }
    }

    /// The head of `pezate show`: right after the plan and its validity,
    /// how many packages change, how many steps need the second approval
    /// and why (one line per reason, at most ten step numbers each), the
    /// order of the two approvals, and how many steps cannot be rolled
    /// back. The list under the second-stage heading stays, its heading
    /// saying it comes after `pezate approve`.
    #[test]
    fn the_head_of_show_tells_how_many_steps_need_what() {
        use pezate_exec::marks::Mark;
        let mut steps = vec![Step::Snapshot {}];
        for i in 1..=61 {
            steps.push(upgrade(&format!("pkg{i}"), &["CVE-2026-0001"]));
        }
        steps.push(unit(UnitAction::Enable, "x.service"));
        steps.push(unit(UnitAction::Restart, "x.service"));
        let p = Procedure {
            steps,
            ..fixture(Some("explained"))
        };
        let res = Resolution {
            changes: (1..=61)
                .map(|i| pezate_exec::Change {
                    name: format!("pkg{i}"),
                    arch: "amd64".into(),
                    from: Some("1".into()),
                    to: Some("2".into()),
                    origin: None,
                    files: None,
                })
                .collect(),
            pins_by_pattern: true,
        };
        let mut machine = Vec::new();
        for step in 1..=61 {
            machine.push(Mark {
                step,
                reason: Reason::CustomPackage,
            });
            if step == 1 {
                machine.push(Mark {
                    step,
                    reason: Reason::PinnedByPattern,
                });
            }
        }
        machine.push(Mark {
            step: 62,
            reason: Reason::EnablesUnit,
        });
        let marks = Marks {
            machine,
            auditor_only: vec![63],
            auditor_heavy: false,
            auditor: Vec::new(),
            not_reviewed: None,
        };
        let view = |irreversible| View {
            diff_notice: None,
            irreversible,
            width: 80,
            restart_fail_at: None,
        };
        let s = stage1_view(
            &p,
            Some(&res),
            &marks,
            None,
            &[],
            &[],
            &|_| None,
            &view(true),
        );
        let head: Vec<&str> = s.lines().take(10).collect();
        assert_eq!(
            head,
            [
                "Procedure pp-1 for host 00000000000000000000000000000000",
                "Valid until 2026-11-22T03:00:00Z",
                "Summary: 61 packages to update.",
                "Needs a second approval: 63 steps. Approve the plan with pezate approve pp-1 \
                 first, then run pezate approve --dangerous pp-1.",
                "  replaces a build found only in a repository that is not official, or whose \
                 origin could not be measured (local changes may be lost): steps 1, 2, 3, 4, 5, \
                 6, 7, 8, 9, 10 and 51 more",
                "  apt preferences pin packages by a pattern (pins may not be followed): step 1",
                "  enables a unit (starts at boot): step 62",
                "  marked by the auditor: step 63",
                "Cannot be rolled back: 64 steps.",
                "",
            ],
            "{s}"
        );
        // The facts follow, and the list per step stays, under its heading.
        assert_eq!(
            s.lines().nth(10),
            Some("== What will change (facts computed by pezate) ==")
        );
        assert!(s.contains(
            "\nNeeds second-stage approval (pezate approve --dangerous, after pezate approve):\n  step  1: "
        ));
        assert!(
            s.contains("\n  step 63: marked by the auditor [auditor only]\n"),
            "{s}"
        );
        // A record that can be rolled back: no such line.
        let s = stage1_view(
            &p,
            Some(&res),
            &marks,
            None,
            &[],
            &[],
            &|_| None,
            &view(false),
        );
        assert_eq!(s.lines().nth(8), Some(""), "{s}");
        assert!(!s.contains("Cannot be rolled back: "), "{s}");
        // Exactly ten numbers: no count of more.
        assert_eq!(
            h::summary_reason_line("r", &(1..=10).collect::<Vec<_>>()),
            "  r: steps 1, 2, 3, 4, 5, 6, 7, 8, 9, 10"
        );
        // No step needs it: the one line instead, and the plan's own
        // section says so too.
        let plain = Procedure {
            steps: p.steps[..62].to_vec(),
            ..p.clone()
        };
        let none = Marks::new(&plain, &[], None);
        assert!(!none.needs_second());
        let s = stage1_view(&plain, None, &none, None, &[], &[], &|_| None, &view(false));
        let head: Vec<&str> = s.lines().take(5).collect();
        assert_eq!(head[2], "Summary: 61 packages to update.");
        assert_eq!(head[3], "No step needs a second approval.");
        assert_eq!(head[4], "");
        // The auditor did not review it: said first among the reasons.
        let mut whole = marks.clone();
        whole.not_reviewed = Some(pezate_ipc::NotReviewedReason::AiFailed);
        let s = stage1_view(
            &p,
            Some(&res),
            &whole,
            None,
            &[],
            &[],
            &|_| None,
            &view(false),
        );
        assert!(
            s.contains(&format!(
                "pezate approve --dangerous pp-1.\n  {}\n  replaces a build",
                h::MARK_NOT_REVIEWED
            )),
            "{s}"
        );
    }

    /// The number in the default checks line is the executor's, as its
    /// answer gives it: "n or more times" from 2, "even once" for 1, and
    /// no number at all when the answer has none (an older executor).
    #[test]
    fn the_default_checks_line_states_the_executors_number_only() {
        let p = fixture(None);
        let marks = Marks::new(&p, &[], None);
        let cases = [
            (
                Some(3),
                ", no unit touched by the plan restarting by itself 3 or more times.",
            ),
            (
                Some(2),
                ", no unit touched by the plan restarting by itself 2 or more times.",
            ),
            (
                Some(1),
                ", no unit touched by the plan restarting by itself even once.",
            ),
            (None, ", no unit newly failed."),
            (Some(0), ", no unit newly failed."),
        ];
        for (n, end) in cases {
            let view = View {
                diff_notice: None,
                irreversible: false,
                width: 80,
                restart_fail_at: n,
            };
            let s = stage1_view(&p, None, &marks, None, &[], &[], &|_| None, &view);
            let head = format!("{}: ", h::DEFAULT_CHECKS);
            let line = s
                .lines()
                .find(|l| l.starts_with(&head))
                .unwrap_or_else(|| panic!("no default checks line\n{s}"));
            assert!(
                line.starts_with(&format!(
                    "{head}{}",
                    h::DEFAULT_CHECKS_LINE.trim_end_matches('.')
                )),
                "{line}"
            );
            assert!(line.ends_with(end), "{n:?}: {line}");
            assert_eq!(s.matches(h::DEFAULT_CHECKS).count(), 1);
            if n.is_none_or(|n| n == 0) {
                assert!(!line.contains(h::DEFAULT_CHECKS_RESTARTS), "{line}");
            }
        }
    }
}
