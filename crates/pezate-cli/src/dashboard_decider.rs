// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The deciding part of the approval screen of `pezate dashboard`
//! ([`pezate_cli::dashboard::approve`]): the functions of `pezate
//! approve` and `pezate reject`, called as those commands call them. No
//! second way to choose a key, to check a record, to sign or to send is
//! made here.
//!
//! The screen approves with the default approval key only (there is no
//! `--key` on it), so the key always has the fingerprint it was found in
//! `signers.d` by; a key without one is refused with the line to type
//! instead.

use std::path::PathBuf;
use std::time::Duration;

use pezate_cli::dashboard::approve::{self, Decider, Listed, Reopen, OPEN_FOR};
use pezate_cli::dashboard::menu::Commands;
use pezate_cli::dashboard::second::{self, Seconder};
use pezate_cli::dashboard::signed::{self, Kind, Parts, Sent, Signer};
use pezate_cli::{screen, status};
use pezate_ipc::{AdminRequest, ExecStatus, State};
use pezate_review::CheckValue;

use super::{check, Args, Prepared};

/// The refusal when the key has no fingerprint to show (only a `--key`
/// can lack one, and the screen never has one).
const NO_FINGERPRINT: &str =
    "the key's fingerprint cannot be shown here; approve with: pezate approve {plan}";

/// The first line of a first approval the plan needs a second one for,
/// on the screen.
const APPROVED_STAGE1: &str = "Approved (stage 1).";

/// The deciding part on the executor's admin socket.
pub(super) struct Tui {
    /// The arguments of `pezate approve` without a plan id: no `--key`.
    base: Args,
    socket: PathBuf,
}

impl Tui {
    /// The deciding part for the executor's admin socket `socket`.
    pub(super) fn new(socket: PathBuf) -> Tui {
        Tui::with_args(
            Args {
                command: "approve".into(),
                socket: Some(socket.clone()),
                ..Args::default()
            },
            socket,
        )
    }

    /// With the arguments `base` (tests give their key places, program
    /// and terminal); its plan id is set for each plan.
    pub(super) fn with_args(base: Args, socket: PathBuf) -> Tui {
        Tui { base, socket }
    }

    /// The arguments of `pezate approve <plan_id>`.
    fn args_for(&mut self, plan_id: &str) -> &Args {
        self.base.plan_id = Some(plan_id.to_string());
        &self.base
    }

    /// One `status`: the plan `plan_id` as it is listed, or why it has to
    /// be opened again.
    fn listed(&self, plan_id: &str) -> Result<pezate_ipc::PlanStatus, Reopen> {
        let s: ExecStatus =
            super::call(&self.socket, &AdminRequest::Status {}).map_err(Reopen::Failed)?;
        let p = status::find(&s, plan_id).map_err(|_| Reopen::Changed)?;
        if status::shown_state(p, status::now()) != State::Pending {
            return Err(Reopen::Changed);
        }
        Ok(p.clone())
    }
}

impl Decider for Tui {
    type Prepared = Prepared;

    fn prepare(&mut self, plan_id: &str, width: usize) -> Result<Prepared, String> {
        self.args_for(plan_id);
        let a = &self.base;
        let p = match super::approve_prepare(a, &self.socket, width) {
            Ok(p) => p,
            Err(e) => {
                // As `pezate approve` says it: how the run ended first,
                // then the refusal and its advice.
                let mut out = String::new();
                if e.after_not_pending {
                    if let Some(t) = super::failed_rolled_back_note(&self.socket, plan_id) {
                        out.push_str(&t);
                        out.push('\n');
                    }
                }
                out.push_str(&super::refusal_advice(a, &self.socket, e.line));
                return Err(out);
            }
        };
        if p.key_fingerprint.is_none() {
            return Err(pezate_i18n::subst(
                NO_FINGERPRINT,
                &[("plan", &pezate_render::ident(plan_id))],
            ));
        }
        Ok(p)
    }

    fn screen<'p>(&self, p: &'p Prepared) -> &'p str {
        &p.screen
    }

    fn screen_at(&mut self, p: &Prepared, width: usize) -> String {
        screen::approve_screen_at(
            &p.c,
            super::current_config().as_deref(),
            &status::collector::load(),
            &|i| super::current_file(&p.c.proc, i),
            width,
        )
    }

    fn check_value(&self, p: &Prepared) -> Result<CheckValue, String> {
        super::check_value_of(&p.c)
    }

    fn still_pending(&mut self, p: &Prepared) -> Result<Option<String>, Reopen> {
        if self.too_old(p) {
            return Err(Reopen::TooOld);
        }
        let listed = self.listed(&p.plan_id)?;
        if listed.plan_hash != p.c.plan_hash {
            return Err(Reopen::Changed);
        }
        // Checked under the same hash: this answer's summary is the one
        // of the plan shown.
        Ok(listed.summary)
    }

    fn still_listed(&mut self, plan_id: &str, plan_hash: &str) -> Result<(), Reopen> {
        // A rejection of a plan that waits for its first or its second
        // approval (the Menu offers `Reject` for both).
        let s: ExecStatus =
            super::call(&self.socket, &AdminRequest::Status {}).map_err(Reopen::Failed)?;
        let p = status::find(&s, plan_id).map_err(|_| Reopen::Changed)?;
        let waits = matches!(
            status::shown_state(p, status::now()),
            State::Pending | State::AwaitingSecond
        );
        if !waits || p.plan_hash != plan_hash {
            return Err(Reopen::Changed);
        }
        Ok(())
    }

    fn listed_plans(&mut self) -> Result<Vec<Listed>, String> {
        let s: ExecStatus = super::call(&self.socket, &AdminRequest::Status {})?;
        let now = status::now();
        Ok(s.plans
            .iter()
            .map(|p| Listed {
                plan_id: p.plan_id.clone(),
                plan_hash: p.plan_hash.clone(),
                pending: status::shown_state(p, now) == State::Pending,
            })
            .collect())
    }

    fn too_old(&self, p: &Prepared) -> bool {
        let wall = std::time::SystemTime::now()
            .duration_since(p.opened_wall)
            .unwrap_or(Duration::ZERO);
        p.opened.elapsed() >= OPEN_FOR || wall >= OPEN_FOR
    }

    fn confirm_lines(&self, p: &Prepared, summary: Option<&str>) -> Result<String, String> {
        let Some(fingerprint) = &p.key_fingerprint else {
            return Err(pezate_i18n::subst(
                NO_FINGERPRINT,
                &[("plan", &pezate_render::ident(&p.plan_id))],
            ));
        };
        Ok(screen::confirm_lines(
            &p.plan_id,
            summary,
            &p.c,
            &p.key,
            fingerprint,
        ))
    }

    fn can_ask(&mut self) -> Result<(), String> {
        if !super::question_terminal() {
            return Err(super::E_APPROVE_TERMINAL.into());
        }
        super::signing_terminal(&self.base)
    }

    fn sign_send(&mut self, p: Prepared, drawn: &CheckValue) -> Result<String, String> {
        self.args_for(&p.plan_id);
        let (a, socket) = (&self.base, &self.socket);
        let sent = super::approve_sign_send(a, socket, p, drawn)
            .map_err(|e| super::refusal_advice(a, socket, e))?;
        if sent.state == State::AwaitingSecond {
            // The second approval is in the Menu, not a line to type; the
            // result does not go on to it.
            return Ok(format!("{APPROVED_STAGE1}\n{}\n", approve::NEEDS_SECOND));
        }
        Ok(super::approve_report_text(&self.socket, &sent))
    }

    fn reject(&mut self, plan_id: &str, reason: String) -> Result<(), String> {
        super::reject_send(&self.socket, plan_id.to_string(), reason)
    }
}

/// The Menu's commands: those of `pezate pause`, `resume`, `check`,
/// `integrity`, `audit` and `audit --planner`, through the functions
/// those commands use.
impl Commands for Tui {
    fn pause(&mut self) -> Result<String, String> {
        super::pause_send(&self.socket).map(str::to_string)
    }

    fn resume(&mut self) -> Result<String, String> {
        super::resume_send(&self.socket).map(str::to_string)
    }

    fn check(&mut self, lang: pezate_i18n::Lang) -> Result<String, String> {
        let got = super::check_send(&self.socket)?;
        pezate_cli::check_now::human_in(lang, &got).map_err(super::stop)
    }

    fn integrity(&mut self) -> Result<String, String> {
        super::integrity_text()
    }

    fn audit(&mut self) -> (String, u8) {
        let r = super::audit_report(&self.socket, None);
        (pezate_cli::audit::human(&r), r.exit_code())
    }

    fn planner_record(&mut self, plan_id: &str) -> Option<(String, u8)> {
        // The planner's log is its user's, mode 0600: only root reads
        // it, and nothing is tried otherwise (no sudo).
        let root = rustix::process::geteuid().is_root() || rustix::process::getuid().is_root();
        if !root {
            return None;
        }
        let out = match pezate_cli::audit::planner::Selector::parse(plan_id) {
            Some(sel) => super::planner_records(&sel),
            None => pezate_cli::audit::planner::Outcome::UnknownPlan,
        };
        Some((pezate_cli::audit::planner::human(&out), out.exit_code()))
    }
}

/// The refusal when the key has no fingerprint to show, for a rollback
/// or a keep (only a `--key` can lack one, and the screen never has one).
const NO_FINGERPRINT_SIGNED: &str =
    "the key's fingerprint cannot be shown here; use: pezate {command} {plan}";

/// The record of one rollback or keep made ready on the screen.
#[derive(Debug)]
enum Record {
    Rollback(check::CheckedRollback),
    Keep(check::CheckedKeep),
}

/// What [`Signer::rollback_prepare`] and [`Signer::keep_prepare`] made
/// ready: the key, the checked record of one answer and what the screen
/// shows of it. Used for one signature at most; nothing of it is written
/// to a file.
#[derive(Debug)]
pub(super) struct Act {
    plan_id: String,
    key: PathBuf,
    record: Record,
    parts: Parts,
    opened: std::time::Instant,
    opened_wall: std::time::SystemTime,
}

impl Tui {
    /// The key and its fingerprint, as `pezate rollback` and `pezate
    /// keep` choose and check it (the default key: no `--key` here).
    fn signed_key(&mut self, plan_id: &str, command: &str) -> Result<(PathBuf, String), String> {
        self.args_for(plan_id);
        let (key, fingerprint) = super::approval_key_with_fingerprint(&self.base)?;
        let fingerprint = fingerprint.ok_or_else(|| {
            pezate_i18n::subst(
                NO_FINGERPRINT_SIGNED,
                &[
                    ("command", command),
                    ("plan", &pezate_render::ident(plan_id)),
                ],
            )
        })?;
        Ok((key, fingerprint))
    }
}

/// The check value of a rollback's or a keep's record.
fn record_check(plan_hash: &str, approval_id: &str) -> Result<CheckValue, String> {
    CheckValue::approval(plan_hash, approval_id)
        .map_err(|r| super::stop(pezate_cli::Stop { code: r.code() }))
}

/// `pezate rollback` and `pezate keep` for the dashboard's Menu: the key
/// of [`super::approval_key_with_fingerprint`], the answers of
/// [`super::rollback_fetch`] and [`super::keep_fetch`], the signatures
/// and requests of [`super::rollback_sign`] and
/// [`super::keep_sign_send`].
impl Signer for Tui {
    type Act = Act;

    fn rollback_prepare(&mut self, plan_id: &str) -> Result<Act, String> {
        let (key, fingerprint) = self.signed_key(plan_id, "rollback")?;
        let c = super::rollback_fetch(&self.socket, plan_id)
            .map_err(|e| super::refusal_advice(&self.base, &self.socket, e))?;
        let (opened, opened_wall) = (std::time::Instant::now(), std::time::SystemTime::now());
        let parts = Parts {
            kind: Kind::Rollback,
            head: screen::rollback_warnings(),
            body: screen::rollback_body(&c),
            check: record_check(&c.plan_hash, &c.record.approval_id)?,
            confirm: screen::rollback_confirm_lines(plan_id, &c, &key, &fingerprint),
            first_signer: None,
            fingerprint,
            not_after: c.record.not_after.clone(),
        };
        Ok(Act {
            plan_id: plan_id.to_string(),
            key,
            record: Record::Rollback(c),
            parts,
            opened,
            opened_wall,
        })
    }

    fn keep_prepare(&mut self, plan_id: &str, reason: &'static str) -> Result<Act, String> {
        let (key, fingerprint) = self.signed_key(plan_id, "keep")?;
        let c = super::keep_fetch(&self.socket, plan_id, reason)
            .map_err(|e| super::refusal_advice(&self.base, &self.socket, e))?;
        let (opened, opened_wall) = (std::time::Instant::now(), std::time::SystemTime::now());
        let parts = Parts {
            kind: Kind::Keep,
            head: String::new(),
            body: screen::keep_body(&c),
            check: record_check(&c.plan_hash, &c.record.approval_id)?,
            confirm: screen::keep_confirm_lines(plan_id, &c, &key, &fingerprint),
            first_signer: c.first_signer.clone(),
            fingerprint,
            not_after: c.record.not_after.clone(),
        };
        Ok(Act {
            plan_id: plan_id.to_string(),
            key,
            record: Record::Keep(c),
            parts,
            opened,
            opened_wall,
        })
    }

    fn parts<'a>(&self, a: &'a Act) -> &'a Parts {
        &a.parts
    }

    fn still(&mut self, a: &Act) -> Result<signed::Now, Reopen> {
        let s: ExecStatus =
            super::call(&self.socket, &AdminRequest::Status {}).map_err(Reopen::Failed)?;
        let p = status::find(&s, &a.plan_id).map_err(|_| Reopen::Changed)?;
        let (plan_hash, allowed) = match &a.record {
            Record::Rollback(c) => (&c.plan_hash, signed::can_roll_back(p.state)),
            Record::Keep(c) => (&c.plan_hash, signed::keepable(p, &s.warnings)),
        };
        if !allowed || p.plan_hash != *plan_hash {
            return Err(Reopen::Changed);
        }
        Ok(signed::Now {
            state: p.state,
            reason: p.reason.clone(),
        })
    }

    fn act_too_old(&self, a: &Act) -> bool {
        let wall = std::time::SystemTime::now()
            .duration_since(a.opened_wall)
            .unwrap_or(Duration::ZERO);
        a.opened.elapsed() >= OPEN_FOR || wall >= OPEN_FOR
    }

    fn act_can_ask(&mut self, kind: Kind) -> Result<(), String> {
        let terminal = match kind {
            Kind::Keep => super::E_KEEP_TERMINAL,
            Kind::Rollback => super::E_ROLLBACK_TERMINAL,
        };
        if !super::question_terminal() {
            return Err(terminal.into());
        }
        super::signing_terminal(&self.base)
    }

    fn act_sign_send(&mut self, a: Act, drawn: &CheckValue) -> Result<Sent, String> {
        if a.parts.check != *drawn {
            return Err(super::stop(pezate_cli::Stop {
                code: super::REVIEW_DIFFERS,
            }));
        }
        self.args_for(&a.plan_id);
        let Act {
            plan_id,
            key,
            record,
            ..
        } = a;
        match record {
            Record::Rollback(c) => {
                let req = super::rollback_sign(&self.base, &key, &plan_id, &c)?;
                // Written here in full before the wait is shown; the
                // executor goes on whether or not the answer is read, so
                // the screen may be closed meanwhile.
                let rx = super::call_then_await(&self.socket, &req, super::with_rollback_advice)?;
                Ok(Sent::Rollback(rx))
            }
            Record::Keep(c) => {
                let (a, socket) = (&self.base, &self.socket);
                super::keep_sign_send(a, socket, &key, &plan_id, &c)
                    .map(Sent::Keep)
                    .map_err(|e| super::refusal_advice(a, socket, e))
            }
        }
    }
}

/// What [`Seconder::second_prepare`] made ready: the key, the checked
/// records of one `show_second` answer and what the screen shows of
/// them. Used for one signature at most; nothing of it is written to a
/// file.
#[derive(Debug)]
pub(super) struct Second {
    plan_id: String,
    key: PathBuf,
    c: check::CheckedSecond,
    parts: second::Parts,
    opened: std::time::Instant,
    opened_wall: std::time::SystemTime,
}

/// `pezate approve --dangerous` for the dashboard's Menu: the key of
/// [`super::approval_key_with_fingerprint`], the answer of
/// [`super::second_fetch`], the screens of each step of
/// [`screen::second_step_screen`], the signature and request of
/// [`super::second_sign`] and the result of [`super::second_report_text`].
///
/// The executor's answers do not say which key made the first approval,
/// so [`second::Parts::first_signer`] is `None` here: the executor
/// itself refuses the same key when the second approval needs another
/// person (`second_signer_must_differ`). [`second::Parts::other_required`]
/// is `approval.second_signer` of the configuration read now
/// ([`second_signer_other`]).
impl Seconder for Tui {
    type Second = Second;

    fn second_prepare(&mut self, plan_id: &str) -> Result<Second, String> {
        let (key, fingerprint) = self.signed_key(plan_id, "approve --dangerous")?;
        let c = super::second_fetch(&self.socket, plan_id)
            .map_err(|e| super::refusal_advice(&self.base, &self.socket, e))?;
        let (opened, opened_wall) = (std::time::Instant::now(), std::time::SystemTime::now());
        let mut steps = Vec::with_capacity(c.steps.len());
        for &i in &c.steps {
            // As the command: a marked step the procedure does not have
            // is never approved.
            let text = screen::second_step_screen(&c, i).ok_or_else(|| {
                super::stop(pezate_cli::Stop {
                    code: "marked_step_missing",
                })
            })?;
            steps.push((i, text));
        }
        let first_signer = None;
        let parts = second::Parts {
            not_reviewed: c.not_reviewed.as_deref().map(screen::not_reviewed_line),
            steps,
            check: record_check(&c.plan_hash, &c.second.approval_id)?,
            confirm: screen::second_confirm_lines(plan_id, &c, first_signer, &key, &fingerprint),
            first_signer: first_signer.map(str::to_string),
            other_required: second_signer_other(
                status::config::read_current(std::path::Path::new(status::config::CONFIG_PATH))
                    .as_deref(),
            ),
            fingerprint,
            not_after: c.first.not_after.clone(),
        };
        Ok(Second {
            plan_id: plan_id.to_string(),
            key,
            c,
            parts,
            opened,
            opened_wall,
        })
    }

    fn second_parts<'a>(&self, a: &'a Second) -> &'a second::Parts {
        &a.parts
    }

    fn second_still(&mut self, a: &Second) -> Result<(), Reopen> {
        let s: ExecStatus =
            super::call(&self.socket, &AdminRequest::Status {}).map_err(Reopen::Failed)?;
        let p = status::find(&s, &a.plan_id).map_err(|_| Reopen::Changed)?;
        if status::shown_state(p, status::now()) != State::AwaitingSecond
            || p.plan_hash != a.c.plan_hash
        {
            return Err(Reopen::Changed);
        }
        Ok(())
    }

    fn second_too_old(&self, a: &Second) -> bool {
        let wall = std::time::SystemTime::now()
            .duration_since(a.opened_wall)
            .unwrap_or(Duration::ZERO);
        a.opened.elapsed() >= OPEN_FOR || wall >= OPEN_FOR
    }

    fn second_can_ask(&mut self) -> Result<(), String> {
        if !super::question_terminal() {
            return Err(super::E_SECOND_TERMINAL.into());
        }
        super::signing_terminal(&self.base)
    }

    fn second_sign_send(&mut self, a: Second, drawn: &CheckValue) -> Result<String, String> {
        if a.parts.check != *drawn {
            return Err(super::stop(pezate_cli::Stop {
                code: super::REVIEW_DIFFERS,
            }));
        }
        self.args_for(&a.plan_id);
        let Second {
            plan_id, key, c, ..
        } = a;
        let (args, socket) = (&self.base, &self.socket);
        let req = super::second_sign(args, &key, &plan_id, &c)?;
        let _: State =
            super::call(socket, &req).map_err(|e| super::refusal_advice(args, socket, e))?;
        Ok(super::second_report_text(socket, &c.proc.plan_id))
    }
}

/// Whether the configuration `config` (the bytes of
/// `/etc/pezate/pezate.toml`, readable by every user) says
/// `approval.second_signer = "other"`, read by the deb or the rpm rules
/// as [`pezate_cli::default_key::configured_signers`] reads it. `false`
/// for `same`, and when it is missing or does not parse: then the
/// screen does not refuse the same key, and the executor decides.
pub(super) fn second_signer_other(config: Option<&[u8]>) -> bool {
    config
        .and_then(|b| {
            pezate_config::parse_for(b, pezate_pkgver::Format::Deb)
                .or_else(|_| pezate_config::parse_for(b, pezate_pkgver::Format::Rpm))
                .ok()
        })
        .is_some_and(|c| c.approval.second_signer == pezate_config::SecondSigner::Other)
}

/// `pezate hand-off` for the dashboard's Menu: the checks and the export
/// of the command itself ([`super::hand_off_export`], the one writer),
/// for the uid of this process. Root is never asked to write.
impl pezate_cli::dashboard::write_out::Writer for Tui {
    fn as_root(&self) -> bool {
        rustix::process::geteuid().is_root() || rustix::process::getuid().is_root()
    }

    fn before(&mut self, dest: &str, plan_id: &str) -> Result<(), pezate_cli::hand_off::Failed> {
        use pezate_cli::hand_off as ho;
        let uid = ho::process_uid().map_err(ho::Failed::Refused)?;
        ho::check_before_fetch(dest, plan_id, uid).map_err(ho::Failed::Refused)
    }

    fn write(&mut self, dest: &str, plan_id: &str) -> Result<String, pezate_cli::hand_off::Failed> {
        let (folder, files) = super::hand_off_export(&self.socket, dest, plan_id)?;
        Ok(pezate_cli::hand_off::screen(&folder, &files))
    }

    fn hand_off_state(
        &mut self,
        plan_id: &str,
    ) -> Result<Option<pezate_ipc::hand_off::HandOffState>, String> {
        // One `status`, as `still_listed` reads it for a plan; the
        // rejection is then the one of `pezate reject` (Decider::reject).
        let s: ExecStatus = super::call(&self.socket, &AdminRequest::Status {})?;
        Ok(status::find_hand_off(&s, plan_id).map(|x| x.state))
    }
}
