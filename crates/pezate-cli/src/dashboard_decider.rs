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

use pezate_cli::dashboard::approve::{Decider, Listed, Reopen, OPEN_FOR};
use pezate_cli::dashboard::menu::Commands;
use pezate_cli::{screen, status};
use pezate_ipc::{AdminRequest, ExecStatus, State};
use pezate_review::CheckValue;

use super::{Args, Prepared};

/// The refusal when the key has no fingerprint to show (only a `--key`
/// can lack one, and the screen never has one).
const NO_FINGERPRINT: &str =
    "the key's fingerprint cannot be shown here; approve with: pezate approve {plan}";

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
        let listed = self.listed(plan_id)?;
        if listed.plan_hash != plan_hash {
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
