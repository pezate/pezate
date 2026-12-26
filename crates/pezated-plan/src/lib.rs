// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The planner (`pezated-plan`).
//!
//! The planner is unprivileged. It turns machine facts into a request for a
//! model, checks the one procedure the model returns, and submits it to the
//! executor over `plan.sock`. Nothing it produces runs without the
//! executor's own checks and a human's signature.
//!
//! The flow, one function per stage:
//!
//! 1. [`gather`]: typed facts only. The installed versions come from the
//!    package database, the advisory records from a fixed JSON format
//!    ([`AdvisoryFile`]) or from the collector's feed directory
//!    ([`feeds`], `pezate-feed/1`), the allow lists from the root-owned
//!    configuration. Advisory descriptions are free text that anyone who
//!    can publish an advisory controls, so they are read but never passed
//!    on: they do not reach the request at all. The discovery scanner's
//!    summary adds counts and checked package names ([`scan_summary`]),
//!    as data for the explanation only. The configuration files of the
//!    affected packages add their paths, owners, modes and who can write
//!    them, never their content ([`config_files`]).
//! 2. [`build_request`]: the prompt. The instructions and the format
//!    contract are fixed text in this crate ([`system_prompt`],
//!    [`USER_PREFIX`], [`USER_SUFFIX`]), published and audited with the
//!    code; the description of script steps is made from the parser's own
//!    tables. The facts go after them as one JSON document of checked
//!    machine fields. `[ai] language` only selects one of the fixed
//!    sentences of [`language_line`] for the explanation
//!    ([`build_request_in`]).
//! 3. [`Model::complete`]: the model call, to the OpenAI-compatible Chat
//!    Completions endpoint of `[ai]` ([`ai_backend`], with the call limits
//!    of [`ai_budget`]) or, with `--recordings`, from recorded answers
//!    ([`Recorded`]). One run, from the arguments to the exit status, is
//!    [`run::run_with`].
//! 4. [`accept`]: the model text must be exactly one procedure JSON. It is
//!    re-encoded to the canonical form, parsed and validated with
//!    `pezate-plan-model`, and checked against the facts and allow lists.
//!    Script steps (Level-B) are read by the rule-based parser
//!    (`pezate-l3-parse`, see [`script`]), their effects are checked
//!    against the same allow lists, and they are bound by hash. Script
//!    steps are offered only once the executor can run them
//!    ([`SCRIPTS_EXECUTABLE`]). Any failure
//!    refuses the whole answer; nothing is repaired. Only when scripts were
//!    turned away ([`PlanError::is_retryable`]) is the model asked again,
//!    at most [`MAX_SCRIPT_RETRIES`] times, with a fixed block of codes and
//!    positions ([`follow_up`]) and never its own text.
//! 5. [`submit`]: the canonical bytes go to `plan.sock` as a
//!    `pezate-ipc` `submit` request, with the bundles of the script steps
//!    beside them ([`submit_with_scripts`]). A procedure with script steps
//!    is not submitted yet (`level_b_not_yet_executable`): the
//!    executor cannot run them until the runner exists.
//!
//! With `--write-request` the binary stops after stage 2 and writes the
//! request to a file instead (its keys are in [`request_file`]), so a
//! recording can be made for a request built on another machine. The
//! audit event kinds are in [`event_kind`].
//!
//! After each model call, success or failure, the binary records how the
//! AI step went in a small status file the notifier reads
//! ([`status_file`]), so that a person hears when it keeps failing
//! (`ai_unavailable`).
//!
//! Every refusal has a stable code. Token counts travel with both the
//! result ([`PlanMeta`]) and the refusal ([`PlanError`]), so each plan's
//! input and output tokens can be reported.

use std::fmt;

pub mod ai_backend;
pub mod ai_budget;
pub mod apt_lists;
// The model API key, read from the unit's credential; shared with the
// other programs that call the model.
pub use pezate_ai_client::ai_key;
pub mod candidate;
pub mod chat;
mod check;
pub mod config_files;
mod deliver;
pub mod event_kind;
mod facts;
pub mod feeds;
// The HTTPS client shared with the notifier and the fetcher: one file,
// compiled into each crate that uses it, whose only bypass (the test
// addresses and CA) is `#[cfg(test)]`. Only the Chat Completions backend
// ([`ai_backend`]) uses it here.
#[path = "../../pezate-notify/src/https.rs"]
pub mod https;
mod json;
pub mod kernel;
pub mod last_request;
mod model;
pub mod not_planned;
mod output;
mod prompt;
pub mod request_file;
pub mod run;
pub mod scan_summary;
pub mod script;
pub mod status_file;
pub mod widen;

pub use apt_lists::AptNewest;
pub use config_files::{
    gather_config_files, ConfigFileFact, ConfigFiles, ConfigScan, PackageConfigFiles,
    MAX_CONFFILES_LIST, MAX_CONFIG_FILES, MAX_CONFIG_FILES_PER_PACKAGE, MAX_CONFIG_PATH,
};
pub use deliver::{
    has_script_steps, send_line, submit, submit_chained, submit_from, submit_line,
    submit_with_scripts, RefusalDetail, SubmitError, EXECUTOR_BUSY_LINE,
    LEVEL_B_NOT_YET_EXECUTABLE, OLDER_PLAN_KEPT, TOO_MANY_PENDING, TOO_MANY_PENDING_LINE,
};
pub use facts::{
    fixed_sources, gather, Advisory, AdvisoryFact, AdvisoryFile, AllowFacts, Facts, FixedIsSource,
    Header, ADVISORY_SCHEMA, FIXED_EPOCH_MISSING, FIXED_SOURCES_PER_EVENT, MAX_ADVISORIES,
    MAX_ADVISORY_FILE, MAX_DESCRIPTION, MAX_FACT_ADVISORIES, MAX_FACT_CVES,
};
pub use kernel::{gather_with_kernel, KernelMetaFact, RunningKernelFact};
pub use model::{request_key, Model, ModelError, Recorded, Request, Response, MAX_RECORDING};
pub use output::{accept, extract, PlanMeta, Planned, MAX_RESPONSE_TEXT};
pub use prompt::{
    build_request, build_request_in, language_line, system_prompt, system_prompt_for,
    MAX_FACTS_BYTES, MAX_OUTPUT_TOKENS, USER_PREFIX, USER_SUFFIX,
};
pub use script::{follow_up, ScriptBundle, ScriptFault, MAX_SCRIPT_RETRIES};

/// Whether the executor can run script steps (Level-B).
///
/// While this is false, the planner never offers script steps to the
/// model: the system prompt is the one without them
/// (`system_prompt(false)`, byte for byte), and an answer with a script
/// step is refused with `level_b_disabled`, whatever `[level_b] enabled`
/// says ([`Facts::offers_scripts`]). A plan with a script step could not
/// be applied today: the executor refuses `Step::LevelB`.
///
/// It turns on when the executor accepts script steps and the trial-run
/// check (the paths the trial run wrote are signed in the approval and
/// compared with the real run) is in place. The owner's
/// decision that Level-B is on by default (`[level_b] enabled = true`) takes effect
/// then; until then the setting is read but has no effect.
pub const SCRIPTS_EXECUTABLE: bool = false;

/// Tokens used by one model call, as the backend reported them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Tokens {
    /// Input (prompt) tokens.
    pub input_tokens: u64,
    /// Output (completion) tokens.
    pub output_tokens: u64,
}

/// Why no procedure was made. `code` is stable and goes to the audit log.
/// The error never carries model output or input text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanError {
    /// Stable, machine-readable reason.
    pub code: &'static str,
    /// Index of the step the error is about, if any.
    pub step: Option<usize>,
    /// Index of the advisory record the error is about, if any.
    pub record: Option<usize>,
    /// Tokens spent before the refusal, when a model was called.
    pub tokens: Option<Tokens>,
    /// The script steps that were turned away, when the code is one the
    /// model can fix by rewriting them (`script_refused`,
    /// `too_many_level_b_steps`, `script_bundle_too_large`). Fixed text and
    /// numbers only.
    pub faults: Vec<ScriptFault>,
}

impl PlanError {
    pub(crate) fn new(code: &'static str) -> Self {
        PlanError {
            code,
            step: None,
            record: None,
            tokens: None,
            faults: Vec::new(),
        }
    }

    pub(crate) fn with_faults(code: &'static str, faults: Vec<ScriptFault>) -> Self {
        PlanError {
            step: faults.first().map(|f| f.step),
            faults,
            ..PlanError::new(code)
        }
    }

    /// Whether the model may be asked again: some script steps were turned
    /// away, and [`PlanError::faults`] says which and why.
    pub fn is_retryable(&self) -> bool {
        !self.faults.is_empty()
    }

    pub(crate) fn at_step(code: &'static str, step: usize) -> Self {
        PlanError {
            step: Some(step),
            ..PlanError::new(code)
        }
    }

    pub(crate) fn at_record(code: &'static str, record: usize) -> Self {
        PlanError {
            record: Some(record),
            ..PlanError::new(code)
        }
    }

    pub(crate) fn with_tokens(mut self, tokens: Tokens) -> Self {
        self.tokens = Some(tokens);
        self
    }
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)?;
        if let Some(s) = self.step {
            write!(f, " (step {s})")?;
        }
        if let Some(r) = self.record {
            write!(f, " (record {r})")?;
        }
        Ok(())
    }
}

impl std::error::Error for PlanError {}

#[cfg(test)]
mod config_files_tests;
#[cfg(test)]
mod kernel_tests;
#[cfg(test)]
mod test_tls;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_script;
