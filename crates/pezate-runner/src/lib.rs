// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-runner`: the one-shot root helper that checks an approved
//! script step (Level-B) before it may run.
//!
//! It runs only as the systemd unit `pezate-runner@<plan_id>_<N>.service`,
//! which the executor may start (and nothing else) for step `N` of plan
//! `plan_id`. It never stays running.
//!
//! **This version checks only.** After every check below has passed, it
//! writes the approval's markers and the step's result and ends with
//! [`codes::NOT_YET_EXECUTABLE`]: it starts no unit and runs no script.
//! Running the script in a sandboxed transient unit comes later.
//!
//! # What it reads
//!
//! - `argv[1]`, the instance name (systemd's `%i`, still escaped), and
//!   nothing else ([`instance::parse`]). No environment variable, no
//!   working directory, no standard input.
//! - The executor's files for the plan, in
//!   `/var/lib/pezate-exec/runner/<plan_id>/` ([`host::Input`]): owned by
//!   `pezate-exec`, read once each, without following a link, with a size
//!   limit checked before reading. None is trusted: the approval records
//!   by their signatures, everything else by a hash a signed record names.
//! - The approvers' keys (`signers.d`) and `/etc/pezate/pezate.toml`, as
//!   the executor reads them; the host id root's package wrote for it
//!   ([`pezate_exec_host::runner_host_id`], `/var/lib/pezate-runner/host_id`),
//!   never the one the executor publishes.
//! - snapper, read calls only; `/proc/self/mountinfo`; the places the
//!   trial record names; `/usr/bin/bash`.
//! - Its own store, `/var/lib/pezate-runner/` ([`store`]), and the
//!   in-snapshot markers in `/var/lib/pezate-runner-root/`.
//!
//! It never reads the procedure's explanation, the human form of a
//! script, or any AI output, and it links no script parser.
//!
//! # The checks, in order
//!
//! The first that fails ends the run with its code; nothing after it is
//! read. Each code has its own exit status ([`codes::CODES`]).
//!
//! 1. Root ([`codes::NOT_ROOT`]); the instance name
//!    ([`codes::BAD_INSTANCE`]); alone in a PID namespace of its own: its
//!    pid is 1 and `/proc` lists no other process
//!    ([`codes::SANDBOX_UNAVAILABLE`]). systemd ignores a setting it does
//!    not know, so the unit's `PrivatePIDs=yes` is checked by its effect.
//! 2. The store is somewhere a rollback leaves in place (the placement
//!    rule of the executor's state, [`pezate_exec_host::placement`];
//!    [`codes::STATE_INSIDE_SNAPSHOT`]); the in-snapshot marker directory
//!    is a root-only directory on the mount and device of `/`
//!    ([`codes::MARKER_OUTSIDE_SNAPSHOT`],
//!    [`codes::RUNNER_STORE_UNHEALTHY`]); the lock ([`codes::BUSY`]); the
//!    configuration ([`codes::CONFIG_INVALID`], [`codes::LEVEL_B_DISABLED`]);
//!    the accounts; the clock.
//! 3. The stage-1 signature over the raw bytes
//!    ([`codes::SIGNATURE_INVALID`]), then the record
//!    ([`codes::RECORD_INVALID`], [`codes::WRONG_PLAN`],
//!    [`codes::RESTORE_BACKEND_CHANGED`]), then the procedure
//!    ([`codes::PLAN_NOT_CANONICAL`], [`codes::PLAN_INVALID`],
//!    [`codes::PLAN_HASH_MISMATCH`], [`codes::WRONG_HOST`],
//!    [`codes::APPROVAL_EXPIRED`]), and `N` is a step of it.
//! 4. Step `N` is a script step ([`codes::STEP_NOT_LEVEL_B`]); the plan has
//!    no tombstone ([`codes::APPROVAL_ROLLED_BACK`]; a tombstone directory
//!    that cannot be trusted is [`codes::RUNNER_STORE_UNHEALTHY`]), checked
//!    before any earlier result so that a rolled back step that already ran
//!    is never answered as done; it has no result yet
//!    ([`store::earlier_result`]); every earlier
//!    script step ran under this approval ([`codes::STEP_OUT_OF_ORDER`]);
//!    the approval's markers ([`store::read_markers`]).
//! 5. A second-stage record, signed, for this stage 1, covering step `N`
//!    ([`codes::SECOND_STAGE_MISSING`], [`codes::SECOND_SIGNER_SAME`]).
//! 6. The trial record bound by both stages ([`codes::TRIAL_MISSING`]);
//!    the scripts against the procedure
//!    ([`pezate_plan_model::verify_scripts`];
//!    [`codes::SCRIPT_HASH_MISMATCH`]).
//! 7. The declared units ([`checks::units_ok`]).
//! 8. Where the step writes ([`places::paths_ok`];
//!    [`codes::PATH_NOT_ALLOWED`]).
//! 9. The snapshot ([`codes::SNAPSHOT_NOT_OURS`],
//!    [`codes::SNAPSHOT_CHANGED`]).
//! 10. The bash ([`places::bash_ok`]; [`codes::BASH_MISMATCH`]).
//! 11. The sandbox: shown by check 1.
//! 12. The state before ([`places::prestate_ok`];
//!     [`codes::PRESTATE_MISMATCH`]).
//! 13. Free space ([`codes::DISK_SPACE_LOW`]).
//!
//! # The result
//!
//! Once the lock is held, every end writes the step's result
//! ([`store::StepResult`]), created and never replaced: a step that has
//! a result is never checked again ([`store::earlier_result`]). Before the
//! lock (checks 1 and 2), nothing is written; the executor reads a missing
//! result as an unknown outcome.

pub mod checks;
pub mod codes;
pub mod host;
pub mod instance;
pub mod places;
pub mod real;
pub mod store;

pub use checks::{run, Outcome};

/// The runner's store, outside what a rollback switches back (the same
/// directory the rollback helper leaves its tombstones in).
pub const STORE_DIR: &str = pezate_rollback::tombstone::RUNNER_DIR;
/// The directory of the in-snapshot markers, on the subvolume of `/`.
pub const INNER_DIR: &str = "/var/lib/pezate-runner-root";
/// The executor's directory of files for the runner.
pub const INPUT_DIR: &str = "/var/lib/pezate-exec/runner";

#[cfg(test)]
mod tests;
