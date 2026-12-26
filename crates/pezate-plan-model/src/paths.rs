// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Places a standard `file` step may never write.
//!
//! The list and its matching live in `pezate-path-policy`; this module
//! re-exports them so that `pezate_plan_model::paths::refused` (and
//! `pezate_exec::paths::refused`) stay where callers expect them.

pub use pezate_path_policy::refused;
