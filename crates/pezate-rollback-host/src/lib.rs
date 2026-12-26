// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The host facts the root rollback helper (`pezate-rollback`) reads, in
//! one place shared with the executor: the checks of the boot
//! configuration ([`bootcfg`]), the reading of its files ([`bootfiles`])
//! and the mount table ([`mountinfo`]), the kind of a mount
//! ([`placement`]), the configuration file ([`config_file`]), snapper's
//! snapshots through its reading calls only ([`snapper`]), and the
//! reading of the accounts files and of this process's ids
//! ([`accounts`]).
//!
//! The executor's host crate re-exports these modules under their old
//! names, so gate 1 and gate 2 keep one definition. A change here changes
//! the root helper.

pub mod accounts;
pub mod bootcfg;
pub mod bootfiles;
pub mod config_file;
pub mod mountinfo;
pub mod placement;
pub mod snapper;

#[cfg(test)]
#[path = "bootcfg_images.rs"]
mod bootcfg_images;

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
