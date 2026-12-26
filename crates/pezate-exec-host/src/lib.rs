// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's real host.
//!
//! This crate is where the executor touches the machine. It starts with the
//! state file; file writes, peer checks on the sockets and the D-Bus calls
//! to PackageKit, systemd and snapper follow.

pub use pezate_rollback_host::bootcfg;
pub use pezate_rollback_host::bootfiles;
pub mod bootgate;
pub mod bootinv;
pub mod config_file;
pub mod custom;
pub mod data_facts;
pub mod data_judge;
pub mod diff;
pub mod dpkg_journal;
pub mod fs;
pub mod host;
pub use pezate_rollback_host::mountinfo;
pub mod packagekit;
pub mod peer;
pub mod pk_apply;
pub mod pkg_lock;
pub mod pkg_units;
pub mod placement;
pub mod proc_net;
pub mod runner_host_id;
pub mod snapper;
pub mod state;
pub mod systemd;
pub mod systemd_actions;
pub mod unit_links;

/// The captured boot files the boot gate tests share with the tests of
/// [`bootcfg`] (kept with them in the rollback host crate).
#[cfg(test)]
#[path = "../../pezate-rollback-host/src/bootcfg_images.rs"]
mod bootcfg_images;
