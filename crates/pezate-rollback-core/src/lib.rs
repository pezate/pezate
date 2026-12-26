// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The rules the root rollback helper (`pezate-rollback`) and the executor
//! share, in one place and without I/O: the result file the helper writes
//! and the executor reads ([`result`]), the helper's codes and exit
//! statuses ([`codes`]), the words and tables of the boot gates
//! ([`boot`]), the subvolume mounted as `/` ([`subvol`]), the
//! placement words the helper gives ([`place`]), the shape of the
//! executor's state file the helper reads ([`state`]), and the lookup of
//! users and groups in the bytes of the accounts files ([`accounts`]).
//!
//! The executor's crates re-export these items under their old names, so
//! the writer and the reader keep one definition. A change here changes
//! the root helper.

pub mod accounts;
pub mod boot;
pub mod codes;
pub mod place;
pub mod result;
pub mod state;
pub mod subvol;

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
