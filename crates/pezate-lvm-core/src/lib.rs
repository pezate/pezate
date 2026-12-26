// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The rules of the LVM snapshot restore backend, in one place and
//! without I/O. Nothing here opens a file, starts a program or reads a
//! clock: every function takes bytes or values the caller read and
//! returns a value or a decision.
//!
//! The two files this crate reads back, the anchor and the ledger, are
//! taken only in the form it writes: JSON objects with every key
//! present.
//!
//! - [`names`]: which VG and LV names and UUIDs are well formed, the
//!   brackets around hidden LVs, the device-mapper UUID of an LV;
//! - [`attr`]: the `lv_attr` bits;
//! - [`report`]: the JSON reports of `lvs`, `vgs` and `pvs`, read with
//!   bounds and refused on anything unexpected;
//! - [`udev`]: the udev record of a block device, for the UUID of a PV;
//! - [`cow`]: the size of the snapshot and the free space it needs;
//! - [`anchor`]: what setup recorded about the volume group;
//! - [`ledger`]: the root helper's ledger, its row states and the hold
//!   and block marks;
//! - [`landing`]: whether the system booted into the restored content;
//! - [`finish`]: whether the patrol may finish a merge, and the only
//!   command it may run for that;
//! - [`remove`]: whether a snapshot may be removed, and the only
//!   command that removes one;
//! - [`codes`]: the reason codes and time limits.
//!
//! The behaviour of the LVM tools is taken from their manual pages
//! (lvm(8), lvs(8), lvmreport(7), lvchange(8), lvconvert(8),
//! lvcreate(8), lvremove(8)) and from values recorded on test machines
//! running lvm2 2.03.16. No source code of LVM was read.

pub mod anchor;
pub mod attr;
pub mod codes;
pub mod cow;
pub mod finish;
pub mod landing;
pub mod ledger;
pub mod names;
pub mod remove;
pub mod report;
pub mod udev;

/// Do `bytes` hold the JSON text of `value` with every key written
/// out. The derived readers of the anchor and the ledger also take a
/// structure as an array in field order and a missing key for an
/// optional value; the files this crate writes have neither, so a file
/// that does was not written by it. Unknown and repeated keys are
/// refused by the readers themselves.
pub(crate) fn same_json<T: serde::Serialize>(value: &T, bytes: &[u8]) -> bool {
    let written = serde_json::to_value(value);
    let read = serde_json::from_slice::<serde_json::Value>(bytes);
    matches!((written, read), (Ok(w), Ok(r)) if w == r)
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;

#[cfg(test)]
mod test_data;
