// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Captured boot files of stock Ubuntu 24.04 installs and a synthetic
//! known script, shared by the tests of [`crate::bootcfg`] here and by the
//! boot gate tests of the executor's host crate, which includes this file
//! by path. The files stay under
//! `crates/pezate-exec-host/tests/fixtures/`; the paths below are relative
//! to this file, so both crates read the same bytes.

#![allow(dead_code, clippy::unwrap_used)]

use crate::bootcfg::KnownScript;

/// The files of a stock Ubuntu 24.04 install, from the installer images
/// (`tests/fixtures/ub24-installer/README.txt`).
pub(crate) struct Installer {
    pub(crate) name: &'static str,
    pub(crate) uuid: &'static str,
    pub(crate) cmdline: &'static [u8],
    pub(crate) grub_cfg: &'static [u8],
    pub(crate) esp_grub_cfg: &'static [u8],
    pub(crate) default_grub: &'static [u8],
    pub(crate) fstab: &'static [u8],
    pub(crate) mountinfo: &'static [u8],
    pub(crate) grub_d: &'static str,
    pub(crate) esp_files: &'static str,
}

macro_rules! installer {
    ($name:literal, $uuid:literal) => {
        Installer {
            name: $name,
            uuid: $uuid,
            cmdline: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/cmdline"
            )),
            grub_cfg: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/grub.cfg"
            )),
            esp_grub_cfg: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/esp-grub.cfg"
            )),
            default_grub: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/default-grub"
            )),
            fstab: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/fstab"
            )),
            mountinfo: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/mountinfo"
            )),
            grub_d: include_str!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/grub.d.txt"
            )),
            esp_files: include_str!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/esp-files.txt"
            )),
        }
    };
}

pub(crate) const UB24_SERVER: Installer =
    installer!("server", "5e7e0000-0000-4000-8000-000000000001");
pub(crate) const UB24_DESKTOP: Installer =
    installer!("desktop", "de5c0000-0000-4000-8000-000000000002");
pub(crate) const UB24_INSTALLERS: [&Installer; 2] = [&UB24_SERVER, &UB24_DESKTOP];

// The Ubuntu 24.04 cloud image, converted to btrfs
// (`tests/fixtures/ub24-cloud-btrfs-top/README.txt`).
pub(crate) const CLOUD_GRUB_CFG: &[u8] =
    include_bytes!("../../pezate-exec-host/tests/fixtures/ub24-cloud-btrfs-top/grub.cfg.txt");
pub(crate) const CLOUD_GRUB_D: &str =
    include_str!("../../pezate-exec-host/tests/fixtures/ub24-cloud-btrfs-top/grub.d-list.txt");
pub(crate) const CLOUD_GRUBENV: &[u8] =
    include_bytes!("../../pezate-exec-host/tests/fixtures/ub24-cloud-btrfs-top/grubenv");
pub(crate) const CLOUD_DEFAULT_GRUB: &[u8] =
    include_bytes!("../../pezate-exec-host/tests/fixtures/ub24-cloud-btrfs-top/default-grub");

/// A synthetic script and the [`KnownScript`] of its bytes.
pub(crate) fn synthetic_script() -> (Vec<u8>, KnownScript) {
    let body = b"#!/bin/sh\nset -e\necho 'synthetic script for tests'\n".to_vec();
    let digest = pezate_plan_model::hash_bytes(&body);
    let hex: &'static str = Box::leak(
        digest
            .strip_prefix("sha256:")
            .unwrap()
            .to_string()
            .into_boxed_str(),
    );
    let known = KnownScript {
        size: body.len(),
        sha256: hex,
    };
    (body, known)
}
