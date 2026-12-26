// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed lists the diff-backup helper checks every package against,
//! whatever the executor said, and the executor uses for what it shows
//! before approval (where they decide nothing). Nothing here can be widened or narrowed by the
//! configuration, the plan or any input.
//!
//! A pattern is a name, or a prefix ending in `*`. The field meanings
//! (`Source`, `Essential`, `Protected`, `Priority`) are those of
//! deb-control(5) and Debian Policy 5.6.

use super::codes::{DIFF_CORE_PACKAGE, DIFF_DATA_PACKAGE, DIFF_KERNEL_BOOT};

/// Binary packages whose rollback could cost the login, the recovery or
/// the re-install itself. pezate's own packages are among them, and so
/// are the archive keyrings that `gpgv` checks the archive against
/// (Ubuntu's and Debian's) and the tools that bring up the network a
/// remote login comes in by (`netplan.io` on Ubuntu, `ifupdown` on
/// Debian).
pub const DIFF_CORE_PACKAGES: &[&str] = &[
    "pezate",
    "pezate-*",
    "dpkg",
    "apt",
    "libc6",
    "openssh-server",
    "openssh-client",
    "openssh-sftp-server",
    "sudo",
    "libpam*",
    "login",
    "passwd",
    "polkitd",
    "libpolkit-*",
    "dbus",
    "systemd*",
    "libsystemd0",
    "libudev1",
    "libnss-systemd",
    "udev",
    "packagekit",
    "libpackagekit-glib2-*",
    "gpgv",
    "ubuntu-keyring",
    "debian-archive-keyring",
    "libapt-pkg*",
    "netplan.io",
    "ifupdown",
];

/// Source packages of the same kind (the `Source` field; the binary
/// name when there is none).
pub const DIFF_CORE_SOURCES: &[&str] = &[
    "pezate",
    "dbus",
    "systemd",
    "pam",
    "openssh",
    "shadow",
    "sudo",
    "polkit",
    "packagekit",
    "apt",
    "dpkg",
    "glibc",
    "gnupg2",
    "ubuntu-keyring",
    "debian-archive-keyring",
    "netplan.io",
    "ifupdown",
];

/// Packages that keep data whose format a new version may change; matched
/// against binary and source names. The same list as the executor's
/// automatic-approval gate uses; the two must be kept equal.
pub const DIFF_DATA_PACKAGES: &[&str] = &[
    "postgresql*",
    "mysql-server*",
    "mariadb-server*",
    "mongodb*",
    "redis-server",
    "postfix",
    "dovecot*",
    "exim4*",
    "slapd",
    "krb5-kdc",
    "bind9",
    "rabbitmq-server",
    "elasticsearch",
    "opensearch",
    "docker.io",
    "containerd",
    "podman",
];

/// Whether `name` matches `pat` (a name, or a prefix ending in `*`).
pub fn matches(pat: &str, name: &str) -> bool {
    match pat.strip_suffix('*') {
        Some(p) => name.starts_with(p),
        None => name == pat,
    }
}

fn any(pats: &[&str], name: &str) -> bool {
    pats.iter().any(|p| matches(p, name))
}

/// What one package version says about itself (the dpkg status stanza or
/// a signed `Packages` stanza).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// The source package name.
    pub source: String,
    /// `Essential: yes`.
    pub essential: bool,
    /// `Protected: yes`.
    pub protected: bool,
    /// `Priority`.
    pub priority: Option<String>,
}

/// The words for package `name` from its name, its source and its fields
/// (of the installed version, or of the new one).
pub fn words(name: &str, f: &Facts) -> Vec<&'static str> {
    let mut out = Vec::new();
    if crate::boot::name_class(name).is_some() {
        out.push(DIFF_KERNEL_BOOT);
    }
    if any(DIFF_DATA_PACKAGES, name) || any(DIFF_DATA_PACKAGES, &f.source) {
        out.push(DIFF_DATA_PACKAGE);
    }
    if any(DIFF_CORE_PACKAGES, name)
        || any(DIFF_CORE_SOURCES, &f.source)
        || f.essential
        || f.protected
        || f.priority.as_deref() == Some("required")
    {
        out.push(DIFF_CORE_PACKAGE);
    }
    out
}

/// Add `w` to `set` once, keeping the order of [`super::codes::NOT_COVERED`].
pub fn add(set: &mut Vec<&'static str>, w: &'static str) {
    if !set.contains(&w) {
        set.push(w);
        set.sort_by_key(|x| {
            super::codes::NOT_COVERED
                .iter()
                .position(|y| y == x)
                .unwrap_or(usize::MAX)
        });
    }
}
