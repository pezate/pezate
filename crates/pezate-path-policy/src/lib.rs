// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Places a standard `file` step may never write.
//!
//! A `file` step writes as root. Anywhere that root, a login, a package
//! manager or the boot process later reads as code or as security policy is
//! refused here; such changes need a script step with second-stage approval,
//! or a human outside pezate. The list errs on the side of refusing.
//!
//! The list and the way it is matched live in this one crate, so that every
//! user asks the same question the same way: the procedure format
//! (`pezate_plan_model::paths` re-exports it), the executor, the
//! configuration and the planner. Users call [`refused`]; they do not copy
//! the list, because a copy matched differently would answer differently.
//!
//! This crate has no dependencies. [`refused`] is pure and looks only at the
//! text of the path.
//!
//! Paths reaching this check are already absolute, normalised ASCII (the
//! procedure format checks that first). Matching is on whole path
//! components except where a prefix is marked as raw (for families such as
//! `/etc/rc*`): a raw prefix is a plain text prefix match, not a component
//! match.

/// Directories refused with everything under them.
const DIRS: &[&str] = &[
    // Binaries and libraries belong to packages.
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/usr",
    "/boot",
    // Kernel and runtime state.
    "/proc",
    "/sys",
    "/dev",
    "/run",
    // Homes run code at login.
    "/root",
    "/home",
    // Service managers and boot-time generators.
    "/etc/systemd",
    "/etc/init.d",
    "/etc/init",
    "/etc/tmpfiles.d",
    "/etc/udev",
    "/etc/modprobe.d",
    "/etc/modules-load.d",
    "/etc/sysctl.d",
    "/etc/binfmt.d",
    "/etc/kernel",
    "/etc/initramfs-tools",
    "/etc/dracut.conf.d",
    "/etc/grub.d",
    // Scheduled and triggered jobs.
    "/var/spool/cron",
    "/etc/logrotate.d",
    "/etc/update-motd.d",
    "/etc/needrestart",
    "/etc/NetworkManager/dispatcher.d",
    "/etc/network/if-up.d",
    "/etc/network/if-down.d",
    "/etc/network/if-pre-up.d",
    "/etc/network/if-post-down.d",
    "/etc/dhcp",
    "/etc/X11/Xsession.d",
    "/etc/xdg/autostart",
    // Login, privilege and policy.
    "/etc/profile.d",
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/security",
    "/etc/ssh",
    "/etc/polkit-1",
    "/etc/selinux",
    "/etc/apparmor.d",
    "/etc/apparmor",
    // Package managers, repositories and keys.
    "/etc/apt",
    "/etc/dpkg",
    "/etc/yum.repos.d",
    "/etc/yum",
    "/etc/dnf",
    "/etc/rpm",
    "/etc/pki",
    "/etc/zypp",
    "/var/lib/dpkg",
    "/var/lib/rpm",
    "/var/lib/apt",
    "/var/lib/dnf",
    // Read by root shells or as environment (init scripts, units).
    "/etc/default",
    "/etc/sysconfig",
    "/etc/skel",
    "/etc/bash_completion.d",
    // Services started by root.
    "/etc/xinetd.d",
    "/var/spool/at",
    "/etc/docker",
    "/etc/containerd",
    "/etc/containers",
    "/etc/depmod.d",
    // Who may call what, and auditing.
    "/etc/dbus-1",
    "/var/lib/polkit-1",
    "/etc/audit",
    // Trust in TLS: a CA added here could impersonate any HTTPS endpoint.
    "/etc/ssl",
    "/etc/ca-certificates",
    // Tools pezate relies on.
    "/etc/snapper",
    "/etc/PackageKit",
    // pezate itself (also covered by `RAW_PREFIXES`, which refuses every
    // pezate state and log directory under /var/lib and /var/log).
    "/etc/pezate",
    "/var/lib/pezate",
    "/var/lib/pezate-exec",
    "/var/lib/pezate-runner",
    "/var/log/pezate",
];

/// Single files refused.
const FILES: &[&str] = &[
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/environment",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/nsswitch.conf",
    "/etc/shells",
    "/etc/modules",
    "/etc/sysctl.conf",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/inetd.conf",
    "/etc/xinetd.conf",
    "/etc/subuid",
    "/etc/subgid",
    "/etc/ca-certificates.conf",
    "/etc/inittab",
    "/etc/login.defs",
];

/// Raw prefixes: any path whose text starts with one of these is refused.
/// Used for families of names (`/etc/rc0.d`, `/etc/rc.local`, `/etc/cron.d`,
/// `/etc/ld.so.preload`, `/var/lib/pezate-exec`, ...).
const RAW_PREFIXES: &[&str] = &[
    "/etc/rc",
    "/etc/cron",
    "/etc/ld.so",
    "/etc/pezate",
    // Every pezate state and log directory under /var/lib and /var/log, not
    // only some (`/var/lib/pezate-exec`, `/var/log/pezate-exec`, ...).
    "/var/lib/pezate",
    "/var/log/pezate",
    // sudoers, sudoers.d and sudo.conf (whose Plugin lines load libraries).
    "/etc/sudo",
];

fn under(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Is `path` a place a `file` step may not write?
pub fn refused(path: &str) -> bool {
    DIRS.iter().any(|d| under(path, d))
        || FILES.contains(&path)
        || RAW_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// `place` lies strictly below the directory `dir`, by whole components
/// (everything but `/` itself lies below `/`).
fn strictly_below(place: &str, dir: &str) -> bool {
    place != dir && (dir == "/" || under(place, dir))
}

/// [`refused_below`] for the given tables.
fn refused_below_in(dir: &str, dirs: &[&str], files: &[&str], raw: &[&str]) -> bool {
    dirs.iter()
        .chain(files)
        .chain(raw)
        .any(|p| strictly_below(p, dir))
}

/// Does a place [`refused`] lie strictly below the directory `dir`, so that
/// making all of `dir` writable would reach it? Looks only at the text, by
/// whole components: a refused directory or file below `dir`, or a raw
/// prefix that starts below it. A `dir` that is itself refused, or below a
/// refused place, is [`refused`]'s question, not this one.
pub fn refused_below(dir: &str) -> bool {
    refused_below_in(dir, DIRS, FILES, RAW_PREFIXES)
}

#[cfg(test)]
mod tests {
    use super::{refused, refused_below, refused_below_in};

    #[test]
    fn refused_places_below_a_directory_are_found_by_prefix() {
        for d in [
            "/",
            "/etc",
            "/var",
            "/var/lib",
            "/etc/network",
            "/etc/NetworkManager",
        ] {
            assert!(refused_below(d), "{d}");
        }
        for d in [
            "/etc/nginx",
            "/srv/www",
            "/opt/app",
            // Itself refused, nothing further below it in the tables.
            "/etc/ssh",
            // Whole components only.
            "/var/li",
            "/etc/networ",
        ] {
            assert!(!refused_below(d), "{d}");
        }
    }

    #[test]
    fn a_deeper_synthetic_refused_place_is_found_at_every_level_above_it() {
        let dirs = ["/srv/a/b/c/d/e"];
        let files = ["/data/x/y/z/w/file"];
        let raw = ["/opt/p/q/r/s/pre"];
        let below = |d: &str| refused_below_in(d, &dirs, &files, &raw);
        for d in [
            "/",
            "/srv",
            "/srv/a",
            "/srv/a/b",
            "/srv/a/b/c",
            "/srv/a/b/c/d",
            "/data/x/y/z",
            "/data/x/y/z/w",
            "/opt/p/q/r/s",
        ] {
            assert!(below(d), "{d}");
        }
        for d in [
            // The places themselves and what lies below them.
            "/srv/a/b/c/d/e",
            "/srv/a/b/c/d/e/f",
            "/data/x/y/z/w/file",
            // Beside them, and by whole components only.
            "/srv/a/b/c/dd",
            "/srv/a/bb",
            "/srv/a/b/c/d/ee",
            "/data/x/y/z/ww",
            "/opt/p/q/r/s/pre",
        ] {
            assert!(!below(d), "{d}");
        }
    }

    #[test]
    fn code_running_places_are_refused() {
        for p in [
            "/etc/init.d/nginx",
            "/etc/rc3.d/S01x",
            "/etc/rc.local",
            "/etc/rcS.d/x",
            "/etc/tmpfiles.d/x.conf",
            "/etc/udev/rules.d/99-x.rules",
            "/etc/cron.d/x",
            "/etc/cron.daily/x",
            "/etc/crontab",
            "/var/spool/cron/crontabs/root",
            "/etc/profile.d/x.sh",
            "/etc/ld.so.preload",
            "/etc/ld.so.conf.d/x.conf",
            "/etc/sudoers",
            "/etc/sudoers.d/x",
            "/etc/pam.d/sshd",
            "/etc/ssh/sshd_config",
            "/etc/polkit-1/rules.d/x.rules",
            "/etc/apt/sources.list.d/x.list",
            "/etc/apt/apt.conf.d/99x",
            "/etc/yum.repos.d/x.repo",
            "/etc/pki/rpm-gpg/KEY",
            "/etc/modprobe.d/x.conf",
            "/etc/sysctl.d/x.conf",
            "/etc/sysctl.conf",
            "/boot/grub/grub.cfg",
            "/etc/systemd/system/x.service",
            "/usr/lib/systemd/system/x.service",
            "/usr/local/bin/x",
            "/root/.bashrc",
            "/home/u/.profile",
            "/etc/logrotate.d/nginx",
            "/etc/pezate/signers.d/a.pub",
            "/etc/pezate.conf",
            "/var/lib/pezate-exec/state",
            "/var/lib/pezate-collect/x",
            "/var/lib/pezate-diffbackup/x",
            "/var/log/pezate-exec/x",
            "/etc/passwd",
            "/etc/default/nginx",
            "/etc/default/grub",
            "/etc/sysconfig/network-scripts/ifcfg-eth0",
            "/etc/sudo.conf",
            "/etc/sudo_logsrvd.conf",
            "/etc/dbus-1/system.d/x.conf",
            "/var/lib/polkit-1/localauthority/50-local.d/x.pkla",
            "/etc/snapper/configs/root",
            "/etc/PackageKit/PackageKit.conf",
            "/etc/xinetd.d/x",
            "/etc/inetd.conf",
            "/etc/skel/.bashrc",
            "/etc/bash_completion.d/x",
            "/etc/subuid",
            "/etc/subgid",
            "/etc/depmod.d/x.conf",
            "/etc/audit/rules.d/x.rules",
            "/var/spool/at/a0001",
            "/etc/docker/daemon.json",
            "/etc/containerd/config.toml",
            "/etc/containers/registries.conf",
            "/etc/ssl/certs/x.pem",
            "/etc/ca-certificates/update.d/x",
            "/etc/ca-certificates.conf",
        ] {
            assert!(refused(p), "{p}");
        }
    }

    #[test]
    fn ordinary_configuration_is_allowed() {
        for p in [
            "/etc/nginx/nginx.conf",
            "/etc/nginx/conf.d/site.conf",
            "/etc/postgresql/16/main/postgresql.conf",
            "/etc/redis/redis.conf",
            "/opt/app/config.yml",
            "/srv/www/index.html",
            "/etc/hosts",
            // Whole components only: these are not under refused directories.
            "/etc/sshguard.conf",
            "/usrlocal/x",
            "/etc/aptx/y",
            "/var/lib/x",
            "/var/log/x",
        ] {
            assert!(!refused(p), "{p}");
        }
    }
}

#[cfg(test)]
mod golden;
