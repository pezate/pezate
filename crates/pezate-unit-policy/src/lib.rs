// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The systemd units that pezate may never touch, in one place.
//!
//! Two sets:
//!
//! - **Refused units** ([`is_refused_unit`]): units whose state pezate never
//!   changes, by any path: the configuration may not list them
//!   (`allow.units`, so `pezate-config-apply` refuses them too) and a
//!   procedure may not start, stop, restart, reload, enable or disable
//!   them (`pezate-l3-parse`). Stopping one of these would turn off
//!   logging, permission checks or rollback.
//! - **Never-start units** ([`is_never_start_unit`]): units that a
//!   procedure may never start, restart or enable: a root shell on a
//!   console (`debug-shell.service`), the emergency and rescue modes, and
//!   every target (`*.target`: starting one is close to `systemctl
//!   isolate`, and `reboot.target` or `poweroff.target` end the machine).
//! - **Protected-stop units** ([`is_protected_stop_unit`]): units that a
//!   procedure may restart or reload when `allow.units` lists them, but
//!   never stop: stopping one could cut off remote or console entry, the
//!   network, the firewall, a cloud agent, or pezate and what it stands
//!   on. The list ([`PROTECTED_STOP_UNITS`]) is closed; the polkit rules
//!   get only the allowed units for which [`is_protected_stop_unit`] is
//!   false, computed by `pezate-config-apply`.
//!
//! This crate has no dependencies, so that `pezate-l3-parse`, which must
//! stay free of third-party code, can link it. Every function is pure and
//! looks only at the name.
//!
//! Changes to these lists need a security review.

/// Units that are refused, compared by base name (the name without its
/// type suffix and without any `@instance` part, see [`unit_base`]), so
/// `dbus`, `dbus.service` and `dbus.socket` are all refused. Stopping one
/// of these would turn off logging (`systemd-journald`, `auditd`),
/// permission checks (`polkit`, `dbus`, `dbus-broker`, `messagebus`,
/// `systemd-logind`) or rollback (`snapperd`). Besides this list, every
/// unit whose base name starts with one of [`REFUSED_UNIT_PREFIXES`] is
/// refused.
pub const REFUSED_UNITS: &[&str] = &[
    "systemd-journald",
    "auditd",
    "polkit",
    "dbus",
    "dbus-broker",
    "messagebus",
    "systemd-logind",
    "snapperd",
];

/// Prefixes of refused base names: `systemd-*` units, pezate's own units
/// (`pezated-exec`, `pezated-plan`, `pezate-rollback@`,
/// `pezate-healthcheck@`, `pezated-collect`, `pezated-audit`), and the
/// D-Bus activation aliases `dbus-org.*` (`dbus-org.freedesktop.login1`
/// is another name of `systemd-logind.service`).
pub const REFUSED_UNIT_PREFIXES: &[&str] = &["systemd-", "pezate", "dbus-org."];

/// Units that are never started, restarted or enabled, by full name after
/// [`unit_full_name`] (a name without a known type suffix is a
/// `.service`, as systemctl reads it). Besides this list, every `*.target`
/// is a never-start unit.
pub const NEVER_START_UNITS: &[&str] = &[
    "debug-shell.service",
    "emergency.service",
    "emergency.target",
    "rescue.service",
    "rescue.target",
];

/// Units whose stop is refused, even when `allow.units` lists them.
/// Restart and reload stay allowed. Each entry is either an exact full
/// unit name or a template form `name@*.type`, which matches the
/// template itself (`name@.type`) and every instance of it
/// (`name@<instance>.type`); no other wildcard exists. Names are
/// compared after [`unit_full_name`] and without regard to ASCII case
/// (see [`is_protected_stop_unit`]).
///
/// polkit sees only the name that was asked for, never what it resolves
/// to, so aliases and the spellings of other distributions are listed
/// explicitly. Units not on this list may still be stopped when allowed.
/// Several entries are also refused units ([`is_refused_unit`]) and so
/// never act at all; they are listed here as a second guard.
///
/// This list alone does not describe what polkit allows: most `systemd-*`
/// units are not on it, because they are refused units and can never be
/// in `allow.units`. pezate's own timers and paths are refused too, but
/// are listed here as well, so that a stop of them stays refused even if
/// the refused prefixes change: stopping them would quietly stop fetching,
/// scanning, notifying and the audit. The polkit
/// rules get no copy of this list: `pezate-config-apply` splits
/// `allow.units` with [`is_protected_stop_unit`] and fills the rules with
/// the units that may be stopped.
pub const PROTECTED_STOP_UNITS: &[&str] = &[
    // Remote entry: OpenSSH (Debian names ssh, Fedora names sshd; Debian
    // ships sshd.service as an alias), its per-connection instances, and
    // the console logins.
    "ssh.service",
    "sshd.service",
    "ssh.socket",
    "sshd.socket",
    "ssh@*.service",
    "sshd@*.service",
    "getty@*.service",
    "serial-getty@*.service",
    // autovt@ is an alias of getty@ (systemd ships autovt@.service as a
    // link to getty@.service); console-getty is the login on
    // /dev/console. Both checked in systemd's shipped unit files.
    "autovt@*.service",
    "console-getty.service",
    // Remote entry over a VPN. openvpn.service is Debian's unit that
    // groups the openvpn@ instances.
    "wg-quick@*.service",
    "tailscaled.service",
    "openvpn.service",
    "openvpn@*.service",
    "openvpn-client@*.service",
    "openvpn-server@*.service",
    // The network itself.
    "systemd-networkd.service",
    "NetworkManager.service",
    "networking.service",
    "systemd-resolved.service",
    // Not verified against public documents (names from the
    // distributions' packages as known): ifup@ (Debian ifupdown),
    // network.service (the network-scripts of Fedora and RHEL),
    // wpa_supplicant and its per-interface instances, dhcpcd, iwd.
    "ifup@*.service",
    "network.service",
    "wpa_supplicant.service",
    "wpa_supplicant@*.service",
    "dhcpcd.service",
    "iwd.service",
    // Firewall.
    "nftables.service",
    "ufw.service",
    "firewalld.service",
    "netfilter-persistent.service",
    "iptables.service",
    "ip6tables.service",
    // Not verified against public documents: ebtables and ipset (the
    // ipset-service package of Fedora and RHEL).
    "ebtables.service",
    "ipset.service",
    // Cloud entry agents. walinuxagent is the Debian and Ubuntu name of
    // the Azure agent, waagent the Fedora and RHEL one; the SSM agent
    // installed as a snap on Ubuntu runs under the snap's unit name.
    "google-guest-agent.service",
    "amazon-ssm-agent.service",
    "snap.amazon-ssm-agent.amazon-ssm-agent.service",
    "walinuxagent.service",
    "waagent.service",
    // pezate itself (packaging/systemd) and what it stands on, then the
    // logging and time it relies on.
    "pezated-exec.service",
    "pezated-plan.service",
    "pezated-collect.service",
    "pezated-audit.service",
    "pezate-fetch.service",
    "pezate-scan.service",
    "pezate-notify.service",
    "pezate-rollback@*.service",
    "pezate-hold@*.service",
    "pezate-diffbackup-save@*.service",
    "pezate-diffbackup-restore@*.service",
    "pezate-fetch.timer",
    "pezate-scan.timer",
    "pezate-notify.timer",
    "pezate-notify.path",
    "pezated-audit.timer",
    "pezated-audit.path",
    "pezate-healthcheck@*.service",
    "pezate-healthcheck-net@*.service",
    "polkit.service",
    "dbus.service",
    "dbus.socket",
    "dbus-broker.service",
    "systemd-journald.service",
    "systemd-journald.socket",
    "auditd.service",
    // Logging and time: syslog.socket is a special unit
    // (systemd.special(7)) and rsyslog.service its usual provider, both
    // checked in the shipped unit files. chrony.service (Debian) and
    // chronyd.service (Fedora) are not verified against public
    // documents.
    "rsyslog.service",
    "syslog.socket",
    "chrony.service",
    "chronyd.service",
];

/// The stable code of the refusal of a stop of a protected-stop unit,
/// the same at every place that refuses it (the planner's check, the
/// executor's V1 and V2, and its last guard before systemd).
pub const STOP_OF_PROTECTED_UNIT: &str = "stop_of_protected_unit";

/// The marker of a template entry in [`PROTECTED_STOP_UNITS`].
pub const PROTECTED_TEMPLATE_MARK: &str = "@*.";

/// Whether `unit` matches one entry of [`PROTECTED_STOP_UNITS`]: the
/// same name, or for a template entry `name@*.type` a name that starts
/// with `name@` and ends with `.type`. `unit` is lowercased (ASCII) and
/// then taken through [`unit_full_name`], so `SSH`, `ssh` and
/// `Ssh.Service` all match `ssh.service`; entries are lowercased too. systemd
/// names are case-sensitive, so `SSH.service` is another unit, but such
/// a near-miss is refused rather than acted on.
pub fn protected_entry_matches(entry: &str, unit: &str) -> bool {
    let unit = unit_full_name(&unit.to_ascii_lowercase());
    let entry = entry.to_ascii_lowercase();
    match entry.split_once(PROTECTED_TEMPLATE_MARK) {
        Some((name, ty)) => unit
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('@'))
            .and_then(|rest| rest.strip_suffix(ty))
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some(),
        None => unit == entry,
    }
}

/// Whether a stop of `unit` is refused. See [`PROTECTED_STOP_UNITS`].
pub fn is_protected_stop_unit(unit: &str) -> bool {
    PROTECTED_STOP_UNITS
        .iter()
        .any(|e| protected_entry_matches(e, unit))
}

/// The unit type suffixes systemd knows (`systemd.unit(5)`).
pub const UNIT_TYPES: &[&str] = &[
    "automount",
    "device",
    "mount",
    "path",
    "scope",
    "service",
    "slice",
    "socket",
    "swap",
    "target",
    "timer",
];

/// The base name of a unit: without the part after the last `.` and
/// without any `@instance` part (`getty@tty1.service` gives `getty`).
pub fn unit_base(unit: &str) -> &str {
    let base = unit.rsplit_once('.').map_or(unit, |(b, _)| b);
    base.split_once('@').map_or(base, |(b, _)| b)
}

/// Whether `unit` is a refused unit: its state is never changed by pezate
/// and the configuration may not list it. See [`REFUSED_UNITS`].
pub fn is_refused_unit(unit: &str) -> bool {
    let base = unit_base(unit);
    REFUSED_UNITS.contains(&base) || REFUSED_UNIT_PREFIXES.iter().any(|p| base.starts_with(p))
}

/// The name systemctl acts on: `unit` itself when it ends with a known
/// type suffix ([`UNIT_TYPES`]), otherwise `unit` with `.service`
/// appended (`systemctl start rescue` starts `rescue.service`).
pub fn unit_full_name(unit: &str) -> String {
    let typed = unit
        .rsplit_once('.')
        .is_some_and(|(_, t)| UNIT_TYPES.contains(&t));
    if typed {
        unit.to_string()
    } else {
        format!("{unit}.service")
    }
}

/// Whether `unit` names a target (`*.target`).
pub fn is_target(unit: &str) -> bool {
    unit_full_name(unit).ends_with(".target")
}

/// Whether `unit` may never be started, restarted or enabled. See
/// [`NEVER_START_UNITS`].
pub fn is_never_start_unit(unit: &str) -> bool {
    let full = unit_full_name(unit);
    NEVER_START_UNITS.contains(&full.as_str()) || full.ends_with(".target")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn refused_units() {
        for u in [
            "systemd-journald",
            "systemd-journald.service",
            "systemd-journald.socket",
            "systemd-journald-dev-log.socket",
            "auditd.service",
            "polkit.service",
            "dbus",
            "dbus.service",
            "dbus.socket",
            "dbus-broker.service",
            "messagebus.service",
            "dbus-org.freedesktop.login1.service",
            "dbus-org.freedesktop.login1",
            "systemd-logind.service",
            "snapperd.service",
            "systemd-resolved.service",
            "systemd-tmpfiles-clean.timer",
            "pezated-exec.service",
            "pezated-exec.socket",
            "pezate-rollback@.service",
            "pezate-rollback@x.service",
            "pezate-healthcheck@web.service",
            "pezate",
        ] {
            assert!(is_refused_unit(u), "{u}");
        }
        for u in [
            "nginx.service",
            "nginx",
            "ssh.service",
            "mydbus.service",
            "auditd-exporter.service",
            "app@systemd-x.service",
            "app@pezate.service",
            "debug-shell.service",
            "multi-user.target",
        ] {
            assert!(!is_refused_unit(u), "{u}");
        }
    }

    #[test]
    fn never_start_units() {
        for u in [
            "debug-shell.service",
            "debug-shell",
            "emergency",
            "emergency.service",
            "emergency.target",
            "rescue",
            "rescue.service",
            "rescue.target",
            "multi-user.target",
            "graphical.target",
            "reboot.target",
            "poweroff.target",
            "runlevel1.target",
            "app@x.target",
        ] {
            assert!(is_never_start_unit(u), "{u}");
        }
        for u in [
            "nginx.service",
            "nginx",
            "debug-shell.socket",
            "rescue-helper.service",
            "app.timer",
            "target",
            "x.target.service",
            "emergency.mount",
        ] {
            assert!(!is_never_start_unit(u), "{u}");
        }
    }

    #[test]
    fn full_names_and_targets() {
        assert_eq!(unit_full_name("nginx"), "nginx.service");
        assert_eq!(unit_full_name("nginx.service"), "nginx.service");
        assert_eq!(unit_full_name("a.b"), "a.b.service");
        assert_eq!(unit_full_name("getty@tty1"), "getty@tty1.service");
        assert_eq!(unit_full_name("x.timer"), "x.timer");
        assert!(is_target("multi-user.target"));
        assert!(!is_target("target"));
        assert!(!is_target("x.target.service"));
        assert_eq!(unit_base("getty@tty1.service"), "getty");
        assert_eq!(unit_base("dbus"), "dbus");
    }

    #[test]
    fn protected_stop_units() {
        // Every entry matches itself, and a template entry its template
        // and any instance.
        for e in PROTECTED_STOP_UNITS {
            match e.split_once(PROTECTED_TEMPLATE_MARK) {
                Some((name, ty)) => {
                    assert!(is_protected_stop_unit(&format!("{name}@.{ty}")), "{e}");
                    assert!(is_protected_stop_unit(&format!("{name}@x.{ty}")), "{e}");
                    assert!(is_protected_stop_unit(&format!("{name}@a.b-c.{ty}")), "{e}");
                }
                None => assert!(is_protected_stop_unit(e), "{e}"),
            }
        }
        for u in [
            // Without the suffix, systemctl reads a .service.
            "ssh",
            "sshd",
            "nftables",
            "sshd@10-0.0.1:22-10.0.0.2:5000",
            // ASCII case does not count.
            "SSH.service",
            "Sshd.Service",
            "networkmanager.service",
            "NFTABLES.SERVICE",
            "Getty@TTY1.service",
            "autovt@tty2.service",
            "console-getty",
            "CHRONYD.service",
            "WG-Quick@wg0.service",
        ] {
            assert!(is_protected_stop_unit(u), "{u}");
        }
        for u in [
            "nginx.service",
            "ssh.timer",
            "ssh.path",
            "sshd-keygen.service",
            "sshd-keygen@rsa.service",
            "ssh-agent.service",
            "openssh.service",
            "my-ssh.service",
            "sshx.service",
            "ssh@x.socket",
            "getty.target",
            "getty-static.service",
            "container-getty@1.service",
            "app@ssh.service",
            "app@sshd.service",
            "wg-quick.service",
            "nftables.socket",
            "pezated-exec.socket",
            "pezate-healthcheck.service",
            "x.service",
            "",
        ] {
            assert!(!is_protected_stop_unit(u), "{u}");
        }
    }

    #[test]
    fn tables_are_well_formed() {
        assert!(UNIT_TYPES.windows(2).all(|w| w[0] < w[1]));
        for u in NEVER_START_UNITS {
            assert_eq!(unit_full_name(u), *u, "{u}");
            assert!(!is_refused_unit(u), "{u}: in one set only");
        }
        for u in REFUSED_UNITS {
            assert!(!u.contains('.') && !u.contains('@'), "{u}: a base name");
        }
        // Protected-stop entries: full names with a known type, no
        // duplicates (by ASCII case), and `*` only in the template mark.
        let mut seen = std::collections::BTreeSet::new();
        for e in PROTECTED_STOP_UNITS {
            assert_eq!(unit_full_name(e), *e, "{e}");
            assert!(seen.insert(e.to_ascii_lowercase()), "{e}: twice");
            let star = e.matches('*').count();
            assert_eq!(
                star,
                usize::from(e.contains(PROTECTED_TEMPLATE_MARK)),
                "{e}"
            );
            assert!(e.matches('@').count() <= 1, "{e}");
            let plain = e.replace(PROTECTED_TEMPLATE_MARK, "@x.");
            assert!(
                plain
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b":_.-@".contains(&c)),
                "{e}"
            );
        }
    }
}
