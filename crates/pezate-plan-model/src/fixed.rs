// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed operations of Level-A: `sshd_option`, `sysctl` and
//! `module_block`.
//!
//! A fixed operation carries only a key and a value (or a module name).
//! What it may name, and which values it may set, is decided here, in the
//! source, and nowhere else: the configuration can only narrow these
//! tables (`[allow] sshd_options`, `sysctl_keys`, `modules_block`), never
//! widen them, and the planner can only choose from them. pezate writes the
//! files itself from the table entry; nothing of the procedure is copied
//! into a file except a value that matched the grammar of its key.
//!
//! The tables are kept narrow on purpose:
//!
//! - nothing that can lock people out (`PasswordAuthentication no`,
//!   `KbdInteractiveAuthentication no`, `PermitRootLogin no`);
//! - nothing that leads to root code (`Match`, `Include`,
//!   `AuthorizedKeysCommand`, `ForceCommand`, `kernel.core_pattern`,
//!   `kernel.modprobe`, modprobe `install` lines other than the fixed one);
//! - no value that cannot be undone before a reboot
//!   (`kernel.unprivileged_bpf_disabled=1`, `kernel.yama.ptrace_scope=3`);
//! - nothing that stops containers or the system's own units
//!   (`user.max_user_namespaces=0`, `squashfs`, `nf_tables`).
//!
//! Adding to a table needs a security review: a test pins every entry.
//! The names and values follow the upstream manuals (sshd_config(5),
//! the kernel's sysctl documentation, modprobe.d(5)); the ones specific to
//! one distribution are marked so.

use crate::validate::check_cve_list;
use crate::{Error, Step};

/// Most fixed-operation steps in one procedure.
pub const MAX_FIXED_STEPS: usize = 16;
/// Longest value of a fixed operation, in bytes.
pub const MAX_FIXED_VALUE: usize = 256;
/// The ssh units an `sshd_option` step may be followed by (reload and
/// `unit_active`): `ssh.service` on Debian and Ubuntu, `sshd.service` on
/// Fedora.
pub const SSH_UNITS: &[&str] = &["ssh.service", "sshd.service"];

/// The key or module is not in its table (exact spelling only).
pub const FIXED_KEY_NOT_IN_TABLE: &str = "fixed_key_not_in_table";
/// The value has a byte outside the fixed-value alphabet, or is empty or
/// too long.
pub const BAD_FIXED_VALUE: &str = "bad_fixed_value";
/// The value is well formed but not one the table allows for the key.
pub const FIXED_VALUE_NOT_ALLOWED: &str = "fixed_value_not_allowed";
/// The same key or module twice in one procedure.
pub const DUPLICATE_FIXED_KEY: &str = "duplicate_fixed_key";
/// More than [`MAX_FIXED_STEPS`] fixed-operation steps.
pub const TOO_MANY_FIXED_STEPS: &str = "too_many_fixed_steps";
/// An `sshd_option` step without a reload of the ssh unit after the last
/// one, and a `unit_active` check of that unit after the reload.
pub const SSHD_OPTION_NEEDS_RELOAD: &str = "sshd_option_needs_reload";

/// The grammar of an sshd option's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshdGrammar {
    /// A decimal integer in `min..=max`, without sign, unit or leading
    /// zero.
    Integer {
        /// Smallest value.
        min: u32,
        /// Largest value.
        max: u32,
    },
    /// `MaxStartups`: `n`, or `start:rate:full` with `start <= full`;
    /// `n`, `start` and `full` in 1 to 1000, `rate` (a percentage) in
    /// 1 to 100.
    MaxStartups,
    /// Exactly one of these words.
    OneOf(&'static [&'static str]),
    /// `-` and a comma-separated list of 1 to [`MAX_REMOVED_NAMES`]
    /// distinct names, each from this list of weak algorithms: remove
    /// them from the default set. Since only weak names can be removed,
    /// the strong defaults always remain.
    Remove(&'static [&'static str]),
}

/// Most algorithm names one `-` value may remove.
pub const MAX_REMOVED_NAMES: usize = 16;

/// One sshd option pezate may set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshdEntry {
    /// The option, as sshd_config(5) spells it.
    pub key: &'static str,
    /// Its values.
    pub grammar: SshdGrammar,
}

/// Ciphers affected by Terrapin (CVE-2023-48795) or otherwise weak:
/// ChaCha20-Poly1305 and the CBC modes.
pub const WEAK_CIPHERS: &[&str] = &[
    "chacha20-poly1305@openssh.com",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "3des-cbc",
];

/// MACs affected by Terrapin (the encrypt-then-MAC ones) or otherwise
/// weak (SHA-1, 64-bit tags). Removing all of them leaves
/// `hmac-sha2-256`, `hmac-sha2-512` and `umac-128@openssh.com`.
pub const WEAK_MACS: &[&str] = &[
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "umac-64-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "umac-64@openssh.com",
    "hmac-sha1",
];

/// Key exchanges using SHA-1.
pub const WEAK_KEX: &[&str] = &[
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
];

/// The sshd options pezate may set, and their values.
pub const SSHD_TABLE: &[SshdEntry] = &[
    // CVE-2024-6387 (regreSSHion): `0` closes the window until the patch,
    // at the cost of making MaxStartups exhaustion easier.
    SshdEntry {
        key: "LoginGraceTime",
        grammar: SshdGrammar::Integer { min: 0, max: 600 },
    },
    SshdEntry {
        key: "MaxStartups",
        grammar: SshdGrammar::MaxStartups,
    },
    SshdEntry {
        key: "MaxAuthTries",
        grammar: SshdGrammar::Integer { min: 1, max: 6 },
    },
    // Not `no`: that locks out administrators who log in as root with a
    // key.
    SshdEntry {
        key: "PermitRootLogin",
        grammar: SshdGrammar::OneOf(&["prohibit-password"]),
    },
    SshdEntry {
        key: "X11Forwarding",
        grammar: SshdGrammar::OneOf(&["no"]),
    },
    SshdEntry {
        key: "AllowTcpForwarding",
        grammar: SshdGrammar::OneOf(&["no"]),
    },
    SshdEntry {
        key: "AllowAgentForwarding",
        grammar: SshdGrammar::OneOf(&["no"]),
    },
    SshdEntry {
        key: "AllowStreamLocalForwarding",
        grammar: SshdGrammar::OneOf(&["no"]),
    },
    SshdEntry {
        key: "PermitTunnel",
        grammar: SshdGrammar::OneOf(&["no"]),
    },
    SshdEntry {
        key: "Ciphers",
        grammar: SshdGrammar::Remove(WEAK_CIPHERS),
    },
    SshdEntry {
        key: "MACs",
        grammar: SshdGrammar::Remove(WEAK_MACS),
    },
    SshdEntry {
        key: "KexAlgorithms",
        grammar: SshdGrammar::Remove(WEAK_KEX),
    },
];

/// One kernel parameter pezate may set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysctlEntry {
    /// The parameter, dotted (`kernel.kptr_restrict`).
    pub key: &'static str,
    /// The values a step may set. Each can be set back without a reboot.
    pub allowed: &'static [&'static str],
    /// Every known value, from the weakest to the strictest, to tell
    /// whether a new value is stricter than the current one. Includes
    /// [`SysctlEntry::allowed`].
    pub order: &'static [&'static str],
}

impl SysctlEntry {
    /// Whether `new` is strictly stricter than `current`: `None` when
    /// either is not a known value of this key (then it cannot be told,
    /// and a caller refuses).
    pub fn stricter(&self, current: &str, new: &str) -> Option<bool> {
        let rank = |v: &str| self.order.iter().position(|o| *o == v);
        Some(rank(new)? > rank(current)?)
    }
}

/// The kernel parameters pezate may set, and their values.
pub const SYSCTL_TABLE: &[SysctlEntry] = &[
    // Not 1: 1 cannot be set back before a reboot.
    SysctlEntry {
        key: "kernel.unprivileged_bpf_disabled",
        allowed: &["2"],
        order: &["0", "2", "1"],
    },
    // Debian's kernels only.
    SysctlEntry {
        key: "kernel.unprivileged_userns_clone",
        allowed: &["0"],
        order: &["1", "0"],
    },
    // Ubuntu's kernels only.
    SysctlEntry {
        key: "kernel.apparmor_restrict_unprivileged_userns",
        allowed: &["1"],
        order: &["0", "1"],
    },
    SysctlEntry {
        key: "kernel.kptr_restrict",
        allowed: &["1", "2"],
        order: &["0", "1", "2"],
    },
    SysctlEntry {
        key: "kernel.dmesg_restrict",
        allowed: &["1"],
        order: &["0", "1"],
    },
    // Not 3: 3 cannot be set back before a reboot.
    SysctlEntry {
        key: "kernel.yama.ptrace_scope",
        allowed: &["1", "2"],
        order: &["0", "1", "2", "3"],
    },
    // 3 is a Debian addition.
    SysctlEntry {
        key: "kernel.perf_event_paranoid",
        allowed: &["2", "3"],
        order: &["-1", "0", "1", "2", "3"],
    },
    SysctlEntry {
        key: "vm.unprivileged_userfaultfd",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.core.bpf_jit_harden",
        allowed: &["2"],
        order: &["0", "1", "2"],
    },
    SysctlEntry {
        key: "net.ipv4.conf.all.accept_redirects",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv4.conf.default.accept_redirects",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv4.conf.all.send_redirects",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv4.conf.default.send_redirects",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv4.conf.all.accept_source_route",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv4.conf.default.accept_source_route",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv6.conf.all.accept_redirects",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv6.conf.default.accept_redirects",
        allowed: &["0"],
        order: &["1", "0"],
    },
    SysctlEntry {
        key: "net.ipv4.tcp_syncookies",
        allowed: &["1"],
        order: &["0", "1"],
    },
    SysctlEntry {
        key: "fs.protected_symlinks",
        allowed: &["1"],
        order: &["0", "1"],
    },
    SysctlEntry {
        key: "fs.protected_hardlinks",
        allowed: &["1"],
        order: &["0", "1"],
    },
    SysctlEntry {
        key: "fs.protected_fifos",
        allowed: &["1", "2"],
        order: &["0", "1", "2"],
    },
    SysctlEntry {
        key: "fs.protected_regular",
        allowed: &["1", "2"],
        order: &["0", "1", "2"],
    },
    // 1 dumps everything, 2 only readable by root, 0 nothing.
    SysctlEntry {
        key: "fs.suid_dumpable",
        allowed: &["0"],
        order: &["1", "2", "0"],
    },
];

/// The kernel modules pezate may keep from loading: rarely used network
/// protocols and file systems with a history of flaws. Nothing needed to
/// boot, nothing in a usual initramfs, not `squashfs` (snaps), not
/// `nf_tables` (the firewall), not `usb_storage`. Some (`can`, `sctp`,
/// `udf`) have users: the administrator chooses.
pub const MODULE_TABLE: &[&str] = &[
    "dccp",
    "sctp",
    "rds",
    "tipc",
    "n_hdlc",
    "ksmbd",
    "cramfs",
    "freevxfs",
    "jffs2",
    "hfs",
    "hfsplus",
    "udf",
    "vivid",
    "atm",
    "ax25",
    "netrom",
    "rose",
    "x25",
    "appletalk",
    "can",
];

/// The table entry for an sshd option, by its exact spelling.
pub fn sshd_entry(key: &str) -> Option<&'static SshdEntry> {
    SSHD_TABLE.iter().find(|e| e.key == key)
}

/// The table entry for a kernel parameter, by its exact spelling.
pub fn sysctl_entry(key: &str) -> Option<&'static SysctlEntry> {
    SYSCTL_TABLE.iter().find(|e| e.key == key)
}

/// Whether `module` is in [`MODULE_TABLE`], by its exact spelling.
pub fn is_blockable_module(module: &str) -> bool {
    MODULE_TABLE.contains(&module)
}

/// 1 to [`MAX_FIXED_VALUE`] bytes of ASCII letters, digits and
/// `-` `.` `,` `:` `@` `_`. No space, `#`, `%`, quote, backslash, line
/// break, control character or NUL can reach a grammar, so a value can
/// never add a line, a comment, a token or another keyword to the file.
fn check_alphabet(value: &str) -> Result<(), Error> {
    let ok = !value.is_empty()
        && value.len() <= MAX_FIXED_VALUE
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b',' | b':' | b'@' | b'_')
        });
    if ok {
        Ok(())
    } else {
        Err(Error::new(
            BAD_FIXED_VALUE,
            format!("1 to {MAX_FIXED_VALUE} bytes of [A-Za-z0-9-.,:@_]"),
        ))
    }
}

/// A decimal integer without sign or leading zero, at most 4 digits.
fn small_int(s: &str) -> Option<u32> {
    let ok = !s.is_empty()
        && s.len() <= 4
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if ok {
        s.parse().ok()
    } else {
        None
    }
}

fn grammar_ok(grammar: SshdGrammar, value: &str) -> bool {
    match grammar {
        SshdGrammar::Integer { min, max } => {
            small_int(value).is_some_and(|n| (min..=max).contains(&n))
        }
        SshdGrammar::MaxStartups => {
            let in_range = |s: &str, hi: u32| small_int(s).filter(|n| (1..=hi).contains(n));
            let parts: Vec<&str> = value.split(':').collect();
            match parts.as_slice() {
                [n] => in_range(n, 1000).is_some(),
                [a, b, c] => match (in_range(a, 1000), in_range(b, 100), in_range(c, 1000)) {
                    (Some(a), Some(_), Some(c)) => a <= c,
                    _ => false,
                },
                _ => false,
            }
        }
        SshdGrammar::OneOf(words) => words.contains(&value),
        SshdGrammar::Remove(weak) => {
            let Some(list) = value.strip_prefix('-') else {
                return false;
            };
            let names: Vec<&str> = list.split(',').collect();
            names.len() <= MAX_REMOVED_NAMES
                && names.iter().all(|n| weak.contains(n))
                && names
                    .iter()
                    .enumerate()
                    .all(|(i, n)| !names[..i].contains(n))
        }
    }
}

/// Check the key and value of an `sshd_option` step.
pub fn check_sshd_option(key: &str, value: &str) -> Result<(), Error> {
    let entry = sshd_entry(key).ok_or_else(|| {
        Error::new(
            FIXED_KEY_NOT_IN_TABLE,
            "not an sshd option of the fixed table (exact spelling)",
        )
    })?;
    check_alphabet(value)?;
    if grammar_ok(entry.grammar, value) {
        Ok(())
    } else {
        Err(Error::new(
            FIXED_VALUE_NOT_ALLOWED,
            "value not allowed for this sshd option",
        ))
    }
}

/// Check the key and value of a `sysctl` step.
pub fn check_sysctl(key: &str, value: &str) -> Result<(), Error> {
    let entry = sysctl_entry(key).ok_or_else(|| {
        Error::new(
            FIXED_KEY_NOT_IN_TABLE,
            "not a kernel parameter of the fixed table (exact spelling)",
        )
    })?;
    check_alphabet(value)?;
    if entry.allowed.contains(&value) {
        Ok(())
    } else {
        Err(Error::new(
            FIXED_VALUE_NOT_ALLOWED,
            "value not allowed for this kernel parameter",
        ))
    }
}

/// Check the module of a `module_block` step.
pub fn check_module_block(module: &str) -> Result<(), Error> {
    if is_blockable_module(module) {
        Ok(())
    } else {
        Err(Error::new(
            FIXED_KEY_NOT_IN_TABLE,
            "not a module of the fixed table (exact spelling, with _)",
        ))
    }
}

/// The step's shape (V1), for one fixed-operation step.
pub(crate) fn check_step(step: &Step) -> Result<(), Error> {
    match step {
        Step::SshdOption(s) => {
            check_sshd_option(&s.key, &s.value)?;
            check_cve_list(&s.cves)
        }
        Step::Sysctl(s) => {
            check_sysctl(&s.key, &s.value)?;
            check_cve_list(&s.cves)
        }
        Step::ModuleBlock(s) => {
            check_module_block(&s.module)?;
            check_cve_list(&s.cves)
        }
        _ => Ok(()),
    }
}

/// What a fixed-operation step acts on: `(op, key or module)`.
fn target(step: &Step) -> Option<(&'static str, &str)> {
    match step {
        Step::SshdOption(s) => Some(("sshd_option", s.key.as_str())),
        Step::Sysctl(s) => Some(("sysctl", s.key.as_str())),
        Step::ModuleBlock(s) => Some(("module_block", s.module.as_str())),
        _ => None,
    }
}

/// Whether `step` is a fixed operation (`sshd_option`, `sysctl`,
/// `module_block`).
pub fn is_fixed_op(step: &Step) -> bool {
    target(step).is_some()
}

/// The rules over all steps (V1): at most [`MAX_FIXED_STEPS`], each key
/// or module once, and after the last `sshd_option` a reload of an ssh
/// unit followed by a `unit_active` check of the same unit.
pub(crate) fn check_procedure(steps: &[Step]) -> Result<(), Error> {
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let Some(t) = target(step) else {
            continue;
        };
        if seen.len() == MAX_FIXED_STEPS {
            return Err(Error::new(
                TOO_MANY_FIXED_STEPS,
                format!("over {MAX_FIXED_STEPS} fixed-operation steps"),
            )
            .at(i));
        }
        if seen.contains(&t) {
            return Err(Error::new(
                DUPLICATE_FIXED_KEY,
                "the same key or module twice in one procedure",
            )
            .at(i));
        }
        seen.push(t);
    }
    let Some(last) = steps.iter().rposition(|s| matches!(s, Step::SshdOption(_))) else {
        return Ok(());
    };
    let reloaded = steps.iter().enumerate().skip(last + 1).any(|(r, s)| {
        let Step::Unit(u) = s else {
            return false;
        };
        u.action == crate::UnitAction::Reload
            && SSH_UNITS.contains(&u.name.as_str())
            && steps.iter().skip(r + 1).any(|c| {
                matches!(c, Step::Check(c)
                    if c.kind == crate::CheckKind::UnitActive
                        && c.name.as_deref() == Some(u.name.as_str()))
            })
    });
    if reloaded {
        Ok(())
    } else {
        Err(Error::new(
            SSHD_OPTION_NEEDS_RELOAD,
            "after the last sshd_option: reload ssh.service or sshd.service, then a \
             unit_active check of it",
        )
        .at(last))
    }
}

#[cfg(test)]
#[path = "fixed_tests.rs"]
mod tests;
