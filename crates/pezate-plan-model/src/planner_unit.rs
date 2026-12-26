// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The planner's packaged network restrictions, and the environment
//! variables that would change whom it trusts over TLS, held once.
//!
//! `packaging/systemd/pezated-plan.service` sets `IPAddressDeny=` and
//! `IPAddressAllow=` to exactly these words (the packaging test checks the
//! unit's lines against them), and `pezate status` compares the values in
//! effect, as `systemctl show` gives them, with the same set: when they
//! differ (a drop-in widened or cleared them) it warns
//! `planner_network_rules_changed`. Changing the unit means changing this
//! file, so an upgraded package never warns about its own lines.
//!
//! [`is_tls_env_name`] is the one rule for the environment: the planner
//! refuses to use the AI endpoint when its own process environment holds
//! such a name (`ai_tls_env_set`), and `pezate status` warns when the
//! unit's `Environment=` sets one (`planner_tls_env_set`).

/// The planner's unit.
pub const PLANNER_UNIT: &str = "pezated-plan.service";

/// The words of the unit's one `IPAddressDeny=` line, in order: the
/// symbolic names `localhost`, `link-local` and `multicast`, then
/// prefixes. `fe80::/10` is in full because systemd's `link-local` covers
/// only `fe80::/64` of IPv6.
pub const IP_ADDRESS_DENY: &[&str] = &[
    "localhost",
    "link-local",
    "multicast",
    "0.0.0.0/8",
    "240.0.0.0/4",
    "::/128",
    "fd00:ec2::254/128",
    "169.254.169.254/32",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
];

/// The words of the unit's one `IPAddressAllow=` line: the
/// systemd-resolved stub, for name resolution only.
pub const IP_ADDRESS_ALLOW: &[&str] = &["127.0.0.53/32"];

/// Every variable that openssl-env(7) lists: some change which certificate
/// authorities OpenSSL trusts, which configuration, providers or engines
/// it loads, or where it writes the session secrets; the rest are for
/// features the planner does not use, and are refused all the same, as
/// refusing them loses nothing. Proxy variables are not here because the
/// planner's client never reads them. Every name starting
/// with [`TLS_ENV_PREFIXES`] counts as well, so a later variable of the
/// same families is refused without a change here.
pub const TLS_ENV_NAMES: &[&str] = &[
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "OPENSSL_ENGINES",
    "SSLKEYLOGFILE",
    "CTLOG_FILE",
    "RANDFILE",
    "QLOGDIR",
    "OSSL_QFILTER",
];

/// Prefixes of names that count as [`TLS_ENV_NAMES`].
pub const TLS_ENV_PREFIXES: &[&str] = &["SSL_", "OPENSSL_"];

/// Whether `name`, an environment variable's name, is one of
/// [`TLS_ENV_NAMES`] or starts with one of [`TLS_ENV_PREFIXES`]. Case
/// matters, as for OpenSSL.
pub fn is_tls_env_name(name: &[u8]) -> bool {
    TLS_ENV_NAMES.iter().any(|n| name == n.as_bytes())
        || TLS_ENV_PREFIXES
            .iter()
            .any(|p| name.starts_with(p.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_are_plain_ascii_and_unique() {
        for list in [IP_ADDRESS_DENY, IP_ADDRESS_ALLOW] {
            for (i, w) in list.iter().enumerate() {
                assert!(!list[..i].contains(w), "{w}");
                assert!(!w.is_empty());
                assert!(w.bytes().all(|b| b.is_ascii_graphic()), "{w}");
            }
        }
        assert!(IP_ADDRESS_DENY.contains(&"fe80::/10"));
        assert!(!IP_ADDRESS_DENY.contains(&"any"));
    }

    #[test]
    fn tls_names_are_the_documented_ones_and_their_families() {
        for n in TLS_ENV_NAMES {
            assert!(is_tls_env_name(n.as_bytes()), "{n}");
        }
        for n in [
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "OPENSSL_CONF",
            "OPENSSL_CONF_INCLUDE",
            "OPENSSL_MODULES",
            "OPENSSL_ENGINES",
            "OPENSSL_ia32cap",
            "SSLKEYLOGFILE",
            "SSL_",
        ] {
            assert!(is_tls_env_name(n.as_bytes()), "{n}");
        }
        for n in [
            "",
            "LANG",
            "PATH",
            "MY_SSL_X",
            "XOPENSSL_CONF",
            "ssl_cert_file",
            "SSL",
            "OPENSSL",
            "SSLKEYLOGFILE2",
            "CREDENTIALS_DIRECTORY",
        ] {
            assert!(!is_tls_env_name(n.as_bytes()), "{n}");
        }
    }
}
