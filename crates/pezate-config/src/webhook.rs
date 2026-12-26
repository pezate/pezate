// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The webhook's secret files and the rules for its destination.
//!
//! The webhook URL and the signing key are secrets (anyone who knows a
//! Slack webhook URL can post to it; anyone who knows the key can sign),
//! so neither is written in `pezate.toml`. `[notify]` names two files
//! instead, `webhook_url_file` and `webhook_key_file`, which root writes
//! as `root:pezate-notify`, mode 0640 or stricter ([`check_secret_meta`]).
//! This module holds only the rules (no I/O); the files are read by
//! `crate::secret_file` (feature `secret-files`).
//!
//! The URL file holds one line, `https://host[:443]/path`, at most
//! [`MAX_URL`] bytes of printable ASCII without spaces, with no user
//! information and no fragment ([`parse_url`]). Its host must be one of
//! `allowed_hosts`, compared exactly (ASCII case does not matter). The
//! host is a DNS name; an IP literal is accepted only with
//! `allow_private = true` and only when it is a private address
//! ([`check_address`]), since a literal needs no name lookup but its
//! certificate can rarely be checked by name.
//!
//! The key file holds the key as hexadecimal digits (for example the
//! output of `openssl rand -hex 32`), optionally followed by one newline:
//! at least [`MIN_KEY_BYTES`] bytes once decoded ([`parse_key`]). Hex is
//! used rather than raw bytes because the same key must also be given to
//! the receiver, which is easy to copy as text.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The group that may read the secret files; the notifier's own.
pub const NOTIFY_GROUP: &str = "pezate-notify";
/// Default of `notify.webhook_url_file`.
pub const DEFAULT_URL_FILE: &str = "/etc/pezate/notify.d/webhook.url";
/// Default of `notify.webhook_key_file`.
pub const DEFAULT_KEY_FILE: &str = "/etc/pezate/notify.d/webhook.key";
/// Longest webhook URL, in bytes, without the newline.
pub const MAX_URL: usize = 2048;
/// Largest URL file: the URL and one newline.
pub const MAX_URL_FILE_BYTES: u64 = MAX_URL as u64 + 1;
/// Shortest key, in bytes once decoded (`notify_key_too_short` below
/// this).
pub const MIN_KEY_BYTES: usize = 32;
/// Longest key, in bytes once decoded.
pub const MAX_KEY_BYTES: usize = 128;
/// Largest key file: the hex digits and one newline.
pub const MAX_KEY_FILE_BYTES: u64 = 2 * MAX_KEY_BYTES as u64 + 1;
/// Most entries of `notify.allowed_hosts`.
pub const MAX_ALLOWED_HOSTS: usize = 64;
/// Most identifiers of each kind a payload may carry when `notify.include`
/// names that kind. The same
/// cap as the payload's (`pezate_plan_model::notify::MAX_INCLUDED`), which
/// the executor applies when it adds the lists.
pub const MAX_INCLUDED: usize = 32;
/// The only port of a webhook URL.
pub const PORT: u16 = 443;

/// Code of an IP literal where only a name is accepted, or of a host
/// that is a number in another spelling (`127.1`).
pub(crate) const URL_IP_LITERAL: &str = "notify_url_ip_literal";

/// A destination host: a DNS name (ASCII lower case) or an IP address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Host {
    /// A DNS name, in ASCII lower case, without a trailing dot.
    Name(String),
    /// An IPv4 address.
    V4(Ipv4Addr),
    /// An IPv6 address.
    V6(Ipv6Addr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(n) => f.write_str(n),
            Host::V4(a) => write!(f, "{a}"),
            Host::V6(a) => write!(f, "[{a}]"),
        }
    }
}

impl Host {
    /// A host as written in `notify.allowed_hosts`: a DNS name, a dotted
    /// IPv4 address, or an IPv6 address without brackets. `Err` holds a
    /// stable code.
    pub fn parse(s: &str) -> Result<Host, &'static str> {
        if s.contains(':') {
            return s
                .parse::<Ipv6Addr>()
                .map(Host::V6)
                .map_err(|_| "notify_bad_host");
        }
        host_name_or_v4(s)
    }

    /// The IP address, for a literal.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Host::Name(_) => None,
            Host::V4(a) => Some(IpAddr::V4(*a)),
            Host::V6(a) => Some(IpAddr::V6(*a)),
        }
    }
}

/// A name or a dotted IPv4 address (no brackets, no port).
pub(crate) fn host_name_or_v4(s: &str) -> Result<Host, &'static str> {
    if let Ok(a) = s.parse::<Ipv4Addr>() {
        return Ok(Host::V4(a));
    }
    let lower = s.to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 {
        return Err("notify_bad_host");
    }
    let labels: Vec<&str> = lower.split('.').collect();
    for l in &labels {
        let ok = !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        if !ok {
            return Err("notify_bad_host");
        }
    }
    // A last label that is a number makes the whole host an IPv4 address
    // in some other spelling (`127.1`, `0x7f.0.0.1`, `2130706433`): a
    // literal in disguise, never a name.
    let last = labels.last().copied().unwrap_or_default();
    let numeric = last.bytes().all(|c| c.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|h| h.bytes().all(|c| c.is_ascii_hexdigit()));
    if numeric {
        return Err(URL_IP_LITERAL);
    }
    Ok(Host::Name(lower))
}

/// Whether an address may be connected to.
///
/// The tables below were checked against the IANA IPv4 and IPv6
/// Special-Purpose Address Registries as of their "Last Updated" date
/// 2025-10-09. Every block there whose "Globally Reachable" value is
/// False or N/A, or that is not meant as a destination for an HTTPS
/// client, is refused, together with multicast and the cloud metadata
/// addresses. Globally reachable special blocks inside a refused block
/// (the PCP and TURN anycast addresses in 192.0.0.0/24 and the ones in
/// 2001::/23) are refused with it: none of them is a web service.
///
/// Always refused (`notify_address_forbidden`): see [`FORBIDDEN_V4`] and
/// [`FORBIDDEN_V6`] (loopback, link-local with the metadata addresses,
/// "this network", the IETF protocol blocks, documentation,
/// benchmarking, the deprecated 6to4 relay anycast, reserved, broadcast,
/// multicast, the deprecated IPv4-compatible `::/96`, discard and dummy
/// prefixes, the local-use NAT64 prefix `64:ff9b:1::/48`, 6to4
/// `2002::/16` and SRv6 SIDs).
///
/// Refused unless `allow_private` (`notify_address_private`): see
/// [`PRIVATE_V4`] and [`PRIVATE_V6`] (10.0.0.0/8, 172.16.0.0/12,
/// 192.168.0.0/16, 100.64.0.0/10, `fc00::/7` and the old site-local
/// `fec0::/10`). `fd00:ec2::254` inside `fc00::/7` is always refused.
///
/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) and one in the
/// well-known NAT64 prefix `64:ff9b::/96` are checked as their IPv4
/// address: the first is the IPv4 address itself to the socket layer,
/// and the second is translated to exactly that IPv4 address (RFC 6052
/// places it in the last 32 bits). A public address behind NAT64 thus
/// still works on an IPv6-only host. Prefixes that carry an IPv4 address
/// at a place that cannot be known here (`64:ff9b:1::/48`, whose length
/// the operator chooses), or with tunnelling of their own (Teredo
/// `2001::/32`, 6to4 `2002::/16`), are refused whole.
///
/// The notifier checks every resolved address with this before it
/// connects (`pezate-notify`'s webhook channel, and the shared HTTPS
/// client of the fetcher and the analyzer); this crate also uses it for
/// IP literals in the URL and in `notify.allowed_hosts`.
pub fn check_address(ip: IpAddr, allow_private: bool) -> Result<(), &'static str> {
    match ip {
        IpAddr::V4(a) => check_v4(a, allow_private),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return check_v4(v4, allow_private);
            }
            if in_v6(a, NAT64_WELL_KNOWN) {
                let [_, _, _, _, _, _, _, _, _, _, _, _, a0, a1, a2, a3] = a.octets();
                return check_v4(Ipv4Addr::new(a0, a1, a2, a3), allow_private);
            }
            check_v6(a, allow_private)
        }
    }
}

/// An IPv4 block: the first address and the prefix length.
pub type BlockV4 = (Ipv4Addr, u8);
/// An IPv6 block: the first address and the prefix length.
pub type BlockV6 = (Ipv6Addr, u8);

const fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> BlockV4 {
    (Ipv4Addr::new(a, b, c, d), len)
}

const fn v6(s0: u16, s1: u16, s2: u16, s3: u16, s7: u16, len: u8) -> BlockV6 {
    (Ipv6Addr::new(s0, s1, s2, s3, 0, 0, 0, s7), len)
}

/// IPv4 blocks always refused, each with its reason.
pub const FORBIDDEN_V4: &[(BlockV4, &str)] = &[
    (v4(0, 0, 0, 0, 8), "\"this network\" (RFC 791)"),
    (v4(127, 0, 0, 0, 8), "loopback (RFC 1122)"),
    (
        v4(169, 254, 0, 0, 16),
        "link-local, with the metadata address 169.254.169.254 (RFC 3927)",
    ),
    (
        v4(192, 0, 0, 0, 24),
        "IETF protocol assignments, with the PCP and TURN anycast addresses (RFC 6890)",
    ),
    (v4(192, 0, 2, 0, 24), "documentation TEST-NET-1 (RFC 5737)"),
    (
        v4(192, 88, 99, 0, 24),
        "deprecated 6to4 relay anycast (RFC 7526)",
    ),
    (v4(198, 18, 0, 0, 15), "benchmarking (RFC 2544)"),
    (
        v4(198, 51, 100, 0, 24),
        "documentation TEST-NET-2 (RFC 5737)",
    ),
    (
        v4(203, 0, 113, 0, 24),
        "documentation TEST-NET-3 (RFC 5737)",
    ),
    (v4(224, 0, 0, 0, 4), "multicast (RFC 5771)"),
    (
        v4(240, 0, 0, 0, 4),
        "reserved, with the limited broadcast address (RFC 1112, RFC 919)",
    ),
];

/// IPv4 blocks refused unless private addresses are allowed.
pub const PRIVATE_V4: &[(BlockV4, &str)] = &[
    (v4(10, 0, 0, 0, 8), "private use (RFC 1918)"),
    (v4(100, 64, 0, 0, 10), "shared address space (RFC 6598)"),
    (v4(172, 16, 0, 0, 12), "private use (RFC 1918)"),
    (v4(192, 168, 0, 0, 16), "private use (RFC 1918)"),
];

/// The well-known NAT64 prefix (RFC 6052), checked as its IPv4 address.
const NAT64_WELL_KNOWN: BlockV6 = v6(0x64, 0xff9b, 0, 0, 0, 96);

/// IPv6 blocks always refused, each with its reason. IPv4-mapped
/// addresses and the well-known NAT64 prefix never reach this table.
pub const FORBIDDEN_V6: &[(BlockV6, &str)] = &[
    (
        v6(0, 0, 0, 0, 0, 96),
        "unspecified, loopback and deprecated IPv4-compatible (RFC 4291)",
    ),
    (v6(0x64, 0xff9b, 1, 0, 0, 48), "local-use NAT64 (RFC 8215)"),
    (
        v6(0x100, 0, 0, 0, 0, 63),
        "discard-only and dummy prefixes (RFC 6666, RFC 9780)",
    ),
    (
        v6(0x2001, 0, 0, 0, 0, 23),
        "IETF protocol assignments, with Teredo, benchmarking, ORCHID and anycast (RFC 2928)",
    ),
    (v6(0x2001, 0xdb8, 0, 0, 0, 32), "documentation (RFC 3849)"),
    (v6(0x2002, 0, 0, 0, 0, 16), "6to4 (RFC 3056)"),
    (v6(0x3fff, 0, 0, 0, 0, 20), "documentation (RFC 9637)"),
    (v6(0x5f00, 0, 0, 0, 0, 16), "SRv6 SIDs (RFC 9602)"),
    (
        v6(0xfd00, 0xec2, 0, 0, 0x254, 128),
        "cloud instance metadata address",
    ),
    (v6(0xfe80, 0, 0, 0, 0, 10), "link-local (RFC 4291)"),
    (v6(0xff00, 0, 0, 0, 0, 8), "multicast (RFC 4291)"),
];

/// IPv6 blocks refused unless private addresses are allowed.
pub const PRIVATE_V6: &[(BlockV6, &str)] = &[
    (v6(0xfc00, 0, 0, 0, 0, 7), "unique local (RFC 4193)"),
    (
        v6(0xfec0, 0, 0, 0, 0, 10),
        "deprecated site-local (RFC 3879)",
    ),
];

fn in_v4(a: Ipv4Addr, (net, len): BlockV4) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    u32::from(a) & mask == u32::from(net) & mask
}

fn in_v6(a: Ipv6Addr, (net, len): BlockV6) -> bool {
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    u128::from(a) & mask == u128::from(net) & mask
}

fn check_v4(a: Ipv4Addr, allow_private: bool) -> Result<(), &'static str> {
    if FORBIDDEN_V4.iter().any(|&(b, _)| in_v4(a, b)) {
        return Err("notify_address_forbidden");
    }
    if !allow_private && PRIVATE_V4.iter().any(|&(b, _)| in_v4(a, b)) {
        return Err("notify_address_private");
    }
    Ok(())
}

fn check_v6(a: Ipv6Addr, allow_private: bool) -> Result<(), &'static str> {
    if FORBIDDEN_V6.iter().any(|&(b, _)| in_v6(a, b)) {
        return Err("notify_address_forbidden");
    }
    if !allow_private && PRIVATE_V6.iter().any(|&(b, _)| in_v6(a, b)) {
        return Err("notify_address_private");
    }
    Ok(())
}

/// Whether `ip` is in one of the private ranges of [`check_address`].
fn is_private(ip: IpAddr) -> bool {
    check_address(ip, false) == Err("notify_address_private")
}

/// A checked webhook URL.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookUrl {
    /// The host, one of `allowed_hosts`.
    pub host: Host,
    /// The request target: the path (at least `/`) and the query, if any.
    pub target: String,
}

/// The URL is a secret: only the host is shown.
impl fmt::Debug for WebhookUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookUrl")
            .field("host", &self.host)
            .field("target", &"<hidden>")
            .finish()
    }
}

/// Strip one trailing newline; any other line break (LF or CR) is `bad`.
/// The rule of every one-line secret file: the webhook's URL and key here,
/// and the planner's model API key.
pub fn one_line<'a>(bytes: &'a [u8], bad: &'static str) -> Result<&'a [u8], &'static str> {
    let b = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if b.contains(&b'\n') || b.contains(&b'\r') {
        return Err(bad);
    }
    Ok(b)
}

/// Parse and check the content of the URL file. `Err` holds a stable
/// code:
///
/// - `notify_url_not_one_line`: a line break other than one at the end;
/// - `notify_url_empty`, `notify_url_too_long` (over [`MAX_URL`] bytes);
/// - `notify_url_bad_char`: anything but printable ASCII without spaces;
/// - `notify_url_not_https`: not `https://` (lower case);
/// - `notify_url_fragment`: a `#`;
/// - `notify_url_userinfo`: a `@` before the path;
/// - `notify_url_port`: a port other than 443, or an empty one;
/// - `notify_bad_host`: no host, or one that is not a DNS name or an IP
///   literal;
/// - `notify_url_ip_literal`: an IP literal (or a number spelt as a
///   host) while `allow_private` is false, or a public one;
/// - `notify_address_forbidden`: a literal that is never allowed;
/// - `notify_host_not_allowed`: the host is not in `allowed`.
pub fn parse_url(
    bytes: &[u8],
    allowed: &[Host],
    allow_private: bool,
) -> Result<WebhookUrl, &'static str> {
    let b = one_line(bytes, "notify_url_not_one_line")?;
    if b.is_empty() {
        return Err("notify_url_empty");
    }
    if b.len() > MAX_URL {
        return Err("notify_url_too_long");
    }
    if !b.iter().all(|c| (0x21..=0x7e).contains(c)) {
        return Err("notify_url_bad_char");
    }
    // Only printable ASCII is left, so this cannot fail.
    let s = std::str::from_utf8(b).map_err(|_| "notify_url_bad_char")?;
    let rest = s.strip_prefix("https://").ok_or("notify_url_not_https")?;
    if rest.contains('#') {
        return Err("notify_url_fragment");
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err("notify_url_userinfo");
    }
    let target = if tail.starts_with('?') || tail.is_empty() {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    let (host_text, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (inside, after) = v6.split_once(']').ok_or("notify_bad_host")?;
        if after.is_empty() {
            (inside, None)
        } else {
            let p = after.strip_prefix(':').ok_or("notify_bad_host")?;
            (inside, Some(p))
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if port.is_some_and(|p| p != "443") {
        return Err("notify_url_port");
    }
    let host = if authority.starts_with('[') {
        host_text
            .parse::<Ipv6Addr>()
            .map(Host::V6)
            .map_err(|_| "notify_bad_host")?
    } else {
        host_name_or_v4(host_text)?
    };
    if let Some(ip) = host.ip() {
        if !allow_private {
            return Err(URL_IP_LITERAL);
        }
        check_address(ip, true)?;
        if !is_private(ip) {
            return Err(URL_IP_LITERAL);
        }
    }
    if !allowed.contains(&host) {
        return Err("notify_host_not_allowed");
    }
    Ok(WebhookUrl { host, target })
}

/// The webhook's signing key. Its bytes are never shown.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookKey(Vec<u8>);

impl WebhookKey {
    /// The key.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for WebhookKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WebhookKey(<{} bytes>)", self.0.len())
    }
}

/// Parse the content of the key file: hexadecimal digits (either case),
/// optionally followed by one newline. `Err` holds a stable code:
/// `notify_key_invalid` (a non-hex character, an odd number of digits,
/// another line break), `notify_key_too_short` (fewer than
/// [`MIN_KEY_BYTES`] bytes, also an empty file), `notify_key_too_long`
/// (more than [`MAX_KEY_BYTES`]).
pub fn parse_key(bytes: &[u8]) -> Result<WebhookKey, &'static str> {
    let b = one_line(bytes, "notify_key_invalid")?;
    if !b.iter().all(u8::is_ascii_hexdigit) || b.len() % 2 != 0 {
        return Err("notify_key_invalid");
    }
    let n = b.len() / 2;
    if n < MIN_KEY_BYTES {
        return Err("notify_key_too_short");
    }
    if n > MAX_KEY_BYTES {
        return Err("notify_key_too_long");
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    };
    Ok(WebhookKey(
        b.chunks_exact(2)
            .map(|p| (nibble(p[0]) << 4) | nibble(p[1]))
            .collect(),
    ))
}

/// The checked webhook: where it goes and how it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Webhook {
    /// The destination.
    pub url: WebhookUrl,
    /// The signing key.
    pub key: WebhookKey,
}

/// Owner, group and mode of a secret file:
/// owned by `owner` (`wrong_owner`), mode 0640 or stricter, with no
/// set-id, sticky or execute bit (`secret_file_too_open`), and group
/// exactly `group`, the notifier's (`secret_file_wrong_group`).
///
/// The group must be the notifier's, not also 0: the notifier reads the
/// files through its group, and any other group would let its members
/// read the secret.
pub fn check_secret_meta(
    uid: u32,
    gid: u32,
    mode: u32,
    owner: u32,
    group: u32,
) -> Result<(), &'static str> {
    if uid != owner {
        return Err("wrong_owner");
    }
    if mode & 0o7777 & !0o640 != 0 {
        return Err("secret_file_too_open");
    }
    if gid != group {
        return Err("secret_file_wrong_group");
    }
    Ok(())
}

/// The gid of `name` in the text of a `group` file (`name:x:gid:members`),
/// if any.
pub fn gid_of(group: &str, name: &str) -> Option<u32> {
    group.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then_some(())?;
        f.next()?;
        f.next()?.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn hosts(list: &[&str]) -> Vec<Host> {
        list.iter().map(|h| Host::parse(h).unwrap()).collect()
    }

    fn url(s: &str) -> Result<WebhookUrl, &'static str> {
        parse_url(s.as_bytes(), &hosts(&["hooks.example.org"]), false)
    }

    #[test]
    fn good_urls() {
        let u = url("https://hooks.example.org/services/T/B/x\n").unwrap();
        assert_eq!(u.host, Host::Name("hooks.example.org".into()));
        assert_eq!(u.target, "/services/T/B/x");
        assert_eq!(url("https://hooks.example.org").unwrap().target, "/");
        assert_eq!(url("https://hooks.example.org:443/a").unwrap().target, "/a");
        assert_eq!(
            url("https://hooks.example.org?a=1").unwrap().target,
            "/?a=1"
        );
        assert_eq!(
            url("https://hooks.example.org/p?token=abc").unwrap().target,
            "/p?token=abc"
        );
        // Compared case-insensitively for ASCII, both ways.
        assert!(url("https://HOOKS.Example.ORG/x").is_ok());
        let upper = hosts(&["Hooks.EXAMPLE.org"]);
        assert!(parse_url(b"https://hooks.example.org/x", &upper, false).is_ok());
    }

    #[test]
    fn the_url_is_not_shown() {
        let u = url("https://hooks.example.org/very-secret").unwrap();
        let shown = format!("{u:?}");
        assert!(!shown.contains("very-secret"), "{shown}");
        assert!(shown.contains("hooks.example.org"));
    }

    #[test]
    fn bad_urls() {
        let long = format!("https://hooks.example.org/{}", "a".repeat(MAX_URL));
        for (bad, code) in [
            ("", "notify_url_empty"),
            ("\n", "notify_url_empty"),
            ("https://hooks.example.org/a\n\n", "notify_url_not_one_line"),
            (
                "https://hooks.example.org/a\nhttps://b/",
                "notify_url_not_one_line",
            ),
            ("https://hooks.example.org/a\r\n", "notify_url_not_one_line"),
            (long.as_str(), "notify_url_too_long"),
            ("https://hooks.example.org/a b", "notify_url_bad_char"),
            ("https://hooks.example.org/\u{e9}", "notify_url_bad_char"),
            ("https://hooks.example.org/\t", "notify_url_bad_char"),
            ("http://hooks.example.org/", "notify_url_not_https"),
            ("HTTPS://hooks.example.org/", "notify_url_not_https"),
            ("hooks.example.org/", "notify_url_not_https"),
            ("https://hooks.example.org/a#frag", "notify_url_fragment"),
            ("https://hooks.example.org#", "notify_url_fragment"),
            ("https://user@hooks.example.org/", "notify_url_userinfo"),
            ("https://user:pw@hooks.example.org/", "notify_url_userinfo"),
            ("https://a@b@hooks.example.org/", "notify_url_userinfo"),
            ("https://hooks.example.org:8443/", "notify_url_port"),
            ("https://hooks.example.org:80/", "notify_url_port"),
            ("https://hooks.example.org:/", "notify_url_port"),
            ("https://hooks.example.org:0443/", "notify_url_port"),
            ("https://hooks.example.org:443:443/", "notify_url_port"),
            ("https:///path", "notify_bad_host"),
            ("https://:443/", "notify_bad_host"),
            ("https://hooks.example.org./", "notify_bad_host"),
            ("https://hooks..example.org/", "notify_bad_host"),
            ("https://-hooks.example.org/", "notify_bad_host"),
            ("https://hooks_x.example.org/", "notify_bad_host"),
            ("https://hooks.example.org\\x/", "notify_bad_host"),
            ("https://[::1/", "notify_bad_host"),
            ("https://[::1]x/", "notify_bad_host"),
            ("https://[fe80::1%25eth0]/", "notify_bad_host"),
            ("https://other.example.org/", "notify_host_not_allowed"),
            ("https://example.org/", "notify_host_not_allowed"),
            ("https://xhooks.example.org/", "notify_host_not_allowed"),
            (
                "https://hooks.example.org.evil.example/",
                "notify_host_not_allowed",
            ),
        ] {
            assert_eq!(url(bad).map(|_| ()), Err(code), "{bad:?}");
        }
    }

    #[test]
    fn ip_literals() {
        // Without allow_private every literal is refused, also when listed.
        let listed = hosts(&["10.1.2.3", "192.168.0.5", "fd12::5", "8.8.8.8"]);
        for bad in [
            "https://10.1.2.3/",
            "https://[fd12::5]/",
            "https://8.8.8.8/",
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/",
        ] {
            assert_eq!(
                parse_url(bad.as_bytes(), &listed, false).map(|_| ()),
                Err("notify_url_ip_literal"),
                "{bad}"
            );
        }
        // Numbers spelt as names are literals in disguise, always refused.
        for bad in [
            "https://127.1/",
            "https://2130706433/",
            "https://0x7f.0.0.1/",
            "https://0x7f000001/",
            "https://hooks.0x/",
            "https://010.1.2.3/",
            "https://a.123/",
        ] {
            for private in [false, true] {
                assert_eq!(
                    parse_url(bad.as_bytes(), &listed, private).map(|_| ()),
                    Err("notify_url_ip_literal"),
                    "{bad} {private}"
                );
            }
        }
        // With allow_private, a listed private literal is accepted.
        for good in [
            "https://10.1.2.3/x",
            "https://192.168.0.5:443/x",
            "https://[fd12::5]/x",
            "https://[fd12::5]:443/x",
        ] {
            assert!(parse_url(good.as_bytes(), &listed, true).is_ok(), "{good}");
        }
        // Not listed.
        assert_eq!(
            parse_url(b"https://10.1.2.4/", &listed, true).map(|_| ()),
            Err("notify_host_not_allowed")
        );
        // A public literal is never accepted: the host must be a name.
        assert_eq!(
            parse_url(b"https://8.8.8.8/", &listed, true).map(|_| ()),
            Err("notify_url_ip_literal")
        );
        // The forbidden ones stay forbidden.
        let all = hosts(&[
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ]);
        for bad in [
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://0.0.0.0/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[fd00:ec2::254]/",
            "https://[::ffff:127.0.0.1]/",
            "https://224.0.0.1/",
            "https://255.255.255.255/",
        ] {
            assert_eq!(
                parse_url(bad.as_bytes(), &all, true).map(|_| ()),
                Err("notify_address_forbidden"),
                "{bad}"
            );
        }
    }

    #[test]
    fn addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for f in [
            "0.1.2.3",
            "127.0.0.1",
            "127.255.0.1",
            "169.254.169.254",
            "224.0.0.251",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
        ] {
            for p in [false, true] {
                assert_eq!(
                    check_address(ip(f), p),
                    Err("notify_address_forbidden"),
                    "{f}"
                );
            }
        }
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "fc00::1",
            "fd12::5",
            "fec0::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            assert_eq!(
                check_address(ip(private), false),
                Err("notify_address_private"),
                "{private}"
            );
            assert_eq!(check_address(ip(private), true), Ok(()), "{private}");
        }
        for public in [
            "8.8.8.8",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "169.253.0.1",
            "2001:200::1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "1.1.1.1",
            "64:ff9b::808:808",
            "::ffff:8.8.8.8",
        ] {
            assert_eq!(check_address(ip(public), false), Ok(()), "{public}");
        }
    }

    /// The blocks added after the check against the IANA special-purpose
    /// registries: the first and the last address of each is refused
    /// whatever `allow_private` says, and so are the same IPv4 addresses
    /// written as IPv4-mapped and well-known NAT64 IPv6 addresses.
    #[test]
    fn registry_blocks() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v4 = [
            ("192.0.0.0", "192.0.0.255"),
            ("192.0.0.9", "192.0.0.10"),
            ("192.0.0.170", "192.0.0.171"),
            ("192.0.2.0", "192.0.2.255"),
            ("192.88.99.0", "192.88.99.255"),
            ("198.18.0.0", "198.19.255.255"),
            ("198.51.100.0", "198.51.100.255"),
            ("203.0.113.0", "203.0.113.255"),
        ];
        let v6 = [
            ("64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"),
            ("100::", "100::1:ffff:ffff:ffff:ffff"),
            ("2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:1::1", "2001:1::3"),
            ("2001:3::", "2001:4:112::1"),
            ("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2002:808:808::1", "2002:a00:1::1"),
            ("3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("5f00::", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ];
        let mut all: Vec<String> = Vec::new();
        for (first, last) in v4 {
            for a in [first, last] {
                all.push(a.to_string());
                all.push(format!("::ffff:{a}"));
                all.push(format!("64:ff9b::{a}"));
            }
        }
        for (first, last) in v6 {
            all.push(first.to_string());
            all.push(last.to_string());
        }
        for a in all {
            for p in [false, true] {
                assert_eq!(
                    check_address(ip(&a), p),
                    Err("notify_address_forbidden"),
                    "{a}"
                );
            }
        }
        // Just outside the added blocks: public.
        for a in [
            "191.255.255.255",
            "192.0.1.0",
            "192.0.3.0",
            "192.88.98.255",
            "192.88.100.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "192.31.196.1",
            "192.175.48.1",
            "64:ff9b:0:1::1",
            "64:ff9b:2::1",
            "100:0:0:2::1",
            "2001:200::1",
            "2001:db7:ffff::1",
            "2001:db9::1",
            "2003::1",
            "2620:4f:8000::1",
            "3fff:1000::1",
            "5eff:ffff::1",
            "5f01::1",
        ] {
            assert_eq!(check_address(ip(a), false), Ok(()), "{a}");
        }
    }

    /// Every block is written in canonical form (no bits set past its
    /// prefix length) with a length that fits, and every table has a
    /// reason for each block.
    #[test]
    fn tables_are_canonical() {
        for &((net, len), why) in FORBIDDEN_V4.iter().chain(PRIVATE_V4) {
            assert!(len <= 32 && !why.is_empty(), "{net}/{len}");
            let host = u32::MAX.checked_shr(u32::from(len)).unwrap_or(0);
            assert_eq!(u32::from(net) & host, 0, "{net}/{len}");
        }
        for &((net, len), why) in FORBIDDEN_V6.iter().chain(PRIVATE_V6) {
            assert!(len <= 128 && !why.is_empty(), "{net}/{len}");
            let host = u128::MAX.checked_shr(u32::from(len)).unwrap_or(0);
            assert_eq!(u128::from(net) & host, 0, "{net}/{len}");
        }
    }

    #[test]
    fn hosts_in_the_config() {
        assert_eq!(
            Host::parse("Hooks.Slack.com"),
            Ok(Host::Name("hooks.slack.com".into()))
        );
        assert_eq!(Host::parse("receiver"), Ok(Host::Name("receiver".into())));
        assert!(matches!(Host::parse("10.0.0.1"), Ok(Host::V4(_))));
        assert!(matches!(Host::parse("fd12::5"), Ok(Host::V6(_))));
        for bad in [
            "",
            "a b",
            "[fd12::5]",
            "*.slack.com",
            "a..b",
            "a.",
            "fd12::5::1",
        ] {
            assert!(Host::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(Host::parse("127.1"), Err("notify_url_ip_literal"));
        assert_eq!(Host::parse(&"a".repeat(64)), Err("notify_bad_host"));
        let long = ["a".repeat(63).as_str(); 4].join(".");
        assert_eq!(long.len(), 255);
        assert_eq!(Host::parse(&long), Err("notify_bad_host"));
    }

    #[test]
    fn keys() {
        let hex32 = "0123456789abcdef".repeat(4);
        let k = parse_key(hex32.as_bytes()).unwrap();
        assert_eq!(k.bytes().len(), 32);
        assert_eq!(&k.bytes()[..2], &[0x01, 0x23]);
        assert_eq!(parse_key(format!("{hex32}\n").as_bytes()).unwrap(), k);
        assert_eq!(parse_key(hex32.to_ascii_uppercase().as_bytes()).unwrap(), k);
        assert_eq!(
            parse_key("ab".repeat(MAX_KEY_BYTES).as_bytes())
                .unwrap()
                .bytes()
                .len(),
            128
        );
        for (bad, code) in [
            (String::new(), "notify_key_too_short"),
            ("\n".to_string(), "notify_key_too_short"),
            ("ab".repeat(31), "notify_key_too_short"),
            ("ab".repeat(MAX_KEY_BYTES + 1), "notify_key_too_long"),
            (format!("{hex32}0"), "notify_key_invalid"),
            (format!("{hex32}\n\n"), "notify_key_invalid"),
            (format!("{hex32}\r\n"), "notify_key_invalid"),
            (format!(" {hex32}"), "notify_key_invalid"),
            ("zz".repeat(32), "notify_key_invalid"),
        ] {
            assert_eq!(parse_key(bad.as_bytes()).map(|_| ()), Err(code), "{bad:?}");
        }
        // The key is never shown.
        let shown = format!("{k:?}");
        assert!(!shown.contains("01") && !shown.contains("23"), "{shown}");
    }

    #[test]
    fn secret_meta() {
        let (root, notify) = (0, 990);
        assert_eq!(
            check_secret_meta(root, notify, 0o100640, root, notify),
            Ok(())
        );
        for mode in [0o600, 0o440, 0o400, 0o040, 0o000] {
            assert_eq!(check_secret_meta(root, notify, mode, root, notify), Ok(()));
        }
        for mode in [
            0o644, 0o660, 0o641, 0o642, 0o740, 0o700, 0o4640, 0o2640, 0o1640, 0o666,
        ] {
            assert_eq!(
                check_secret_meta(root, notify, mode, root, notify),
                Err("secret_file_too_open"),
                "{mode:o}"
            );
        }
        assert_eq!(
            check_secret_meta(1000, notify, 0o640, root, notify),
            Err("wrong_owner")
        );
        for gid in [0, 100, 991] {
            assert_eq!(
                check_secret_meta(root, gid, 0o640, root, notify),
                Err("secret_file_wrong_group"),
                "{gid}"
            );
        }
    }

    #[test]
    fn group_lookup() {
        let g = "root:x:0:\nusers:x:100:a,b\npezate-notify:x:990:\npezate-notify2:x:991:\n";
        assert_eq!(gid_of(g, "pezate-notify"), Some(990));
        assert_eq!(gid_of(g, "root"), Some(0));
        assert_eq!(gid_of(g, "pezate"), None);
        assert_eq!(gid_of("pezate-notify:x:abc:\n", "pezate-notify"), None);
    }
}
