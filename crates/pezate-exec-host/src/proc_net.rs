// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `port` check, read from the kernel's socket tables in `/proc/net`.
//!
//! The executor's unit allows only `AF_UNIX` sockets and denies every IP
//! address, so a check that connected to the port would always fail. The
//! check never connects: it reads `/proc/net/tcp` and `/proc/net/tcp6` and
//! looks for a socket in the LISTEN state on the port. The plan model's
//! `port` check is TCP only, so the UDP tables are not read.
//!
//! Any local address counts: a service bound only to `10.0.0.5:443`, to
//! another loopback address such as `127.0.0.2`, or to a link-local IPv6
//! address listens on its port all the same, and since nothing is
//! connected to there is no reason to ask where a connection would land.
//! The address is still parsed, so that a line not in the kernel's format
//! is refused.
//!
//! The tables are read line by line, so memory stays flat however many
//! sockets the machine has; a busy server's table of tens of thousands of
//! connections is searched to the end, not cut short. The limits
//! ([`MAX_LINE`], [`MAX_LINES`], [`MAX_TOTAL`]) only stop a table that is
//! not the kernel's.
//!
//! A table that cannot be read, is too large or is not in the kernel's
//! format gives a code that is not a check verdict (see
//! `pezate_exec::CHECK_VERDICTS`): the check could not be run, which is not
//! the same as finding the port closed.

use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use pezate_exec::HostError;

/// Where the kernel's socket tables are on a production machine.
pub const PROC_NET: &str = "/proc/net";
/// Longest line of a table, newline included. The kernel's lines are about
/// 150 bytes (IPv4) or 180 (IPv6); a longer one is `proc_net_malformed`.
pub const MAX_LINE: u64 = 512;
/// Most lines read from one table, header included
/// (`proc_net_too_large` beyond).
pub const MAX_LINES: u64 = 2_000_000;
/// Most bytes read from one table (`proc_net_too_large` beyond).
pub const MAX_TOTAL: u64 = 512 * 1024 * 1024;
/// The kernel's `TCP_LISTEN` state, as `/proc/net/tcp` prints it.
const TCP_LISTEN: &str = "0A";

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// Whether a TCP socket listens on `port`, on any local address, reading `tcp` and `tcp6` under
/// `dir` (normally [`PROC_NET`]). A missing `tcp6` (IPv6 disabled) counts
/// as an empty table. Found in either table is enough; otherwise an error
/// reading either table is returned rather than "not listening".
pub fn tcp_listening(dir: &Path, port: u16) -> Result<bool, HostError> {
    let v4 = scan(&dir.join("tcp"), Family::V4, port, false);
    if matches!(v4, Ok(true)) {
        return Ok(true);
    }
    let v6 = scan(&dir.join("tcp6"), Family::V6, port, true)?;
    Ok(v4? || v6)
}

/// Every local TCP port a socket listens on, on any address, from `tcp`
/// and `tcp6` under `dir` (normally [`PROC_NET`]), sorted and without
/// repeats: the baseline and the default port check. A missing `tcp6`
/// counts as an empty table; any other error reading either table is
/// returned (the ports could not be measured). Memory stays bounded by the
/// number of distinct ports (at most 65536), however long the tables.
pub fn tcp_listening_ports(dir: &Path) -> Result<Vec<u16>, HostError> {
    let mut seen = std::collections::BTreeSet::new();
    for (name, family, may_be_missing) in [("tcp", Family::V4, false), ("tcp6", Family::V6, true)] {
        let file = match std::fs::File::open(dir.join(name)) {
            Ok(f) => f,
            Err(e) if may_be_missing && e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(no("proc_net_unreadable")),
        };
        walk(BufReader::new(file), family, LIMITS, |e| {
            if e.state == TCP_LISTEN {
                seen.insert(e.port);
            }
            false
        })?;
    }
    Ok(seen.into_iter().collect())
}

/// Where the kernel's ephemeral port range is on a production machine.
pub const PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// The ephemeral port range in `path` (normally [`PORT_RANGE`]), or
/// [`pezate_exec::DEFAULT_EPHEMERAL_PORTS`] when it cannot be read or is
/// not two ports in order.
pub fn ephemeral_range(path: &Path) -> (u16, u16) {
    let mut text = String::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(64).read_to_string(&mut text));
    match read {
        Ok(_) => parse_port_range(&text).unwrap_or(pezate_exec::DEFAULT_EPHEMERAL_PORTS),
        Err(_) => pezate_exec::DEFAULT_EPHEMERAL_PORTS,
    }
}

/// `"32768\t60999\n"` as the kernel prints it.
fn parse_port_range(text: &str) -> Option<(u16, u16)> {
    let mut f = text.split_ascii_whitespace();
    let num = |s: Option<&str>| {
        s.filter(|s| !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u16>().ok())
    };
    let (lo, hi) = (num(f.next())?, num(f.next())?);
    (f.next().is_none() && lo <= hi).then_some((lo, hi))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

/// Search one table for a listening socket on `port`.
fn scan(path: &Path, family: Family, port: u16, may_be_missing: bool) -> Result<bool, HostError> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if may_be_missing && e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(no("proc_net_unreadable")),
    };
    search(BufReader::new(file), family, port, LIMITS)
}

/// How much of a table is read (the tests use smaller ones).
#[derive(Debug, Clone, Copy)]
struct Limits {
    line: u64,
    lines: u64,
    total: u64,
}

const LIMITS: Limits = Limits {
    line: MAX_LINE,
    lines: MAX_LINES,
    total: MAX_TOTAL,
};

/// Search a table's text, read from `r` one line at a time.
fn search<R: BufRead>(r: R, family: Family, port: u16, limits: Limits) -> Result<bool, HostError> {
    walk(r, family, limits, |e| {
        e.state == TCP_LISTEN && e.port == port
    })
}

/// Read a table's text from `r` one line at a time, handing each entry to
/// `found`; stops with `true` as soon as `found` does, `false` at the end.
fn walk<R: BufRead>(
    mut r: R,
    family: Family,
    limits: Limits,
    mut found: impl FnMut(&Entry<'_>) -> bool,
) -> Result<bool, HostError> {
    let mut line = Vec::new();
    let mut total: u64 = 0;
    let mut count: u64 = 0;
    let mut header = true;
    loop {
        line.clear();
        // One byte more than the longest line, so that a longer one is seen.
        let n = (&mut r)
            .take(limits.line + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| no("proc_net_unreadable"))?;
        if n == 0 {
            return if header {
                Err(no("proc_net_malformed"))
            } else {
                Ok(false)
            };
        }
        if n as u64 > limits.line {
            return Err(no("proc_net_malformed"));
        }
        total += n as u64;
        count += 1;
        if total > limits.total || count > limits.lines {
            return Err(no("proc_net_too_large"));
        }
        let text = std::str::from_utf8(&line).map_err(|_| no("proc_net_malformed"))?;
        if header {
            if !text.contains("local_address") {
                return Err(no("proc_net_malformed"));
            }
            header = false;
            continue;
        }
        if text.trim().is_empty() {
            continue;
        }
        let entry = parse_line(text, family)?;
        if found(&entry) {
            return Ok(true);
        }
    }
}

/// The fields of a table line that the check uses.
#[derive(Debug, PartialEq, Eq)]
struct Entry<'a> {
    port: u16,
    state: &'a str,
}

/// `  sl  local_address rem_address   st ...`, for example
/// `   0: 0100007F:1F90 00000000:0000 0A ...`.
fn parse_line(text: &str, family: Family) -> Result<Entry<'_>, HostError> {
    let bad = || no("proc_net_malformed");
    let mut f = text.split_ascii_whitespace();
    let sl = f.next().ok_or_else(bad)?;
    let local = f.next().ok_or_else(bad)?;
    let _remote = f.next().ok_or_else(bad)?;
    let state = f.next().ok_or_else(bad)?;
    let sl_ok = sl
        .strip_suffix(':')
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if !sl_ok || state.len() != 2 || !is_hex(state) {
        return Err(bad());
    }
    let (addr, port) = local.split_once(':').ok_or_else(bad)?;
    // Parsed only to refuse a line not in the kernel's format.
    parse_addr(addr, family)?;
    Ok(Entry {
        port: parse_port(port)?,
        state,
    })
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Four hex digits, the port in host order as `%04X` prints it.
fn parse_port(s: &str) -> Result<u16, HostError> {
    if s.len() != 4 || !is_hex(s) {
        return Err(no("proc_net_malformed"));
    }
    u16::from_str_radix(s, 16).map_err(|_| no("proc_net_malformed"))
}

/// One 32-bit word of an address: eight hex digits, printed by the kernel
/// as the native-endian value of bytes that are in network order.
fn parse_word(s: &str) -> Result<[u8; 4], HostError> {
    if s.len() != 8 || !is_hex(s) {
        return Err(no("proc_net_malformed"));
    }
    u32::from_str_radix(s, 16)
        .map(u32::to_ne_bytes)
        .map_err(|_| no("proc_net_malformed"))
}

/// An address as `tcp` (8 hex digits) or `tcp6` (32) prints it.
fn parse_addr(s: &str, family: Family) -> Result<IpAddr, HostError> {
    match family {
        Family::V4 => Ok(IpAddr::V4(Ipv4Addr::from(parse_word(s)?))),
        Family::V6 => {
            if s.len() != 32 || !s.is_ascii() {
                return Err(no("proc_net_malformed"));
            }
            let mut b = [0u8; 16];
            for (i, chunk) in b.chunks_exact_mut(4).enumerate() {
                let word = s.get(i * 8..i * 8 + 8).ok_or(no("proc_net_malformed"))?;
                chunk.copy_from_slice(&parse_word(word)?);
            }
            Ok(IpAddr::V6(Ipv6Addr::from(b)))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const V4_HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr \
        tm->when retrnsmt   uid  timeout inode\n";
    const V6_HEAD: &str =
        "  sl  local_address                         remote_address                        \
        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    const TAIL: &str =
        " 00000000:00000000 00:00000000 00000000     0        0 12345 1 0 100 0 0 10 0\n";

    /// An address as the kernel prints it on this machine.
    fn hex(ip: IpAddr) -> String {
        let bytes: Vec<u8> = match ip {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        bytes.chunks_exact(4).fold(String::new(), |mut s, c| {
            use std::fmt::Write;
            let _ = write!(s, "{:08X}", u32::from_ne_bytes([c[0], c[1], c[2], c[3]]));
            s
        })
    }

    fn line(i: usize, ip: &str, port: u16, st: &str) -> String {
        let ip: IpAddr = ip.parse().unwrap();
        let remote = match ip {
            IpAddr::V4(_) => hex(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            IpAddr::V6(_) => hex(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        };
        format!("{i:4}: {}:{port:04X} {remote}:0000 {st}{TAIL}", hex(ip))
    }

    /// A temporary directory, removed with its contents on drop, also when
    /// the test panics.
    struct TmpDir(std::path::PathBuf);

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TmpDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TmpDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    fn dir(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pezate-procnet-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TmpDir(d)
    }

    /// A `/proc/net` with the given IPv4 and IPv6 sockets
    /// (address, port, state); `None` leaves the table out.
    fn tables(
        tag: &str,
        v4: Option<&[(&str, u16, &str)]>,
        v6: Option<&[(&str, u16, &str)]>,
    ) -> TmpDir {
        let d = dir(tag);
        for (name, head, rows) in [("tcp", V4_HEAD, v4), ("tcp6", V6_HEAD, v6)] {
            if let Some(rows) = rows {
                let mut s = head.to_string();
                for (i, (ip, port, st)) in rows.iter().enumerate() {
                    s.push_str(&line(i, ip, *port, st));
                }
                std::fs::write(d.join(name), s).unwrap();
            }
        }
        d
    }

    #[test]
    fn ephemeral_port_ranges() {
        assert_eq!(parse_port_range("32768\t60999\n"), Some((32768, 60999)));
        assert_eq!(parse_port_range("1024 65535"), Some((1024, 65535)));
        for bad in ["", "1", "2 1", "1 2 3", "-1 5", "+1 5", "1 70000", "a b"] {
            assert_eq!(parse_port_range(bad), None, "{bad}");
        }
        let d = dir("range");
        let p = d.join("ip_local_port_range");
        std::fs::write(&p, "40000\t50000\n").unwrap();
        assert_eq!(ephemeral_range(&p), (40000, 50000));
        std::fs::write(&p, "nonsense\n").unwrap();
        assert_eq!(ephemeral_range(&p), (32768, 60999));
        assert_eq!(ephemeral_range(&d.join("missing")), (32768, 60999));
        if Path::new(PORT_RANGE).exists() {
            let (lo, hi) = ephemeral_range(Path::new(PORT_RANGE));
            assert!(lo <= hi);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn listening_ports_are_listed_once_each() {
        let d = tables(
            "list",
            Some(&[
                ("0.0.0.0", 443, "0A"),
                ("127.0.0.1", 22, "0A"),
                ("10.0.0.5", 443, "0A"),
                ("127.0.0.1", 9090, "01"),
            ]),
            Some(&[("::", 22, "0A"), ("::1", 8080, "0A"), ("::1", 5432, "06")]),
        );
        assert_eq!(tcp_listening_ports(&d).unwrap(), vec![22, 443, 8080]);
        // No IPv6: an empty table.
        std::fs::remove_file(d.join("tcp6")).unwrap();
        assert_eq!(tcp_listening_ports(&d).unwrap(), vec![22, 443]);
        // A malformed line, anywhere, or an unreadable table: not measured.
        std::fs::write(d.join("tcp6"), format!("{V6_HEAD}garbage\n")).unwrap();
        assert_eq!(
            tcp_listening_ports(&d).unwrap_err().code,
            "proc_net_malformed"
        );
        std::fs::remove_file(d.join("tcp")).unwrap();
        assert_eq!(
            tcp_listening_ports(&d).unwrap_err().code,
            "proc_net_unreadable"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ipv4_listeners() {
        // Any local address: loopback, wildcard, or a service bound only to
        // one interface (nginx on 10.0.0.5:443).
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.5",
            "127.0.0.2",
            "192.168.1.1",
        ] {
            let d = tables("v4", Some(&[(ip, 443, "0A")]), Some(&[]));
            assert!(tcp_listening(&d, 443).unwrap(), "{ip}");
            assert!(!tcp_listening(&d, 8443).unwrap(), "{ip}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn ipv6_and_mapped_listeners() {
        for ip in [
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
            "::ffff:10.0.0.5",
            "fe80::1",
            "2001:db8::1",
        ] {
            let d = tables("v6", Some(&[]), Some(&[(ip, 443, "0A")]));
            assert!(tcp_listening(&d, 443).unwrap(), "{ip}");
            assert!(!tcp_listening(&d, 8443).unwrap(), "{ip}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn only_the_listen_state_counts() {
        // ESTABLISHED, SYN_SENT, TIME_WAIT, CLOSE, and the UDP "unconnected"
        // 07 (CLOSE for TCP).
        for st in ["01", "02", "06", "07", "08", "0B"] {
            let d = tables(
                "state",
                Some(&[("127.0.0.1", 22, st), ("10.0.0.5", 22, st)]),
                Some(&[("::", 22, st), ("fe80::1", 22, st)]),
            );
            assert!(!tcp_listening(&d, 22).unwrap(), "{st}");
            let _ = std::fs::remove_dir_all(&d);
        }
        // A connection to the port next to a listener on it.
        let d = tables(
            "state-mixed",
            Some(&[("127.0.0.1", 22, "01"), ("10.0.0.5", 22, "0A")]),
            Some(&[]),
        );
        assert!(tcp_listening(&d, 22).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_wrong_port_does_not_count() {
        let d = tables(
            "port",
            Some(&[("127.0.0.1", 8081, "0A"), ("0.0.0.0", 80, "0A")]),
            Some(&[("::", 8443, "0A")]),
        );
        assert!(!tcp_listening(&d, 8080).unwrap());
        assert!(tcp_listening(&d, 8081).unwrap());
        assert!(tcp_listening(&d, 8443).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hex_ports_and_addresses() {
        assert_eq!(parse_port("1F90").unwrap(), 8080);
        assert_eq!(parse_port("1f90").unwrap(), 8080);
        assert_eq!(parse_port("0016").unwrap(), 22);
        assert_eq!(parse_port("FFFF").unwrap(), 65535);
        assert_eq!(parse_port("0000").unwrap(), 0);
        for bad in ["", "16", "01F90", "+1F9", "1G90", " 1F9"] {
            assert!(parse_port(bad).is_err(), "{bad:?}");
        }
        assert!(parse_word("+0000001").is_err());
        // The kernel's text on a little-endian machine (x86-64, arm64).
        #[cfg(target_endian = "little")]
        {
            assert_eq!(
                parse_addr("0100007F", Family::V4).unwrap(),
                "127.0.0.1".parse::<IpAddr>().unwrap()
            );
            assert_eq!(
                parse_addr("00000000000000000000000001000000", Family::V6).unwrap(),
                "::1".parse::<IpAddr>().unwrap()
            );
            assert_eq!(
                parse_addr("0000000000000000FFFF00000100007F", Family::V6).unwrap(),
                "::ffff:127.0.0.1".parse::<IpAddr>().unwrap()
            );
            let e = parse_line(
                "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0 0 1 1",
                Family::V4,
            )
            .unwrap();
            assert_eq!(e.port, 8080);
            assert_eq!(e.state, "0A");
        }
        assert!(parse_addr("0100007F", Family::V6).is_err());
        assert!(parse_addr("00000000000000000000000001000000", Family::V4).is_err());
    }

    #[test]
    fn unreadable_or_malformed_tables_are_not_a_verdict() {
        let verdicts = pezate_exec::CHECK_VERDICTS;
        // No tcp table at all.
        let d = tables("missing", None, Some(&[]));
        let e = tcp_listening(&d, 22).unwrap_err().code;
        assert_eq!(e, "proc_net_unreadable");
        assert!(!verdicts.contains(&e));
        let _ = std::fs::remove_dir_all(&d);
        // A directory where the table should be.
        let d = tables("dir", None, Some(&[]));
        std::fs::create_dir(d.join("tcp")).unwrap();
        assert_eq!(
            tcp_listening(&d, 22).unwrap_err().code,
            "proc_net_unreadable"
        );
        let _ = std::fs::remove_dir_all(&d);
        // tcp6 unreadable: an error, unless tcp already has the port.
        let d = tables("dir6", Some(&[("127.0.0.1", 22, "0A")]), None);
        std::fs::create_dir(d.join("tcp6")).unwrap();
        assert!(tcp_listening(&d, 22).unwrap());
        assert_eq!(
            tcp_listening(&d, 23).unwrap_err().code,
            "proc_net_unreadable"
        );
        let _ = std::fs::remove_dir_all(&d);
        // No tcp6 (IPv6 disabled) is an empty table.
        let d = tables("no6", Some(&[("127.0.0.1", 22, "0A")]), None);
        assert!(tcp_listening(&d, 22).unwrap());
        assert!(!tcp_listening(&d, 23).unwrap());
        let _ = std::fs::remove_dir_all(&d);
        // Malformed text.
        for bad in [
            "",
            "garbage\n",
            &format!("{V4_HEAD}   0: 0100007F 00000000:0000 0A\n"),
            &format!("{V4_HEAD}   0: 0100007F:1F90 00000000:0000\n"),
            &format!("{V4_HEAD}   0: 0100007F:1F90 00000000:0000 XY{TAIL}"),
            &format!("{V4_HEAD}   0: 100007F:1F90 00000000:0000 0A{TAIL}"),
            &format!("{V4_HEAD}   0: 0100007F:+F90 00000000:0000 0A{TAIL}"),
            &format!("{V4_HEAD}   x: 0100007F:1F90 00000000:0000 0A{TAIL}"),
        ] {
            let d = tables("bad", None, Some(&[]));
            std::fs::write(d.join("tcp"), bad).unwrap();
            let e = tcp_listening(&d, 8080).unwrap_err().code;
            assert_eq!(e, "proc_net_malformed", "{bad:?}");
            assert!(!verdicts.contains(&e));
            let _ = std::fs::remove_dir_all(&d);
        }
        let d = tables("bad-utf8", None, Some(&[]));
        std::fs::write(d.join("tcp"), [V4_HEAD.as_bytes(), b"\xff\n"].concat()).unwrap();
        assert_eq!(tcp_listening(&d, 1).unwrap_err().code, "proc_net_malformed");
        let _ = std::fs::remove_dir_all(&d);
    }

    fn table(rows: usize, listener_last: bool) -> String {
        let row = line(0, "10.0.0.1", 1, "01");
        let mut s = V4_HEAD.to_string();
        for _ in 0..rows {
            s.push_str(&row);
        }
        if listener_last {
            s.push_str(&line(0, "10.0.0.5", 8080, "0A"));
        }
        s
    }

    fn search_in(s: &str, limits: Limits) -> Result<bool, HostError> {
        search(BufReader::new(s.as_bytes()), Family::V4, 8080, limits)
    }

    #[test]
    fn a_busy_table_is_searched_to_the_end() {
        // 100,000 connections (about 15 MB) before the listener: far more
        // than fits a small cap, found with the real limits.
        let s = table(100_000, true);
        assert!(s.len() > 4 * 1024 * 1024);
        assert!(search_in(&s, LIMITS).unwrap());
        assert!(!search_in(&table(100_000, false), LIMITS).unwrap());
    }

    #[test]
    fn the_limits() {
        let verdicts = pezate_exec::CHECK_VERDICTS;
        let s = table(9, true);
        let rows = 11; // header, 9 connections, the listener
        let ok = Limits {
            line: MAX_LINE,
            lines: rows,
            total: s.len() as u64,
        };
        assert!(search_in(&s, ok).unwrap());
        // One line or one byte too many.
        for limits in [
            Limits {
                lines: rows - 1,
                ..ok
            },
            Limits {
                total: s.len() as u64 - 1,
                ..ok
            },
        ] {
            let e = search_in(&s, limits).unwrap_err().code;
            assert_eq!(e, "proc_net_too_large");
            assert!(!verdicts.contains(&e));
        }
        // A line longer than MAX_LINE, with or without its newline.
        let long = format!(
            "{V4_HEAD}   0: 0100007F:1F90 00000000:0000 0A{}\n",
            " 0".repeat(300)
        );
        assert!(long.lines().nth(1).unwrap().len() as u64 > MAX_LINE);
        let e = search_in(&long, LIMITS).unwrap_err().code;
        assert_eq!(e, "proc_net_malformed");
        assert!(!verdicts.contains(&e));
        let endless = format!("{V4_HEAD}{}", "0".repeat(10_000));
        assert_eq!(
            search_in(&endless, LIMITS).unwrap_err().code,
            "proc_net_malformed"
        );
        // A line of exactly MAX_LINE bytes is fine.
        let mut exact = "   0: 0100007F:1F90 00000000:0000 0A".to_string();
        while exact.len() < MAX_LINE as usize - 1 {
            exact.push(' ');
        }
        exact.push('\n');
        assert_eq!(exact.len() as u64, MAX_LINE);
        assert!(search_in(&format!("{V4_HEAD}{exact}"), LIMITS).unwrap());
    }

    #[test]
    fn this_machines_tables_if_present() {
        let root = Path::new(PROC_NET);
        if std::fs::File::open(root.join("tcp")).is_err() {
            return;
        }
        let Ok(l) = std::net::TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let port = l.local_addr().unwrap().port();
        assert!(tcp_listening(root, port).unwrap());
    }
}
