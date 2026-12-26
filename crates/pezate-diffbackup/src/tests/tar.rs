// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A small ustar writer for the tests (from the layout pax(1) gives) and
//! the reader's own tests.

use crate::debfile::{normalise, Kind, TarReader, Visitor};

/// One member.
pub struct Member {
    name: String,
    flag: u8,
    data: Vec<u8>,
    gnu: bool,
}

impl Member {
    pub fn file(name: &str, data: &[u8]) -> Member {
        Member {
            name: name.into(),
            flag: b'0',
            data: data.to_vec(),
            gnu: false,
        }
    }

    pub fn dir(name: &str) -> Member {
        Member {
            name: name.into(),
            flag: b'5',
            data: Vec::new(),
            gnu: false,
        }
    }

    fn raw(name: &str, flag: u8, data: &[u8], gnu: bool) -> Member {
        Member {
            name: name.into(),
            flag,
            data: data.to_vec(),
            gnu,
        }
    }
}

fn header(m: &Member) -> [u8; 512] {
    let mut h = [0u8; 512];
    let n = m.name.as_bytes();
    h[..n.len().min(100)].copy_from_slice(&n[..n.len().min(100)]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{:011o}\0", m.data.len()).as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = m.flag;
    if m.gnu {
        h[257..265].copy_from_slice(b"ustar  \0");
    } else {
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
    }
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn push(out: &mut Vec<u8>, m: &Member) {
    out.extend_from_slice(&header(m));
    out.extend_from_slice(&m.data);
    out.resize(out.len().div_ceil(512) * 512, 0);
}

/// An archive of `members`, ended by two zero blocks.
pub fn build(members: &[Member]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in members {
        push(&mut out, m);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

#[derive(Default)]
struct Seen {
    entries: Vec<(String, Kind)>,
    data: Vec<u8>,
}

impl Visitor for Seen {
    fn entry(&mut self, path: &str, kind: Kind) -> bool {
        self.entries.push((path.to_string(), kind));
        true
    }
    fn data(&mut self, chunk: &[u8]) {
        self.data.extend_from_slice(chunk);
    }
}

fn read(bytes: &[u8], chunk: usize) -> Result<Seen, &'static str> {
    let mut s = Seen::default();
    let mut t = TarReader::default();
    for c in bytes.chunks(chunk) {
        t.feed(c, &mut s)?;
    }
    t.finish()?;
    Ok(s)
}

#[test]
fn reads_ustar_and_gnu_long_names() {
    let long = format!("./usr/share/{}/file", "d".repeat(120));
    let mut a = Vec::new();
    push(&mut a, &Member::dir("./etc/"));
    push(&mut a, &Member::file("./etc/a.conf", b"hello"));
    push(
        &mut a,
        &Member::raw("././@LongLink", b'L', format!("{long}\0").as_bytes(), true),
    );
    push(&mut a, &Member::raw("x", b'0', b"long", true));
    push(&mut a, &Member::file("./etc/short", b"p"));
    push(&mut a, &Member::raw("./etc/link", b'2', b"", false));
    a.extend_from_slice(&[0u8; 1024]);
    for chunk in [1, 7, 512, 4096] {
        let s = read(&a, chunk).unwrap();
        let paths: Vec<&str> = s.entries.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec!["/etc", "/etc/a.conf", &long[1..], "/etc/short", "/etc/link"]
        );
        assert_eq!(s.entries[4].1, Kind::Other);
        assert_eq!(s.data, b"hellolongp");
    }
}

#[test]
fn refuses_what_it_does_not_know() {
    let good = build(&[Member::file("./a", b"x")]);
    let mut bad_sum = good.clone();
    bad_sum[0] = b'b';
    assert_eq!(read(&bad_sum, 512).err(), Some("tar_checksum"));
    assert_eq!(read(&good[..700], 512).err(), Some("tar_truncated"));
    let mut after = good.clone();
    after.push(1);
    assert_eq!(read(&after, 512).err(), Some("tar_after_end"));
    let dotdot = build(&[Member::file("./../etc/shadow", b"x")]);
    assert_eq!(read(&dotdot, 512).err(), Some("tar_dotdot"));
    let odd = build(&[Member::raw("./a", b'Z', b"", false)]);
    assert_eq!(read(&odd, 512).err(), Some("tar_type"));
    // No end blocks at all is accepted when the stream stops between
    // members.
    assert!(read(&good[..1024], 512).is_ok());
    assert_eq!(normalise("./etc/x/").unwrap(), "/etc/x");
    assert_eq!(normalise("./").unwrap(), "/");
}

/// One member's header changed by `f`, its checksum made again.
fn patched(m: &Member, f: impl FnOnce(&mut [u8; 512])) -> Vec<u8> {
    let mut h = header(m);
    f(&mut h);
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = h.to_vec();
    out.extend_from_slice(&m.data);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn pax_then_file(records: &str) -> Vec<u8> {
    let mut a = Vec::new();
    push(
        &mut a,
        &Member::raw("PaxHeader", b'x', records.as_bytes(), false),
    );
    push(&mut a, &Member::file("./etc/a", b"x"));
    a.extend_from_slice(&[0u8; 1024]);
    a
}

/// One pax record (pax(1)): "<length> <keyword>=<value>\n", the
/// length counting itself.
fn rec(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    while format!("{len}").len() + body.len() != len {
        len += 1;
    }
    format!("{len}{body}")
}

#[test]
fn every_pax_header_is_refused() {
    assert_eq!(rec("uid", "1000"), "12 uid=1000\n");
    // Even records that would change nothing, even an empty header: a
    // pax header is never read.
    let harmless = rec("mtime", "1795400000.000000001") + &rec("uid", "1000");
    for records in [
        harmless,
        rec("path", "/usr/share/doc/a"),
        rec("path", "./boot/vmlinuz"),
        String::new(),
    ] {
        assert_eq!(
            read(&pax_then_file(&records), 512).err(),
            Some("tar_pax_refused"),
            "{records:?}"
        );
        let g = build(&[
            Member::raw("g", b'g', records.as_bytes(), false),
            Member::file("./a", b"x"),
        ]);
        assert_eq!(read(&g, 512).err(), Some("tar_pax_refused"), "{records:?}");
    }
    // A pax header between a long name and its member: refused too.
    let mut a = Vec::new();
    push(
        &mut a,
        &Member::raw("././@LongLink", b'L', b"./boot/vmlinuz\0", true),
    );
    push(
        &mut a,
        &Member::raw("PaxHeader", b'x', rec("path", "/usr/a").as_bytes(), false),
    );
    push(&mut a, &Member::file("./usr/a", b"x"));
    a.extend_from_slice(&[0u8; 1024]);
    assert_eq!(read(&a, 1).err(), Some("tar_pax_refused"));
}

#[test]
fn members_other_than_files_carry_no_bytes() {
    for flag in *b"123456" {
        let m = Member::raw("./boot/vmlinuz", flag, b"hidden", false);
        assert_eq!(
            read(&build(&[m]), 512).err(),
            Some("tar_size_not_file"),
            "{flag}"
        );
    }
    // A name with a control character.
    let m = Member::file("./etc/a\u{1b}b", b"x");
    assert_eq!(read(&build(&[m]), 512).err(), Some("tar_name"));
    assert_eq!(normalise("/etc/\u{7f}").err(), Some("tar_name"));
}

#[test]
fn numbers_in_octal_and_base_256() {
    let m = Member::file("./a", b"hello");
    // Base-256 (a first byte of 0x80): the same size.
    let b256 = patched(&m, |h| {
        h[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
    });
    assert_eq!(read(&b256, 512).unwrap().data, b"hello");
    // A negative base-256 number.
    let neg = patched(&m, |h| {
        h[124..136].copy_from_slice(&[0xff; 12]);
    });
    assert_eq!(read(&neg, 512).err(), Some("tar_number"));
    // Leading spaces and a trailing space or NUL are accepted; a space
    // between two digits is not.
    let lead = patched(&m, |h| h[124..136].copy_from_slice(b"         5 \0"));
    assert_eq!(read(&lead, 512).unwrap().data, b"hello");
    let inner = patched(&m, |h| h[124..136].copy_from_slice(b"0000000 005\0"));
    assert_eq!(read(&inner, 512).err(), Some("tar_number"));
    let junk = patched(&m, |h| h[124..136].copy_from_slice(b"00000000005x"));
    assert_eq!(read(&junk, 512).err(), Some("tar_number"));
    // Base-256 that does not fit in 64 bits.
    let huge = patched(&m, |h| {
        h[124..136].copy_from_slice(&[0x80, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    });
    assert_eq!(read(&huge, 512).err(), Some("tar_size"));
}
