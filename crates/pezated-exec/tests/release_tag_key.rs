// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The release tag signing key: keys/release-tag-key.asc holds one public
//! key and no secret key, SECURITY.md names exactly one fingerprint for it
//! in "Release tag signing key", and that fingerprint is the one of the
//! key in the file, computed here from the key packet. INSTALL.md and
//! docs/getting-started.md import the key from that file and no longer
//! hold the placeholder of the import step. The apt repository key is
//! another key: its fingerprint is the same 40 characters in
//! packaging/release-key.fingerprint, SECURITY.md and INSTALL.md.
//!
//! Implements RFC 4880 sections 4.2 (packet headers), 6 (ASCII armor and
//! its CRC-24) and 12.2 (v4 fingerprint), and FIPS 180-4 (SHA-1), from
//! those documents. No outside crate and no gpg are used.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

const KEY: &str = include_str!("../../../keys/release-tag-key.asc");
const SECURITY: &str = include_str!("../../../SECURITY.md");
const INSTALL: &str = include_str!("../../../INSTALL.md");
const GETTING_STARTED: &str = include_str!("../../../docs/getting-started.md");

const REPOSITORY_FINGERPRINT: &str = include_str!("../../../packaging/release-key.fingerprint");

const KEY_PATH: &str = "keys/release-tag-key.asc";
const PLACEHOLDER: &str = "<RELEASE-TAG-KEY-IMPORT-STEP>";

/// SHA-1 (FIPS 180-4 section 6.1).
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn upper_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Standard base64 (RFC 4648 section 4), padding allowed only at the end.
fn base64_decode(text: &str) -> Vec<u8> {
    let value = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {c:#04x}"),
        }
    };
    let trimmed = text.trim_end_matches('=');
    assert!(text.len() - trimmed.len() <= 2, "too much padding");
    let mut out = Vec::new();
    let (mut acc, mut n) = (0u32, 0u32);
    for c in trimmed.bytes() {
        acc = (acc << 6) | value(c);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
            acc &= (1 << n) - 1;
        }
    }
    out
}

/// CRC-24 of the armor checksum (RFC 4880 section 6.1).
fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// The binary packets of the one public key block in `armored`, with
/// the armor checksum checked.
fn dearmor(armored: &str) -> Vec<u8> {
    let mut lines = armored.lines();
    assert_eq!(lines.next(), Some("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    // Armor headers ("Key: value") end with an empty line.
    for l in lines.by_ref() {
        if l.trim().is_empty() {
            break;
        }
        assert!(l.contains(": "), "armor header: {l}");
    }
    let mut body = String::new();
    let mut checksum = None;
    let mut ended = false;
    for l in lines.by_ref() {
        let l = l.trim_end();
        if l == "-----END PGP PUBLIC KEY BLOCK-----" {
            ended = true;
            break;
        }
        if let Some(c) = l.strip_prefix('=') {
            checksum = Some(c.to_string());
        } else {
            assert!(checksum.is_none(), "data after the checksum");
            body.push_str(l);
        }
    }
    assert!(ended, "no end line");
    assert!(
        lines.all(|l| l.trim().is_empty()),
        "text after the key block"
    );
    let data = base64_decode(&body);
    if let Some(c) = checksum {
        let c = base64_decode(&c);
        assert_eq!(c.len(), 3);
        let want = u32::from_be_bytes([0, c[0], c[1], c[2]]);
        assert_eq!(crc24(&data), want, "armor checksum");
    }
    data
}

/// Splits `data` into (tag, body) packets (RFC 4880 section 4.2).
/// Partial body lengths do not occur in a key block and are refused.
fn packets(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let first = data[i];
        assert!(first & 0x80 != 0, "not a packet header at {i}");
        i += 1;
        let (tag, len) = if first & 0x40 != 0 {
            let tag = first & 0x3F;
            let o = data[i];
            match o {
                0..=191 => {
                    i += 1;
                    (tag, usize::from(o))
                }
                192..=223 => {
                    let len = ((usize::from(o) - 192) << 8) + usize::from(data[i + 1]) + 192;
                    i += 2;
                    (tag, len)
                }
                255 => {
                    let len =
                        u32::from_be_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
                    i += 5;
                    (tag, len as usize)
                }
                _ => panic!("partial body length"),
            }
        } else {
            let tag = (first >> 2) & 0x0F;
            match first & 0x03 {
                0 => {
                    i += 1;
                    (tag, usize::from(data[i - 1]))
                }
                1 => {
                    i += 2;
                    (
                        tag,
                        usize::from(u16::from_be_bytes([data[i - 2], data[i - 1]])),
                    )
                }
                2 => {
                    i += 4;
                    let b = &data[i - 4..i];
                    (tag, u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
                }
                _ => panic!("indeterminate length"),
            }
        };
        out.push((tag, &data[i..i + len]));
        i += len;
    }
    out
}

/// The v4 fingerprint of a public key packet body (RFC 4880 section
/// 12.2): SHA-1 over 0x99, the two-octet length and the body.
fn v4_fingerprint(body: &[u8]) -> String {
    assert_eq!(body[0], 4, "not a version 4 key");
    let len = u16::try_from(body.len()).unwrap();
    let mut data = vec![0x99];
    data.extend_from_slice(&len.to_be_bytes());
    data.extend_from_slice(body);
    upper_hex(&sha1(&data))
}

/// The "## Release tag signing key" section of SECURITY.md.
fn security_section() -> &'static str {
    let start = SECURITY
        .find("\n## Release tag signing key\n")
        .expect("SECURITY.md: no \"## Release tag signing key\"");
    let rest = &SECURITY[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |e| e + 3);
    &rest[..end]
}

/// Maximal runs of 0-9 A-F that are exactly 40 long.
fn fingerprints(text: &str) -> Vec<&str> {
    text.split(|c: char| !matches!(c, '0'..='9' | 'A'..='F'))
        .filter(|w| w.len() == 40)
        .collect()
}

#[test]
fn sha1_matches_the_fips_examples() {
    assert_eq!(
        upper_hex(&sha1(b"abc")),
        "A9993E364706816ABA3E25717850C26C9CD0D89D"
    );
    assert_eq!(
        upper_hex(&sha1(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983E441C3BD26EBAAE4AA1F95129E5E54670F1"
    );
    assert_eq!(
        upper_hex(&sha1(b"")),
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
    );
}

#[test]
fn key_file_holds_one_public_key_and_no_secret_key() {
    let data = dearmor(KEY);
    let p = packets(&data);
    assert_eq!(p[0].0, 6, "the first packet is not a public key");
    assert_eq!(
        p.iter().filter(|(t, _)| *t == 6).count(),
        1,
        "one primary key"
    );
    // 5 secret key, 7 secret subkey, 14 public subkey.
    for (tag, _) in &p {
        assert!(
            ![5, 7, 14].contains(tag),
            "packet tag {tag} in the key file"
        );
    }
    // Algorithm 22 (EdDSA) after the version and the creation time.
    assert_eq!(p[0].1[5], 22, "not an EdDSA key");
    assert!(p.iter().any(|(t, _)| *t == 13), "no user ID");
    assert!(p.iter().any(|(t, _)| *t == 2), "no self-signature");
}

#[test]
fn security_md_names_the_fingerprint_of_the_key_file() {
    let section = security_section();
    let found = fingerprints(section);
    assert_eq!(found.len(), 1, "SECURITY.md: {found:?}");
    let data = dearmor(KEY);
    let key = packets(&data)[0].1;
    assert_eq!(found[0], v4_fingerprint(key));
    assert!(section.contains(&format!("[{KEY_PATH}]({KEY_PATH})")));
    assert!(section.contains("From v0.5.1, the first release, release tags are signed"));
    assert!(section.contains("ed25519"));
    assert!(section.contains("2028-12-05"));
    assert!(section.contains("outside this\nrepository"));
    // The repository signing key has its own section and another value.
    assert_ne!(found[0], REPOSITORY_FINGERPRINT.trim_end());
}

/// The fingerprint of the apt repository key is one line of 40
/// characters 0-9 A-F in packaging/release-key.fingerprint, the form the
/// release workflow checks, and the same 40 characters are the only
/// fingerprint in "Repository signing key" of SECURITY.md and stand on
/// their own line in INSTALL.md in place of the placeholder.
#[test]
fn repository_key_fingerprint_is_the_same_in_three_places() {
    let fpr = REPOSITORY_FINGERPRINT
        .strip_suffix('\n')
        .expect("packaging/release-key.fingerprint: no final newline");
    assert_eq!(fpr.len(), 40, "{fpr:?}");
    assert!(
        fpr.chars().all(|c| matches!(c, '0'..='9' | 'A'..='F')),
        "{fpr:?}"
    );

    let start = SECURITY
        .find("\n## Repository signing key\n")
        .expect("SECURITY.md: no \"## Repository signing key\"");
    let rest = &SECURITY[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |e| e + 3);
    let section = &rest[..end];
    assert_eq!(fingerprints(section), [fpr], "SECURITY.md");
    assert!(section.contains(&format!("- Fingerprint: `{fpr}`\n")));
    assert!(section.contains("2028-12-25"));
    assert!(section.contains("(INSTALL.md)"));
    assert!(section.contains("outside this repository"));
    // Each key is named once, in its own section.
    assert!(start < SECURITY.find("\n## Release tag signing key\n").unwrap());
    assert_eq!(SECURITY.matches(fpr).count(), 1);
    assert_eq!(fingerprints(SECURITY).len(), 2);

    assert!(!INSTALL.contains("<ARCHIVE-KEY-FINGERPRINT>"));
    assert_eq!(fingerprints(INSTALL), [fpr], "INSTALL.md");
    assert!(INSTALL.contains(&format!("\n```\n{fpr}\n```\n")));
}

#[test]
fn guides_import_the_key_from_the_tree() {
    for (name, text, link) in [
        (
            "INSTALL.md",
            INSTALL,
            "(SECURITY.md#release-tag-signing-key)",
        ),
        (
            "docs/getting-started.md",
            GETTING_STARTED,
            "(../SECURITY.md#release-tag-signing-key)",
        ),
    ] {
        assert!(!text.contains(PLACEHOLDER), "{name}: placeholder left");
        assert!(text.contains(link), "{name}: no link to the key");
        let import = text
            .find(&format!("gpg --import {KEY_PATH}\n"))
            .unwrap_or_else(|| panic!("{name}: no import step"));
        let show = text
            .find(&format!("gpg --show-keys {KEY_PATH}"))
            .unwrap_or_else(|| panic!("{name}: no fingerprint step"));
        let verify = text
            .find("git tag -v v")
            .unwrap_or_else(|| panic!("{name}: no git tag -v"));
        assert!(show < import && import < verify, "{name}: order");
    }
    assert!(!GETTING_STARTED.contains("is filled in with the release"));
}
