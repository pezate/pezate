// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! gzip files built byte by byte for the tests, from RFC 1952 (header,
//! trailer, and CRC-32 as its section 8 describes) around a deflate body
//! that is either stored blocks written by hand from RFC 1951 3.2.4 or
//! one that `flate2` produced.

use std::io::Write;

/// CRC-32 as RFC 1952 section 8 gives it (reflected, 0xedb88320).
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for b in data {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
        }
    }
    c ^ 0xffff_ffff
}

/// A member header (RFC 1952 2.3): ID1 ID2 CM=8 FLG, MTIME 0, XFL 0,
/// OS 3 (Unix), then `extra` (the optional fields FLG announces).
pub fn header(flg: u8, extra: &[u8]) -> Vec<u8> {
    let mut h = vec![0x1f, 0x8b, 8, flg, 0, 0, 0, 0, 0, 3];
    h.extend_from_slice(extra);
    h
}

/// The trailer: CRC32 then ISIZE, least significant byte first.
pub fn trailer(data: &[u8]) -> Vec<u8> {
    let mut t = crc32(data).to_le_bytes().to_vec();
    t.extend_from_slice(&(data.len() as u32).to_le_bytes());
    t
}

/// Deflate stored blocks (RFC 1951 3.2.4): each a byte with BFINAL and
/// BTYPE 00, then LEN and NLEN, then the bytes.
pub fn stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65_535).collect()
    };
    for (i, c) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = c.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out
}

/// A body flate2 deflates.
pub fn deflated(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// One member of `data` in stored blocks.
pub fn gz_stored(data: &[u8]) -> Vec<u8> {
    [header(0, &[]), stored(data), trailer(data)].concat()
}

/// One member of `data`, deflated.
pub fn gz(data: &[u8]) -> Vec<u8> {
    [header(0, &[]), deflated(data), trailer(data)].concat()
}
