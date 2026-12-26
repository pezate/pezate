// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The bounded one-member gzip reader ([`pezated_collect::gzip`]): what
//! it accepts, the code of each failure, and the input and output bounds.
//!
//! The files are built byte by byte from RFC 1952 and RFC 1951
//! (`common::gz`); the data is synthetic.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Read;

use common::gz::{deflated, gz, gz_stored, header, trailer};
use pezated_collect::gzip::{self, GzLimits, Member};

/// Bounds of the size of a large JSON file: 48 MiB compressed, 256 MiB
/// out, at most 50 to 1 above 1 MiB.
const LIMITS: GzLimits = GzLimits {
    max_input: 48 * 1024 * 1024,
    max_output: 256 * 1024 * 1024,
    max_ratio: 50,
    ratio_floor: 1024 * 1024,
};

/// Some synthetic JSON, large enough to span several deflate blocks.
fn data() -> Vec<u8> {
    let mut s = String::from("{");
    for i in 0..2000 {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "\"pezate-demo-{i}\":{{\"CVE-2099-{i:04}\":{{\"releases\":{{}}}}}}"
        ));
    }
    s.push('}');
    s.into_bytes()
}

/// Read all of `file` with `limits`: the data, or the failure's code.
fn decode_with(file: &[u8], limits: GzLimits) -> Result<Vec<u8>, &'static str> {
    let mut m = Member::new(file, file.len() as u64, limits);
    let mut out = Vec::new();
    match m.read_to_end(&mut out) {
        Ok(_) => {
            assert_eq!(m.failed(), None);
            assert_eq!(m.output_bytes(), out.len() as u64);
            assert_eq!(m.input_bytes(), file.len() as u64);
            assert_eq!(m.sha256(), Some(pezate_plan_model::hash_bytes(file)));
            Ok(out)
        }
        Err(_) => {
            let code = m.failed().expect("a failure has its code");
            // After a failure every read fails the same way, and there is
            // no hash.
            assert!(m.read(&mut [0u8; 16]).is_err());
            assert_eq!(m.failed(), Some(code));
            assert_eq!(m.sha256(), None);
            Err(code)
        }
    }
}

fn decode(file: &[u8]) -> Result<Vec<u8>, &'static str> {
    decode_with(file, LIMITS)
}

fn code_of(file: &[u8]) -> &'static str {
    decode(file).unwrap_err()
}

/// The same data deflated, in stored blocks, and with a file name in the
/// header (FLG.FNAME) reads the same. An empty member reads as empty.
#[test]
fn stored_blocks_and_a_file_name_read_the_same() {
    let data = data();
    assert_eq!(decode(&gz(&data)).unwrap(), data);
    assert_eq!(decode(&gz_stored(&data)).unwrap(), data);
    let named = [
        header(0x08, b"tracker.json\0"),
        deflated(&data),
        trailer(&data),
    ]
    .concat();
    assert_eq!(decode(&named).unwrap(), data);
    assert_eq!(decode(&gz_stored(b"")).unwrap(), b"");
}

/// Each failure has its own code. The CRC-32 and ISIZE checks are
/// flate2's; these show that they are made.
#[test]
fn each_gzip_failure_has_its_code() {
    let data = data();
    let good = gz(&data);
    let n = good.len();

    let mut crc = good.clone();
    crc[n - 8] ^= 0x01;
    assert_eq!(code_of(&crc), gzip::GZIP_CRC);

    let mut len = good.clone();
    len[n - 4] ^= 0x01;
    assert_eq!(code_of(&len), gzip::GZIP_LENGTH);

    let mut magic = good.clone();
    magic[1] = 0x8c;
    assert_eq!(code_of(&magic), gzip::GZIP_HEADER);
    let mut method = good.clone();
    method[2] = 7;
    assert_eq!(code_of(&method), gzip::GZIP_HEADER);
    assert_eq!(code_of(&[]), gzip::GZIP_HEADER);

    // Bytes after the member, and a second member.
    assert_eq!(
        code_of(&[good.clone(), vec![0]].concat()),
        gzip::GZIP_TRAILING
    );
    assert_eq!(
        code_of(&[good.clone(), gz(b"{}")].concat()),
        gzip::GZIP_TRAILING
    );

    // Cut inside the trailer, and inside the body.
    assert_eq!(code_of(&good[..n - 3]), gzip::GZIP_TRUNCATED);
    assert_eq!(code_of(&good[..n / 2]), gzip::GZIP_TRUNCATED);

    // A stored block whose NLEN is not the complement of LEN.
    let mut bad = gz_stored(&data);
    bad[13] ^= 0x01;
    assert_eq!(code_of(&bad), gzip::GZIP_CORRUPT);

    // Every code is listed once.
    for code in [
        gzip::GZIP_CRC,
        gzip::GZIP_LENGTH,
        gzip::GZIP_HEADER,
        gzip::GZIP_TRAILING,
        gzip::GZIP_TRUNCATED,
        gzip::GZIP_CORRUPT,
    ] {
        assert_eq!(gzip::CODES.iter().filter(|c| **c == code).count(), 1);
    }
}

/// A member read only in part is not accepted: [`Member::finish`] reads
/// it to its end and finds what follows.
#[test]
fn finish_reads_to_the_end() {
    let data = data();
    let good = gz(&data);
    let mut m = Member::new(&good[..], good.len() as u64, LIMITS);
    let mut first = [0u8; 10];
    m.read_exact(&mut first).unwrap();
    assert_eq!(m.finish(), Ok(()));
    assert_eq!(m.output_bytes(), data.len() as u64);
    assert_eq!(m.sha256(), Some(pezate_plan_model::hash_bytes(&good)));

    let extra = [good, vec![0]].concat();
    let mut m = Member::new(&extra[..], extra.len() as u64, LIMITS);
    m.read_exact(&mut first).unwrap();
    assert_eq!(m.finish(), Err(gzip::GZIP_TRAILING));
    assert_eq!(m.sha256(), None);
}

/// A small file that expands far is stopped at the ratio bound, while
/// streaming; one under the floor is not.
#[test]
fn a_file_that_expands_too_far_is_refused() {
    // 2 MiB of one byte deflates to a few kilobytes: far over 50 to 1,
    // and over the 1 MiB floor.
    let spaces = vec![b' '; 2 * 1024 * 1024];
    let file = gz(&spaces);
    assert!(file.len() * 50 < 1024 * 1024);
    assert_eq!(code_of(&file), gzip::GZIP_RATIO);
    // The bound is never passed: the reader stopped at it.
    let mut m = Member::new(&file[..], file.len() as u64, LIMITS);
    let mut out = Vec::new();
    assert!(m.read_to_end(&mut out).is_err());
    assert_eq!(m.failed(), Some(gzip::GZIP_RATIO));
    assert!(out.len() <= 1024 * 1024);
    // Under the floor a high ratio is fine.
    let small = [vec![b' '; 512 * 1024], b"{}".to_vec()].concat();
    assert_eq!(decode(&gz(&small)).unwrap(), small);
}

/// The output and input bounds, with small limits.
#[test]
fn the_output_and_input_bounds() {
    let data = vec![b'x'; 10_000];
    let file = gz_stored(&data);
    let l = GzLimits {
        max_input: 1 << 20,
        max_output: 9_999,
        max_ratio: 1000,
        ratio_floor: 0,
    };
    let mut m = Member::new(&file[..], file.len() as u64, l);
    let mut out = Vec::new();
    assert!(m.read_to_end(&mut out).is_err());
    assert_eq!(m.failed(), Some(gzip::GZIP_TOO_LARGE));
    assert!(out.len() <= 9_999);

    let l = GzLimits {
        max_input: file.len() as u64 - 1,
        ..l
    };
    assert_eq!(decode_with(&file, l), Err(gzip::GZIP_INPUT_TOO_LARGE));
    // A reader that holds more than it said is stopped too.
    let mut m = Member::new(&file[..], 10, l);
    assert!(m.read_to_end(&mut Vec::new()).is_err());
    assert_eq!(m.failed(), Some(gzip::GZIP_INPUT_TOO_LARGE));
    // At the bound exactly, it is read.
    let l = GzLimits {
        max_input: file.len() as u64,
        max_output: 10_000,
        ..l
    };
    assert_eq!(decode_with(&file, l).unwrap(), data);
}
