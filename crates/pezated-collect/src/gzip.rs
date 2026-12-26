// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One gzip member (RFC 1952), decompressed while it is read, within
//! fixed limits.
//!
//! Written from RFC 1952 (the gzip file format), RFC 1951 (deflate) and
//! the public documentation of the `flate2` crate. The inflating, the
//! header and the trailer checks (CRC-32 and ISIZE) are `flate2`'s
//! ([`flate2::bufread::GzDecoder`], built with its pure-Rust backend
//! only); this module adds the bounds and gives each failure its own
//! code:
//!
//! | code | when |
//! |---|---|
//! | [`GZIP_INPUT_TOO_LARGE`] | more compressed bytes than [`GzLimits::max_input`] |
//! | [`GZIP_HEADER`] | the member header is not a gzip header (magic, method, flags) |
//! | [`GZIP_CORRUPT`] | the deflate data is not valid |
//! | [`GZIP_TRUNCATED`] | the file ends inside the member |
//! | [`GZIP_CRC`] | the trailer's CRC-32 is not the CRC-32 of the data |
//! | [`GZIP_LENGTH`] | the trailer's ISIZE is not the length of the data modulo 2^32 |
//! | [`GZIP_TRAILING`] | any byte after the first member (a second member included) |
//! | [`GZIP_TOO_LARGE`] | the data is longer than [`GzLimits::max_output`] |
//! | [`GZIP_RATIO`] | the data is longer than [`GzLimits::max_ratio`] times the compressed size (and than [`GzLimits::ratio_floor`]) |
//!
//! The two output bounds are checked while streaming: no byte past
//! either is ever handed to the caller, so a small file that expands
//! without end (a "decompression bomb") is stopped after at most the
//! bound.
//!
//! The SHA-256 of the compressed bytes is taken here, outside the
//! decompression ([`Member::sha256`]): it is what the fetcher records,
//! as it stores the file compressed.

use std::io::{self, BufRead, BufReader, Read};

use flate2::bufread::GzDecoder;
use flate2::Crc;
use pezate_plan_model::StreamHash;

/// More compressed bytes than the limit.
pub const GZIP_INPUT_TOO_LARGE: &str = "gzip_input_too_large";
/// Not a gzip member header.
pub const GZIP_HEADER: &str = "gzip_header";
/// The deflate data is not valid.
pub const GZIP_CORRUPT: &str = "gzip_corrupt";
/// The file ends inside the member.
pub const GZIP_TRUNCATED: &str = "gzip_truncated";
/// The trailer's CRC-32 does not match.
pub const GZIP_CRC: &str = "gzip_crc";
/// The trailer's ISIZE does not match.
pub const GZIP_LENGTH: &str = "gzip_length";
/// Bytes after the first member.
pub const GZIP_TRAILING: &str = "gzip_trailing";
/// The decompressed data is over the limit.
pub const GZIP_TOO_LARGE: &str = "gzip_too_large";
/// The decompressed data is over the ratio limit.
pub const GZIP_RATIO: &str = "gzip_ratio";

/// The file could not be read (an I/O error, not a fault of the data).
pub const SOURCE_UNREADABLE: &str = "source_unreadable";

/// Every code, in the order of the table above.
pub const CODES: &[&str] = &[
    GZIP_INPUT_TOO_LARGE,
    GZIP_HEADER,
    GZIP_CORRUPT,
    GZIP_TRUNCATED,
    GZIP_CRC,
    GZIP_LENGTH,
    GZIP_TRAILING,
    GZIP_TOO_LARGE,
    GZIP_RATIO,
];

/// The bounds of one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GzLimits {
    /// Most compressed bytes.
    pub max_input: u64,
    /// Most decompressed bytes.
    pub max_output: u64,
    /// Most decompressed bytes per compressed byte.
    pub max_ratio: u64,
    /// The ratio is not applied below this many decompressed bytes, so
    /// a small file that compresses very well is not refused.
    pub ratio_floor: u64,
}

impl GzLimits {
    /// The most decompressed bytes for `input` compressed bytes: the
    /// smaller of [`Self::max_output`] and the ratio bound (at least
    /// [`Self::ratio_floor`]), and which code going over it gives.
    pub fn output_bound(&self, input: u64) -> (u64, &'static str) {
        let ratio = input.saturating_mul(self.max_ratio).max(self.ratio_floor);
        if ratio < self.max_output {
            (ratio, GZIP_RATIO)
        } else {
            (self.max_output, GZIP_TOO_LARGE)
        }
    }
}

/// The compressed side: counts, hashes and keeps the last 8 bytes (the
/// trailer, when nothing follows the member).
struct Raw<R> {
    inner: R,
    read: u64,
    max: u64,
    over: bool,
    io_failed: bool,
    hash: StreamHash,
    tail: [u8; 8],
}

impl<R: Read> Read for Raw<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.over {
            return Err(io::Error::other(GZIP_INPUT_TOO_LARGE));
        }
        let n = match self.inner.read(buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(e) => {
                self.io_failed = true;
                return Err(e);
            }
        };
        self.read += n as u64;
        if self.read > self.max {
            self.over = true;
            return Err(io::Error::other(GZIP_INPUT_TOO_LARGE));
        }
        let piece = &buf[..n];
        self.hash.update(piece);
        if n >= 8 {
            self.tail.copy_from_slice(&piece[n - 8..]);
        } else {
            self.tail.rotate_left(n);
            self.tail[8 - n..].copy_from_slice(piece);
        }
        Ok(n)
    }
}

/// One gzip member as a reader of its decompressed bytes. A failure is
/// an [`io::Error`] to the reader above, and its code is kept
/// ([`Member::failed`]); after it every read fails the same way.
pub struct Member<R: Read> {
    dec: GzDecoder<BufReader<Raw<R>>>,
    input_len: u64,
    bound: u64,
    bound_code: &'static str,
    out: u64,
    crc: Crc,
    failed: Option<&'static str>,
    done: bool,
}

impl<R: Read> Member<R> {
    /// Read the member from `r`, which holds `input_len` bytes (the size
    /// of the open file), within `limits`. A file over
    /// [`GzLimits::max_input`] fails at the first read.
    pub fn new(r: R, input_len: u64, limits: GzLimits) -> Self {
        let (bound, bound_code) = limits.output_bound(input_len);
        let raw = Raw {
            inner: r,
            read: 0,
            max: limits.max_input,
            over: input_len > limits.max_input,
            io_failed: false,
            hash: StreamHash::new(),
            tail: [0; 8],
        };
        Member {
            dec: GzDecoder::new(BufReader::new(raw)),
            input_len,
            bound,
            bound_code,
            out: 0,
            crc: Crc::new(),
            failed: None,
            done: false,
        }
    }

    /// The code of the failure, once one happened.
    pub fn failed(&self) -> Option<&'static str> {
        self.failed
    }

    /// Decompressed bytes handed out so far.
    pub fn output_bytes(&self) -> u64 {
        self.out
    }

    /// Compressed bytes read so far.
    pub fn input_bytes(&self) -> u64 {
        self.dec.get_ref().get_ref().read
    }

    /// Read to the end of the member and check that nothing follows it;
    /// the code of the first failure. Used after the reader above has
    /// stopped, so that a member that is never read to its end is not
    /// accepted.
    pub fn finish(&mut self) -> Result<(), &'static str> {
        let _ = io::copy(self, &mut io::sink());
        match self.failed {
            Some(code) => Err(code),
            None if self.done => Ok(()),
            // Never: copy stops at the end or at a failure.
            None => Err(GZIP_CORRUPT),
        }
    }

    /// The SHA-256 of the compressed bytes, `sha256:<hex>`, once the
    /// member was read to its end with nothing after it.
    pub fn sha256(self) -> Option<String> {
        if !self.done || self.failed.is_some() {
            return None;
        }
        Some(self.dec.into_inner().into_inner().hash.finish())
    }

    fn fail(&mut self, code: &'static str) -> io::Error {
        self.failed = Some(code);
        io::Error::other(code)
    }

    /// The code of an error of the decoder.
    fn classify(&mut self, e: &io::Error) -> &'static str {
        let raw = self.dec.get_ref().get_ref();
        if raw.over {
            return GZIP_INPUT_TOO_LARGE;
        }
        if raw.io_failed {
            return SOURCE_UNREADABLE;
        }
        if self.dec.header().is_none() {
            return GZIP_HEADER;
        }
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return GZIP_TRUNCATED;
        }
        // Every byte of the file was taken by the decoder: the error is
        // about the trailer, the last 8 bytes (RFC 1952 2.3.1: CRC32 then
        // ISIZE, both least significant byte first).
        let tail = raw.tail;
        let all_taken = raw.read == self.input_len && self.dec.get_ref().buffer().is_empty();
        if all_taken && self.input_len >= 8 {
            let crc = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
            let isize = u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]);
            if crc != self.crc.sum() {
                return GZIP_CRC;
            }
            if isize != self.crc.amount() {
                return GZIP_LENGTH;
            }
        }
        GZIP_CORRUPT
    }
}

impl<R: Read> Read for Member<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(code) = self.failed {
            return Err(io::Error::other(code));
        }
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.dec.get_ref().get_ref().over {
            return Err(self.fail(GZIP_INPUT_TOO_LARGE));
        }
        // Never hand out a byte past the bound: ask for at most one
        // more than is left, and fail when it comes.
        let room = self.bound.saturating_sub(self.out).saturating_add(1);
        let want = buf.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        let n = match self.dec.read(&mut buf[..want]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(e) => {
                let code = self.classify(&e);
                return Err(self.fail(code));
            }
        };
        if n == 0 {
            if self.dec.header().is_none() {
                return Err(self.fail(GZIP_HEADER));
            }
            // The member ended: nothing may follow it, neither in the
            // buffer nor in the file.
            let rest = self.dec.get_mut().fill_buf().map(|b| b.len());
            let rest = match rest {
                Ok(n) => n,
                Err(_) if self.dec.get_ref().get_ref().over => {
                    return Err(self.fail(GZIP_INPUT_TOO_LARGE))
                }
                Err(_) => return Err(self.fail(SOURCE_UNREADABLE)),
            };
            if rest > 0 {
                return Err(self.fail(GZIP_TRAILING));
            }
            self.done = true;
            return Ok(0);
        }
        let next = self.out + n as u64;
        if next > self.bound {
            let code = self.bound_code;
            return Err(self.fail(code));
        }
        self.out = next;
        self.crc.update(&buf[..n]);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_output_bound_is_the_smaller_one() {
        let l = GzLimits {
            max_input: 100,
            max_output: 1000,
            max_ratio: 50,
            ratio_floor: 10,
        };
        assert_eq!(l.output_bound(0), (10, GZIP_RATIO));
        assert_eq!(l.output_bound(2), (100, GZIP_RATIO));
        assert_eq!(l.output_bound(20), (1000, GZIP_TOO_LARGE));
        assert_eq!(l.output_bound(u64::MAX), (1000, GZIP_TOO_LARGE));
    }
}
