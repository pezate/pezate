// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A small, bounded zlib decoder for the `.dep-v0` section
//! ([`crate::deps`]).
//!
//! Written from RFC 1950 (the zlib format: header, no preset dictionary,
//! Adler-32 trailer) and RFC 1951 (the DEFLATE format: stored, fixed and
//! dynamic Huffman blocks, section 3.2), nothing else. No crate in the
//! workspace decodes zlib, and the scanner adds no dependency.
//!
//! The input is untrusted. The decoder is safe Rust, reads through
//! `get(..)`, and stops with a code at the first thing that is not
//! valid: a bad header, a preset dictionary, a bad block type, a stored
//! block whose LEN and NLEN do not match, an over-subscribed or
//! incomplete code, a symbol outside the alphabet, a distance before the
//! start of the output, input that ends early (including before the
//! final block), a wrong checksum, or more output than the caller's cap
//! (checked before each byte is written, so a decompression bomb stops
//! at the cap). The work is bounded by the input and the cap: every step
//! either reads input or writes output.
//!
//! # Bounds
//!
//! - Input: the caller passes the whole stream as a slice. The only
//!   caller, [`crate::deps::parse_rust`], is given the `.dep-v0` section
//!   only when it is at most [`crate::deps::MAX_SECTION`] (1 MiB), checked
//!   in [`crate::elf`] before the call.
//! - Output: `max_out`, [`crate::deps::MAX_INFLATED`] (1 MiB) for that
//!   caller.
//! - Time: the call runs in the ELF parser child, whose `RLIMIT_CPU`
//!   ([`crate::elfchild::LIMIT_CPU`]) and the parent's wall-clock
//!   timeout ([`crate::elfchild::TIMEOUT`]) cover it. The fixed codes
//!   are built once per process, not for each fixed block.
//!
//! # Incomplete codes
//!
//! A dynamic code (the code length code, the literal/length code and the
//! distance code) must be complete (RFC 1951 section 3.2.2: every bit
//! string of the code's lengths is used), with the exceptions section
//! 3.2.7 describes for distance codes: a code of one symbol of one bit,
//! and no distance code at all (a block of literals only). The one-code
//! case is also taken for the literal/length code. The fixed codes of
//! section 3.2.6 are used as they are defined (the fixed distance code
//! has 30 of its 32 five-bit codes).

/// The stable codes of [`zlib_decompress`].
pub mod codes {
    /// The two header bytes are not a zlib header of the deflate method.
    pub const ZLIB_BAD_HEADER: &str = "zlib_bad_header";
    /// The header asks for a preset dictionary.
    pub const ZLIB_DICTIONARY: &str = "zlib_dictionary";
    /// The deflate data is not valid.
    pub const ZLIB_BAD_DATA: &str = "zlib_bad_data";
    /// The input ends before the last block and the checksum.
    pub const ZLIB_TRUNCATED: &str = "zlib_truncated";
    /// The Adler-32 checksum does not match the output.
    pub const ZLIB_BAD_CHECKSUM: &str = "zlib_bad_checksum";
    /// The output would be larger than the cap.
    pub const ZLIB_TOO_LARGE: &str = "zlib_too_large";

    /// Every code above.
    pub const ALL: &[&str] = &[
        ZLIB_BAD_HEADER,
        ZLIB_DICTIONARY,
        ZLIB_BAD_DATA,
        ZLIB_TRUNCATED,
        ZLIB_BAD_CHECKSUM,
        ZLIB_TOO_LARGE,
    ];
}

use std::sync::OnceLock;

use codes as c;

const MAX_BITS: usize = 15;

/// RFC 1951 section 3.2.5: base lengths of the codes 257..=285.
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
/// Extra bits of the codes 257..=285.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// Base distances of the codes 0..=29.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// Extra bits of the distance codes 0..=29.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// RFC 1951 section 3.2.7: the order of the code length code lengths.
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Bits read least significant first (RFC 1951 section 3.1.1).
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    nbits: u32,
}

impl<'a> Bits<'a> {
    fn need(&mut self, n: u32) -> Result<(), &'static str> {
        while self.nbits < n {
            let b = *self.data.get(self.pos).ok_or(c::ZLIB_TRUNCATED)?;
            self.pos += 1;
            self.bit |= u32::from(b) << self.nbits;
            self.nbits += 8;
        }
        Ok(())
    }

    /// `n` bits (at most 16), as a number.
    fn take(&mut self, n: u32) -> Result<u32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = self.bit & ((1u32 << n) - 1);
        self.bit >>= n;
        self.nbits -= n;
        Ok(v)
    }

    /// Drop the bits left in the current byte.
    fn align(&mut self) {
        self.bit = 0;
        self.nbits = 0;
    }

    fn byte(&mut self) -> Result<u8, &'static str> {
        let b = *self.data.get(self.pos).ok_or(c::ZLIB_TRUNCATED)?;
        self.pos += 1;
        Ok(b)
    }
}

/// One side of a node of a [`Huffman`] decoding tree: the bit string so
/// far is no code of the set, is the code of a symbol, or is the prefix
/// of longer codes that continue at another node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Branch {
    Unused,
    Leaf(u16),
    Node(u16),
}

/// What the code lengths of a set add up to, for [`Huffman::checked`].
struct Tally {
    /// `bl_count` of RFC 1951 section 3.2.2: the number of codes of
    /// each length (index 0 is not used).
    bl_count: [u32; MAX_BITS + 1],
    /// The bit strings of `MAX_BITS` bits that no code is a prefix of.
    unused: u64,
}

/// A symbol with its assigned code: `(symbol, code, length)`.
type Assigned = (u16, u32, u8);

/// A code length, `MAX_BITS` at most, as an index.
fn length_index(l: u8) -> Result<usize, &'static str> {
    let l = usize::from(l);
    if l > MAX_BITS {
        return Err(c::ZLIB_BAD_DATA);
    }
    Ok(l)
}

/// Implements RFC 1951 section 3.2.2 (canonical Huffman codes from code
/// lengths): step 1 counts the codes of each length (`bl_count`), step 2
/// finds the smallest code of each length (`next_code`), step 3 gives the
/// symbols of each length consecutive codes in symbol order. Returns
/// `(symbol, code, length)` for every symbol of a nonzero length, in
/// symbol order. A set whose codes do not fit in their lengths (more
/// codes than the bit strings allow, "over-subscribed") is refused; the
/// bit strings left over are counted in the [`Tally`].
fn canonical_codes(lengths: &[u8]) -> Result<(Vec<Assigned>, Tally), &'static str> {
    // Step 1.
    let mut bl_count = [0u32; MAX_BITS + 1];
    for &l in lengths {
        let slot = bl_count.get_mut(length_index(l)?).ok_or(c::ZLIB_BAD_DATA)?;
        *slot = slot.saturating_add(1);
    }
    bl_count[0] = 0;
    // A code of length n takes 2^(MAX_BITS - n) of the 2^MAX_BITS bit
    // strings of the longest length; together they must not take more.
    let mut taken: u64 = 0;
    for (n, &k) in bl_count.iter().enumerate().skip(1) {
        taken = taken.saturating_add(u64::from(k) << (MAX_BITS - n));
    }
    let unused = (1u64 << MAX_BITS)
        .checked_sub(taken)
        .ok_or(c::ZLIB_BAD_DATA)?;
    // Step 2.
    let mut next_code = [0u32; MAX_BITS + 1];
    let mut code: u32 = 0;
    for bits in 1..=MAX_BITS {
        let shorter = *bl_count.get(bits - 1).ok_or(c::ZLIB_BAD_DATA)?;
        code = code
            .checked_add(shorter)
            .and_then(|v| v.checked_shl(1))
            .ok_or(c::ZLIB_BAD_DATA)?;
        *next_code.get_mut(bits).ok_or(c::ZLIB_BAD_DATA)? = code;
    }
    // Step 3.
    let mut out = Vec::with_capacity(lengths.len());
    for (n, &l) in lengths.iter().enumerate() {
        let len = length_index(l)?;
        if len == 0 {
            continue;
        }
        let next = next_code.get_mut(len).ok_or(c::ZLIB_BAD_DATA)?;
        let value = *next;
        // The set is not over-subscribed, so each code fits its length.
        if value >> len != 0 {
            return Err(c::ZLIB_BAD_DATA);
        }
        *next = value.checked_add(1).ok_or(c::ZLIB_BAD_DATA)?;
        let sym = u16::try_from(n).map_err(|_| c::ZLIB_BAD_DATA)?;
        out.push((sym, value, l));
    }
    Ok((out, Tally { bl_count, unused }))
}

/// A canonical Huffman code (RFC 1951 section 3.2.2) as a binary
/// decoding tree: node 0 is the root, and each node has a branch for
/// the next bit 0 and one for 1.
struct Huffman {
    nodes: Vec<[Branch; 2]>,
}

impl Huffman {
    /// The code for these code lengths, for a dynamic block: an
    /// over-subscribed set is refused, and so is an incomplete one,
    /// except one code of one bit, or no code at all when `may_be_empty`
    /// (see the module documentation).
    fn checked(lengths: &[u8], may_be_empty: bool) -> Result<Huffman, &'static str> {
        let (h, t) = Huffman::build(lengths)?;
        let codes: u64 = t.bl_count.iter().skip(1).map(|n| u64::from(*n)).sum();
        let one_bit = codes == 1 && t.bl_count[1] == 1;
        if t.unused == 0 || one_bit || (codes == 0 && may_be_empty) {
            Ok(h)
        } else {
            Err(c::ZLIB_BAD_DATA)
        }
    }

    /// The code for these code lengths, as defined (the fixed codes).
    fn fixed(lengths: &[u8]) -> Result<Huffman, &'static str> {
        Huffman::build(lengths).map(|(h, _)| h)
    }

    /// The tree of the canonical codes of these lengths: each code is
    /// put in from its most significant bit, the order in which it is
    /// read (RFC 1951 section 3.1.1). An over-subscribed set is refused.
    fn build(lengths: &[u8]) -> Result<(Huffman, Tally), &'static str> {
        let (codes, tally) = canonical_codes(lengths)?;
        let mut nodes: Vec<[Branch; 2]> = vec![[Branch::Unused; 2]];
        for (sym, code, len) in codes {
            let mut at = 0usize;
            for depth in (0..u32::from(len)).rev() {
                let bit = usize::try_from((code >> depth) & 1).map_err(|_| c::ZLIB_BAD_DATA)?;
                let fresh = nodes.len();
                let branch = nodes
                    .get_mut(at)
                    .and_then(|n| n.get_mut(bit))
                    .ok_or(c::ZLIB_BAD_DATA)?;
                match (*branch, depth == 0) {
                    (Branch::Unused, true) => *branch = Branch::Leaf(sym),
                    (Branch::Unused, false) => {
                        *branch = Branch::Node(u16::try_from(fresh).map_err(|_| c::ZLIB_BAD_DATA)?);
                        nodes.push([Branch::Unused; 2]);
                        at = fresh;
                    }
                    (Branch::Node(next), false) => at = usize::from(next),
                    // A code that is the prefix of another, or the same
                    // as another: not a prefix code.
                    _ => return Err(c::ZLIB_BAD_DATA),
                }
            }
        }
        Ok((Huffman { nodes }, tally))
    }

    /// Decode one symbol, reading the code one bit at a time, most
    /// significant bit first (RFC 1951 section 3.1.1), down the tree.
    /// A bit string that is no code (in an incomplete code) is refused
    /// once `MAX_BITS` bits are read, so input that ends before that is
    /// reported as truncated.
    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, &'static str> {
        let mut at = Some(0usize);
        for _ in 0..MAX_BITS {
            let bit = usize::try_from(bits.take(1)?).map_err(|_| c::ZLIB_BAD_DATA)?;
            let Some(node) = at else {
                continue;
            };
            let branch = self
                .nodes
                .get(node)
                .and_then(|n| n.get(bit))
                .ok_or(c::ZLIB_BAD_DATA)?;
            match *branch {
                Branch::Leaf(sym) => return Ok(sym),
                Branch::Node(next) => at = Some(usize::from(next)),
                Branch::Unused => at = None,
            }
        }
        Err(c::ZLIB_BAD_DATA)
    }
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// Decode a zlib stream (RFC 1950), producing at most `max_out` bytes.
/// Bytes after the checksum are ignored.
pub fn zlib_decompress(input: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    let (Some(&cmf), Some(&flg)) = (input.first(), input.get(1)) else {
        return Err(c::ZLIB_TRUNCATED);
    };
    if cmf & 0x0f != 8 || cmf >> 4 > 7 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
        return Err(c::ZLIB_BAD_HEADER);
    }
    if flg & 0x20 != 0 {
        return Err(c::ZLIB_DICTIONARY);
    }
    let mut bits = Bits {
        data: input,
        pos: 2,
        bit: 0,
        nbits: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => stored(&mut bits, &mut out, max_out)?,
            1 => {
                let (lit, dist) = fixed()?;
                codes_block(&mut bits, &mut out, max_out, lit, dist)?;
            }
            2 => {
                let (lit, dist) = dynamic(&mut bits)?;
                codes_block(&mut bits, &mut out, max_out, &lit, &dist)?;
            }
            _ => return Err(c::ZLIB_BAD_DATA),
        }
        if last {
            break;
        }
    }
    bits.align();
    let mut sum = [0u8; 4];
    for b in &mut sum {
        *b = bits.byte()?;
    }
    if u32::from_be_bytes(sum) != adler32(&out) {
        return Err(c::ZLIB_BAD_CHECKSUM);
    }
    Ok(out)
}

fn push(out: &mut Vec<u8>, max_out: usize, b: u8) -> Result<(), &'static str> {
    if out.len() >= max_out {
        return Err(c::ZLIB_TOO_LARGE);
    }
    out.push(b);
    Ok(())
}

/// RFC 1951 section 3.2.4.
fn stored(bits: &mut Bits<'_>, out: &mut Vec<u8>, max_out: usize) -> Result<(), &'static str> {
    bits.align();
    let len = u16::from_le_bytes([bits.byte()?, bits.byte()?]);
    let nlen = u16::from_le_bytes([bits.byte()?, bits.byte()?]);
    if len != !nlen {
        return Err(c::ZLIB_BAD_DATA);
    }
    for _ in 0..len {
        push(out, max_out, bits.byte()?)?;
    }
    Ok(())
}

/// The fixed codes, built once per process (the ELF parser child): a
/// stream of many small fixed blocks does not rebuild them for each one.
fn fixed() -> Result<(&'static Huffman, &'static Huffman), &'static str> {
    static FIXED: OnceLock<Option<(Huffman, Huffman)>> = OnceLock::new();
    FIXED
        .get_or_init(|| build_fixed().ok())
        .as_ref()
        .map(|(l, d)| (l, d))
        .ok_or(c::ZLIB_BAD_DATA)
}

/// RFC 1951 section 3.2.6.
fn build_fixed() -> Result<(Huffman, Huffman), &'static str> {
    let mut lit = [0u8; 288];
    for (i, l) in lit.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Ok((Huffman::fixed(&lit)?, Huffman::fixed(&[5u8; 30])?))
}

/// RFC 1951 section 3.2.7.
fn dynamic(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman), &'static str> {
    let hlit = usize::try_from(bits.take(5)?).map_err(|_| c::ZLIB_BAD_DATA)? + 257;
    let hdist = usize::try_from(bits.take(5)?).map_err(|_| c::ZLIB_BAD_DATA)? + 1;
    let hclen = usize::try_from(bits.take(4)?).map_err(|_| c::ZLIB_BAD_DATA)? + 4;
    if hlit > 286 || hdist > 30 {
        return Err(c::ZLIB_BAD_DATA);
    }
    let mut clen = [0u8; 19];
    for &i in CLEN_ORDER.iter().take(hclen) {
        clen[i] = u8::try_from(bits.take(3)?).map_err(|_| c::ZLIB_BAD_DATA)?;
    }
    let clcode = Huffman::checked(&clen, false)?;
    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0;
    while i < lengths.len() {
        let sym = clcode.decode(bits)?;
        let (value, repeat) = match sym {
            0..=15 => (u8::try_from(sym).map_err(|_| c::ZLIB_BAD_DATA)?, 1),
            16 => {
                let prev = *i
                    .checked_sub(1)
                    .and_then(|p| lengths.get(p))
                    .ok_or(c::ZLIB_BAD_DATA)?;
                (prev, 3 + bits.take(2)?)
            }
            17 => (0, 3 + bits.take(3)?),
            18 => (0, 11 + bits.take(7)?),
            _ => return Err(c::ZLIB_BAD_DATA),
        };
        for _ in 0..repeat {
            let slot = lengths.get_mut(i).ok_or(c::ZLIB_BAD_DATA)?;
            *slot = value;
            i += 1;
        }
    }
    let (lit, dist) = lengths.split_at(hlit);
    // A block must be able to end.
    if lit.get(256).copied().unwrap_or(0) == 0 {
        return Err(c::ZLIB_BAD_DATA);
    }
    Ok((Huffman::checked(lit, false)?, Huffman::checked(dist, true)?))
}

/// RFC 1951 section 3.2.5: literals, lengths and distances until the end
/// of the block.
fn codes_block(
    bits: &mut Bits<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
    lit: &Huffman,
    dist: &Huffman,
) -> Result<(), &'static str> {
    loop {
        let sym = lit.decode(bits)?;
        match sym {
            0..=255 => push(
                out,
                max_out,
                u8::try_from(sym).map_err(|_| c::ZLIB_BAD_DATA)?,
            )?,
            256 => return Ok(()),
            257..=285 => {
                let k = usize::from(sym - 257);
                let len = usize::from(LEN_BASE[k])
                    + usize::try_from(bits.take(u32::from(LEN_EXTRA[k]))?)
                        .map_err(|_| c::ZLIB_BAD_DATA)?;
                let d = usize::from(dist.decode(bits)?);
                let (Some(base), Some(extra)) = (DIST_BASE.get(d), DIST_EXTRA.get(d)) else {
                    return Err(c::ZLIB_BAD_DATA);
                };
                let back = usize::from(*base)
                    + usize::try_from(bits.take(u32::from(*extra))?)
                        .map_err(|_| c::ZLIB_BAD_DATA)?;
                if back > out.len() {
                    return Err(c::ZLIB_BAD_DATA);
                }
                for _ in 0..len {
                    let b = *out.get(out.len() - back).ok_or(c::ZLIB_BAD_DATA)?;
                    push(out, max_out, b)?;
                }
            }
            _ => return Err(c::ZLIB_BAD_DATA),
        }
    }
}

/// A zlib stream of `data` in stored blocks (RFC 1950 and RFC 1951
/// section 3.2.4), for tests here and in [`crate::deps`].
#[cfg(test)]
pub(crate) fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65_535).collect()
    };
    for (i, ch) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = u16::try_from(ch.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(ch);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    //! Every stream here is built bit by bit from RFC 1950 and RFC 1951,
    //! and every expected value (output, checksum) is worked out from
    //! their definitions; no table from another implementation is used.

    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// Bits written least significant first, as the decoder reads them
    /// (RFC 1951 section 3.1.1), after a zlib header without a
    /// dictionary (CMF 0x78: deflate, 32 KiB window; FLG 0x01 makes
    /// CMF*256+FLG a multiple of 31).
    struct W {
        out: Vec<u8>,
        bit: u32,
        n: u32,
    }

    impl W {
        fn new() -> W {
            W {
                out: vec![0x78, 0x01],
                bit: 0,
                n: 0,
            }
        }
        fn put(&mut self, v: u32, n: u32) {
            for i in 0..n {
                self.bit |= ((v >> i) & 1) << self.n;
                self.n += 1;
                if self.n == 8 {
                    self.out.push(self.bit as u8);
                    self.bit = 0;
                    self.n = 0;
                }
            }
        }
        /// A Huffman code, most significant bit first.
        fn code(&mut self, code: u32, len: u32) {
            for i in (0..len).rev() {
                self.put((code >> i) & 1, 1);
            }
        }
        /// The block header: BFINAL and BTYPE.
        fn block(&mut self, last: bool, btype: u32) {
            self.put(u32::from(last), 1);
            self.put(btype, 2);
        }
        /// Pad to a byte, without the checksum.
        fn bytes(mut self) -> Vec<u8> {
            if self.n > 0 {
                self.out.push(self.bit as u8);
            }
            self.out
        }
        /// Pad to a byte and add the Adler-32 of `data`.
        fn finish(self, data: &[u8]) -> Vec<u8> {
            let mut out = self.bytes();
            out.extend_from_slice(&adler32(data).to_be_bytes());
            out
        }
    }

    /// The fixed code of a literal/length symbol (RFC 1951 section
    /// 3.2.6).
    fn fixed_lit(w: &mut W, sym: u32) {
        match sym {
            0..=143 => w.code(0x30 + sym, 8),
            144..=255 => w.code(0x190 + sym - 144, 9),
            256..=279 => w.code(sym - 256, 7),
            _ => w.code(0xc0 + sym - 280, 8),
        }
    }

    /// A dynamic block header (RFC 1951 section 3.2.7) with 257 literal
    /// codes and one distance code, and these code length code lengths
    /// (indexed by code length symbol), all 19 sent.
    fn dyn_header(w: &mut W, last: bool, clen: [u32; 19]) {
        w.block(last, 2);
        w.put(0, 5); // HLIT: 257
        w.put(0, 5); // HDIST: 1
        w.put(15, 4); // HCLEN: 19
        for &i in CLEN_ORDER.iter() {
            w.put(clen[i], 3);
        }
    }

    /// Code length code lengths: symbols 0, 1, 17 and 18 of length 2, so their canonical codes in symbol order are
    /// 00, 01, 10 and 11 (RFC 1951 section 3.2.2).
    fn clen4() -> [u32; 19] {
        let mut l = [0u32; 19];
        l[0] = 2;
        l[1] = 2;
        l[17] = 2;
        l[18] = 2;
        l
    }

    /// `n` zero lengths with the code of [`clen4`]: 18 (11 to 138), 17
    /// (3 to 10) and 0.
    fn zeros(w: &mut W, mut n: u32) {
        while n >= 11 {
            let k = n.min(138);
            w.code(3, 2);
            w.put(k - 11, 7);
            n -= k;
        }
        while n >= 3 {
            let k = n.min(10);
            w.code(2, 2);
            w.put(k - 3, 3);
            n -= k;
        }
        for _ in 0..n {
            w.code(0, 2);
        }
    }

    /// One dynamic block that decodes to "aaaa": the literal 'a' (97)
    /// and the end of block (256) have one-bit codes 0 and 1; the one
    /// distance code has one bit.
    fn dynamic_aaaa() -> Vec<u8> {
        let mut w = W::new();
        dyn_header(&mut w, true, clen4());
        zeros(&mut w, 97);
        w.code(1, 2); // 'a': length 1
        zeros(&mut w, 256 - 98);
        w.code(1, 2); // 256: length 1
        w.code(1, 2); // distance 0: length 1
        for _ in 0..4 {
            w.code(0, 1);
        }
        w.code(1, 1);
        w.finish(b"aaaa")
    }

    /// "abcabcabcabc" in one fixed block: three literals, then length 9
    /// (symbol 263) at distance 3 (distance code 2).
    fn fixed_abc() -> Vec<u8> {
        let mut w = W::new();
        w.block(true, 1);
        for b in b"abc" {
            fixed_lit(&mut w, u32::from(*b));
        }
        fixed_lit(&mut w, 263);
        w.code(2, 5);
        fixed_lit(&mut w, 256);
        w.finish(b"abcabcabcabc")
    }

    #[test]
    fn adler32_from_its_definition() {
        // RFC 1950 section 8.2: A starts at 1, B at 0; each byte adds
        // itself to A and then A to B; the result is B*65536 + A.
        // "a": A = 1 + 97 = 98, B = 98.
        assert_eq!(adler32(b"a"), 0x0062_0062);
        // "abc": A = 1 + 97 + 98 + 99 = 295; B = 98 + 196 + 295 = 589.
        assert_eq!(adler32(b"abc"), (589 << 16) | 295);
        assert_eq!(adler32(b""), 1);
        // Both sums are taken modulo 65521: 5552 bytes of 0xff are the
        // most before B could pass 2^32 without the reduction.
        let big = vec![0xffu8; 100_000];
        let (mut a, mut b) = (1u64, 0u64);
        for &x in &big {
            a = (a + u64::from(x)) % 65_521;
            b = (b + a) % 65_521;
        }
        assert_eq!(u64::from(adler32(&big)), (b << 16) | a);
    }

    #[test]
    fn stored_blocks() {
        for data in [&b""[..], b"hello", &[7u8; 70_000][..]] {
            let z = zlib_stored(data);
            assert_eq!(zlib_decompress(&z, 1 << 20).unwrap(), data);
        }
    }

    #[test]
    fn fixed_block_with_a_back_reference() {
        let z = fixed_abc();
        assert_eq!(zlib_decompress(&z, 100).unwrap(), b"abcabcabcabc");
        // The cap stops the copy.
        assert_eq!(zlib_decompress(&z, 11), Err(c::ZLIB_TOO_LARGE));
    }

    #[test]
    fn the_fixed_codes_are_built_once() {
        let a = fixed().unwrap();
        let b = fixed().unwrap();
        assert!(std::ptr::eq(a.0, b.0) && std::ptr::eq(a.1, b.1));
        // Many empty fixed blocks, then one with data.
        let mut w = W::new();
        for _ in 0..10_000 {
            w.block(false, 1);
            fixed_lit(&mut w, 256);
        }
        w.block(true, 1);
        fixed_lit(&mut w, u32::from(b'z'));
        fixed_lit(&mut w, 256);
        assert_eq!(zlib_decompress(&w.finish(b"z"), 10).unwrap(), b"z");
    }

    #[test]
    fn dynamic_block() {
        assert_eq!(zlib_decompress(&dynamic_aaaa(), 100).unwrap(), b"aaaa");
    }

    #[test]
    fn header_refusals() {
        assert_eq!(zlib_decompress(&[], 10), Err(c::ZLIB_TRUNCATED));
        assert_eq!(zlib_decompress(&[0x78], 10), Err(c::ZLIB_TRUNCATED));
        // FCHECK wrong.
        assert_eq!(zlib_decompress(&[0x79, 0x01], 10), Err(c::ZLIB_BAD_HEADER));
        assert_eq!(zlib_decompress(&[0x78, 0x02], 10), Err(c::ZLIB_BAD_HEADER));
        // CINFO 8 (a window over 32 KiB); 0x881c is a multiple of 31.
        assert_eq!(zlib_decompress(&[0x88, 0x1c], 10), Err(c::ZLIB_BAD_HEADER));
        // CM 7, not deflate; 0x7709 = 30473 = 31 * 983.
        assert_eq!(zlib_decompress(&[0x77, 0x09], 10), Err(c::ZLIB_BAD_HEADER));
        // A reserved block type (BTYPE 3).
        assert_eq!(
            zlib_decompress(&[0x78, 0x01, 0x07], 10),
            Err(c::ZLIB_BAD_DATA)
        );
    }

    #[test]
    fn a_preset_dictionary_is_refused() {
        // FLG 0xbb: FDICT (bit 5) set; 0x78bb = 30907 = 31 * 997. A
        // DICTID follows, then a valid stored block.
        let mut z = vec![0x78, 0xbb, 0, 0, 0, 1];
        z.extend_from_slice(&zlib_stored(b"x")[2..]);
        assert_eq!(zlib_decompress(&z, 10), Err(c::ZLIB_DICTIONARY));
    }

    #[test]
    fn a_stored_length_that_does_not_match_its_complement() {
        // RFC 1951 section 3.2.4: NLEN is the one's complement of LEN.
        let mut w = W::new();
        w.block(true, 0);
        let mut z = w.bytes();
        z.extend_from_slice(&4u16.to_le_bytes());
        z.extend_from_slice(&(!5u16).to_le_bytes());
        z.extend_from_slice(b"data");
        z.extend_from_slice(&adler32(b"data").to_be_bytes());
        assert_eq!(zlib_decompress(&z, 10), Err(c::ZLIB_BAD_DATA));
        // The same with NLEN right is accepted.
        let n = z.len();
        z[5..7].copy_from_slice(&(!4u16).to_le_bytes());
        assert_eq!(zlib_decompress(&z[..n], 10).unwrap(), b"data");
    }

    #[test]
    fn a_distance_before_the_start_of_the_output() {
        // A fixed block that starts with a copy: length 3, distance 1.
        let mut w = W::new();
        w.block(true, 1);
        fixed_lit(&mut w, 257);
        w.code(0, 5);
        fixed_lit(&mut w, 256);
        assert_eq!(zlib_decompress(&w.finish(b""), 10), Err(c::ZLIB_BAD_DATA));
        // One literal, then distance 2: still before the start.
        let mut w = W::new();
        w.block(true, 1);
        fixed_lit(&mut w, u32::from(b'q'));
        fixed_lit(&mut w, 257);
        w.code(1, 5);
        fixed_lit(&mut w, 256);
        assert_eq!(zlib_decompress(&w.finish(b""), 10), Err(c::ZLIB_BAD_DATA));
        // The fixed distance codes 30 and 31 do not occur (section 3.2.6).
        let mut w = W::new();
        w.block(true, 1);
        fixed_lit(&mut w, u32::from(b'q'));
        fixed_lit(&mut w, 257);
        w.code(30, 5);
        assert_eq!(zlib_decompress(&w.finish(b""), 10), Err(c::ZLIB_BAD_DATA));
    }

    #[test]
    fn an_incomplete_code_is_refused() {
        // The code length code: only symbols 0 and 1, of length 2 each,
        // leave 10 and 11 unused.
        let mut l = [0u32; 19];
        l[0] = 2;
        l[1] = 2;
        let mut w = W::new();
        dyn_header(&mut w, true, l);
        assert_eq!(zlib_decompress(&w.finish(b""), 10), Err(c::ZLIB_BAD_DATA));
        // The literal/length code: 'a' and 256 of length 2 each leave
        // half the codes unused. The code length code needs symbol 2.
        let mut l = clen4();
        l[2] = 2;
        l[0] = 3;
        l[1] = 3;
        // Lengths 0..2,17,18: 2,2,2,3,3 is 1/4*3 + 1/8*2 = 1: complete.
        // Canonical codes (section 3.2.2): length 2 for 2, 17, 18 in
        // symbol order: 00, 01, 10; length 3 for 0, 1: 110, 111.
        let mut w = W::new();
        dyn_header(&mut w, true, l);
        let zero = |w: &mut W| w.code(0b110, 3);
        let two = |w: &mut W| w.code(0b00, 2);
        let run18 = |w: &mut W, k: u32| {
            w.code(0b10, 2);
            w.put(k - 11, 7);
        };
        run18(&mut w, 97);
        two(&mut w); // 'a': length 2
        run18(&mut w, 138);
        run18(&mut w, 20);
        two(&mut w); // 256: length 2
        zero(&mut w); // the distance code: unused
        assert_eq!(zlib_decompress(&w.finish(b""), 10), Err(c::ZLIB_BAD_DATA));
        // A distance code of two symbols of length 2 is incomplete too;
        // one symbol of one bit, or none, is allowed (section 3.2.7).
        assert!(Huffman::checked(&[2, 2], true).is_err());
        assert!(Huffman::checked(&[1], true).is_ok());
        assert!(Huffman::checked(&[0, 0], true).is_ok());
        assert!(Huffman::checked(&[0, 0], false).is_err());
        assert!(Huffman::checked(&[1, 1], false).is_ok());
    }

    #[test]
    fn an_over_subscribed_code_is_refused() {
        // Three code length symbols of length 1: more codes than one
        // bit has.
        let mut l = [0u32; 19];
        l[0] = 1;
        l[1] = 1;
        l[2] = 1;
        let mut w = W::new();
        dyn_header(&mut w, true, l);
        assert_eq!(zlib_decompress(&w.finish(b""), 10), Err(c::ZLIB_BAD_DATA));
        assert!(Huffman::checked(&[1, 1, 1], false).is_err());
        assert!(Huffman::checked(&[2, 2, 2, 2, 2], false).is_err());
    }

    /// Decode symbols with `h` from these codes (each `(code, length)`,
    /// most significant bit first), with no zlib header in front.
    fn decode_codes(h: &Huffman, codes: &[(u32, u32)]) -> Vec<Result<u16, &'static str>> {
        let mut w = W::new();
        for &(code, len) in codes {
            w.code(code, len);
        }
        let data = w.bytes();
        let mut bits = Bits {
            data: &data,
            pos: 2,
            bit: 0,
            nbits: 0,
        };
        codes.iter().map(|_| h.decode(&mut bits)).collect()
    }

    #[test]
    fn the_rfc_example_codes() {
        // RFC 1951 section 3.2.2: ABCDEFGH with lengths 3,3,3,3,3,2,4,4.
        let lengths = [3u8, 3, 3, 3, 3, 2, 4, 4];
        let want: [(u32, u8); 8] = [
            (0b010, 3),
            (0b011, 3),
            (0b100, 3),
            (0b101, 3),
            (0b110, 3),
            (0b00, 2),
            (0b1110, 4),
            (0b1111, 4),
        ];
        let (codes, tally) = canonical_codes(&lengths).unwrap();
        let got: Vec<(u32, u8)> = codes.iter().map(|&(_, code, len)| (code, len)).collect();
        assert_eq!(got, want);
        let syms: Vec<u16> = codes.iter().map(|&(s, _, _)| s).collect();
        assert_eq!(syms, (0..8).collect::<Vec<u16>>());
        // Step 1 of the example: bl_count[2] = 1, [3] = 5, [4] = 2.
        assert_eq!(&tally.bl_count[1..5], &[0, 1, 5, 2]);
        // 1/4 + 5/8 + 2/16 = 1: complete.
        assert_eq!(tally.unused, 0);
        let h = Huffman::checked(&lengths, false).unwrap();
        let input: Vec<(u32, u32)> = want.iter().map(|&(c, l)| (c, u32::from(l))).collect();
        let out: Vec<u16> = decode_codes(&h, &input)
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(out, (0..8).collect::<Vec<u16>>());
    }

    #[test]
    fn a_dynamic_block_with_the_rfc_example_lengths() {
        // The literal/length code gives 'A'..'G' (65..=71) the example
        // lengths 3,3,3,3,3,2,4 and the end of block (256), the last
        // symbol in order, the 4 of H: so A..G are 010, 011, 100, 101,
        // 110, 00, 1110 and 256 is 1111. No distance code (HDIST 1 with
        // length 0): a block of literals only.
        //
        // The code length code: symbols 0, 3 and 18 of length 2 and 2
        // and 4 of length 3 (3/4 + 2/8 = 1). Section 3.2.2: next_code[2]
        // = 0, next_code[3] = (0 + 3) << 1 = 6; in symbol order 0 -> 00,
        // 2 -> 110, 3 -> 01, 4 -> 111, 18 -> 10.
        let mut l = [0u32; 19];
        l[0] = 2;
        l[3] = 2;
        l[18] = 2;
        l[2] = 3;
        l[4] = 3;
        let mut w = W::new();
        dyn_header(&mut w, true, l);
        let run18 = |w: &mut W, k: u32| {
            w.code(0b10, 2);
            w.put(k - 11, 7);
        };
        let length = |w: &mut W, n: u32| match n {
            0 => w.code(0b00, 2),
            2 => w.code(0b110, 3),
            3 => w.code(0b01, 2),
            _ => w.code(0b111, 3),
        };
        run18(&mut w, 65); // 0..=64
        for n in [3, 3, 3, 3, 3, 2, 4] {
            length(&mut w, n); // 'A'..='G'
        }
        run18(&mut w, 138); // 72..=209
        run18(&mut w, 46); // 210..=255
        length(&mut w, 4); // 256
        length(&mut w, 0); // distance code 0: unused
        let text = b"CABBAGEFACADE";
        for &b in text {
            let (code, len) = match b {
                b'A' => (0b010, 3),
                b'B' => (0b011, 3),
                b'C' => (0b100, 3),
                b'D' => (0b101, 3),
                b'E' => (0b110, 3),
                b'F' => (0b00, 2),
                _ => (0b1110, 4),
            };
            w.code(code, len);
        }
        w.code(0b1111, 4);
        assert_eq!(zlib_decompress(&w.finish(text), 100).unwrap(), text);
    }

    #[test]
    fn a_single_distance_code_of_one_bit() {
        // RFC 1951 section 3.2.7: one distance code of one bit is
        // allowed. The literal/length code: 'a' of length 1 (0), 256 and
        // 257 of length 2 (10, 11); the distance code: symbol 0 (distance
        // 1) of length 1 (0). "a", then length 3 at distance 1: "aaaa".
        let mut l = clen4();
        l[2] = 2;
        l[0] = 3;
        l[1] = 3;
        // As in an_incomplete_code_is_refused: 2 -> 00, 17 -> 01,
        // 18 -> 10, 0 -> 110, 1 -> 111.
        let mut w = W::new();
        w.block(true, 2);
        w.put(1, 5); // HLIT: 258
        w.put(0, 5); // HDIST: 1
        w.put(15, 4); // HCLEN: 19
        for &i in CLEN_ORDER.iter() {
            w.put(l[i], 3);
        }
        let run18 = |w: &mut W, k: u32| {
            w.code(0b10, 2);
            w.put(k - 11, 7);
        };
        let make = |tail: &dyn Fn(&mut W)| {
            let mut w2 = W {
                out: w.out.clone(),
                bit: w.bit,
                n: w.n,
            };
            run18(&mut w2, 97);
            w2.code(0b111, 3); // 'a': length 1
            run18(&mut w2, 138);
            run18(&mut w2, 20);
            w2.code(0b00, 2); // 256: length 2
            w2.code(0b00, 2); // 257: length 2
            w2.code(0b111, 3); // distance 0: length 1
            tail(&mut w2);
            w2
        };
        let good = make(&|w: &mut W| {
            w.code(0, 1); // 'a'
            w.code(0b11, 2); // 257: length 3
            w.code(0, 1); // distance code 0: distance 1
            w.code(0b10, 2); // 256
        });
        assert_eq!(zlib_decompress(&good.finish(b"aaaa"), 10).unwrap(), b"aaaa");
        // The unused distance bit string 1 is refused.
        let bad = make(&|w: &mut W| {
            w.code(0, 1);
            w.code(0b11, 2);
            w.code(1, 1);
            w.put(0, 16);
        });
        assert_eq!(
            zlib_decompress(&bad.finish(b"aaaa"), 10),
            Err(c::ZLIB_BAD_DATA)
        );
        // Decoding the one-bit code directly: 0 is the symbol; 1 is read
        // on to the longest length (15 bits) and then refused; input
        // that ends before that is truncated.
        let h = Huffman::checked(&[1], true).unwrap();
        assert_eq!(decode_codes(&h, &[(0, 1)]), vec![Ok(0)]);
        assert_eq!(
            decode_codes(&h, &[(1 << 14, 15)]),
            vec![Err(c::ZLIB_BAD_DATA)]
        );
        let mut bits = Bits {
            data: &[0x01],
            pos: 0,
            bit: 0,
            nbits: 0,
        };
        assert_eq!(h.decode(&mut bits), Err(c::ZLIB_TRUNCATED));
        // An empty code decodes nothing.
        let none = Huffman::checked(&[0], true).unwrap();
        assert_eq!(decode_codes(&none, &[(0, 15)]), vec![Err(c::ZLIB_BAD_DATA)]);
    }

    #[test]
    fn more_incomplete_and_over_subscribed_sets() {
        // Incomplete: 1/2 + 1/4 leaves 1/4. Refused for a dynamic block,
        // built as it is for a fixed one (like the fixed distance code).
        assert!(Huffman::checked(&[1, 2], false).is_err());
        assert!(Huffman::checked(&[1, 2], true).is_err());
        let h = Huffman::fixed(&[1, 2]).unwrap();
        assert_eq!(
            decode_codes(&h, &[(0, 1), (0b10, 2), (0b11 << 13, 15)]),
            vec![Ok(0), Ok(1), Err(c::ZLIB_BAD_DATA)]
        );
        // One code that is not one bit long is refused.
        assert!(Huffman::checked(&[2], true).is_err());
        assert!(Huffman::checked(&[0, 3], false).is_err());
        let (_, t) = canonical_codes(&[1, 2]).unwrap();
        assert_eq!(t.unused, 1 << 13);
        // Over-subscribed: 1/2 + 1/4 + 1/4 + 1/8 is more than 1, at the
        // longest length too; refused both ways.
        for set in [&[1u8, 2, 2, 3][..], &[1, 1, 15][..]] {
            assert_eq!(Huffman::fixed(set).err(), Some(c::ZLIB_BAD_DATA));
            assert_eq!(Huffman::checked(set, true).err(), Some(c::ZLIB_BAD_DATA));
        }
        // Three codes of 15 bits fit, but leave the rest unused.
        assert!(Huffman::fixed(&[15; 3]).is_ok());
        assert!(Huffman::checked(&[15; 3], false).is_err());
        // A length over 15 is refused.
        assert!(Huffman::fixed(&[16]).is_err());
        assert!(Huffman::checked(&[1, 16], false).is_err());
    }

    #[test]
    fn the_longest_code_length() {
        // Lengths 1, 2, ..., 14, 15, 15 make a complete code:
        // 1/2 + ... + 1/2^14 + 2/2^15 = 1. In canonical order the
        // symbol of length k (k < 15) is k - 1 ones then a zero; the two
        // of length 15 are fourteen ones then 0 and 1.
        let mut lengths: Vec<u8> = (1..=15).collect();
        lengths.push(15);
        let h = Huffman::checked(&lengths, false).unwrap();
        let mut input = Vec::new();
        for k in 1..=14u32 {
            input.push(((1u32 << k) - 2, k));
        }
        input.push(((1 << 15) - 2, 15));
        input.push(((1 << 15) - 1, 15));
        let out: Vec<u16> = decode_codes(&h, &input)
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(out, (0..16).collect::<Vec<u16>>());
        // One more code of 15 bits over-subscribes it.
        lengths.push(15);
        assert!(Huffman::checked(&lengths, false).is_err());
    }

    #[test]
    fn the_fixed_codes_at_their_boundaries() {
        // RFC 1951 section 3.2.6: the first and last symbol of each range.
        let (lit, dist) = fixed().unwrap();
        let syms = [0u32, 143, 144, 255, 256, 279, 280, 287];
        let mut w = W::new();
        for &s in &syms {
            fixed_lit(&mut w, s);
        }
        let data = w.bytes();
        let mut bits = Bits {
            data: &data,
            pos: 2,
            bit: 0,
            nbits: 0,
        };
        for &s in &syms {
            assert_eq!(lit.decode(&mut bits), Ok(u16::try_from(s).unwrap()));
        }
        // The distance codes are five bits, 0..=29.
        let input: Vec<(u32, u32)> = (0..30).map(|d| (d, 5)).collect();
        let out: Vec<u16> = decode_codes(dist, &input)
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(out, (0..30).collect::<Vec<u16>>());
        assert_eq!(
            decode_codes(dist, &[(31 << 10, 15)]),
            vec![Err(c::ZLIB_BAD_DATA)]
        );
    }

    #[test]
    fn a_stream_that_ends_without_its_final_block() {
        // A stored block with BFINAL 0, and nothing after it.
        let mut w = W::new();
        w.block(false, 0);
        let mut z = w.bytes();
        z.extend_from_slice(&4u16.to_le_bytes());
        z.extend_from_slice(&(!4u16).to_le_bytes());
        z.extend_from_slice(b"data");
        assert_eq!(zlib_decompress(&z, 10), Err(c::ZLIB_TRUNCATED));
        // The same followed by four checksum bytes: they are read as the
        // next block header, so it is still not a valid stream.
        z.extend_from_slice(&adler32(b"data").to_be_bytes());
        assert!(zlib_decompress(&z, 10).is_err());
    }

    #[test]
    fn a_wrong_checksum_is_refused() {
        for good in [zlib_stored(b"data"), fixed_abc(), dynamic_aaaa()] {
            let mut b = good.clone();
            let n = b.len();
            b[n - 1] ^= 1;
            assert_eq!(zlib_decompress(&b, 100), Err(c::ZLIB_BAD_CHECKSUM));
            // A missing checksum is input that ends early.
            assert_eq!(zlib_decompress(&good[..n - 4], 100), Err(c::ZLIB_TRUNCATED));
        }
    }

    #[test]
    fn a_symbol_outside_the_alphabet() {
        // Literal/length symbols 286 and 287 do not occur (section 3.2.6).
        let mut w = W::new();
        w.block(true, 1);
        fixed_lit(&mut w, 286);
        assert_eq!(zlib_decompress(&w.finish(b""), 10), Err(c::ZLIB_BAD_DATA));
    }

    #[test]
    fn a_bomb_stops_at_the_cap() {
        // One literal, then the longest copy (258) at distance 1, many
        // times: about 258 bytes of output per 13 bits of input.
        let mut w = W::new();
        w.block(true, 1);
        fixed_lit(&mut w, u32::from(b'x'));
        for _ in 0..100_000 {
            fixed_lit(&mut w, 285);
            w.code(0, 5);
        }
        fixed_lit(&mut w, 256);
        let z = w.finish(b"");
        assert_eq!(zlib_decompress(&z, 1 << 20), Err(c::ZLIB_TOO_LARGE));
    }

    /// A small xorshift generator (Marsaglia's 64-bit shifts 13, 7, 17)
    /// with a fixed seed, so the run is the same every time.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn mutations_and_truncations_of_valid_streams() {
        let mut bomb = W::new();
        bomb.block(true, 1);
        fixed_lit(&mut bomb, u32::from(b'y'));
        for _ in 0..40 {
            fixed_lit(&mut bomb, 285);
            bomb.code(0, 5);
        }
        fixed_lit(&mut bomb, 256);
        let bomb = bomb.finish(&[b'y'; 1 + 258 * 40]);
        let streams = [
            zlib_stored(b"stored data for mutation"),
            fixed_abc(),
            dynamic_aaaa(),
            bomb,
        ];
        for s in &streams {
            assert!(zlib_decompress(s, 1 << 20).is_ok());
        }
        const CAP: usize = 4096;
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..5000 {
            let base = &streams[round % streams.len()];
            let mut b = base.clone();
            match rng.below(3) {
                0 => b.truncate(rng.below(b.len())),
                1 => {
                    for _ in 0..1 + rng.below(4) {
                        let i = rng.below(b.len());
                        b[i] ^= 1 << rng.below(8);
                    }
                }
                _ => {
                    let i = rng.below(b.len());
                    b[i] = rng.next() as u8;
                    let cut = i + rng.below(b.len() - i);
                    b.truncate(cut.max(1));
                }
            }
            match zlib_decompress(&b, CAP) {
                Ok(out) => assert!(out.len() <= CAP, "round {round}"),
                Err(code) => assert!(codes::ALL.contains(&code), "round {round}"),
            }
        }
    }
}
