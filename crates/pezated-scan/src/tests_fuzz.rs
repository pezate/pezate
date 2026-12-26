// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Fuzz-style property tests of the scanner's parsers of untrusted bytes:
//! the ELF parser ([`crate::elf::parse_pieces`] and
//! [`crate::elf::ranges_needed_in`]), the `.dep-v0` reader
//! ([`crate::deps::parse_rust`]) and the parent's reader of the parser
//! child's reply lines ([`crate::elfchild::decode_reply`]).
//!
//! No fuzzing crate is used: a fixed-seed xorshift64 generator mutates
//! valid synthetic samples (built here and in `tests/support`, byte by
//! byte; no binary from the host). Mutations: bit flips, random bytes,
//! inserted and deleted runs, truncation, copied chunks, and fields of
//! the ELF header and of the program and section header tables set to
//! edge values (field offsets from the System V gABI, "ELF Header",
//! "Program Header", "Section Header"). Every result is checked: a
//! refusal has a known code, every cap is kept, the same input gives the
//! same result, a parsed result goes through the child's reply line and
//! back unchanged, and no single call takes longer than the child's
//! timeout.
//!
//! The seeds are fixed so a CI run is the same every time. The
//! `#[ignore]` tests run many more rounds, for manual use:
//! `cargo test -p pezated-scan --release fuzz_long -- --ignored`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use crate::deps::{self, Embedded};
use crate::elf::{self, codes as c, ElfFacts};
use crate::elfchild::{self, Reply};
use crate::tests_deps::deps_elf;
use crate::tests_elf;

/// The longest one call may take: the parser child's wall-clock
/// timeout. Debug builds are slower than the release build the child
/// runs, so this is a loose bound.
const SLOW: Duration = elfchild::TIMEOUT;

/// A fixed-seed xorshift64 generator (Marsaglia's shifts 13, 7, 17).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        // A zero state would stay zero.
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    /// A number in `0..n` (0 when `n` is 0).
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// Times the calls and keeps the slowest.
#[derive(Default)]
struct Clock {
    calls: u64,
    total: Duration,
    slowest: Duration,
}

impl Clock {
    fn time<T>(&mut self, what: &str, f: impl FnOnce() -> T) -> T {
        let t = Instant::now();
        let r = f();
        let d = t.elapsed();
        assert!(d < SLOW, "{what} took {d:?}");
        self.calls += 1;
        self.total += d;
        self.slowest = self.slowest.max(d);
        r
    }
    fn report(&self, name: &str, start: Instant) {
        eprintln!(
            "{name}: {} calls, {:?} in calls, slowest {:?}, {:?} in all",
            self.calls,
            self.total,
            self.slowest,
            start.elapsed()
        );
    }
}

/// Edge values for a field of `width` bytes, and some near the caps.
fn edge(rng: &mut Rng, width: usize, file_len: usize) -> u64 {
    let v = match rng.below(16) {
        0 => 0,
        1 => 1,
        2 => u64::MAX,
        3 => u64::MAX - 1,
        4 => 1 << 63,
        5 => 0x7fff_ffff,
        6 => 0xffff_ffff,
        7 => 0xffff,
        8 => 0xff00,
        9 => elf::MAX_READ,
        10 => elf::MAX_READ + 1,
        11 => elf::HEAD_LEN,
        12 => deps::MAX_SECTION + 1,
        13 => file_len as u64,
        14 => (file_len as u64).wrapping_sub(1 + rng.below(16) as u64),
        _ => rng.next() % 0x2_0000,
    };
    if width >= 8 {
        v
    } else {
        v & ((1u64 << (width * 8)) - 1)
    }
}

/// Write `v` in `width` bytes at `at`, in the given byte order.
fn put(b: &mut [u8], at: usize, width: usize, v: u64, le: bool) {
    let Some(dst) = b.get_mut(at..at + width) else {
        return;
    };
    for (i, d) in dst.iter_mut().enumerate() {
        let shift = if le { i } else { width - 1 - i } * 8;
        *d = (v >> shift) as u8;
    }
}

fn get(b: &[u8], at: usize, width: usize, le: bool) -> Option<u64> {
    let s = b.get(at..at + width)?;
    let mut v = 0u64;
    for (i, x) in s.iter().enumerate() {
        let shift = if le { i } else { width - 1 - i } * 8;
        v |= u64::from(*x) << shift;
    }
    Some(v)
}

/// A valid sample and the `(offset, width)` of its header and table
/// fields.
struct Sample {
    bytes: Vec<u8>,
    le: bool,
    fields: Vec<(usize, usize)>,
}

impl Sample {
    fn new(bytes: Vec<u8>) -> Sample {
        let is64 = bytes.get(4) == Some(&2);
        let le = bytes.get(5) != Some(&2);
        // gABI "ELF Header": the offsets after e_ident.
        let (hdr, phoff_at, shoff_at, word): (&[(usize, usize)], usize, usize, usize) = if is64 {
            (
                &[
                    (16, 2),
                    (18, 2),
                    (20, 4),
                    (24, 8),
                    (32, 8),
                    (40, 8),
                    (48, 4),
                    (52, 2),
                    (54, 2),
                    (56, 2),
                    (58, 2),
                    (60, 2),
                    (62, 2),
                ],
                32,
                40,
                8,
            )
        } else {
            (
                &[
                    (16, 2),
                    (18, 2),
                    (20, 4),
                    (24, 4),
                    (28, 4),
                    (32, 4),
                    (36, 4),
                    (40, 2),
                    (42, 2),
                    (44, 2),
                    (46, 2),
                    (48, 2),
                    (50, 2),
                ],
                28,
                32,
                4,
            )
        };
        let mut fields: Vec<(usize, usize)> = hdr.to_vec();
        // e_ident: class, data, version.
        fields.extend([(4, 1), (5, 1), (6, 1)]);
        let (phnum_at, shnum_at) = if is64 { (56, 60) } else { (44, 48) };
        let phoff = get(&bytes, phoff_at, word, le).unwrap_or(0) as usize;
        let shoff = get(&bytes, shoff_at, word, le).unwrap_or(0) as usize;
        let phnum = get(&bytes, phnum_at, 2, le).unwrap_or(0) as usize;
        let shnum = get(&bytes, shnum_at, 2, le).unwrap_or(0) as usize;
        // gABI "Program Header" and "Section Header": the entry layouts.
        let (phent, ph): (usize, &[(usize, usize)]) = if is64 {
            (
                56,
                &[
                    (0, 4),
                    (4, 4),
                    (8, 8),
                    (16, 8),
                    (24, 8),
                    (32, 8),
                    (40, 8),
                    (48, 8),
                ],
            )
        } else {
            (
                32,
                &[
                    (0, 4),
                    (4, 4),
                    (8, 4),
                    (12, 4),
                    (16, 4),
                    (20, 4),
                    (24, 4),
                    (28, 4),
                ],
            )
        };
        let (shent, sh): (usize, &[(usize, usize)]) = if is64 {
            (
                64,
                &[
                    (0, 4),
                    (4, 4),
                    (8, 8),
                    (16, 8),
                    (24, 8),
                    (32, 8),
                    (40, 4),
                    (44, 4),
                    (48, 8),
                    (56, 8),
                ],
            )
        } else {
            (
                40,
                &[
                    (0, 4),
                    (4, 4),
                    (8, 4),
                    (12, 4),
                    (16, 4),
                    (20, 4),
                    (24, 4),
                    (28, 4),
                    (32, 4),
                    (36, 4),
                ],
            )
        };
        for i in 0..phnum {
            for &(o, w) in ph {
                fields.push((phoff + i * phent + o, w));
            }
        }
        for i in 0..shnum {
            for &(o, w) in sh {
                fields.push((shoff + i * shent + o, w));
            }
        }
        fields.retain(|&(o, w)| o + w <= bytes.len());
        Sample { bytes, le, fields }
    }
}

/// One random mutation of `b`.
fn mutate(rng: &mut Rng, s: &Sample, b: &mut Vec<u8>) {
    let len = b.len();
    match rng.below(9) {
        0 => {
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(b.len());
                if let Some(x) = b.get_mut(i) {
                    *x ^= 1 << rng.below(8);
                }
            }
        }
        1 => {
            let i = rng.below(len);
            if let Some(x) = b.get_mut(i) {
                *x = rng.byte();
            }
        }
        2 => {
            // Insert a run of random or repeated bytes.
            let i = rng.below(len + 1);
            let n = 1 + rng.below(64);
            let fill = rng.byte();
            let run: Vec<u8> = (0..n)
                .map(|_| if rng.below(2) == 0 { fill } else { rng.byte() })
                .collect();
            b.splice(i..i, run);
        }
        3 => {
            let i = rng.below(len);
            let n = (1 + rng.below(64)).min(len - i.min(len));
            b.drain(i..i + n);
        }
        4 => b.truncate(rng.below(len + 1)),
        5 => {
            // Copy a chunk over another place.
            let n = 1 + rng.below(128);
            if len > n {
                let from = rng.below(len - n);
                let to = rng.below(len - n);
                let chunk = b[from..from + n].to_vec();
                b[to..to + n].copy_from_slice(&chunk);
            }
        }
        6 | 7 => {
            // A header or table field set to an edge value, in the
            // sample's byte order (or the other one).
            for _ in 0..1 + rng.below(3) {
                if s.fields.is_empty() {
                    break;
                }
                let (at, w) = s.fields[rng.below(s.fields.len())];
                let le = if rng.below(8) == 0 { !s.le } else { s.le };
                let v = edge(rng, w, len);
                put(b, at, w, v, le);
            }
        }
        _ => {
            // Any aligned word set to an edge value (note headers,
            // dynamic entries, string table offsets).
            let w = [2, 4, 8][rng.below(3)];
            if len >= w {
                let at = rng.below(len - w + 1) & !(w - 1);
                let v = edge(rng, w, len);
                put(b, at, w, v, s.le);
            }
        }
    }
}

/// The checks every [`ElfFacts`] must pass.
fn check_facts(f: &ElfFacts, what: &str) {
    let mut seen = Vec::new();
    for p in &f.problems {
        assert!(c::PROBLEMS.contains(p), "{what}: unknown problem {p}");
        assert!(!seen.contains(p), "{what}: problem {p} twice");
        seen.push(*p);
    }
    assert_eq!(f.machine_name, elf::machine_name(f.machine), "{what}");
    if let Some(i) = &f.interp {
        assert!(!i.is_empty() && i.len() <= elf::MAX_INTERP, "{what}");
        assert!(!i.contains(&0), "{what}: NUL in interp");
    }
    if let Some(id) = &f.build_id {
        assert!(id.len() % 2 == 0, "{what}: {id}");
        let n = id.len() / 2;
        assert!(
            (elf::BUILD_ID_MIN..=elf::BUILD_ID_MAX).contains(&n),
            "{what}: build-id of {n} bytes"
        );
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{what}: {id}"
        );
    }
    assert!(f.needed.len() <= elf::MAX_NEEDED, "{what}");
    for n in &f.needed {
        assert!(!n.is_empty() && n.len() <= elf::MAX_NEEDED_LEN, "{what}");
        assert!(!n.contains(&0), "{what}: NUL in a name");
    }
    assert!(f.embedded.len() <= 1, "{what}");
    for e in &f.embedded {
        check_embedded(e, what);
    }
}

/// The checks every [`Embedded`] must pass.
fn check_embedded(e: &Embedded, what: &str) {
    let mut seen = Vec::new();
    for p in &e.problems {
        assert!(deps::codes::ALL.contains(p), "{what}: unknown code {p}");
        assert!(!seen.contains(p), "{what}: code {p} twice");
        seen.push(*p);
    }
    assert!(e.modules.len() <= deps::MAX_MODULES, "{what}");
    for m in &e.modules {
        assert!(e.ecosystem.valid_name(&m.name), "{what}: {:?}", m.name);
        assert!(
            deps::valid_version(e.ecosystem, &m.version),
            "{what}: {:?}",
            m.version
        );
        assert!(m.name.is_ascii() && m.version.is_ascii(), "{what}");
    }
    // A list that failed as a whole has no packages.
    let whole = [
        deps::codes::DEPS_SECTION_TOO_LARGE,
        deps::codes::DEPS_SECTION_TRUNCATED,
        deps::codes::DEPS_NAMES_NOT_READ,
        deps::codes::RUST_BAD_ZLIB,
        deps::codes::RUST_TOO_LARGE,
        deps::codes::RUST_BAD_JSON,
    ];
    if e.problems.iter().any(|p| whole.contains(p)) {
        assert!(e.modules.is_empty(), "{what}: {:?}", e.problems);
        assert_eq!(e.problems.len(), 1, "{what}: {:?}", e.problems);
    }
    if e.problems.contains(&deps::codes::DEPS_TOO_MANY) {
        assert_eq!(e.modules.len(), deps::MAX_MODULES, "{what}");
    }
}

/// Parse `pieces` and check the result: a known refusal, or facts that
/// keep every cap, are the same on a second call, and go through the
/// child's reply line and back unchanged.
fn check_parse(clock: &mut Clock, pieces: &[(u64, &[u8])], what: &str) -> Option<ElfFacts> {
    let r = clock.time(what, || elf::parse_pieces(pieces));
    assert_eq!(r, elf::parse_pieces(pieces), "{what}: not the same twice");
    match r {
        Ok(f) => {
            check_facts(&f, what);
            let reply = Reply::Parsed(f.clone());
            let line = elfchild::encode_reply(&reply);
            assert!(line.len() <= elfchild::MAX_LINE, "{what}");
            assert_eq!(
                elfchild::decode_reply(&line),
                Some(reply),
                "{what}: the reply line does not decode to the facts"
            );
            Some(f)
        }
        Err(e) => {
            assert!(c::REFUSALS.contains(&e), "{what}: unknown refusal {e}");
            let reply = Reply::Refused(e);
            let line = elfchild::encode_reply(&reply);
            assert_eq!(elfchild::decode_reply(&line), Some(reply), "{what}");
            None
        }
    }
}

/// Check a range list of [`elf::ranges_needed_in`] for a file of `size`.
fn check_ranges(r: &[(u64, u64)], size: u64, what: &str) {
    assert!(r.len() <= elf::MAX_PIECES, "{what}: {} ranges", r.len());
    let mut total: u64 = 0;
    let mut prev_end = 0u64;
    for (i, &(o, l)) in r.iter().enumerate() {
        assert!(l > 0, "{what}: empty range {i}");
        let end = o.checked_add(l).unwrap();
        assert!(end <= size, "{what}: range {i} past the file");
        if i > 0 {
            // Sorted and merged: not even touching.
            assert!(o > prev_end, "{what}: ranges {r:?}");
        }
        prev_end = end;
        total += l;
    }
    assert!(total <= elf::MAX_READ, "{what}: {total} bytes");
    // The parent's own check of a child's `want` list.
    assert!(elfchild::want_ok(r, size) || r.is_empty(), "{what}: {r:?}");
}

fn read<'a>(file: &'a [u8], ranges: &[(u64, u64)]) -> Vec<(u64, &'a [u8])> {
    ranges
        .iter()
        .map(|&(o, l)| (o, &file[o as usize..(o + l) as usize]))
        .collect()
}

/// Cut `b` into pieces at random places, leaving random holes, sometimes
/// more than [`elf::MAX_PIECES`] of them.
fn split<'a>(rng: &mut Rng, b: &'a [u8]) -> Vec<(u64, &'a [u8])> {
    let mut out = Vec::new();
    let want = 1 + rng.below(elf::MAX_PIECES + 8);
    let step = (b.len() / want).max(1);
    let mut at = 0;
    while at < b.len() {
        let n = (1 + rng.below(2 * step)).min(b.len() - at);
        if rng.below(4) != 0 {
            out.push((at as u64, &b[at..at + n]));
        }
        at += n;
        // A hole.
        if rng.below(3) == 0 {
            at += rng.below(step);
        }
    }
    out
}

/// Pieces that are not valid input: out of order, overlapping, past
/// `u64::MAX`, or too many.
fn bad_pieces<'a>(rng: &mut Rng, b: &'a [u8]) -> Vec<(u64, &'a [u8])> {
    let n = b.len().max(2);
    let a = &b[..b.len().min(n / 2).max(1).min(b.len())];
    match rng.below(4) {
        0 => vec![(a.len() as u64 + 10, a), (0, a)],
        1 => vec![(0, a), (a.len() as u64 - 1, a)],
        2 => vec![(u64::MAX - rng.below(a.len()) as u64, a)],
        _ => (0..=elf::MAX_PIECES as u64)
            .map(|i| (i * 1000, &a[..0]))
            .collect(),
    }
}

/// The base samples: the images of the ELF tests (also with a gap that
/// pushes the tables past the head) and images with a `.dep-v0`
/// section.
fn samples() -> Vec<Sample> {
    let mut v: Vec<Vec<u8>> = tests_elf::images().iter().map(|i| i.build()).collect();
    for mut i in tests_elf::images().into_iter().take(2) {
        i.gap = elf::HEAD_LEN as usize + 4096;
        v.push(i.build());
    }
    let rust = deps_elf::rust_image();
    v.push(rust.build());
    let mut be32 = rust.clone();
    be32.is64 = false;
    be32.le = false;
    v.push(be32.build());
    let mut ext = rust.clone();
    ext.count_in_sh0 = true;
    ext.index_in_sh0 = true;
    v.push(ext.build());
    let mut far = rust.clone();
    far.gap = elf::HEAD_LEN as usize;
    far.fillers = 3;
    v.push(far.build());
    // A section that inflates to 64 KiB of one byte (not JSON).
    v.push(
        deps_elf::Image::new(vec![deps_elf::Section::new(
            deps::RUST_SECTION,
            deps_elf::zlib_repeat(b' ', 254),
        )])
        .build(),
    );
    v.into_iter().map(Sample::new).collect()
}

/// The ELF parser on mutated samples, in four ways of reading: the whole
/// buffer, the ranges a reader would read, random pieces with holes, and
/// pieces that are not valid.
fn fuzz_elf(rounds: usize, seed: u64) {
    let start = Instant::now();
    let mut rng = Rng::new(seed);
    let samples = samples();
    let mut clock = Clock::default();
    let mut parsed = 0;
    for s in &samples {
        let f = check_parse(&mut clock, &[(0, &s.bytes)], "base");
        assert!(f.is_some_and(|f| !f.truncated));
    }
    for round in 0..rounds {
        let s = &samples[rng.below(samples.len())];
        let mut b = s.bytes.clone();
        for _ in 0..1 + rng.below(3) {
            mutate(&mut rng, s, &mut b);
        }
        let what = format!("round {round} seed {seed:#x}");
        let size = b.len() as u64;
        match rng.below(4) {
            0 => {
                if check_parse(&mut clock, &[(0, &b)], &what).is_some() {
                    parsed += 1;
                }
            }
            1 => {
                // As the reader does: the head, then the ranges asked
                // for, until they settle (at most `MAX_ROUNDS` reads).
                let head = &b[..b.len().min(elf::HEAD_LEN as usize)];
                let mut want = clock.time(&what, || elf::ranges_needed(head, size));
                check_ranges(&want, size, &what);
                let mut settled = false;
                for _ in 1..crate::elfread::MAX_ROUNDS {
                    let pieces = read(&b, &want);
                    let next = clock.time(&what, || elf::ranges_needed_in(&pieces, size));
                    check_ranges(&next, size, &what);
                    if next == want {
                        settled = true;
                        break;
                    }
                    want = next;
                }
                let Some(f) = check_parse(&mut clock, &read(&b, &want), &what) else {
                    continue;
                };
                parsed += 1;
                // When the ranges settled without reaching a cap, what
                // they give parses as the whole file does.
                let total: u64 = want.iter().map(|r| r.1).sum();
                if settled && want.len() < elf::MAX_PIECES && total < elf::MAX_READ {
                    let whole = elf::parse(&b);
                    assert_eq!(Ok(f), whole, "{what}: {want:?}");
                }
            }
            2 => {
                let pieces = split(&mut rng, &b);
                let r = check_parse(&mut clock, &pieces, &what);
                if pieces.len() > elf::MAX_PIECES {
                    assert!(r.is_none(), "{what}");
                } else if r.is_some() {
                    parsed += 1;
                }
                // The ranges from any pieces keep the caps too, even for
                // a stated size that is not the buffer's.
                let stated = [size, size / 2, u64::MAX][rng.below(3)];
                let r = clock.time(&what, || elf::ranges_needed_in(&pieces, stated));
                check_ranges(&r, stated, &what);
            }
            _ => {
                if b.is_empty() {
                    continue;
                }
                let pieces = bad_pieces(&mut rng, &b);
                let r = clock.time(&what, || elf::parse_pieces(&pieces));
                assert_eq!(r, Err(c::BAD_PIECES), "{what}: {pieces:?}");
                let r = clock.time(&what, || elf::ranges_needed_in(&pieces, size));
                check_ranges(&r, size, &what);
            }
        }
    }
    // Most mutations still parse, so the checks of the facts ran.
    assert!(parsed > rounds / 4, "{parsed} of {rounds} parsed");
    clock.report("fuzz_elf", start);
}

/// More than [`elf::MAX_READ`] bytes in all is refused, and so is a
/// total that overflows.
#[test]
fn fuzz_piece_totals() {
    let big = vec![0u8; elf::MAX_READ as usize + 1];
    assert_eq!(elf::parse(&big), Err(c::TOO_LARGE));
    let half = &big[..(elf::MAX_READ as usize / 2) + 1];
    let pieces = [(0, half), (elf::MAX_READ, half)];
    assert_eq!(elf::parse_pieces(&pieces), Err(c::TOO_LARGE));
    check_ranges(&elf::ranges_needed_in(&pieces, u64::MAX), u64::MAX, "big");
}

/// Found by [`fuzz_elf`] (seed 2 of the long run, round 46683): a file
/// with no `PT_DYNAMIC` segment, a dynamic section whose linked section
/// is not a string table, and `DT_STRTAB` mapped through a `PT_LOAD`.
/// The parser took the names from the mapped table, but the ranges did
/// not ask for it (they mapped `DT_STRTAB` only for the segment), so the
/// reader's pieces gave a truncated result without the names.
#[test]
fn fuzz_regression_dynamic_section_strtab_range() {
    let mut img = tests_elf::images().swap_remove(1); // 32-bit big-endian
    img.gap = elf::HEAD_LEN as usize + 4096;
    let mut b = img.build();
    let be = |b: &[u8], at: usize| get(b, at, 4, false).unwrap() as usize;
    let (phoff, shoff) = (be(&b, 28), be(&b, 32));
    // Program header 3 is PT_DYNAMIC; section 3 is the string table.
    assert_eq!(be(&b, phoff + 3 * 32), 2);
    put(&mut b, phoff + 3 * 32, 4, 0xffff, false);
    assert_eq!(be(&b, shoff + 3 * 40 + 4), 3);
    put(&mut b, shoff + 3 * 40 + 4, 4, 0, false);
    let whole = elf::parse(&b).unwrap();
    assert_eq!(whole.needed.len(), 2);
    let size = b.len() as u64;
    let mut want = elf::ranges_needed(&b[..elf::HEAD_LEN as usize], size);
    for _ in 1..crate::elfread::MAX_ROUNDS {
        let next = elf::ranges_needed_in(&read(&b, &want), size);
        if next == want {
            break;
        }
        want = next;
    }
    assert_eq!(elf::parse_pieces(&read(&b, &want)), Ok(whole));
}

#[test]
fn fuzz_elf_parsers() {
    fuzz_elf(6000, 0x9e37_79b9_7f4a_7c15);
}

#[test]
#[ignore = "long: run by hand, best with --release"]
fn fuzz_long_elf_parsers() {
    for seed in 1..=20u64 {
        fuzz_elf(50_000, seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
    }
}

/// A `.dep-v0` JSON document of `n` packages, some of them not valid.
fn dep_json(rng: &mut Rng, n: usize) -> String {
    let mut j = String::from("{\"format\":1,\"packages\":[");
    for i in 0..n {
        if i > 0 {
            j.push(',');
        }
        let source = ["crates.io", "CratesIo", "git", "local", "registry"][rng.below(5)];
        let version = ["1.2.3", "0.1.0-alpha.1", "2.0.0+build.5", "1.0", "x"][rng.below(5)];
        j.push_str(&format!(
            "{{\"name\":\"made-up-{i}\",\"version\":\"{version}\",\"source\":\"{source}\",\
             \"dependencies\":[{}]}}",
            i / 2
        ));
    }
    j.push_str("]}");
    j
}

/// One mutation of JSON text, so the inflated document is what changes.
fn mutate_json(rng: &mut Rng, j: &mut Vec<u8>) {
    const TOKENS: &[&[u8]] = &[
        b"{",
        b"}",
        b"[",
        b"]",
        b"\"",
        b"\\",
        b",",
        b":",
        b"null",
        b"1e999",
        b"-0",
        b"\"\\u0000\"",
        b"\"\\ud800\"",
        b"\xff",
        b"\"packages\"",
        b"\"name\"",
        b"\"version\"",
        b"\"source\"",
        b"[[[[[[[[[[",
    ];
    let len = j.len();
    match rng.below(5) {
        0 => {
            let i = rng.below(len);
            if let Some(x) = j.get_mut(i) {
                *x = rng.byte();
            }
        }
        1 => {
            let i = rng.below(len + 1);
            let t = TOKENS[rng.below(TOKENS.len())];
            j.splice(i..i, t.iter().copied());
        }
        2 => {
            let i = rng.below(len);
            let n = (1 + rng.below(16)).min(len - i.min(len));
            j.drain(i..i + n);
        }
        3 => j.truncate(rng.below(len + 1)),
        _ => {
            let i = rng.below(len);
            let n = 1 + rng.below(64);
            if i + n <= len {
                let chunk = j[i..i + n].to_vec();
                let to = rng.below(len + 1);
                j.splice(to..to, chunk);
            }
        }
    }
}

/// The `.dep-v0` reader: mutated JSON in a valid zlib stream, and
/// mutated zlib streams.
fn fuzz_deps(rounds: usize, seed: u64) {
    let start = Instant::now();
    let mut rng = Rng::new(seed);
    let mut clock = Clock::default();
    let mut kept = 0;
    for round in 0..rounds {
        let what = format!("round {round} seed {seed:#x}");
        let n = 1 + rng.below(12);
        let mut j = dep_json(&mut rng, n).into_bytes();
        let z = if rng.below(2) == 0 {
            for _ in 0..1 + rng.below(3) {
                mutate_json(&mut rng, &mut j);
            }
            crate::inflate::zlib_stored(&j)
        } else {
            let mut z = crate::inflate::zlib_stored(&j);
            let s = Sample {
                bytes: z.clone(),
                le: true,
                // The zlib header, the stored block's LEN and NLEN, and
                // the checksum.
                fields: vec![(0, 2), (3, 2), (5, 2), (z.len() - 4, 4)],
            };
            mutate(&mut rng, &s, &mut z);
            z
        };
        let e = clock.time(&what, || deps::parse_rust(&z));
        check_embedded(&e, &what);
        kept += e.modules.len();
        assert_eq!(e, deps::parse_rust(&z), "{what}");
    }
    // A list longer than the cap, and nesting far past the limit.
    let e = clock.time("cap", || {
        deps::parse_rust(&crate::inflate::zlib_stored(
            dep_json(&mut rng, deps::MAX_MODULES * 2).as_bytes(),
        ))
    });
    check_embedded(&e, "cap");
    let deep = format!(
        "{{\"packages\":{}{}}}",
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    let e = clock.time("deep", || {
        deps::parse_rust(&crate::inflate::zlib_stored(deep.as_bytes()))
    });
    assert_eq!(e.problems, vec![deps::codes::RUST_BAD_JSON]);
    assert!(kept > 0);
    clock.report("fuzz_deps", start);
}

#[test]
fn fuzz_deps_reader() {
    fuzz_deps(3000, 0x2545_f491_4f6c_dd1d);
}

#[test]
#[ignore = "long: run by hand, best with --release"]
fn fuzz_long_deps_reader() {
    for seed in 1..=20u64 {
        fuzz_deps(50_000, seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    }
}

/// The parent's reader of reply lines: a line from the child is untrusted
/// (the child parsed a hostile file). Mutated valid lines either decode
/// to a reply that keeps every cap and encodes back to the same line, or
/// are refused.
fn fuzz_replies(rounds: usize, seed: u64) {
    let start = Instant::now();
    let mut rng = Rng::new(seed);
    let mut clock = Clock::default();
    let mut lines: Vec<Vec<u8>> = samples()
        .iter()
        .filter_map(|s| elf::parse(&s.bytes).ok())
        .map(|f| elfchild::encode_reply(&Reply::Parsed(f)))
        .collect();
    lines.push(elfchild::encode_reply(&Reply::Want(vec![
        (0, 64),
        (4096, 128),
    ])));
    lines.push(elfchild::encode_reply(&Reply::Refused(c::NOT_ELF)));
    let mut decoded = 0;
    for round in 0..rounds {
        let what = format!("round {round} seed {seed:#x}");
        let mut b = lines[rng.below(lines.len())].clone();
        for _ in 0..1 + rng.below(2) {
            mutate_json(&mut rng, &mut b);
        }
        let Some(r) = clock.time(&what, || elfchild::decode_reply(&b)) else {
            continue;
        };
        decoded += 1;
        match &r {
            Reply::Parsed(f) => check_facts(f, &what),
            Reply::Refused(code) => assert!(c::REFUSALS.contains(code), "{what}"),
            Reply::Want(w) => assert!(w.len() <= elf::MAX_PIECES, "{what}"),
        }
        assert_eq!(elfchild::encode_reply(&r), b, "{what}: not the exact form");
    }
    assert!(decoded > 0);
    clock.report("fuzz_replies", start);
}

#[test]
fn fuzz_reply_lines() {
    fuzz_replies(3000, 0x0123_4567_89ab_cdef);
}

#[test]
#[ignore = "long: run by hand, best with --release"]
fn fuzz_long_reply_lines() {
    for seed in 1..=20u64 {
        fuzz_replies(50_000, seed.wrapping_mul(0x0123_4567_89ab_cdef));
    }
}
