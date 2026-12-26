// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Synthetic ELF images built here, byte by byte: no binary from the
//! host and no file from outside. Every name and build-id is made up.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::elf::codes as c;
use crate::elf::*;

/// What to put in an image (also used by [`crate::tests_fuzz`]).
#[derive(Clone)]
pub(crate) struct Image {
    pub(crate) class: Class,
    pub(crate) endian: Endian,
    pub(crate) file_type: u16,
    pub(crate) machine: u16,
    pub(crate) interp: Option<Vec<u8>>,
    /// `(name with its NUL, type, descriptor)`.
    pub(crate) notes: Vec<(Vec<u8>, u32, Vec<u8>)>,
    pub(crate) needed: Vec<Vec<u8>>,
    /// Program headers (with a `PT_LOAD` over the whole file).
    pub(crate) segments: bool,
    /// Section headers: a null section, a note section, and the dynamic
    /// section with its string table when there are names.
    pub(crate) sections: bool,
    /// Zero bytes after the program headers, to push the rest of the
    /// image past the head.
    pub(crate) gap: usize,
}

const BASE: u64 = 0x40_0000;

impl Image {
    pub(crate) fn new(class: Class, endian: Endian) -> Image {
        Image {
            class,
            endian,
            file_type: 3,
            machine: 62,
            interp: None,
            notes: Vec::new(),
            needed: Vec::new(),
            segments: true,
            sections: true,
            gap: 0,
        }
    }

    fn is64(&self) -> bool {
        self.class == Class::Elf64
    }

    pub(crate) fn build(&self) -> Vec<u8> {
        let mut w = W {
            b: Vec::new(),
            le: self.endian == Endian::Little,
            is64: self.is64(),
        };
        let (ehsize, phent, shent) = if self.is64() {
            (64, 56, 64)
        } else {
            (52, 32, 40)
        };

        // Layout: header, program headers, gap, interp, notes, string
        // table, dynamic, section headers.
        let mut phnum = 0;
        if self.segments {
            phnum = 1; // PT_LOAD
            if self.interp.is_some() {
                phnum += 1;
            }
            if !self.notes.is_empty() {
                phnum += 1;
            }
            if !self.needed.is_empty() {
                phnum += 1;
            }
        }
        let phoff = ehsize;
        let mut pos = phoff + phnum * phent + self.gap;
        let interp_off = pos;
        let interp_bytes = self.interp.clone().map(|mut v| {
            v.push(0);
            v
        });
        pos += interp_bytes.as_ref().map_or(0, Vec::len);
        pos = pos.next_multiple_of(4);
        let note_off = pos;
        let mut notes = W {
            b: Vec::new(),
            le: w.le,
            is64: w.is64,
        };
        for (name, ty, desc) in &self.notes {
            notes.u32(name.len() as u32);
            notes.u32(desc.len() as u32);
            notes.u32(*ty);
            notes.b.extend_from_slice(name);
            notes.pad(4);
            notes.b.extend_from_slice(desc);
            notes.pad(4);
        }
        pos += notes.b.len();
        let str_off = pos;
        let mut strtab = vec![0u8];
        let mut name_offs = Vec::new();
        for n in &self.needed {
            name_offs.push(strtab.len() as u64);
            strtab.extend_from_slice(n);
            strtab.push(0);
        }
        pos += strtab.len();
        pos = pos.next_multiple_of(8);
        let dyn_off = pos;
        let mut dynw = W {
            b: Vec::new(),
            le: w.le,
            is64: w.is64,
        };
        if !self.needed.is_empty() {
            for o in &name_offs {
                dynw.word(1);
                dynw.word(*o);
            }
            dynw.word(5);
            dynw.word(BASE + str_off as u64);
            dynw.word(10);
            dynw.word(strtab.len() as u64);
            dynw.word(0);
            dynw.word(0);
        }
        pos += dynw.b.len();
        pos = pos.next_multiple_of(8);
        let shoff = pos;
        let mut shnum = 0;
        if self.sections {
            shnum = 1;
            if !self.notes.is_empty() {
                shnum += 1;
            }
            if !self.needed.is_empty() {
                shnum += 2;
            }
        }
        let total = shoff + shnum * shent;

        // ELF header.
        w.b.extend_from_slice(b"\x7fELF");
        w.b.push(if self.is64() { 2 } else { 1 });
        w.b.push(if w.le { 1 } else { 2 });
        w.b.push(1);
        w.b.resize(16, 0);
        w.u16(self.file_type);
        w.u16(self.machine);
        w.u32(1);
        w.word(0); // e_entry
        w.word(if phnum > 0 { phoff as u64 } else { 0 });
        w.word(if shnum > 0 { shoff as u64 } else { 0 });
        w.u32(0); // e_flags
        w.u16(ehsize as u16);
        w.u16(phent as u16);
        w.u16(phnum as u16);
        w.u16(shent as u16);
        w.u16(shnum as u16);
        w.u16(0);
        assert_eq!(w.b.len(), ehsize);

        // Program headers.
        if self.segments {
            w.phdr(1, 0, BASE, total as u64, 4096);
            if let Some(i) = &interp_bytes {
                w.phdr(3, interp_off as u64, 0, i.len() as u64, 1);
            }
            if !self.notes.is_empty() {
                w.phdr(4, note_off as u64, 0, notes.b.len() as u64, 4);
            }
            if !self.needed.is_empty() {
                w.phdr(
                    2,
                    dyn_off as u64,
                    BASE + dyn_off as u64,
                    dynw.b.len() as u64,
                    8,
                );
            }
        }
        w.b.resize(interp_off, 0);
        if let Some(i) = &interp_bytes {
            w.b.extend_from_slice(i);
        }
        w.b.resize(note_off, 0);
        w.b.extend_from_slice(&notes.b);
        assert_eq!(w.b.len(), str_off);
        w.b.extend_from_slice(&strtab);
        w.b.resize(dyn_off, 0);
        w.b.extend_from_slice(&dynw.b);
        w.b.resize(shoff, 0);

        // Section headers.
        if self.sections {
            w.shdr(0, 0, 0, 0, 0);
            if !self.notes.is_empty() {
                w.shdr(7, note_off as u64, notes.b.len() as u64, 0, 4);
            }
            if !self.needed.is_empty() {
                let str_index = shnum as u32 - 1;
                w.shdr(6, dyn_off as u64, dynw.b.len() as u64, str_index, 8);
                w.shdr(3, str_off as u64, strtab.len() as u64, 0, 1);
            }
        }
        assert_eq!(w.b.len(), total);
        w.b
    }
}

/// A writer in the image's byte order and class.
struct W {
    b: Vec<u8>,
    le: bool,
    is64: bool,
}

impl W {
    fn u16(&mut self, v: u16) {
        let a = if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        self.b.extend_from_slice(&a);
    }
    fn u32(&mut self, v: u32) {
        let a = if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        self.b.extend_from_slice(&a);
    }
    fn u64(&mut self, v: u64) {
        let a = if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        self.b.extend_from_slice(&a);
    }
    fn word(&mut self, v: u64) {
        if self.is64 {
            self.u64(v);
        } else {
            self.u32(u32::try_from(v).unwrap());
        }
    }
    fn pad(&mut self, a: usize) {
        let n = self.b.len().next_multiple_of(a);
        self.b.resize(n, 0);
    }
    fn phdr(&mut self, ty: u32, off: u64, vaddr: u64, size: u64, align: u64) {
        self.u32(ty);
        if self.is64 {
            self.u32(5); // p_flags
            self.u64(off);
            self.u64(vaddr);
            self.u64(vaddr);
            self.u64(size);
            self.u64(size);
            self.u64(align);
        } else {
            self.u32(off as u32);
            self.u32(vaddr as u32);
            self.u32(vaddr as u32);
            self.u32(size as u32);
            self.u32(size as u32);
            self.u32(5);
            self.u32(align as u32);
        }
    }
    fn shdr(&mut self, ty: u32, off: u64, size: u64, link: u32, align: u64) {
        self.u32(0); // sh_name
        self.u32(ty);
        self.word(0); // sh_flags
        self.word(0); // sh_addr
        self.word(off);
        self.word(size);
        self.u32(link);
        self.u32(0); // sh_info
        self.word(align);
        self.word(0); // sh_entsize
    }
}

fn gnu_id(len: usize) -> (Vec<u8>, u32, Vec<u8>) {
    let desc = (0..len)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(0xa5))
        .collect();
    (b"GNU\0".to_vec(), 3, desc)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A 64-bit little-endian shared object with everything.
fn full_le64() -> Image {
    let mut i = Image::new(Class::Elf64, Endian::Little);
    i.interp = Some(b"/lib/ld-made-up.so.1".to_vec());
    i.notes = vec![(b"Other\0".to_vec(), 1, vec![1, 2, 3]), gnu_id(20)];
    i.needed = vec![b"libalpha.so.1".to_vec(), b"libbeta.so.2".to_vec()];
    i
}

/// A 32-bit big-endian executable with everything.
fn full_be32() -> Image {
    let mut i = Image::new(Class::Elf32, Endian::Big);
    i.file_type = 2;
    i.machine = 20; // not in the short-name table
    i.interp = Some(b"/lib/ld-other.so.1".to_vec());
    i.notes = vec![gnu_id(20)];
    i.needed = vec![b"libgamma.so.3".to_vec(), b"libdelta.so.4".to_vec()];
    i
}

/// The base images: every kind the builder makes.
pub(crate) fn images() -> Vec<Image> {
    let mut v = vec![full_le64(), full_be32()];
    let mut no_interp = full_le64();
    no_interp.interp = None;
    v.push(no_interp);
    let mut rel = Image::new(Class::Elf64, Endian::Big);
    rel.file_type = 1;
    rel.segments = false;
    rel.notes = vec![gnu_id(16)];
    v.push(rel);
    let mut no_sections = full_be32();
    no_sections.sections = false;
    v.push(no_sections);
    v
}

fn ok(bytes: &[u8]) -> ElfFacts {
    match parse(bytes) {
        Ok(f) => f,
        Err(e) => panic!("refused: {e}"),
    }
}

#[test]
fn le64_full() {
    let img = full_le64();
    let f = ok(&img.build());
    assert_eq!(f.class, Class::Elf64);
    assert_eq!(f.endian, Endian::Little);
    assert_eq!(f.machine, 62);
    assert_eq!(f.machine_name, Some("x86_64"));
    assert_eq!(f.file_type, FileType::Dyn);
    assert_eq!(f.interp.as_deref(), Some(&b"/lib/ld-made-up.so.1"[..]));
    assert_eq!(f.build_id, Some(hex(&gnu_id(20).2)));
    assert_eq!(
        f.needed,
        vec![b"libalpha.so.1".to_vec(), b"libbeta.so.2".to_vec()]
    );
    assert!(!f.truncated);
    assert!(f.problems.is_empty(), "{:?}", f.problems);
}

#[test]
fn be32_full() {
    let f = ok(&full_be32().build());
    assert_eq!(f.class, Class::Elf32);
    assert_eq!(f.endian, Endian::Big);
    assert_eq!(f.machine, 20);
    assert_eq!(f.machine_name, None);
    assert_eq!(f.file_type, FileType::Exec);
    assert_eq!(f.interp.as_deref(), Some(&b"/lib/ld-other.so.1"[..]));
    assert_eq!(f.build_id, Some(hex(&gnu_id(20).2)));
    assert_eq!(
        f.needed,
        vec![b"libgamma.so.3".to_vec(), b"libdelta.so.4".to_vec()]
    );
    assert!(!f.truncated);
    assert!(f.problems.is_empty(), "{:?}", f.problems);
}

#[test]
fn without_interp() {
    let mut img = full_le64();
    img.interp = None;
    let f = ok(&img.build());
    assert_eq!(f.interp, None);
    assert_eq!(f.needed.len(), 2);
    assert!(f.build_id.is_some());
    assert!(!f.truncated);
}

#[test]
fn relocatable_build_id_from_sections() {
    let img = &images()[3];
    let f = ok(&img.build());
    assert_eq!(f.file_type, FileType::Rel);
    assert_eq!(f.build_id, Some(hex(&gnu_id(16).2)));
    assert!(!f.truncated);
}

#[test]
fn names_from_segments_only() {
    let img = &images()[4];
    let f = ok(&img.build());
    assert_eq!(f.needed.len(), 2);
    assert!(f.build_id.is_some());
}

#[test]
fn names_from_sections_when_the_address_does_not_map() {
    let mut img = full_le64();
    img.segments = false;
    let f = ok(&img.build());
    assert_eq!(
        f.needed,
        vec![b"libalpha.so.1".to_vec(), b"libbeta.so.2".to_vec()]
    );
    assert!(f.build_id.is_some());
}

#[test]
fn build_id_lengths() {
    for (len, good) in [(20, true), (7, false), (65, false), (8, true), (64, true)] {
        for base in [full_le64(), full_be32()] {
            let mut img = base;
            img.notes = vec![gnu_id(len)];
            let f = ok(&img.build());
            if good {
                assert_eq!(f.build_id, Some(hex(&gnu_id(len).2)), "len {len}");
                assert!(f.problems.is_empty());
            } else {
                assert_eq!(f.build_id, None, "len {len}");
                assert_eq!(f.problems, vec![c::BUILD_ID_BAD_LENGTH]);
            }
            assert_eq!(f.needed.len(), 2);
        }
    }
}

#[test]
fn note_not_named_gnu() {
    let mut img = full_le64();
    let (_, ty, desc) = gnu_id(20);
    img.notes = vec![
        (b"GNX\0".to_vec(), ty, desc.clone()),
        (b"GNU".to_vec(), ty, desc),
    ];
    let f = ok(&img.build());
    assert_eq!(f.build_id, None);
    assert!(f.problems.is_empty());
}

#[test]
fn bad_interp() {
    let mut img = full_le64();
    img.interp = Some(b"/lib/a\0b".to_vec());
    assert_eq!(ok(&img.build()).problems, vec![c::BAD_INTERP]);
    img.interp = Some(vec![b'a'; MAX_INTERP]);
    assert_eq!(ok(&img.build()).interp.map(|v| v.len()), Some(MAX_INTERP));
    img.interp = Some(vec![b'a'; MAX_INTERP + 1]);
    let f = ok(&img.build());
    assert_eq!(f.interp, None);
    assert_eq!(f.problems, vec![c::INTERP_TOO_LONG]);
}

#[test]
fn needed_caps() {
    let mut img = full_le64();
    img.needed = (0..MAX_NEEDED + 3)
        .map(|i| format!("lib{i}.so").into_bytes())
        .collect();
    let f = ok(&img.build());
    assert_eq!(f.needed.len(), MAX_NEEDED);
    assert_eq!(f.problems, vec![c::NEEDED_TOO_MANY]);

    img.needed = vec![vec![b'x'; MAX_NEEDED_LEN + 1], b"libok.so".to_vec()];
    let f = ok(&img.build());
    assert_eq!(f.needed, vec![b"libok.so".to_vec()]);
    assert_eq!(f.problems, vec![c::NEEDED_TOO_LONG]);

    img.needed = vec![vec![b'x'; MAX_NEEDED_LEN]];
    assert_eq!(ok(&img.build()).needed.len(), 1);
}

#[test]
fn refusals() {
    let good = full_le64().build();
    assert_eq!(parse(b""), Err(c::NOT_ELF));
    assert_eq!(parse(b"\x7fEL"), Err(c::BAD_HEADER));
    assert_eq!(parse(b"MZ\x90\x00"), Err(c::NOT_ELF));
    let set = |at: usize, v: u8| {
        let mut b = good.clone();
        b[at] = v;
        parse(&b)
    };
    assert_eq!(set(4, 3), Err(c::BAD_CLASS));
    assert_eq!(set(5, 0), Err(c::BAD_ENDIAN));
    assert_eq!(set(6, 2), Err(c::BAD_VERSION));
    assert_eq!(set(20, 2), Err(c::BAD_VERSION));
    assert_eq!(set(54, 55), Err(c::BAD_PHDR)); // e_phentsize
    assert_eq!(set(58, 63), Err(c::BAD_SHDR)); // e_shentsize
    let mut b = good.clone();
    b[32..40].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff
    assert_eq!(parse(&b), Err(c::BAD_PHDR));
    assert_eq!(parse(&good[..63]), Err(c::BAD_HEADER));
    let big = vec![0u8; MAX_READ as usize + 1];
    assert_eq!(parse(&big), Err(c::TOO_LARGE));
    let p: &[u8] = &good;
    assert_eq!(parse_pieces(&[(100, p), (0, p)]), Err(c::BAD_PIECES));
}

#[test]
fn bad_note_sizes() {
    let img = full_le64();
    let mut b = img.build();
    // The first note's namesz, made huge: inside a segment that was read
    // in full, so it is malformed, not truncated.
    let f = ok(&b);
    assert!(f.build_id.is_some());
    let at = find(&b, b"Other\0") - 12;
    b[at..at + 4].copy_from_slice(&0x7fff_fff0u32.to_le_bytes());
    let f = ok(&b);
    assert_eq!(f.build_id, None);
    assert_eq!(f.problems, vec![c::BAD_NOTE]);
    assert!(!f.truncated);
}

fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).position(|w| w == needle).unwrap()
}

#[test]
fn every_truncation() {
    for img in images() {
        let full_bytes = img.build();
        let full = ok(&full_bytes);
        for n in 0..full_bytes.len() {
            match parse(&full_bytes[..n]) {
                Ok(f) => {
                    assert!(f.truncated || f == full, "len {n}: {f:?}");
                    for p in &f.problems {
                        assert!(c::PROBLEMS.contains(p));
                    }
                }
                Err(e) => assert!(c::REFUSALS.contains(&e), "len {n}: {e}"),
            }
        }
    }
}

/// Read `ranges` from `file`.
fn read<'a>(file: &'a [u8], ranges: &[(u64, u64)]) -> Vec<(u64, &'a [u8])> {
    ranges
        .iter()
        .map(|&(o, l)| (o, &file[o as usize..(o + l) as usize]))
        .collect()
}

/// The rounds a caller does: head, then what the ranges say, until the
/// list stops changing.
fn rounds(file: &[u8]) -> Vec<(u64, u64)> {
    let size = file.len() as u64;
    let head = &file[..file.len().min(HEAD_LEN as usize)];
    let mut ranges = ranges_needed(head, size);
    for _ in 0..4 {
        let next = ranges_needed_in(&read(file, &ranges), size);
        if next == ranges {
            return ranges;
        }
        ranges = next;
    }
    panic!("ranges do not settle: {ranges:?}");
}

#[test]
fn ranges_find_what_parse_needs() {
    for mut img in images() {
        img.gap = 200 * 1024;
        let file = img.build();
        let full = ok(&file);
        assert!(!full.truncated);
        let ranges = rounds(&file);
        let total: u64 = ranges.iter().map(|r| r.1).sum();
        assert!(total < file.len() as u64, "{ranges:?}");
        assert!(ranges.len() <= MAX_PIECES);
        let f = parse_pieces(&read(&file, &ranges)).unwrap();
        assert_eq!(f, full);
        // The head alone is not enough.
        let head = parse(&file[..HEAD_LEN as usize]).unwrap();
        assert!(head.truncated);
    }
}

#[test]
fn ranges_small_file_and_caps() {
    let file = full_le64().build();
    let r = ranges_needed(&file, file.len() as u64);
    assert_eq!(r, vec![(0, file.len() as u64)]);
    assert_eq!(ranges_needed(b"junk", 4), vec![(0, 4)]);
    assert_eq!(ranges_needed(b"", 0), vec![]);
    // A table that says it is huge is capped.
    let mut b = file.clone();
    b[40..48].copy_from_slice(&(1u64 << 40).to_le_bytes()); // e_shoff
    let r = ranges_needed(&b, u64::MAX);
    let total: u64 = r.iter().map(|x| x.1).sum();
    assert!(total <= MAX_READ);
}

/// Fixed-seed xorshift64, so every run is the same.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn check_any(bytes: &[u8]) {
    match parse(bytes) {
        Ok(f) => {
            for p in &f.problems {
                assert!(c::PROBLEMS.contains(p), "{p}");
            }
            assert!(f.needed.len() <= MAX_NEEDED);
            assert!(f.interp.as_ref().is_none_or(|i| i.len() <= MAX_INTERP));
        }
        Err(e) => assert!(c::REFUSALS.contains(&e), "{e}"),
    }
    let size = bytes.len() as u64;
    let ranges = ranges_needed(bytes, size);
    let total: u64 = ranges.iter().map(|r| r.1).sum();
    assert!(total <= MAX_READ && ranges.len() <= MAX_PIECES);
    let again = ranges_needed_in(&read(bytes, &ranges), size);
    if let Err(e) = parse_pieces(&read(bytes, &again)) {
        assert!(c::REFUSALS.contains(&e), "{e}");
    }
}

#[test]
fn mutations_do_not_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let bases: Vec<Vec<u8>> = images().iter().map(Image::build).collect();
    for _ in 0..4000 {
        let mut b = bases[rng.below(bases.len())].clone();
        match rng.below(5) {
            0 => {
                for _ in 0..1 + rng.below(8) {
                    let i = rng.below(b.len());
                    b[i] ^= 1 << rng.below(8);
                }
            }
            1 => {
                // A whole field set to an edge value.
                let i = rng.below(b.len().saturating_sub(8)) & !3;
                let v: u64 = match rng.below(4) {
                    0 => 0,
                    1 => u64::MAX,
                    2 => 0x7fff_ffff,
                    _ => rng.next() % 0x2_0000,
                };
                let n = if rng.below(2) == 0 { 4 } else { 8 };
                b[i..i + n].copy_from_slice(&v.to_le_bytes()[..n]);
            }
            2 => b.truncate(rng.below(b.len() + 1)),
            3 => {
                for _ in 0..rng.below(64) {
                    b.push(rng.next() as u8);
                }
            }
            _ => {
                let i = rng.below(b.len());
                b[i] = rng.next() as u8;
                b.truncate(b.len() - rng.below(16).min(b.len()));
            }
        }
        check_any(&b);
    }
}
