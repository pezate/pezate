// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A pure parser for a few facts of an ELF file: class, byte order,
//! machine, type, the `PT_INTERP` string, the GNU build-id and the
//! `DT_NEEDED` names.
//!
//! The input is untrusted: a file anyone may have put in a scanned place.
//! The parser reads only what the caller read with a cap ([`MAX_READ`] in
//! total), uses checked arithmetic for every offset and size, reads
//! through `get(..)` only, and never panics. A structure that lies
//! outside the bytes it was given is not an error: the result is partial
//! and [`ElfFacts::truncated`] is set. A header or table that is
//! malformed is refused with a stable code from [`codes`]; a fact that is
//! malformed is left out and its code is listed in
//! [`ElfFacts::problems`].
//!
//! # Reading only what is needed
//!
//! [`ranges_needed`] looks at the first bytes of a file and says which
//! byte ranges hold the tables and the facts. Reading those ranges and
//! calling [`ranges_needed_in`] with them may find more (the section
//! headers can be past the first [`HEAD_LEN`] bytes, and the dynamic
//! string table is found through the dynamic section); calling it again
//! until the list stops growing (two or three rounds) gives every range,
//! and [`parse_pieces`] parses them. [`parse`] is the same for one buffer
//! that starts at offset 0.
//!
//! # Not handled
//!
//! Extended program header numbering (`e_phnum == PN_XNUM`) is not
//! followed: `e_phnum` is taken as it is. Compressed sections are not
//! read.
//!
//! # Extended section numbering
//!
//! Followed as the System V gABI ("ELF Header", "Sections") and elf(5)
//! describe it: when `e_shnum` is 0 and `e_shoff` is not, the number of
//! sections is the `sh_size` of section 0; when `e_shstrndx` is
//! `SHN_XINDEX` (0xffff), the index of the section name string table is
//! the `sh_link` of section 0. Section 0 is read first when it is needed
//! and not in the bytes given. The number of sections is capped to what
//! fits in [`MAX_READ`] bytes of headers (the rest are not read and
//! [`ElfFacts::truncated`] is set). Any other `e_shstrndx` in the
//! reserved range (`SHN_LORESERVE` 0xff00 and above) names no section
//! and is taken as no table.
//!
//! # Embedded dependency lists
//!
//! The section named [`crate::deps::RUST_SECTION`] (found through the
//! section name string table, `e_shstrndx`) is read whole when it is at
//! most [`crate::deps::MAX_SECTION`] bytes, and parsed by
//! [`crate::deps`] into [`ElfFacts::embedded`]. Only the first section
//! of that name is used; a section with no file bytes (`SHT_NOBITS`) is
//! not. Names are read from the first [`SHSTRTAB_MAX`] bytes of the
//! table only. When a name the search needs lies past that, or in bytes
//! that were not read, the search stops with the fixed outcome
//! [`crate::deps::codes::DEPS_NAMES_NOT_READ`] (a list with that problem
//! and no modules): a name is never taken from bytes outside the part
//! of the table that is read. Go build information is not read: its binary layout has no
//! public specification.

use std::fmt::Write as _;

use crate::deps::{self, Ecosystem, Embedded};

/// The stable codes of [`parse`] (refusals) and of
/// [`ElfFacts::problems`].
pub mod codes {
    /// Refusal: the first four bytes are not `\x7fELF`.
    pub const NOT_ELF: &str = "not_elf";
    /// Refusal: `EI_CLASS` is neither 32-bit nor 64-bit.
    pub const BAD_CLASS: &str = "bad_class";
    /// Refusal: `EI_DATA` is neither little-endian nor big-endian.
    pub const BAD_ENDIAN: &str = "bad_endian";
    /// Refusal: `EI_VERSION` or `e_version` is not 1.
    pub const BAD_VERSION: &str = "bad_version";
    /// Refusal: the ELF header is cut short.
    pub const BAD_HEADER: &str = "bad_header";
    /// Refusal: `e_phentsize` does not match the class, or the program
    /// header table's end overflows.
    pub const BAD_PHDR: &str = "bad_phdr";
    /// Refusal: `e_shentsize` does not match the class, or the section
    /// header table's end overflows.
    pub const BAD_SHDR: &str = "bad_shdr";
    /// Refusal: the pieces given to [`super::parse_pieces`] are more than
    /// [`super::MAX_PIECES`], out of order or overlapping.
    pub const BAD_PIECES: &str = "bad_pieces";
    /// Refusal: more than [`super::MAX_READ`] bytes were given.
    pub const TOO_LARGE: &str = "too_large";

    /// Problem: the `PT_INTERP` string is empty or has a NUL inside.
    pub const BAD_INTERP: &str = "bad_interp";
    /// Problem: the `PT_INTERP` string is longer than
    /// [`super::MAX_INTERP`].
    pub const INTERP_TOO_LONG: &str = "interp_too_long";
    /// Problem: a note's sizes run past its segment or section.
    pub const BAD_NOTE: &str = "bad_note";
    /// Problem: more note bytes than the note budget (twice
    /// [`super::MAX_READ`]); the rest are not read.
    pub const TOO_MANY_NOTES: &str = "too_many_notes";
    /// Problem: a GNU build-id note whose length is outside
    /// [`super::BUILD_ID_MIN`]..=[`super::BUILD_ID_MAX`].
    pub const BUILD_ID_BAD_LENGTH: &str = "build_id_bad_length";
    /// Problem: a `DT_NEEDED` name that is empty, unterminated or outside
    /// its string table, or names without a string table.
    pub const BAD_DYNAMIC: &str = "bad_dynamic";
    /// Problem: more than [`super::MAX_NEEDED`] `DT_NEEDED` entries; the
    /// rest are left out.
    pub const NEEDED_TOO_MANY: &str = "needed_too_many";
    /// Problem: a `DT_NEEDED` name longer than
    /// [`super::MAX_NEEDED_LEN`]; it is left out.
    pub const NEEDED_TOO_LONG: &str = "needed_too_long";

    /// Every refusal code.
    pub const REFUSALS: &[&str] = &[
        NOT_ELF,
        BAD_CLASS,
        BAD_ENDIAN,
        BAD_VERSION,
        BAD_HEADER,
        BAD_PHDR,
        BAD_SHDR,
        BAD_PIECES,
        TOO_LARGE,
    ];

    /// Every problem code.
    pub const PROBLEMS: &[&str] = &[
        BAD_INTERP,
        INTERP_TOO_LONG,
        BAD_NOTE,
        TOO_MANY_NOTES,
        BUILD_ID_BAD_LENGTH,
        BAD_DYNAMIC,
        NEEDED_TOO_MANY,
        NEEDED_TOO_LONG,
    ];
}

use codes as c;

/// The first bytes of a file that are always read.
pub const HEAD_LEN: u64 = 64 * 1024;
/// The most bytes read from one file, in all.
pub const MAX_READ: u64 = 4 * 1024 * 1024;
/// The most pieces [`parse_pieces`] takes, and the most ranges
/// [`ranges_needed`] returns.
pub const MAX_PIECES: usize = 64;
/// The longest `PT_INTERP` string, without its NUL.
pub const MAX_INTERP: usize = 4096;
/// The most `DT_NEEDED` names kept.
pub const MAX_NEEDED: usize = 256;
/// The longest `DT_NEEDED` name, without its NUL.
pub const MAX_NEEDED_LEN: usize = 4096;
/// The shortest build-id accepted, in bytes.
pub const BUILD_ID_MIN: usize = 8;
/// The longest build-id accepted, in bytes.
pub const BUILD_ID_MAX: usize = 64;

/// The note bytes scanned in all, so that many headers pointing at the
/// same large note area cannot make the work grow with their count.
const NOTE_BUDGET: u64 = 2 * MAX_READ;
/// The string table read when `DT_STRSZ` is missing.
const STRTAB_DEFAULT: u64 = 64 * 1024;
/// The part of the section name string table read: names that start or
/// end past it are not read ([`crate::deps::codes::DEPS_NAMES_NOT_READ`]).
pub const SHSTRTAB_MAX: u64 = 64 * 1024;
/// `e_shstrndx` that says there is no section name string table.
const SHN_UNDEF: u64 = 0;
/// The first reserved section index.
const SHN_LORESERVE: u64 = 0xff00;
/// `e_shstrndx` that says the index is in section 0's `sh_link`.
const SHN_XINDEX: u64 = 0xffff;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOTE: u32 = 7;
const SHT_NOBITS: u32 = 8;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const NT_GNU_BUILD_ID: u32 = 3;

/// `EI_CLASS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// `ELFCLASS32`.
    Elf32,
    /// `ELFCLASS64`.
    Elf64,
}

/// `EI_DATA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    /// `ELFDATA2LSB`.
    Little,
    /// `ELFDATA2MSB`.
    Big,
}

/// `e_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// `ET_REL`, a relocatable object.
    Rel,
    /// `ET_EXEC`, an executable at a fixed address.
    Exec,
    /// `ET_DYN`, a shared object or a position-independent executable.
    Dyn,
    /// `ET_CORE`, a core dump.
    Core,
    /// Any other value.
    Other(u16),
}

impl FileType {
    pub(crate) fn from_raw(v: u16) -> FileType {
        match v {
            1 => FileType::Rel,
            2 => FileType::Exec,
            3 => FileType::Dyn,
            4 => FileType::Core,
            o => FileType::Other(o),
        }
    }
}

/// The facts found in one ELF file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfFacts {
    /// 32-bit or 64-bit.
    pub class: Class,
    /// Byte order.
    pub endian: Endian,
    /// `e_machine` as it is.
    pub machine: u16,
    /// A short name for `e_machine`, from [`machine_name`].
    pub machine_name: Option<&'static str>,
    /// `e_type`.
    pub file_type: FileType,
    /// The first `PT_INTERP` string, without its NUL, as bytes.
    pub interp: Option<Vec<u8>>,
    /// The first GNU build-id of an accepted length, in lowercase hex.
    pub build_id: Option<String>,
    /// `DT_NEEDED` names in table order, at most [`MAX_NEEDED`].
    pub needed: Vec<Vec<u8>>,
    /// The dependency list of the named section, at most one
    /// ([`crate::deps`]).
    pub embedded: Vec<Embedded>,
    /// Some header, segment or table lies outside the bytes given, so a
    /// fact may be missing.
    pub truncated: bool,
    /// Problem codes from [`codes::PROBLEMS`], each at most once, in the
    /// order first met.
    pub problems: Vec<&'static str>,
}

impl ElfFacts {
    fn problem(&mut self, code: &'static str) {
        if !self.problems.contains(&code) {
            self.problems.push(code);
        }
    }
}

/// The short name of an `e_machine` value, for a small fixed table.
pub fn machine_name(machine: u16) -> Option<&'static str> {
    match machine {
        3 => Some("i386"),
        21 => Some("ppc64"),
        22 => Some("s390x"),
        40 => Some("arm"),
        62 => Some("x86_64"),
        183 => Some("aarch64"),
        243 => Some("riscv"),
        _ => None,
    }
}

/// Parse `bytes`, the start of a file read with a cap.
pub fn parse(bytes: &[u8]) -> Result<ElfFacts, &'static str> {
    parse_pieces(&[(0, bytes)])
}

/// Parse a file of which only `pieces` were read: `(offset, bytes)` in
/// offset order, not overlapping, at most [`MAX_PIECES`] and
/// [`MAX_READ`] bytes in all (as [`ranges_needed_in`] returns them). A
/// structure must lie inside one piece to be read.
pub fn parse_pieces(pieces: &[(u64, &[u8])]) -> Result<ElfFacts, &'static str> {
    let view = View::checked(pieces)?;
    let h = header(&view)?;
    let mut f = ElfFacts {
        class: h.fmt.class,
        endian: h.fmt.endian,
        machine: h.machine,
        machine_name: machine_name(h.machine),
        file_type: h.file_type,
        interp: None,
        build_id: None,
        needed: Vec::new(),
        embedded: Vec::new(),
        truncated: false,
        problems: Vec::new(),
    };
    if h.sh0_missing || h.shnum_capped {
        f.truncated = true;
    }
    let mut budget = NOTE_BUDGET;

    let mut loads = Vec::new();
    let mut notes = Vec::new();
    let mut interp_seen = false;
    let mut dynamic = None;
    for i in 0..h.phnum {
        let Some(p) = phdr(&view, &h, i) else {
            f.truncated = true;
            continue;
        };
        match p.p_type {
            PT_LOAD => loads.push(p),
            PT_INTERP if !interp_seen => {
                interp_seen = true;
                read_interp(&view, p.offset, p.filesz, &mut f);
            }
            PT_DYNAMIC if dynamic.is_none() => dynamic = Some((p.offset, p.filesz)),
            PT_NOTE => notes.push((p.offset, p.filesz, p.align)),
            _ => {}
        }
    }
    for (off, size, align) in notes {
        if f.build_id.is_some() {
            break;
        }
        scan_notes(&view, h.fmt, (off, size, align), &mut budget, &mut f);
    }

    // The sections: notes when the segments gave no build-id (a
    // relocatable object has no segments), and the dynamic section with
    // its linked string table as a second way to the names.
    let mut dyn_section: Option<(u64, u64, u32)> = None;
    for i in 0..h.shnum {
        let Some(s) = shdr(&view, &h, i) else {
            f.truncated = true;
            continue;
        };
        match s.sh_type {
            SHT_NOTE if f.build_id.is_none() => {
                scan_notes(
                    &view,
                    h.fmt,
                    (s.offset, s.size, s.align),
                    &mut budget,
                    &mut f,
                );
            }
            SHT_DYNAMIC if dyn_section.is_none() => dyn_section = Some((s.offset, s.size, s.link)),
            _ => {}
        }
    }

    let eco = Ecosystem::CratesIo;
    match deps_section(&view, &h) {
        DepsLookup::Found(s) => {
            // The input of the decompression is bounded here: a section
            // over `deps::MAX_SECTION` (1 MiB) is never handed to it.
            let e = if s.size > deps::MAX_SECTION {
                Embedded::failed(eco, deps::codes::DEPS_SECTION_TOO_LARGE)
            } else {
                match view.get(s.offset, s.size) {
                    None => Embedded::failed(eco, deps::codes::DEPS_SECTION_TRUNCATED),
                    Some(b) => deps::parse_rust(b),
                }
            };
            f.embedded.push(e);
        }
        DepsLookup::NamesNotRead => {
            f.embedded
                .push(Embedded::failed(eco, deps::codes::DEPS_NAMES_NOT_READ));
        }
        DepsLookup::Absent => {}
    }

    let region = dynamic.or(dyn_section.map(|(o, s, _)| (o, s)));
    if let Some((off, size)) = region {
        let d = read_dynamic(&view, h.fmt, off, size);
        if d.truncated {
            f.truncated = true;
        }
        if d.too_many {
            f.problem(c::NEEDED_TOO_MANY);
        }
        if !d.needed.is_empty() {
            let mut strtab = d
                .strtab
                .and_then(|a| map_addr(&loads, a))
                .map(|o| (o, d.strsz.unwrap_or(STRTAB_DEFAULT)));
            if strtab.is_none() {
                if let Some((_, _, link)) = dyn_section {
                    match shdr(&view, &h, u64::from(link)) {
                        Some(s) if s.sh_type == SHT_STRTAB => strtab = Some((s.offset, s.size)),
                        Some(_) => {}
                        None => f.truncated = true,
                    }
                }
            }
            match strtab {
                Some((base, size)) => {
                    for at in d.needed {
                        if let Some(name) = read_name(&view, base, size, at, &mut f) {
                            f.needed.push(name);
                        }
                    }
                }
                None if f.truncated => {}
                None => f.problem(c::BAD_DYNAMIC),
            }
        }
    }
    Ok(f)
}

/// The byte ranges `(offset, length)` to read from a file of `file_size`
/// bytes, after looking at `head` (its first bytes, normally
/// [`HEAD_LEN`] of them): the head itself, the program and section header
/// tables, and what they point at that the parser reads. Sorted, merged,
/// inside the file, at most [`MAX_PIECES`] ranges and [`MAX_READ`] bytes
/// in all. Call [`ranges_needed_in`] with what was read to find more.
pub fn ranges_needed(head: &[u8], file_size: u64) -> Vec<(u64, u64)> {
    ranges_needed_in(&[(0, head)], file_size)
}

/// [`ranges_needed`] for a file of which `pieces` were read (as for
/// [`parse_pieces`]). The result includes every range found from the
/// pieces, so calling this again with the ranges it returned, read,
/// until the result stops changing gives everything [`parse_pieces`]
/// reads (within the caps).
pub fn ranges_needed_in(pieces: &[(u64, &[u8])], file_size: u64) -> Vec<(u64, u64)> {
    let mut r = Ranges {
        list: Vec::new(),
        budget: MAX_READ,
        file_size,
    };
    r.add(0, HEAD_LEN);
    let Ok(view) = View::checked(pieces) else {
        return r.finish();
    };
    let Ok(h) = header(&view) else {
        return r.finish();
    };
    r.add(h.phoff, h.phnum.saturating_mul(h.phentsize));
    r.add(h.shoff, h.shnum.saturating_mul(h.shentsize));
    let mut loads = Vec::new();
    let mut dynamic = None;
    for i in 0..h.phnum {
        let Some(p) = phdr(&view, &h, i) else {
            continue;
        };
        match p.p_type {
            PT_LOAD => loads.push(p),
            PT_INTERP => r.add(p.offset, p.filesz.min(MAX_INTERP as u64 + 1)),
            PT_NOTE => r.add(p.offset, p.filesz),
            PT_DYNAMIC => {
                r.add(p.offset, p.filesz);
                if dynamic.is_none() {
                    dynamic = Some((p.offset, p.filesz));
                }
            }
            _ => {}
        }
    }
    let mut dyn_section = None;
    for i in 0..h.shnum {
        let Some(s) = shdr(&view, &h, i) else {
            continue;
        };
        match s.sh_type {
            SHT_NOTE => r.add(s.offset, s.size),
            SHT_DYNAMIC => {
                r.add(s.offset, s.size);
                if dyn_section.is_none() {
                    dyn_section = Some((s.offset, s.size));
                }
                if let Some(t) = shdr(&view, &h, u64::from(s.link)) {
                    if t.sh_type == SHT_STRTAB {
                        r.add(t.offset, t.size);
                    }
                }
            }
            _ => {}
        }
    }
    // The same dynamic table as `parse_pieces` reads: the segment's, else
    // the first dynamic section's (its `DT_STRTAB` is mapped through the
    // segments either way).
    if let Some((off, size)) = dynamic.or(dyn_section) {
        let d = read_dynamic(&view, h.fmt, off, size);
        if let Some(o) = d.strtab.and_then(|a| map_addr(&loads, a)) {
            r.add(o, d.strsz.unwrap_or(STRTAB_DEFAULT));
        }
    }
    if let Some(t) = shdr(&view, &h, h.shstrndx) {
        if t.sh_type == SHT_STRTAB {
            r.add(t.offset, t.size.min(SHSTRTAB_MAX));
        }
    }
    if let DepsLookup::Found(s) = deps_section(&view, &h) {
        if s.size <= deps::MAX_SECTION {
            r.add(s.offset, s.size);
        }
    }
    if h.sh0_missing {
        // Extended numbering: section 0 holds the count or the index.
        // The rest of the file from the table is asked for (within the
        // caps, after everything else), not only section 0: the table is
        // normally the last thing in a file, so this is the table itself,
        // and the next round does not need one more read to find it.
        r.add(h.shoff, u64::MAX);
    }
    r.finish()
}

/// Ranges collected under the caps.
struct Ranges {
    list: Vec<(u64, u64)>,
    budget: u64,
    file_size: u64,
}

impl Ranges {
    fn add(&mut self, off: u64, len: u64) {
        if self.list.len() >= MAX_PIECES || off >= self.file_size {
            return;
        }
        let len = len.min(self.file_size.saturating_sub(off)).min(self.budget);
        if len == 0 {
            return;
        }
        // Overlap with what is already listed is charged again; that
        // only makes the cap stricter.
        self.budget = self.budget.saturating_sub(len);
        self.list.push((off, len));
    }

    fn finish(mut self) -> Vec<(u64, u64)> {
        self.list.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(self.list.len());
        for (off, len) in self.list {
            let end = off.saturating_add(len);
            if let Some((start, cur)) = out.last_mut() {
                let cur_end = start.saturating_add(*cur);
                if off <= cur_end {
                    *cur = end.max(cur_end).saturating_sub(*start);
                    continue;
                }
            }
            out.push((off, len));
        }
        out
    }
}

/// The bytes that were read, as pieces at their file offsets.
#[derive(Clone, Copy)]
struct View<'a> {
    pieces: &'a [(u64, &'a [u8])],
}

impl<'a> View<'a> {
    fn checked(pieces: &'a [(u64, &'a [u8])]) -> Result<View<'a>, &'static str> {
        if pieces.len() > MAX_PIECES {
            return Err(c::BAD_PIECES);
        }
        let mut total: u64 = 0;
        let mut prev_end: u64 = 0;
        for &(start, data) in pieces {
            let len = data.len() as u64;
            total = total.checked_add(len).ok_or(c::TOO_LARGE)?;
            if total > MAX_READ {
                return Err(c::TOO_LARGE);
            }
            if start < prev_end {
                return Err(c::BAD_PIECES);
            }
            prev_end = start.checked_add(len).ok_or(c::BAD_PIECES)?;
        }
        Ok(View { pieces })
    }

    /// The bytes from `off`, at most `max` of them, up to the end of the
    /// piece that holds `off`; `None` when no piece holds it.
    fn upto(&self, off: u64, max: u64) -> Option<&'a [u8]> {
        for &(start, data) in self.pieces {
            let Some(rel) = off.checked_sub(start) else {
                continue;
            };
            let Ok(rel) = usize::try_from(rel) else {
                continue;
            };
            let Some(rest) = data.get(rel..) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            let take = usize::try_from(max).unwrap_or(usize::MAX).min(rest.len());
            return rest.get(..take);
        }
        None
    }

    /// Exactly `len` bytes at `off`, or `None` when they are not all in
    /// one piece.
    fn get(&self, off: u64, len: u64) -> Option<&'a [u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let s = self.upto(off, len)?;
        (s.len() as u64 == len).then_some(s)
    }
}

/// How numbers are read.
#[derive(Clone, Copy)]
struct Fmt {
    class: Class,
    endian: Endian,
}

impl Fmt {
    fn u16(self, b: &[u8], at: usize) -> Option<u16> {
        let a: [u8; 2] = b.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(match self.endian {
            Endian::Little => u16::from_le_bytes(a),
            Endian::Big => u16::from_be_bytes(a),
        })
    }

    fn u32(self, b: &[u8], at: usize) -> Option<u32> {
        let a: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(match self.endian {
            Endian::Little => u32::from_le_bytes(a),
            Endian::Big => u32::from_be_bytes(a),
        })
    }

    fn u64(self, b: &[u8], at: usize) -> Option<u64> {
        let a: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(match self.endian {
            Endian::Little => u64::from_le_bytes(a),
            Endian::Big => u64::from_be_bytes(a),
        })
    }

    /// An address-sized word: 4 bytes at `at32` or 8 bytes at `at64`.
    fn word(self, b: &[u8], at32: usize, at64: usize) -> Option<u64> {
        match self.class {
            Class::Elf32 => self.u32(b, at32).map(u64::from),
            Class::Elf64 => self.u64(b, at64),
        }
    }

    fn is64(self) -> bool {
        self.class == Class::Elf64
    }
}

/// The fields of the ELF header that are used.
struct Header {
    fmt: Fmt,
    file_type: FileType,
    machine: u16,
    phoff: u64,
    phentsize: u64,
    phnum: u64,
    shoff: u64,
    shentsize: u64,
    /// The number of sections, from `e_shnum` or (extended numbering)
    /// section 0, capped.
    shnum: u64,
    /// The index of the section name string table, from `e_shstrndx` or
    /// (`SHN_XINDEX`) section 0; [`SHN_UNDEF`] for none.
    shstrndx: u64,
    /// Extended numbering needs section 0 and it is not in the bytes
    /// given: the count or the index is not known.
    sh0_missing: bool,
    /// The number of sections was more than fit in [`MAX_READ`] bytes of
    /// headers and was capped.
    shnum_capped: bool,
}

const MAGIC: &[u8; 4] = b"\x7fELF";

fn header(view: &View<'_>) -> Result<Header, &'static str> {
    let ident = view.upto(0, 16).ok_or(c::NOT_ELF)?;
    let magic = ident.get(..4).unwrap_or(ident);
    if !MAGIC.starts_with(magic) {
        return Err(c::NOT_ELF);
    }
    let class = match ident.get(4) {
        None => return Err(c::BAD_HEADER),
        Some(1) => Class::Elf32,
        Some(2) => Class::Elf64,
        Some(_) => return Err(c::BAD_CLASS),
    };
    let endian = match ident.get(5) {
        None => return Err(c::BAD_HEADER),
        Some(1) => Endian::Little,
        Some(2) => Endian::Big,
        Some(_) => return Err(c::BAD_ENDIAN),
    };
    match ident.get(6) {
        None => return Err(c::BAD_HEADER),
        Some(1) => {}
        Some(_) => return Err(c::BAD_VERSION),
    }
    let fmt = Fmt { class, endian };
    let size: u64 = if fmt.is64() { 64 } else { 52 };
    let b = view.get(0, size).ok_or(c::BAD_HEADER)?;
    let r16 = |at32: usize, at64: usize| {
        fmt.u16(b, if fmt.is64() { at64 } else { at32 })
            .ok_or(c::BAD_HEADER)
    };
    let file_type = FileType::from_raw(r16(16, 16)?);
    let machine = r16(18, 18)?;
    if fmt.u32(b, 20).ok_or(c::BAD_HEADER)? != 1 {
        return Err(c::BAD_VERSION);
    }
    let phoff = fmt.word(b, 28, 32).ok_or(c::BAD_HEADER)?;
    let shoff = fmt.word(b, 32, 40).ok_or(c::BAD_HEADER)?;
    let phentsize = u64::from(r16(42, 54)?);
    let phnum = u64::from(r16(44, 56)?);
    let shentsize = u64::from(r16(46, 58)?);
    let e_shnum = u64::from(r16(48, 60)?);
    let e_shstrndx = u64::from(r16(50, 62)?);
    let (ph_want, sh_want) = if fmt.is64() { (56, 64) } else { (32, 40) };
    // Extended section numbering (gABI, elf(5)): section 0 holds the
    // count (`sh_size`, when `e_shnum` is 0) and the name table's index
    // (`sh_link`, when `e_shstrndx` is SHN_XINDEX). Only followed when
    // there is a section header table of the right entry size.
    let extended = shoff != 0 && shentsize == sh_want && (e_shnum == 0 || e_shstrndx == SHN_XINDEX);
    let sh0 = if extended {
        shdr_at(view, fmt, shoff, shentsize, 0)
    } else {
        None
    };
    let sh0_missing = extended && sh0.is_none();
    let mut shnum_capped = false;
    let shnum = match (&sh0, e_shnum) {
        (Some(s0), 0) => {
            let cap = MAX_READ / sh_want;
            if s0.size > cap {
                shnum_capped = true;
            }
            s0.size.min(cap)
        }
        _ => e_shnum,
    };
    let shstrndx = match (&sh0, e_shstrndx) {
        (Some(s0), SHN_XINDEX) => u64::from(s0.link),
        (None, SHN_XINDEX) => SHN_UNDEF,
        (_, i) if i >= SHN_LORESERVE => SHN_UNDEF,
        (_, i) => i,
    };
    if phnum > 0 {
        if phentsize != ph_want {
            return Err(c::BAD_PHDR);
        }
        phnum
            .checked_mul(phentsize)
            .and_then(|n| phoff.checked_add(n))
            .ok_or(c::BAD_PHDR)?;
    }
    if shnum > 0 {
        if shentsize != sh_want {
            return Err(c::BAD_SHDR);
        }
        shnum
            .checked_mul(shentsize)
            .and_then(|n| shoff.checked_add(n))
            .ok_or(c::BAD_SHDR)?;
    }
    Ok(Header {
        fmt,
        file_type,
        machine,
        phoff,
        phentsize,
        phnum,
        shoff,
        shentsize,
        shnum,
        shstrndx,
        sh0_missing,
        shnum_capped,
    })
}

/// The fields of a program header that are used.
struct Phdr {
    p_type: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    align: u64,
}

/// Program header `i`, or `None` when it is not in the bytes read.
fn phdr(view: &View<'_>, h: &Header, i: u64) -> Option<Phdr> {
    if i >= h.phnum {
        return None;
    }
    let off = h.phoff.checked_add(i.checked_mul(h.phentsize)?)?;
    let b = view.get(off, h.phentsize)?;
    let f = h.fmt;
    Some(Phdr {
        p_type: f.u32(b, 0)?,
        offset: f.word(b, 4, 8)?,
        vaddr: f.word(b, 8, 16)?,
        filesz: f.word(b, 16, 32)?,
        align: f.word(b, 28, 48)?,
    })
}

/// The fields of a section header that are used.
struct Shdr {
    name: u32,
    sh_type: u32,
    offset: u64,
    size: u64,
    link: u32,
    align: u64,
}

/// Section header `i`, or `None` when it is not in the bytes read (or
/// there is no such section).
fn shdr(view: &View<'_>, h: &Header, i: u64) -> Option<Shdr> {
    if i >= h.shnum {
        return None;
    }
    shdr_at(view, h.fmt, h.shoff, h.shentsize, i)
}

/// Section header `i` of a table at `shoff` with entries of `entsize`
/// bytes, or `None` when it is not in the bytes read.
fn shdr_at(view: &View<'_>, f: Fmt, shoff: u64, entsize: u64, i: u64) -> Option<Shdr> {
    let off = shoff.checked_add(i.checked_mul(entsize)?)?;
    let b = view.get(off, entsize)?;
    Some(Shdr {
        name: f.u32(b, 0)?,
        sh_type: f.u32(b, 4)?,
        offset: f.word(b, 16, 24)?,
        size: f.word(b, 20, 32)?,
        link: f.u32(b, if f.is64() { 40 } else { 24 })?,
        align: f.word(b, 32, 48)?,
    })
}

/// What the search for the [`deps::RUST_SECTION`] section found.
enum DepsLookup {
    /// The first section of that name that has file bytes.
    Found(Shdr),
    /// No section of that name, or no usable section name table.
    Absent,
    /// A name the search needed lies past [`SHSTRTAB_MAX`] or outside
    /// the bytes read (or the table or a section header was not read):
    /// whether there is such a section, and which is first, is not known.
    NamesNotRead,
}

/// The first section named [`deps::RUST_SECTION`] that has file bytes,
/// through the section name string table. A name is read only from the
/// first [`SHSTRTAB_MAX`] bytes of the table and only from bytes that
/// were read; when an earlier name cannot be read, the result is
/// [`DepsLookup::NamesNotRead`] even if a later one matches, so that
/// "the first of that name" is never decided from part of the names.
fn deps_section(view: &View<'_>, h: &Header) -> DepsLookup {
    if h.sh0_missing {
        return DepsLookup::NamesNotRead;
    }
    if h.shstrndx == SHN_UNDEF || h.shstrndx >= h.shnum {
        return DepsLookup::Absent;
    }
    let Some(t) = shdr(view, h, h.shstrndx) else {
        return DepsLookup::NamesNotRead;
    };
    if t.sh_type != SHT_STRTAB {
        return DepsLookup::Absent;
    }
    let longest = deps::RUST_SECTION.len() as u64 + 1;
    let limit = t.size.min(SHSTRTAB_MAX);
    let mut unread = false;
    for i in 0..h.shnum {
        let Some(s) = shdr(view, h, i) else {
            unread = true;
            continue;
        };
        if s.sh_type == SHT_NOBITS {
            continue;
        }
        let at = u64::from(s.name);
        let Some(room) = t.size.checked_sub(at).filter(|r| *r > 0) else {
            // Not inside the table: not a name.
            continue;
        };
        let Some(start) = t.offset.checked_add(at) else {
            continue;
        };
        // The bytes that decide whether this is our name: the name and
        // its NUL, or as much as the table has.
        let want = room.min(longest);
        let readable = limit.saturating_sub(at).min(want);
        let bytes = if readable == 0 {
            &[][..]
        } else {
            view.upto(start, readable).unwrap_or_default()
        };
        match bytes.iter().position(|b| *b == 0) {
            Some(n) if bytes.get(..n) == Some(deps::RUST_SECTION) => {
                return if unread {
                    DepsLookup::NamesNotRead
                } else {
                    DepsLookup::Found(s)
                };
            }
            Some(_) => {}
            // All the deciding bytes, no NUL: a longer name, or one not
            // terminated inside the table. Not ours.
            None if bytes.len() as u64 == want => {}
            // Some deciding bytes lie past the cap or were not read.
            None => unread = true,
        }
    }
    if unread {
        DepsLookup::NamesNotRead
    } else {
        DepsLookup::Absent
    }
}

/// The file offset of virtual address `addr`, through the `PT_LOAD`
/// segments.
fn map_addr(loads: &[Phdr], addr: u64) -> Option<u64> {
    loads.iter().find_map(|p| {
        let d = addr.checked_sub(p.vaddr)?;
        if d < p.filesz {
            p.offset.checked_add(d)
        } else {
            None
        }
    })
}

fn read_interp(view: &View<'_>, off: u64, filesz: u64, f: &mut ElfFacts) {
    if filesz > MAX_INTERP as u64 + 1 {
        f.problem(c::INTERP_TOO_LONG);
        return;
    }
    let Some(b) = view.get(off, filesz) else {
        f.truncated = true;
        return;
    };
    let s = b.strip_suffix(&[0]).unwrap_or(b);
    if s.is_empty() || s.contains(&0) {
        f.problem(c::BAD_INTERP);
    } else if s.len() > MAX_INTERP {
        f.problem(c::INTERP_TOO_LONG);
    } else {
        f.interp = Some(s.to_vec());
    }
}

/// Scan the notes in `(offset, size, align)` for the GNU build-id.
fn scan_notes(
    view: &View<'_>,
    fmt: Fmt,
    (off, size, align): (u64, u64, u64),
    budget: &mut u64,
    f: &mut ElfFacts,
) {
    if size == 0 {
        return;
    }
    let Some(data) = view.upto(off, size) else {
        f.truncated = true;
        return;
    };
    let len = data.len() as u64;
    if len > *budget {
        f.problem(c::TOO_MANY_NOTES);
        return;
    }
    *budget -= len;
    let short = len < size;
    let a: usize = if align == 8 { 8 } else { 4 };
    let mut pos: usize = 0;
    while pos < data.len() {
        let Some(n) = one_note(fmt, data, pos, a) else {
            if short {
                f.truncated = true;
            } else {
                f.problem(c::BAD_NOTE);
            }
            return;
        };
        if n.name == b"GNU\0" && n.n_type == NT_GNU_BUILD_ID {
            if (BUILD_ID_MIN..=BUILD_ID_MAX).contains(&n.desc.len()) {
                let mut hex = String::with_capacity(n.desc.len() * 2);
                for b in n.desc {
                    let _ = write!(hex, "{b:02x}");
                }
                f.build_id = Some(hex);
                return;
            }
            f.problem(c::BUILD_ID_BAD_LENGTH);
        }
        pos = n.next;
    }
    if short {
        f.truncated = true;
    }
}

struct Note<'a> {
    name: &'a [u8],
    desc: &'a [u8],
    n_type: u32,
    next: usize,
}

/// The note at `pos`, with name and descriptor padded to `a` bytes.
fn one_note(fmt: Fmt, data: &[u8], pos: usize, a: usize) -> Option<Note<'_>> {
    let namesz = usize::try_from(fmt.u32(data, pos)?).ok()?;
    let descsz = usize::try_from(fmt.u32(data, pos.checked_add(4)?)?).ok()?;
    let n_type = fmt.u32(data, pos.checked_add(8)?)?;
    let name_start = pos.checked_add(12)?;
    let name_end = name_start.checked_add(namesz)?;
    let desc_start = align_up(name_end, a)?;
    let desc_end = desc_start.checked_add(descsz)?;
    let next = align_up(desc_end, a)?;
    Some(Note {
        name: data.get(name_start..name_end)?,
        desc: data.get(desc_start..desc_end)?,
        n_type,
        next,
    })
}

fn align_up(v: usize, a: usize) -> Option<usize> {
    let m = a.checked_sub(1)?;
    Some(v.checked_add(m)? & !m)
}

/// What the dynamic section says.
struct Dynamic {
    needed: Vec<u64>,
    strtab: Option<u64>,
    strsz: Option<u64>,
    too_many: bool,
    truncated: bool,
}

fn read_dynamic(view: &View<'_>, fmt: Fmt, off: u64, size: u64) -> Dynamic {
    let mut d = Dynamic {
        needed: Vec::new(),
        strtab: None,
        strsz: None,
        too_many: false,
        truncated: false,
    };
    if size == 0 {
        return d;
    }
    let Some(data) = view.upto(off, size) else {
        d.truncated = true;
        return d;
    };
    let ent = if fmt.is64() { 16 } else { 8 };
    for e in data.chunks_exact(ent) {
        let (Some(tag), Some(val)) = (fmt.word(e, 0, 0), fmt.word(e, 4, 8)) else {
            break;
        };
        match tag {
            DT_NULL => return d,
            DT_NEEDED if d.needed.len() < MAX_NEEDED => d.needed.push(val),
            DT_NEEDED => d.too_many = true,
            DT_STRTAB if d.strtab.is_none() => d.strtab = Some(val),
            DT_STRSZ if d.strsz.is_none() => d.strsz = Some(val),
            _ => {}
        }
    }
    if (data.len() as u64) < size {
        d.truncated = true;
    }
    d
}

/// The name at offset `at` of the string table `(base, size)`.
fn read_name(view: &View<'_>, base: u64, size: u64, at: u64, f: &mut ElfFacts) -> Option<Vec<u8>> {
    let (Some(room), Some(start)) = (size.checked_sub(at), base.checked_add(at)) else {
        f.problem(c::BAD_DYNAMIC);
        return None;
    };
    if room == 0 {
        f.problem(c::BAD_DYNAMIC);
        return None;
    }
    let want = room.min(MAX_NEEDED_LEN as u64 + 1);
    let Some(s) = view.upto(start, want) else {
        f.truncated = true;
        return None;
    };
    match s.iter().position(|b| *b == 0) {
        Some(0) => f.problem(c::BAD_DYNAMIC),
        Some(n) => return s.get(..n).map(<[u8]>::to_vec),
        None if (s.len() as u64) < want => f.truncated = true,
        None if want > MAX_NEEDED_LEN as u64 => f.problem(c::NEEDED_TOO_LONG),
        None => f.problem(c::BAD_DYNAMIC),
    }
    None
}
