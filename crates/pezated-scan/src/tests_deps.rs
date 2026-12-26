// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The embedded dependency list as the ELF parser finds it: synthetic
//! images with named sections, built here (no binary from the host).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../tests/support/deps_elf.rs"]
pub(crate) mod deps_elf;

use deps_elf::{rust_image, zlib_repeat, zlib_stored, Image, Section, NOBITS};

use crate::deps::{codes as dc, Ecosystem, Role, MAX_INFLATED, MAX_SECTION};
use crate::elf::{self, ElfFacts};

fn ok(bytes: &[u8]) -> ElfFacts {
    elf::parse(bytes).unwrap_or_else(|c| panic!("refused: {c}"))
}

/// The problems of the one list, or `None` without a list.
fn problems(f: &ElfFacts) -> Option<Vec<&'static str>> {
    match f.embedded.as_slice() {
        [] => None,
        [e] => {
            assert_eq!(e.ecosystem, Ecosystem::CratesIo);
            Some(e.problems.clone())
        }
        _ => panic!("more than one list"),
    }
}

#[test]
fn the_list_in_every_class_and_byte_order() {
    for (is64, le) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut img = rust_image();
        img.is64 = is64;
        img.le = le;
        let f = ok(&img.build());
        assert_eq!(f.embedded.len(), 1, "{is64} {le}");
        let rs = &f.embedded[0];
        assert_eq!(rs.ecosystem, Ecosystem::CratesIo);
        assert_eq!(
            rs.modules.iter().map(|m| m.role).collect::<Vec<_>>(),
            [Role::OtherSource, Role::CratesIo]
        );
        assert_eq!(rs.modules[1].name, "made-up-crate");
        assert_eq!(rs.modules[1].version, "1.2.3");
    }
}

#[test]
fn only_the_first_section_of_the_name_counts() {
    let img = Image::new(vec![
        Section::new(b".dep-v0", zlib_stored(b"{\"packages\":[]}")),
        Section::new(b".dep-v0", zlib_stored(deps_elf::RUST_JSON.as_bytes())),
    ]);
    let f = ok(&img.build());
    assert_eq!(f.embedded.len(), 1);
    assert!(f.embedded[0].modules.is_empty());
}

#[test]
fn sections_that_are_not_read() {
    // No section name table.
    let mut img = rust_image();
    img.shstrndx = Some(0);
    assert!(ok(&img.build()).embedded.is_empty());
    // An index past the table.
    img.shstrndx = Some(99);
    assert!(ok(&img.build()).embedded.is_empty());
    // The index of a section that is not a string table.
    img.shstrndx = Some(1);
    assert!(ok(&img.build()).embedded.is_empty());
    // A section with no file bytes.
    let mut s = Section::new(b".dep-v0", Vec::new());
    s.sh_type = NOBITS;
    s.size = Some(4096);
    assert!(ok(&Image::new(vec![s]).build()).embedded.is_empty());
    // Other names, and names that only start like ours.
    let z = zlib_stored(deps_elf::RUST_JSON.as_bytes());
    let img = Image::new(vec![
        Section::new(b".dep-v00", z.clone()),
        Section::new(b".dep-v", z.clone()),
        Section::new(b"dep-v0", z),
    ]);
    assert!(ok(&img.build()).embedded.is_empty());
}

#[test]
fn oversized_and_cut_sections() {
    // The input of the decompression is capped: a section over
    // MAX_SECTION is never inflated.
    let mut s = Section::new(b".dep-v0", zlib_stored(b"{\"packages\":[]}"));
    s.size = Some(MAX_SECTION + 1);
    let f = ok(&Image::new(vec![s]).build());
    assert_eq!(problems(&f), Some(vec![dc::DEPS_SECTION_TOO_LARGE]));
    // A size that runs past the end of the file.
    let mut s = Section::new(b".dep-v0", zlib_stored(b"{\"packages\":[]}"));
    s.size = Some(100_000);
    let f = ok(&Image::new(vec![s]).build());
    assert_eq!(problems(&f), Some(vec![dc::DEPS_SECTION_TRUNCATED]));
}

#[test]
fn malformed_section_contents() {
    let img = Image::new(vec![Section::new(b".dep-v0", b"not zlib".to_vec())]);
    assert_eq!(problems(&ok(&img.build())), Some(vec![dc::RUST_BAD_ZLIB]));
    // A bomb: a few kilobytes that inflate past the cap. Under the cap
    // the same stream inflates in full.
    let copies = MAX_INFLATED / 258 + 1;
    let bomb = zlib_repeat(b' ', copies);
    assert!((bomb.len() as u64) < MAX_SECTION / 100);
    assert_eq!(
        crate::inflate::zlib_decompress(&bomb, 1 + 258 * copies)
            .unwrap()
            .len(),
        1 + 258 * copies
    );
    let img = Image::new(vec![Section::new(b".dep-v0", bomb)]);
    assert_eq!(problems(&ok(&img.build())), Some(vec![dc::RUST_TOO_LARGE]));
}

fn read<'a>(file: &'a [u8], ranges: &[(u64, u64)]) -> Vec<(u64, &'a [u8])> {
    ranges
        .iter()
        .map(|&(o, l)| (o, &file[o as usize..(o + l) as usize]))
        .collect()
}

#[test]
fn the_ranges_find_the_section_past_the_head() {
    let mut img = rust_image();
    img.gap = 200_000;
    let file = img.build();
    let mut want = elf::ranges_needed(&[], file.len() as u64);
    let mut rounds = 0;
    loop {
        rounds += 1;
        let pieces = read(&file, &want);
        let next = elf::ranges_needed_in(&pieces, file.len() as u64);
        if next == want {
            break;
        }
        want = next;
        assert!(rounds < 5, "the ranges keep growing");
    }
    // The head, then the section table, then the name table, then the
    // section: within the reader's rounds.
    assert!(rounds <= crate::elfread::MAX_ROUNDS, "{rounds}");
    let f = elf::parse_pieces(&read(&file, &want)).unwrap();
    assert_eq!(f.embedded, ok(&file).embedded);
    assert_eq!(f.embedded.len(), 1);
}

#[test]
fn every_truncation_and_mutation_is_safe() {
    let file = rust_image().build();
    for cut in 0..file.len() {
        let _ = elf::parse(&file[..cut]);
        let _ = elf::ranges_needed(&file[..cut], file.len() as u64);
    }
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..3000 {
        let mut b = file.clone();
        for _ in 0..4 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let i = (seed as usize) % b.len();
            b[i] ^= (seed >> 40) as u8;
        }
        if let Ok(f) = elf::parse(&b) {
            for e in &f.embedded {
                for m in &e.modules {
                    assert!(e.ecosystem.valid_name(&m.name));
                }
            }
        }
    }
}

/// What the reader ([`crate::elfread`]) and the child do: the head, then
/// the ranges the parser asks for, at most `MAX_ROUNDS` reads, the last
/// one parsed as it is.
fn as_the_reader(file: &[u8]) -> ElfFacts {
    let size = file.len() as u64;
    let mut want = elf::ranges_needed(&[], size);
    for _ in 1..crate::elfread::MAX_ROUNDS {
        let next = elf::ranges_needed_in(&read(file, &want), size);
        if next == want {
            break;
        }
        want = next;
    }
    elf::parse_pieces(&read(file, &want)).unwrap()
}

/// An image whose only named section is `.dep-v0`, its name at
/// `name_at` in the section name string table.
fn name_at(name_at: u64) -> Image {
    let mut img = Image::new(vec![Section::new(
        b".dep-v0",
        zlib_stored(deps_elf::RUST_JSON.as_bytes()),
    )]);
    // The table starts with one NUL; the first name follows the pad.
    img.name_pad = usize::try_from(name_at - 1).unwrap();
    img
}

#[test]
fn names_past_the_read_part_of_the_name_table() {
    let cap = elf::SHSTRTAB_MAX;
    let not_read = Some(vec![dc::DEPS_NAMES_NOT_READ]);
    // The name and its NUL end at the cap: read, in one buffer and as
    // the reader reads.
    let file = name_at(cap - 8).build();
    for f in [ok(&file), as_the_reader(&file)] {
        assert_eq!(problems(&f), Some(vec![]));
        assert_eq!(f.embedded[0].modules.len(), 2);
    }
    // The NUL is past the cap, the name straddles it, or the name starts
    // past it: the fixed outcome, never another name, even though the
    // bytes are in the buffer.
    for at in [cap - 7, cap - 3, cap, cap + 1, 3 * cap] {
        let file = name_at(at).build();
        for f in [ok(&file), as_the_reader(&file)] {
            assert_eq!(problems(&f), not_read, "{at}");
            assert!(f.embedded[0].modules.is_empty(), "{at}");
        }
    }
    // Names past the cap with no `.dep-v0` among them: still not known.
    let mut img = Image::new(vec![Section::new(b".text", vec![0x90; 16])]);
    img.name_pad = usize::try_from(cap).unwrap();
    assert_eq!(problems(&ok(&img.build())), not_read);
    // An earlier name past the cap hides which section is first: a
    // later `.dep-v0` in the read part is not taken.
    let img = Image::new(vec![
        Section::new(b"x", vec![0x90; 16]),
        Section::new(b".dep-v0", zlib_stored(deps_elf::RUST_JSON.as_bytes())),
    ]);
    let good = img.build();
    assert_eq!(ok(&good).embedded[0].modules.len(), 2);
    let shoff = u64::from_le_bytes(good[40..48].try_into().unwrap()) as usize;
    let (sh_x, sh_str) = (shoff + 64, shoff + 3 * 64);
    let mut b = good.clone();
    // The name table claims more than the cap; "x" points past the cap.
    b[sh_str + 32..sh_str + 40].copy_from_slice(&(3 * cap).to_le_bytes());
    let mut c = b.clone();
    assert_eq!(ok(&b).embedded[0].modules.len(), 2);
    c[sh_x..sh_x + 4].copy_from_slice(&u32::try_from(cap + 5).unwrap().to_le_bytes());
    assert_eq!(problems(&ok(&c)), not_read);
    // A name offset past the end of the table is not a name at all: the
    // later section is the first of the name.
    let mut d = good.clone();
    d[sh_x..sh_x + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(ok(&d).embedded[0].modules.len(), 2);
    // The name table's header was not read: not known either.
    let mut img = rust_image();
    img.gap = 200_000;
    let file = img.build();
    let f = ok(&file[..elf::HEAD_LEN as usize]);
    assert!(f.truncated);
    assert_eq!(problems(&f), not_read);
}

/// Offsets in a 64-bit or 32-bit ELF header and section header.
fn sh_fields(is64: bool) -> (usize, usize, usize, usize) {
    // (e_shoff, e_shentsize, sh_size in a header, sh_link in a header)
    if is64 {
        (40, 64, 32, 40)
    } else {
        (32, 40, 20, 24)
    }
}

#[test]
fn extended_section_numbering() {
    for (is64, le) in [(true, true), (false, false)] {
        for (count, index) in [(false, true), (true, false), (true, true)] {
            let mut img = rust_image();
            img.is64 = is64;
            img.le = le;
            img.count_in_sh0 = count;
            img.index_in_sh0 = index;
            let file = img.build();
            let f = ok(&file);
            assert_eq!(problems(&f), Some(vec![]), "{is64} {count} {index}");
            assert_eq!(f.embedded[0].modules.len(), 2);
            assert!(!f.truncated);
            // Past the head, as the reader reads it, within its rounds.
            img.gap = 200_000;
            let file = img.build();
            let f = as_the_reader(&file);
            assert_eq!(problems(&f), Some(vec![]), "{is64} {count} {index} gap");
            assert_eq!(f.embedded[0].modules.len(), 2);
            assert!(!f.truncated);
            // Only the head: section 0 is not there, so the index is not
            // known.
            let f = ok(&file[..elf::HEAD_LEN as usize]);
            assert!(f.truncated);
            assert_eq!(problems(&f), Some(vec![dc::DEPS_NAMES_NOT_READ]));
        }
    }
}

#[test]
fn extended_numbering_past_the_reserved_indexes() {
    // A 32-bit image with more sections than SHN_LORESERVE (0xff00): the
    // name table's index (0xff03) cannot be in e_shstrndx.
    let mut img = rust_image();
    img.is64 = false;
    img.fillers = 0xff00;
    img.count_in_sh0 = true;
    img.index_in_sh0 = true;
    let file = img.build();
    let f = ok(&file);
    assert_eq!(problems(&f), Some(vec![]));
    assert_eq!(f.embedded[0].modules[1].name, "made-up-crate");
    assert!(!f.truncated);
    // A reserved value other than SHN_XINDEX names no section, even
    // where a section of that index exists.
    let mut img2 = img.clone();
    img2.index_in_sh0 = false;
    img2.shstrndx = Some(0xff03);
    assert!(ok(&img2.build()).embedded.is_empty());
}

#[test]
fn extended_numbering_malformed() {
    let (e_shoff, _, sh_size, sh_link) = sh_fields(true);
    let mut img = rust_image();
    img.count_in_sh0 = true;
    img.index_in_sh0 = true;
    let good = img.build();
    let shoff = u64::from_le_bytes(good[e_shoff..e_shoff + 8].try_into().unwrap()) as usize;
    // A count far past what fits in the read cap: capped and marked
    // truncated. The list is still found: its section comes before the
    // headers that are not there.
    let mut b = good.clone();
    b[shoff + sh_size..shoff + sh_size + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let f = ok(&b);
    assert!(f.truncated);
    assert_eq!(problems(&f), Some(vec![]));
    assert_eq!(f.embedded[0].modules.len(), 2);
    // A count of 0: no sections.
    let mut b = good.clone();
    b[shoff + sh_size..shoff + sh_size + 8].copy_from_slice(&0u64.to_le_bytes());
    assert!(ok(&b).embedded.is_empty());
    // An index that is not a string table, or past the table.
    for link in [1u32, 2, 99, u32::MAX] {
        let mut b = good.clone();
        b[shoff + sh_link..shoff + sh_link + 4].copy_from_slice(&link.to_le_bytes());
        assert!(ok(&b).embedded.is_empty(), "{link}");
    }
    // SHN_XINDEX with no section header table: no table.
    let mut b = good.clone();
    b[e_shoff..e_shoff + 8].copy_from_slice(&0u64.to_le_bytes());
    let f = ok(&b);
    assert!(f.embedded.is_empty());
    // Truncations and mutations do not panic.
    for cut in (0..good.len()).step_by(7) {
        let _ = elf::parse(&good[..cut]);
        let _ = elf::ranges_needed(&good[..cut], good.len() as u64);
    }
}
