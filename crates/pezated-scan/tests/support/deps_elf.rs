// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Minimal ELF images with named sections, built byte by byte from the
//! ELF header and section header layout (System V ABI, "Object Files"):
//! no program headers, a null section, the given sections and the
//! section name string table last. Every name and byte is made up here.
//! Shared by the unit tests (`src/tests_deps.rs`) and the integration
//! tests.

#![allow(dead_code)]

/// `SHT_PROGBITS`.
pub const PROGBITS: u32 = 1;
/// `SHT_NOBITS`.
pub const NOBITS: u32 = 8;

/// One section of an image.
#[derive(Clone)]
pub struct Section {
    /// The name, without its NUL.
    pub name: Vec<u8>,
    /// `sh_type`.
    pub sh_type: u32,
    /// The bytes.
    pub data: Vec<u8>,
    /// `sh_size` when it is not the length of the bytes.
    pub size: Option<u64>,
}

impl Section {
    /// A `SHT_PROGBITS` section.
    pub fn new(name: &[u8], data: Vec<u8>) -> Section {
        Section {
            name: name.to_vec(),
            sh_type: PROGBITS,
            data,
            size: None,
        }
    }
}

/// What to build.
#[derive(Clone)]
pub struct Image {
    /// 64-bit (else 32-bit).
    pub is64: bool,
    /// Little-endian (else big-endian).
    pub le: bool,
    /// The sections, after the null section.
    pub sections: Vec<Section>,
    /// Zero bytes after the ELF header, to push the rest past the head.
    pub gap: usize,
    /// `e_shstrndx` when it is not the string table's index.
    pub shstrndx: Option<u16>,
    /// Zero bytes at the start of the section name string table, after
    /// its first NUL, to push every name past them.
    pub name_pad: usize,
    /// Empty sections with the empty name, between the given sections
    /// and the section name string table.
    pub fillers: usize,
    /// Extended numbering: `e_shnum` is 0 and section 0's `sh_size` holds
    /// the count.
    pub count_in_sh0: bool,
    /// Extended numbering: `e_shstrndx` is `SHN_XINDEX` (0xffff) and
    /// section 0's `sh_link` holds the index.
    pub index_in_sh0: bool,
}

impl Image {
    /// A 64-bit little-endian image of `sections`.
    pub fn new(sections: Vec<Section>) -> Image {
        Image {
            is64: true,
            le: true,
            sections,
            gap: 0,
            shstrndx: None,
            name_pad: 0,
            fillers: 0,
            count_in_sh0: false,
            index_in_sh0: false,
        }
    }

    /// The bytes of the image.
    pub fn build(&self) -> Vec<u8> {
        let (ehsize, shent) = if self.is64 {
            (64usize, 64usize)
        } else {
            (52, 40)
        };
        let mut body = vec![0u8; ehsize + self.gap];
        let mut strtab = vec![0u8; 1 + self.name_pad];
        // (name offset, type, offset, size, link)
        let mut heads: Vec<(u32, u32, u64, u64, u32)> = vec![(0, 0, 0, 0, 0)];
        for s in &self.sections {
            let name = strtab.len() as u32;
            strtab.extend_from_slice(&s.name);
            strtab.push(0);
            while body.len() % 8 != 0 {
                body.push(0);
            }
            let off = body.len() as u64;
            body.extend_from_slice(&s.data);
            heads.push((
                name,
                s.sh_type,
                off,
                s.size.unwrap_or(s.data.len() as u64),
                0,
            ));
        }
        for _ in 0..self.fillers {
            heads.push((0, PROGBITS, 0, 0, 0));
        }
        let str_name = strtab.len() as u32;
        strtab.extend_from_slice(b".shstrtab\0");
        let str_off = body.len() as u64;
        body.extend_from_slice(&strtab);
        heads.push((str_name, 3, str_off, strtab.len() as u64, 0));
        while body.len() % 8 != 0 {
            body.push(0);
        }
        let shoff = body.len() as u64;
        let count = heads.len();
        let str_index = u32::try_from(count - 1).unwrap();
        if self.count_in_sh0 {
            heads[0].3 = count as u64;
        }
        if self.index_in_sh0 {
            heads[0].4 = str_index;
        }
        let shnum = if self.count_in_sh0 {
            0
        } else {
            u16::try_from(count).unwrap()
        };
        let shstrndx = match self.shstrndx {
            Some(i) => i,
            None if self.index_in_sh0 => 0xffff,
            None => u16::try_from(str_index).unwrap(),
        };
        let mut w = W {
            b: Vec::new(),
            le: self.le,
            is64: self.is64,
        };
        for (name, ty, off, size, link) in heads {
            w.u32(name);
            w.u32(ty);
            w.word(0); // flags
            w.word(0); // addr
            w.word(off);
            w.word(size);
            w.u32(link);
            w.u32(0); // info
            w.word(1); // addralign
            w.word(0); // entsize
        }
        assert_eq!(w.b.len(), shent * count);
        body.extend_from_slice(&w.b);
        let mut h = W {
            b: Vec::new(),
            le: self.le,
            is64: self.is64,
        };
        h.b.extend_from_slice(b"\x7fELF");
        h.b.push(if self.is64 { 2 } else { 1 });
        h.b.push(if self.le { 1 } else { 2 });
        h.b.push(1);
        h.b.resize(16, 0);
        h.u16(2); // ET_EXEC
        h.u16(62);
        h.u32(1);
        h.word(0); // entry
        h.word(0); // phoff
        h.word(shoff);
        h.u32(0); // flags
        h.u16(ehsize as u16);
        h.u16(if self.is64 { 56 } else { 32 });
        h.u16(0); // phnum
        h.u16(shent as u16);
        h.u16(shnum);
        h.u16(shstrndx);
        assert_eq!(h.b.len(), ehsize);
        body[..ehsize].copy_from_slice(&h.b);
        body
    }
}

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
    fn word(&mut self, v: u64) {
        if self.is64 {
            let a = if self.le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            self.b.extend_from_slice(&a);
        } else {
            self.u32(v as u32);
        }
    }
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

/// `data` as a zlib stream of stored blocks (RFC 1950, RFC 1951 3.2.4).
pub fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65_535).collect()
    };
    for (i, ch) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = ch.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(ch);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// A zlib stream of one fixed Huffman block (RFC 1951 3.2.6): the
/// literal `byte`, then `copies` copies of 258 bytes at distance 1. It
/// inflates to `1 + 258 * copies` bytes from about `13 * copies / 8`.
pub fn zlib_repeat(byte: u8, copies: usize) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let (mut acc, mut n) = (0u32, 0u32);
    let mut put = |v: u32, len: u32, msb_first: bool, out: &mut Vec<u8>| {
        for i in 0..len {
            let bit = if msb_first {
                (v >> (len - 1 - i)) & 1
            } else {
                (v >> i) & 1
            };
            acc |= bit << n;
            n += 1;
            if n == 8 {
                out.push(acc as u8);
                acc = 0;
                n = 0;
            }
        }
    };
    put(1, 1, false, &mut out); // BFINAL
    put(1, 2, false, &mut out); // fixed Huffman
    let lit = u32::from(byte);
    if lit <= 143 {
        put(0x30 + lit, 8, true, &mut out);
    } else {
        put(0x190 + lit - 144, 9, true, &mut out);
    }
    for _ in 0..copies {
        put(0xc5, 8, true, &mut out); // length symbol 285: 258
        put(0, 5, true, &mut out); // distance code 0: 1
    }
    put(0, 7, true, &mut out); // end of block
    if n > 0 {
        out.push(acc as u8);
    }
    let data = vec![byte; 1 + 258 * copies];
    out.extend_from_slice(&adler32(&data).to_be_bytes());
    out
}

/// The audit data of a made-up Rust program.
pub const RUST_JSON: &str = "{\"packages\":[\
{\"name\":\"tool\",\"version\":\"0.1.0\",\"source\":\"local\",\"root\":true},\
{\"name\":\"made-up-crate\",\"version\":\"1.2.3\",\"source\":\"crates.io\"}]}";

/// An image with a `.dep-v0` section.
pub fn rust_image() -> Image {
    Image::new(vec![
        Section::new(b".text", vec![0x90; 64]),
        Section::new(b".dep-v0", zlib_stored(RUST_JSON.as_bytes())),
    ])
}
