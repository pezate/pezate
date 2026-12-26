// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Strict, bounded JSON reading for source files.
//!
//! A source file must be valid UTF-8 holding exactly one JSON value,
//! within the limits of [`Limits`], with no key repeated in any object.
//! Nothing here interprets the content.
//!
//! [`stream`] reads the file from a reader in one pass and never holds
//! the whole of it. When the value is an object (as a notice database
//! is), each member is checked and built into a value tree on its own,
//! and handed over before the next one is read, so memory is bounded by
//! the largest member ([`Limits::max_member_bytes`]), not by the file.
//! The bytes are hashed as they are read.
//!
//! [`stream_discarding`] also takes a [`Discard`] table: fixed paths
//! whose values are dropped. A dropped value is read without building
//! any tree and never reaches the caller; only its JSON type is checked
//! against the table. It is still bounded: the grammar, the depth, the
//! string length, the number of items and repeated keys are checked, with
//! their own depth and string limits ([`Discard::max_depth`],
//! [`Discard::max_string`]).
//!
//! The one thing held of a dropped value is the keys of each object in
//! it, and only while that object is read: they are needed to refuse a
//! repeated key, and are let go at the end of the object. They are
//! bounded by the number of items and by the member's size
//! ([`Limits::max_member_bytes`]), and never reach the caller.
//!
//! Depth is counted one way everywhere: the top-level value is 1 and
//! every object or array inside another adds 1, along the whole path from
//! the top level (scalars add nothing). A kept object or array may be at
//! most [`Limits::max_depth`] deep. A dropped value, and everything in
//! it, may be at most [`Discard::max_depth`] deep, counted the same way
//! from the top level, not from the start of the dropped value: with 8
//! and 12, `{"a":[{"database_specific":{...}}]}` puts the dropped object
//! at depth 4 and allows 8 more levels below it, not 12. serde_json's own
//! recursion limit (128) stays in force underneath.
//!
//! Refusals keep one order whatever their place in the file: the whole
//! file's size and encoding (`too_large`, `not_utf8`) come before the
//! JSON checks, so after any other refusal the rest of the file is still
//! read (and hashed), up to [`Limits::max_bytes`].

use std::cell::Cell;
use std::io::{self, BufReader, Read};

use pezate_plan_model::StreamHash;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// The bounds a source file must stay within.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest file, in bytes.
    pub max_bytes: usize,
    /// Largest member of the top-level object (or largest top-level value
    /// that is not an object), in bytes as read, from after its key to
    /// the end of its value.
    pub max_member_bytes: usize,
    /// Most members in the top-level object.
    pub max_members: usize,
    /// Longest key of the top-level object, in bytes after unescaping.
    /// The keys are kept until the end, to find repeated ones.
    pub max_member_key: usize,
    /// Deepest nesting of objects and arrays; the top-level value is 1.
    pub max_depth: usize,
    /// Longest string, key or value, in bytes after unescaping.
    pub max_string: usize,
    /// Most elements in one array or members in one object below the top
    /// level.
    pub max_items: usize,
}

impl Limits {
    /// The limits for the Ubuntu notice database. The real database is
    /// about 50 MB in about ten thousand notices.
    pub const USN: Limits = Limits {
        max_bytes: 256 * 1024 * 1024,
        max_member_bytes: 16 * 1024 * 1024,
        max_members: 50_000,
        max_member_key: 256,
        max_depth: 8,
        max_string: 64 * 1024,
        max_items: 50_000,
    };

    /// The limits for the Debian security tracker's JSON, as decompressed
    /// ([`crate::debian`]): one member per source package. In 2026-12 the
    /// file was about 96 MB decompressed; the largest member (`linux`)
    /// and the number of members are not measured yet, so the bounds are
    /// generous: the whole file 256 MiB (the decompression bound), one
    /// package 48 MiB, 100,000 packages, and 100,000 issues in one
    /// package. A package name is at most 256 bytes. The nesting is six
    /// deep (file, package, issue, `releases`, release, `repositories`).
    pub const DEBIAN: Limits = Limits {
        max_bytes: 256 * 1024 * 1024,
        max_member_bytes: 48 * 1024 * 1024,
        max_members: 100_000,
        max_member_key: 256,
        max_depth: 8,
        max_string: 64 * 1024,
        max_items: 100_000,
    };
}

/// A file that was read to the end and passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Streamed {
    /// Bytes read.
    pub bytes: u64,
    /// SHA-256 of the bytes, as `sha256:<hex>`.
    pub sha256: String,
    /// Whether the top-level value is an object. When it is not, no
    /// member was handed over.
    pub object: bool,
}

/// A refused file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// Refusal code: `too_large`, `source_unreadable`, `not_utf8`,
    /// `bad_json` (not JSON, or more than one value), `value_too_large`
    /// (a member over [`Limits::max_member_bytes`]), `too_deep`,
    /// `duplicate_key`, `string_too_long`, `too_many_items`, and
    /// `bad_type` (a dropped value not of its [`Kind`]).
    pub code: &'static str,
    /// SHA-256 of the whole file, when it was read to the end (every
    /// code but `too_large` and `source_unreadable`).
    pub sha256: Option<String>,
}

/// One step of a [`DiscardPath`], from a container to a value in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The member of an object with this key.
    Key(&'static str),
    /// Any member of an object whose key is not this one.
    KeyOtherThan(&'static str),
    /// Any element of an array.
    Each,
}

/// The JSON type a dropped value must have. Only the type is ever
/// checked; nothing of the value is kept or returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Any type.
    Any,
    /// A string.
    String,
    /// An array.
    Array,
    /// An object.
    Object,
}

/// A value dropped by [`stream_discarding`]: the steps from the top-level
/// value to it, and its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscardPath {
    /// The steps from the top-level value; never empty, and the last one
    /// is a member of an object (never [`Step::Each`]), so no array
    /// changes its length.
    pub path: &'static [Step],
    /// The type the value must have (`bad_type` otherwise).
    pub kind: Kind,
}

/// The values [`stream_discarding`] drops, and their bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discard {
    paths: &'static [DiscardPath],
    max_depth: usize,
    max_string: usize,
}

impl Discard {
    /// Most paths in one table.
    pub const MAX_PATHS: usize = 64;

    /// No value is dropped: [`stream`].
    pub const NONE: Discard = Discard::new(&[], 0, 0);

    /// A table of at most [`Self::MAX_PATHS`] paths, each of them not
    /// empty and ending with a member of an object. A dropped value and
    /// everything in it may be at most `max_depth` deep (counted from the
    /// top-level value, which is 1, as in [`Limits::max_depth`]) and hold
    /// no string or key longer than `max_string` bytes after unescaping.
    /// Used in a constant, a table that breaks these rules does not
    /// compile.
    pub const fn new(paths: &'static [DiscardPath], max_depth: usize, max_string: usize) -> Self {
        assert!(paths.len() <= Self::MAX_PATHS, "too many discard paths");
        let mut i = 0;
        while i < paths.len() {
            let path = paths[i].path;
            assert!(!path.is_empty(), "empty discard path");
            assert!(
                !matches!(path[path.len() - 1], Step::Each),
                "a discard path ends with an array element"
            );
            i += 1;
        }
        Discard {
            paths,
            max_depth,
            max_string,
        }
    }

    /// The paths.
    pub fn paths(&self) -> &'static [DiscardPath] {
        self.paths
    }

    /// The depth limit inside dropped values.
    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// The string limit inside dropped values.
    pub fn max_string(&self) -> usize {
        self.max_string
    }

    /// Every path, as the set of paths still matching at the top level.
    fn all(&self) -> u64 {
        match self.paths.len() {
            n if n >= 64 => u64::MAX,
            n => (1u64 << n) - 1,
        }
    }
}

/// What to do with a value, from the paths still matching (`mask`) at its
/// container, `at` steps below the top-level value.
enum Next {
    /// Keep it; these paths still match below it.
    Keep(u64),
    /// Drop it; it must have this type.
    Drop(Kind),
}

fn next(discard: &Discard, mask: u64, at: usize, key: Option<&str>) -> Next {
    let mut out = 0u64;
    for (i, p) in discard.paths.iter().enumerate().take(Discard::MAX_PATHS) {
        let bit = 1u64 << i;
        if mask & bit == 0 {
            continue;
        }
        let Some(step) = p.path.get(at) else {
            continue;
        };
        let matched = match (step, key) {
            (Step::Key(s), Some(k)) => *s == k,
            (Step::KeyOtherThan(s), Some(k)) => *s != k,
            (Step::Each, None) => true,
            _ => false,
        };
        if !matched {
            continue;
        }
        // Only a member of an object is dropped (see `Discard::new`).
        if key.is_some() && p.path.len() == at + 1 {
            return Next::Drop(p.kind);
        }
        out |= bit;
    }
    Next::Keep(out)
}

const DEPTH_MSG: &str = "pezate:too_deep";
const DUP_MSG: &str = "pezate:duplicate_key";
const STRING_MSG: &str = "pezate:string_too_long";
const ITEMS_MSG: &str = "pezate:too_many_items";
const NUMBER_MSG: &str = "pezate:bad_number";
const TYPE_MSG: &str = "pezate:bad_type";

/// State shared by the readers and the top-level visitor.
struct Shared {
    /// Bytes handed to the JSON parser.
    pos: Cell<u64>,
    /// `pos` may not pass this; `u64::MAX` between members.
    limit: Cell<u64>,
    /// Set when `limit` was passed.
    value_too_large: Cell<bool>,
    /// Set when the file itself was refused (size, encoding, I/O).
    source: Cell<Option<&'static str>>,
}

fn stop(code: &'static str) -> io::Error {
    io::Error::other(code)
}

/// The file as read: counts, checks the size and the UTF-8 encoding, and
/// hashes. Reads in large pieces (it sits under a `BufReader`).
struct Source<'a, R> {
    inner: R,
    shared: &'a Shared,
    max: u64,
    total: u64,
    hash: StreamHash,
    /// The start of a UTF-8 sequence cut by the end of the last piece.
    pending: Vec<u8>,
}

impl<R> Source<'_, R> {
    fn refuse(&self, code: &'static str) -> io::Error {
        self.shared.source.set(Some(code));
        stop(code)
    }

    /// Whether `piece` continues valid UTF-8 after `pending`.
    fn utf8(&mut self, piece: &[u8]) -> bool {
        let mut joined = std::mem::take(&mut self.pending);
        joined.extend_from_slice(piece);
        match std::str::from_utf8(&joined) {
            Ok(_) => true,
            // Cut at the end of the piece: keep the start for the next.
            Err(e) if e.error_len().is_none() => {
                self.pending = joined[e.valid_up_to()..].to_vec();
                true
            }
            Err(_) => false,
        }
    }
}

impl<R: Read> Read for Source<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(code) = self.shared.source.get() {
            return Err(stop(code));
        }
        let n = match self.inner.read(buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(_) => return Err(self.refuse("source_unreadable")),
        };
        if n == 0 {
            if !self.pending.is_empty() {
                return Err(self.refuse("not_utf8"));
            }
            return Ok(0);
        }
        self.total += n as u64;
        if self.total > self.max {
            return Err(self.refuse("too_large"));
        }
        let piece = &buf[..n];
        if !self.utf8(piece) {
            return Err(self.refuse("not_utf8"));
        }
        self.hash.update(piece);
        Ok(n)
    }
}

/// What the JSON parser reads: counts the bytes it takes (one at a time)
/// against the current member's limit.
struct Counting<'a, R> {
    inner: R,
    shared: &'a Shared,
}

impl<R: Read> Read for Counting<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let pos = self.shared.pos.get() + n as u64;
        self.shared.pos.set(pos);
        if pos > self.shared.limit.get() {
            self.shared.value_too_large.set(true);
            return Err(stop("value_too_large"));
        }
        Ok(n)
    }
}

/// Checks one value against the limits while building it. `depth` is
/// the depth of the container holding the value (0 for the top-level
/// value), which is also the number of steps from the top-level value to
/// it; `mask` holds the discard paths still matching there.
#[derive(Clone, Copy)]
struct Check<'a> {
    depth: usize,
    limits: &'a Limits,
    discard: &'a Discard,
    mask: u64,
}

impl Check<'_> {
    fn string<E: serde::de::Error>(&self, s: &str) -> Result<(), E> {
        if s.len() > self.limits.max_string {
            return Err(E::custom(STRING_MSG));
        }
        Ok(())
    }

    fn inner<E: serde::de::Error>(&self) -> Result<Self, E> {
        let depth = self.depth + 1;
        if depth > self.limits.max_depth {
            return Err(E::custom(DEPTH_MSG));
        }
        Ok(Check { depth, ..*self })
    }

    /// A member of this object: kept (with the paths matching below it)
    /// or dropped.
    fn member(&self, key: &str) -> Next {
        next(self.discard, self.mask, self.depth, Some(key))
    }

    /// The paths matching below an element of this array.
    fn element(&self) -> u64 {
        match next(self.discard, self.mask, self.depth, None) {
            Next::Keep(mask) => mask,
            // Never: a path does not end with an array element.
            Next::Drop(_) => 0,
        }
    }

    /// Read a dropped value in this container (`inner` is the container's
    /// own check) and check its type.
    fn drop_value<'de, A: MapAccess<'de>>(
        inner: Self,
        a: &mut A,
        kind: Kind,
    ) -> Result<(), A::Error> {
        let found = a.next_value_seed(Skip {
            depth: inner.depth,
            limits: inner.limits,
            discard: inner.discard,
        })?;
        let ok = match kind {
            Kind::Any => true,
            Kind::String => found == Found::String,
            Kind::Array => found == Found::Array,
            Kind::Object => found == Found::Object,
        };
        if ok {
            Ok(())
        } else {
            Err(serde::de::Error::custom(TYPE_MSG))
        }
    }
}

/// The type a dropped value had. Private: it holds nothing of the value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Found {
    Scalar,
    String,
    Array,
    Object,
}

/// Reads a dropped value without building it, bounded by the discard
/// limits; `depth` is that of the container holding it, from the top
/// level.
#[derive(Clone, Copy)]
struct Skip<'a> {
    depth: usize,
    limits: &'a Limits,
    discard: &'a Discard,
}

impl Skip<'_> {
    fn string<E: serde::de::Error>(&self, s: &str) -> Result<Found, E> {
        if s.len() > self.discard.max_string {
            return Err(E::custom(STRING_MSG));
        }
        Ok(Found::String)
    }

    fn inner<E: serde::de::Error>(&self) -> Result<Self, E> {
        let depth = self.depth + 1;
        if depth > self.discard.max_depth {
            return Err(E::custom(DEPTH_MSG));
        }
        Ok(Skip { depth, ..*self })
    }
}

impl<'de> DeserializeSeed<'de> for Skip<'_> {
    type Value = Found;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Found, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Skip<'_> {
    type Value = Found;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<Found, E> {
        Ok(Found::Scalar)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Found, E> {
        Ok(Found::Scalar)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Found, E> {
        Ok(Found::Scalar)
    }
    fn visit_f64<E: serde::de::Error>(self, n: f64) -> Result<Found, E> {
        if n.is_finite() {
            Ok(Found::Scalar)
        } else {
            Err(E::custom(NUMBER_MSG))
        }
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Found, E> {
        self.string(s)
    }
    fn visit_unit<E>(self) -> Result<Found, E> {
        Ok(Found::Scalar)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Found, A::Error> {
        let inner = self.inner()?;
        let mut n = 0usize;
        while a.next_element_seed(inner)?.is_some() {
            n += 1;
            if n > self.limits.max_items {
                return Err(serde::de::Error::custom(ITEMS_MSG));
            }
        }
        Ok(Found::Array)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Found, A::Error> {
        let inner = self.inner()?;
        // The keys only, to refuse a repeated one; bounded by `max_items`
        // and by the member's size.
        let mut keys = std::collections::BTreeSet::new();
        while let Some(k) = a.next_key::<String>()? {
            self.string::<A::Error>(&k)?;
            if !keys.insert(k) {
                return Err(serde::de::Error::custom(DUP_MSG));
            }
            if keys.len() > self.limits.max_items {
                return Err(serde::de::Error::custom(ITEMS_MSG));
            }
            a.next_value_seed(inner)?;
        }
        Ok(Found::Object)
    }
}

impl<'de> DeserializeSeed<'de> for Check<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Check<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }
    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::Number(n.into()))
    }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::Number(n.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, n: f64) -> Result<Value, E> {
        // JSON text has no infinities or NaN; serde_json refuses numbers
        // out of range before this.
        Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| E::custom(NUMBER_MSG))
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Value, E> {
        self.string(s)?;
        Ok(Value::String(s.to_owned()))
    }
    fn visit_string<E: serde::de::Error>(self, s: String) -> Result<Value, E> {
        self.string(&s)?;
        Ok(Value::String(s))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        let mask = self.element();
        loop {
            let inner = Check {
                mask,
                ..self.inner()?
            };
            let Some(v) = a.next_element_seed(inner)? else {
                return Ok(Value::Array(out));
            };
            out.push(v);
            if out.len() > self.limits.max_items {
                return Err(serde::de::Error::custom(ITEMS_MSG));
            }
        }
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        // An empty object is still one level deeper.
        let inner = self.inner()?;
        let mut out = Map::new();
        // The keys of dropped members, to refuse a repeated one.
        let mut dropped = std::collections::BTreeSet::new();
        while let Some(k) = a.next_key::<String>()? {
            self.string::<A::Error>(&k)?;
            if out.contains_key(&k) || dropped.contains(&k) {
                return Err(serde::de::Error::custom(DUP_MSG));
            }
            match self.member(&k) {
                Next::Keep(mask) => {
                    let v = a.next_value_seed(Check { mask, ..inner })?;
                    out.insert(k, v);
                }
                Next::Drop(kind) => {
                    Check::drop_value(inner, &mut a, kind)?;
                    dropped.insert(k);
                }
            }
            if out.len() + dropped.len() > self.limits.max_items {
                return Err(serde::de::Error::custom(ITEMS_MSG));
            }
        }
        Ok(Value::Object(out))
    }
}

/// The top-level value: an object is read member by member; anything else
/// is checked as one value (bounded like a member) and dropped.
struct Root<'a, 'f> {
    limits: &'a Limits,
    discard: &'a Discard,
    shared: &'a Shared,
    member: &'f mut dyn FnMut(String, Value),
}

impl<'a> Root<'a, '_> {
    fn check(&self) -> Check<'a> {
        Check {
            depth: 0,
            limits: self.limits,
            discard: self.discard,
            mask: self.discard.all(),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Root<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Root<'_, '_> {
    /// Whether the value is an object.
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<bool, E> {
        self.check().string(s).map(|()| false)
    }
    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<bool, A::Error> {
        self.check().visit_seq(a).map(|_| false)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<bool, A::Error> {
        // Members are bounded one by one, not the object.
        self.shared.limit.set(u64::MAX);
        let root = self.check();
        let inner = root.inner()?;
        let mut keys = std::collections::BTreeSet::new();
        while let Some(k) = a.next_key::<String>()? {
            inner.string::<A::Error>(&k)?;
            if k.len() > self.limits.max_member_key {
                return Err(serde::de::Error::custom(STRING_MSG));
            }
            if keys.contains(&k) {
                return Err(serde::de::Error::custom(DUP_MSG));
            }
            keys.insert(k.clone());
            if keys.len() > self.limits.max_members {
                return Err(serde::de::Error::custom(ITEMS_MSG));
            }
            let start = self.shared.pos.get();
            self.shared
                .limit
                .set(start.saturating_add(self.limits.max_member_bytes as u64));
            match root.member(&k) {
                Next::Keep(mask) => {
                    let v = a.next_value_seed(Check { mask, ..inner })?;
                    self.shared.limit.set(u64::MAX);
                    (self.member)(k, v);
                }
                Next::Drop(kind) => {
                    Check::drop_value(inner, &mut a, kind)?;
                    self.shared.limit.set(u64::MAX);
                }
            }
        }
        Ok(true)
    }
}

fn json_code(e: &serde_json::Error) -> &'static str {
    let msg = e.to_string();
    [
        (DEPTH_MSG, "too_deep"),
        (DUP_MSG, "duplicate_key"),
        (STRING_MSG, "string_too_long"),
        (ITEMS_MSG, "too_many_items"),
        (TYPE_MSG, "bad_type"),
    ]
    .iter()
    .find(|(m, _)| msg.starts_with(m))
    .map_or("bad_json", |(_, code)| code)
}

/// Read one JSON value from `r`, checking it against `limits`. When it is
/// an object, `member` is called with each member's key and value, in
/// file order, as soon as the member is read and checked; a member that
/// fails a check is not handed over. After a refusal some members may
/// already have been handed over.
///
/// See [`Failed::code`] for the refusal codes.
pub fn stream<R: Read>(
    r: R,
    limits: Limits,
    member: &mut dyn FnMut(String, Value),
) -> Result<Streamed, Failed> {
    stream_discarding(r, limits, Discard::NONE, member)
}

/// [`stream`], dropping the values `discard` names: a dropped member of
/// the top-level object is not handed over, and a dropped value below it
/// is missing from the tree handed over, as if its key were absent. See
/// the module documentation for how dropped values are bounded and how
/// depth is counted.
pub fn stream_discarding<R: Read>(
    r: R,
    limits: Limits,
    discard: Discard,
    member: &mut dyn FnMut(String, Value),
) -> Result<Streamed, Failed> {
    let shared = Shared {
        pos: Cell::new(0),
        // A top-level value that is not an object is bounded as a member.
        limit: Cell::new(limits.max_member_bytes as u64),
        value_too_large: Cell::new(false),
        source: Cell::new(None),
    };
    let source = Source {
        inner: r,
        shared: &shared,
        max: limits.max_bytes as u64,
        total: 0,
        hash: StreamHash::new(),
        pending: Vec::new(),
    };
    let mut counting = Counting {
        inner: BufReader::new(source),
        shared: &shared,
    };
    let parsed = {
        let mut de = serde_json::Deserializer::from_reader(&mut counting);
        // serde_json's own recursion limit (128) stays in force underneath.
        let root = Root {
            limits: &limits,
            discard: &discard,
            shared: &shared,
            member,
        };
        root.deserialize(&mut de).and_then(|object| {
            shared.limit.set(u64::MAX);
            de.end().map(|()| object)
        })
    };
    // Read the rest, so the size and encoding of the whole file are
    // checked (and it is hashed) whatever stopped the parser.
    if shared.source.get().is_none() {
        let _ = io::copy(&mut counting.inner, &mut io::sink());
    }
    let source = counting.inner.into_inner();
    let (bytes, sha256) = (source.total, source.hash.finish());
    let failed = |code| Failed {
        code,
        sha256: Some(sha256.clone()),
    };
    match shared.source.get() {
        Some(code @ ("too_large" | "source_unreadable")) => {
            return Err(Failed { code, sha256: None })
        }
        Some(code) => return Err(failed(code)),
        None => {}
    }
    match parsed {
        Ok(object) => Ok(Streamed {
            bytes,
            sha256,
            object,
        }),
        Err(_) if shared.value_too_large.get() => Err(failed("value_too_large")),
        Err(e) => Err(failed(json_code(&e))),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    const SMALL: Limits = Limits {
        max_bytes: 64,
        max_member_bytes: 32,
        max_members: 3,
        max_member_key: 3,
        max_depth: 3,
        max_string: 4,
        max_items: 3,
    };

    fn run(input: &[u8], limits: Limits) -> Result<Vec<(String, Value)>, &'static str> {
        let mut out = Vec::new();
        stream(input, limits, &mut |k, v| out.push((k, v)))
            .map(|_| out)
            .map_err(|f| f.code)
    }

    #[test]
    fn limits() {
        assert_eq!(
            run(br#"{"a":[1,{"b":2}]}"#, SMALL).unwrap(),
            [("a".to_string(), serde_json::json!([1, {"b": 2}]))]
        );
        let cases: &[(&[u8], &str)] = &[
            (br#"{"a":[[[1]]]}"#, "too_deep"),
            (br#"{"a":1,"a":2}"#, "duplicate_key"),
            (br#"{"a":{"b":1,"b":2}}"#, "duplicate_key"),
            (br#"{"a":"12345"}"#, "string_too_long"),
            (br#"{"abcde":1}"#, "string_too_long"),
            (br#"{"abcd":1}"#, "string_too_long"),
            (br#"{"a":{"abcde":1}}"#, "string_too_long"),
            (b"[1,2,3,4]", "too_many_items"),
            (br#"{"a":[1,2,3,4]}"#, "too_many_items"),
            (br#"{"a":{"a":1,"b":2,"c":3,"d":4}}"#, "too_many_items"),
            (br#"{"a":1,"b":2,"c":3,"d":4}"#, "too_many_items"),
            (
                br#"{"a":1,"b":[1,                              2]}"#,
                "value_too_large",
            ),
            (
                b"[1,                                     2]",
                "value_too_large",
            ),
            (b"{} {}", "bad_json"),
            (b"{} x", "bad_json"),
            (b"{", "bad_json"),
            (br#"{"a":1"#, "bad_json"),
            (b"", "bad_json"),
            (b"\xff", "not_utf8"),
            (b"{\"a\":\"\xe3\x81\"}", "not_utf8"),
            (b"{\"a\":\"\xe3\x81", "not_utf8"),
            // The size and encoding of the whole file come first.
            (b"{\"a\":1,\"a\":2}\xff", "not_utf8"),
            (&[b' '; 65], "too_large"),
        ];
        for (input, code) in cases {
            assert_eq!(run(input, SMALL).unwrap_err(), *code, "{input:?}");
        }
        assert!(run("{\"a\":\"\u{3042}\"}".as_bytes(), SMALL).is_ok());
    }

    #[test]
    fn hashes_what_it_read() {
        let input = br#"{"a": 1}  "#;
        let s = stream(&input[..], SMALL, &mut |_, _| {}).unwrap();
        assert_eq!(
            s,
            Streamed {
                bytes: input.len() as u64,
                sha256: pezate_plan_model::hash_bytes(input),
                object: true,
            }
        );
        let f = stream(&br#"{"a":1,"a":2}  "#[..], SMALL, &mut |_, _| {}).unwrap_err();
        assert_eq!(
            f.sha256.unwrap(),
            pezate_plan_model::hash_bytes(br#"{"a":1,"a":2}  "#)
        );
        assert!(!stream(&b"[1]"[..], SMALL, &mut |_, _| {}).unwrap().object);
    }

    const TABLE: Discard = Discard::new(
        &[
            DiscardPath {
                path: &[Step::Key("x")],
                kind: Kind::Any,
            },
            DiscardPath {
                path: &[Step::Key("a"), Step::Each, Step::Key("d")],
                kind: Kind::Object,
            },
            DiscardPath {
                path: &[Step::Key("e"), Step::KeyOtherThan("k")],
                kind: Kind::Any,
            },
        ],
        5,
        8,
    );

    fn dropping(input: &[u8]) -> Result<Vec<(String, Value)>, &'static str> {
        let mut out = Vec::new();
        stream_discarding(input, SMALL, TABLE, &mut |k, v| out.push((k, v)))
            .map(|_| out)
            .map_err(|f| f.code)
    }

    #[test]
    fn dropped_values_are_bounded_but_not_kept() {
        use serde_json::json;
        // Depth counts from the top-level value (1), kept or dropped:
        // kept at most 3, dropped at most 5.
        assert_eq!(dropping(br#"{"x":[[[[1]]]]}"#).unwrap(), []);
        assert_eq!(dropping(br#"{"x":[[[[[1]]]]]}"#).unwrap_err(), "too_deep");
        assert_eq!(
            dropping(br#"{"a":[{"d":{"b":{}}}]}"#).unwrap(),
            [("a".to_string(), json!([{}]))]
        );
        assert_eq!(
            dropping(br#"{"a":[{"d":{"b":{"c":{}}}}]}"#).unwrap_err(),
            "too_deep"
        );
        // The same depth in a kept part is refused at 4.
        assert_eq!(dropping(br#"{"a":[{"z":{}}]}"#).unwrap_err(), "too_deep");
        // Any key but `k` is dropped.
        assert_eq!(
            dropping(br#"{"e":{"k":[1],"o":[[[1]]]}}"#).unwrap(),
            [("e".to_string(), json!({"k": [1]}))]
        );
        assert_eq!(dropping(br#"{"e":{"k":[[[1]]]}}"#).unwrap_err(), "too_deep");
        // Strings: 8 bytes inside dropped values, 4 elsewhere.
        assert!(dropping(br#"{"x":"12345678"}"#).is_ok());
        assert!(dropping(br#"{"x":{"12345678":1}}"#).is_ok());
        assert!(dropping(br#"{"a":[{"d":{"q":"12345"}}]}"#).is_ok());
        let cases: &[(&[u8], &str)] = &[
            (br#"{"x":"123456789"}"#, "string_too_long"),
            (br#"{"x":{"123456789":1}}"#, "string_too_long"),
            (br#"{"a":[{"d":{"q":"123456789"}}]}"#, "string_too_long"),
            (br#"{"a":[{"k":"12345"}]}"#, "string_too_long"),
            // Types, repeated keys and items are checked in dropped values.
            (br#"{"a":[{"d":1}]}"#, "bad_type"),
            (br#"{"a":[{"d":[]}]}"#, "bad_type"),
            (br#"{"x":1,"x":2}"#, "duplicate_key"),
            (br#"{"a":[{"d":{},"d":{}}]}"#, "duplicate_key"),
            (br#"{"a":[{"d":{},"q":1,"d":{}}]}"#, "duplicate_key"),
            (br#"{"x":{"q":1,"q":2}}"#, "duplicate_key"),
            (br#"{"x":[1,2,3,4]}"#, "too_many_items"),
            (br#"{"x":{"a":1,"b":2,"c":3,"d":4}}"#, "too_many_items"),
            (br#"{"a":[{"d":{},"p":1,"q":2,"r":3}]}"#, "too_many_items"),
            // And the grammar and the member's size.
            (br#"{"x":[1,]}"#, "bad_json"),
            (
                br#"{"x":[1,                              2]}"#,
                "value_too_large",
            ),
        ];
        for (input, code) in cases {
            assert_eq!(
                dropping(input).err(),
                Some(*code),
                "{}",
                String::from_utf8_lossy(input)
            );
        }
        // A path matches only where it says: `d` outside `a[]` is kept.
        assert_eq!(dropping(br#"{"d":[[[1]]]}"#).unwrap_err(), "too_deep");
        // No table: nothing is dropped.
        assert_eq!(run(br#"{"x":[[[1]]]}"#, SMALL).unwrap_err(), "too_deep");
    }

    /// A fixed-seed xorshift generator, so every run is the same.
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
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn dropping_mutated_input_never_panics() {
        const CODES: &[&str] = &[
            "too_large",
            "not_utf8",
            "bad_json",
            "value_too_large",
            "too_deep",
            "duplicate_key",
            "string_too_long",
            "too_many_items",
            "bad_type",
        ];
        let limits = Limits {
            max_bytes: 4096,
            max_member_bytes: 2048,
            max_members: 8,
            max_member_key: 8,
            max_depth: 3,
            max_string: 16,
            max_items: 8,
        };
        let seed: &[u8] =
            br#"{"a":[{"d":{"m":{"n":[{"s":[{"v":"z"}]}]}},"k":[1,"t"]}],"x":"text","e":{"k":[2],"o":{"p":[]}}}"#;
        let tokens: &[&[u8]] = &[
            b"{",
            b"}",
            b"[",
            b"]",
            b",",
            b":",
            b"\"",
            b"\"d\":",
            b"\"x\":",
            b"1",
            b"\\u0000",
            b"\xff",
            b"{\"d\":{}}",
            b"[[[[",
            b"]]]]",
        ];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20_000 {
            let mut input = seed.to_vec();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(input.len() + 1);
                match rng.below(3) {
                    0 if at < input.len() => {
                        input.remove(at);
                    }
                    1 if at < input.len() => input[at] = rng.next() as u8,
                    _ => {
                        let t = tokens[rng.below(tokens.len())];
                        input.splice(at..at, t.iter().copied());
                    }
                }
            }
            let got = std::panic::catch_unwind(|| {
                stream_discarding(&input[..], limits, TABLE, &mut |_, _| {}).map_err(|f| f.code)
            });
            match got {
                Ok(Ok(_)) => {}
                Ok(Err(code)) => assert!(CODES.contains(&code), "{code} {input:?}"),
                Err(_) => panic!("panicked on {input:?}"),
            }
        }
        // Deep nesting far past the limits stops at the limit, well before
        // serde_json's own recursion limit (128).
        for open in *b"[{" {
            let mut deep = b"{\"x\":".to_vec();
            for _ in 0..1000 {
                deep.push(open);
                if open == b'{' {
                    deep.extend_from_slice(b"\"q\":");
                }
            }
            assert_eq!(
                stream_discarding(&deep[..], Limits::USN, TABLE, &mut |_, _| {})
                    .unwrap_err()
                    .code,
                "too_deep"
            );
        }
    }
}
