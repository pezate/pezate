// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Strict JSON reading for input that is not trusted (advisory files,
//! recordings, model output): one value only, bounded nesting, and no
//! duplicate keys, checked before any typed parsing.
//!
//! Only the syntactic check lives here; what a document means is read by
//! the program that reads it.

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// Why a document was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strict {
    /// Not JSON, or not one value.
    Syntax,
    /// More than one top-level value.
    Multiple,
    /// Text after the value.
    Trailing,
    /// Nested deeper than allowed.
    TooDeep,
    /// A key appears twice in one object.
    DuplicateKey,
}

struct Check {
    depth: usize,
    max: usize,
}

const DEPTH_MSG: &str = "pezate:too_deep";
const DUP_MSG: &str = "pezate:duplicate_key";

impl<'de> DeserializeSeed<'de> for Check {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Check {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        let depth = self.depth + 1;
        if depth > self.max {
            return Err(serde::de::Error::custom(DEPTH_MSG));
        }
        while a
            .next_element_seed(Check {
                depth,
                max: self.max,
            })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        let depth = self.depth + 1;
        if depth > self.max {
            return Err(serde::de::Error::custom(DEPTH_MSG));
        }
        let mut seen = std::collections::BTreeSet::new();
        while let Some(k) = a.next_key::<String>()? {
            if !seen.insert(k) {
                return Err(serde::de::Error::custom(DUP_MSG));
            }
            a.next_value_seed(Check {
                depth,
                max: self.max,
            })?;
        }
        Ok(())
    }
}

/// Check that `text` is exactly one JSON value (surrounding whitespace
/// allowed), nested at most `max_depth` levels, with no duplicate keys.
pub fn check(text: &str, max_depth: usize) -> Result<(), Strict> {
    let mut de = serde_json::Deserializer::from_str(text);
    // serde_json's own recursion limit (128) stays in force underneath.
    Check {
        depth: 0,
        max: max_depth,
    }
    .deserialize(&mut de)
    .map_err(|e| {
        let msg = e.to_string();
        if msg.starts_with(DEPTH_MSG) {
            Strict::TooDeep
        } else if msg.starts_with(DUP_MSG) {
            Strict::DuplicateKey
        } else {
            Strict::Syntax
        }
    })?;
    if de.end().is_ok() {
        return Ok(());
    }
    // Something follows the value: a second value, or other text.
    let mut stream = serde_json::Deserializer::from_str(text).into_iter::<serde::de::IgnoredAny>();
    let _first = stream.next();
    match stream.next() {
        Some(Ok(_)) => Err(Strict::Multiple),
        _ => Err(Strict::Trailing),
    }
}
