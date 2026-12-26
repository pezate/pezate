// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The syntax check run before anything of a proposal is read: exactly
//! one JSON value, no key twice in one object, and objects and arrays
//! nested at most [`crate::MAX_NESTING`] levels below the top-level
//! value. serde_json's own recursion limit (128) stays in force
//! underneath.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{
    DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};

use crate::codes;

const DEEP: &str = "setup-proposal:deep";
const TWICE: &str = "setup-proposal:twice";

/// One value at `level` (the top-level value is level 0).
struct Level {
    level: usize,
    max: usize,
}

impl Level {
    fn below(&self) -> Result<Level, ()> {
        let level = self.level + 1;
        if level > self.max {
            return Err(());
        }
        Ok(Level {
            level,
            max: self.max,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Level {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Level {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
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
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        // The container itself sits at `self.level`; its elements one
        // level below only when they are containers too, which `below`
        // checks when they are visited.
        while seq.next_element_seed(Inner(&self))?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(A::Error::custom(TWICE));
            }
            map.next_value_seed(Inner(&self))?;
        }
        Ok(())
    }
}

/// An element or member of the container at `.0`: a scalar adds no
/// level, a container adds one.
struct Inner<'a>(&'a Level);

impl<'de> DeserializeSeed<'de> for Inner<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Inner<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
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
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        let below = self.0.below().map_err(|()| A::Error::custom(DEEP))?;
        below.visit_seq(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        let below = self.0.below().map_err(|()| A::Error::custom(DEEP))?;
        below.visit_map(map)
    }
}

/// Check `text`; `Err` holds [`codes::NOT_JSON`], [`codes::TOO_DEEP`] or
/// [`codes::DUPLICATE_KEY`].
pub(crate) fn check(text: &str, max_nesting: usize) -> Result<(), &'static str> {
    let mut de = serde_json::Deserializer::from_str(text);
    Level {
        level: 0,
        max: max_nesting,
    }
    .deserialize(&mut de)
    .map_err(|e| {
        let msg = e.to_string();
        if msg.starts_with(DEEP) {
            codes::TOO_DEEP
        } else if msg.starts_with(TWICE) {
            codes::DUPLICATE_KEY
        } else {
            codes::NOT_JSON
        }
    })?;
    de.end().map_err(|_| codes::NOT_JSON)?;
    // `end` accepts trailing white space only; be explicit that a second
    // value is refused too.
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<IgnoredAny>();
    let _first = values.next();
    match values.next() {
        None => Ok(()),
        Some(_) => Err(codes::NOT_JSON),
    }
}
