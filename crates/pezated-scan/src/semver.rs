// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Semantic versions and their order, for matching embedded dependency
//! versions against OSV ranges ([`crate::osvindex`]).
//!
//! Written from the Semantic Versioning 2.0.0 specification
//! (<https://semver.org/spec/v2.0.0.html>): the grammar of section 2, 9
//! and 10 and the precedence of section 11; build metadata is checked
//! and ignored for comparison, as the specification says.
//!
//! Numeric identifiers are kept as their digits and compared by length
//! and then by text: the grammar forbids leading zeros, so this is the
//! numeric order for any size, and nothing overflows.

use std::cmp::Ordering;

/// The longest version text accepted.
pub const MAX_LEN: usize = 128;

/// One pre-release identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ident {
    /// Digits only, no leading zero (or `0`).
    Num(String),
    /// Anything else of `[0-9A-Za-z-]`.
    Alpha(String),
}

impl Ident {
    fn cmp(&self, other: &Ident) -> Ordering {
        match (self, other) {
            (Ident::Num(a), Ident::Num(b)) => num_cmp(a, b),
            (Ident::Num(_), Ident::Alpha(_)) => Ordering::Less,
            (Ident::Alpha(_), Ident::Num(_)) => Ordering::Greater,
            (Ident::Alpha(a), Ident::Alpha(b)) => a.as_bytes().cmp(b.as_bytes()),
        }
    }
}

/// A parsed semantic version. Build metadata is checked and dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [String; 3],
    pre: Vec<Ident>,
}

fn num_cmp(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-'
}

/// A numeric identifier of the grammar: `0`, or digits not starting
/// with `0`.
fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

impl Version {
    /// Parse a version of the specification's grammar, at most
    /// [`MAX_LEN`] bytes. No `v`, no spaces.
    pub fn parse(s: &str) -> Option<Version> {
        if s.is_empty() || s.len() > MAX_LEN {
            return None;
        }
        let (rest, build) = match s.split_once('+') {
            Some((r, b)) => (r, Some(b)),
            None => (s, None),
        };
        if let Some(b) = build {
            for id in b.split('.') {
                if id.is_empty() || !id.bytes().all(is_ident_char) {
                    return None;
                }
            }
        }
        let (core, pre) = match rest.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (rest, None),
        };
        let mut parts = core.split('.');
        let mut nums: [String; 3] = Default::default();
        for n in &mut nums {
            let p = parts.next()?;
            if !numeric(p) {
                return None;
            }
            *n = p.to_string();
        }
        if parts.next().is_some() {
            return None;
        }
        let mut ids = Vec::new();
        if let Some(p) = pre {
            for id in p.split('.') {
                if id.is_empty() || !id.bytes().all(is_ident_char) {
                    return None;
                }
                if id.bytes().all(|c| c.is_ascii_digit()) {
                    if !numeric(id) {
                        return None;
                    }
                    ids.push(Ident::Num(id.to_string()));
                } else {
                    ids.push(Ident::Alpha(id.to_string()));
                }
            }
        }
        Some(Version {
            core: nums,
            pre: ids,
        })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Version) -> Ordering {
        for (a, b) in self.core.iter().zip(other.core.iter()) {
            match num_cmp(a, b) {
                Ordering::Equal => {}
                o => return o,
            }
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        for (a, b) in self.pre.iter().zip(other.pre.iter()) {
            match a.cmp(b) {
                Ordering::Equal => {}
                o => return o,
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|| panic!("{s}"))
    }

    #[test]
    fn grammar() {
        for good in [
            "0.0.0",
            "1.2.3",
            "10.20.30",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-0.3.7",
            "1.0.0-x.7.z.92",
            "1.0.0-x-y-z.--",
            "1.0.0+20130313144700",
            "1.0.0-beta+exp.sha.5114f85",
            "1.0.0+21AF26D3----117B344092BD",
            "1.0.0+001",
            "99999999999999999999999.0.0",
        ] {
            assert!(Version::parse(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "v1.2.3",
            " 1.2.3",
            "1.2.3 ",
            "1.2.3-",
            "1.2.3+",
            "1.2.3-01",
            "1.2.3-a..b",
            "1.2.3+a..b",
            "1.2.3-a_b",
            "1.2.3-\u{e9}",
            "-1.2.3",
            "1.2.-3",
            "a.b.c",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        assert!(Version::parse(&format!("1.0.0-{}", "a".repeat(MAX_LEN))).is_none());
    }

    #[test]
    fn precedence_of_section_11() {
        // The example chain of the specification, section 11.4.
        let chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "2.0.0",
            "2.1.0",
            "2.1.1",
        ];
        for w in chain.windows(2) {
            assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
        }
        assert!(v("1.9.0") < v("1.10.0"));
        assert!(v("1.0.0-2") < v("1.0.0-10"));
        assert!(v("9.0.0") < v("10.0.0"));
        assert_eq!(v("1.0.0+a").cmp(&v("1.0.0+b")), Ordering::Equal);
        assert!(v("1.0.0-alpha+z") < v("1.0.0-beta+a"));
    }
}
