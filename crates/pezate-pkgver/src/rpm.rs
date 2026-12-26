// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! RPM package names and `[epoch:]version[-release]` comparison.
//!
//! The ordering matches rpm's version comparison as documented in
//! rpm-version(7) (<https://rpm.org/docs/latest/man/rpm-version.7>). It is
//! written here from a description of that behaviour,
//! not from any existing implementation:
//!
//! - A string is read as a sequence of segments. A segment is a run of ASCII
//!   digits, a run of ASCII letters, a single `~` or a single `^`. Every other
//!   byte separates segments and is otherwise ignored, so `1.0`, `1_0` and
//!   `1..0` are equal.
//! - Two strings are compared segment by segment, from the left. When one
//!   string runs out, it is read as an "end" marker from then on.
//! - The order of one position, from lowest to highest, is: `~`, end, `^`,
//!   a letter run, a digit run.
//!   - `~` sorts before everything, even the end: `1.0~rc1 < 1.0`.
//!   - `^` sorts after the end but before any other segment:
//!     `1.0 < 1.0^git1 < 1.0.1`.
//!   - A digit run beats a letter run: `1.a < 1.1`.
//! - Two digit runs compare as numbers of any size; leading zeros do not
//!   count: `1.007 == 1.7`, `1.10 > 1.9`.
//! - Two letter runs compare byte by byte (ASCII, so `A < a`), a shorter run
//!   that is a prefix of a longer one being lower.

use std::cmp::Ordering;

use crate::{check_len, Error, MAX_NAME_LEN, MAX_VERSION_LEN};

/// Check an RPM package name. RPM itself is permissive; pezate accepts only
/// ASCII letters, digits, `.`, `_`, `+` and `-`, not starting with `-` or `.`.
pub fn check_name(name: &str) -> Result<(), Error> {
    check_len(name, MAX_NAME_LEN)?;
    for (i, &c) in name.as_bytes().iter().enumerate() {
        let ok = c.is_ascii_alphanumeric() || (i > 0 && matches!(c, b'.' | b'_' | b'+' | b'-'));
        if !ok {
            return Err(Error::BadChar { at: i });
        }
    }
    Ok(())
}

/// The fixed reasons [`parse`] gives in [`Error::Malformed`]. They are part
/// of the interface: callers and logs may match on them.
pub mod reasons {
    /// The part before `:` is empty or not all digits.
    pub const EPOCH_NOT_DIGITS: &str = "epoch must be digits";
    /// The epoch does not fit in 32 bits.
    pub const EPOCH_RANGE: &str = "epoch out of range";
    /// Nothing between the epoch and the release.
    pub const VERSION_EMPTY: &str = "version is empty";
    /// A `-` with nothing after it.
    pub const RELEASE_EMPTY: &str = "release is empty";
    /// The version is only separators, `~` and `^`.
    pub const VERSION_NO_ALNUM: &str = "version has no letter or digit";
    /// The release is only separators, `~` and `^`.
    pub const RELEASE_NO_ALNUM: &str = "release has no letter or digit";
    /// The release starts with `~`, after any leading `.`, `_` or `+`
    /// (separators are skipped when comparing). Such a release sorts below a
    /// missing release in strict comparison, so `1.0` vs `1.0-~1` would
    /// read as "fixed"; it is refused instead.
    pub const RELEASE_TILDE_FIRST: &str = "release starts with tilde";
}

/// A parsed RPM EVR: `[epoch:]version[-release]`.
///
/// EVRs are compared only with [`compare`] or [`Evr::compare`]. The type has
/// no `==`, ordering or hash on purpose: comparing the stored fields would
/// call `1.0` and `1.00`, or `1.7` and `1.007`, different, while [`compare`]
/// calls them equal.
///
/// ```compile_fail
/// let a = pezate_pkgver::rpm::parse("1.7").unwrap();
/// let b = pezate_pkgver::rpm::parse("1.007").unwrap();
/// let _ = a == b;
/// ```
#[derive(Debug, Clone)]
pub struct Evr<'a> {
    /// The epoch; 0 when absent.
    pub epoch: u32,
    /// The version.
    pub version: &'a str,
    /// The release; empty when absent.
    pub release: &'a str,
}

impl Evr<'_> {
    /// Strict comparison: epoch, then version, then release. A missing
    /// release is the empty string, which is lower than any release (see
    /// [`compare`]).
    pub fn compare(&self, other: &Evr<'_>) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| rpm_order(self.version, other.version))
            .then_with(|| rpm_order(self.release, other.release))
    }
}

/// Bytes allowed in a version or a release. `-` and `:` are structural and
/// never allowed inside either part.
fn part_byte_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'~' | b'^')
}

/// Check one part (version or release) that starts at byte `at` of the input.
fn check_part(part: &str, at: usize, no_alnum: &'static str) -> Result<(), Error> {
    if let Some(i) = part.bytes().position(|c| !part_byte_ok(c)) {
        return Err(Error::BadChar { at: at + i });
    }
    if !part.bytes().any(|c| c.is_ascii_alphanumeric()) {
        return Err(Error::Malformed(no_alnum));
    }
    Ok(())
}

/// Parse and check `[epoch:]version[-release]`.
///
/// Limits (all refusals, never guesses):
/// - 1 to [`MAX_VERSION_LEN`] bytes ([`Error::Empty`], [`Error::TooLong`]);
/// - the epoch, if present, is 1 or more ASCII digits that fit in a `u32`;
/// - version and release use only ASCII letters, digits, `.`, `_`, `+`,
///   `~` and `^` ([`Error::BadChar`] with the offset in the whole input);
///   so a second `:` or a second `-` is refused;
/// - version and release each contain at least one letter or digit;
/// - the release does not start with `~`, also not after leading `.`, `_`
///   or `+` (it would sort below a missing release).
///
/// The reasons in [`Error::Malformed`] are the constants in [`reasons`].
pub fn parse(s: &str) -> Result<Evr<'_>, Error> {
    check_len(s, MAX_VERSION_LEN)?;
    let (epoch, rest, rest_at) = match s.find(':') {
        Some(i) => {
            let e = &s[..i];
            if e.is_empty() || !e.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Error::Malformed(reasons::EPOCH_NOT_DIGITS));
            }
            let epoch = e
                .parse::<u32>()
                .map_err(|_| Error::Malformed(reasons::EPOCH_RANGE))?;
            (epoch, &s[i + 1..], i + 1)
        }
        None => (0, s, 0),
    };
    let (version, release) = match rest.find('-') {
        Some(i) => {
            let release = &rest[i + 1..];
            if release.is_empty() {
                return Err(Error::Malformed(reasons::RELEASE_EMPTY));
            }
            (&rest[..i], Some((release, rest_at + i + 1)))
        }
        None => (rest, None),
    };
    if version.is_empty() {
        return Err(Error::Malformed(reasons::VERSION_EMPTY));
    }
    check_part(version, rest_at, reasons::VERSION_NO_ALNUM)?;
    if let Some((release, at)) = release {
        check_part(release, at, reasons::RELEASE_NO_ALNUM)?;
        let first = release.bytes().find(|c| !matches!(c, b'.' | b'_' | b'+'));
        if first == Some(b'~') {
            return Err(Error::Malformed(reasons::RELEASE_TILDE_FIRST));
        }
    }
    Ok(Evr {
        epoch,
        version,
        release: release.map_or("", |(r, _)| r),
    })
}

/// Compare two EVRs: epoch, then version, then release. Both are checked
/// first.
///
/// This is a **strict, full** comparison. rpm, when it checks a dependency
/// such as `Requires: foo >= 1.0`, compares only the versions when one side
/// has no release, so `1.0` and `1.0-5` match there. pezate does not do
/// that: it compares installed packages against fixed versions from
/// advisories, where both sides are full EVRs, and treating `1.0` as equal
/// to `1.0-5` would make "is this fixed?" depend on which side happened to
/// omit the release. Here a missing epoch is 0 and a missing release is the
/// empty string, which sorts below every release: `1.0 < 1.0-0 < 1.0-1`.
/// Callers that need the dependency rule can compare [`Evr::version`]
/// themselves with [`rpm_order`].
pub fn compare(a: &str, b: &str) -> Result<Ordering, Error> {
    Ok(parse(a)?.compare(&parse(b)?))
}

/// One segment of a version or release string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Segment<'a> {
    Tilde,
    Caret,
    Letters(&'a [u8]),
    /// Digits with the leading zeros already removed (maybe empty, for 0).
    Digits(&'a [u8]),
}

impl Segment<'_> {
    /// Rank of the segment kind; the end of the string sits between
    /// `Tilde` and `Caret`.
    fn rank(seg: Option<&Self>) -> u8 {
        match seg {
            Some(Segment::Tilde) => 0,
            None => 1,
            Some(Segment::Caret) => 2,
            Some(Segment::Letters(_)) => 3,
            Some(Segment::Digits(_)) => 4,
        }
    }
}

/// Splits a string into [`Segment`]s, skipping separators.
struct Segments<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Segments<'a> {
    type Item = Segment<'a>;

    fn next(&mut self) -> Option<Segment<'a>> {
        let start = self
            .rest
            .iter()
            .position(|&c| c.is_ascii_alphanumeric() || c == b'~' || c == b'^')?;
        let s = &self.rest[start..];
        let (seg, used) = match s[0] {
            b'~' => (Segment::Tilde, 1),
            b'^' => (Segment::Caret, 1),
            c if c.is_ascii_digit() => {
                let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
                let zeros = s[..n].iter().take_while(|&&c| c == b'0').count();
                (Segment::Digits(&s[zeros..n]), n)
            }
            _ => {
                let n = s.iter().take_while(|c| c.is_ascii_alphabetic()).count();
                (Segment::Letters(&s[..n]), n)
            }
        };
        self.rest = &s[used..];
        Some(seg)
    }
}

fn segment_cmp(a: Option<&Segment<'_>>, b: Option<&Segment<'_>>) -> Ordering {
    match (a, b) {
        (Some(Segment::Digits(x)), Some(Segment::Digits(y))) => {
            // No leading zeros left, so a longer run is a larger number.
            x.len().cmp(&y.len()).then_with(|| x.cmp(y))
        }
        (Some(Segment::Letters(x)), Some(Segment::Letters(y))) => x.cmp(y),
        _ => Segment::rank(a).cmp(&Segment::rank(b)),
    }
}

/// Compare two version (or two release) strings with rpm's ordering, as
/// described in the [module documentation](self).
///
/// It is total over any input: bytes that are not ASCII letters, digits,
/// `~` or `^` act as separators. Use [`parse`] or [`compare`] for untrusted
/// input, so that such bytes are refused instead.
pub fn rpm_order(a: &str, b: &str) -> Ordering {
    let mut xs = Segments { rest: a.as_bytes() };
    let mut ys = Segments { rest: b.as_bytes() };
    loop {
        let (x, y) = (xs.next(), ys.next());
        if x.is_none() && y.is_none() {
            return Ordering::Equal;
        }
        match segment_cmp(x.as_ref(), y.as_ref()) {
            Ordering::Equal => {}
            other => return other,
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use std::cmp::Ordering::{Equal, Greater, Less};

    // Test vectors written for pezate from the ordering rules in the module
    // documentation. Each line is a plain fact about the ordering.
    const VERCMP: &[(&str, &str, Ordering)] = &[
        // Plain numbers and dots.
        ("1.0", "1.0", Equal),
        ("1.0", "1.1", Less),
        ("1.9", "1.10", Less),
        ("2", "1.99", Greater),
        ("1.0", "2", Less),
        ("10", "9", Greater),
        ("1.0", "1.0.1", Less),
        ("1.0.0", "1.0", Greater),
        ("1.2.3.4.5", "1.2.3.4", Greater),
        ("0.0.1", "0.1", Less),
        ("20260101", "20261124", Less),
        // Leading zeros and big numbers.
        ("007", "7", Equal),
        ("1.007", "1.7", Equal),
        ("0", "00", Equal),
        ("1.0", "1.00", Equal),
        ("1.0", "1.01", Less),
        ("1.000001", "1.1", Equal),
        ("99999999999999999999", "100000000000000000000", Less),
        (
            "123456789012345678901234567890",
            "123456789012345678901234567889",
            Greater,
        ),
        ("0000000000000000000000000000001", "2", Less),
        // Letters.
        ("1.0a", "1.0", Greater),
        ("1.0a", "1.0b", Less),
        ("alpha", "beta", Less),
        ("A", "a", Less),
        ("Z", "a", Less),
        ("abc", "abcd", Less),
        ("2.4p1", "2.4p3", Less),
        ("2.4p10", "2.4p9", Greater),
        ("1.0rc1", "1.0", Greater),
        ("fc39", "fc40", Less),
        ("el9", "el10", Less),
        ("el9", "el9_1", Less),
        ("el9_2", "el9_3", Less),
        ("el8", "el", Greater),
        // Digits beat letters.
        ("1.a", "1.1", Less),
        ("1a", "1.1", Less),
        ("1.0b", "1.0.1", Less),
        ("1.0rc1", "1.0.1", Less),
        ("a1", "1a", Less),
        ("xyz", "0", Less),
        // Separators only split.
        ("1.0", "1_0", Equal),
        ("1.0", "1+0", Equal),
        ("1..0", "1.0", Equal),
        ("1.0.", "1.0", Equal),
        ("+1", "1", Equal),
        ("1.0", "1.0_", Equal),
        // Tilde and caret rows derived only from the module documentation
        // above and the rpm-version(7) manual page (rpm.org).
        // Tilde: before everything, even the end.
        ("2.3~beta1", "2.3", Less),
        ("2.3~beta1", "2.3~beta2", Less),
        ("2.3~beta1", "2.3~beta1", Equal),
        ("2.3~alpha", "2.3~beta", Less),
        ("2.3~b~c", "2.3~b", Less),
        ("2.3~b", "2.3~b1", Less),
        ("2.3~1", "2.3~a", Greater),
        ("2.3~9", "2.3~10", Less),
        ("2.3~x", "2.3.0", Less),
        ("2.3~x", "2.3a", Less),
        ("2.3~x", "2.2", Greater),
        ("2.3~", "2.3", Less),
        ("2.3~~x", "2.3~x", Less),
        ("~1", "1", Less),
        ("2.3~b", "2.3.~b", Equal),
        // Caret: after the end, before any other segment.
        ("2.3^p1", "2.3", Greater),
        ("2.3^p1", "2.3.1", Less),
        ("2.3^p1", "2.3a", Less),
        ("2.3^p1", "2.3^p2", Less),
        ("2.3^p1", "2.3^p1", Equal),
        ("2.3^", "2.3", Greater),
        ("2.3^^p", "2.3^p", Less),
        ("2.3^p", "2.3^p^q", Less),
        ("2.3^5", "2.3^q", Greater),
        ("2.3^p1", "2.4", Less),
        ("2.3_^p", "2.3.^p", Equal),
        // Tilde and caret together.
        ("2.3~b", "2.3^p", Less),
        ("2.3~b^p", "2.3~b", Greater),
        ("2.3~b^p", "2.3", Less),
        ("2.3~b^p", "2.3~b.1", Less),
        ("2.3^p~b", "2.3^p", Less),
        ("2.3^p~b", "2.3", Greater),
        ("2.3~^", "2.3~", Greater),
        ("2.3~^", "2.3", Less),
        ("2.3^~", "2.3^", Less),
        ("2.3^~", "2.3", Greater),
    ];

    const EVR: &[(&str, &str, Ordering)] = &[
        // Missing epoch is 0.
        ("0:1.0-1", "1.0-1", Equal),
        ("00:1.0", "1.0", Equal),
        ("1:1.0-1", "9.9-9", Greater),
        ("2:1.0", "1:2.0", Greater),
        // Release.
        ("1.0-1", "1.0-2", Less),
        ("1.0-2", "1.0-1.el9", Greater),
        ("1.0-1.el9", "1.0-1.el9_1", Less),
        ("3.0.7-27.el9", "3.0.7-28.el9", Less),
        ("3.0.7-27.el9", "3.0.7-27.el9", Equal),
        ("1.0-1~bootstrap", "1.0-1", Less),
        ("1.0~rc1-1", "1.0-0", Less),
        // Strict: a missing release is lower than any release.
        ("1.0", "1.0-1", Less),
        ("1.0", "1.0-0", Less),
        ("1.1", "1.0-99", Greater),
        ("1:1.0", "1.0-1", Greater),
    ];

    fn cmp(a: &str, b: &str) -> Ordering {
        match compare(a, b) {
            Ok(o) => o,
            Err(e) => panic!("{a} vs {b}: {e}"),
        }
    }

    #[test]
    fn vercmp_table() {
        assert!(VERCMP.len() + EVR.len() >= 60);
        for &(a, b, want) in VERCMP {
            assert_eq!(rpm_order(a, b), want, "{a} vs {b}");
            assert_eq!(rpm_order(b, a), want.reverse(), "{b} vs {a}");
            // Every table entry is also a valid EVR on its own.
            assert_eq!(cmp(a, b), want, "compare {a} vs {b}");
        }
    }

    #[test]
    fn evr_table() {
        for &(a, b, want) in EVR {
            assert_eq!(cmp(a, b), want, "{a} vs {b}");
            assert_eq!(cmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    /// The parsed fields, for tests that check how a string was split.
    fn parts<'a>(e: &Evr<'a>) -> (u32, &'a str, &'a str) {
        (e.epoch, e.version, e.release)
    }

    #[test]
    fn evr_parts() {
        assert_eq!(
            parse("2:1.0^git3-4.fc41").as_ref().map(parts),
            Ok((2, "1.0^git3", "4.fc41"))
        );
        assert_eq!(parse("1.0").as_ref().map(parts), Ok((0, "1.0", "")));
    }

    #[test]
    fn equal_under_compare_with_different_text() {
        // Leading zeros of a digit segment do not count, so these pairs are
        // equal under `compare` although their stored text differs.
        for (a, b) in [("1.0", "1.00"), ("1.7", "1.007"), ("01.0", "1.0")] {
            assert_eq!(cmp(a, b), Equal, "{a} vs {b}");
            assert_ne!(parse(a).as_ref().map(parts), parse(b).as_ref().map(parts));
        }
    }

    /// Small fixed-seed generator (xorshift64*), so the corpus is the same
    /// on every run and needs no extra crate.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Versions made from few symbols, so that ties and near-ties are common.
    fn corpus(seed: u64, n: usize) -> Vec<String> {
        const SYMS: &[&str] = &[
            "0", "1", "2", "9", "00", "01", "10", "a", "b", "Z", "rc", ".", "_", "+", "~", "^",
        ];
        let mut rng = Rng(seed);
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let len = 1 + rng.below(6);
            let mut s: String = (0..len).map(|_| SYMS[rng.below(SYMS.len())]).collect();
            if rng.below(4) == 0 {
                s.push('-');
                s.push_str(SYMS[rng.below(8)]);
                if rng.below(2) == 0 {
                    s.push_str(SYMS[rng.below(SYMS.len())]);
                }
            }
            if rng.below(5) == 0 {
                s.insert_str(0, ["0:", "1:", "01:"][rng.below(3)]);
            }
            if parse(&s).is_ok() {
                out.push(s);
            }
        }
        out
    }

    #[test]
    fn reflexive_and_antisymmetric() {
        let c = corpus(0x5eed_0001, 400);
        for a in &c {
            assert_eq!(cmp(a, a), Equal, "{a}");
            for b in &c {
                assert_eq!(cmp(a, b), cmp(b, a).reverse(), "{a} vs {b}");
            }
        }
    }

    #[test]
    fn transitive() {
        let c = corpus(0x5eed_0002, 110);
        let m: Vec<Vec<Ordering>> = c
            .iter()
            .map(|a| c.iter().map(|b| cmp(a, b)).collect())
            .collect();
        for i in 0..c.len() {
            for j in 0..c.len() {
                for k in 0..c.len() {
                    let (ij, jk, ik) = (m[i][j], m[j][k], m[i][k]);
                    if ij != Greater && jk != Greater {
                        assert_ne!(ik, Greater, "{} {} {}", c[i], c[j], c[k]);
                    }
                    if ij == Equal && jk == Equal {
                        assert_eq!(ik, Equal, "{} {} {}", c[i], c[j], c[k]);
                    }
                }
            }
        }
    }

    #[test]
    fn sort_is_consistent() {
        let mut c = corpus(0x5eed_0003, 300);
        c.sort_by(|a, b| cmp(a, b));
        for (i, a) in c.iter().enumerate() {
            for b in &c[i + 1..] {
                assert_ne!(cmp(a, b), Greater, "{a} sorted before {b}");
            }
        }
    }

    #[test]
    fn length_limits() {
        assert_eq!(parse("").err(), Some(Error::Empty));
        let max = "1".repeat(MAX_VERSION_LEN);
        assert!(parse(&max).is_ok());
        let over = "1".repeat(MAX_VERSION_LEN + 1);
        assert_eq!(
            parse(&over).err(),
            Some(Error::TooLong {
                max: MAX_VERSION_LEN
            })
        );
        assert_eq!(parse(&over).err().map(|e| e.code()), Some("too_long"));
        assert_eq!(parse("").err().map(|e| e.code()), Some("empty"));
    }

    #[test]
    fn refused_characters() {
        for (bad, at) in [
            ("1.0 1", 3),
            ("1.0;rm", 3),
            ("1.0\n", 3),
            ("1.0/2", 3),
            ("1.0\0", 3),
            ("1.0\u{e9}", 3),
            ("1.0\u{202e}", 3),
            ("1.0-1-2", 5),
            ("1:2:3", 3),
            ("1:1.0-a b", 7),
            ("1.0*", 3),
        ] {
            assert_eq!(parse(bad).err(), Some(Error::BadChar { at }), "{bad:?}");
            assert_eq!(parse(bad).err().map(|e| e.code()), Some("bad_char"));
        }
    }

    #[test]
    fn refused_structure() {
        for (bad, why) in [
            (":1.0", reasons::EPOCH_NOT_DIGITS),
            ("x:1.0", reasons::EPOCH_NOT_DIGITS),
            ("1.0-1:2", reasons::EPOCH_NOT_DIGITS),
            ("-1:1.0", reasons::EPOCH_NOT_DIGITS),
            ("4294967296:1.0", reasons::EPOCH_RANGE),
            ("99999999999:1.0", reasons::EPOCH_RANGE),
            ("1:", reasons::VERSION_EMPTY),
            ("-1", reasons::VERSION_EMPTY),
            ("1:-1", reasons::VERSION_EMPTY),
            ("1.0-", reasons::RELEASE_EMPTY),
            ("~", reasons::VERSION_NO_ALNUM),
            ("..^", reasons::VERSION_NO_ALNUM),
            ("1.0-~", reasons::RELEASE_NO_ALNUM),
            ("1.0-~1", reasons::RELEASE_TILDE_FIRST),
            ("1.0-~rc1", reasons::RELEASE_TILDE_FIRST),
            ("1:1.0-~~1", reasons::RELEASE_TILDE_FIRST),
            ("1.0-~.1", reasons::RELEASE_TILDE_FIRST),
            ("1.0-.~1", reasons::RELEASE_TILDE_FIRST),
            ("1.0-_~1", reasons::RELEASE_TILDE_FIRST),
            ("1.0-+.~1", reasons::RELEASE_TILDE_FIRST),
        ] {
            assert_eq!(parse(bad).err(), Some(Error::Malformed(why)), "{bad:?}");
            assert_eq!(parse(bad).err().map(|e| e.code()), Some("malformed"));
        }
        assert_eq!(parse("4294967295:1.0").map(|e| e.epoch), Ok(u32::MAX));
        assert!(compare("1.0", "x:1.0").is_err());
        assert!(compare("1.0 ", "1.0").is_err());
    }

    #[test]
    fn release_tilde_not_first_is_accepted() {
        for ok in [
            "1.0-1~rc1",
            "1.0-1.~1",
            "1.0-0~1",
            "1.0-1^~1",
            "1.0-.1~1",
            "1.0-^~1",
            "1.0~rc1-1",
            "~1",
            "1.0-1",
        ] {
            assert!(parse(ok).is_ok(), "{ok:?}");
        }
        assert_eq!(parse("1.0-1~rc1").map(|e| e.release), Ok("1~rc1"));
        assert_eq!(cmp("1.0", "1.0-1~rc1"), Less);
        // `1.0` vs `1.0-~1` must be a refusal, never an ordering.
        assert!(compare("1.0", "1.0-~1").is_err());
        assert!(compare("1.0-~1", "1.0").is_err());
    }

    #[test]
    fn names() {
        assert!(check_name("openssl-libs").is_ok());
        assert!(check_name("python3.12").is_ok());
        assert!(check_name("-x").is_err());
        assert!(check_name("a/b").is_err());
        assert!(check_name("").is_err());
        assert!(check_name(&"a".repeat(MAX_NAME_LEN + 1)).is_err());
    }
}
