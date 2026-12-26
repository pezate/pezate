// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Debian package names and versions (Debian Policy 5.6.1 and 5.6.12).

use std::cmp::Ordering;
use std::fmt;

use crate::{check_len, Error, MAX_NAME_LEN, MAX_VERSION_LEN};

/// Check a Debian package name: lowercase letters, digits, `+`, `-`, `.`;
/// at least two characters; must start with a letter or digit.
pub fn check_name(name: &str) -> Result<(), Error> {
    check_len(name, MAX_NAME_LEN)?;
    let bytes = name.as_bytes();
    if bytes.len() < 2 {
        return Err(Error::Malformed("name must be at least two characters"));
    }
    for (i, &c) in bytes.iter().enumerate() {
        let ok = c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || (i > 0 && matches!(c, b'+' | b'-' | b'.'));
        if !ok {
            return Err(Error::BadChar { at: i });
        }
    }
    Ok(())
}

/// A parsed Debian version: `[epoch:]upstream[-revision]`.
///
/// Versions are compared only with [`compare`]. The type has no `==`,
/// ordering or hash on purpose: comparing the stored fields would call
/// `1.0` and `01.0` different, while [`compare`] calls them equal.
///
/// ```compile_fail
/// let a = pezate_pkgver::deb::parse("1.0").unwrap();
/// let b = pezate_pkgver::deb::parse("01.0").unwrap();
/// let _ = a == b;
/// ```
#[derive(Debug, Clone)]
pub struct Version<'a> {
    /// The epoch; 0 when absent.
    pub epoch: u32,
    /// The upstream version.
    pub upstream: &'a str,
    /// The Debian revision; empty when absent.
    pub revision: &'a str,
}

impl fmt::Display for Version<'_> {
    /// Write the version back as `[epoch:]upstream[-revision]`. The epoch is
    /// written when it is not 0, and also when the upstream contains a colon:
    /// without it the first colon of the upstream would be read as the end of
    /// an epoch (Debian Policy 5.6.12).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch != 0 || self.upstream.contains(':') {
            write!(f, "{}:", self.epoch)?;
        }
        f.write_str(self.upstream)?;
        if !self.revision.is_empty() {
            write!(f, "-{}", self.revision)?;
        }
        Ok(())
    }
}

/// Parse and check a Debian version.
///
/// Following Debian Policy 5.6.12, the epoch ends at the first colon, so a
/// colon can appear in the upstream version only after an epoch: `1:2:3` is
/// epoch 1 with upstream `2:3`, while `a:b` is refused because `a` is not an
/// epoch. Colons are never allowed in the revision.
pub fn parse(s: &str) -> Result<Version<'_>, Error> {
    check_len(s, MAX_VERSION_LEN)?;
    let (epoch, rest, rest_at) = match s.find(':') {
        Some(i) => {
            let e = &s[..i];
            if e.is_empty() || !e.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Error::Malformed("epoch must be digits"));
            }
            let epoch = e
                .parse::<u32>()
                .map_err(|_| Error::Malformed("epoch out of range"))?;
            (epoch, &s[i + 1..], i + 1)
        }
        None => (0, s, 0),
    };
    let (upstream, revision, rev_at) = match rest.rfind('-') {
        Some(i) => (&rest[..i], &rest[i + 1..], rest_at + i + 1),
        None => (rest, "", 0),
    };
    if upstream.is_empty() {
        return Err(Error::Malformed("upstream version is empty"));
    }
    if !upstream.as_bytes()[0].is_ascii_digit() {
        return Err(Error::Malformed("upstream version must start with a digit"));
    }
    if rev_at != 0 && revision.is_empty() {
        return Err(Error::Malformed("revision is empty"));
    }
    let has_rev = rev_at != 0;
    let has_epoch = rest_at != 0;
    for (i, &c) in upstream.as_bytes().iter().enumerate() {
        let ok = c.is_ascii_alphanumeric()
            || matches!(c, b'.' | b'+' | b'~')
            || (c == b'-' && has_rev)
            || (c == b':' && has_epoch);
        if !ok {
            return Err(Error::BadChar { at: rest_at + i });
        }
    }
    for (i, &c) in revision.as_bytes().iter().enumerate() {
        if !(c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~')) {
            return Err(Error::BadChar { at: rev_at + i });
        }
    }
    Ok(Version {
        epoch,
        upstream,
        revision,
    })
}

/// Compare two Debian versions the way `dpkg --compare-versions` does.
pub fn compare(a: &str, b: &str) -> Result<Ordering, Error> {
    let va = parse(a)?;
    let vb = parse(b)?;
    Ok(va
        .epoch
        .cmp(&vb.epoch)
        .then_with(|| compare_part(va.upstream, vb.upstream))
        .then_with(|| compare_part(va.revision, vb.revision)))
}

// The comparison below is written from the description of the Version
// field in Debian Policy section 5.6.12: a version part is read as
// alternating runs of non-digits and digits. Non-digit runs use a modified
// lexical order (`~` first, then the end of the run, then letters, then
// every other character); digit runs compare as numbers, an empty run
// counting as zero.

/// Sort weight of one byte of a non-digit run; `None` is the end of the run.
fn weight(c: Option<u8>) -> i32 {
    match c {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 0x100,
    }
}

/// Split `s` into its longest prefix whose bytes satisfy `pred`, and the rest.
fn split_run(s: &[u8], pred: fn(&u8) -> bool) -> (&[u8], &[u8]) {
    let n = s.iter().take_while(|c| pred(c)).count();
    s.split_at(n)
}

/// Compare two non-digit runs with the modified lexical order.
fn compare_text(a: &[u8], b: &[u8]) -> Ordering {
    let len = a.len().max(b.len());
    (0..len)
        .map(|i| weight(a.get(i).copied()).cmp(&weight(b.get(i).copied())))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Compare two digit runs as unbounded non-negative integers.
fn compare_number(a: &[u8], b: &[u8]) -> Ordering {
    let (a, b) = (strip_zeros(a), strip_zeros(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Drop leading zeros from a digit run.
fn strip_zeros(s: &[u8]) -> &[u8] {
    let zeros = s.iter().take_while(|&&c| c == b'0').count();
    s.split_at(zeros).1
}

/// Compare an upstream version or a Debian revision.
fn compare_part(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    while !a.is_empty() || !b.is_empty() {
        let (ta, ra) = split_run(a, |c| !c.is_ascii_digit());
        let (tb, rb) = split_run(b, |c| !c.is_ascii_digit());
        let o = compare_text(ta, tb);
        if o.is_ne() {
            return o;
        }
        let (na, ra) = split_run(ra, u8::is_ascii_digit);
        let (nb, rb) = split_run(rb, u8::is_ascii_digit);
        let o = compare_number(na, nb);
        if o.is_ne() {
            return o;
        }
        a = ra;
        b = rb;
    }
    Ordering::Equal
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use std::cmp::Ordering::{Equal, Greater, Less};

    fn cmp(a: &str, b: &str) -> Ordering {
        match compare(a, b) {
            Ok(o) => o,
            Err(e) => panic!("{a} vs {b}: {e}"),
        }
    }

    /// Orderings that follow from the rules in Debian Policy 5.6.12.
    /// Written for this crate; each pair is checked in both directions.
    const VECTORS: &[(&str, Ordering, &str)] = &[
        // Equal versions with different spellings.
        ("1.0", Equal, "1.0"),
        ("1.0", Equal, "1.0-0"),
        ("1.0", Equal, "0:1.0"),
        ("1.0-1", Equal, "1.0-1"),
        ("01.0", Equal, "1.0"),
        ("1.00", Equal, "1.0"),
        ("1.0-01", Equal, "1.0-1"),
        ("00:1", Equal, "1"),
        ("1.0-0", Equal, "1.0-00"),
        ("2:1.0-1", Equal, "02:1.0-1"),
        ("1.0000000000000000000000000001", Equal, "1.1"),
        ("1.0-a", Equal, "1.0-a"),
        ("1.0~", Equal, "1.0~0"),
        // Epoch first, numerically.
        ("1:0.1", Greater, "2.0"),
        ("0:9.9", Less, "1:0.0"),
        ("1:1.0", Less, "2:0.1"),
        ("9:1", Less, "10:1"),
        ("1:1.0", Greater, "1.0"),
        ("4294967294:9", Less, "4294967295:1"),
        // Digit runs compare as numbers.
        ("1.0", Less, "1.1"),
        ("1.9", Less, "1.10"),
        ("1.2", Less, "1.10"),
        ("2.0", Less, "10.0"),
        ("3.0", Greater, "2.99"),
        ("1.2.3-1", Less, "1.2.10-1"),
        ("1.0a10", Greater, "1.0a9"),
        ("1.0a1", Less, "1.0b0"),
        // A longer version with the same prefix sorts later...
        ("1", Less, "1.0"),
        ("1.0", Less, "1.0.1"),
        ("1.0", Less, "1.0."),
        ("1.0", Less, "1.0a"),
        ("1.0", Less, "1.0+"),
        ("1.0+dfsg", Greater, "1.0"),
        ("1.0+", Less, "1.0+a"),
        ("1-1", Less, "1.0-1"),
        // ...unless the extra text starts with a tilde.
        ("1.0~", Less, "1.0"),
        ("1.0~1", Less, "1.0"),
        ("1.0~rc1", Less, "1.0"),
        ("1.0~~", Less, "1.0~"),
        ("1.0~~a", Less, "1.0~"),
        ("1.0~~", Less, "1.0~~a"),
        ("1.0~~", Less, "1.0~a"),
        ("1.0+~", Less, "1.0+"),
        ("1.0~rc1", Less, "1.0.0"),
        ("1.0~", Less, "1.0z"),
        // Letters before non-letters; ASCII order within each group.
        ("1.0a", Less, "1.0+"),
        ("1.0a", Less, "1.0."),
        ("1.0z", Less, "1.0."),
        ("1.0+", Less, "1.0."),
        ("1.0.+", Less, "1.0.."),
        ("1.0+1", Less, "1.0.1"),
        ("1.0+dfsg-1", Less, "1.0.1-1"),
        ("1.0a", Less, "1.0b"),
        ("1.0A", Less, "1.0a"),
        ("1.0Z", Less, "1.0a"),
        ("1a", Less, "1b"),
        ("1", Less, "1a"),
        ("1.0~a", Less, "1.0~b"),
        ("1.0~alpha", Less, "1.0~beta"),
        ("1.0~beta", Less, "1.0~rc"),
        ("1.0~rc1", Less, "1.0~rc2"),
        // The revision decides only when epoch and upstream are equal.
        ("1.0", Less, "1.0-1"),
        ("1.0-1", Less, "1.0-2"),
        ("1.0-9", Less, "1.0-10"),
        ("1.0-1", Less, "1.1"),
        ("1.0-99", Less, "1.1-1"),
        ("1.0-1~bpo1", Less, "1.0-1"),
        ("1.0-1", Less, "1.0-1+b1"),
        ("1.0-1+deb12u1", Less, "1.0-1+deb12u2"),
        ("1.0-1+deb11u1", Less, "1.0-1+deb12u1"),
        ("1.0-1", Less, "1.0-1ubuntu1"),
        ("1.0-1ubuntu1", Less, "1.0-1ubuntu2"),
        ("1.0-1ubuntu1", Less, "1.0-1+b1"),
        ("1.0-1a", Less, "1.0-1b"),
        ("1.0-1.1", Less, "1.0-1.2"),
        ("1.0-1", Less, "1.0-1.1"),
        ("1.0-0", Less, "1.0-0.1"),
        ("1.0-~", Less, "1.0"),
        // The revision starts after the last hyphen.
        ("1.0-1-1", Greater, "1.0-2"),
        ("1.0-1-1", Less, "1.0-1-2"),
        ("1.0-1-9", Less, "1.0-2-1"),
        // A missing epoch is epoch 0.
        ("1.0-1", Equal, "0:1.0-1"),
        ("1.0~rc1", Equal, "000:1.0~rc1"),
        ("0:1.0", Less, "1:0"),
        // Colons in the upstream (allowed only after an epoch). The epoch
        // ends at the first colon, so `1:2` is epoch 1, not upstream `1:2`.
        ("1:2:3", Equal, "01:2:3"),
        ("1:2:3", Equal, "1:2:03"),
        ("0:1:2", Less, "1:2"),
        ("0:1:2", Greater, "1.2"),
        ("0:1:2", Less, "1:0"),
        ("1:2:3", Greater, "1:2.3"),
        ("1:2:3", Greater, "1:2+3"),
        ("1:2:3", Less, "1:2:4"),
        ("1:2:3", Greater, "1:2"),
        ("1:2:3", Greater, "1:2:"),
        ("1:2:3", Less, "1:2:3-1"),
        ("1:2:3-1", Greater, "1:2:3-0"),
        ("1:2:3", Less, "2:0"),
        ("1:2:a", Greater, "1:2:3"),
        ("1:2:~", Less, "1:2:"),
        ("1:2~", Less, "1:2:"),
    ];

    #[test]
    fn known_orderings() {
        assert!(VECTORS.len() >= 60);
        for &(a, want, b) in VECTORS {
            assert_eq!(cmp(a, b), want, "{a} vs {b}");
            assert_eq!(cmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn long_numbers_do_not_overflow() {
        let nines = format!("1.{}", "9".repeat(60));
        let power = format!("1.1{}", "0".repeat(60));
        assert_eq!(cmp(&nines, &power), Less);
        assert_eq!(cmp(&power, &nines), Greater);
        let padded = format!("1.{}5", "0".repeat(100));
        assert_eq!(cmp(&padded, "1.5"), Equal);
        assert_eq!(cmp("18446744073709551616", "18446744073709551615"), Greater);
        assert_eq!(
            cmp("1-340282366920938463463374607431768211457", "1-1"),
            Greater
        );
        let big = "9".repeat(MAX_VERSION_LEN);
        assert_eq!(cmp(&big, &big), Equal);
    }

    /// A small fixed-seed generator (xorshift64) so the corpus is the same
    /// on every run.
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

        fn pick(&mut self, set: &[u8]) -> char {
            char::from(set[self.below(set.len())])
        }
    }

    fn corpus() -> Vec<String> {
        const DIGITS: &[u8] = b"0123456789";
        const BODY: &[u8] = b"00112.9.~~+aAz:";
        let mut rng = Rng(0x7065_7a61_7465_0001);
        // Hand-picked equal spellings so that Equal shows up in the triples.
        let mut out: Vec<String> = ["1.0", "1.0-0", "0:1.0", "01.0", "1.00", "1:0", "1~"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        while out.len() < 100 {
            let mut s = String::new();
            if rng.below(4) == 0 {
                s.push_str(&rng.below(3).to_string());
                s.push(':');
            }
            s.push(rng.pick(DIGITS));
            for _ in 0..rng.below(6) {
                s.push(rng.pick(BODY));
            }
            if rng.below(2) == 0 {
                if rng.below(5) == 0 {
                    s.push('-');
                    s.push(rng.pick(DIGITS));
                }
                s.push('-');
                for _ in 0..=rng.below(4) {
                    s.push(rng.pick(BODY));
                }
            }
            if parse(&s).is_ok() {
                out.push(s);
            }
        }
        out
    }

    #[test]
    fn total_order_properties() {
        let items = corpus();
        let n = items.len();
        let m: Vec<Vec<Ordering>> = items
            .iter()
            .map(|a| items.iter().map(|b| cmp(a, b)).collect())
            .collect();
        let mut equal_pairs = 0;
        for i in 0..n {
            assert_eq!(m[i][i], Equal, "reflexive: {}", items[i]);
            for j in 0..n {
                assert_eq!(
                    m[i][j],
                    m[j][i].reverse(),
                    "antisymmetric: {} vs {}",
                    items[i],
                    items[j]
                );
                if i != j && m[i][j] == Equal {
                    equal_pairs += 1;
                }
            }
        }
        assert!(equal_pairs > 0, "corpus should contain equal pairs");
        for i in 0..n {
            for j in 0..n {
                for k in 0..n {
                    let (ij, jk, ik) = (m[i][j], m[j][k], m[i][k]);
                    if ij != Greater && jk != Greater {
                        let want = if ij == Equal && jk == Equal {
                            Equal
                        } else {
                            Less
                        };
                        assert_eq!(
                            ik, want,
                            "transitive: {} {} {}",
                            items[i], items[j], items[k]
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn names() {
        assert!(check_name("openssl").is_ok());
        assert!(check_name("libc6").is_ok());
        assert!(check_name("g++-13").is_ok());
        assert!(check_name("a").is_err());
        assert!(check_name("-foo").is_err());
        assert!(check_name("Foo").is_err());
        assert!(check_name("foo bar").is_err());
        assert!(check_name("foo\u{202e}").is_err());
        assert!(check_name("").is_err());
        assert!(check_name(&"a".repeat(MAX_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn refused_versions() {
        for bad in [
            "",
            "a1.0",
            ":1.0",
            "x:1.0",
            "1.0-",
            "1.0 1",
            "1.0;rm",
            "1.0\n",
            "1.0-1_2",
            "99999999999:1.0",
            "a:b",
            "1a:2",
            "-1:2",
            "1::2",
            "1:a:2",
            "1:2-3:4",
            "1:2:3-",
            "1:2:3-4:5",
        ] {
            assert!(parse(bad).is_err(), "should refuse {bad:?}");
        }
    }

    fn ok(s: &str) -> Version<'_> {
        match parse(s) {
            Ok(v) => v,
            Err(e) => panic!("{s}: {e}"),
        }
    }

    fn v<'a>(epoch: u32, upstream: &'a str, revision: &'a str) -> Version<'a> {
        Version {
            epoch,
            upstream,
            revision,
        }
    }

    /// The parsed fields, for tests that check how a string was split.
    fn parts<'a>(p: &Version<'a>) -> (u32, &'a str, &'a str) {
        (p.epoch, p.upstream, p.revision)
    }

    #[test]
    fn equal_under_compare_with_different_text() {
        // Leading zeros of a digit run and an explicit `0:` epoch do not
        // count, so these pairs are equal under `compare` although their
        // stored text differs.
        for (a, b) in [("01.0", "1.0"), ("1.007", "1.7"), ("0:1.0-1", "1.0-1")] {
            assert_eq!(cmp(a, b), Equal, "{a} vs {b}");
            assert_eq!(cmp(b, a), Equal, "{b} vs {a}");
        }
        assert_ne!(parts(&ok("01.0")), parts(&ok("1.0")));
    }

    #[test]
    fn epoch_ends_at_first_colon() {
        assert_eq!(parts(&ok("1:2:3")), (1, "2:3", ""));
        assert_eq!(parts(&ok("1:2:3-4")), (1, "2:3", "4"));
        assert_eq!(parts(&ok("0:1:2")), (0, "1:2", ""));
        assert_eq!(parts(&ok("1:2")), (1, "2", ""));
        assert_eq!(parts(&ok("1:2:")), (1, "2:", ""));
        assert_eq!(parts(&ok("2:1.0-1:2-3")), (2, "1.0-1:2", "3"));
        // A missing epoch and an explicit `0:` parse to the same value.
        assert_eq!(parts(&ok("1.0-1")), parts(&ok("0:1.0-1")));
        assert_eq!(ok("1.0").epoch, 0);
    }

    #[test]
    fn no_colon_in_upstream_without_epoch() {
        // Whatever comes before the first colon is the epoch, so a parsed
        // version with a colon in its upstream always had an epoch.
        for s in corpus() {
            let p = ok(&s);
            if p.upstream.contains(':') {
                let (epoch, rest) = s.split_once(':').unwrap_or(("", ""));
                assert!(!epoch.is_empty(), "{s}");
                assert!(epoch.bytes().all(|c| c.is_ascii_digit()), "{s}");
                assert!(rest.starts_with(p.upstream), "{s}");
            }
            assert!(!p.revision.contains(':'), "{s}");
        }
    }

    #[test]
    fn display_round_trips() {
        let mut items: Vec<String> = corpus();
        for &(a, _, b) in VECTORS {
            items.push(a.to_string());
            items.push(b.to_string());
        }
        for s in &items {
            let p = ok(s);
            let shown = p.to_string();
            assert_eq!(parts(&ok(&shown)), parts(&p), "{s} -> {shown}");
            assert_eq!(cmp(s, &shown), Equal, "{s} -> {shown}");
            // Showing twice gives the same text.
            assert_eq!(ok(&shown).to_string(), shown, "{s}");
        }
        assert_eq!(ok("1:2:3-4").to_string(), "1:2:3-4");
        assert_eq!(ok("0:1.0").to_string(), "1.0");
        assert_eq!(ok("00:1.0-0").to_string(), "1.0-0");
        assert_eq!(ok("0:1:2").to_string(), "0:1:2");
        assert_eq!(ok("007:1.0").to_string(), "7:1.0");
        // A value built by hand with a colon in the upstream and epoch 0
        // keeps its explicit epoch, so it reads back as the same version.
        let built = v(0, "1:2", "3");
        assert_eq!(built.to_string(), "0:1:2-3");
        assert_eq!(parts(&ok(&built.to_string())), parts(&built));
    }
}
