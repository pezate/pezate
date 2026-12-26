// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The protection level a host declares (`[host] protection_level` in
//! `/etc/pezate/pezate.toml`).
//!
//! The levels are a closed set, `PL0` to `PL3`: the higher the level, the
//! more important the machine. `PL0` and `PL1` are test or low-importance
//! machines. This preview applies procedures only on hosts declared `PL0`
//! or `PL1` ([`Declaration::applies`]). A host that declares nothing, or
//! whose line cannot be read as one of the four names, is treated as
//! `PL2` ([`UNDECLARED`]) and pezate does not apply changes there
//! ([`PROTECTION_LEVEL_NOT_PREVIEW`]).
//!
//! This is a usage fence, not a security boundary: root can rewrite the
//! declaration. It keeps the preview off machines whose owner has not
//! said they are test or low-importance machines.
//!
//! Shared by the configuration reader, the executor and the command line,
//! so that the three agree on the names. This module does no I/O.

/// One protection level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtectionLevel {
    /// `PL0`.
    Pl0,
    /// `PL1`.
    Pl1,
    /// `PL2`.
    Pl2,
    /// `PL3`.
    Pl3,
}

/// Every level, lowest first.
pub const ALL: &[ProtectionLevel] = &[
    ProtectionLevel::Pl0,
    ProtectionLevel::Pl1,
    ProtectionLevel::Pl2,
    ProtectionLevel::Pl3,
];

/// The level a host is treated as when it declares none, or when the
/// declaration is not one of the four names: `PL2`, so a missing or
/// mistyped line never lets procedures apply.
pub const UNDECLARED: ProtectionLevel = ProtectionLevel::Pl2;

/// The code of a refusal to apply because the host is not declared `PL0`
/// or `PL1`; also the `status` warning while that is so.
pub const PROTECTION_LEVEL_NOT_PREVIEW: &str = "protection_level_not_preview";

/// The code of a declaration that is not one of the four names (another
/// string, another case, spaces, a bare number, another type).
pub const BAD_PROTECTION_LEVEL: &str = "bad_protection_level";

/// The code given for [`Declaration::NotDeclared`].
pub const NOT_DECLARED: &str = "not_declared";

/// The code given for [`Declaration::Invalid`].
pub const INVALID: &str = "invalid";

impl ProtectionLevel {
    /// The level written exactly as `PL0` to `PL3` (upper case, nothing
    /// else); `None` for anything else.
    pub fn parse(s: &str) -> Option<ProtectionLevel> {
        ALL.iter().copied().find(|l| l.as_str() == s)
    }

    /// The level's name, `PL0` to `PL3`.
    pub fn as_str(self) -> &'static str {
        match self {
            ProtectionLevel::Pl0 => "PL0",
            ProtectionLevel::Pl1 => "PL1",
            ProtectionLevel::Pl2 => "PL2",
            ProtectionLevel::Pl3 => "PL3",
        }
    }

    /// The level's public name for people, `Protect-0` to `Protect-3`.
    /// The configuration and the codes keep [`ProtectionLevel::as_str`].
    pub fn public_name(self) -> &'static str {
        match self {
            ProtectionLevel::Pl0 => "Protect-0",
            ProtectionLevel::Pl1 => "Protect-1",
            ProtectionLevel::Pl2 => "Protect-2",
            ProtectionLevel::Pl3 => "Protect-3",
        }
    }

    /// Whether this preview applies procedures on a host of this level:
    /// only `PL0` and `PL1`.
    pub fn in_preview(self) -> bool {
        matches!(self, ProtectionLevel::Pl0 | ProtectionLevel::Pl1)
    }
}

/// What the configuration says about the level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Declaration {
    /// No `protection_level` line (or no file).
    #[default]
    NotDeclared,
    /// One of the four names.
    Declared(ProtectionLevel),
    /// A value that is not one of the four names. The value itself is
    /// never kept.
    Invalid,
}

/// Every code of [`Declaration::code`]: the four names, then
/// [`NOT_DECLARED`] and [`INVALID`].
pub const CODES: &[&str] = &["PL0", "PL1", "PL2", "PL3", NOT_DECLARED, INVALID];

impl Declaration {
    /// The level that decides: the declared one, else [`UNDECLARED`].
    pub fn effective(self) -> ProtectionLevel {
        match self {
            Declaration::Declared(l) => l,
            Declaration::NotDeclared | Declaration::Invalid => UNDECLARED,
        }
    }

    /// Whether pezate applies procedures on this host: only when it is
    /// declared `PL0` or `PL1`.
    pub fn applies(self) -> bool {
        matches!(self, Declaration::Declared(l) if l.in_preview())
    }

    /// Whether a valid level was declared.
    pub fn declared(self) -> bool {
        matches!(self, Declaration::Declared(_))
    }

    /// A fixed code for answers and logs, one of [`CODES`]: the level's
    /// name, [`NOT_DECLARED`] or [`INVALID`].
    pub fn code(self) -> &'static str {
        match self {
            Declaration::Declared(l) => l.as_str(),
            Declaration::NotDeclared => NOT_DECLARED,
            Declaration::Invalid => INVALID,
        }
    }

    /// The declaration of a code of [`CODES`]; `None` for anything else.
    pub fn from_code(code: &str) -> Option<Declaration> {
        match code {
            NOT_DECLARED => Some(Declaration::NotDeclared),
            INVALID => Some(Declaration::Invalid),
            c => ProtectionLevel::parse(c).map(Declaration::Declared),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_nothing_else_parses() {
        for l in ALL {
            assert_eq!(ProtectionLevel::parse(l.as_str()), Some(*l));
        }
        for bad in [
            "", "pl1", "Pl1", "PL4", "PL5", "PL-1", "PL01", " PL1", "PL1 ", "1", "P L1",
        ] {
            assert_eq!(ProtectionLevel::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_declared_pl0_and_pl1_apply() {
        use Declaration::*;
        let applies: Vec<_> = ALL.iter().filter(|l| Declared(**l).applies()).collect();
        assert_eq!(applies, [&ProtectionLevel::Pl0, &ProtectionLevel::Pl1]);
        for d in [NotDeclared, Invalid] {
            assert!(!d.applies());
            assert!(!d.declared());
            assert_eq!(d.effective(), ProtectionLevel::Pl2);
        }
        assert_eq!(Declaration::default(), NotDeclared);
    }

    #[test]
    fn codes_round_trip() {
        let mut all: Vec<Declaration> = ALL.iter().map(|l| Declaration::Declared(*l)).collect();
        all.extend([Declaration::NotDeclared, Declaration::Invalid]);
        let codes: Vec<&str> = all.iter().map(|d| d.code()).collect();
        assert_eq!(codes, CODES);
        for d in all {
            assert_eq!(Declaration::from_code(d.code()), Some(d));
        }
        assert_eq!(Declaration::from_code("PL4"), None);
        assert_eq!(Declaration::from_code("pl0"), None);
    }
}
