// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Which protection levels the first-time setup may offer on a server,
//! from two facts about it: whether `/` is btrfs and whether snapper is
//! installed.
//!
//! One rule for both ends of the setup: its dialogue builds the list of
//! levels the person chooses from with it, from the facts the setup's
//! inspector gathered, and `pezate-config-apply --from-setup` (root)
//! applies it again to the facts it reads itself, and refuses a level the
//! rule does not give. Nobody's answer, and nothing an AI model wrote,
//! goes into the rule: only the two facts.
//!
//! | Facts | Levels offered |
//! |---|---|
//! | `/` is btrfs and snapper is installed | Protect-0, Protect-1, Protect-2, Protect-3 |
//! | `/` is btrfs, snapper is not installed | Protect-0, Protect-2, Protect-3 |
//! | `/` is not btrfs | Protect-0, Protect-2, Protect-3 |
//!
//! Protect-1 is a person's own machine, where pezate takes a snapshot
//! before each change it applies, so it needs both facts. Protect-0, a
//! test machine, is offered everywhere (without a snapshot it uses the
//! diff backup, which the setup asks about on its own). Protect-2 and
//! Protect-3 are always offered: pezate applies nothing there in this
//! version, so no fact is needed.
//!
//! The order of the levels is fixed (lowest first) and there is no
//! default: the caller asks. This module does no I/O; the caller reads
//! the facts. Written from pezate's own code (the executor's use of
//! `/usr/bin/snapper` and the protection levels of
//! `pezate_plan_model::protection_level`); no other tool's behaviour is
//! reimplemented here.

use crate::ProtectionLevel;

/// The facts the rule reads, as the caller found them. A fact the caller
/// could not tell is `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LevelFacts {
    /// `/` is a btrfs file system.
    pub root_is_btrfs: bool,
    /// snapper is installed (`/usr/bin/snapper` is a program root may
    /// run; how that is checked is the caller's).
    pub snapper_installed: bool,
}

/// Why Protect-1 is not offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withheld {
    /// `/` is not btrfs: no snapshot can be taken.
    NotBtrfs,
    /// `/` is btrfs but snapper is not installed.
    NoSnapper,
}

impl Withheld {
    /// A fixed word for records and refusals: `not_btrfs` or `no_snapper`.
    pub fn code(self) -> &'static str {
        match self {
            Withheld::NotBtrfs => "not_btrfs",
            Withheld::NoSnapper => "no_snapper",
        }
    }
}

/// The levels offered on one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelOffer {
    levels: &'static [ProtectionLevel],
    withheld: Option<Withheld>,
}

const WITH_PL1: &[ProtectionLevel] = &[
    ProtectionLevel::Pl0,
    ProtectionLevel::Pl1,
    ProtectionLevel::Pl2,
    ProtectionLevel::Pl3,
];

const WITHOUT_PL1: &[ProtectionLevel] = &[
    ProtectionLevel::Pl0,
    ProtectionLevel::Pl2,
    ProtectionLevel::Pl3,
];

impl LevelOffer {
    /// The levels offered, lowest first.
    pub fn levels(&self) -> &'static [ProtectionLevel] {
        self.levels
    }

    /// Whether `level` is offered.
    pub fn allows(&self, level: ProtectionLevel) -> bool {
        self.levels.contains(&level)
    }

    /// Why Protect-1 is not offered; `None` when it is.
    pub fn withheld(&self) -> Option<Withheld> {
        self.withheld
    }
}

/// The levels the setup may offer on a server with these facts (see the
/// table of this module).
pub fn level_offer(facts: LevelFacts) -> LevelOffer {
    let withheld = if !facts.root_is_btrfs {
        Some(Withheld::NotBtrfs)
    } else if !facts.snapper_installed {
        Some(Withheld::NoSnapper)
    } else {
        None
    };
    LevelOffer {
        levels: if withheld.is_some() {
            WITHOUT_PL1
        } else {
            WITH_PL1
        },
        withheld,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProtectionLevel::{Pl0, Pl1, Pl2, Pl3};

    fn facts(btrfs: bool, snapper: bool) -> LevelFacts {
        LevelFacts {
            root_is_btrfs: btrfs,
            snapper_installed: snapper,
        }
    }

    #[test]
    fn the_table() {
        let o = level_offer(facts(true, true));
        assert_eq!(o.levels(), &[Pl0, Pl1, Pl2, Pl3]);
        assert_eq!(o.withheld(), None);
        let o = level_offer(facts(true, false));
        assert_eq!(o.levels(), &[Pl0, Pl2, Pl3]);
        assert_eq!(o.withheld(), Some(Withheld::NoSnapper));
        // snapper without btrfs, or neither: not btrfs decides.
        for snapper in [true, false] {
            let o = level_offer(facts(false, snapper));
            assert_eq!(o.levels(), &[Pl0, Pl2, Pl3]);
            assert_eq!(o.withheld(), Some(Withheld::NotBtrfs));
        }
    }

    #[test]
    fn allows_follows_the_list_and_every_list_keeps_the_levels_without_a_fact() {
        for btrfs in [true, false] {
            for snapper in [true, false] {
                let o = level_offer(facts(btrfs, snapper));
                for l in pezate_plan_model::protection_level::ALL {
                    assert_eq!(o.allows(*l), o.levels().contains(l));
                }
                for l in [Pl0, Pl2, Pl3] {
                    assert!(o.allows(l), "{btrfs} {snapper} {l:?}");
                }
                assert_eq!(o.allows(Pl1), btrfs && snapper);
                // Lowest first, each once.
                assert!(o.levels().windows(2).all(|w| w[0] < w[1]));
            }
        }
        // Nothing told: the safe side (no Protect-1).
        assert!(!level_offer(LevelFacts::default()).allows(Pl1));
        assert_eq!(Withheld::NotBtrfs.code(), "not_btrfs");
        assert_eq!(Withheld::NoSnapper.code(), "no_snapper");
    }
}
