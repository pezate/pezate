// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `lv_attr` bits, as lvs(8) documents them.
//!
//! Only the bits the backend decides on are given names: the volume
//! type (1), the permissions (2), the state (5), device open (6) and
//! the target type (7). A letter the manual does not list for one of
//! these is kept as `Other` and never read as a good state.

/// Number of characters in an `lv_attr` value.
pub const ATTR_LEN: usize = 10;

/// Why an `lv_attr` value was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrError {
    /// Not [`ATTR_LEN`] characters.
    Length,
    /// A character that is not a letter or a hyphen.
    Character,
}

/// Bit 1, the volume type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeType {
    /// `-`: none of the types below.
    Plain,
    /// `C`: cache.
    Cache,
    /// `m`: mirrored.
    Mirrored,
    /// `M`: mirrored without initial sync.
    MirroredNoSync,
    /// `o`: origin.
    Origin,
    /// `O`: origin with merging snapshot.
    MergingOrigin,
    /// `r`: raid.
    Raid,
    /// `R`: raid without initial sync.
    RaidNoSync,
    /// `s`: snapshot.
    Snapshot,
    /// `S`: merging snapshot.
    MergingSnapshot,
    /// `p`: pvmove.
    Pvmove,
    /// `v`: virtual.
    Virtual,
    /// `i`: mirror or raid image.
    Image,
    /// `I`: mirror or raid image out-of-sync.
    ImageOutOfSync,
    /// `l`: mirror log device.
    MirrorLog,
    /// `c`: under conversion.
    Converting,
    /// `V`: thin volume.
    ThinVolume,
    /// `t`: thin pool.
    ThinPool,
    /// `T`: thin pool data.
    ThinPoolData,
    /// `d`: vdo pool.
    VdoPool,
    /// `D`: vdo pool data.
    VdoPoolData,
    /// `e`: raid or pool metadata or pool metadata spare.
    Metadata,
    /// A letter lvs(8) does not list here.
    Other(char),
}

/// Bit 2, the permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// `w`: writeable.
    Writeable,
    /// `r`: read-only.
    ReadOnly,
    /// `R`: read-only activation of a non-read-only volume.
    ReadOnlyActivation,
    /// `-` or a letter lvs(8) does not list here.
    Other(char),
}

/// Bit 5, the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LvState {
    /// `-`: not active.
    Inactive,
    /// `a`: active.
    Active,
    /// `h`: historical.
    Historical,
    /// `s`: suspended.
    Suspended,
    /// `I`: invalid snapshot.
    InvalidSnapshot,
    /// `S`: invalid suspended snapshot.
    InvalidSuspendedSnapshot,
    /// `m`: snapshot merge failed.
    MergeFailed,
    /// `M`: suspended snapshot merge failed.
    SuspendedMergeFailed,
    /// `d`: mapped device present without tables.
    NoTables,
    /// `i`: mapped device present with inactive table.
    InactiveTable,
    /// `c`: thin-pool check needed.
    CheckNeeded,
    /// `C`: suspended thin-pool check needed.
    SuspendedCheckNeeded,
    /// `X`: unknown.
    Unknown,
    /// A letter lvs(8) does not list here.
    Other(char),
}

/// Bit 6, device open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenState {
    /// `-`: not open.
    Closed,
    /// `o`: open.
    Open,
    /// `X`: unknown.
    Unknown,
    /// A letter lvs(8) does not list here.
    Other(char),
}

/// Bit 7, the target type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetType {
    /// `-`: none of the targets below (a linear or striped LV).
    Plain,
    /// `C`: cache.
    Cache,
    /// `m`: mirror.
    Mirror,
    /// `r`: raid.
    Raid,
    /// `s`: snapshot (the original device-mapper snapshot driver).
    Snapshot,
    /// `t`: thin.
    Thin,
    /// `u`: unknown.
    Unknown,
    /// `v`: virtual.
    Virtual,
    /// A letter lvs(8) does not list here.
    Other(char),
}

/// What kind of LV the attributes describe, for the question "is this a
/// root LV the backend supports".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A thick LV on no special target, alone or as the origin of thick
    /// snapshots. The bits cannot tell linear from striped.
    Thick,
    /// A thin volume, or anything on the thin target.
    Thin,
    /// Everything else: raid, mirror, cache, vdo, a snapshot, an
    /// internal device, or bits this crate does not know.
    Unsupported,
}

/// A decoded `lv_attr` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvAttr {
    /// Bit 1.
    pub volume: VolumeType,
    /// Bit 2.
    pub permission: Permission,
    /// Bit 5.
    pub state: LvState,
    /// Bit 6.
    pub open: OpenState,
    /// Bit 7.
    pub target: TargetType,
    raw: String,
}

impl LvAttr {
    /// Decodes the ten characters of an `lv_attr` value.
    pub fn parse(s: &str) -> Result<LvAttr, AttrError> {
        let b = s.as_bytes();
        if b.len() != ATTR_LEN {
            return Err(AttrError::Length);
        }
        if !b.iter().all(|c| c.is_ascii_alphabetic() || *c == b'-') {
            return Err(AttrError::Character);
        }
        Ok(LvAttr {
            volume: volume(char::from(b[0])),
            permission: permission(char::from(b[1])),
            state: state(char::from(b[4])),
            open: open(char::from(b[5])),
            target: target(char::from(b[6])),
            raw: s.to_owned(),
        })
    }

    /// The value as the tool printed it.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// A snapshot, merging or not (bit 1 `s` or `S`).
    pub fn is_snapshot(&self) -> bool {
        matches!(
            self.volume,
            VolumeType::Snapshot | VolumeType::MergingSnapshot
        )
    }

    /// A snapshot that waits to merge or is merging (bit 1 `S`). The
    /// bits do not tell the two apart.
    pub fn is_merging_snapshot(&self) -> bool {
        self.volume == VolumeType::MergingSnapshot
    }

    /// An origin whose snapshot waits to merge or is merging (bit 1 `O`).
    pub fn is_merging_origin(&self) -> bool {
        self.volume == VolumeType::MergingOrigin
    }

    /// An invalid snapshot (bit 5 `I` or `S`). A snapshot that overflowed
    /// after its merge was requested shows this, not a failed merge. An
    /// origin with such a snapshot shows it too.
    pub fn is_invalid(&self) -> bool {
        matches!(
            self.state,
            LvState::InvalidSnapshot | LvState::InvalidSuspendedSnapshot
        )
    }

    /// A failed snapshot merge (bit 5 `m` or `M`).
    pub fn merge_failed(&self) -> bool {
        matches!(
            self.state,
            LvState::MergeFailed | LvState::SuspendedMergeFailed
        )
    }

    /// The device is open (bit 6 `o`). The root LV is always open, so
    /// nothing is decided on this bit.
    pub fn is_open(&self) -> bool {
        self.open == OpenState::Open
    }

    /// The kind of LV, for the supported-layout question. An origin of
    /// thick snapshots shows target `s`; alone it shows `-`.
    pub fn shape(&self) -> Shape {
        match (self.volume, self.target) {
            (VolumeType::Plain, TargetType::Plain)
            | (VolumeType::Origin | VolumeType::MergingOrigin, TargetType::Snapshot) => {
                Shape::Thick
            }
            (VolumeType::ThinVolume, _) | (_, TargetType::Thin) => Shape::Thin,
            _ => Shape::Unsupported,
        }
    }
}

fn volume(c: char) -> VolumeType {
    match c {
        '-' => VolumeType::Plain,
        'C' => VolumeType::Cache,
        'm' => VolumeType::Mirrored,
        'M' => VolumeType::MirroredNoSync,
        'o' => VolumeType::Origin,
        'O' => VolumeType::MergingOrigin,
        'r' => VolumeType::Raid,
        'R' => VolumeType::RaidNoSync,
        's' => VolumeType::Snapshot,
        'S' => VolumeType::MergingSnapshot,
        'p' => VolumeType::Pvmove,
        'v' => VolumeType::Virtual,
        'i' => VolumeType::Image,
        'I' => VolumeType::ImageOutOfSync,
        'l' => VolumeType::MirrorLog,
        'c' => VolumeType::Converting,
        'V' => VolumeType::ThinVolume,
        't' => VolumeType::ThinPool,
        'T' => VolumeType::ThinPoolData,
        'd' => VolumeType::VdoPool,
        'D' => VolumeType::VdoPoolData,
        'e' => VolumeType::Metadata,
        other => VolumeType::Other(other),
    }
}

fn permission(c: char) -> Permission {
    match c {
        'w' => Permission::Writeable,
        'r' => Permission::ReadOnly,
        'R' => Permission::ReadOnlyActivation,
        other => Permission::Other(other),
    }
}

fn state(c: char) -> LvState {
    match c {
        '-' => LvState::Inactive,
        'a' => LvState::Active,
        'h' => LvState::Historical,
        's' => LvState::Suspended,
        'I' => LvState::InvalidSnapshot,
        'S' => LvState::InvalidSuspendedSnapshot,
        'm' => LvState::MergeFailed,
        'M' => LvState::SuspendedMergeFailed,
        'd' => LvState::NoTables,
        'i' => LvState::InactiveTable,
        'c' => LvState::CheckNeeded,
        'C' => LvState::SuspendedCheckNeeded,
        'X' => LvState::Unknown,
        other => LvState::Other(other),
    }
}

fn open(c: char) -> OpenState {
    match c {
        '-' => OpenState::Closed,
        'o' => OpenState::Open,
        'X' => OpenState::Unknown,
        other => OpenState::Other(other),
    }
}

fn target(c: char) -> TargetType {
    match c {
        '-' => TargetType::Plain,
        'C' => TargetType::Cache,
        'm' => TargetType::Mirror,
        'r' => TargetType::Raid,
        's' => TargetType::Snapshot,
        't' => TargetType::Thin,
        'u' => TargetType::Unknown,
        'v' => TargetType::Virtual,
        other => TargetType::Other(other),
    }
}

#[cfg(test)]
#[path = "attr_tests.rs"]
mod tests;
