// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The running kernel's release and the kernel image packages that carry
//! it, by name only.
//!
//! Debian and Ubuntu name a kernel image package after its release, with
//! the ABI in the name: `linux-image-6.8.0-49-generic` (Ubuntu also ships
//! `linux-image-unsigned-6.8.0-49-generic`), `linux-image-6.1.0-28-amd64`.
//! A newer kernel is a new package beside the old one, so a host keeps
//! running the old kernel until it boots the new one. The release is
//! `<upstream>-<abi>-<flavour>`; two images of the same flavour belong to
//! the same line of kernels and their versions compare.
//!
//! Meta packages (`linux-image-generic`, `linux-image-amd64`, ...) do not
//! carry a release in their name and are never matched here: their
//! version format differs from an image's.

/// Longest release accepted, in bytes.
pub const MAX_RELEASE: usize = 64;

/// The two name prefixes of an image package, the signed one first.
pub const IMAGE_PREFIXES: [&str; 2] = ["linux-image-", "linux-image-unsigned-"];

/// Debian's kernel meta packages, a closed table read by exact name only
/// (never a pattern). Each depends on the image of the current ABI of
/// one flavour, so upgrading it to a kernel with a new ABI installs a new
/// image package beside the old one. The planner may offer an upgrade of
/// an installed one, always as a hand-off, when no installed image has a
/// kernel fix (`pezated_plan::widen`); the executor hands off any package
/// step on a `linux-*` name as a boot part on every host. Not used on
/// Ubuntu, whose notices name their meta packages themselves.
///
/// `linux-image-amd64` and `linux-image-arm64` are the default kernels of
/// those Debian architectures. The cloud and real-time flavours below are
/// unconfirmed: to be checked against the dpkg status of Debian 12 and 13
/// hosts before Debian advisories are supported.
pub const DEBIAN_META_IMAGES: &[&str] = &[
    "linux-image-amd64",
    "linux-image-arm64",
    // Unconfirmed.
    "linux-image-cloud-amd64",
    // Unconfirmed.
    "linux-image-cloud-arm64",
    // Unconfirmed.
    "linux-image-rt-amd64",
    // Unconfirmed.
    "linux-image-rt-arm64",
];

/// Whether `s` is a release this module reads: 1 to [`MAX_RELEASE`]
/// bytes, ASCII alphanumerics and `.`, `_`, `+`, `-` only, starting with
/// a digit. The planner checks the release from `uname(2)` with this
/// before its value is used anywhere.
///
/// Stricter than `pezate_exec::boot::release_ok`, on purpose: that one
/// also accepts `~` and a leading letter, because the executor's check
/// after the reboot of a rollback must take any plain release a kernel
/// reports (a local build included) and only needs it to be safe as a
/// path component. Here the release is matched against Debian package
/// names, which start with an alphanumeric and never hold `~`, so a
/// release that this refuses could never name an image anyway.
pub fn release_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_RELEASE
        && s.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

/// The flavour of a release of the shape `<upstream>-<abi>-<flavour>`:
/// `generic` for `6.8.0-49-generic`, `cloud-amd64` for
/// `6.1.0-28-cloud-amd64`. `<upstream>` is digits and dots starting with
/// a digit, `<abi>` digits only, `<flavour>` not empty. `None` for a
/// release that is not [`release_ok`] or not of that shape.
pub fn release_flavour(release: &str) -> Option<&str> {
    release_series(release).map(|(_, flavour)| flavour)
}

/// The series of a release of the shape `<upstream>-<abi>-<flavour>`:
/// `(upstream, flavour)`, such as `("6.8.0", "generic")` for
/// `6.8.0-49-generic`. Two images of one series are builds of the same
/// upstream kernel for the same flavour, and their versions compare;
/// images of one flavour but another upstream (an HWE kernel beside the
/// GA one, both `generic`) are another line, whose fixed versions say
/// nothing about this one. `None` as for [`release_flavour`].
pub fn release_series(release: &str) -> Option<(&str, &str)> {
    if !release_ok(release) {
        return None;
    }
    let (upstream, rest) = release.split_once('-')?;
    let (abi, flavour) = rest.split_once('-')?;
    let upstream_ok = upstream.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let abi_ok = !abi.is_empty() && abi.bytes().all(|b| b.is_ascii_digit());
    (upstream_ok && abi_ok && !flavour.is_empty()).then_some((upstream, flavour))
}

/// The release in the name of an image package
/// (`linux-image-<release>` or `linux-image-unsigned-<release>`), when
/// the rest of the name is a release with a flavour
/// ([`release_flavour`]). `None` for meta packages and any other name.
pub fn image_release(name: &str) -> Option<&str> {
    // The unsigned prefix is longer, so it is tried first: otherwise
    // `unsigned-...` would be taken for the release and refused.
    IMAGE_PREFIXES
        .iter()
        .rev()
        .find_map(|p| name.strip_prefix(p))
        .filter(|r| release_flavour(r).is_some())
}

/// The flavour of an image package's release ([`image_release`]).
pub fn image_flavour(name: &str) -> Option<&str> {
    image_release(name).and_then(release_flavour)
}

/// The series of an image package's release ([`release_series`]).
pub fn image_series(name: &str) -> Option<(&str, &str)> {
    image_release(name).and_then(release_series)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releases() {
        assert!(release_ok("6.8.0-49-generic"));
        assert!(release_ok("6.1.0-28-amd64"));
        assert!(release_ok("6.8.0+rc1_x"));
        for bad in [
            "",
            "generic-6.8",
            "6.8.0-49-generic\n",
            "6.8.0/49",
            "6.8.0 49",
            "6.8.0~49",
            &"6".repeat(MAX_RELEASE + 1),
        ] {
            assert!(!release_ok(bad), "{bad:?}");
        }
        assert!(release_ok(&"6".repeat(MAX_RELEASE)));
    }

    #[test]
    fn flavours() {
        assert_eq!(release_flavour("6.8.0-49-generic"), Some("generic"));
        assert_eq!(release_flavour("6.8.0-1015-aws"), Some("aws"));
        assert_eq!(release_flavour("6.8.0-49-generic-64k"), Some("generic-64k"));
        assert_eq!(release_flavour("6.1.0-28-cloud-amd64"), Some("cloud-amd64"));
        assert_eq!(release_flavour("6.1.0-28-686-pae"), Some("686-pae"));
        for none in [
            "6.8.0",
            "6.8.0-49",
            "6.8.0-49-",
            "6.8.0-rc1-generic",
            "6.8a-49-x",
        ] {
            assert_eq!(release_flavour(none), None, "{none}");
        }
    }

    #[test]
    fn series() {
        assert_eq!(
            release_series("6.8.0-49-generic"),
            Some(("6.8.0", "generic"))
        );
        assert_eq!(
            release_series("6.1.0-28-cloud-amd64"),
            Some(("6.1.0", "cloud-amd64"))
        );
        assert_eq!(release_series("6.8.0-49"), None);
        assert_eq!(
            image_series("linux-image-unsigned-5.15.0-126-generic"),
            Some(("5.15.0", "generic"))
        );
        assert_eq!(image_series("linux-image-generic"), None);
    }

    #[test]
    fn images() {
        assert_eq!(
            image_release("linux-image-6.8.0-49-generic"),
            Some("6.8.0-49-generic")
        );
        assert_eq!(
            image_release("linux-image-unsigned-6.8.0-49-generic"),
            Some("6.8.0-49-generic")
        );
        assert_eq!(image_flavour("linux-image-6.1.0-28-amd64"), Some("amd64"));
        for meta in [
            "linux-image-generic",
            "linux-image-generic-hwe-24.04",
            "linux-image-virtual",
            "linux-image-amd64",
            "linux-image-unsigned-generic",
            "linux-headers-6.8.0-49-generic",
            "linux-modules-6.8.0-49-generic",
            "linux-image-6.8.0",
        ] {
            assert_eq!(image_release(meta), None, "{meta}");
        }
    }

    /// The meta table holds meta packages only: never an image of a
    /// release, never an unsigned name, each once.
    #[test]
    fn the_meta_table_holds_meta_packages_only() {
        for (i, name) in DEBIAN_META_IMAGES.iter().enumerate() {
            assert!(name.starts_with("linux-image-"), "{name}");
            assert!(!name.starts_with("linux-image-unsigned-"), "{name}");
            assert_eq!(image_release(name), None, "{name}");
            assert!(!DEBIAN_META_IMAGES[..i].contains(name), "{name}");
        }
    }
}
