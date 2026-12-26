// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Where a person's default approval key lives: below the home directory
//! of their passwd(5) entry (`pw_dir`), never below `$HOME`.
//!
//! `pezate approve`, `pezate rollback` and `pezate keep` sign with
//! [`PRIVATE`] when `--key` is not given, after checking that [`PUBLIC`]
//! is one of the keys in `signers.d`. The guided setup creates the pair
//! at the same place. Both paths are relative to `pw_dir` and hold no
//! link of their own: the CLI refuses a link anywhere below `pw_dir`.

/// The directory of the key pair, relative to `pw_dir`.
pub const DIR: &str = ".config/pezate";
/// The file name of the private key in [`DIR`].
pub const NAME: &str = "approval_ed25519";
/// The private key (OpenSSH format, made by `ssh-keygen -t ed25519`),
/// relative to `pw_dir`. Readable and writable by its owner only.
pub const PRIVATE: &str = ".config/pezate/approval_ed25519";
/// The public key (one OpenSSH public key line), relative to `pw_dir`.
/// The same line is placed in `signers.d` for the key to be trusted.
pub const PUBLIC: &str = ".config/pezate/approval_ed25519.pub";

#[cfg(test)]
mod tests {
    #[test]
    fn the_paths_are_made_of_the_parts() {
        assert_eq!(super::PRIVATE, format!("{}/{}", super::DIR, super::NAME));
        assert_eq!(super::PUBLIC, format!("{}.pub", super::PRIVATE));
        for p in [super::DIR, super::PRIVATE, super::PUBLIC] {
            assert!(!p.starts_with('/') && !p.contains(".."), "{p}");
            assert!(p.is_ascii());
        }
    }
}
