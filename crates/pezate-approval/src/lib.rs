// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Checking human approval signatures.
//!
//! An approval is an SSH signature (the `sshsig` format made by
//! `ssh-keygen -Y sign`) over the bytes of an approval record. This crate
//! checks such a signature against the approvers configured in
//! `/etc/pezate/signers.d/`, one public key per file. It does no I/O: the
//! caller reads the files and passes their contents.
//!
//! [`signing`] holds the one rule the commands that sign share: when
//! `ssh-keygen` is run again after a wrong passphrase.
//!
//! The rules are deliberately narrower than OpenSSH's:
//!
//! - Only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys.
//! - The namespace must be exactly the one the caller names: [`NAMESPACE`]
//!   for approvals ([`verify`]), [`ROLLBACK_NAMESPACE`] for manual rollbacks
//!   ([`rollback::verify`]), [`KEEP_NAMESPACE`] for keeping a stuck
//!   procedure as it is ([`keep::verify`]), [`POLICY_NAMESPACE`] for
//!   automatic-approval policies ([`policy::verify`]). A signature made
//!   for one is refused for the others. The hash must be SHA-512.
//! - For security-key (`sk-`) signatures, the user-presence flag must be set.
//! - The OpenSSH `allowed_signers` format (principals, options, validity) is
//!   not read; a signer file holds one public key and nothing else.

use std::fmt;

pub mod keep;
pub mod policy;
pub mod record;
pub mod rollback;
pub mod signing;

use ssh_key::{Algorithm, HashAlg, PublicKey, SshSig};

/// The sshsig namespace for approvals: the name of the signing context
/// (what a signature is for), not a format version. It stays
/// `pezate-approval/1` for every record schema; record versions are told
/// apart only by the `schema` field inside the signed bytes, so every
/// verifier must read records through [`record::parse_stage1`] and
/// [`record::parse_stage2`].
pub const NAMESPACE: &str = "pezate-approval/1";
/// The sshsig namespace for manual rollbacks (`pezate rollback`). Separate
/// from [`NAMESPACE`], so that an approval signature can never be used as a
/// rollback signature, nor the other way round.
pub const ROLLBACK_NAMESPACE: &str = "pezate-rollback/1";
/// The sshsig namespace for keeping a stuck procedure as it is
/// (`pezate keep`). Separate from [`NAMESPACE`] and
/// [`ROLLBACK_NAMESPACE`], so that neither an approval nor a rollback
/// signature can ever be used as a keep signature, nor the other way
/// round.
pub const KEEP_NAMESPACE: &str = "pezate-keep/1";
/// The sshsig namespace for automatic-approval policies. Separate from
/// every other namespace, so that no approval, rollback or keep signature
/// can ever be used as a policy signature, nor the other way round.
pub const POLICY_NAMESPACE: &str = "pezate-policy/1";
/// Largest armoured signature accepted, in bytes.
pub const MAX_SIGNATURE: usize = 8 * 1024;
/// Largest signer file accepted, in bytes.
pub const MAX_SIGNER_FILE: usize = 4 * 1024;

/// The service users of the package, which may never approve: they never
/// get a key in `signers.d` from the setup, are never added to
/// `pezate-admin` by it, and the executor refuses them on `admin.sock`
/// even when they are in that group by mistake. The same fixed names as
/// `SERVICE_USERS` in `packaging/polkit-1/pezate-deny.rules` (from
/// `packaging/sysusers.d/pezate.conf` and the `User=` lines of the
/// units): executor, planner, collector, plan auditor, notifier,
/// discovery scanner, setup and the gpgv child. The one list:
/// `pezated-exec` uses it as its `ADMIN_DENIED_USERS`, and
/// `pezate-config-apply --from-setup` as the users it refuses.
pub const SERVICE_USERS: [&str; 8] = [
    "pezate-exec",
    "pezate",
    "pezate-collect",
    "pezate-audit",
    "pezate-notify",
    "pezate-scan",
    "pezate-setup",
    "pezate-gpgv",
];
/// The user-presence bit in a security-key signature's flags.
const SK_USER_PRESENT: u8 = 0x01;
/// Flags (1 byte) and counter (4 bytes) at the end of an sk signature.
const SK_TRAILER: usize = 5;

/// Why a signature or signer was refused. The code is stable for the audit
/// log; nothing here echoes untrusted input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The signer file is not one supported public key.
    BadSignerFile,
    /// The signer's key type is not allowed.
    KeyTypeNotAllowed,
    /// The signature could not be decoded.
    BadSignature,
    /// The signature is too large.
    SignatureTooLarge,
    /// The namespace is not the one expected.
    WrongNamespace,
    /// The hash is not SHA-512.
    WrongHash,
    /// The key that made the signature is not a configured signer.
    UnknownSigner,
    /// The signature does not match the message.
    Invalid,
    /// A security-key signature without the user-presence flag.
    UserNotPresent,
    /// The same key is configured more than once.
    DuplicateSigner,
    /// Text before or after the armoured signature.
    TrailingData,
}

impl Error {
    /// Stable, machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Error::BadSignerFile => "bad_signer_file",
            Error::KeyTypeNotAllowed => "key_type_not_allowed",
            Error::BadSignature => "bad_signature",
            Error::SignatureTooLarge => "signature_too_large",
            Error::WrongNamespace => "wrong_namespace",
            Error::WrongHash => "wrong_hash",
            Error::UnknownSigner => "unknown_signer",
            Error::Invalid => "invalid_signature",
            Error::UserNotPresent => "user_not_present",
            Error::DuplicateSigner => "duplicate_signer",
            Error::TrailingData => "trailing_data",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}

fn allowed(alg: &Algorithm) -> bool {
    matches!(alg, Algorithm::Ed25519 | Algorithm::SkEd25519)
}

/// A configured approver: one public key.
#[derive(Debug, Clone)]
pub struct Signer {
    /// A name for logs, normally the file name in `signers.d`.
    pub name: String,
    key: PublicKey,
}

impl Signer {
    /// Parse the contents of one signer file: a single OpenSSH public key line
    /// (`<type> <base64> [comment]`), optionally followed by a newline.
    pub fn parse(name: &str, contents: &str) -> Result<Signer, Error> {
        if contents.len() > MAX_SIGNER_FILE {
            return Err(Error::BadSignerFile);
        }
        let line = contents.strip_suffix('\n').unwrap_or(contents);
        if line.is_empty() || line.contains('\n') || line.contains('\r') {
            return Err(Error::BadSignerFile);
        }
        // OpenSSH options come before the key type; refuse them outright.
        if !(line.starts_with("ssh-ed25519 ") || line.starts_with("sk-ssh-ed25519@openssh.com ")) {
            return Err(Error::KeyTypeNotAllowed);
        }
        let key = PublicKey::from_openssh(line).map_err(|_| Error::BadSignerFile)?;
        if !allowed(&key.algorithm()) {
            return Err(Error::KeyTypeNotAllowed);
        }
        Ok(Signer {
            name: name.to_string(),
            key,
        })
    }

    /// The SHA-256 fingerprint, as `SHA256:<base64>` (the form `ssh-keygen -l` prints).
    pub fn fingerprint(&self) -> String {
        self.key.fingerprint(HashAlg::Sha256).to_string()
    }
}

/// Refuse a signer set in which one key appears twice (under any file
/// name). Compare signers by fingerprint, never by name.
pub fn check_distinct(signers: &[Signer]) -> Result<(), Error> {
    for (i, a) in signers.iter().enumerate() {
        if signers[i + 1..]
            .iter()
            .any(|b| b.key.key_data() == a.key.key_data())
        {
            return Err(Error::DuplicateSigner);
        }
    }
    Ok(())
}

/// For `second_signer = "other"`: are two verified approvals by different
/// keys? Compares fingerprints, not file names.
pub fn different_signers(a: &Verified, b: &Verified) -> bool {
    a.fingerprint != b.fingerprint
}

/// Who made a valid signature.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verified {
    /// The signer's name.
    pub signer: String,
    /// The signer's SHA-256 fingerprint.
    pub fingerprint: String,
}

/// Check an armoured sshsig approval signature (namespace [`NAMESPACE`])
/// over `message` against `signers`.
pub fn verify(signers: &[Signer], message: &[u8], armored: &[u8]) -> Result<Verified, Error> {
    verify_in(NAMESPACE, signers, message, armored)
}

/// Check an armoured sshsig signature over `message` against `signers`,
/// in exactly the namespace `namespace` ([`NAMESPACE`],
/// [`ROLLBACK_NAMESPACE`], [`KEEP_NAMESPACE`] or [`POLICY_NAMESPACE`];
/// nothing else is accepted).
pub(crate) fn verify_in(
    namespace: &str,
    signers: &[Signer],
    message: &[u8],
    armored: &[u8],
) -> Result<Verified, Error> {
    if ![
        NAMESPACE,
        ROLLBACK_NAMESPACE,
        KEEP_NAMESPACE,
        POLICY_NAMESPACE,
    ]
    .contains(&namespace)
    {
        return Err(Error::WrongNamespace);
    }
    if armored.len() > MAX_SIGNATURE {
        return Err(Error::SignatureTooLarge);
    }
    // Exactly one armoured block, optionally followed by one newline.
    let body = armored.strip_suffix(b"\n").unwrap_or(armored);
    if !body.starts_with(b"-----BEGIN SSH SIGNATURE-----\n")
        || !body.ends_with(b"\n-----END SSH SIGNATURE-----")
    {
        return Err(Error::TrailingData);
    }
    check_distinct(signers)?;
    let sig = SshSig::from_pem(armored).map_err(|_| Error::BadSignature)?;
    if !allowed(&sig.algorithm()) {
        return Err(Error::KeyTypeNotAllowed);
    }
    if sig.namespace() != namespace {
        return Err(Error::WrongNamespace);
    }
    if sig.hash_alg() != HashAlg::Sha512 {
        return Err(Error::WrongHash);
    }
    let signer = signers
        .iter()
        .find(|s| s.key.key_data() == sig.public_key())
        .ok_or(Error::UnknownSigner)?;
    signer
        .key
        .verify(namespace, message, &sig)
        .map_err(|_| Error::Invalid)?;
    if sig.algorithm() == Algorithm::SkEd25519 {
        let raw = sig.signature().as_bytes();
        let flags = raw
            .len()
            .checked_sub(SK_TRAILER)
            .and_then(|i| raw.get(i))
            .copied()
            .ok_or(Error::BadSignature)?;
        if flags & SK_USER_PRESENT == 0 {
            return Err(Error::UserNotPresent);
        }
    }
    Ok(Verified {
        signer: signer.name.clone(),
        fingerprint: signer.fingerprint(),
    })
}

#[cfg(test)]
mod tests;
