// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A delay before fetching, the same on every run of one host and
//! different between hosts, so that many hosts started by timers at the
//! same minute do not reach the sources together.
//!
//! The delay is the SHA-256 of a fixed label and the host's machine id
//! (`/etc/machine-id`, read only here and never sent or logged), taken
//! modulo the cap plus one. Without a readable machine id it is drawn
//! from the kernel's random source for this run. The timer's
//! `RandomizedDelaySec=` spreads the start as well; this delay does not
//! rely on it.

use std::fs;
use std::io::Read;
use std::path::Path;

/// Default cap of the delay, in seconds (10 minutes).
pub const DEFAULT_MAX_SECS: u64 = 600;
/// Largest cap allowed, in seconds.
pub const MAX_MAX_SECS: u64 = 3600;

const LABEL: &[u8] = b"pezate-fetch jitter/1\n";

/// The machine id: 32 lower-case hex digits and an optional newline.
fn machine_id(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(64)
        .read_to_end(&mut bytes)
        .ok()?;
    let id = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    (id.len() == 32 && id.iter().all(|c| c.is_ascii_hexdigit())).then(|| id.to_vec())
}

/// The delay for this host, from 0 to `max_secs` seconds.
pub fn delay_secs(machine_id_path: &Path, max_secs: u64) -> u64 {
    if max_secs == 0 {
        return 0;
    }
    let seed = match machine_id(machine_id_path) {
        Some(id) => {
            let mut b = LABEL.to_vec();
            b.extend_from_slice(&id);
            openssl::sha::sha256(&b)
        }
        None => {
            let mut r = [0u8; 32];
            if openssl::rand::rand_bytes(&mut r).is_err() {
                return max_secs / 2;
            }
            r
        }
    };
    let mut n = [0u8; 8];
    n.copy_from_slice(&seed[..8]);
    u64::from_be_bytes(n) % (max_secs + 1)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn stable_per_host_and_within_the_cap() {
        let dir = crate::tests::Dir::new("jitter");
        let a = dir.0.join("a");
        let b = dir.0.join("b");
        fs::write(&a, "0123456789abcdef0123456789abcdef\n").unwrap();
        fs::write(&b, "fedcba9876543210fedcba9876543210\n").unwrap();
        let da = delay_secs(&a, 600);
        assert_eq!(da, delay_secs(&a, 600));
        assert!(da <= 600);
        assert_ne!(da, delay_secs(&b, 600));
        assert_eq!(delay_secs(&a, 0), 0);
        // No machine id: still within the cap.
        assert!(delay_secs(&dir.0.join("missing"), 5) <= 5);
    }
}
