// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A received payload that may hold the API key: allocated once at its
//! final size and overwritten with zeros when dropped, on every path.
//!
//! Best effort, without `unsafe`: the bytes are set to zero, then passed
//! to [`std::hint::black_box`] and a compiler fence keeps the stores from
//! being dropped as dead before the free. Copies the kernel made are out
//! of its reach.

use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};

/// Bytes that are overwritten with zeros when dropped.
pub struct Secret(Vec<u8>);

impl Secret {
    /// `len` zero bytes, allocated once.
    pub fn zeroed(len: usize) -> Secret {
        Secret(vec![0; len])
    }

    /// The bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, to fill them.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Overwrite `buf` with zeros (see the module documentation).
pub fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}
