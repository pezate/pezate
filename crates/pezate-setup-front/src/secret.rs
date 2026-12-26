// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Bytes that may hold the API key (the key itself, the bundle, a frame
//! read from a socket): allocated once at their final size and
//! overwritten with zeros when dropped.
//!
//! Best effort, without `unsafe`: the bytes are set to zero, then passed
//! to [`std::hint::black_box`] and a compiler fence keeps the stores from
//! being dropped as dead before the free. Copies the kernel made (the
//! terminal's line buffer, the socket buffers) are out of its reach.

use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};

/// Bytes that are overwritten with zeros when dropped. The length never
/// changes after the allocation, so no growing copy is left behind.
pub struct Secret(Vec<u8>);

impl Secret {
    /// `len` zero bytes, allocated once.
    pub fn zeroed(len: usize) -> Secret {
        Secret(vec![0; len])
    }

    /// A copy of `bytes` (tests and fakes).
    pub fn from_slice(bytes: &[u8]) -> Secret {
        let mut s = Secret::zeroed(bytes.len());
        s.0.copy_from_slice(bytes);
        s
    }

    /// The length.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A copy of the first `len` bytes, the rest dropped (and wiped).
    pub fn prefix(&self, len: usize) -> Secret {
        Secret::from_slice(&self.0[..len.min(self.0.len())])
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for Secret {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// Never prints the bytes.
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
