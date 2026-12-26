// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Overwriting a buffer that held a secret, before it is freed.
//!
//! Best effort, without `unsafe` (the workspace forbids it) and without a
//! new dependency: the bytes are set to zero, the buffer is then passed to
//! [`std::hint::black_box`], which the optimizer must treat as reading
//! it, and a compiler fence keeps the stores from moving past the point
//! of the call. That stops the usual removal of "dead" stores before a
//! free; it is not a guarantee in the language's terms (a volatile write
//! would be closer, and needs `unsafe`). Copies made earlier, by the
//! kernel or by a reallocation, are out of its reach: the callers size
//! their buffers once so that there are none.

use std::sync::atomic::{compiler_fence, Ordering};

/// Overwrite `buf` with zeros (see the module documentation).
pub(crate) fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    #[test]
    fn every_byte_is_zero_after() {
        let mut b = b"not a real secret".to_vec();
        super::wipe(&mut b);
        assert!(b.iter().all(|&c| c == 0));
        assert_eq!(b.len(), 17);
        let mut empty: Vec<u8> = Vec::new();
        super::wipe(&mut empty);
    }
}
