// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Bytes that may hold the API key (the bundle). Allocated once at their
//! final size and overwritten with zeros when dropped (best effort: the
//! compiler is kept from dropping the stores by `black_box`).

/// A fixed-size byte buffer that is zeroed on drop.
pub struct Secret(Vec<u8>);

impl Secret {
    /// `len` zero bytes.
    pub fn zeroed(len: usize) -> Secret {
        Secret(vec![0; len])
    }

    /// Copy `bytes` (tests and the fake host).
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

    /// Overwrite with zeros now.
    pub fn wipe(&mut self) {
        for b in self.0.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(&mut self.0);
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

impl Drop for Secret {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Never prints the bytes.
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}
