// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Helpers the daemons share around their audit logs: a new genesis
//! value, reading a genesis file, and the journal copy of the log head.
//!
//! Each daemon keeps its own first-start rule and its own error codes; the
//! helpers here return plain errors that the caller maps.

use std::fs;
use std::io::Read;
use std::path::Path;

/// Bytes of kernel randomness in a new genesis value.
pub const GENESIS_RANDOM_BYTES: usize = 32;

/// The largest genesis file [`read_genesis`] accepts, in bytes.
pub const MAX_GENESIS_FILE: u64 = 256;

/// Lowercase hex of `b`, two digits per byte.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// `n` random bytes from `/dev/urandom`.
pub fn random(n: usize) -> std::io::Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b))?;
    Ok(b)
}

/// A new genesis value: `sha256:` and the hex of
/// [`GENESIS_RANDOM_BYTES`] random bytes from the kernel (64 hex digits).
pub fn new_genesis() -> std::io::Result<String> {
    Ok(format!("sha256:{}", hex(&random(GENESIS_RANDOM_BYTES)?)))
}

/// Why [`read_genesis`] refused a file. The text is a short reason
/// (`cannot read`, `not a regular file`, `too large`, `not text`,
/// `not sha256:<64 hex>`); the caller adds the path and its own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisError(pub &'static str);

impl std::fmt::Display for GenesisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Read a genesis file: a regular file (not followed if a symlink), at
/// most [`MAX_GENESIS_FILE`] bytes, holding one digest
/// (`sha256:<64 hex>`) with surrounding whitespace ignored.
pub fn read_genesis(path: &Path) -> Result<String, GenesisError> {
    let meta = fs::symlink_metadata(path).map_err(|_| GenesisError("cannot read"))?;
    if !meta.file_type().is_file() {
        return Err(GenesisError("not a regular file"));
    }
    let mut buf = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_GENESIS_FILE + 1).read_to_end(&mut buf))
        .map_err(|_| GenesisError("cannot read"))?;
    if buf.len() as u64 > MAX_GENESIS_FILE {
        return Err(GenesisError("too large"));
    }
    let s = std::str::from_utf8(&buf).map_err(|_| GenesisError("not text"))?;
    let g = s.trim().to_string();
    if !pezate_plan_model::is_sha256(&g) {
        return Err(GenesisError("not sha256:<64 hex>"));
    }
    Ok(g)
}

/// The log head as `file=<file> seq=<seq> hash=<hash>`, with `seq=null`
/// while the log is empty.
pub fn head_fields(file: &str, seq: Option<u64>, hash: &str) -> String {
    let seq = seq.map_or_else(|| "null".to_string(), |s| s.to_string());
    format!("file={file} seq={seq} hash={hash}")
}

/// The journal line written after an append, a copy of the log head
/// outside the log: `<6><program> audit_head file=<file> seq=<seq>
/// hash=<hash> event=<event>`. `<6>` is the info priority.
pub fn journal_line(
    program: &str,
    file: &str,
    seq: Option<u64>,
    hash: &str,
    event: &str,
) -> String {
    format!(
        "<6>{program} audit_head {} event={event}",
        head_fields(file, seq, hash)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "pezate-auditlog-genesis-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    const G: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn hex_is_lowercase_two_digits_per_byte() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0, 1, 0xab, 0xff]), "0001abff");
    }

    #[test]
    fn random_gives_the_length_asked() {
        assert_eq!(random(0).unwrap().len(), 0);
        assert_eq!(random(16).unwrap().len(), 16);
    }

    #[test]
    fn new_genesis_is_a_digest_and_differs() {
        let a = new_genesis().unwrap();
        let b = new_genesis().unwrap();
        assert!(pezate_plan_model::is_sha256(&a), "{a}");
        assert_eq!(a.len(), "sha256:".len() + 64);
        assert_ne!(a, b);
    }

    #[test]
    fn read_genesis_accepts_one_digest_with_newline() {
        let d = tmp("ok");
        let p = d.0.join("genesis");
        fs::write(&p, format!("{G}\n")).unwrap();
        assert_eq!(read_genesis(&p).unwrap(), G);
        fs::write(&p, format!("  {G}\r\n\n")).unwrap();
        assert_eq!(read_genesis(&p).unwrap(), G);
    }

    #[test]
    fn read_genesis_refusals() {
        let d = tmp("bad");
        let p = d.0.join("genesis");
        assert_eq!(read_genesis(&p), Err(GenesisError("cannot read")));
        assert_eq!(read_genesis(&d.0), Err(GenesisError("not a regular file")));
        let link = d.0.join("link");
        fs::write(&p, G).unwrap();
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(read_genesis(&link), Err(GenesisError("not a regular file")));
        fs::write(&p, vec![b' '; 257]).unwrap();
        assert_eq!(read_genesis(&p), Err(GenesisError("too large")));
        fs::write(&p, vec![b' '; 256]).unwrap();
        assert_eq!(read_genesis(&p), Err(GenesisError("not sha256:<64 hex>")));
        fs::write(&p, [0xff, 0xfe]).unwrap();
        assert_eq!(read_genesis(&p), Err(GenesisError("not text")));
        fs::write(&p, G.to_uppercase()).unwrap();
        assert_eq!(read_genesis(&p), Err(GenesisError("not sha256:<64 hex>")));
        fs::write(&p, format!("{G}\n{G}\n")).unwrap();
        assert_eq!(read_genesis(&p), Err(GenesisError("not sha256:<64 hex>")));
    }

    #[test]
    fn head_fields_and_journal_line() {
        assert_eq!(
            head_fields("audit.jsonl", None, G),
            format!("file=audit.jsonl seq=null hash={G}")
        );
        assert_eq!(
            journal_line("pezated-collect", "audit.2.jsonl", Some(7), G, "fetch_done"),
            format!(
                "<6>pezated-collect audit_head file=audit.2.jsonl seq=7 hash={G} event=fetch_done"
            )
        );
        assert_eq!(
            journal_line("pezated-exec", "audit.jsonl", None, G, "x"),
            format!("<6>pezated-exec audit_head file=audit.jsonl seq=null hash={G} event=x")
        );
    }
}
