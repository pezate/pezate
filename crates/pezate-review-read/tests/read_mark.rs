// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Who may state that the last row of a review was shown.
//!
//! `pezate_review::ReadToEnd` is made by one function, which has to be
//! public because the paging state is another crate. This test reads the
//! Rust sources of the whole workspace: the function is named in
//! `pezate-review` (where it is defined and tested) and once in this
//! crate's `src/lib.rs`, at the place where the window holding the last
//! line was drawn, and nowhere else. Code that draws a review gets the
//! mark from `Reader::read_to_end` only.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_the_reader_makes_the_read_mark() {
    // Put together here so that this file does not name it.
    let name = ["last_row", "_was_drawn"].concat();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let crates = crates.canonicalize().unwrap();
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    assert!(files.len() > 100, "the workspace was not found");
    let mut named_in = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        let count = text.matches(&name).count();
        if count > 0 {
            let rel = file.strip_prefix(&crates).unwrap().to_path_buf();
            named_in.push((rel.to_string_lossy().to_string(), count));
        }
    }
    named_in.sort();
    // The definition and its unit tests.
    let review: Vec<&(String, usize)> = named_in
        .iter()
        .filter(|(f, _)| f.starts_with("pezate-review/"))
        .collect();
    assert!(
        review.iter().any(|(f, _)| f == "pezate-review/src/lib.rs"),
        "{named_in:?}"
    );
    // Everything else: one call, in the reader.
    let others: Vec<(String, usize)> = named_in
        .iter()
        .filter(|(f, _)| !f.starts_with("pezate-review/"))
        .cloned()
        .collect();
    assert_eq!(
        others,
        [("pezate-review-read/src/lib.rs".to_string(), 1)],
        "only the paging state may make the read mark"
    );
}
