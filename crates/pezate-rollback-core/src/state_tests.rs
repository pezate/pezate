// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The state file's shape: what a newer version looks like.

#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn newer_version_reads_only_the_version_and_the_host_id() {
    let next = u64::from(SAVED_VERSION) + 1;
    let id = "0123456789abcdef0123456789abcdef";
    let doc = format!(r#"{{"v":{next},"host_id":"{id}","anything":[1,{{"x":null}}]}}"#);
    assert_eq!(
        newer_version(doc.as_bytes()),
        Some(Newer {
            v: next,
            host_id: Some(id.into())
        })
    );
    // A host id not of the form, or of another type, is not kept.
    let doc = format!(r#"{{"v":{next},"host_id":"../x"}}"#);
    assert_eq!(newer_version(doc.as_bytes()).unwrap().host_id, None);
    let doc = format!(r#"{{"v":{next},"host_id":{{"new":"shape"}}}}"#);
    assert_eq!(newer_version(doc.as_bytes()).unwrap().host_id, None);
    // At or below this version, and anything not JSON: not newer.
    for doc in [
        format!(r#"{{"v":{SAVED_VERSION},"future":1}}"#),
        r#"{"v":1}"#.to_string(),
        r#"{"v":-1}"#.to_string(),
        format!(r#"{{"v":{next}"#),
        format!("[{next}]"),
        r#"{"host_id":"x"}"#.to_string(),
    ] {
        assert_eq!(newer_version(doc.as_bytes()), None, "{doc}");
    }
}
