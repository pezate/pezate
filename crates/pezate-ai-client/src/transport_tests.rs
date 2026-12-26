// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The request head. The expected bytes and codes come from the rules in
//! the module documentation, not from another client's tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

#[test]
fn request_bytes_are_exact_and_send_no_accept_encoding() {
    let body = br#"{"model":"m"}"#;
    let w = request_bytes("api.example.invalid", "/v1/chat/completions", b"k-1", body).unwrap();
    let want = format!(
        "POST /v1/chat/completions HTTP/1.0\r\n\
         Host: api.example.invalid\r\n\
         Authorization: Bearer k-1\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json\r\n\
         Content-Length: 13\r\n\
         User-Agent: pezate/{}\r\n\
         Connection: close\r\n\r\n\
         {{\"model\":\"m\"}}",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(std::str::from_utf8(w.bytes()).unwrap(), want);
    assert!(!want.to_ascii_lowercase().contains("accept-encoding"));
    // Exactly the room needed: no reallocation left a copy of the key.
    assert_eq!(w.0.capacity(), w.0.len());
}

#[test]
fn request_bytes_refuse_a_value_that_could_add_a_line() {
    let good_host = "api.example.invalid";
    let good_path = "/v1/chat/completions";
    for bad in [
        &b"k\r\nX-Evil: 1"[..],
        b"k\nX: 1",
        b"k\r",
        b"k 1",
        b"k\t1",
        b"",
        b"k\x7f",
        "k\u{e9}".as_bytes(),
    ] {
        let e = request_bytes(good_host, good_path, bad, b"{}").unwrap_err();
        assert_eq!(e.code, AI_REQUEST_BAD_HEADER);
        // The code only: nothing of the value.
        assert_eq!(e.to_string(), AI_REQUEST_BAD_HEADER);
    }
    for (host, path) in [
        ("api.example.invalid\r\nX: 1", good_path),
        (good_host, "/v1 HTTP/1.1\r\nX: 1"),
        (good_host, ""),
        ("", good_path),
    ] {
        assert_eq!(
            request_bytes(host, path, b"k", b"{}").unwrap_err().code,
            AI_REQUEST_BAD_HEADER
        );
    }
}
