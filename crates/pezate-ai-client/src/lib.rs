// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The parts of a call to an OpenAI-compatible Chat Completions endpoint
//! that do not depend on what is asked: shared by the unprivileged
//! programs that call the model, so that each has the same rules.
//!
//! - [`ai_key`]: the API key, read from one credential file without
//!   following links, never shown and overwritten with zeros when dropped.
//! - [`chat`]: the strict reading of the answer envelope, with its limits
//!   and fixed codes.
//! - [`transport`]: the request head, the limits of one exchange and the
//!   fixed codes of a failed exchange or of an HTTP status other than 200.
//!
//! What is sent (the system prompt and the request body) and the call
//! loop with its limits on calls stay with each program. The HTTPS client
//! is the shared `https.rs`, compiled into each program that uses it, so
//! its test bypass stays `#[cfg(test)]` there. Nothing here runs with
//! privilege: the executor side and the root helpers never link this
//! crate.

pub mod ai_key;
pub mod chat;
pub mod transport;
mod wipe;

#[cfg(test)]
mod lib_tests;
