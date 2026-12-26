// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fetcher (`pezate-fetch`).
//!
//! A oneshot run as the collector's user (`pezate-collect`), the only
//! pezate program that downloads vulnerability data. It fetches each
//! source of the fixed table [`sources::SOURCES`] over HTTPS and writes
//! the bytes, unread, into the collector's input directory. It never
//! parses them: the collector (`pezated-collect`, which has no network)
//! reads and checks them afterwards. The one exception is the index of
//! an OSV source, a list of IDs and times that the fetcher must read to
//! know what changed ([`index`]); the records it lists are not read.
//!
//! Each run:
//!
//! 1. checks the input and state directories (real directories, owned by
//!    the fetcher, not writable by group or others), opens its own audit
//!    log with the collector's first-start rules, and reads its state
//!    file ([`state`]); a state file that cannot be used is logged
//!    (`fetch_state_reset`) and the run goes on as a first run;
//! 2. skips each source that is not due: its minimum interval since the
//!    last attempt has not passed, or it is backing off after failures
//!    (`fetch_skipped_interval`). Each source is fetched at most once a
//!    run, and never tried again within the run. An OSV source whose
//!    first fill goes on and whose fill interval has not passed yet is
//!    waited for instead ([`fetch::run`]);
//! 3. when a source is due, waits a delay fixed per host ([`jitter`]);
//! 4. fetches each due source with the shared HTTPS client ([`https`]):
//!    only the compiled-in URL, every resolved address checked with the
//!    notifier's rules (private addresses refused), port 443, TLS 1.2 or
//!    later with the certificate and host name verified, no proxy, no
//!    redirect, `GET` in HTTP/1.0 (no chunked answer), no compression
//!    (but gzip kept as it comes for the Debian tracker),
//!    the fixed `User-Agent`, `If-None-Match` and `If-Modified-Since`
//!    from the last file written, at most 16 KiB of head and the
//!    source's cap of body, all within the time limit;
//! 5. on a 200, writes the body to a temporary file in the input
//!    directory, renames it over the source's file, and writes its record
//!    ([`record`]) next to it (`fetch_written`); on a 304, writes nothing
//!    (`fetch_not_modified`); on anything else, writes nothing and backs
//!    off: the source's interval doubled per failure in a row, at most a
//!    day, or a longer `Retry-After` of a 429 or 5xx, also at most a day
//!    (`fetch_failed`).
//!
//! The Debian Security Tracker ([`sources::DEBIAN_TRACKER`]), fetched
//! only on a Debian host, is asked for with `Accept-Encoding: gzip` and
//! kept compressed as it comes; a 200 older than the file held is
//! dropped (`fetch_older_copy`), and root can turn it off
//! ([`sources::DebianTracker`]).
//!
//! An OSV source ([`sources::Osv`]) takes more than one request: its
//! index, read with a small strict grammar ([`index`]), then each changed
//! record, one at a time, with a manifest of what is held ([`manifest`],
//! [`osv`]).
//!
//! The record of every event is in [`event_kind`].

#[path = "../../pezate-notify/src/https.rs"]
pub mod https;

pub mod event_kind;
pub mod fetch;
pub mod index;
pub mod jitter;
pub mod lock;
pub mod manifest;
pub mod osv;
pub mod record;
pub mod sources;
pub mod state;
pub mod time;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_crates;
#[cfg(test)]
mod tests_debian;
#[cfg(test)]
mod tests_osv;
