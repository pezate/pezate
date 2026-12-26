// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The collector (`pezated-collect`).
//!
//! The collector runs as its own unprivileged user, started by the
//! fetcher's unit after every fetch (or by an administrator), and exits.
//! One run goes on at a time ([`lock`]).
//! It reads vulnerability sources, checks them strictly, and writes one
//! normalised feed per source (`pezate-feed/1`, see
//! [`pezate_plan_model::feed`]) into its feed directory, which the planner
//! only reads.
//!
//! This version is offline: it reads source files from an input
//! directory. It has no network code and links no HTTP or TLS client.
//! The Ubuntu feed is the Ubuntu notices (`ubuntu-usn`), read from
//! either of two inputs the fetcher leaves: the Ubuntu notice database
//! ([`usn`]) or the notices in OSV form from osv.dev ([`osv`]), chosen
//! per run ([`collect::run_at`]). On a Debian host the feed is the
//! Debian security tracker's (`debian-tracker`), read from its one
//! gzip-compressed file ([`debian`], [`gzip`]) instead.
//!
//! Everything in a source file is untrusted data:
//!
//! 1. [`strict`]: the bytes must be one JSON value within fixed size,
//!    nesting, string-length and item-count limits, with no repeated keys.
//!    It is read in one pass, notice by notice, so memory is bounded by
//!    one notice and not by the file.
//! 2. [`usn::read`]: only known keys, every machine field checked (ids,
//!    CVE ids, release codenames, package names and versions by the
//!    Debian rules). Free text is dropped. One bad notice refuses the
//!    whole file.
//! 3. [`usn::normalise`]: one record per notice, release and package.
//! 4. [`write::write_atomic`]: the feed replaces the old one atomically.
//!
//! On every run [`collect::run_os_support`] also writes a small fact,
//! whether the running OS release is near or past the end of its support
//! ([`os_support`]), read from local files only. pezate never upgrades
//! the OS.
//!
//! At the end of every run, success or refusal, [`collect::run_status`]
//! writes a small status file readable by anyone on the host, for
//! `pezate status`: times, counts, result codes and the OS support fact,
//! never an advisory's content ([`status`]). When the status directory
//! does not exist yet (during a package upgrade), it writes nothing and
//! logs why. A source's `last_success` there is the fetcher's last
//! success, vouched for by the fetcher's state file and the record beside
//! the input ([`fetch_files`], [`freshness`]), never the time of the
//! collector's run.
//!
//! [`lang_osv`] turns OSV records of the crates.io ecosystem
//! into the small index the discovery scanner matches embedded
//! dependency lists against, and writes it ([`collect::run_lang_osv_index`];
//! not called by the run yet: the ecosystem is not fetched).
//!
//! [`collect::run`] does one run and writes the audit events listed in
//! [`event_kind`]. [`audit::open`] opens the audit log, creating it and its
//! genesis value on the first start.

pub mod audit;
pub mod collect;
pub mod debian;
pub mod event_kind;
pub mod fetch_files;
pub mod freshness;
pub mod gzip;
pub mod lang_osv;
pub mod lock;
pub mod os_support;
pub mod osv;
pub mod status;
pub mod strict;
pub mod time;
pub mod usn;
pub mod write;
