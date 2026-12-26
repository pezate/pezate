// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The judge of whether a package holds data is installed at start, by
//! the code that builds the options and by nothing else.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};

use pezate_exec::data_judge::{DataJudge, DataSubject, Rule};

use crate::tests::{env, status, submit};

/// How often the daemon made the judge, and how often it asked it.
static MADE: AtomicUsize = AtomicUsize::new(0);
static ASKED: AtomicUsize = AtomicUsize::new(0);

struct Counting;

impl DataJudge for Counting {
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule> {
        ASKED.fetch_add(1, Ordering::SeqCst);
        vec![Rule::Unreadable; packages.len()]
    }
}

fn counting() -> Box<dyn DataJudge> {
    MADE.fetch_add(1, Ordering::SeqCst);
    Box::new(Counting)
}

/// The daemon installs the judge its options name, once at each start.
/// Without one it keeps the stand-in. Installing it reads nothing: the
/// judge is not asked at start, nor for a procedure on a host where
/// nothing is approved automatically.
#[test]
fn the_judge_of_the_options_is_installed_at_start() {
    // The options the tests build name no judge.
    let mut e = env("data-judge-start");
    assert!(e.opts.data_judge.is_none());
    let d = e.start();
    d.stop().unwrap();
    assert_eq!(MADE.load(Ordering::SeqCst), 0);

    e.opts.data_judge = Some(counting);
    let d = e.start();
    assert_eq!(MADE.load(Ordering::SeqCst), 1);
    submit(&d, "pp-1", "openssl");
    let _ = status(&d);
    d.stop().unwrap();
    // A restart makes it again; nothing is carried over.
    let d = e.start();
    assert_eq!(MADE.load(Ordering::SeqCst), 2);
    d.stop().unwrap();
    assert_eq!(ASKED.load(Ordering::SeqCst), 0);
}

/// The judge production installs is the one of the real host, and it
/// can tell. Asked about no package it reads nothing.
#[test]
fn the_production_judge_reads_the_real_host() {
    let mut judge = crate::dbus::host_data_judge();
    assert!(judge.ready());
    assert!(judge.judge(&[]).is_empty());
    assert!(!pezate_exec::data_judge::NotReady.ready());
}
