// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod fd;
mod inject;
mod keys;
mod marks;
mod term;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::{Device, Event, Key, Size, Term, Waited};

/// The modes of the scripted terminal before the full-screen mode.
pub const COOKED: u32 = 7;
/// The bit [`Device::raw`] adds.
pub const RAW: u32 = 0x100;

/// What was asked of the scripted terminal, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Mode,
    SetMode { mode: u32, discard: bool },
    Discard,
    Wait(Option<Duration>),
    Read,
    Write(Vec<u8>),
    Size,
    Arm(u32),
    Disarm,
}

/// The state of the scripted terminal, shared with the test.
#[derive(Debug)]
pub struct Shared {
    pub log: Vec<Op>,
    /// Input received and not read: one item is what one read(2) gives.
    pub queue: VecDeque<Vec<u8>>,
    /// What arrives right after each coming `tcflush`: typed after it.
    pub after_discard: VecDeque<Vec<Vec<u8>>>,
    /// The scripted clock: the time since `base`. It moves only when a
    /// wait or a read has to wait for it.
    pub now: Duration,
    pub base: Instant,
    /// Input on its way: what arrives at which time of the clock, in
    /// order. One item is what one read(2) gives.
    pub later: VecDeque<(Duration, Vec<u8>)>,
    pub mode: u32,
    pub size: Option<Size>,
    /// Sizes the coming `TIOCGWINSZ` calls give before `size`.
    pub sizes: VecDeque<Size>,
    pub fail_write: bool,
    pub fail_set_mode: bool,
    pub fail_discard: bool,
    pub fail_wait: bool,
}

/// A scripted terminal.
pub struct Fake(pub Rc<RefCell<Shared>>);

pub fn fake(chunks: &[&[u8]]) -> (Fake, Rc<RefCell<Shared>>) {
    let shared = Rc::new(RefCell::new(Shared {
        log: Vec::new(),
        queue: chunks.iter().map(|c| c.to_vec()).collect(),
        after_discard: VecDeque::new(),
        now: Duration::ZERO,
        base: Instant::now(),
        later: VecDeque::new(),
        mode: COOKED,
        size: Some(Size { cols: 80, rows: 24 }),
        sizes: VecDeque::new(),
        fail_write: false,
        fail_set_mode: false,
        fail_discard: false,
        fail_wait: false,
    }));
    (Fake(shared.clone()), shared)
}

/// `bytes` arrive `after` from now on the scripted clock. Call in the
/// order of arrival.
pub fn arrive(shared: &Rc<RefCell<Shared>>, after: Duration, bytes: &[u8]) {
    let mut s = shared.borrow_mut();
    let at = s.now + after;
    s.later.push_back((at, bytes.to_vec()));
}

impl Shared {
    /// What has arrived by now is in the terminal's queue.
    fn arrived(&mut self) {
        while self.later.front().is_some_and(|(at, _)| *at <= self.now) {
            if let Some((_, bytes)) = self.later.pop_front() {
                self.queue.push_back(bytes);
            }
        }
    }

    /// Wait for the next input on its way, at most `limit`: whether
    /// something arrived.
    fn sleep(&mut self, limit: Option<Duration>) -> bool {
        self.arrived();
        if !self.queue.is_empty() {
            return true;
        }
        let next = self.later.front().map(|(at, _)| *at);
        match (next, limit) {
            (Some(at), Some(t)) if at > self.now + t => {
                self.now += t;
                false
            }
            (Some(at), _) => {
                self.now = at;
                self.arrived();
                true
            }
            (None, Some(t)) => {
                self.now += t;
                false
            }
            (None, None) => false,
        }
    }
}

impl Device for Fake {
    type Mode = u32;

    fn mode(&mut self) -> io::Result<u32> {
        let mut s = self.0.borrow_mut();
        s.log.push(Op::Mode);
        Ok(s.mode)
    }

    fn raw(mode: &u32) -> u32 {
        mode | RAW
    }

    fn set_mode(&mut self, mode: &u32, discard: bool) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        s.log.push(Op::SetMode {
            mode: *mode,
            discard,
        });
        if s.fail_set_mode {
            return Err(io::ErrorKind::Other.into());
        }
        s.mode = *mode;
        if discard {
            s.arrived();
            s.queue.clear();
        }
        Ok(())
    }

    fn discard_input(&mut self) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        s.log.push(Op::Discard);
        if s.fail_discard {
            return Err(io::ErrorKind::Other.into());
        }
        s.arrived();
        s.queue.clear();
        if let Some(typed) = s.after_discard.pop_front() {
            s.queue.extend(typed);
        }
        Ok(())
    }

    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited> {
        let mut s = self.0.borrow_mut();
        s.log.push(Op::Wait(timeout));
        if s.fail_wait {
            return Err(io::ErrorKind::Other.into());
        }
        // With no input left or on its way in time, a wait with a
        // limit times out (and the clock has moved by the limit), and
        // a wait without one sees the end of input.
        if s.sleep(timeout) || timeout.is_none() {
            Ok(Waited::Ready)
        } else {
            Ok(Waited::TimedOut)
        }
    }

    fn now(&mut self) -> Instant {
        let s = self.0.borrow();
        s.base + s.now
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut s = self.0.borrow_mut();
        s.log.push(Op::Read);
        // A read waits for input on its way; with none, it is the end.
        s.sleep(None);
        let Some(mut chunk) = s.queue.pop_front() else {
            return Ok(0);
        };
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        if n < chunk.len() {
            let rest = chunk.split_off(n);
            s.queue.push_front(rest);
        }
        Ok(n)
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        if s.fail_write {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        s.log.push(Op::Write(bytes.to_vec()));
        Ok(())
    }

    fn size(&mut self) -> Option<Size> {
        let mut s = self.0.borrow_mut();
        s.log.push(Op::Size);
        if let Some(next) = s.sizes.pop_front() {
            s.size = Some(next);
        }
        s.size
    }

    fn arm(&mut self, saved: &u32) {
        self.0.borrow_mut().log.push(Op::Arm(*saved));
    }

    fn disarm(&mut self) {
        self.0.borrow_mut().log.push(Op::Disarm);
    }
}

/// Every event of `term` up to the first time-out or the end of input
/// (which is the last item).
pub fn drain<D: Device>(term: &mut Term<D>) -> Vec<Event> {
    let mut out = Vec::new();
    loop {
        let e = term.next_event(Some(Duration::from_secs(1))).unwrap();
        let end = matches!(e, Event::Timeout | Event::Closed);
        out.push(e);
        if end {
            return out;
        }
    }
}

/// The keys read from `chunks`, each chunk being what one read(2)
/// gives; anything that is not a key (a paste) fails the test.
pub fn keys_of(chunks: &[&[u8]]) -> Vec<Key> {
    let (dev, shared) = fake(&[]);
    let mut term = Term::enter(dev).unwrap();
    // `enter` drops the input typed before it; the script comes after.
    shared
        .borrow_mut()
        .queue
        .extend(chunks.iter().map(|c| c.to_vec()));
    let mut events = drain(&mut term);
    assert_eq!(events.pop(), Some(Event::Timeout));
    events
        .into_iter()
        .map(|e| match e {
            Event::Key(k) => k,
            other => panic!("not a key: {other:?}"),
        })
        .collect()
}

/// `bytes` given one byte per read.
pub fn keys_of_bytewise(bytes: &[u8]) -> Vec<Key> {
    let chunks: Vec<&[u8]> = bytes.chunks(1).collect();
    keys_of(&chunks)
}

/// All the bytes written to the scripted terminal.
pub fn written(shared: &Rc<RefCell<Shared>>) -> Vec<u8> {
    shared
        .borrow()
        .log
        .iter()
        .filter_map(|op| match op {
            Op::Write(b) => Some(b.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn dependencies_stay_small() {
    let manifest: toml::Table = toml::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
        )
        .unwrap(),
    )
    .unwrap();
    let deps: Vec<&String> = manifest["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(deps, ["pezate-i18n", "pezate-render", "rustix"]);
}

#[test]
fn the_source_reads_no_buffered_standard_input() {
    // The reader and the question read the terminal's descriptor with
    // read(2); a buffer of the standard library would keep bytes that
    // tcflush cannot reach.
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for name in ["lib.rs", "device.rs", "keys.rs", "term.rs", "text.rs"] {
        let text = std::fs::read_to_string(src.join(name)).unwrap();
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for banned in ["BufRead", "BufReader", "io::Read", "Stdin"] {
            assert!(!code.contains(banned), "{name} uses {banned}");
        }
        if name != "device.rs" {
            assert!(!code.contains("stdin"), "{name} names stdin");
        }
    }
    // device.rs names stdin once, to duplicate its descriptor.
    let device = std::fs::read_to_string(src.join("device.rs")).unwrap();
    assert_eq!(device.matches("io::stdin()").count(), 1);
}
