// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A scripted terminal, for tests only (the `fake` feature).
//!
//! The script is what a person does, in order ([`Step`]). A step is
//! taken when the program waits for input and nothing is left to read.
//! Input the program drops (`tcflush`) is gone, as on a terminal.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use pezate_term::{Device, Size, Waited};

/// The modes of the scripted terminal before the full-screen mode.
pub const COOKED: u32 = 7;
/// The bit [`Device::raw`] adds.
pub const RAW: u32 = 0x100;

/// One thing a person does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Type these bytes once the program waits: what one read gives.
    /// The clock moves on a second first (over as many waits of the
    /// program as that takes), so an Enter is a key press of its own.
    Type(Vec<u8>),
    /// These bytes were typed before the program asked: they are in
    /// the terminal's queue already, and are dropped when the program
    /// drops its input. A program that does not drop it reads them.
    Ahead(Vec<u8>),
    /// Type these bytes right behind what was read before (no time
    /// passes): text streaming in, or a key held down.
    Fast(Vec<u8>),
    /// Change the size of the terminal.
    Resize(Size),
    /// Let this much time pass with no input.
    Idle(Duration),
}

/// The keys of a script, by name.
pub mod key {
    /// Enter.
    pub const ENTER: &[u8] = b"\r";
    /// Space.
    pub const SPACE: &[u8] = b" ";
    /// Arrow up.
    pub const UP: &[u8] = b"\x1b[A";
    /// Arrow down.
    pub const DOWN: &[u8] = b"\x1b[B";
    /// Page down.
    pub const PAGE_DOWN: &[u8] = b"\x1b[6~";
    /// Page up.
    pub const PAGE_UP: &[u8] = b"\x1b[5~";
    /// End.
    pub const END: &[u8] = b"\x1b[F";
    /// F1.
    pub const F1: &[u8] = b"\x1bOP";
    /// Ctrl-C.
    pub const CTRL_C: &[u8] = b"\x03";
    /// Backspace.
    pub const BACKSPACE: &[u8] = b"\x7f";
}

/// `text` as a bracketed paste.
pub fn paste(text: &str) -> Vec<u8> {
    format!("\x1b[200~{text}\x1b[201~").into_bytes()
}

/// The state of the scripted terminal, shared with the test.
#[derive(Debug)]
pub struct Shared {
    /// What the person does next.
    pub script: VecDeque<Step>,
    /// Received and not read: one item is what one read gives.
    pub queue: VecDeque<Vec<u8>>,
    /// Everything written.
    pub out: Vec<u8>,
    /// The modes now.
    pub mode: u32,
    /// The size now.
    pub size: Option<Size>,
    /// How often the input was dropped.
    pub discards: usize,
    /// How much had been written ([`Shared::out`]) each time the input
    /// was dropped: tells whether a page was drawn before the drop.
    pub discarded_at: Vec<usize>,
    /// The scripted clock, from `base`.
    pub now: Duration,
    /// Where the clock starts.
    pub base: Instant,
    /// How much of the second before the next [`Step::Type`] passed
    /// in waits that ended before it.
    pub waited: Duration,
}

/// A scripted terminal.
pub struct Fake(pub Rc<RefCell<Shared>>);

/// A scripted terminal of 80x24 and the state the test keeps.
pub fn fake(script: Vec<Step>) -> (Fake, Rc<RefCell<Shared>>) {
    let shared = Rc::new(RefCell::new(Shared {
        script: script.into(),
        queue: VecDeque::new(),
        out: Vec::new(),
        mode: COOKED,
        size: Some(Size { cols: 80, rows: 24 }),
        discards: 0,
        discarded_at: Vec::new(),
        now: Duration::ZERO,
        base: Instant::now(),
        waited: Duration::ZERO,
    }));
    (Fake(shared.clone()), shared)
}

/// A script that types each of `keys` as a key press of its own.
pub fn typed(keys: &[&[u8]]) -> Vec<Step> {
    keys.iter().map(|k| Step::Type(k.to_vec())).collect()
}

impl Shared {
    /// Take steps until something can be read; `false` when `limit`
    /// passed first. At the end of the script the terminal is gone:
    /// the read that follows gives the end of input.
    fn step(&mut self, limit: Option<Duration>) -> bool {
        let mut left = limit;
        loop {
            if !self.queue.is_empty() {
                return true;
            }
            let wait = match self.script.front() {
                None => return true,
                Some(Step::Type(_)) => Duration::from_secs(1).saturating_sub(self.waited),
                Some(Step::Idle(d)) => *d,
                Some(_) => Duration::ZERO,
            };
            if let Some(l) = left {
                if wait > l {
                    self.now += l;
                    match self.script.front_mut() {
                        Some(Step::Idle(d)) => *d -= l,
                        Some(Step::Type(_)) => self.waited += l,
                        _ => {}
                    }
                    return false;
                }
                left = Some(l - wait);
            }
            self.now += wait;
            match self.script.pop_front() {
                Some(Step::Type(b)) => {
                    self.waited = Duration::ZERO;
                    self.queue.push_back(b);
                }
                Some(Step::Ahead(b) | Step::Fast(b)) => self.queue.push_back(b),
                Some(Step::Resize(s)) => {
                    self.size = Some(s);
                    // A caller that looks at the size before it waits
                    // again sees the change.
                    return false;
                }
                Some(Step::Idle(_)) | None => {}
            }
        }
    }

    /// The rows of the last screen drawn in full-screen mode, without
    /// the spaces at their ends.
    pub fn screen(&self) -> Vec<String> {
        let text = String::from_utf8_lossy(&self.out);
        let mut rows: Vec<String> = Vec::new();
        let mut row = 0usize;
        let mut on = false;
        let mut rest = text.as_ref();
        while let Some(i) = rest.find('\x1b') {
            if on {
                put(&mut rows, row, &rest[..i]);
            }
            rest = &rest[i + 1..];
            let Some(after) = rest.strip_prefix('[') else {
                // ESC and one more character, or ESC ( B.
                let skip = if rest.starts_with('(') { 2 } else { 1 };
                rest = rest.get(skip..).unwrap_or("");
                continue;
            };
            let end = after
                .find(|c: char| ('\u{40}'..='\u{7e}').contains(&c))
                .unwrap_or(after.len().saturating_sub(1));
            let (params, fin) = (&after[..end], after[end..].chars().next());
            rest = after.get(end + 1..).unwrap_or("");
            match fin {
                Some('H') => {
                    let r = params
                        .split(';')
                        .next()
                        .and_then(|n| n.parse::<usize>().ok());
                    row = r.unwrap_or(1).saturating_sub(1);
                }
                Some('K') => {
                    if let Some(r) = rows.get_mut(row) {
                        r.clear();
                    }
                }
                Some('h') if params == "?1049" => on = true,
                // Leaving the alternate screen: the screen is gone.
                Some('l') if params == "?1049" => {
                    on = false;
                    rows.clear();
                }
                _ => {}
            }
        }
        rows.iter().map(|r| r.trim_end().to_string()).collect()
    }

    /// The last screen as one text.
    pub fn screen_text(&self) -> String {
        self.screen().join("\n")
    }

    /// Everything written, without the control sequences: every screen
    /// drawn and every line of the line form, in order.
    pub fn plain(&self) -> String {
        let text = String::from_utf8_lossy(&self.out);
        let mut out = String::new();
        let mut rest = text.as_ref();
        while let Some(i) = rest.find('\x1b') {
            out.push_str(&rest[..i]);
            rest = &rest[i + 1..];
            if let Some(after) = rest.strip_prefix('[') {
                let end = after
                    .find(|c: char| ('\u{40}'..='\u{7e}').contains(&c))
                    .unwrap_or(after.len().saturating_sub(1));
                // A row starts, or the full screen is left.
                if after[end..].starts_with('H') || &after[..=end.min(after.len() - 1)] == "?1049l"
                {
                    out.push('\n');
                }
                rest = after.get(end + 1..).unwrap_or("");
            } else {
                let skip = if rest.starts_with('(') { 2 } else { 1 };
                rest = rest.get(skip..).unwrap_or("");
            }
        }
        out.push_str(rest);
        out.replace('\u{f}', "")
    }

    /// What was written after the full-screen mode was left for the
    /// last time: the line form.
    pub fn after_leaving(&self) -> String {
        let text = String::from_utf8_lossy(&self.out);
        let reset = String::from_utf8_lossy(pezate_term::TERMINAL_RESET).into_owned();
        match text.rfind(&reset) {
            Some(i) => text[i + reset.len()..].to_string(),
            None => String::new(),
        }
    }
}

fn put(rows: &mut Vec<String>, row: usize, text: &str) {
    if text.is_empty() {
        return;
    }
    while rows.len() <= row {
        rows.push(String::new());
    }
    rows[row].push_str(text);
}

impl Device for Fake {
    type Mode = u32;

    fn mode(&mut self) -> io::Result<u32> {
        Ok(self.0.borrow().mode)
    }

    fn raw(mode: &u32) -> u32 {
        mode | RAW
    }

    fn set_mode(&mut self, mode: &u32, discard: bool) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        s.mode = *mode;
        if discard {
            s.drop_input();
        }
        Ok(())
    }

    fn discard_input(&mut self) -> io::Result<()> {
        self.0.borrow_mut().drop_input();
        Ok(())
    }

    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited> {
        if self.0.borrow_mut().step(timeout) {
            Ok(Waited::Ready)
        } else {
            Ok(Waited::TimedOut)
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut s = self.0.borrow_mut();
        while s.queue.is_empty() && !s.script.is_empty() {
            s.step(None);
        }
        let Some(mut bytes) = s.queue.pop_front() else {
            return Ok(0);
        };
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        if n < bytes.len() {
            s.queue.push_front(bytes.split_off(n));
        }
        Ok(n)
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.borrow_mut().out.extend_from_slice(bytes);
        Ok(())
    }

    fn size(&mut self) -> Option<Size> {
        self.0.borrow().size
    }

    fn now(&mut self) -> Instant {
        let s = self.0.borrow();
        s.base + s.now
    }
}

impl Shared {
    fn drop_input(&mut self) {
        self.discards += 1;
        self.discarded_at.push(self.out.len());
        self.queue.clear();
        while matches!(self.script.front(), Some(Step::Ahead(_))) {
            self.script.pop_front();
        }
    }
}
