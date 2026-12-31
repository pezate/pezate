// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A test-only program over pezate-term, driven on a pseudo-terminal by
//! ci/tui/tui_drive.py. It is built by `cargo test` and `cargo build
//! --example`, never by the package builds (which build `--bins` only),
//! and is not shipped. It uses this crate and the standard library only:
//! no network, no root, no other pezate crate.
//!
//! ```text
//! term_probe --log <file> [--panic-after-enter] [--fail] [--confirm]
//! term_probe --tables
//! ```
//!
//! It enters the full-screen mode, draws three rows and writes one line
//! per event to `<file>` (`key <name>`, `paste <text>`, `resize CxR`,
//! `confirm yes|no`, then `end <name>`, `closed` or `failed`). `q`,
//! Ctrl+C, Ctrl+Z and Ctrl+\ end it (status 0). With `--fail`, `x` ends
//! it with an error (status 1). With `--panic-after-enter` it panics
//! right after the first drawing (status 101). With `--confirm`, `c`
//! gives the terminal back, asks a question in line form and takes the
//! terminal again. When the terminal cannot show the full-screen mode it
//! writes nothing to the terminal and ends with status 3. `--tables`
//! prints the bytes written on entering and on giving the terminal
//! back, in hex.

#![allow(clippy::panic)]

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use pezate_term::{can_full_screen, Device, Event, Key, Term, Text, Tty};
use pezate_term::{TERMINAL_ENTER, TERMINAL_RESET};

struct Opts {
    log: Option<String>,
    panic_after_enter: bool,
    fail: bool,
    confirm: bool,
    tables: bool,
}

fn parse() -> Option<Opts> {
    let mut o = Opts {
        log: None,
        panic_after_enter: false,
        fail: false,
        confirm: false,
        tables: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--log" => o.log = Some(args.next()?),
            "--panic-after-enter" => o.panic_after_enter = true,
            "--fail" => o.fail = true,
            "--confirm" => o.confirm = true,
            "--tables" => o.tables = true,
            _ => return None,
        }
    }
    (o.tables || o.log.is_some()).then_some(o)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn note(log: &mut File, line: &str) -> io::Result<()> {
    log.write_all(format!("{line}\n").as_bytes())
}

fn draw(term: &mut Term<Tty>, events: u64) -> io::Result<()> {
    let size = term.size().map_or_else(
        || "size unknown".to_string(),
        |s| format!("size {}x{}", s.cols, s.rows),
    );
    term.paint(
        &[
            Text::own("term_probe ready"),
            Text::own(&format!("events {events}")),
            Text::own(&size),
        ],
        None,
    )
}

enum End {
    Key(Key),
    Closed,
}

fn run(o: &Opts, log: &mut File) -> io::Result<End> {
    let mut term = Term::enter(Tty::stdio()?)?;
    let mut events = 0u64;
    draw(&mut term, events)?;
    if o.panic_after_enter {
        panic!("term_probe: panic after enter");
    }
    loop {
        match term.next_event(Some(Duration::from_millis(250)))? {
            Event::Timeout => continue,
            Event::Closed => {
                term.leave()?;
                return Ok(End::Closed);
            }
            Event::Resize(s) => note(log, &format!("resize {}x{}", s.cols, s.rows))?,
            Event::Paste(p) => {
                let shown: String = p.chars().flat_map(char::escape_default).collect();
                note(log, &format!("paste {shown}"))?;
            }
            Event::Key(k) => {
                note(log, &format!("key {k:?}"))?;
                match k {
                    Key::Char('q') | Key::Ctrl('c' | 'z' | '\\') => {
                        term.leave()?;
                        return Ok(End::Key(k));
                    }
                    Key::Char('x') if o.fail => {
                        return Err(io::Error::other("asked to fail"));
                    }
                    Key::Char('c') if o.confirm => {
                        let mut lent = term.hand_back()?;
                        let yes = lent.confirm("term_probe question");
                        note(log, if yes { "confirm yes" } else { "confirm no" })?;
                        term = lent.take_back()?;
                    }
                    _ => {}
                }
            }
        }
        events += 1;
        draw(&mut term, events)?;
    }
}

fn main() -> ExitCode {
    let Some(o) = parse() else {
        eprintln!(
            "usage: term_probe --log <file> [--panic-after-enter] [--fail] [--confirm] | --tables"
        );
        return ExitCode::from(2);
    };
    if o.tables {
        println!("enter {}", hex(TERMINAL_ENTER));
        println!("reset {}", hex(TERMINAL_RESET));
        return ExitCode::SUCCESS;
    }
    let Some(path) = o.log.as_deref() else {
        return ExitCode::from(2);
    };
    let mut log = match OpenOptions::new().create(true).append(true).open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("term_probe: cannot open the log: {e}");
            return ExitCode::from(2);
        }
    };
    let size = Tty::stdio().ok().and_then(|mut t| t.size());
    let term_var = std::env::var("TERM").ok();
    if !can_full_screen(term_var.as_deref(), size) {
        let _ = note(&mut log, "no full screen");
        return ExitCode::from(3);
    }
    // `run` gives the terminal back (by leaving, or by dropping the
    // terminal on an error) before anything is printed here.
    match run(&o, &mut log) {
        Ok(End::Key(k)) => {
            let _ = note(&mut log, &format!("end {k:?}"));
            ExitCode::SUCCESS
        }
        Ok(End::Closed) => {
            let _ = note(&mut log, "closed");
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = note(&mut log, "failed");
            eprintln!("term_probe: {e}");
            ExitCode::from(1)
        }
    }
}
