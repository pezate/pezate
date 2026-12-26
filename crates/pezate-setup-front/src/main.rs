// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `/usr/libexec/pezate/pezate-setup-front`: started by
//! `pezate-setup-root` only. See the library documentation. It writes to
//! the launcher, the AI part and the terminal it was given, nothing
//! else. The exit status is 0 (bundle sent), 1 (stop reason sent) or 2
//! (nothing could be sent).

use std::io;
use std::os::fd::AsFd;
use std::process::ExitCode;

use pezate_setup_front::flow::{self, Outcome};
use pezate_setup_front::frame;
use pezate_setup_front::real::{self, AiSocket, FdIo};
use pezate_setup_front::term::Tty;
use pezate_setup_front::texts::stop;

fn main() -> ExitCode {
    let started = std::time::Instant::now();
    // First, before anything is read: not dumpable, no core file. The
    // launcher starts the AI part only after /proc agrees.
    if real::harden().is_err() {
        return ExitCode::from(2);
    }
    let names: Vec<std::ffi::OsString> = std::env::vars_os().map(|(n, _)| n).collect();
    if std::env::args_os().len() > 1 || !real::env_ok(&names) {
        return ExitCode::from(2);
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = FdIo(stdout.as_fd());
    if frame::write_frame(&mut out, frame::DUMPABLE, frame::CTL_PROTOCOL.as_bytes()).is_err() {
        return ExitCode::from(2);
    }
    let outcome = match real::receive_hello(stdin.as_fd()) {
        Err(_) => Outcome::Stop(stop::PROTOCOL),
        Ok(hello) => match real::receive_rest(&mut FdIo(stdin.as_fd()), hello.language) {
            Err(_) => Outcome::Stop(stop::PROTOCOL),
            Ok(start) => {
                let front_end = started + pezate_setup_front::FRONT_DEADLINE;
                match Tty::new(hello.tty, front_end) {
                    Err(()) => Outcome::Stop(stop::PROTOCOL),
                    Ok(mut term) => {
                        let mut ai = AiSocket {
                            fd: hello.ai,
                            front_end,
                            answer_by: None,
                        };
                        flow::run(&start, &mut term, &mut ai)
                    }
                }
            }
        },
    };
    let detailed = match &outcome {
        Outcome::StopDetail(code, d) if stop::ALL.contains(code) && frame::stop_detail_ok(d) => {
            Some(format!("{code} {d}")).filter(|p| p.len() <= frame::STOP_MAX)
        }
        _ => None,
    };
    let (tag, payload, status) = match (&outcome, &detailed) {
        (Outcome::Bundle(b), _) => (frame::BUNDLE, b.as_ref(), 0),
        // Only a word of the closed list leaves the front, with, after an
        // AI refusal, the detail of the fixed form.
        (Outcome::StopDetail(..), Some(p)) => (frame::STOP, p.as_bytes(), 1),
        (Outcome::StopDetail(code, _), None) if stop::ALL.contains(code) => {
            (frame::STOP, code.as_bytes(), 1)
        }
        (Outcome::Stop(code), _) if stop::ALL.contains(code) => (frame::STOP, code.as_bytes(), 1),
        (Outcome::Stop(_) | Outcome::StopDetail(..), _) => {
            (frame::STOP, stop::PROTOCOL.as_bytes(), 1)
        }
    };
    match frame::write_frame(&mut out, tag, payload) {
        Ok(()) => ExitCode::from(status),
        Err(_) => ExitCode::from(2),
    }
}
