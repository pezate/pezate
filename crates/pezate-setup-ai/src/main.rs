// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `/usr/libexec/pezate/pezate-setup-ai`: started by `pezate-setup-root`
//! only. See the library documentation. It writes exactly one answer
//! frame to the front and nothing anywhere else; the exit status is 0
//! (proposal written), 1 (refusal written) or 2 (nothing could be
//! written).

use std::os::fd::AsFd;
use std::process::ExitCode;

use pezate_setup_ai::call::{SystemClock, Transport};
use pezate_setup_ai::net::Https;
use pezate_setup_ai::pipe::{FIRST_BYTE_WAIT, REQUEST_TIMEOUT};
use pezate_setup_ai::{finish, harden, run, FdIo, RequestReader};

fn main() -> ExitCode {
    // First, before anything is read: not dumpable, no core file.
    let hardened = harden();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = RequestReader::new(
        stdin.as_fd(),
        std::time::Instant::now() + FIRST_BYTE_WAIT,
        REQUEST_TIMEOUT,
    );
    let mut output = FdIo(stdout.as_fd());
    let end = match hardened {
        Err(r) => finish(&mut output, Err(r)),
        Ok(()) => {
            let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
            let names: Vec<std::ffi::OsString> = std::env::vars_os().map(|(n, _)| n).collect();
            let mut connect = |e: &pezate_config::ai::Endpoint| {
                Https::new(e).map(|h| Box::new(h) as Box<dyn Transport>)
            };
            run(
                &mut input,
                &mut output,
                &args,
                &names,
                &mut connect,
                &mut SystemClock,
            )
        }
    };
    ExitCode::from(end.status())
}
