// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `/usr/libexec/pezate/pezate-setup-root <lang>`: run by root through
//! `sudo -k --`, started by the `pezate` entry point. See the library
//! documentation. Refusals go to stderr as `pezate-setup-root: refused:
//! <code>`, a stop of the front as `pezate-setup-root: setup stopped:
//! <reason>` (after `ai_refused`, the line of
//! `pezate_setup_root::aistop::stopped_line` instead; followed by `pezate-setup-root: also refused: <code>` when
//! the launcher had refused too), then
//! `pezate_setup_root::last_lines::NOTHING_SAVED_LINE` and
//! `pezate_setup_root::last_lines::HAND_LINE` (except when a
//! configuration already exists); the exit status tells the codes apart
//! (`pezate_setup_root::CODES`). After a successful setup the process has
//! become `pezate-config-apply --from-setup`, whose status is the final
//! one.

use std::io::Write;
use std::process::ExitCode;

use pezate_setup_root::flow::run;
use pezate_setup_root::real::RealHost;
use pezate_setup_root::Paths;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut host = RealHost::new(Paths::production());
    let end = run(&mut host, &args);
    let mut err = std::io::stderr().lock();
    // The stop or refused line(s), then, as nothing was handed off, the
    // line that nothing of the setup was saved (last_lines).
    // In the language of the checked argv (English before the check):
    // the held reasons are shown already, the rest is translated here.
    let lang = host.lang();
    for line in pezate_setup_root::last_lines::lines(&end, host.key_kept(), host.reasons()) {
        let _ = writeln!(err, "{}", pezate_setup_root::texts::shown(lang, &line));
    }
    ExitCode::from(end.exit_code())
}
