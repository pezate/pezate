// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `/usr/libexec/pezate/pezate-setup-lower <inspect|front|ai|draw|sweep>`:
//! started by `pezate-setup-root` only, already lowered to `pezate-setup`;
//! or `<keygen|keycheck|keypass>` and `keydrop <dev> <ino> <dev> <ino>`,
//! already lowered to the person who ran the setup.
//! See `pezate_setup_root::lower`. Prints nothing (its stderr is
//! `/dev/null`); the exit status is one of `lower::status`.

use std::process::ExitCode;

use pezate_setup_root::lower;
use pezate_setup_root::real::RealCreds;
use pezate_setup_root::Paths;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let term = std::env::var("TERM").ok();
    let mut creds = RealCreds::new(Paths::production());
    ExitCode::from(lower::main(&mut creds, &args, term.as_deref()))
}
