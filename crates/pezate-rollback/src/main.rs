// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-rollback <plan_id>`: started only by the unit
//! `pezate-rollback@<plan_id>.service` (see the library documentation and
//! `packaging/systemd/pezate-rollback@.service` at the top of the
//! repository). Reads no environment variable.
//! Prints one journal line to stderr; exits with the status of its code.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pezate_rollback::{codes, CommandRunner, Options};

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let line = |s: String| {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{s}");
    };
    match pezate_rollback_host::accounts::my_uid() {
        Ok(0) => {}
        _ => {
            line("<3>pezate-rollback code=not_root".to_string());
            return ExitCode::from(codes::exit_code("not_root"));
        }
    }
    // A clock before 1970 is broken; refuse rather than date the record.
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        line("<3>pezate-rollback code=clock_invalid".to_string());
        return ExitCode::from(codes::exit_code("clock_invalid"));
    };
    let out = pezate_rollback::run(
        &args,
        &Options::production(),
        &mut pezate_rollback::connect_snapper,
        &mut CommandRunner,
        &mut pezate_rollback::boot::BootFiles::production(),
        now.as_secs(),
    );
    line(out.journal_line());
    ExitCode::from(out.exit_code())
}
