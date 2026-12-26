// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate-diffbackup save <plan_id>` and `restore <plan_id>`: started
//! only by the units `pezate-diffbackup-save@<plan_id>.service` and
//! `pezate-diffbackup-restore@<plan_id>.service`;
//! `restore --by-hand <plan_id>`: run by root from a terminal (see the
//! library documentation). The only environment variables read are
//! `INVOCATION_ID` and `SUDO_UID`, for the restore by hand, and
//! `JOURNAL_STREAM`, to know whether stderr is the journal. Prints one
//! line to stderr (and, by hand, the fixed sentences); exits with the
//! status of its code. The line carries its syslog priority prefix
//! (`<3>`, `<6>`) only when stderr is the journal
//! ([`pezate_diffbackup::stderr_line`]).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pezate_diffbackup::debfile::SystemDeb;
use pezate_diffbackup::dpkg_run::SystemDpkg;
use pezate_diffbackup::frontend::FcntlFrontend;
use pezate_diffbackup::index::{distro_of, SystemLists};
use pezate_diffbackup::journal::SocketJournal;
use pezate_diffbackup::{codes, Action, Caller, Deps, Options};

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let journal = pezate_diffbackup::stderr_is_journal(
        std::env::var_os("JOURNAL_STREAM").as_deref(),
        std::io::stderr(),
    );
    let line = |s: String| {
        let _ = writeln!(std::io::stderr(), "{s}");
    };
    let by_hand = matches!(
        pezate_diffbackup::parse_args(&args),
        Ok((Action::Restore { by_hand: true }, _))
    );
    // A refusal before the run: by hand, the same fixed sentences as
    // the run's own refusals.
    let stop = |code: &str| {
        if by_hand {
            line(pezate_diffbackup::NOTICE.to_string());
        }
        line(pezate_diffbackup::stderr_line(
            &format!("<3>pezate-diffbackup code={code}"),
            journal,
        ));
        if by_hand {
            line(pezate_diffbackup::BY_HAND_REFUSED_HINT.to_string());
        }
        ExitCode::from(codes::exit_code(code))
    };
    match pezate_rollback_host::accounts::my_uid() {
        Ok(0) => {}
        _ => return stop("not_root"),
    }
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return stop("clock_invalid");
    };
    let o = Options::production();
    let os = pezate_rollback_host::bootfiles::read_os_release(&o.root, 0).unwrap_or_default();
    let Some(distro) = distro_of(&os) else {
        return stop("config_invalid");
    };
    let lists = SystemLists {
        dir: PathBuf::from(pezate_apt_index::APT_LISTS_DIR),
        distro,
        run_dir: PathBuf::from(pezate_diffbackup::gpgv_home::RUN_DIR),
        passwd: o.passwd.clone(),
        group: o.group.clone(),
        plan_id: pezate_diffbackup::parse_args(&args).ok().map(|(_, id)| id),
    };
    let mut frontend = FcntlFrontend;
    if by_hand {
        line(pezate_diffbackup::NOTICE.to_string());
    }
    let deps = Deps {
        lists: &lists,
        deb: &SystemDeb,
        frontend: &mut frontend,
        installer: &SystemDpkg,
        journal: &SocketJournal,
        caller: Caller::of_process(),
    };
    let out = pezate_diffbackup::run(&args, &o, deps, now.as_secs());
    line(pezate_diffbackup::stderr_line(&out.journal_line(), journal));
    if by_hand {
        for n in &out.names {
            line(n.clone());
        }
        match codes::group(out.code) {
            _ if out.code == codes::RESTORED => line(pezate_diffbackup::ROLLED_BACK.to_string()),
            codes::Group::Success => {}
            codes::Group::MaybeChanged => {
                line(pezate_diffbackup::BY_HAND_INCOMPLETE_HINT.to_string())
            }
            _ => line(pezate_diffbackup::BY_HAND_REFUSED_HINT.to_string()),
        }
    }
    ExitCode::from(out.exit_code())
}
