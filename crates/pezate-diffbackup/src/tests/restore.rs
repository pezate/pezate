// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The restore against the same temporary root, a fake dpkg that only
//! rewrites the status file (and a conffile) as dpkg(1) describes the
//! outcome of `-i` with `--force-confold`, and a fake journal. Every value
//! is synthetic; nothing here runs dpkg, apt or gpgv.

use super::*;
use crate::codes::{self, Group};
use crate::dpkg_run::{dpkg_command, DPKG, DPKG_ENV};
use crate::journal::{send_to, RestoreLine};
use crate::result::RestoreResult;

const CONF: &str = "etc/ssl/openssl.cnf";

impl Env {
    /// Save plan A, then leave the system as applying it would: the new
    /// version installed and the conffile as the new version ships it.
    fn applied() -> Env {
        let e = env();
        assert_eq!(e.go().code, "saved");
        e.dpkg.log.borrow_mut().clear();
        e.status(&[pkg("openssl", "1.0-2", "")]);
        write(&e.root.join(CONF), b"new conf\n", 0o644);
        // The re-install leaves the previous version installed.
        *e.dpkg.after.borrow_mut() = Some((
            e.o.dpkg_status.clone(),
            status_text(&[pkg("openssl", "1.0-1", "")]).into_bytes(),
        ));
        e
    }

    fn restore(&self) -> Outcome {
        self.go_raw(&["pezate-diffbackup", "restore", PLAN])
    }

    fn by_hand(&mut self) -> Outcome {
        self.caller = Caller {
            in_unit: false,
            uid: 0,
            tty: true,
            sudo_uid: Some("1000".into()),
        };
        self.go_raw(&["pezate-diffbackup", "restore", "--by-hand", PLAN])
    }

    fn restore_result(&self) -> RestoreResult {
        let p = self.o.result_dir.join(format!("{PLAN}.restore.result"));
        assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o640);
        serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
    }

    fn conf(&self) -> Vec<u8> {
        std::fs::read(self.root.join(CONF)).unwrap()
    }

    fn calls(&self) -> usize {
        self.dpkg.calls.borrow().len()
    }

    fn ledger_file(&self) -> PathBuf {
        self.plan_dir(PLAN).join("ledger.json")
    }

    fn edit_ledger(&self, f: impl FnOnce(&mut Ledger)) {
        let mut l = self.ledger(PLAN);
        f(&mut l);
        write(&self.ledger_file(), &l.to_bytes().unwrap(), 0o600);
    }

    fn journal_last(&self) -> (String, u8) {
        self.journal.0.borrow().last().cloned().unwrap()
    }
}

#[test]
fn restores_the_previous_deb_and_the_shipped_conffile() {
    let e = Env::applied();
    let saved = sha256_hex(&std::fs::read(e.ledger_file()).unwrap());
    let out = e.restore();
    assert_eq!(out.code, "restored", "{out:?}");
    assert_eq!(out.exit_code(), 0);
    let calls = e.dpkg.calls.borrow().clone();
    assert_eq!(calls, vec![vec![e.plan_dir(PLAN).join("debs/0.deb")]]);
    // The re-install ran with the front-end lock taken first.
    assert_eq!(e.dpkg.log.borrow().as_slice(), ["lock"]);
    assert_eq!(e.conf(), b"old conf\n");
    let m = std::fs::metadata(e.root.join(CONF)).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o644);
    let r = e.restore_result();
    assert_eq!(r.code, "restored");
    assert_eq!(
        (r.packages, r.conffiles_written, r.conffiles_kept),
        (1, 1, 0)
    );
    assert!(r.verified && r.journal && !r.by_hand && r.uid.is_none());
    assert_eq!(r.ledger_sha256.as_deref(), Some(saved.as_str()));
    let raw =
        std::fs::read_to_string(e.o.result_dir.join(format!("{PLAN}.restore.result"))).unwrap();
    assert!(!raw.contains("/etc") && !raw.contains(&sha256_hex(b"old conf\n")));
    let l = e.ledger(PLAN);
    assert!(l.diff_restore_begun.is_some() && l.restored_at.is_some());
    assert_eq!(l.restore_set, vec!["/etc/ssl/openssl.cnf".to_string()]);
    assert!(!l.open());
    assert_eq!(
        e.journal_last(),
        (
            format!(
                "pezate-diffbackup: restore plan_id={PLAN} outcome=restored by_hand=false \
                 packages=1 conffiles_kept=0"
            ),
            6
        )
    );
    // Once only.
    let again = e.restore();
    assert_eq!(
        (again.code, again.detail.as_deref()),
        ("diff_state_moved", Some("not_open"))
    );
    assert_eq!(e.calls(), 1);
    assert_eq!(e.journal_last().1, 3);
}

#[test]
fn a_conffile_edited_after_the_copy_is_left() {
    let e = Env::applied();
    write(&e.root.join(CONF), b"admin conf\n", 0o640);
    let out = e.restore();
    assert_eq!(out.code, "restored", "{out:?}");
    assert_eq!(out.words, vec!["conffile_edited_after_save"]);
    assert_eq!(e.conf(), b"admin conf\n");
    let r = e.restore_result();
    assert_eq!((r.conffiles_written, r.conffiles_kept), (0, 1));
    assert_eq!(r.words, vec!["conffile_edited_after_save".to_string()]);
    assert!(e.ledger(PLAN).restore_set.is_empty());
    assert!(e.journal_last().0.ends_with("conffiles_kept=1"));
    // The copied bytes still on disk: nothing to write.
    let e = Env::applied();
    write(&e.root.join(CONF), b"old conf\n", 0o644);
    assert_eq!(e.restore().code, "restored");
    let r = e.restore_result();
    assert_eq!((r.conffiles_written, r.conffiles_kept), (0, 0));
}

#[test]
fn nothing_changed_closes_without_writing() {
    let e = env();
    assert_eq!(e.go().code, "saved");
    write(&e.root.join(CONF), b"admin conf\n", 0o644);
    let out = e.restore();
    assert_eq!(out.code, "nothing_changed");
    assert_eq!(out.exit_code(), 0);
    assert_eq!(e.calls(), 0);
    assert_eq!(e.conf(), b"admin conf\n");
    let l = e.ledger(PLAN);
    assert_eq!(l.state, LedgerState::Closed);
    assert_eq!(l.closed_word.as_deref(), Some("nothing_changed"));
    assert!(l.diff_restore_begun.is_none());
    assert_eq!(e.restore().detail.as_deref(), Some("not_open"));
}

#[test]
fn only_the_newest_young_copy_is_taken() {
    let e = Env::applied();
    write(
        &e.o.store_dir.join("latest"),
        format!("{PLAN_B}\n").as_bytes(),
        0o600,
    );
    let out = e.restore();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("diff_state_moved", Some("not_latest"))
    );
    assert!(e.ledger(PLAN).open());
    assert!(e.restore_result().ledger_sha256.is_none());

    let mut e = Env::applied();
    e.now = NOW + RETAIN_SECS;
    let out = e.restore();
    assert_eq!(out.detail.as_deref(), Some("expired"));
    assert_eq!(e.ledger(PLAN).state, LedgerState::Closed);
    assert_eq!(e.calls(), 0);

    let mut e = Env::applied();
    e.now = NOW - 1;
    let out = e.restore();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("clock_invalid", Some("before_copy"))
    );
    assert!(e.ledger(PLAN).open());
}

#[test]
fn the_state_must_be_the_records() {
    // Another version.
    let e = Env::applied();
    e.status(&[pkg("openssl", "1.0-9", "")]);
    let out = e.restore();
    assert_eq!(out.detail.as_deref(), Some("state"));
    assert_eq!(e.ledger(PLAN).state, LedgerState::Closed);
    assert_eq!(e.calls(), 0);

    // A package outside the record changed.
    let e = Env::applied();
    e.status(&[pkg("openssl", "1.0-2", ""), pkg("curl", "7.0-1", "")]);
    let out = e.restore();
    assert_eq!(out.detail.as_deref(), Some("outside_ledger"));
    assert_eq!(out.names, vec!["outside_ledger: curl:amd64 none->7.0-1"]);
    assert_eq!(
        e.restore_result().names,
        vec!["outside_ledger: curl:amd64 none->7.0-1".to_string()]
    );
    assert_eq!(e.calls(), 0);
    assert_eq!(e.conf(), b"new conf\n");

    // Interrupted between the two versions: taken.
    let e = Env::applied();
    let half = status_text(&[pkg("openssl", "1.0-2", "")])
        .replace("install ok installed", "install reinstreq half-installed");
    write(&e.o.dpkg_status, half.as_bytes(), 0o644);
    assert_eq!(e.restore().code, "restored");

    // dpkg has records it did not merge.
    let e = Env::applied();
    write(&e.root.join("dpkg/updates/0001"), b"x", 0o644);
    let out = e.restore();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("status_unreadable", Some("dpkg_updates_pending"))
    );
    assert!(e.ledger(PLAN).open());
}

#[test]
fn a_record_naming_a_core_package_is_rejected() {
    let e = Env::applied();
    e.edit_ledger(|l| l.packages[0].name = "openssh-server".into());
    let out = e.restore();
    assert_eq!(out.code, "diff_ledger_rejected");
    assert_eq!(out.words, vec!["diff_core_package"]);
    assert_eq!(e.ledger(PLAN).state, LedgerState::Closed);
    assert_eq!(e.calls(), 0);

    // What dpkg says of the package now counts too.
    let e = Env::applied();
    e.status(&[pkg("openssl", "1.0-2", "Essential: yes\n")]);
    assert_eq!(e.restore().code, "diff_ledger_rejected");
}

#[test]
fn copies_and_signatures_are_checked_again() {
    let e = Env::applied();
    write(&e.plan_dir(PLAN).join("debs/0.deb"), b"other", 0o600);
    let out = e.restore();
    assert_eq!(out.code, "diff_copy_mismatch");
    assert!(e.ledger(PLAN).open());
    assert_eq!(e.calls(), 0);

    let e = Env::applied();
    write(&e.plan_dir(PLAN).join("conf/0"), b"other\n", 0o600);
    assert_eq!(e.restore().code, "diff_copy_mismatch");
    assert_eq!(e.calls(), 0);

    // The lists of now no longer have the previous version: the stored
    // index bytes, checked with the keyring of now, are used.
    let e = Env::applied();
    *e.lists.packages.borrow_mut() = stanza("openssl", "1.0-2", "");
    assert_eq!(e.restore().code, "restored");

    let e = Env::applied();
    *e.lists.packages.borrow_mut() = stanza("openssl", "1.0-2", "");
    e.lists.refuse_kept.set(true);
    let out = e.restore();
    assert_eq!(out.code, "diff_previous_deb_missing");
    assert!(e.ledger(PLAN).open());

    let e = Env::applied();
    *e.lists.fail.borrow_mut() = Some(Code::ListsUnreadable);
    let out = e.restore();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        (
            "diff_previous_deb_missing",
            Some("lists_unreadable:bad_filename")
        )
    );
    assert_eq!(e.calls(), 0);

    let mut e = Env::applied();
    e.busy = Some("lock-frontend");
    assert_eq!(e.restore().code, "busy");
    assert!(e.ledger(PLAN).open());
}

#[test]
fn an_open_conffile_directory_stops_before_dpkg() {
    let e = Env::applied();
    mode(&e.root.join("etc/ssl"), 0o777);
    let out = e.restore();
    assert_eq!(out.code, "conffile_path_changed");
    assert_eq!(e.calls(), 0);
    assert!(e.ledger(PLAN).diff_restore_begun.is_none());
    mode(&e.root.join("etc/ssl"), 0o755);
}

#[test]
fn a_stopped_restore_is_finished_by_hand_only() {
    let mut e = Env::applied();
    e.dpkg.fail.set(Some(InstallError::Failed));
    *e.dpkg.after.borrow_mut() = None;
    let out = e.restore();
    assert_eq!(out.code, "dpkg_failed");
    assert_eq!(codes::group(out.code), Group::MaybeChanged);
    assert!(e.ledger(PLAN).diff_restore_begun.is_some());
    // The unit refuses it now.
    let out = e.restore();
    assert_eq!(out.code, "diff_restore_incomplete");
    assert_eq!(e.calls(), 1);
    // By hand, even past the time limit.
    e.dpkg.fail.set(None);
    *e.dpkg.after.borrow_mut() = Some((
        e.o.dpkg_status.clone(),
        status_text(&[pkg("openssl", "1.0-1", "")]).into_bytes(),
    ));
    e.now = NOW + 30 * 86_400;
    let out = e.by_hand();
    assert_eq!(out.code, "restored", "{out:?}");
    assert_eq!(e.conf(), b"old conf\n");
    let r = e.restore_result();
    assert!(r.by_hand);
    assert_eq!((r.uid, r.sudo_uid.as_deref()), (Some(0), Some("1000")));
    let l = e.ledger(PLAN);
    assert_eq!(l.by_hand.as_ref().map(|b| b.uid), Some(0));
    assert!(e.journal_last().0.contains("by_hand=true"));

    // A timeout is reported as such.
    let e = Env::applied();
    e.dpkg.fail.set(Some(InstallError::Timeout));
    assert_eq!(e.restore().code, "timeout");
}

#[test]
fn the_state_after_dpkg_is_checked() {
    let e = Env::applied();
    *e.dpkg.after.borrow_mut() = None;
    let out = e.restore();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("diff_restore_incomplete", Some("after_packages"))
    );
    assert!(!e.restore_result().verified);
    let l = e.ledger(PLAN);
    assert!(l.diff_restore_begun.is_some() && l.restored_at.is_none());

    // dpkg replaced a conffile it should have kept.
    let e = Env::applied();
    write(&e.root.join(CONF), b"admin conf\n", 0o644);
    *e.dpkg.conf.borrow_mut() = Some((e.root.join(CONF), b"other\n".to_vec()));
    let out = e.restore();
    assert_eq!(out.detail.as_deref(), Some("after_conffiles"));
}

#[test]
fn by_hand_needs_root_a_terminal_and_no_unit() {
    for (in_unit, uid, tty, d) in [
        (true, 0, true, "in_unit"),
        (false, 1000, true, "uid"),
        (false, 0, false, "tty"),
    ] {
        let mut e = Env::applied();
        e.caller = Caller {
            in_unit,
            uid,
            tty,
            sudo_uid: None,
        };
        let out = e.go_raw(&["pezate-diffbackup", "restore", "--by-hand", PLAN]);
        assert_eq!(
            (out.code, out.detail.as_deref()),
            ("by_hand_refused", Some(d))
        );
        assert_eq!(e.calls(), 0);
        assert!(e.restore_result().by_hand);
        assert!(e.ledger(PLAN).open());
    }
    // A plan with no mark is restored with the usual checks.
    let mut e = Env::applied();
    assert_eq!(e.by_hand().code, "restored");
    // The unit's restore ignores who started it.
    let mut e = Env::applied();
    e.caller.in_unit = true;
    assert_eq!(e.restore().code, "restored");
}

#[test]
fn dpkg_gets_fixed_arguments_and_an_empty_environment() {
    let (prog, args) = dpkg_command(&[PathBuf::from("/var/lib/pezate-diffbackup/p/debs/0.deb")]);
    assert_eq!(prog, DPKG);
    assert!(prog.starts_with('/'));
    let args: Vec<String> = args.into_iter().map(|a| a.into_string().unwrap()).collect();
    assert_eq!(
        args,
        [
            "--force-downgrade",
            "--force-confold",
            "--force-confdef",
            "-i",
            "/var/lib/pezate-diffbackup/p/debs/0.deb"
        ]
    );
    let env: BTreeMap<&str, &str> = DPKG_ENV.iter().copied().collect();
    assert_eq!(env.len(), 4);
    assert_eq!(env["DPKG_FRONTEND_LOCKED"], "1");
    assert_eq!(env["DEBIAN_FRONTEND"], "noninteractive");
    assert!(!args.iter().any(|a| a.contains("by-hand")));
}

#[test]
fn the_journal_gets_one_datagram_of_fixed_fields() {
    let line = RestoreLine {
        plan_id: PLAN.into(),
        outcome: "restored",
        by_hand: false,
        packages: 2,
        conffiles_kept: 1,
    };
    let d = String::from_utf8(line.datagram(6).unwrap()).unwrap();
    assert_eq!(
        d,
        format!(
            "MESSAGE=pezate-diffbackup: restore plan_id={PLAN} outcome=restored by_hand=false \
             packages=2 conffiles_kept=1\nPRIORITY=6\nSYSLOG_IDENTIFIER=pezate-diffbackup\n\
             PEZATE_PLAN_ID={PLAN}\nPEZATE_OUTCOME=restored\n"
        )
    );
    let bad = RestoreLine {
        plan_id: "x\ny".into(),
        ..line.clone()
    };
    assert!(bad.datagram(6).is_none());
    // A real datagram socket in a temporary directory.
    let dir = std::env::temp_dir().join(format!("pezate-diffbackup-j-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("socket");
    let rx = std::os::unix::net::UnixDatagram::bind(&sock).unwrap();
    rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    assert!(send_to(&sock, &line, 6));
    let mut buf = vec![0u8; 4096];
    let n = rx.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], d.as_bytes());
    assert!(!send_to(&dir.join("none"), &line, 6));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn every_code_has_its_own_exit_status() {
    let mut seen = BTreeSet::new();
    for (c, n, g) in codes::CODES {
        assert!(*n == 0 || seen.insert(*n), "{c}");
        assert_eq!(*n == 0, *g == Group::Success, "{c}");
    }
    for c in [
        "restored",
        "diff_state_moved",
        "diff_ledger_rejected",
        "diff_copy_mismatch",
        "by_hand_refused",
        "diff_restore_incomplete",
        "dpkg_failed",
        "timeout",
        "conffile_path_changed",
    ] {
        assert_ne!(codes::exit_code(c), 1, "{c}");
    }
}

#[test]
fn a_boot_changed_since_the_copy_is_refused() {
    let e = Env::applied();
    // Something rebuilt a boot file after the copy (a hook the rules
    // did not see).
    mkdir(&e.root.join("boot"), 0o755);
    write(&e.root.join("boot/initrd.img-1"), b"rebuilt", 0o600);
    let out = e.restore();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("diff_state_moved", Some("boot_changed")),
        "{out:?}"
    );
    assert_eq!(e.calls(), 0);
    assert_eq!(
        e.ledger(PLAN).closed_word.as_deref(),
        Some("diff_state_moved")
    );
}

#[test]
fn an_esp_that_became_a_boot_source_is_refused() {
    let e = Env::applied();
    // A unified kernel image appeared on the ESP after the copy.
    mkdir(&e.root.join("efi/EFI/Linux"), 0o755);
    let out = e.restore();
    assert_eq!(
        (out.code, out.detail.as_deref()),
        ("diff_state_moved", Some("esp_entries")),
        "{out:?}"
    );
    assert_eq!(e.calls(), 0);
    assert_eq!(
        e.ledger(PLAN).closed_word.as_deref(),
        Some("diff_state_moved")
    );
}

#[test]
fn other_signers_than_recorded_leave_one_note() {
    // As saved: one good signature, no note.
    let e = Env::applied();
    let out = e.restore();
    assert_eq!(out.code, "restored");
    assert!(out.notes.is_empty(), "{out:?}");

    // The record names two signers; the lists of now have one.
    let two = |l: &mut Ledger| {
        for p in &mut l.packages {
            p.previous.origin.primary_fingerprints = vec!["D".repeat(40), "E".repeat(40)];
        }
    };
    let e = Env::applied();
    e.edit_ledger(two);
    let out = e.restore();
    assert_eq!(out.code, "restored", "{out:?}");
    assert_eq!(out.notes, [crate::restore::INRELEASE_SIGNERS_CHANGED]);
    assert!(out
        .journal_line()
        .ends_with(" notes=inrelease_signers_changed"));

    // The same through the stored index bytes checked with the keyring of
    // now.
    let e = Env::applied();
    e.edit_ledger(two);
    *e.lists.packages.borrow_mut() = stanza("openssl", "1.0-2", "");
    let out = e.restore();
    assert_eq!(out.code, "restored", "{out:?}");
    assert_eq!(out.notes, [crate::restore::INRELEASE_SIGNERS_CHANGED]);

    // Another single signer.
    let e = Env::applied();
    e.edit_ledger(|l| {
        for p in &mut l.packages {
            p.previous.origin.primary_fingerprint = "F".repeat(40);
        }
    });
    assert_eq!(
        e.restore().notes,
        [crate::restore::INRELEASE_SIGNERS_CHANGED]
    );
}
