// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The texts of `pezate status` and `pezate list` that the built-in
//! translation tables (`pezate-i18n`, keys under `status.`) hold.
//!
//! English is the master and is what both commands print: they have no
//! language setting yet. The tables carry the translations so that the
//! texts are ready when one is added; the tests check that each of the
//! six tables has exactly these keys.

/// The line that stands for the `superseded` procedures that `status`
/// and `list` (without `--state`) leave out; `{n}` is their number.
pub const SUPERSEDED_HIDDEN: &str = "superseded: {n} (pezate list --state superseded)";

/// The same for the `expired` procedures (expired by their state, or
/// shown so because their expiry time has passed); `{m}` is their number.
pub const EXPIRED_HIDDEN: &str = "expired: {m} (pezate list --state expired)";

/// The same when both kinds were left out.
pub const BOTH_HIDDEN: &str = "superseded: {n}, expired: {m} (pezate list --state <state>)";

/// The line after `kernel_notices_skipped`: why the collector left the
/// kernel's notices out; `{n}` is the most CVEs one feed record may hold
/// ([`KERNEL_CVE_LIMIT`]). The planner checks the kernel only against
/// the notices read, so the CVEs of a skipped notice are not checked and
/// plans may miss kernel fixes; the line says so and where to look.
pub const KERNEL_CVES_LIMIT: &str = "pezate skipped the kernel's security notices this time \
     because they list more CVEs than pezate reads at once ({n}), so plans may miss kernel \
     fixes; check your distribution's security notices for the kernel.";

/// The line after `Last scan: ...` when the scanner's unit is at its
/// start limit (`start-limit-hit`, systemd.unit(5) `StartLimitBurst=`):
/// what happened and how to start it again. The unit is written out (a
/// placeholder could not match a value with a dot at the end of the
/// sentence); the tests check that it is [`super::units::SCAN_UNIT`].
pub const SCAN_START_LIMIT: &str = "The scanner was started too often in a short time, so \
     systemd stopped starting it for now. It starts again at the next timer; to start it now, \
     run sudo systemctl reset-failed pezate-scan.service and sudo systemctl start \
     pezate-scan.service.";

/// The sentence for a plan that failed and that pezate set to roll back
/// to its snapshot, while the reboot that finishes the rollback is
/// awaited (`awaiting_reboot` with a failure code): what happened, the
/// command to run next, and what pezate does after the reboot (the
/// `host_rolled_back_not_applying` warning of `status` then says how to
/// bring the server back to its normal layout). `{failure}` is the
/// failure's code, then `: ` and its reason ([`failure_reason`], without
/// its final full stop) when there is one ([`failed_rolled_back`]).
///
/// What it claims (an assumption is written on the side where the
/// person loses data):
/// - measured: the plan failed with that code, and the executor reports
///   `awaiting_reboot`;
/// - decided: the switch to the snapshot takes effect at the next boot
///   (only the snapshot backend waits for a reboot; a diff backup
///   restores at once and never reaches `awaiting_reboot`), so until the
///   reboot the server still runs the failed change. It does not say
///   the packages are back: before the reboot they are not;
/// - decided: after the reboot pezate pauses on a rolled-back server.
pub const FAILED_ROLLED_BACK: &str = "The plan failed ({failure}) and pezate set this server \
     to go back to the snapshot taken before the plan at the next reboot. Until then, the \
     server still runs the failed change. To finish the rollback, reboot: sudo systemctl \
     reboot. Then run pezate status. After the reboot, pezate pauses on this server: this \
     version does not apply plans on a server that has been rolled back. pezate status says \
     how to bring the server back to its normal layout.";

/// The executor's failure code when PackageKit could not download the
/// packages (`pezate-exec-host`'s code for PackageKit's download errors).
pub const PK_DOWNLOAD_FAILED_CODE: &str = "pk_download_failed";

/// The reason of [`PK_DOWNLOAD_FAILED_CODE`], in one sentence.
pub const PK_DOWNLOAD_FAILED: &str = "PackageKit could not download the packages (for \
     example, PackageKit treats this server as offline when it has no default network \
     route).";

/// The one-sentence reason of a failure code, when there is one.
pub fn failure_reason(code: &str) -> Option<&'static str> {
    match code {
        PK_DOWNLOAD_FAILED_CODE => Some(PK_DOWNLOAD_FAILED),
        _ => None,
    }
}

/// [`FAILED_ROLLED_BACK`] for the failure `code` (escaped here).
pub fn failed_rolled_back(code: &str) -> String {
    let code = pezate_render::ident(code);
    let failure = match failure_reason(&code) {
        Some(r) => format!("{code}: {}", r.strip_suffix('.').unwrap_or(r)),
        None => code,
    };
    pezate_i18n::subst(FAILED_ROLLED_BACK, &[("failure", &failure)])
}

/// The line `status` prints while the first fill of the vulnerability
/// sources goes on and the collector has not written its status file
/// yet ([`super::collector::first_fill_started_line`]): when the
/// fetcher's series of runs started (`{time}`, UTC), that no count is
/// known yet, and that a first fill takes hours. It is
/// [`pezate_plan_model::collect_status::first_fill_line`] with that one
/// part (a test keeps them the same), and gives no time for the end.
pub const FIRST_FILL_STARTED: &str = "First fill of the vulnerability sources: started {time}; \
     reading the first source. The first fill usually takes 2 to 3 hours (mostly downloading).";

/// [`FIRST_FILL_STARTED`] for the start `time` (escaped here).
pub fn first_fill_started(time: &str) -> String {
    pezate_i18n::subst(FIRST_FILL_STARTED, &[("time", &pezate_render::ident(time))])
}

/// The key and English text of each line.
pub const KEYED: &[(&str, &str)] = &[
    ("status.superseded_hidden", SUPERSEDED_HIDDEN),
    ("status.expired_hidden", EXPIRED_HIDDEN),
    ("status.both_hidden", BOTH_HIDDEN),
    ("status.kernel_cves_limit", KERNEL_CVES_LIMIT),
    ("status.scan_start_limit", SCAN_START_LIMIT),
    ("status.failed_rolled_back", FAILED_ROLLED_BACK),
    ("status.pk_download_failed", PK_DOWNLOAD_FAILED),
    ("status.first_fill_started", FIRST_FILL_STARTED),
];

/// The ASCII texts each translation keeps as they are.
pub const VERBATIM: &[&str] = &[
    "pezate list --state superseded",
    "pezate list --state expired",
    "pezate list --state <state>",
    "sudo systemctl reset-failed pezate-scan.service",
    "sudo systemctl start pezate-scan.service",
    "sudo systemctl reboot",
    "pezate status",
    "PackageKit",
];

/// [`SCAN_START_LIMIT`], the line `status` prints.
pub fn scan_start_limit() -> String {
    SCAN_START_LIMIT.to_string()
}

/// The most CVEs one feed record may hold, above which the collector
/// skips a notice as `too_many_cves`: the collector's
/// `pezate_plan_model::feed::MAX_RECORD_CVES` (checked by the tests; the
/// feed format is not linked into this binary).
pub const KERNEL_CVE_LIMIT: usize = 1024;

/// [`KERNEL_CVES_LIMIT`] with the real limit.
pub fn kernel_cves_limit() -> String {
    pezate_i18n::subst(KERNEL_CVES_LIMIT, &[("n", &KERNEL_CVE_LIMIT.to_string())])
}

/// [`SUPERSEDED_HIDDEN`] for `n` procedures.
pub fn superseded_hidden(n: usize) -> String {
    pezate_i18n::subst(SUPERSEDED_HIDDEN, &[("n", &n.to_string())])
}

/// The one line for `superseded` superseded and `expired` expired
/// procedures left out: only the kinds that are not zero, so with one
/// kind the command names its state; `None` when none was left out.
pub fn hidden_line(superseded: usize, expired: usize) -> Option<String> {
    let (n, m) = (superseded.to_string(), expired.to_string());
    match (superseded, expired) {
        (0, 0) => None,
        (_, 0) => Some(superseded_hidden(superseded)),
        (0, _) => Some(pezate_i18n::subst(EXPIRED_HIDDEN, &[("m", &m)])),
        _ => Some(pezate_i18n::subst(BOTH_HIDDEN, &[("n", &n), ("m", &m)])),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use pezate_i18n::Lang;

    const TRANSLATED: [Lang; 6] = [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko];

    /// Each of the six tables has exactly the `status.` keys, with the
    /// same placeholders and commands.
    #[test]
    fn every_language_has_exactly_the_status_keys() {
        let errors = pezate_i18n::check_keyed("status.", KEYED, VERBATIM);
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// Every text is translated, and a printed English line is matched
    /// by its template, the number kept.
    #[test]
    fn every_text_is_translated() {
        let line = superseded_hidden(28);
        assert_eq!(line, "superseded: 28 (pezate list --state superseded)");
        for lang in TRANSLATED {
            for (key, english) in KEYED {
                assert_ne!(pezate_i18n::tr(lang, key, english), *english, "{lang:?}");
            }
            let shown = pezate_i18n::tr_line(lang, KEYED, &line);
            assert_ne!(shown, line, "{lang:?}");
            assert!(shown.contains("28"), "{lang:?}: {shown}");
            assert!(shown.contains("pezate list --state superseded"), "{lang:?}");
            let k = pezate_i18n::tr_line(lang, KEYED, &kernel_cves_limit());
            assert_ne!(k, kernel_cves_limit(), "{lang:?}");
            assert!(k.contains("1024") && k.contains("CVE"), "{lang:?}: {k}");
        }
        assert_eq!(
            kernel_cves_limit(),
            "pezate skipped the kernel's security notices this time because they list more \
             CVEs than pezate reads at once (1024), so plans may miss kernel fixes; check your \
             distribution's security notices for the kernel."
        );
        assert_eq!(pezate_plan_model::feed::MAX_RECORD_CVES, KERNEL_CVE_LIMIT);
        assert_eq!(
            scan_start_limit(),
            "The scanner was started too often in a short time, so systemd stopped starting \
             it for now. It starts again at the next timer; to start it now, run sudo \
             systemctl reset-failed pezate-scan.service and sudo systemctl start \
             pezate-scan.service."
        );
        let unit = super::super::units::SCAN_UNIT;
        for c in [
            format!("sudo systemctl reset-failed {unit} "),
            format!("sudo systemctl start {unit}."),
        ] {
            assert!(SCAN_START_LIMIT.contains(&c), "{c}");
        }
        for lang in TRANSLATED {
            let t = pezate_i18n::tr_line(lang, KEYED, &scan_start_limit());
            assert_ne!(t, scan_start_limit(), "{lang:?}");
            for c in [
                "sudo systemctl reset-failed pezate-scan.service",
                "sudo systemctl start pezate-scan.service",
            ] {
                assert!(t.contains(c), "{lang:?}: {t}");
            }
        }
        // The sentence after a failure and a rollback, with the reason
        // of a known code, and without one for another code.
        let pk = failed_rolled_back("pk_download_failed");
        assert!(
            pk.starts_with(
                "The plan failed (pk_download_failed: PackageKit could not download the \
                 packages (for example, PackageKit treats this server as offline when it has \
                 no default network route)) and pezate set this server to go back to the \
                 snapshot taken before the plan at the next reboot. Until then, the server \
                 still runs the failed change."
            ),
            "{pk}"
        );
        assert!(pk.contains(" To finish the rollback, reboot: sudo systemctl reboot. Then run pezate status. After the reboot, pezate pauses on this server:"));
        let other = failed_rolled_back("step_failed");
        assert!(
            other.starts_with("The plan failed (step_failed) and pezate"),
            "{other}"
        );
        assert!(!failed_rolled_back("x\u{1b}[2J").contains('\u{1b}'));
        for lang in TRANSLATED {
            for l in [&pk, &other] {
                let t = pezate_i18n::tr_line(lang, KEYED, l);
                assert_ne!(&t, l, "{lang:?}");
                assert!(t.contains("sudo systemctl reboot"), "{lang:?}: {t}");
            }
            let t = pezate_i18n::tr_line(lang, KEYED, PK_DOWNLOAD_FAILED);
            assert_ne!(t, PK_DOWNLOAD_FAILED, "{lang:?}");
        }
        // The first-fill line before the collector's first status file.
        let ff = first_fill_started("2026-12-20T03:00:00Z");
        assert_eq!(
            ff,
            pezate_plan_model::collect_status::first_fill_line(&[
                "started 2026-12-20T03:00:00Z; reading the first source".to_string()
            ])
        );
        assert_eq!(
            ff,
            "First fill of the vulnerability sources: started 2026-12-20T03:00:00Z; reading \
             the first source. The first fill usually takes 2 to 3 hours (mostly downloading)."
        );
        assert!(!first_fill_started("x\u{1b}[2J").contains('\u{1b}'));
        for lang in TRANSLATED {
            let t = pezate_i18n::tr_line(lang, KEYED, &ff);
            assert_ne!(t, ff, "{lang:?}");
            assert!(t.contains("2026-12-20T03:00:00Z"), "{lang:?}: {t}");
        }
        // The count line: only the kinds left out.
        assert_eq!(hidden_line(0, 0), None);
        let lines = [
            hidden_line(3, 0).unwrap(),
            hidden_line(0, 2).unwrap(),
            hidden_line(3, 2).unwrap(),
        ];
        assert_eq!(
            lines,
            [
                "superseded: 3 (pezate list --state superseded)",
                "expired: 2 (pezate list --state expired)",
                "superseded: 3, expired: 2 (pezate list --state <state>)",
            ]
        );
        for lang in TRANSLATED {
            for l in &lines {
                let t = pezate_i18n::tr_line(lang, KEYED, l);
                assert_ne!(&t, l, "{lang:?}");
            }
        }
    }
}
