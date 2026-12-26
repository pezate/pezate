// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The launcher's last lines on standard error, when it returns (no
//! hand-off to `pezate-config-apply`, so nothing of the setup was
//! written).

use crate::flow::End;

/// Printed right after the launcher's stop or refused line(s) whenever
/// the setup ends before the hand-off to the root writer: nothing of the
/// setup was written to `/etc/pezate`. Not after [`End::AlreadyDone`]
/// (no setup ran; the line there says a configuration exists). After the
/// hand-off the process is `pezate-config-apply`, which prints its own
/// lines (and, after a write that was only partly done, its own text).
pub const NOTHING_SAVED_LINE: &str = "pezate did not change anything in /etc/pezate during this \
     setup, so there is nothing to remove or undo. Run pezate again to start over.";

/// Printed right after [`NOTHING_SAVED_LINE`]: where the way to configure
/// by hand is described.
pub const HAND_LINE: &str = "To configure pezate by hand instead, see pezate help.";

/// Printed after [`NOTHING_SAVED_LINE`] when this run made an approval
/// key with a passphrase and it stays ([`crate::flow::Host::set_key_kept`]):
/// the next run finds the pair and checks it (`ssh-keygen -y`, which asks
/// for its passphrase) instead of making one.
pub const KEY_KEPT_LINE: &str = "Your approval key stays in ~/.config/pezate; the next \
     run checks it and asks for its passphrase.";

/// The usage line printed after `refused: usage`.
pub const USAGE_LINE: &str =
    "usage: pezate-setup-root <en|zh|fr|de|es|ja|ko|other> (started by pezate)";

/// Every line the launcher prints on standard error for `end`, in order:
/// the approval key step's held lines (`reasons`, [`Host::say_reason`]),
/// the stop or refused line(s), then [`NOTHING_SAVED_LINE`],
/// [`HAND_LINE`] and, when `key_kept` (the approval key made in this run
/// stays), [`KEY_KEPT_LINE`].
///
/// [`Host::say_reason`]: crate::flow::Host::say_reason
pub fn lines(end: &End, key_kept: bool, reasons: &[String]) -> Vec<String> {
    let mut out = reasons.to_vec();
    match end {
        End::AlreadyDone => return out,
        End::Stopped(reason) => out.push(format!("pezate-setup-root: setup stopped: {reason}")),
        End::AiRefused(detail) => out.push(crate::aistop::stopped_line(*detail)),
        End::StoppedAfterRefusal(reason, code) => {
            out.push(format!("pezate-setup-root: setup stopped: {reason}"));
            out.push(format!("pezate-setup-root: also refused: {code}"));
        }
        End::Refused(code) => {
            out.push(format!("pezate-setup-root: refused: {code}"));
            if *code == "usage" {
                out.push(USAGE_LINE.to_string());
            }
        }
    }
    out.push(NOTHING_SAVED_LINE.to_string());
    out.push(HAND_LINE.to_string());
    if key_kept {
        out.push(KEY_KEPT_LINE.to_string());
    }
    out
}
