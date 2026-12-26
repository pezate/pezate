# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra, conf,
# plan_state, plan_field, record_phase, record_status_warnings, sign_tty,
# snap_numbers, btrfs_bin and $OUT). Inside a disposable test VM only.
#
# k64: a configuration with [snapshot] retain_days above 7 (the case's
# pezate.toml says 14), which earlier versions accepted. The value is
# read as 7 with a warning, the executor starts as usual, and the root
# rollback helper still refuses a snapshot more than 7 days old: its
# window is fixed (pezate-rollback lib.rs MAX_AGE_SECS) and the
# configuration never widens it.
#
# Phase retain-window (after run; the plan must be done):
#   1. pezate-config-apply once more on the case's file, and the executor
#      that prepare restarted on it. Markers in after_retain_config:
#        config-apply:exit=<n>
#        config-apply-warning:<code>   each "pezate-config-apply: warning:
#                                      <code>: ..." line
#        config-apply-warning-text:retain_days_rounded   the line is the
#                                      fixed sentence (pezate-config-apply
#                                      lib.rs SNAPSHOT_WARNINGS)
#        config-apply-warning:value-shown   a warning line holds the
#                                      value written (it must not)
#        status-warning:<code>         pezate status --json (status-retain.json)
#        status-text:retain-days-rounded-line   pezate status, as a person
#                                      reads it, has the fixed line
#                                      (pezate-render heading.rs
#                                      RETAIN_DAYS_ROUNDED_HINT)
#        unit-active pezated-exec.service
#   2. The VM's clock moved CLOCK_ADVANCE_DAYS days ahead (this VM only,
#      NTP off), then a signed `pezate rollback <plan>` through a
#      pseudo-terminal (rollback.txt). Markers in after_rollback:
#        clock:advanced-days=<n>
#        manual-rollback:exit=<n>, manual-rollback:refused:<code> (the code
#        after "executor refused:"), manual-rollback:says:snapshot_too_old
#        (the code anywhere in its output)
#        snapper:unchanged | snapper:changed   the snapshot numbers
#        default:unchanged | default:changed   btrfs get-default
#        status-warning:<code>, unit-active pezated-exec.service
#      and, with SUBVOL_MARKS=yes, helper:<code> and helper:detail=<d>.
# The clock is not put back: the VM is thrown away after the case.

# The fixed lines, as the patched code writes them.
RW_APPLY_LINE='pezate-config-apply: warning: retain_days_rounded: [snapshot] retain_days is more than 7, so it is read as 7: pezate rolls back only to a snapshot at most 7 days old; write a value from 1 to 7'
RW_STATUS_LINE='Warning: retain_days_rounded: snapshot.retain_days is more than 7, so it is read as 7: pezate rolls back only to a snapshot at most 7 days old, and refuses an older one (snapshot_too_old). Write a value from 1 to 7 to clear this warning.'
RW_SAVE=$BASE/retain-window

phase_retain_window() {
    days=$(conf CLOCK_ADVANCE_DAYS)
    case $days in '' | *[!0-9]*) infra "CLOCK_ADVANCE_DAYS is not a number: $days" ;; esac
    s=$(plan_state)
    [ "$s" = done ] || infra "the plan was $s, not done, before retain-window"
    install -d -m 0700 "$RW_SAVE"

    # 1. The configuration as it is read.
    rc=0
    /usr/sbin/pezate-config-apply > "$OUT/retain-config-apply.txt" 2>&1 || rc=$?
    observe phase after_retain_config path-present "config-apply:exit=$rc"
    sed -n 's/^pezate-config-apply: warning: \([a-z0-9_]*\):.*/\1/p' "$OUT/retain-config-apply.txt" |
        while read -r c; do
            observe phase after_retain_config path-present "config-apply-warning:$c"
        done
    if grep -qxF "$RW_APPLY_LINE" "$OUT/retain-config-apply.txt"; then
        observe phase after_retain_config path-present "config-apply-warning-text:retain_days_rounded"
    fi
    if grep '^pezate-config-apply: warning: ' "$OUT/retain-config-apply.txt" | grep -q '14'; then
        observe phase after_retain_config path-present "config-apply-warning:value-shown"
    fi
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase after_retain_config unit-active pezated-exec.service
    fi
    record_status_warnings after_retain_config status-retain.json
    pezate status > "$OUT/status-retain.txt" 2>&1 || true
    if grep -qxF "$RW_STATUS_LINE" "$OUT/status-retain.txt"; then
        observe phase after_retain_config path-present "status-text:retain-days-rounded-line"
    fi
    record_phase after_retain_config "$(plan_state)"

    # 2. The clock past the helper's window, then the rollback by hand.
    timedatectl set-ntp false > /dev/null 2>&1 || true
    date -s "@$(( $(date +%s) + days * 86400 ))" > "$OUT/retain-date.txt" 2>&1 ||
        infra "cannot move the clock"
    observe phase after_rollback path-present "clock:advanced-days=$days"
    snap_numbers > "$RW_SAVE/snapper-before.txt" || infra "snapper list failed"
    cp "$RW_SAVE/snapper-before.txt" "$OUT/rollback-snapper-before.txt"
    b=$(btrfs_bin) || infra "no btrfs program"
    "$b" subvolume get-default / > "$RW_SAVE/default-before.txt" 2>&1 || infra "cannot read the default subvolume"
    rc=0
    sign_tty y pezate rollback "$PLAN_ID" --key "$KEY" \
        > "$OUT/rollback.txt" 2>&1 || rc=$?
    observe phase after_rollback path-present "manual-rollback:exit=$rc"
    code=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/rollback.txt" | head -n 1)
    [ -z "$code" ] || observe phase after_rollback path-present "manual-rollback:refused:$code"
    if grep -q 'snapshot_too_old' "$OUT/rollback.txt"; then
        observe phase after_rollback path-present "manual-rollback:says:snapshot_too_old"
    fi
    w=0
    while [ "$(plan_field state)" = rolling_back ]; do
        [ "$w" -lt "$STATE_TIMEOUT" ] || infra "the plan stayed rolling_back"
        sleep 5
        w=$((w + 5))
    done
    snap_numbers > "$OUT/rollback-snapper-after.txt" || infra "snapper list failed"
    if cmp -s "$RW_SAVE/snapper-before.txt" "$OUT/rollback-snapper-after.txt"; then
        observe phase after_rollback path-present "snapper:unchanged"
    else
        observe phase after_rollback path-present "snapper:changed"
    fi
    "$b" subvolume get-default / > "$OUT/rollback-default-after.txt" 2>&1 || true
    cp "$RW_SAVE/default-before.txt" "$OUT/rollback-default-before.txt"
    if cmp -s "$RW_SAVE/default-before.txt" "$OUT/rollback-default-after.txt"; then
        observe phase after_rollback path-present "default:unchanged"
    else
        observe phase after_rollback path-present "default:changed"
    fi
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase after_rollback unit-active pezated-exec.service
    fi
    record_status_warnings after_rollback status-after-rollback.json
    pezate status "$PLAN_ID" > "$OUT/status-plan-after-rollback.txt" 2>&1 || true
    record_phase after_rollback "$(plan_field state)"
}
