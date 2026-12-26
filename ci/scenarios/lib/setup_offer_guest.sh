# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh after lib/from_setup_guest.sh (POSIX sh, set -eu;
# uses its fs_* functions and the driver lib/from_setup_drive.py, and
# guest.sh's observe, infra, failed, copy_logs, exec_wait and
# record_status_warnings).
#
# setup-offer (k42, after prepare with CONFIG_APPLY=skip and
# AI_KEY=none, on an image whose / is ext4): the setup's own proposal of
# snapshot.backend = "diff-backup" in `pezate-config-apply --from-setup`
# (pezate-config-apply(8), "The bundle never chooses the diff backup").
# It is made only when the proposed file keeps snapper, / is not btrfs
# and the host is declared Protect-0; it is shown before the approval
# screen, marked [LOWER] with a fixed sentence, and asked on its own;
# only y adds it, and the approval then asks it again as a marked line.
# The tool is run as in k34 (see lib/from_setup_guest.sh): the bundle on
# fd 0, the answers on a pseudo-terminal. The case's pezate.toml declares
# PL0 and keeps the default method (no [snapshot] table).
#
# Markers in after_setup_offer: every marker of fs_run (listed at the
# top of lib/from_setup_guest.sh; the driver's offer markers are
# <run>:offer-screen-first, offer-header, offer-prompts=<n>,
# offer-risk=<n>, offer-line, offer-kept-line, offer-marked-risk,
# diff-notice, screen-header-line), and from this file:
#   <run>:written=start-plus-offer   pezate.toml is the start file with
#     "[snapshot]" and 'backend = "diff-backup"' added at its end, byte
#     for byte (recorded only: the setup writes its own layout)
#   <run>:written-values=start-plus-offer   every setting of that file
#     has the same value in pezate.toml (so_values_same)
#   <run>:backend=diff-backup | <run>:backend=snapper | <run>:backend=unset
#     the backend line of pezate.toml after the run
#   start:root-fs=<type>   findmnt of /
#   inforce:dry-rc=<n>   pezate-config-apply --dry-run on the file written
#     by offer-yes (pezate-config-apply's own read of it)
#   inforce:before:stale | inforce:before:not-stale   pezate status
#     right after offer-yes, before this file restarts the executor
#     (executor_config_stale; since the setup restarts the executor
#     itself, not-stale)
#   inforce:before-warning:<code>   each warning of that status
#   inforce:exec-unit=<state>, inforce:config-sha=file | other | none,
#   inforce:level=<PL>, and status-warning:<code> (record_status_warnings)
#     after the restart: the executor loaded the written file
# Runs:
#   offer-yes   the bundle is the current file; y to the offer, y to the
#     marked line, y to the restart's marked line (fs_run's --restart y),
#     y to the whole change
#   offer-mark-n   y to the offer, n to its marked line
#   offer-whole-n   y, y, then n to the whole change
#   offer-n   n to the offer, then y (the unchanged file finishes the setup)
#   offer-upper   Y to the offer (only y adds it), then y
#   offer-eof   the end of input at the offer
#   bundle-backend   the bundle sets snapshot.backend = "diff-backup"
#   auto-eof, auto-yes   the current file also sets approval.mode =
#     "auto-low-risk": the end of input at the offer, or y to all three
#   pl1-host   the current file declares PL1, the bundle is the same: no
#     offer
#   pl0-this-run   the current file declares PL1, the bundle the case's
#     PL0 file: the setup may not change host.protection_level, so
#     setup_field_not_allowed (host.protection_level), 4, before any
#     question; nothing written
# Raw outputs as in k34: from-setup-<run>.tty, .out, .err, .marks,
# .journal; status-offer-before.json, status-offer-after.json.

so_backend() {
    sb_l=$(sed -n 's/^backend = "\([a-z-]*\)"$/\1/p' /etc/pezate/pezate.toml 2> /dev/null | head -n 1)
    fs_mark "$1:backend=${sb_l:-unset}"
    if [ "$(fs_sha /etc/pezate/pezate.toml)" = "$(fs_sha "$FS_SAVE/start-plus-offer.toml")" ]; then
        fs_mark "$1:written=start-plus-offer"
    fi
    if so_values_same /etc/pezate/pezate.toml "$FS_SAVE/start-plus-offer.toml"; then
        fs_mark "$1:written-values=start-plus-offer"
    fi
}

# so_values_same <file> <wanted>: every setting of <wanted> has the same
# value in <file> (both read as TOML and flattened to dotted keys; a
# healthcheck duration string as its seconds). The setup writes the
# checked values in its own layout, every setting included, so the
# bytes are not compared; that nothing else changed is the record's
# changes=1 and fields=snapshot.backend.
so_values_same() {
    python3 -I - "$1" "$2" <<'PY' 2> /dev/null
import re, sys, tomllib
UNIT = {"s": 1, "m": 60, "h": 3600}
def flat(d, pre=""):
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out.update(flat(v, pre + k + "."))
        else:
            out[pre + k] = v
    return out
def norm(k, v):
    last = k.rsplit(".", 1)[-1]
    if k.startswith("healthcheck.") and last in ("second_check_after", "settle") and isinstance(v, str):
        m = re.fullmatch(r"(0|[1-9][0-9]{0,5})([smh])", v)
        if m:
            return int(m.group(1)) * UNIT[m.group(2)]
    return v
try:
    got, want = (flat(tomllib.load(open(x, "rb"))) for x in sys.argv[1:3])
except (OSError, ValueError):
    sys.exit(1)
for k, v in want.items():
    if k not in got or norm(k, got[k]) != norm(k, v) or type(norm(k, got[k])) is not type(norm(k, v)):
        sys.exit(1)
sys.exit(0)
PY
}

so_inforce() {
    si_rc=0
    /usr/sbin/pezate-config-apply --dry-run > "$OUT/offer-dry-run.txt" 2>&1 || si_rc=$?
    fs_mark "inforce:dry-rc=$si_rc"
    pezate status --json > "$OUT/status-offer-before.json" 2>&1 || true
    if grep -q '"executor_config_stale"' "$OUT/status-offer-before.json"; then
        fs_mark inforce:before:stale
    else
        fs_mark inforce:before:not-stale
    fi
    python3 -I -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    d = {}
for x in d.get("warnings") or []:
    if isinstance(x, str) and x.replace("_", "").isalnum():
        print("inforce:before-warning:" + x)' "$OUT/status-offer-before.json" > "$OUT/offer-before.marks" || true
    while read -r si_m; do
        [ -z "$si_m" ] || fs_mark "$si_m"
    done < "$OUT/offer-before.marks"
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    systemctl restart pezated-exec.service > "$OUT/offer-exec-restart.txt" 2>&1 || true
    exec_wait
    si_u=$(systemctl show -p ActiveState --value pezated-exec.service 2> /dev/null || true)
    case $si_u in '' | *[!a-z-]*) si_u=unknown ;; esac
    fs_mark "inforce:exec-unit=$si_u"
    record_status_warnings "$FS_PHASE" status-offer-after.json
    python3 -I - "$OUT/status-offer-after.json" "sha256:$(fs_sha /etc/pezate/pezate.toml)" \
        <<'PY' > "$OUT/offer-inforce.marks" || true
import json, re, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    d = {}
c = d.get("config_sha256")
print("inforce:config-sha=" + ("none" if not c else "file" if c == sys.argv[2] else "other"))
lv = d.get("protection_level")
print("inforce:level=" + (re.sub(r"[^A-Za-z0-9]", "_", lv) if isinstance(lv, str) else "none"))
PY
    while read -r si_m; do
        [ -z "$si_m" ] || fs_mark "$si_m"
    done < "$OUT/offer-inforce.marks"
}

phase_setup_offer() {
    FS_PHASE=after_setup_offer
    observe phase "$FS_PHASE" state checked
    [ -x /usr/sbin/pezate-config-apply ] || failed "pezate-config-apply is not installed"
    trap 'fs_imm_off' EXIT
    rm -rf "$FS_SAVE"
    install -d -m 0700 "$FS_SAVE"
    cp -p /etc/pezate/pezate.toml "$FS_SAVE/pezate.toml" || infra "cannot keep pezate.toml"
    { cat "$FS_SAVE/pezate.toml"; printf '[snapshot]\nbackend = "diff-backup"\n'; } \
        > "$FS_SAVE/start-plus-offer.toml"
    [ ! -e "$FS_RULES" ] || cp -p "$FS_RULES" "$FS_SAVE/rules"
    fs_mark "start:root-fs=$(findmnt -no FSTYPE / 2> /dev/null | head -n 1 || echo unknown)"
    if [ -e /etc/pezate/polkit-applied ]; then fs_mark start:marker-present; else fs_mark start:marker-absent; fi
    if [ -e /etc/pezate/ai.d/api-key ]; then fs_mark start:key-present; else fs_mark start:key-absent; fi
    FS_ETC_START=$(fs_etc)
    FS_P=$CASE
    FS_C=$FS_SAVE/pezate.toml

    fs_bundle same "$FS_C"
    fs_run offer-yes same "$FS_C" --answers y,y,y
    so_backend offer-yes
    so_inforce
    fs_reset
    for so_r in offer-mark-n:y,n offer-whole-n:y,y,n offer-n:n,y offer-upper:Y,y offer-eof:EOF; do
        fs_run "${so_r%%:*}" same "$FS_C" --answers "${so_r#*:}"
        so_backend "${so_r%%:*}"
        fs_reset
    done

    fs_bundle bundle-backend "$FS_P/proposal-backend.toml"
    fs_run bundle-backend bundle-backend "$FS_P/proposal-backend.toml" --answers y,y,y
    so_backend bundle-backend
    fs_reset

    for so_r in auto-eof:EOF auto-yes:y,y,y; do
        install -m 0644 -o root -g root "$FS_P/current-auto.toml" /etc/pezate/pezate.toml ||
            infra "cannot put current-auto.toml in place"
        fs_bundle "${so_r%%:*}" "$FS_P/current-auto.toml"
        fs_run "${so_r%%:*}" "${so_r%%:*}" "$FS_P/current-auto.toml" --answers "${so_r#*:}"
        so_backend "${so_r%%:*}"
        fs_reset
    done

    install -m 0644 -o root -g root "$FS_P/current-pl1.toml" /etc/pezate/pezate.toml ||
        infra "cannot put current-pl1.toml in place"
    fs_bundle pl1-host "$FS_P/current-pl1.toml"
    fs_run pl1-host pl1-host "$FS_P/current-pl1.toml" --answers y
    so_backend pl1-host
    fs_reset

    install -m 0644 -o root -g root "$FS_P/current-pl1.toml" /etc/pezate/pezate.toml ||
        infra "cannot put current-pl1.toml in place"
    fs_bundle pl0-this-run "$FS_C"
    fs_run pl0-this-run pl0-this-run "$FS_C" --answers y,y,y,y
    so_backend pl0-this-run
    fs_reset

    rm -f "$OUT"/from-setup-*.bundle
    rm -rf "$FS_SAVE"
    trap - EXIT
    fs_mark setup-offer:done
    copy_logs
}
