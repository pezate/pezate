# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh after crates_osv_guest.sh (POSIX sh, set -eu; uses
# its observe, infra, failed, blocked, copy_logs, f81_wait_idle, $OUT,
# $LIB, $BASE, and from crates_osv_guest.sh co_mark, co_marks,
# co_endpoint_up, co_endpoint_down, co_fetch, co_stop_fetch,
# co_admin_user, CO_IDX, CO_ADMIN).
#
# pezate integrity with the crates.io OSV index: a program whose
# embedded dependency list (cargo-auditable's .dep-v0 section) has a
# crate version listed by a record of the OpenSSF Malicious Packages ID
# form and another with an advisory, one whose list cannot be read in
# full, and one with no match. Every name and ID is made up
# (lib/integrity_osv_check.py); the "malicious" crate is only a name in
# JSON.
#
# The index comes the way the product makes it: the shipped fetcher
# fetches the two synthetic records from the stand-in of the OSV bucket
# (lib/osv_fake_serve.py, set up by co_endpoint_up), and the collector
# run it starts writes lang-osv.idx. The programs are copies of
# /usr/bin/true in /usr/local/bin (not in the package database) with a
# .dep-v0 section added: by objcopy when the image has it, else by
# lib/integrity_osv_check.py addsection (written from the ELF
# specification). The payload is zlib-compressed JSON of the shape
# cargo-auditable documents. The scanner runs as its timer would
# (pezate-scan.service), with [scan] paths = /usr/local/bin in the case's
# pezate.toml so the run is short. pezate integrity and pezate integrity
# --json are read as a member of pezate-admin, in a new login.
#
# integrity-osv (after prepare):
#   the index (fetch), the three programs, one scan; the program has the
#   listing and the advisory, so the count of lists not read in full is
#   on the "OSV matches" heading.
# integrity-osv-mal (after integrity-osv):
#   the program is made again with the listed crate only, one more
#   scan; with listings and no advisory match, the count ends the
#   "Listed as malicious" heading.
# In both: no plan is made, no hand-off, the executor's log does not
# move, the planner is not started, and the planner's scan summary names
# no synthetic crate or ID.
#
# Markers (<t> is fetch, both or mal):
#   prog:<name>:made-with=<objcopy|python-elf>, <name>:elf:section-ok,
#   prog:<name>:runs; fetch:* and fetch:index:* from co_fetch and
#   crates_osv_check.py; idx:index:header-ok, idx:index:mal-line,
#   idx:index:adv-line, idx:index:ids-are-synthetic;
#   <t>:scan:status=<n>, <t>:scan:facts-written;
#   <t>:integrity-rc=<n>, <t>:integrity-json-rc=<n>; <t>:text:* and
#   <t>:json:* from integrity_osv_check.py screen; <t>:summary:*;
#   <t>:status:*; <t>:planner:not-started | <t>:planner:started.
IO_WORK=$BASE/integrity-osv
IO_CHECK=$LIB/integrity_osv_check.py
IO_DIR=/usr/local/bin
IO_FACTS=/var/lib/pezate-scan/admin/scan-facts.json
IO_SUMMARY=/var/lib/pezate-scan/plan/scan-summary.json

io_planner_inv() { systemctl show -p InvocationID --value pezated-plan.service 2>/dev/null | tr -cd '0-9a-f'; }

# io_status <file>: pezate status --json as root (the plans, hand-offs
# and the executor's log sequence).
io_status() { timeout -k 5 60 pezate status --json > "$1" 2> "$1.err" || true; }

# io_prog <name> <payload kind>: /usr/bin/true with a .dep-v0 section,
# installed as $IO_DIR/<name> (root, 0755).
io_prog() {
    p=$IO_WORK/$2.z
    python3 -I "$IO_CHECK" payload "$2" "$p" > "$OUT/integrity-payload-$1.txt" 2>&1 ||
        infra "integrity-osv: cannot write the payload $2"
    t=$IO_WORK/$1.new
    rm -f "$t"
    if command -v objcopy > /dev/null 2>&1; then
        objcopy --add-section ".dep-v0=$p" /usr/bin/true "$t" > "$OUT/integrity-objcopy-$1.txt" 2>&1 ||
            infra "integrity-osv: objcopy failed ($1)"
        co_mark "prog:$1:made-with=objcopy"
    else
        python3 -I "$IO_CHECK" addsection /usr/bin/true "$p" "$t" > "$OUT/integrity-addsection-$1.txt" 2>&1 ||
            infra "integrity-osv: cannot add the section ($1)"
        co_mark "prog:$1:made-with=python-elf"
    fi
    install -m 0755 -o root -g root "$t" "$IO_DIR/$1" || infra "integrity-osv: cannot install $1"
    rm -f "$t"
    python3 -I "$IO_CHECK" section "$IO_DIR/$1" "$p" "$1" | co_marks
    if "$IO_DIR/$1"; then co_mark "prog:$1:runs"; fi
}

# io_scan <tag>: one run of the shipped scanner unit.
io_scan() {
    m0=$(stat -c %Y "$IO_FACTS" 2>/dev/null || echo 0)
    # The facts file's time is in seconds: a second run within the same
    # second would not be seen.
    sleep 1
    systemctl reset-failed pezate-scan.service 2>/dev/null || true
    since=$(date +%s)
    rc=0
    timeout 1200 systemctl start pezate-scan.service > "$OUT/integrity-scan-$1.txt" 2>&1 || rc=$?
    [ "$rc" != 124 ] || { systemctl stop pezate-scan.service > /dev/null 2>&1 || true; co_mark "$1:scan:timeout"; }
    st=$(systemctl show -p ExecMainStatus --value pezate-scan.service 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    co_mark "$1:scan:status=$st"
    journalctl -u pezate-scan.service --since "@$since" --no-pager -o cat > "$OUT/integrity-scan-$1-journal.txt" 2>&1 || true
    m1=$(stat -c %Y "$IO_FACTS" 2>/dev/null || echo 0)
    [ "$m1" -le "$m0" ] || co_mark "$1:scan:facts-written"
}

# io_read <tag> <want>: pezate integrity (text and --json) as the
# member of pezate-admin, judged; then the summary, the status and the
# planner.
io_read() {
    rc=0
    timeout -k 5 60 runuser -l "$CO_ADMIN" -c 'LANG=C.UTF-8 pezate integrity' \
        > "$OUT/integrity-$1.txt" 2>&1 || rc=$?
    co_mark "$1:integrity-rc=$rc"
    rc=0
    timeout -k 5 60 runuser -l "$CO_ADMIN" -c 'LANG=C.UTF-8 pezate integrity --json' \
        > "$OUT/integrity-$1.json" 2> "$OUT/integrity-$1.err" || rc=$?
    co_mark "$1:integrity-json-rc=$rc"
    python3 -I "$IO_CHECK" screen "$1" "$OUT/integrity-$1.txt" "$OUT/integrity-$1.json" "$CO_IDX" "$2" \
        > "$OUT/integrity-$1-marks.txt" 2>&1 || infra "integrity-osv: cannot judge pezate integrity ($1)"
    co_marks < "$OUT/integrity-$1-marks.txt"
    python3 -I "$IO_CHECK" summary "$1" "$IO_SUMMARY" | co_marks
    io_status "$OUT/integrity-status-$1.json"
    python3 -I "$IO_CHECK" status "$1" "$OUT/integrity-status-before.json" "$OUT/integrity-status-$1.json" | co_marks
    if [ "$(io_planner_inv)" = "$IO_PLAN_INV" ]; then
        co_mark "$1:planner:not-started"
    else
        co_mark "$1:planner:started"
    fi
}

phase_integrity_osv() {
    CO_PHASE=after_integrity_osv
    systemctl stop pezate-scan.timer pezate-scan.service > /dev/null 2>&1 || true
    co_stop_fetch
    rm -rf "$CO_WORK" "$IO_WORK"
    install -d -m 0755 "$CO_WORK" "$CO_WORK/tree"
    install -d -m 0700 "$IO_WORK"
    io_status "$OUT/integrity-status-before.json"
    IO_PLAN_INV=$(io_planner_inv)
    printf '%s\n' "$IO_PLAN_INV" > "$IO_WORK/planner-inv"

    python3 -I "$IO_CHECK" stage "$CO_WORK/tree" > "$OUT/integrity-stage.txt" 2>&1 ||
        infra "integrity-osv: cannot stage the tree"
    co_marks < "$OUT/integrity-stage.txt"
    co_endpoint_up "$CO_WORK/tree"
    CO_RECOUNT=$CO_WORK/recount.json
    export CO_RECOUNT
    co_fetch fetch real
    co_endpoint_down
    [ -f "$CO_IDX" ] || failed "integrity-osv: the collector wrote no index"
    python3 -I "$IO_CHECK" index "$CO_IDX" idx | co_marks
    cp "$CO_IDX" "$OUT/lang-osv.idx" 2>/dev/null || true

    io_prog scenario-synth-prog both
    io_prog scenario-synth-prog-part cut
    io_prog scenario-synth-prog-clean clean
    co_admin_user
    io_scan both
    io_read both both
    cp "$IO_FACTS" "$OUT/scan-facts-both.json" 2>/dev/null || true
    copy_logs
    observe phase "$CO_PHASE" state checked
}

phase_integrity_osv_mal() {
    CO_PHASE=after_integrity_osv_mal
    [ -f "$IO_WORK/planner-inv" ] || infra "integrity-osv-mal: integrity-osv did not run"
    IO_PLAN_INV=$(cat "$IO_WORK/planner-inv")
    io_prog scenario-synth-prog mal
    io_scan mal
    io_read mal mal
    cp "$IO_FACTS" "$OUT/scan-facts-mal.json" 2>/dev/null || true
    rm -f "$IO_DIR/scenario-synth-prog" "$IO_DIR/scenario-synth-prog-part" "$IO_DIR/scenario-synth-prog-clean"
    rm -rf "$IO_WORK" "$CO_WORK"
    copy_logs
    observe phase "$CO_PHASE" state checked
}
