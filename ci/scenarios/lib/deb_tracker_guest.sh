# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, plan_audit_lines, exec_audit_lines, $OUT, $LIB, $PLAN_UNIT,
# and lib/deb_widen_guest.sh's dw_* functions and files). Inside a
# disposable test VM only.
#
# p31 on Debian 12 and 13: the collector reads the Debian security
# tracker file (input/debian-tracker.json.gz, one gzip member of the
# tracker's JSON) into the feed debian-tracker, after pezate is installed
# as k25 installs it and deb-widen-setup has picked the source and
# written the configuration (lib/deb_widen_guest.sh). No fetcher writes
# that file yet, so it is put in the input directory with the fetcher's
# record beside it (debian-tracker.fetch.json: the file, its size and the
# SHA-256 of the compressed bytes) and the source's row in the fetch state
# (fetch/fetch-state.json: a success now and the file's Last-Modified),
# as the fetcher leaves them; the shipped collector unit is then started
# (no network: the unit has none). The file is built in the VM
# (lib/deb_tracker.py build) and is synthetic: fictional CVE ids
# (CVE-2099-*), an invented package name (pezate-demo-tracker) and the
# source picked by deb-widen-setup (util-linux on these images). Phases,
# in order:
#
# deb-tracker-setup (after_deb_tracker_setup): the collector unit is
# copied under /etc without OnSuccess= (as prepare does), so no collector
# run starts the planner by itself. Markers trk-setup:on-success-cleared,
# trk-setup:before:status:* (the status file before, recorded only),
# trk-setup:done.
#
# deb-tracker-open (after_deb_tracker_open), label open: a file with the
# source's issue CVE-2099-0102 open (no fixed version) for the host's
# release and pezate-demo-tracker (not installed) fixed (CVE-2099-0103).
# The collector writes a feed of 1 record (the demo package's) and
# counts not_fixed=1; the planner, run with no recording, has nothing to
# plan and its line ends with the Debian tracker's note for 1 issue.
#
# deb-tracker-widen (after_deb_tracker_widen), label widen: the same file
# and the source's CVE-2099-0101 resolved at the version deb-widen-setup
# chose (<source version>+pzt1). The feed has 2 records; the planner's
# round is lib/deb_widen_guest.sh's dw_round on that feed (DW_FEED_KEEP),
# with a recorded answer that upgrades every binary of the source.
#
# deb-tracker-corrupt (after_deb_tracker_corrupt), labels corrupt-crc,
# corrupt-truncated, corrupt-trailing: the good file of the widen round
# with a CRC-32 trailer byte flipped, its last 4 bytes (ISIZE) cut, or 8
# zero bytes added after the member, the record's size and SHA-256 set
# to the changed file's (so it is the gzip reader that refuses). The
# collector refuses it with gzip_crc, gzip_truncated or gzip_trailing,
# keeps the feed it had (same bytes) and the counts of that file, and
# the planner is not started.
#
# Markers of each collector run (prefix <label>:):
#   collect-exit=<n>       the unit's ExecMainStatus (0 written, 2 refused)
#   said-written=<n>, said-refused=<code>, said-counts (the counts line on
#                          stdout is the expected one; said-counts-differ
#                          otherwise), said-no-fixed-version
#   status:entry=present, status:last_result=<code>, status:records=<n>,
#   status:last_success=set|null, status:newest_published=<d>,
#   status:counts:<k>=<n> | status:counts=absent,
#   status:other-source=<s> (collect-status.json)
#   status-text:line=present, status-text:result=<code>,
#   status-text:records=<n>, status-text:counts-line (the line under the
#                          source's is the expected one),
#   status-text:no-fixed-line (pezate status)
#   feed:source=<s>, feed:records=<n>, feed:src-record=ok|differs|absent,
#   feed:demo-record=ok|..., feed:open-cve=present, feed:other-release=present,
#   feed:input-sha256=matches|differs (against the good file's SHA-256)
#   audit:source_read, audit:source_read:<count>=<n>, audit:feed_written=<n>,
#   audit:source_refused=<code>, audit:source_refused:sha256=present|absent,
#   audit:source_stale=<code>, audit:release_refused=<code>
#   feed-file:sha256-unchanged|changed (corrupt rounds)
#   plans-unchanged | plans-changed, plan-audit-unchanged | plan-audit-changed,
#   planner-not-started | planner-started (corrupt rounds)
# and for the open round's planner run (prefix open:): request-none |
# request-written, nothing-line, nothing-debian-note=<n>,
# nothing-line=not-affected (the whole line is "nothing to plan: no
# installed package is affected; " and the note), and the dw_py audit
# markers (feed-read=debian-tracker, widening:<count>=<n>, planner=...).
# Files: deb-tracker-<label>-* (the file, its JSON, the record, the state,
# the collector's journal, the status file, pezate status, the feed).

TR_W=/var/lib/pezate/scenario-deb-tracker
TR_IN=/var/lib/pezate-collect/input
TR_FETCH=/var/lib/pezate-collect/fetch
TR_FEED=/var/lib/pezate-collect/feeds/debian-tracker.json
TR_STATUS=/var/lib/pezate-collect/status/collect-status.json
TR_CAUDIT=/var/lib/pezate-collect/audit.jsonl
TR_UNIT=pezated-collect.service
TR_DEMO=pezate-demo-tracker
TR_DEMO_FIXED=1.0-1+pzt1
TR_CVE_FIXED=CVE-2099-0101
TR_CVE_OPEN=CVE-2099-0102
TR_CVE_DEMO=CVE-2099-0103
TR_PUBLISHED=2026-11-01
TR_COUNTS='(not_fixed=1 no_dsa=0 postponed=0 ignored=0 undetermined=0; not_affected=0 temp=0)'
TR_NOT_FIXED='issues the Debian tracker lists with no fixed version for this release; they are not in any plan'
TR_NO_FIXED='the Debian tracker lists no fixed version for this release: no plan can be made from it, which does not mean that nothing is vulnerable'
TR_NOTE_END='issues with no fixed version for this release, so this does not mean that nothing is vulnerable'

tr_mark() { observe phase "$TR_PHASE" path-present "$1"; }

tr_marks() {
    while read -r trm; do
        [ -z "$trm" ] || tr_mark "$trm"
    done < "$1"
}

tr_py() { python3 -I "$LIB/deb_tracker.py" "$@"; }

tr_release() {
    trrel=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release | tr -d "\"'")
    case $trrel in
        bookworm) TR_OTHER=trixie ;;
        trixie) TR_OTHER=bookworm ;;
        *) infra "deb-tracker: not Debian 12 or 13: $trrel" ;;
    esac
    TR_REL=$trrel
}

# tr_put <src> <name> <dir>: as the fetcher leaves its files (the
# collector's user, 0600), replaced in one step.
tr_put() {
    install -o pezate-collect -g pezate-collect -m 0600 "$1" "$3/.$2.tmp" &&
        mv "$3/.$2.tmp" "$3/$2" || infra "deb-tracker: cannot place $2"
}

# tr_record <gz> <label>: the fetcher's record of <gz>, placed beside the
# input file; prints its sha256.
tr_record() {
    tr_py record "$1" "$TR_W/$2.fetch.json" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        > "$TR_W/$2.sha256" || infra "deb-tracker: cannot write the record"
    cp "$TR_W/$2.fetch.json" "$OUT/deb-tracker-$2-record.json"
    tr_put "$TR_W/$2.fetch.json" debian-tracker.fetch.json "$TR_IN"
    cat "$TR_W/$2.sha256"
}

# tr_place <label> <kind>: build the tracker file in the VM and put it,
# its record and the fetch state where the fetcher would have.
tr_place() {
    trl=$1
    [ -d "$TR_IN" ] || failed "the package did not make $TR_IN"
    [ -d "$TR_FETCH" ] || failed "the package did not make $TR_FETCH"
    trsrc=$(awk -F '\t' '$1 == "source" { print $2 }' "$OUT/deb-widen-source.txt" 2> /dev/null || true)
    trfix=$(awk -F '\t' 'NR == 1 { print $3 }' "$OUT/deb-widen-source-steps.txt" 2> /dev/null || true)
    [ -n "$trsrc" ] && [ -n "$trfix" ] || infra "deb-tracker: deb-widen-setup did not pick a source"
    tr_py build "$TR_W/$trl.json.gz" "$TR_W/$trl.json" "$2" "$TR_REL" "$TR_OTHER" "$trsrc" "$trfix" \
        "$TR_CVE_OPEN" "$TR_CVE_FIXED" "$TR_DEMO" "$TR_DEMO_FIXED" "$TR_CVE_DEMO" \
        > "$OUT/deb-tracker-$trl-build-marks.txt" || infra "deb-tracker: cannot build the tracker file"
    sed "s/^/$trl:/" "$OUT/deb-tracker-$trl-build-marks.txt" > "$OUT/deb-tracker-$trl-build-marks2.txt"
    tr_marks "$OUT/deb-tracker-$trl-build-marks2.txt"
    cp "$TR_W/$trl.json.gz" "$OUT/deb-tracker-$trl.json.gz"
    cp "$TR_W/$trl.json" "$OUT/deb-tracker-$trl.json"
    tr_put "$TR_W/$trl.json.gz" debian-tracker.json.gz "$TR_IN"
    TR_SHA=$(tr_record "$TR_W/$trl.json.gz" "$trl")
    trlm=$(LC_ALL=C date -u -d "$TR_PUBLISHED 12:00:00" '+%a, %d %b %Y %H:%M:%S GMT') ||
        infra "deb-tracker: cannot make the Last-Modified date"
    trold=-
    if [ -f "$TR_FETCH/fetch-state.json" ]; then
        cp "$TR_FETCH/fetch-state.json" "$TR_W/state-before.json"
        cp "$TR_FETCH/fetch-state.json" "$OUT/deb-tracker-$trl-state-before.json"
        trold=$TR_W/state-before.json
    fi
    tr_py state "$trold" "$TR_W/$trl.state.json" "$(date -u +%s)" "$trlm" \
        > "$OUT/deb-tracker-$trl-state-marks.txt" || infra "deb-tracker: cannot write the fetch state"
    cp "$TR_W/$trl.state.json" "$OUT/deb-tracker-$trl-state.json"
    tr_put "$TR_W/$trl.state.json" fetch-state.json "$TR_FETCH"
}

tr_inv() { systemctl show -p InvocationID --value "$1" 2> /dev/null | tr -cd '0-9a-f'; }

# tr_collect <label>: run the shipped collector unit once and record
# what it did (see the head of this file).
tr_collect() {
    trl=$1
    trca=0
    [ ! -f "$TR_CAUDIT" ] || trca=$(wc -l < "$TR_CAUDIT")
    systemctl reset-failed "$TR_UNIT" 2> /dev/null || true
    trrc=0
    systemctl start "$TR_UNIT" > "$OUT/deb-tracker-$trl-start.txt" 2>&1 || trrc=$?
    trst=$(systemctl show -p ExecMainStatus --value "$TR_UNIT" 2> /dev/null || true)
    case $trst in '' | *[!0-9]*) trst=unknown ;; esac
    tr_mark "$trl:collect-exit=$trst"
    tr_mark "$trl:collect-start-rc=$trrc"
    trinv=$(tr_inv "$TR_UNIT")
    [ -n "$trinv" ] || infra "deb-tracker: no invocation id for $TR_UNIT"
    journalctl --sync > /dev/null 2>&1 || true
    journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$trinv" \
        > "$OUT/deb-tracker-$trl-collect.txt" 2>&1 || true
    tr_py journal "$trl" "$OUT/deb-tracker-$trl-collect.txt" \
        "debian-tracker: 1 $TR_NOT_FIXED $TR_COUNTS" > "$OUT/deb-tracker-$trl-journal-marks.txt" ||
        infra "deb-tracker: cannot read the collector's journal"
    tr_marks "$OUT/deb-tracker-$trl-journal-marks.txt"
    cp "$TR_STATUS" "$OUT/deb-tracker-$trl-collect-status.json" 2> /dev/null || true
    tr_py status "$trl" "$TR_STATUS" > "$OUT/deb-tracker-$trl-status-marks.txt" ||
        infra "deb-tracker: cannot read the status file"
    tr_marks "$OUT/deb-tracker-$trl-status-marks.txt"
    pezate status > "$OUT/deb-tracker-$trl-pezate-status.txt" 2>&1 || true
    tr_py statustext "$trl" "$OUT/deb-tracker-$trl-pezate-status.txt" \
        "    1 $TR_NOT_FIXED $TR_COUNTS" "    $TR_NO_FIXED" \
        > "$OUT/deb-tracker-$trl-status-text-marks.txt" || infra "deb-tracker: cannot read pezate status"
    tr_marks "$OUT/deb-tracker-$trl-status-text-marks.txt"
    cp "$TR_FEED" "$OUT/deb-tracker-$trl-feed.json" 2> /dev/null || true
    tr_py feed "$trl" "$TR_FEED" "$TR_REL" "$trsrc" "$trfix" "$TR_CVE_FIXED" "$TR_CVE_OPEN" \
        "$TR_DEMO" "$TR_DEMO_FIXED" "$TR_CVE_DEMO" "$TR_PUBLISHED" "$TR_GOOD_SHA" \
        > "$OUT/deb-tracker-$trl-feed-marks.txt" || infra "deb-tracker: cannot read the feed"
    tr_marks "$OUT/deb-tracker-$trl-feed-marks.txt"
    tr_py audit "$trl" "$TR_CAUDIT" "$((trca + 1))" > "$OUT/deb-tracker-$trl-audit-marks.txt" ||
        infra "deb-tracker: cannot read the collector's audit log"
    tr_marks "$OUT/deb-tracker-$trl-audit-marks.txt"
}

phase_deb_tracker_setup() {
    TR_PHASE=after_deb_tracker_setup
    observe phase "$TR_PHASE" state checked
    tr_release
    trsrc=$(systemctl show -p FragmentPath --value "$TR_UNIT")
    case $trsrc in
        /usr/lib/systemd/system/* | /lib/systemd/system/*) ;;
        *) infra "deb-tracker: the collector unit is not the shipped file: $trsrc" ;;
    esac
    trdst=/etc/systemd/system/$TR_UNIT
    grep -v '^[[:space:]]*OnSuccess[[:space:]]*=' "$trsrc" > "$trdst.tmp" &&
        mv "$trdst.tmp" "$trdst" || infra "deb-tracker: cannot write $trdst"
    systemctl daemon-reload || infra "daemon-reload failed"
    [ -n "$(systemctl show -p OnSuccess --value "$TR_UNIT")" ] ||
        tr_mark trk-setup:on-success-cleared
    rm -rf "$TR_W"
    install -d -m 0700 "$TR_W" || infra "deb-tracker: cannot make $TR_W"
    cp "$TR_STATUS" "$OUT/deb-tracker-before-collect-status.json" 2> /dev/null || true
    if [ -f "$TR_STATUS" ]; then
        tr_py status trk-setup:before "$TR_STATUS" > "$OUT/deb-tracker-before-marks.txt" || true
        tr_marks "$OUT/deb-tracker-before-marks.txt"
    fi
    tr_mark "trk-setup:release=$TR_REL"
    tr_mark trk-setup:done
    copy_logs
}

phase_deb_tracker_open() {
    TR_PHASE=after_deb_tracker_open
    DW_PHASE=$TR_PHASE
    observe phase "$TR_PHASE" state checked
    tr_release
    tr_place open open
    TR_GOOD_SHA=$TR_SHA
    tr_collect open
    # The planner, with no recording: nothing to plan.
    PLAN_ID=pp-20261122-0001
    DW_P=open
    DW_SAID=$OUT/deb-widen-open-said.txt
    : > "$DW_SAID"
    trpa=$(plan_audit_lines)
    trea=$(exec_audit_lines)
    # The request is written by the planner (the user pezate), in
    # lib/deb_widen_guest.sh's directory.
    rm -rf "$DW_W/open"
    install -d -m 0751 -o pezate -g pezate "$DW_W" || infra "cannot make $DW_W"
    install -d -m 0750 -o pezate -g pezate "$DW_W/open" || infra "cannot make $DW_W/open"
    trreq=$DW_W/open/request.json
    dw_run open open-request "PEZATE_PLAN_WRITE_REQUEST=$trreq" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    tr_mark "open:request-rc=$DW_RC"
    if [ -f "$trreq" ]; then
        tr_mark open:request-written
        cp "$trreq" "$OUT/deb-tracker-open-request.json"
    else
        tr_mark open:request-none
    fi
    trj=$OUT/deb-widen-open-open-request.txt
    trnl=$(grep '^nothing to plan' "$trj" 2> /dev/null | tail -n 1 || true)
    if [ -n "$trnl" ]; then
        tr_mark open:nothing-line
        printf '%s\n' "$trnl" > "$OUT/deb-tracker-open-nothing-line.txt"
        trn=$(printf '%s\n' "$trnl" |
            sed -n "s/.*; the Debian tracker lists \([0-9][0-9]*\) $TR_NOTE_END\$/\1/p")
        [ -z "$trn" ] || tr_mark "open:nothing-debian-note=$trn"
        [ "$trnl" != "nothing to plan: no installed package is affected; the Debian tracker lists 1 $TR_NOTE_END" ] ||
            tr_mark open:nothing-line=not-affected
    fi
    dw_py audit open /var/lib/pezate/audit.jsonl "$((trpa + 1))" \
        /var/log/pezate-exec/audit.jsonl "$((trea + 1))" "$PLAN_ID" \
        > "$OUT/deb-tracker-open-plan-audit-marks.txt" || infra "deb-tracker: cannot read the audit logs"
    tr_marks "$OUT/deb-tracker-open-plan-audit-marks.txt"
    sort -u "$DW_SAID" | sed "s/^/open:/" > "$DW_SAID.marks"
    tr_marks "$DW_SAID.marks"
    copy_logs
}

phase_deb_tracker_widen() {
    TR_PHASE=after_deb_tracker_widen
    DW_PHASE=$TR_PHASE
    observe phase "$TR_PHASE" state checked
    tr_release
    tr_place widen full
    TR_GOOD_SHA=$TR_SHA
    cp "$TR_W/widen.json.gz" "$TR_W/good.json.gz"
    printf '%s\n' "$TR_GOOD_SHA" > "$TR_W/good.sha256"
    tr_collect widen
    dws=$(awk -F '\t' '$1 == "source" { print $2 }' "$OUT/deb-widen-source.txt")
    dwf=$(awk -F '\t' 'NR == 1 { print $3 }' "$OUT/deb-widen-source-steps.txt")
    DW_FEED_KEEP=yes
    dw_round widen pp-20261122-0002 "$dws" "$dwf" "$TR_CVE_FIXED" \
        "$OUT/deb-widen-widen-steps.txt" \
        "Upgrade the installed binaries of source $dws for $TR_CVE_FIXED." \
        widen "$OUT/deb-widen-source-steps.txt" "$OUT/deb-widen-widen-steps.txt"
    DW_FEED_KEEP=no
}

phase_deb_tracker_corrupt() {
    TR_PHASE=after_deb_tracker_corrupt
    observe phase "$TR_PHASE" state checked
    tr_release
    [ -f "$TR_W/good.json.gz" ] || infra "deb-tracker: the widen round left no good file"
    TR_GOOD_SHA=$(cat "$TR_W/good.sha256")
    trsrc=$(awk -F '\t' '$1 == "source" { print $2 }' "$OUT/deb-widen-source.txt")
    trfix=$(awk -F '\t' 'NR == 1 { print $3 }' "$OUT/deb-widen-source-steps.txt")
    for trk in crc truncated trailing; do
        trl=corrupt-$trk
        tr_py corrupt "$TR_W/good.json.gz" "$TR_W/$trl.json.gz" "$trk" > "$TR_W/$trl.sha" ||
            infra "deb-tracker: cannot change the file ($trk)"
        cp "$TR_W/$trl.json.gz" "$OUT/deb-tracker-$trl.json.gz"
        trfs0=$(sha256sum < "$TR_FEED" | cut -d ' ' -f 1) || trfs0=missing
        trpl0=$(find /var/lib/pezate/plans -maxdepth 1 -type f 2> /dev/null | sort | sha256sum)
        trpa0=$(plan_audit_lines)
        trpi0=$(tr_inv "$PLAN_UNIT")
        tr_put "$TR_W/$trl.json.gz" debian-tracker.json.gz "$TR_IN"
        trrs=$(tr_record "$TR_W/$trl.json.gz" "$trl")
        [ "$trrs" = "$(cat "$TR_W/$trl.sha")" ] && tr_mark "$trl:record-sha256=changed-file"
        tr_collect "$trl"
        trfs1=$(sha256sum < "$TR_FEED" | cut -d ' ' -f 1) || trfs1=missing
        if [ "$trfs0" = "$trfs1" ]; then
            tr_mark "$trl:feed-file:sha256-unchanged"
        else
            tr_mark "$trl:feed-file:sha256-changed"
        fi
        if [ "$trpl0" = "$(find /var/lib/pezate/plans -maxdepth 1 -type f 2> /dev/null | sort | sha256sum)" ]; then
            tr_mark "$trl:plans-unchanged"
        else
            tr_mark "$trl:plans-changed"
        fi
        if [ "$trpa0" = "$(plan_audit_lines)" ]; then
            tr_mark "$trl:plan-audit-unchanged"
        else
            tr_mark "$trl:plan-audit-changed"
        fi
        if [ "$trpi0" = "$(tr_inv "$PLAN_UNIT")" ]; then
            tr_mark "$trl:planner-not-started"
        else
            tr_mark "$trl:planner-started"
        fi
        copy_logs
    done
    rm -rf "$TR_W"
}
