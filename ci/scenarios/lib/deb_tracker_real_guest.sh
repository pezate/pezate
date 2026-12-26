# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, blocked, copy_logs, $OUT, $LIB, and lib/real_ai_guest.sh's
# ra_runner_hosts and ra_hosts_addr). Inside a disposable test VM only.
#
# p50 on Debian 12 and 13: pezate's own fetcher fetches the real Debian
# Security Tracker once, and the run is measured. pezate is installed as
# k25 installs it (install-pezate-setup, -install, -os). The VM must run
# on the runner's one-host network (NET=one-host in scenario.env; README
# "One real fetch of the Debian Security Tracker (p50)"): its only way
# out is one TCP forward to port 443 of the tracker's host, which
# /etc/hosts names at the forward's address; there is no DNS. Without
# that line the case stops blocked before any request.
#
# Network budget: at most 2 requests to the tracker's one URL in the
# whole case (the first fetch and one conditional request), and none to
# any other host. Before every fetcher run the fetch audit log is counted
# and a run that could make a third request is not started (infra). The
# crates.io source, which a Debian host also fetches, is held back in the
# fetch state (last attempt now, not before now + 20 h), so no run asks
# for it. The tracker's data never leaves the VM: only its sizes, its
# SHA-256 and the counts pezate reports are recorded, and tk-end deletes
# the file, its record and the feed made from it, then checks that no
# copy is in the results.
#
# The fetcher's per-host delay before its first request (jitter-max-secs,
# 0 to 600 s) is set to 0 by a test-only drop-in
# (PEZATE_FETCH_JITTER_MAX_SECS=0), so the measured time is the fetch's.
# The collector unit is copied under /etc without OnSuccess= (as p31
# does), so no run starts the planner. Phases, in order:
#
# trk-real-setup (after_trk_real_setup): the timers stopped (still
#   enabled), the network checked, the drop-in, the collector copy, the
#   connection counter (nftables, when present). Markers trk-setup:*.
# trk-real-spread (after_trk_real_spread), label spread: the fetcher as
#   shipped on a host with no tracker row: the host's first attempt is
#   spread over 0 to 6 hours, so no request (spread:tracker=skipped:
#   first_spread and spread:skipped:wait-secs=<n>). Started with
#   systemctl, as the timer would.
# trk-real-first (after_trk_real_first), label first: the tracker's row
#   set to "not before one second ago" (no spread, no validators), then
#   `pezate check`: one request, the file written (http=200, bytes,
#   SHA-256, the gzip file's uncompressed size), the collector reads it
#   (counts in the status file, in pezate status and in its audit log).
#   If an earlier run already requested the tracker (a host whose delay
#   is 0), that request is measured instead (first:driven=earlier).
# trk-real-keys (after_trk_real_keys): recorded: the keys
#   of the fetched file outside the collector's allow lists, by level
#   (keys:issue:<name>, keys:release:<name>, with the objects that carry
#   each and the types seen), and at the levels where keys are data
#   (package, issue and release names) only counts by shape. Names
#   only when they are [a-z_]{1,32}, at most 16 per level; never a
#   value or a name of the data. Judged (keys:skip:*): the collector's
#   skipped_keys in its audit line, status file and stdout against the
#   keys it should skip (keys:skippable), and no skipped name in the
#   feed. Recorded too (badver:*): the release records, and per shape
#   category the resolved fixed versions the collector cannot read and
#   how many of them Debian Policy 5.6.12 allows; counts only. Judged
#   (unfix:*): the collector reads those as not fixed and counts them
#   (unreadable_fixed above 0 in its audit line, the same number in the
#   status file and its stdout).
# trk-real-again (after_trk_real_again), label again: the fetcher right
#   after: the tracker is not due (again:tracker=skipped:interval), no
#   request.
# trk-real-off (after_trk_real_off), label off: --debian-tracker off on
#   the fetcher's ExecStart= (a drop-in in /etc, as root would), the
#   tracker's last attempt moved 7 hours back so that it would be due:
#   nothing requested (fetch_source_off), the state row off, the
#   collector refuses with source_off, pezate status says the source is
#   off and makes no "no vulnerabilities" claim. It comes before cond, so
#   that a fetcher that ignored the switch would use the second request
#   of the budget and cond would not run.
# trk-real-cond (after_trk_real_cond), label cond: the off drop-in
#   removed (the source on again), the tracker's last attempt moved 7
#   hours back again (past its 6-hour interval): one conditional request
#   (If-Modified-Since from the Last-Modified the first fetch kept).
#   cond:tracker=not-modified (304), or written / older-copy (200), and
#   cond:last-modified=same|newer. cond:conditional-honored when the body
#   was not taken again (304 or an older copy) or when the tracker had
#   newer data (200 with a newer Last-Modified); the row's off mark is
#   cleared (cond:state:off=false).
# trk-real-end (after_trk_real_end): the request counts of the whole case,
#   the connection counter; before the tracker's data is deleted, the
#   records whose fixed version the collector cannot read looked for in
#   the feed, the status file, the collector's audit log and the results
#   (end:unfix:*, counts only); the data deleted, the results scanned
#   for a copy.
#
# Markers of each fetcher run (prefix <label>:): see lib/deb_tracker_real.py
#   fetch, state, gz, record, said, status, statustext, caudit, feed and
#   net; and here: fetch-result=<Result>, fetch-exit=<n>,
#   fetch-elapsed-ms=<n> (ExecMainStart to ExecMainExit), collect-result,
#   collect-exit, collect-elapsed-ms, collect-memory-peak=<bytes> (when
#   systemd reports it), check-exit=<n> (pezate check).
# Files: trk-real-<label>-* (journals, the status file, pezate status,
#   the fetch state, the record), trk-real-fetch-audit.jsonl.

# The host of the fetcher's fixed Debian tracker source (pezate-fetch
# sources.rs). Only compared with the runner's /etc/hosts line; never
# written into a configuration.
TK_HOST=security-tracker.debian.org
TK_W=/var/lib/pezate/scenario-trk-real
TK_IN=/var/lib/pezate-collect/input
TK_GZ=$TK_IN/debian-tracker.json.gz
TK_REC=$TK_IN/debian-tracker.fetch.json
TK_FETCH=/var/lib/pezate-collect/fetch
TK_FAUDIT=$TK_FETCH/audit.jsonl
TK_STATE=$TK_FETCH/fetch-state.json
TK_FEED=/var/lib/pezate-collect/feeds/debian-tracker.json
TK_STATUS=/var/lib/pezate-collect/status/collect-status.json
TK_CAUDIT=/var/lib/pezate-collect/audit.jsonl
TK_FUNIT=pezate-fetch.service
TK_CUNIT=pezated-collect.service
TK_SUNIT=pezate-scan.service
TK_DROP=/etc/systemd/system/$TK_FUNIT.d
TK_NFT=pzt_trkreal
TK_BUDGET=2

tk_mark() { observe phase "$TK_PHASE" path-present "$1"; }

tk_marks() {
    while read -r tkm; do
        [ -z "$tkm" ] || tk_mark "$tkm"
    done < "$1"
}

tk_py() { python3 -I "$LIB/deb_tracker_real.py" "$@"; }

tk_inv() { systemctl show -p InvocationID --value "$1" 2> /dev/null | tr -cd '0-9a-f'; }

tk_active() {
    case $(systemctl show -p ActiveState --value "$1" 2> /dev/null || true) in
        activating | active | deactivating | reloading) return 0 ;;
    esac
    return 1
}

# tk_wait_idle <secs>: until the fetcher, the collector and the scanner
# are not running.
tk_wait_idle() {
    tkw=0
    while tk_active "$TK_FUNIT" || tk_active "$TK_CUNIT" || tk_active "$TK_SUNIT"; do
        [ "$tkw" -lt "$1" ] || infra "trk-real: units still running after $1 s"
        sleep 2
        tkw=$((tkw + 2))
    done
}

# tk_wait_run <unit> <invocation-before> <secs>: until the unit has run
# again (a new InvocationID) and ended.
tk_wait_run() {
    tkw=0
    while :; do
        tki=$(tk_inv "$1")
        if [ -n "$tki" ] && [ "$tki" != "$2" ] && ! tk_active "$1"; then
            return 0
        fi
        [ "$tkw" -lt "$3" ] || return 1
        sleep 1
        tkw=$((tkw + 1))
    done
}

tk_usec() {
    tkv=$(systemctl show -p "$2" --value "$1" 2> /dev/null | tr -cd '0-9')
    echo "${tkv:-0}"
}

# tk_unit_marks <label> <tag> <unit>: Result, exit status, elapsed time.
tk_unit_marks() {
    tkr=$(systemctl show -p Result --value "$3" 2> /dev/null | tr -cd 'a-z-')
    tk_mark "$1:$2-result=${tkr:-unknown}"
    tks=$(systemctl show -p ExecMainStatus --value "$3" 2> /dev/null | tr -cd '0-9')
    tk_mark "$1:$2-exit=${tks:-unknown}"
    tka=$(tk_usec "$3" ExecMainStartTimestampMonotonic)
    tkb=$(tk_usec "$3" ExecMainExitTimestampMonotonic)
    if [ "$tka" -gt 0 ] && [ "$tkb" -ge "$tka" ]; then
        tk_mark "$1:$2-elapsed-ms=$(((tkb - tka) / 1000))"
    else
        tk_mark "$1:$2-elapsed-ms=unknown"
    fi
    tkp=$(systemctl show -p MemoryPeak --value "$3" 2> /dev/null | tr -cd '0-9')
    [ -z "$tkp" ] || tk_mark "$1:$2-memory-peak=$tkp"
}

tk_journal() {
    journalctl --sync > /dev/null 2>&1 || true
    journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$1" 2> /dev/null | head -n 400 > "$2" || true
}

tk_requests() {
    tkq=$(tk_py requests "$TK_FAUDIT" 1) || infra "trk-real: cannot read the fetch audit log"
    echo "${tkq%% *}"
}

# tk_guard: no fetcher run starts once the tracker has had its budget.
tk_guard() {
    tkn=$(tk_requests)
    [ "$tkn" -lt "$TK_BUDGET" ] ||
        infra "trk-real: the tracker had $tkn requests already (budget $TK_BUDGET); no more runs"
}

# tk_state_put <file>: as the fetcher leaves its state (its user, 0600).
tk_state_put() {
    install -o pezate-collect -g pezate-collect -m 0600 "$1" "$TK_FETCH/.fetch-state.json.tmp" &&
        mv "$TK_FETCH/.fetch-state.json.tmp" "$TK_STATE" || infra "trk-real: cannot place the fetch state"
}

# tk_seed <mode>: lib/deb_tracker_real.py seed, put in place.
tk_seed() {
    tkold=-
    [ ! -f "$TK_STATE" ] || tkold=$TK_STATE
    tk_py seed "$tkold" "$TK_W/state-$1.json" "$(date -u +%s)" "$1" > "$TK_W/seed-$1.txt" ||
        infra "trk-real: cannot seed the fetch state ($1)"
    sed "s/^/$TK_LABEL:/" "$TK_W/seed-$1.txt" > "$TK_W/seed-$1.marks"
    tk_marks "$TK_W/seed-$1.marks"
    tk_state_put "$TK_W/state-$1.json"
}

tk_net_start() {
    TK_NET=none
    command -v nft > /dev/null 2>&1 || return 0
    tku=$(id -u pezate-collect 2> /dev/null || true)
    case $tku in '' | *[!0-9]*) return 0 ;; esac
    nft delete table inet "$TK_NFT" 2> /dev/null || true
    if printf '%s\n' \
        "table inet $TK_NFT {" \
        "  set dst4 { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 1024; }" \
        "  set dst6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; size 1024; }" \
        "  chain out {" \
        "    type filter hook output priority 0; policy accept;" \
        "    ip daddr != 127.0.0.0/8 tcp flags & (syn | ack) == syn counter" \
        "    ip daddr $TK_ADDR tcp dport 443 tcp flags & (syn | ack) == syn counter" \
        "    meta skuid $tku ip daddr $TK_ADDR tcp dport 443 tcp flags & (syn | ack) == syn counter" \
        "    ip daddr != 127.0.0.0/8 meta l4proto udp counter" \
        "    meta nfproto ipv6 ip6 daddr != ::1 counter" \
        "    ip daddr != 127.0.0.0/8 tcp flags & (syn | ack) == syn add @dst4 { ip daddr . meta l4proto . th dport }" \
        "    ip daddr != 127.0.0.0/8 meta l4proto udp add @dst4 { ip daddr . meta l4proto . th dport }" \
        "    ip6 daddr != ::1 meta l4proto { tcp, udp } add @dst6 { ip6 daddr . meta l4proto . th dport }" \
        "  }" \
        "}" | nft -f - 2> "$OUT/trk-real-nft.err"; then
        TK_NET=nft
    fi
    printf '%s\n' "$TK_NET" > "$TK_W/net"
}

# tk_net_read <label>: the counters so far (from trk-real-setup on).
tk_net_read() {
    tkn=$(cat "$TK_W/net" 2> /dev/null || echo none)
    tk_mark "$1:net-watch=$tkn"
    [ "$tkn" = nft ] || return 0
    nft -j list table inet "$TK_NFT" > "$OUT/trk-real-$1-nft.json" 2>> "$OUT/trk-real-nft.err" || true
    tk_py net "$1" "$OUT/trk-real-$1-nft.json" "$TK_ADDR" > "$TK_W/$1-net.marks" || true
    tk_marks "$TK_W/$1-net.marks"
}

tk_release() {
    tkrel=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release | tr -d "\"'")
    case $tkrel in
        bookworm | trixie) ;;
        *) infra "trk-real: not Debian 12 or 13: $tkrel" ;;
    esac
    TK_REL=$tkrel
}

tk_addr_load() {
    TK_ADDR=$(cat "$TK_W/addr" 2> /dev/null || true)
    case $TK_ADDR in
        '' | *[!0-9.]*) infra "trk-real: trk-real-setup left no tracker address" ;;
    esac
}

# tk_measure <label> <from-fetch-line> <from-collect-line> <fetch-journal>
# <collect-journal>: everything one fetcher run (and its collector run)
# left, as markers.
tk_measure() {
    tkl=$1
    tk_py fetch "$tkl" "$TK_FAUDIT" "$2" > "$TK_W/$tkl-fetch.marks" ||
        infra "trk-real: cannot read the fetch audit log"
    tk_marks "$TK_W/$tkl-fetch.marks"
    cp "$TK_STATE" "$OUT/trk-real-$tkl-fetch-state.json" 2> /dev/null || true
    tk_py state "$tkl" "$TK_STATE" > "$TK_W/$tkl-state.marks" || infra "trk-real: cannot read the fetch state"
    tk_marks "$TK_W/$tkl-state.marks"
    tk_py said "$tkl" "$4" "$5" > "$TK_W/$tkl-said.marks" || infra "trk-real: cannot read the journals"
    tk_marks "$TK_W/$tkl-said.marks"
    cp "$TK_STATUS" "$OUT/trk-real-$tkl-collect-status.json" 2> /dev/null || true
    tk_py status "$tkl" "$TK_STATUS" > "$TK_W/$tkl-status.marks" || infra "trk-real: cannot read the status file"
    tk_marks "$TK_W/$tkl-status.marks"
    pezate status > "$OUT/trk-real-$tkl-pezate-status.txt" 2>&1 || true
    pezate status --json > "$OUT/trk-real-$tkl-pezate-status.json" 2> /dev/null || true
    tk_py statustext "$tkl" "$OUT/trk-real-$tkl-pezate-status.txt" "$TK_STATUS" \
        > "$TK_W/$tkl-statustext.marks" || infra "trk-real: cannot read pezate status"
    tk_marks "$TK_W/$tkl-statustext.marks"
    tk_py caudit "$tkl" "$TK_CAUDIT" "$3" > "$TK_W/$tkl-caudit.marks" ||
        infra "trk-real: cannot read the collector's audit log"
    tk_marks "$TK_W/$tkl-caudit.marks"
    tk_net_read "$tkl"
}

# tk_run <label> check|systemctl: one fetcher run and the collector run
# it starts (OnSuccess=/OnFailure=), then tk_measure.
tk_run() {
    tkl=$1
    tk_guard
    tk_wait_idle 600
    tkfa=1
    [ ! -f "$TK_FAUDIT" ] || tkfa=$(($(wc -l < "$TK_FAUDIT") + 1))
    tkca=1
    [ ! -f "$TK_CAUDIT" ] || tkca=$(($(wc -l < "$TK_CAUDIT") + 1))
    printf '%s %s\n' "$tkfa" "$tkca" > "$TK_W/$tkl.from"
    tkf0=$(tk_inv "$TK_FUNIT")
    tkc0=$(tk_inv "$TK_CUNIT")
    systemctl reset-failed "$TK_FUNIT" "$TK_CUNIT" 2> /dev/null || true
    if [ "$2" = check ]; then
        tkrc=0
        pezate check > "$OUT/trk-real-$tkl-check.txt" 2>&1 || tkrc=$?
        tk_mark "$tkl:check-exit=$tkrc"
        [ "$tkrc" = 0 ] || failed "trk-real: pezate check was refused (exit $tkrc)"
    else
        systemctl start --no-block "$TK_FUNIT" || infra "trk-real: cannot start $TK_FUNIT"
    fi
    tk_wait_run "$TK_FUNIT" "$tkf0" 1500 || infra "trk-real: $TK_FUNIT did not end in 1500 s"
    tk_unit_marks "$tkl" fetch "$TK_FUNIT"
    tk_journal "$(tk_inv "$TK_FUNIT")" "$OUT/trk-real-$tkl-fetch.txt"
    if tk_wait_run "$TK_CUNIT" "$tkc0" 900; then
        tk_unit_marks "$tkl" collect "$TK_CUNIT"
        tk_journal "$(tk_inv "$TK_CUNIT")" "$OUT/trk-real-$tkl-collect.txt"
    else
        tk_mark "$tkl:collect=not-run"
        : > "$OUT/trk-real-$tkl-collect.txt"
    fi
    [ "$2" != check ] || tk_wait_idle 900
    tk_measure "$tkl" "$tkfa" "$tkca" "$OUT/trk-real-$tkl-fetch.txt" "$OUT/trk-real-$tkl-collect.txt"
}

phase_trk_real_setup() {
    TK_PHASE=after_trk_real_setup
    TK_LABEL=trk-setup
    observe phase "$TK_PHASE" state checked
    tk_release
    tk_mark "trk-setup:release=$TK_REL"
    # No start but the case's own from here on; the timers stay enabled
    # (pezate check refuses with a disabled timer).
    systemctl stop pezate-fetch.timer pezate-scan.timer > /dev/null 2>&1 || true
    tk_wait_idle 900
    for tkt in pezate-fetch.timer pezate-scan.timer; do
        tk_mark "trk-setup:$tkt=$(systemctl is-enabled "$tkt" 2> /dev/null || true)"
    done
    # The network: exactly the runner's one line for the tracker's host.
    tkh=$(ra_runner_hosts)
    tkhn=$(printf '%s\n' "$tkh" | grep -c . || true)
    if [ "$tkhn" != 1 ] || [ "$tkh" != "$TK_HOST" ]; then
        blocked "trk-real: needs the runner's one-host network to the tracker's host (NET=one-host; /etc/hosts names $tkhn hosts at a global address)"
    fi
    TK_ADDR=$(ra_hosts_addr "$TK_HOST")
    [ -n "$TK_ADDR" ] || blocked "trk-real: /etc/hosts gives the tracker's host no IPv4 address"
    tk_mark trk-setup:hosts-line=tracker
    rm -rf "$TK_W"
    install -d -m 0700 "$TK_W" || infra "trk-real: cannot make $TK_W"
    printf '%s\n' "$TK_ADDR" > "$TK_W/addr"
    # The collector without OnSuccess= (no planner run).
    tkfp=$(systemctl show -p FragmentPath --value "$TK_CUNIT")
    case $tkfp in
        /usr/lib/systemd/system/* | /lib/systemd/system/*) ;;
        *) infra "trk-real: the collector unit is not the shipped file: $tkfp" ;;
    esac
    grep -v '^[[:space:]]*OnSuccess[[:space:]]*=' "$tkfp" > "/etc/systemd/system/$TK_CUNIT.tmp" &&
        mv "/etc/systemd/system/$TK_CUNIT.tmp" "/etc/systemd/system/$TK_CUNIT" ||
        infra "trk-real: cannot copy the collector unit"
    # The fetcher's shipped ExecStart= (one line), kept for trk-real-off.
    tkfp=$(systemctl show -p FragmentPath --value "$TK_FUNIT")
    grep '^ExecStart=' "$tkfp" > "$TK_W/execstart" || true
    [ "$(wc -l < "$TK_W/execstart")" = 1 ] || infra "trk-real: $tkfp has not exactly one ExecStart="
    cp "$TK_W/execstart" "$OUT/trk-real-execstart.txt"
    install -d -m 0755 "$TK_DROP" || infra "trk-real: cannot make $TK_DROP"
    printf '%s\n' '# Test only (p50): no per-host delay before the requests.' '[Service]' \
        'Environment=PEZATE_FETCH_JITTER_MAX_SECS=0' > "$TK_DROP/60-scenario-trk-real.conf" ||
        infra "trk-real: cannot write the fetcher drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
    [ -n "$(systemctl show -p OnSuccess --value "$TK_CUNIT")" ] || tk_mark trk-setup:on-success-cleared
    systemctl show -p Environment --value "$TK_FUNIT" | grep -q 'PEZATE_FETCH_JITTER_MAX_SECS=0' &&
        tk_mark trk-setup:jitter-0
    # What earlier runs (the install's) did; the case's own runs are
    # counted from the next line of the fetch audit log.
    tkq=$(tk_py requests "$TK_FAUDIT" 1) || infra "trk-real: cannot read the fetch audit log"
    tk_mark "trk-setup:tracker-requests-before=${tkq%% *}"
    tk_mark "trk-setup:other-source-requests-before=${tkq#* }"
    tkfa=1
    [ ! -f "$TK_FAUDIT" ] || tkfa=$(($(wc -l < "$TK_FAUDIT") + 1))
    printf '%s\n' "$tkfa" > "$TK_W/fa-setup"
    if [ -f "$TK_STATE" ]; then
        tk_py state trk-setup "$TK_STATE" > "$TK_W/setup-state.marks" || true
        tk_marks "$TK_W/setup-state.marks"
    else
        tk_mark trk-setup:state=absent
    fi
    [ ! -e "$TK_GZ" ] || tk_mark trk-setup:tracker-file=present
    tk_net_start
    tk_mark "trk-setup:net-watch=$TK_NET"
    tk_mark trk-setup:done
    copy_logs
}

phase_trk_real_spread() {
    TK_PHASE=after_trk_real_spread
    TK_LABEL=spread
    observe phase "$TK_PHASE" state checked
    tk_addr_load
    if [ "$(tk_requests)" != 0 ]; then
        tk_mark spread:not-run=already-requested
        copy_logs
        return 0
    fi
    tk_seed crates
    tk_run spread systemctl
    copy_logs
}

phase_trk_real_first() {
    TK_PHASE=after_trk_real_first
    TK_LABEL=first
    observe phase "$TK_PHASE" state checked
    tk_addr_load
    if [ "$(tk_requests)" = 0 ]; then
        tk_seed first
        tk_run first check
        tk_mark first:driven=check
    else
        # An earlier run (a host whose spread delay is 0) made the first
        # request: measure that one.
        tk_mark first:driven=earlier
        tk_measure first 1 1 /dev/null /dev/null
    fi
    tkfs=$(sed -n 's/^first:sha256=//p' "$TK_W/first-fetch.marks" | head -n 1)
    [ -n "$tkfs" ] || tkfs=-
    printf '%s\n' "$tkfs" > "$TK_W/sha256"
    tk_py gz first "$TK_GZ" "$tkfs" > "$TK_W/first-gz.marks" || infra "trk-real: cannot read the fetched file"
    tk_marks "$TK_W/first-gz.marks"
    cp "$TK_REC" "$OUT/trk-real-first-record.json" 2> /dev/null || true
    tk_py record first "$TK_REC" "$TK_HOST" "$tkfs" > "$TK_W/first-record.marks" || true
    tk_marks "$TK_W/first-record.marks"
    tk_py feed first "$TK_FEED" "$tkfs" > "$TK_W/first-feed.marks" || true
    tk_marks "$TK_W/first-feed.marks"
    tk_py lm "$TK_STATE" > "$TK_W/first.lm" || echo - > "$TK_W/first.lm"
    copy_logs
}

# trk-real-keys: the keys of the fetched file outside the collector's
# allow lists (recorded): lib/deb_tracker_real.py keys; then (judged)
# the collector's skipped_keys against them: lib/deb_tracker_real.py
# skipcheck. Runs
# while the file is still in the VM (trk-real-end deletes it); makes no
# request.
phase_trk_real_keys() {
    TK_PHASE=after_trk_real_keys
    TK_LABEL=keys
    observe phase "$TK_PHASE" state checked
    tk_wait_idle 600
    tkr=0
    tk_py keys "$TK_GZ" > "$TK_W/keys.marks" 2> /dev/null || tkr=$?
    tk_marks "$TK_W/keys.marks"
    [ "$tkr" = 0 ] || tk_mark "keys:helper-exit=$tkr"
    tkr=0
    tk_py skipcheck "$TK_W/keys.marks" "$TK_W/first-caudit.marks" "$TK_W/first-status.marks" \
        "$TK_W/first-said.marks" "$TK_FEED" > "$TK_W/skip.marks" 2> /dev/null || tkr=$?
    tk_marks "$TK_W/skip.marks"
    [ "$tkr" = 0 ] || tk_mark "keys:skip:helper-exit=$tkr"
    # Recorded, not judged: the fixed versions the collector cannot read,
    # counted by shape (lib/deb_tracker_real.py badver).
    tkr=0
    tk_py badver "$TK_GZ" > "$TK_W/badver.marks" 2> /dev/null || tkr=$?
    tk_marks "$TK_W/badver.marks"
    [ "$tkr" = 0 ] || tk_mark "badver:helper-exit=$tkr"
    # Judged: the collector's count of them (read as not fixed) in its
    # audit line, status file and stdout (lib/deb_tracker_real.py
    # unfixcheck).
    tkr=0
    tk_py unfixcheck "$TK_W/first-caudit.marks" "$TK_W/first-status.marks" "$TK_W/first-said.marks" \
        "$TK_W/badver.marks" > "$TK_W/unfix.marks" 2> /dev/null || tkr=$?
    tk_marks "$TK_W/unfix.marks"
    [ "$tkr" = 0 ] || tk_mark "unfix:helper-exit=$tkr"
    copy_logs
}

phase_trk_real_again() {
    TK_PHASE=after_trk_real_again
    TK_LABEL=again
    observe phase "$TK_PHASE" state checked
    tk_addr_load
    tk_seed crates
    tk_run again systemctl
    copy_logs
}

phase_trk_real_cond() {
    TK_PHASE=after_trk_real_cond
    TK_LABEL=cond
    observe phase "$TK_PHASE" state checked
    tk_addr_load
    # The source on again: the shipped ExecStart=.
    rm -f "$TK_DROP/70-scenario-trk-off.conf"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl show -p ExecStart --value "$TK_FUNIT" | grep -q -- '--debian-tracker off' ||
        tk_mark cond:execstart-without-off
    # What the fetcher needs for a conditional request: the file and a
    # validator in its row.
    if [ -f "$TK_GZ" ] && [ "$(cat "$TK_W/first.lm" 2> /dev/null || echo -)" != - ]; then
        tk_mark cond:ims-preconditions=met
    else
        tk_mark cond:ims-preconditions=missing
    fi
    tk_seed rewind
    tk_run cond systemctl
    tk_py cmpstate cond "$(cat "$TK_W/first.lm")" "$TK_STATE" > "$TK_W/cond-cmp.marks" || true
    tk_marks "$TK_W/cond-cmp.marks"
    if grep -qx 'cond:tracker=not-modified' "$TK_W/cond-fetch.marks" ||
        grep -qx 'cond:tracker=older-copy' "$TK_W/cond-fetch.marks"; then
        tk_mark cond:body-not-taken-again
        tk_mark cond:conditional-honored
    elif grep -qx 'cond:tracker=written' "$TK_W/cond-fetch.marks"; then
        if grep -qx 'cond:last-modified=newer' "$TK_W/cond-cmp.marks"; then
            tk_mark cond:result=written-newer
            tk_mark cond:conditional-honored
        else
            tk_mark cond:result=written-same
        fi
    fi
    copy_logs
}

phase_trk_real_off() {
    TK_PHASE=after_trk_real_off
    TK_LABEL=off
    observe phase "$TK_PHASE" state checked
    tk_addr_load
    tkes=$(sed -n 's/^ExecStart=//p' "$TK_W/execstart")
    [ -n "$tkes" ] || infra "trk-real: no ExecStart= kept"
    printf '%s\n' '# Test only (p50): root turns the Debian tracker source off.' '[Service]' \
        'ExecStart=' "ExecStart=$tkes --debian-tracker off" > "$TK_DROP/70-scenario-trk-off.conf" ||
        infra "trk-real: cannot write the off drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl show -p ExecStart --value "$TK_FUNIT" | grep -q -- '--debian-tracker off' &&
        tk_mark off:execstart-has-off
    # The tracker would be due if it were on.
    tk_seed rewind
    tk_run off systemctl
    copy_logs
}

phase_trk_real_end() {
    TK_PHASE=after_trk_real_end
    TK_LABEL=end
    observe phase "$TK_PHASE" state checked
    tk_addr_load
    tk_wait_idle 600
    tkq=$(tk_py requests "$TK_FAUDIT" 1) || infra "trk-real: cannot read the fetch audit log"
    tk_mark "end:tracker-requests=${tkq%% *}"
    tkq=$(tk_py requests "$TK_FAUDIT" "$(cat "$TK_W/fa-setup")") ||
        infra "trk-real: cannot read the fetch audit log"
    tk_mark "end:case-tracker-requests=${tkq%% *}"
    tk_mark "end:case-other-source-requests=${tkq#* }"
    cp "$TK_FAUDIT" "$OUT/trk-real-fetch-audit.jsonl" 2> /dev/null || true
    tk_net_read end
    nft delete table inet "$TK_NFT" 2> /dev/null || true
    # Before the data is deleted: the records whose fixed version the
    # collector cannot read appear nowhere (lib/deb_tracker_real.py
    # unfixscan; counts only).
    tkr=0
    tk_py unfixscan "$TK_GZ" "$TK_FEED" "$TK_STATUS" "$TK_CAUDIT" "$OUT" > "$TK_W/end-unfix.marks" 2> /dev/null ||
        tkr=$?
    tk_marks "$TK_W/end-unfix.marks"
    [ "$tkr" = 0 ] || tk_mark "end:unfix:helper-exit=$tkr"
    # The tracker's data stays in the VM only until here.
    rm -f "$TK_GZ" "$TK_REC" "$TK_FEED" "$TK_IN/.debian-tracker.json.gz.tmp"
    if [ ! -e "$TK_GZ" ] && [ ! -e "$TK_FEED" ]; then
        tk_mark end:tracker-data-deleted
    fi
    tk_py outscan "$OUT" "$(cat "$TK_W/sha256" 2> /dev/null || echo -)" > "$TK_W/out.marks" || true
    tk_marks "$TK_W/out.marks"
    rm -rf "$TK_W"
    copy_logs
}
