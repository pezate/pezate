# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, run_planner, json_field, fill, installed_version, plan_field,
# exec_audit_lines, keep_out, $OUT, $BASE, $LIB, $CASE, $HOST_ID_FILE;
# ap_status, ap_wait, ap_now and $AP_WORK of lib/auto_policy_guest.sh;
# and lib/secrepo_guest.sh). Inside a disposable test VM only.
#
# k50: automatic approval with its security-update check (pezate(1)
# AUTOMATIC APPROVAL, "The security-update check") against the synthetic
# security pocket of lib/secrepo_guest.sh. The host is declared PL0 with
# approval.mode = "auto-low-risk" and the signed policy of auto-setup.
# The repositories are signed with throwaway keys; each round
# bind-mounts a keyring with the throwaway "main" key over
# /usr/share/keyrings/ubuntu-archive-keyring.gpg and unmounts it at its
# end, so every round marks <round>:real-ubuntu-keyring-not-exercised:
# the real Ubuntu keyring is never what the check verified with. After
# each round the keyring's SHA-256 and dpkg --verify of its package are
# recorded (<round>:after:...).
#
# Packages (one file under /usr/share/pzt-sec-demo/ each): pzt-sec-demo
# (native arch), pzt-sec-demo-all (arch all) and postgresql-pzt-sec-demo
# (a name the fixed data list matches by its postgresql* prefix), each
# 1.0-1 installed with dpkg -i (its stanza is also in the round's
# repository, so it is not marked as a build from elsewhere) and
# 1.0-1ubuntu0.1 offered. Only the round's package is installed in a
# round. Every plan is made with the recorded-answer mechanism of
# phase_plan (lib/guest.sh): the request written first, the case's
# answer.tmpl.json filled in under its key, then submitted; the plan ids
# are pp-20261201-0NNN (ag-swap from 0101). A plan left waiting at the end of its round is
# rejected (pezate reject) so the next round starts with none.
#
# Phases:
#   ag-gate (after auto-setup): the rounds below, in this order.
#   ag-swap (after ag-gate): the cached .deb replaced between the check
#     just before step 0 and the check right before the apply. Last,
#     because a failed automatic apply stops automatic approval. When the
#     rollback waits for a reboot it exits 10 (after keep_out); the
#     after-reboot phase (pin-step ag-swap) records the plan and puts the
#     host back.
#
# Rounds of ag-gate:
#   good         from the good repository (Origin Ubuntu, Suite
#                noble-security, Codename noble, signed with "main"):
#                approved automatically and applied. Before it, decoy
#                files are put in /var/cache/apt/archives under other
#                names of the same package (another version, another
#                architecture, all, the version spelled with epoch 0, the
#                installed version), root 0644, garbage content, atime
#                set far before mtime: the gate reads only the approved
#                name_version_arch.deb, so none is read (relatime updates
#                an atime older than the mtime on a read) and none makes
#                the check refuse. The decision's time is recorded.
#   withdraw     while good is verifying (no other plan starts then),
#                pzt-sec-demo-all is planned and approved automatically;
#                then a copy of gpgv owned by nobody is bind-mounted over
#                /usr/bin/gpgv (the gate is not ready: status says so),
#                and when good is done the check just before step 0
#                takes the approval back (auto_withdrawn with the gate's
#                code); gpgv unmounted and checked
#   keyring-gone an empty tmpfs mounted over /usr/share/keyrings (the
#                keyring missing), and the plan made at once (no wait for
#                the status reread): the decision refuses
#                (auto_keyring_unsafe), and status read right after the
#                decision is logged shows the gate not ready as of the
#                decision's read of the policy (read_at not before the
#                plan_accepted). Expects the 0.5.1 behaviour: before it,
#                gate_ready changed only with the reread for status,
#                about every minute
#   other-key    the repository signed with "other"; apt reads it with
#                Signed-By that key, the check with the overlay keyring
#   other-suite  Suite noble-updates (directory still noble-security)
#   other-origin Origin pzt-other
#   third-party  the good repository plus a third party serving the same
#                name and version (the same file) from its own
#                dists/noble-security, signed with "third" (apt reads it
#                with Signed-By that key)
#   other-sha    the good repository plus one signed with "main" (Origin
#                Ubuntu, Suite noble-security) whose pzt-sec-demo
#                1.0-1ubuntu0.1 is another build (another SHA-256)
#   data-name    postgresql-pzt-sec-demo from the good repository
#
# Markers in after_ag_gate (and after_ag_swap, after_ag_swap_reboot),
# besides lib/secrepo_guest.sh's (<round>:keyring=overlay, <round>:
# update-rc=, <round>:lists=, <round>:candidate:<pkg>=, overlay-off:...):
#   fetch-timer:stopped   ag_fetch_stop, at the start of ag-gate and ag-swap
#   <round>:real-ubuntu-keyring-not-exercised
#   <round>:submitted | <round>:no-request | <round>:submit-refused=<code>
#     | <round>:planning-skipped
#   <round>:decision=<event>, <round>:decision:code=<c>,
#   <round>:decision:detail=<d>, <round>:withdrawn=<c>,
#   <round>:apply-started=<n>, <round>:post-check=<r>,
#   <round>:stopped=<c>, <round>:notify:<kind>=<n>,
#   <round>:notify:<kind>:first-code=<c>,
#   <round>:notify:<kind>:codes=<c>+<c>..., <round>:approved:...,
#   <round>:seconds:accepted-to-decision=<n>   (lib/auto_gate_audit.py)
#   <round>:state=<s>, <round>:approved-by=<w>|null, <round>:failure=<c>,
#   <round>:reason=<c>   pezate status <plan> --json at the round's end
#   <round>:rejected | <round>:reject-failed
#   <round>:installed=<version>, <round>:content=good|alt|old|other|none
#   <round>:after:unmounted|still-mounted, <round>:after:hash=original|
#   changed, <round>:after:dpkg-verify=clean|changed
#   good:wall-seconds:submit-to-decision=<n>  (polled every second)
#   good:lists-files=<n>, good:lists-bytes=<n>  what the check scanned
#   decoys:placed=<n>, archives:atime=<mount option>,
#   decoy:<tag>:atime=unchanged|changed|gone
#   withdraw:state-at-decision=<s> (once approved, at most 30 s after
#   the decision), withdraw:gpgv:unsafe-mounted,
#   withdraw:gpgv:after=unmounted|still-mounted,
#   withdraw:gpgv:hash=original|changed, withdraw:gpgv:dpkg-verify=clean|changed
#   keyring-gone:tmpfs-mounted, keyring-gone:tmpfs=unmounted|still-mounted
#   keyring-now:...   ag_now, status read once, right after the decision
#     of keyring-gone is in the audit log (no wait for gate_ready):
#     keyring-now:decision-seen=<event>|none, keyring-now:gate-ready=
#     true|false|other, keyring-now:code=<c>|null|other,
#     keyring-now:read-at=after-accepted|before-accepted|none (read_at
#     against the plan's plan_accepted ts, 1 s resolution),
#     keyring-now:read-at-vs-mount=after-mount|before-mount|none,
#     keyring-now:seconds:mount-to-status=<n>; raw ag-status-keyring-now.json
#   lists:links-set-aside=<n>, lists:not-plain-left=<n>   ag_lists_aside
#   notready:..., keyring-back:..., ready-again:...
#     ag_gate_wait (<tag>:gate-wait=seen|timed-out, gate-wait-seconds=)
#   good-done:..., end:...                            ap_status
#     (with <tag>:stop-reason= and <tag>:text:manual:stop-reason=)
#   ag-gate:done
# ag-swap:
#   swap:watcher=swapped|no-start-seen, swap:at=apply-started,
#   swap:installed-content=good|alt|old|other|none (right after the run)
#   swap:end-state=<s>, swap:...   as for the rounds above
#   swap:rebooting (exit 10) | ag-swap:done
# after_ag_swap_reboot: swap:state=<s>, swap:failure=<c>, swap:reason=<c>,
#   swap:installed=<v>, swap:content=..., keyring:hash=original|changed,
#   keyring:dpkg-verify=clean|changed, status markers (tag after-reboot),
#   cleanup:... of secrepo_teardown, ag-swap-reboot:done

AG_W=/var/tmp/pzt-ag
AG_P=
AG_N=0
AG_PKGS="pzt-sec-demo pzt-sec-demo-all postgresql-pzt-sec-demo"
AG_LOG=/var/log/pezate-exec/audit.jsonl
AG_GPGV=/usr/bin/gpgv
AG_KEYRINGS=/usr/share/keyrings
AG_TO=1.0-1ubuntu0.1

ag_mark() { observe phase "$AG_P" path-present "$1"; }

# No fetch run from here on. pezate-fetch.timer is hourly; on the closed
# network a run started inside an automatic update's verify window fails,
# the second check sees one more failed unit and rolls the plan back, and
# the result would depend on the time of day. Stopped as first-fill does.
ag_fetch_stop() {
    systemctl stop pezate-fetch.timer || infra "$AG_P: cannot stop pezate-fetch.timer"
    systemctl stop pezate-fetch.service || infra "$AG_P: cannot stop pezate-fetch.service"
    f81_wait_idle
    ag_mark fetch-timer:stopped
}

# The content of the installed demo file of <name>, by the tag the
# library put in it.
ag_content() {
    f=/usr/share/pzt-sec-demo/$1
    if [ ! -f "$f" ]; then
        echo none
        return 0
    fi
    case $(cat "$f") in
        *"(good)") echo good ;;
        *"(alt)") echo alt ;;
        *"(old)") echo old ;;
        *) echo other ;;
    esac
}

# ag_only <name>: only that demo package installed, at 1.0-1.
ag_only() {
    for p in $AG_PKGS; do
        [ "$p" != "$1" ] || continue
        if [ -n "$(installed_version "$p")" ]; then
            dpkg --purge "$p" >> "$OUT/ag-dpkg.txt" 2>&1 || infra "cannot purge $p"
        fi
    done
    case $1 in
        pzt-sec-demo) d=$AG_OLD_DEMO ;;
        pzt-sec-demo-all) d=$AG_OLD_ALL ;;
        *) d=$AG_OLD_DATA ;;
    esac
    if [ "$(installed_version "$1")" != 1.0-1 ]; then
        dpkg -i "$d" >> "$OUT/ag-dpkg.txt" 2>&1 || infra "cannot install $1 1.0-1"
    fi
    [ "$(installed_version "$1")" = 1.0-1 ] || infra "$1 is not at 1.0-1"
}

# ag_plan <round> <name> <cve>: a plan upgrading <name> to $AG_TO, made
# as phase_plan makes one; PLAN_ID and AG_AUDIT0 are set. 0 when it was
# submitted.
ag_plan() {
    AG_N=$((AG_N + 1))
    PLAN_ID=$(printf 'pp-20261201-%04d' "$AG_N")
    work=/var/lib/pezate/scenario
    rm -rf "$work"
    install -d -m 0750 -o pezate -g pezate "$work" "$work/rec"
    req=$work/request.json
    PLAN_STEP=ag-request-$1
    if ! run_planner "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$PLAN_ID" || [ ! -s "$req" ]; then
        ag_mark "$1:no-request"
        return 1
    fi
    cp "$req" "$OUT/ag-request-$1.json"
    NOW=$(json_field "$req" created_at)
    INVENTORY_HASH=$(json_field "$req" inventory_hash)
    key=$(json_field "$req" request_key)
    case $key in
        *[!0-9a-f]* | '') infra "bad request_key" ;;
    esac
    HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
    EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
    fill "$CASE/answer.tmpl.json" "$work/rec/$key.tmpl"
    sed -e "s|@AG_NAME@|$2|g" -e "s|@AG_FROM@|$(installed_version "$2")|g" \
        -e "s|@AG_TO@|$AG_TO|g" -e "s|@AG_CVE@|$3|g" "$work/rec/$key.tmpl" > "$work/rec/$key.json"
    rm -f "$work/rec/$key.tmpl"
    chown pezate:pezate "$work/rec/$key.json"
    cp "$work/rec/$key.json" "$OUT/ag-recording-$1.json"
    PLAN_STEP=ag-submit-$1
    plan_audit_n0=$(plan_audit_lines)
    AG_AUDIT0=$(exec_audit_lines)
    if ! run_planner "PEZATE_PLAN_RECORDINGS=$work/rec" "PEZATE_PLAN_NOW=$NOW" \
        "PEZATE_PLAN_PLAN_ID=$PLAN_ID"; then
        code=$(python3 -I -c '
import json, sys
c = ""
for line in open(sys.argv[1]):
    if line.strip():
        j = json.loads(line)
        if j.get("event") == "submit_failed":
            c = str((j.get("data") or {}).get("executor_code") or "")
print(c)' /var/lib/pezate/audit.jsonl 2> /dev/null) || code=""
        case $code in *[!a-z0-9_]* | '') code=none ;; esac
        ag_mark "$1:submit-refused=$code"
        return 1
    fi
    if tail -n "+$((plan_audit_n0 + 1))" /var/lib/pezate/audit.jsonl 2> /dev/null |
        grep -qF '"event":"planning_skipped"'; then
        ag_mark "$1:planning-skipped"
        return 1
    fi
    ag_mark "$1:submitted"
    return 0
}

# The plan's hash, once the executor shows the plan (at most 60 s).
ag_hash() {
    w=0
    while [ "$w" -lt 60 ]; do
        h=$(plan_field plan_hash)
        case $h in
            '' | *[!0-9a-z:]*) ;;
            *) echo "$h"; return 0 ;;
        esac
        sleep 1
        w=$((w + 1))
    done
    echo -
}

# ag_wait_event <events,...> <secs>: the first of them for this plan.
ag_wait_event() {
    python3 -I "$LIB/auto_gate_audit.py" wait "$AG_LOG" "$AG_AUDIT0" "$AG_HASH" "$1" "$2" 2> /dev/null || echo none
}

# ag_wait_state <secs> <state>...: until the plan is in one of them.
ag_wait_state() {
    t=$1
    shift
    w=0
    while :; do
        s=$(plan_field state)
        for x in "$@"; do
            [ "$s" != "$x" ] || return 0
        done
        [ "$w" -lt "$t" ] || return 0
        sleep 3
        w=$((w + 3))
    done
}

# ag_audit_marks <round> [options of auto_gate_audit.py marks]
ag_audit_marks() {
    r=$1
    shift
    python3 -I "$LIB/auto_gate_audit.py" marks "$AG_LOG" "$AG_AUDIT0" "$AG_HASH" "$r" "$@" \
        > "$AG_W/marks" 2> /dev/null || infra "cannot read the audit log for $r"
    while read -r x; do
        ag_mark "$x"
    done < "$AG_W/marks"
}

# ag_plan_marks <round> <name>: the plan and the package now.
ag_plan_marks() {
    ag_mark "$1:state=$(plan_field state)"
    ab=$(plan_field approved_by)
    ag_mark "$1:approved-by=${ab:-null}"
    f=$(plan_field failure)
    [ -z "$f" ] || ag_mark "$1:failure=$f"
    rs=$(plan_field reason)
    [ -z "$rs" ] || ag_mark "$1:reason=$rs"
    ag_mark "$1:installed=$(installed_version "$2")"
    ag_mark "$1:content=$(ag_content "$2")"
}

ag_reject() {
    case $(plan_field state) in
        pending | approved)
            if pezate reject "$PLAN_ID" --reason "scenario round over" > "$OUT/ag-reject-$1.txt" 2>&1; then
                ag_mark "$1:rejected"
            else
                ag_mark "$1:reject-failed"
            fi
            ;;
    esac
}

# ag_overlay_off <round>: the overlay off, and the keyring as it was?
ag_overlay_off() {
    secrepo_overlay_off
    if secrepo_keyring_mounted; then
        ag_mark "$1:after:still-mounted"
    else
        ag_mark "$1:after:unmounted"
    fi
    if [ "$(secrepo_sha "$SECREPO_KEYRING")" = "$SECREPO_KEYRING_SHA" ]; then
        ag_mark "$1:after:hash=original"
    else
        ag_mark "$1:after:hash=changed"
    fi
    rc=0
    dpkg --verify "$SECREPO_KEYRING_PKG" > "$AG_W/verify" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && [ ! -s "$AG_W/verify" ]; then
        ag_mark "$1:after:dpkg-verify=clean"
    else
        ag_mark "$1:after:dpkg-verify=changed"
    fi
}

# ag_begin <round> <name> <source function>: the round's package, the
# overlay, its sources and apt-get update of them.
ag_begin() {
    ag_only "$2"
    secrepo_overlay_on main
    "$3"
    secrepo_update "$1"
    secrepo_candidate "$1" "$2"
    ag_mark "$1:real-ubuntu-keyring-not-exercised"
}

ag_src_good() { secrepo_source good; }
ag_src_other_key() { secrepo_source other-key "$SECREPO_W/keys/other.gpg"; }
ag_src_other_suite() { secrepo_source other-suite; }
ag_src_other_origin() { secrepo_source other-origin; }
ag_src_third_party() {
    secrepo_source good
    secrepo_source_also third-party "$SECREPO_W/keys/third.gpg"
}
ag_src_other_sha() {
    secrepo_source good
    secrepo_source_also other-sha
}

# ag_refusal_round <round> <name> <cve> <source function>: a plan that
# must wait for a person.
ag_refusal_round() {
    ag_begin "$1" "$2" "$4"
    AG_HASH=-
    if ag_plan "$1" "$2" "$3"; then
        AG_HASH=$(ag_hash)
        ag_wait_event auto_not_eligible,auto_approved 300 > /dev/null
        sleep 2
        ag_audit_marks "$1"
        ag_plan_marks "$1" "$2"
        ag_reject "$1"
    fi
    ag_overlay_off "$1"
}

# Decoys in apt's cache: other names of pzt-sec-demo. Garbage content,
# root 0644, mtime now, atime in 2001.
ag_decoys_place() {
    A=$SECREPO_ARCH
    X=amd64
    [ "$A" != amd64 ] || X=arm64
    : > "$AG_W/decoys"
    for e in "other-version pzt-sec-demo_1.0-1ubuntu0.2_$A.deb" \
        "other-arch pzt-sec-demo_1.0-1ubuntu0.1_$X.deb" \
        "arch-all pzt-sec-demo_1.0-1ubuntu0.1_all.deb" \
        "epoch-zero pzt-sec-demo_0%3a1.0-1ubuntu0.1_$A.deb" \
        "installed pzt-sec-demo_1.0-1_$A.deb"; do
        set -- $e
        f=$SECREPO_ARCHIVES/$2
        head -c 4096 /dev/urandom > "$AG_W/decoy.tmp"
        install -o root -g root -m 0644 "$AG_W/decoy.tmp" "$f" || infra "cannot place a decoy"
        touch -a -d '2001-01-01 00:00:00 UTC' "$f"
        printf '%s %s %s\n' "$1" "$f" "$(stat -c %X "$f")" >> "$AG_W/decoys"
    done
    rm -f "$AG_W/decoy.tmp"
    ag_mark "decoys:placed=$(wc -l < "$AG_W/decoys" | tr -d ' ')"
    o=$(findmnt -n -o OPTIONS -T "$SECREPO_ARCHIVES" 2> /dev/null | tr ',' '\n' |
        grep -E '^(noatime|relatime|strictatime|lazytime)$' | head -n 1 || true)
    ag_mark "archives:atime=${o:-default}"
}

# ag_decoys_check [<stage>]: decoy:<tag>:atime[:<stage>]=...
ag_decoys_check() {
    s=${1:+:$1}
    while read -r tag f at; do
        if [ ! -e "$f" ]; then
            ag_mark "decoy:$tag:atime$s=gone"
        elif [ "$(stat -c %X "$f")" = "$at" ]; then
            ag_mark "decoy:$tag:atime$s=unchanged"
        else
            ag_mark "decoy:$tag:atime$s=changed"
        fi
    done < "$AG_W/decoys"
}

# A watcher (background, at most 900 s) of the decoys' atimes: on the
# first change, the decoy's tag and the last event of the executor's
# audit log then, in $AG_W/decoy-watch (decoy-read:<tag>:after=<event>).
ag_decoys_watch() {
    python3 -I - "$AG_W/decoys" "$AG_LOG" > "$AG_W/decoy-watch" 2> /dev/null <<'PY' &
import json, os, re, sys, time
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
end = time.monotonic() + 900
seen = set()
while time.monotonic() < end and len(seen) < len(rows):
    for tag, f, at in rows:
        if tag in seen:
            continue
        try:
            now = str(int(os.stat(f).st_atime))
        except OSError:
            continue
        if now != at:
            seen.add(tag)
            last = "none"
            try:
                with open(sys.argv[2], "rb") as g:
                    for line in g.read().split(b"\n")[-40:]:
                        if line.strip():
                            e = json.loads(line).get("event")
                            if isinstance(e, str) and re.match(r"^[a-z0-9_]{1,64}$", e):
                                last = e
            except (OSError, ValueError):
                pass
            print("decoy-read:%s:after=%s" % (tag, last), flush=True)
    time.sleep(0.1)
PY
    AG_DECOY_WATCH=$!
}

ag_decoys_watch_end() {
    [ -n "${AG_DECOY_WATCH:-}" ] || return 0
    kill "$AG_DECOY_WATCH" 2> /dev/null || true
    wait "$AG_DECOY_WATCH" 2> /dev/null || true
    AG_DECOY_WATCH=
    while read -r x; do
        ag_mark "$x"
    done < "$AG_W/decoy-watch"
}

# Undo what a stopped round may have left: the gpgv bind mount, the
# tmpfs over the keyrings, the data-like package; then the library.
ag_cleanup() {
    if [ -n "${AG_DECOY_WATCH:-}" ]; then
        kill "$AG_DECOY_WATCH" 2> /dev/null || true
    fi
    if awk -v p="$AG_GPGV" '$5 == p { f = 1 } END { exit !f }' /proc/self/mountinfo; then
        umount "$AG_GPGV" 2> /dev/null || true
    fi
    if awk -v p="$AG_KEYRINGS" '$5 == p && $0 ~ / - tmpfs / { f = 1 } END { exit !f }' /proc/self/mountinfo; then
        umount "$AG_KEYRINGS" 2> /dev/null || true
    fi
    if [ -n "$(installed_version postgresql-pzt-sec-demo)" ]; then
        dpkg --purge postgresql-pzt-sec-demo >> "$OUT/ag-dpkg.txt" 2>&1 || true
    fi
    rm -f "$SECREPO_ARCHIVES"/postgresql-pzt-sec-demo_*
    secrepo_teardown || true
    ag_lists_back
    rm -rf "$AG_W"
}

# The harness installs pezate from a local file: repository, for which
# apt keeps its lists as symbolic links; the security-update check
# refuses every list that is not a plain file of root's (pezate(1),
# auto_lists_unreadable), so those links are moved aside for the rounds
# and put back at the end. The rounds' own lists are plain files.
AG_ASIDE=/var/tmp/pzt-ag-lists-aside
ag_lists_aside() {
    install -d -m 0700 "$AG_ASIDE"
    find /var/lib/apt/lists -maxdepth 1 -type l -name '*_Packages' \
        -exec mv -t "$AG_ASIDE" {} + || infra "cannot move the harness's list links aside"
    ls -1 "$AG_ASIDE" > "$OUT/ag-lists-aside.txt"
    ag_mark "lists:links-set-aside=$(wc -l < "$OUT/ag-lists-aside.txt" | tr -d ' ')"
    n=$(find /var/lib/apt/lists -maxdepth 1 ! -type f ! -type d | wc -l | tr -d ' ')
    ag_mark "lists:not-plain-left=$n"
}
ag_lists_back() {
    [ -d "$AG_ASIDE" ] || return 0
    find "$AG_ASIDE" -mindepth 1 -maxdepth 1 -exec mv -n -t /var/lib/apt/lists {} + 2> /dev/null || true
    rmdir "$AG_ASIDE" 2> /dev/null || true
}

# ag_gate_wait <phase> <tag> <true|false>: status, once its gate_ready is
# the wanted value (polled every 3 s, at most 150 s: the executor looks
# at the gate's roots again about every minute); <tag>:gate-wait=seen or
# timed-out, then ap_status's markers.
ag_gate_wait() {
    w=0
    r=timed-out
    while [ "$w" -lt 150 ]; do
        g=$(pezate status --json 2> /dev/null | python3 -I -c '
import json, sys
a = json.load(sys.stdin).get("auto_approval") or {}
print("true" if a.get("gate_ready") is True else "false" if a.get("gate_ready") is False else "none")' 2> /dev/null) || g=none
        if [ "$g" = "$3" ]; then
            r=seen
            break
        fi
        sleep 3
        w=$((w + 3))
    done
    observe phase "$1" path-present "$2:gate-wait=$r"
    observe phase "$1" path-present "$2:gate-wait-seconds=$w"
    ap_status "$1" "$2"
}

# ag_now <tag> <event seen> <status json>: the gate as status showed it
# in <status json>, read right after the decision (see the markers at the
# top). Uses $AG_LOG, $AG_AUDIT0, $AG_HASH, $AG_MOUNTED, $AG_MOUNTED_S.
ag_now() {
    case $2 in '' | *[!a-z_]*) an_e=other ;; *) an_e=$2 ;; esac
    ag_mark "$1:decision-seen=$an_e"
    ag_mark "$1:seconds:mount-to-status=$(($(date +%s) - AG_MOUNTED_S))"
    python3 -I - "$3" "$AG_LOG" "$AG_AUDIT0" "$AG_HASH" "$AG_MOUNTED" "$1" \
        <<'PY' > "$AG_W/now" 2> /dev/null || infra "cannot read the status for $1"
import json, re, sys
sj, log, start, h, mounted, tag = sys.argv[1:7]
TS = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
WORD = re.compile(r"^[a-z0-9_]{1,64}$")
try:
    with open(sj, "rb") as f:
        s = json.loads(f.read(1024 * 1024))
except (OSError, ValueError):
    s = {}
a = s.get("auto_approval") if isinstance(s, dict) else None
if not isinstance(a, dict):
    a = {}
print(tag + ":gate-ready=" + {True: "true", False: "false"}.get(a.get("gate_ready"), "other"))
c = a.get("code")
print(tag + ":code=" + ("null" if c is None else (c if isinstance(c, str) and WORD.match(c) else "other")))
r = a.get("read_at")
r = r if isinstance(r, str) and TS.match(r) else None
acc = None
try:
    with open(log, "rb") as f:
        raw = f.read().split(b"\n")
except OSError:
    raw = []
for i, b in enumerate(raw):
    if i < int(start) or not b.strip():
        continue
    try:
        j = json.loads(b)
    except ValueError:
        continue
    if not isinstance(j, dict) or j.get("event") != "plan_accepted":
        continue
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    t = j.get("ts")
    if d.get("plan_hash") == h and isinstance(t, str) and TS.match(t):
        acc = t
        break
if r is None or acc is None:
    print(tag + ":read-at=none")
else:
    print(tag + ":read-at=" + ("after-accepted" if r >= acc else "before-accepted"))
if r is None or not TS.match(mounted):
    print(tag + ":read-at-vs-mount=none")
else:
    print(tag + ":read-at-vs-mount=" + ("after-mount" if r >= mounted else "before-mount"))
PY
    while read -r an_m; do
        ag_mark "$an_m"
    done < "$AG_W/now"
}

# The planner's unit runs only with an AI key file in place: prepare
# leaves it out with TEST_REPO=none, so place the synthetic one here, once.
ag_ai_key() {
    [ -e /etc/pezate/ai.d/api-key ] || ai_key_place
}

# Keys, packages and repositories, for both phases.
ag_build() {
    ag_ai_key
    secrepo_init "$AG_P"
    rm -rf "$AG_W"
    ag_lists_aside
    install -d -m 0700 "$AG_W"
    secrepo_keys_begin
    secrepo_key main
    secrepo_key other
    secrepo_key third
    secrepo_deb pzt-sec-demo 1.0-1 native old
    AG_OLD_DEMO=$SECREPO_DEB
    secrepo_deb pzt-sec-demo-all 1.0-1 all old
    AG_OLD_ALL=$SECREPO_DEB
    secrepo_deb postgresql-pzt-sec-demo 1.0-1 native old
    AG_OLD_DATA=$SECREPO_DEB
    secrepo_deb pzt-sec-demo "$AG_TO" native good
    AG_NEW_DEMO=$SECREPO_DEB
    secrepo_deb pzt-sec-demo-all "$AG_TO" all good
    AG_NEW_ALL=$SECREPO_DEB
    secrepo_deb postgresql-pzt-sec-demo "$AG_TO" native good
    AG_NEW_DATA=$SECREPO_DEB
    secrepo_deb pzt-sec-demo "$AG_TO" native alt
    AG_ALT_DEMO=$SECREPO_DEB
    secrepo_build good main "$AG_OLD_DEMO" "$AG_NEW_DEMO" "$AG_OLD_ALL" "$AG_NEW_ALL" \
        "$AG_OLD_DATA" "$AG_NEW_DATA"
    secrepo_build other-key other "$AG_OLD_DEMO" "$AG_NEW_DEMO"
    SECREPO_SUITE=noble-updates secrepo_build other-suite main "$AG_OLD_DEMO" "$AG_NEW_DEMO"
    SECREPO_ORIGIN=pzt-other secrepo_build other-origin main "$AG_OLD_DEMO" "$AG_NEW_DEMO"
    SECREPO_ORIGIN=pzt-third-party SECREPO_LABEL=pzt-third-party \
        secrepo_build third-party third "$AG_NEW_DEMO"
    secrepo_build other-sha main "$AG_ALT_DEMO"
    secrepo_keys_end
    secrepo_signed_sha good pzt-sec-demo "$AG_TO"
    AG_SHA_DEMO=$SECREPO_SHA
    secrepo_signed_sha good pzt-sec-demo-all "$AG_TO"
    AG_SHA_ALL=$SECREPO_SHA
    d=$(sed -n 's/^Date: //p' "$SECREPO_SRV/good/dists/noble-security/Release")
    AG_DATE=$(date -u -d "$d" +%s 2> /dev/null || true)
    [ -n "$AG_DATE" ] || infra "cannot read the good repository's Date"
}

phase_ag_gate() {
    AG_P=after_ag_gate
    observe phase $AG_P state checked
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    ag_fetch_stop
    trap 'ag_cleanup' EXIT
    ag_build
    A=$SECREPO_ARCH

    # good, and withdraw while good is verifying.
    ag_begin good pzt-sec-demo ag_src_good
    ag_decoys_place
    ls -l "$SECREPO_LISTS" > "$OUT/ag-lists.txt" 2>&1 || true
    ag_mark "good:lists-files=$(find "$SECREPO_LISTS" -maxdepth 1 -type f -name '*_Packages' | wc -l | tr -d ' ')"
    ag_mark "good:lists-bytes=$(find "$SECREPO_LISTS" -maxdepth 1 -type f -name '*_Packages' -printf '%s\n' | awk '{s += $1} END {print s + 0}')"
    AG_HASH=-
    if ag_plan good pzt-sec-demo CVE-2026-19801; then
        t0=$(date +%s)
        AG_HASH=$(ag_hash)
        GOOD_ID=$PLAN_ID
        GOOD_HASH=$AG_HASH
        GOOD_A0=$AG_AUDIT0
        ag_decoys_watch
        e=$(ag_wait_event auto_not_eligible,auto_approved 300)
        ag_mark "good:wall-seconds:submit-to-decision=$(($(date +%s) - t0))"
        ag_decoys_check decided
        ag_wait_state 600 verifying done rolled_back awaiting_reboot needs_attention invalid failed pending
        ag_decoys_check applied
        if [ "$e" = auto_approved ] && [ "$(plan_field state)" = verifying ]; then
            # withdraw: planned and decided while good waits for its
            # second check.
            dpkg -i "$AG_OLD_ALL" >> "$OUT/ag-dpkg.txt" 2>&1 || infra "cannot install pzt-sec-demo-all 1.0-1"
            ag_mark withdraw:real-ubuntu-keyring-not-exercised
            if ag_plan withdraw pzt-sec-demo-all CVE-2026-19802; then
                W_ID=$PLAN_ID
                AG_HASH=$(ag_hash)
                W_HASH=$AG_HASH
                W_A0=$AG_AUDIT0
                ag_wait_event auto_not_eligible,auto_approved 300 > /dev/null
                # The executor logs auto_approved before the state change
                # it saves next (same second), so the state is read once
                # it is approved, at most 30 s after the decision.
                ag_wait_state 30 approved
                ag_mark "withdraw:state-at-decision=$(plan_field state)"
                # The gate not ready: gpgv not root's.
                sha256sum "$AG_GPGV" | cut -d ' ' -f 1 > "$AG_W/gpgv.sha"
                cp "$AG_GPGV" "$AG_W/gpgv-unsafe"
                chown nobody:nogroup "$AG_W/gpgv-unsafe"
                chmod 0755 "$AG_W/gpgv-unsafe" "$AG_W"
                mount --bind "$AG_W/gpgv-unsafe" "$AG_GPGV" || infra "cannot bind over gpgv"
                ag_mark withdraw:gpgv:unsafe-mounted
                ag_gate_wait $AG_P notready false
                # good ends its second check; then the approved plan's
                # check just before step 0 runs.
                PLAN_ID=$GOOD_ID
                ag_wait_state 600 done rolled_back awaiting_reboot needs_attention failed invalid
                PLAN_ID=$W_ID
                AG_HASH=$W_HASH
                AG_AUDIT0=$W_A0
                ag_wait_event auto_withdrawn,auto_apply_started 240 > /dev/null
                sleep 2
                ag_audit_marks withdraw
                ag_plan_marks withdraw pzt-sec-demo-all
                umount "$AG_GPGV" 2> /dev/null || true
                if awk -v p="$AG_GPGV" '$5 == p { f = 1 } END { exit !f }' /proc/self/mountinfo; then
                    ag_mark withdraw:gpgv:after=still-mounted
                else
                    ag_mark withdraw:gpgv:after=unmounted
                fi
                if [ "$(sha256sum "$AG_GPGV" | cut -d ' ' -f 1)" = "$(cat "$AG_W/gpgv.sha")" ]; then
                    ag_mark withdraw:gpgv:hash=original
                else
                    ag_mark withdraw:gpgv:hash=changed
                fi
                rc=0
                gp=$(dpkg-query -S "$AG_GPGV" 2> /dev/null | sed -n 's/^\([^:]*\): .*$/\1/p' | head -n 1)
                dpkg --verify "${gp:-gpgv}" > "$AG_W/verify" 2>&1 || rc=$?
                if [ "$rc" = 0 ] && [ ! -s "$AG_W/verify" ]; then
                    ag_mark withdraw:gpgv:dpkg-verify=clean
                else
                    ag_mark withdraw:gpgv:dpkg-verify=changed
                fi
                ag_gate_wait $AG_P ready-again true
                ag_reject withdraw
            fi
            dpkg --purge pzt-sec-demo-all >> "$OUT/ag-dpkg.txt" 2>&1 || true
        fi
        PLAN_ID=$GOOD_ID
        AG_HASH=$GOOD_HASH
        AG_AUDIT0=$GOOD_A0
        ag_wait_state 600 done rolled_back awaiting_reboot needs_attention failed invalid pending
        ag_audit_marks good --sha "$AG_SHA_DEMO" --size "$(stat -c %s "$AG_NEW_DEMO")" \
            --date "$AG_DATE" --arch "$A" --policy-sha "$AP_WORK/shas"
        ag_plan_marks good pzt-sec-demo
        ap_status $AG_P good-done
        ag_decoys_watch_end
        ag_decoys_check
        ag_reject good
    fi
    ag_overlay_off good

    # keyring-gone: the keyring missing while a plan is decided. The plan
    # is made at once, without waiting for status to show the gate not
    # ready: the status read right after the decision is the judgement
    # (ag_now; expects the 0.5.1 behaviour).
    ag_begin keyring-gone pzt-sec-demo ag_src_good
    mount -t tmpfs -o mode=0755,size=1m pzt-keyrings-gone "$AG_KEYRINGS" || infra "cannot mount over $AG_KEYRINGS"
    AG_MOUNTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    AG_MOUNTED_S=$(date +%s)
    ag_mark keyring-gone:tmpfs-mounted
    AG_HASH=-
    if ag_plan keyring-gone pzt-sec-demo CVE-2026-19801; then
        AG_HASH=$(ag_hash)
        ag_ev=$(ag_wait_event auto_not_eligible,auto_approved 300)
        pezate status --json > "$OUT/ag-status-keyring-now.json" 2>&1 || true
        ag_now keyring-now "$ag_ev" "$OUT/ag-status-keyring-now.json"
        sleep 2
        ag_audit_marks keyring-gone
        ag_plan_marks keyring-gone pzt-sec-demo
        ag_reject keyring-gone
    fi
    umount "$AG_KEYRINGS" 2> /dev/null || true
    if awk -v p="$AG_KEYRINGS" '$5 == p && $0 ~ / - tmpfs / { f = 1 } END { exit !f }' /proc/self/mountinfo; then
        ag_mark keyring-gone:tmpfs=still-mounted
    else
        ag_mark keyring-gone:tmpfs=unmounted
    fi
    ag_gate_wait $AG_P keyring-back true
    ag_overlay_off keyring-gone

    ag_refusal_round other-key pzt-sec-demo CVE-2026-19801 ag_src_other_key
    ag_refusal_round other-suite pzt-sec-demo CVE-2026-19801 ag_src_other_suite
    ag_refusal_round other-origin pzt-sec-demo CVE-2026-19801 ag_src_other_origin
    ag_refusal_round third-party pzt-sec-demo CVE-2026-19801 ag_src_third_party
    ag_refusal_round other-sha pzt-sec-demo CVE-2026-19801 ag_src_other_sha
    ag_refusal_round data-name postgresql-pzt-sec-demo CVE-2026-19803 ag_src_good

    ap_status $AG_P end
    ag_cleanup
    trap - EXIT
    ag_mark ag-gate:done
    copy_logs
}

# The swap watcher: once the executor logs auto_apply_started after line
# <from>, the staged file replaces the cached .deb in one rename. Waits
# at most 900 s. Prints swapped or no-start-seen.
ag_swap_watch() {
    python3 -I - "$AG_LOG" "$1" "$2" "$3" <<'PY'
import json, os, sys, time
log, start, staged, target = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
end = time.monotonic() + 900
seen = 0
pos = 0
n = 0
while time.monotonic() < end:
    try:
        with open(log, "rb") as f:
            f.seek(pos)
            data = f.read()
    except OSError:
        data = b""
    if data:
        cut = data.rfind(b"\n") + 1
        for line in data[:cut].split(b"\n"):
            if not line:
                continue
            n += 1
            if n <= start:
                continue
            if b'"event":"auto_apply_started"' in line:
                os.rename(staged, target)
                print("swapped")
                sys.exit(0)
        pos += cut
    time.sleep(0.005)
print("no-start-seen")
PY
}

phase_ag_swap() {
    AG_P=after_ag_swap
    # Plan ids must not repeat those of ag-gate (pp-20261201-0001...).
    AG_N=100
    observe phase $AG_P state checked
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    ag_fetch_stop
    trap 'ag_cleanup' EXIT
    ag_build
    A=$SECREPO_ARCH
    sha256sum "$SECREPO_KEYRING" | cut -d ' ' -f 1 > "$OUT/ag-keyring.sha256"
    printf '%s\n' "$SECREPO_KEYRING_PKG" > "$OUT/ag-keyring.pkg"
    ag_begin swap pzt-sec-demo ag_src_good
    secrepo_cached_name pzt-sec-demo "$AG_TO" "$A"
    target=$SECREPO_ARCHIVES/$SECREPO_NAME
    staged=$SECREPO_ARCHIVES/.pzt-swap-staged
    install -o root -g root -m 0644 "$AG_ALT_DEMO" "$staged" || infra "cannot stage the swap"
    AG_HASH=-
    if ag_plan swap pzt-sec-demo CVE-2026-19801; then
        ag_swap_watch "$AG_AUDIT0" "$staged" "$target" > "$AG_W/watch" 2>&1 &
        wpid=$!
        AG_HASH=$(ag_hash)
        ag_wait_event auto_not_eligible,auto_approved 300 > /dev/null
        ag_wait_state 900 done rolled_back awaiting_reboot needs_attention failed invalid pending verifying
        # A run that fails before the apply is rolled back; let it settle.
        ag_wait_state 300 done rolled_back awaiting_reboot needs_attention failed invalid pending
        wait "$wpid" 2> /dev/null || true
        ag_mark "swap:watcher=$(head -n 1 "$AG_W/watch" 2> /dev/null || echo none)"
        ag_mark "swap:installed-content=$(ag_content pzt-sec-demo)"
        sleep 2
        ag_audit_marks swap --sha "$AG_SHA_DEMO" --size "$(stat -c %s "$AG_NEW_DEMO")" \
            --date "$AG_DATE" --arch "$A" --policy-sha "$AP_WORK/shas"
        ag_plan_marks swap pzt-sec-demo
        ap_status $AG_P swap-end
    fi
    rm -f "$staged"
    ag_overlay_off swap
    s=$(plan_field state)
    ag_mark "swap:end-state=${s:-unknown}"
    if [ "$s" = awaiting_reboot ]; then
        printf '%s\n' "$PLAN_ID" > "$OUT/ag-swap-plan"
        printf 'ag-swap\n' > "$OUT/pin-step"
        ag_cleanup
        trap - EXIT
        ag_mark swap:rebooting
        copy_logs
        keep_out
        exit 10
    fi
    ag_cleanup
    trap - EXIT
    ag_mark ag-swap:done
    copy_logs
}

# After the reboot of the swap round's rollback: the plan, the package,
# the keyring, and the library's leftovers that the restored root may
# hold (they were there when step 0 took the snapshot).
ag_swap_after_reboot() {
    AG_P=after_ag_swap_reboot
    observe phase $AG_P state checked
    exec_answer_wait $AG_P
    PLAN_ID=$(cat "$OUT/ag-swap-plan")
    ag_plan_marks swap pzt-sec-demo
    k=/usr/share/keyrings/ubuntu-archive-keyring.gpg
    if [ "$(sha256sum "$k" | cut -d ' ' -f 1)" = "$(cat "$OUT/ag-keyring.sha256")" ]; then
        ag_mark keyring:hash=original
    else
        ag_mark keyring:hash=changed
    fi
    rc=0
    dpkg --verify "$(cat "$OUT/ag-keyring.pkg")" > "$OUT/ag-verify-after-reboot.txt" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && [ ! -s "$OUT/ag-verify-after-reboot.txt" ]; then
        ag_mark keyring:dpkg-verify=clean
    else
        ag_mark keyring:dpkg-verify=changed
    fi
    [ -d "$AP_WORK" ] && ap_status $AG_P after-reboot
    SECREPO_PHASE=$AG_P
    ag_cleanup
    rm -rf "$AP_WORK"
    ag_mark ag-swap-reboot:done
    copy_logs
}
