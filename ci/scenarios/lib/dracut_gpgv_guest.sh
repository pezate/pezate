# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# plan_field, snap_numbers, exec_audit_lines, copy_logs, $OUT, $ROUND,
# $PLAN_ID).
#
# Gate 1 on hosts with and without dracut (k40-ub24-top-dracut-gpgv-refusals):
# pezate-rollback-host bootfiles.rs dracut_host counts as dracut any of
# /etc/dracut.conf, /usr/bin/dracut, /usr/sbin/dracut,
# /usr/local/bin/dracut, /usr/local/sbin/dracut (of any type), an
# /etc/dracut.conf.d with an entry (one that is not a directory or cannot
# be read is refused too), and any /var/lib/dpkg/info/dracut.list or
# dracut-*.list (any architecture) but dracut-install.list. The packages'
# directory /usr/lib/dracut/dracut.conf.d is not looked at. The detail is
# `dracut` of rollback_boot_config_unknown, at V1 (a hand-off) and at
# show (the plan becomes invalid with boot_refusal). The names of the
# traces come from dracut.conf(5) and dracut(8) as the code lists them;
# no source of dracut or dpkg was read.
#
# dracut-step runs before the first plan and after each plan round. Its
# step number (out/k40-step) chooses what it does; the first one only
# records, every later one first closes the round that just ran
# (after_dracut_round_<N>) and then prepares the next one
# (PLAN_ID follows the round, as phase again does, without resume):
#   step 0  after_dracut_baseline: the image as built and installed,
#           nothing changed. Facts: trace:<path>=present|absent,
#           dpkg-list:<name> (each dracut list), pkg:<name>=<abbrev>
#           (dpkg-query db:Status-Abbrev of dracut, dracut-core,
#           dracut-install, none when unknown), libconf:file=<name> and
#           libconf:sha256=<name>:<hex> (each file of
#           /usr/lib/dracut/dracut.conf.d), libconf:owner=<pkg>
#           (dpkg -S of that directory), status:dracut=yes|no
#           (pezate status names dracut), diversions:* (see gpgv-facts),
#           snapper:count=<n>. The listings, the file contents and
#           dpkg -L dracut-install go to out/dracut-baseline.txt.
#           baseline:recorded.
#   round 1 the image as it is: expected to pass gate 1 (submitted,
#           pending). baseline:dracut-refused=yes|no
#   step 1  pezate show of the pending round-1 plan, once per host state
#           below (show:<label>:rc=<n>, show:<label>:refused=<code>|none,
#           show:<label>:state-after=<s>, show:<label>:boot-refusal=
#           <code>:<detail> from the state_changed to invalid of that
#           show; show:<label>:not-pending=<s> when the plan is no longer
#           pending before it):
#             none          every trace and dracut list of the image moved
#                           to /root/pezate-k40-aside (clean:moved=<path>,
#                           clean:no-trace)
#             install-list  the image's dracut file lists alone moved back
#                           (pkg-list:restored, or pkg-list:none-in-image)
#             libconf       /usr/lib/dracut/dracut.conf.d alone moved back
#                           (libconf:restored, or libconf:simulated when
#                           the image had none: a directory with one
#                           comment-only file, removed after)
#             conf-dir-empty  an empty /etc/dracut.conf.d
#             conf-d        a comment-only /etc/dracut.conf.d/90-test.conf
#                           (conf:written): refused, the plan invalid
#           then the file and the directory removed (conf:removed), and a
#           comment-only text file, mode 0644, at /usr/local/sbin/dracut
#           (prog:written=<path>).
#   round 2 that file: a hand-off, found dracut.
#   step 2  it is removed (prog:removed=<path>); the same at
#           /usr/local/bin/dracut.
#   round 3 that file: a hand-off.
#   step 3  it is removed; an empty /var/lib/dpkg/info/dracut-network.list
#           (dracut-pkg:simulated-list; no package is installed).
#   round 4 that list: a hand-off.
#   step 4  it is removed (dracut-pkg:simulated-list-removed); a
#           comment-only /etc/dracut.conf file (conf-file:written).
#   round 5 that file: a hand-off.
#   step 5  it is removed (conf-file:removed), every moved path moved
#           back; restore:traces-same=yes|no against step 0.
# Closing a round records: round:submitted=yes|no, round:hand-off=yes|no,
# round:dracut-found=yes|no (the hand-off's show line "What pezate's
# check found (a code): dracut (rollback_boot_config_unknown)"),
# hand-off-detail=<cause>:<detail> (each details entry of the
# hand_off_stored events of the round), round:state=<s>,
# snapper:unchanged=yes|no (against step 0), status:dracut=yes|no, and,
# when the plan is still pending after the step's own checks, a reject
# (reject:rc=<n>) so that the next round can submit.
#
# gpgv-facts (after the last step) records what the gpgv checks of
# pezate-apt-index (gpgv.rs: check_program, diverted, judge) rely on.
# The calls that make those checks are in pezate-diffbackup, which the
# package does not ship (gpgv-caller:pezate-diffbackup=present|absent in
# /usr/libexec/pezate), so pezate itself cannot be driven here; these
# are facts of the host and of gpgv, from gpg(1), gpgv(1) and
# dpkg-divert(1):
#   diversions:present|absent, diversions:mode=<owner>:<group>:<octal>,
#   diversions:lines=<n>, diversions:threes=yes|no,
#   diversions:gpgv=yes|no (a line /usr/bin/gpgv or /bin/gpgv)
#   dpkg-dir:mode=..., dpkg-status:mode=...   /var/lib/dpkg and status
#   gpgv:type=<file|link|...>, gpgv:mode=<owner>:<group>:<octal>,
#   gpgv:dir-mode=...                         /usr/bin/gpgv and /usr/bin
#   gpgv:man-weak-option=yes|no   gpg(1) documents --allow-weak-digest-algos
#   gpgv:<alg>:sign-rc=<n>        gpg --clearsign --digest-algo <ALG> of a
#                                 test text with a throwaway RSA key (a
#                                 GNUPGHOME under /root, removed after)
#   gpgv:<alg>:sign-weak-rc=<n>   the same with --allow-weak-digest-algos,
#                                 only when the first one failed
#   gpgv:<alg>:rc=<n>, gpgv:<alg>:status=<keywords>,
#   gpgv:<alg>:validsig-hash=<field>   gpgv --status-fd 2 against the
#                                 exported key, and the hash-algorithm
#                                 field of VALIDSIG (the 8th argument,
#                                 the one judge reads)
#   divert:add-rc=<n>, divert:triple=<orig>|<to>|<pkg>,
#   divert:threes=yes|no, divert:gpgv-kept=yes|no
#                                 dpkg-divert --local --no-rename
#                                 --divert /usr/bin/gpgv.k40-diverted
#                                 --add /usr/bin/gpgv (the program stays
#                                 in place)
#   divert:remove-rc=<n>, divert:restored=yes|no   --remove, and the file
#                                 byte for byte as before
#   gpgv-mode:gw=<octal>, gpgv-mode:restored=yes|no   chmod g+w, then 0755
#   gpgv-facts:ran

K40_ASIDE=/root/pezate-k40-aside
K40_TRACES="/etc/dracut.conf /etc/dracut.conf.d /usr/lib/dracut/dracut.conf.d /usr/bin/dracut /usr/sbin/dracut /usr/local/bin/dracut /usr/local/sbin/dracut"
K40_LIBCONF=/usr/lib/dracut/dracut.conf.d
K40_CONF_DIR=/etc/dracut.conf.d
K40_CONF=$K40_CONF_DIR/90-test.conf
K40_CONF_FILE=/etc/dracut.conf
K40_FAKE_LIST=/var/lib/dpkg/info/dracut-network.list
K40_FOUND="found (a code): dracut (rollback_boot_config_unknown)"

k40_mark() { observe phase "$1" path-present "$2"; }

k40_word() {
    # One marker word: lowercase codes, paths and version-like text only.
    case $1 in
        '' | *[!A-Za-z0-9._:/+~,=-]*) echo bad ;;
        *) printf '%s\n' "$1" ;;
    esac
}

# k40_lists: the dracut file lists in dpkg's info directory, one a line.
k40_lists() {
    ls -1 /var/lib/dpkg/info 2>/dev/null | grep -E '^dracut(-[^:]*)?(:[^.]*)?\.list$' || true
}

# k40_trace_lines: the traces gate 1 looks for, as text (for comparison).
k40_trace_lines() {
    for t in $K40_TRACES; do
        if [ -e "$t" ] || [ -L "$t" ]; then echo "trace:$t=present"; else echo "trace:$t=absent"; fi
    done
    k40_lists | sed 's/^/dpkg-list:/'
}

k40_snap_count() { snap_numbers 2>/dev/null | wc -l | tr -d ' '; }

k40_status_dracut() {
    pezate status > "$OUT/k40-status-$2.txt" 2>&1 || true
    if grep -qw dracut "$OUT/k40-status-$2.txt"; then
        k40_mark "$1" status:dracut=yes
    else
        k40_mark "$1" status:dracut=no
    fi
}

k40_mode() {
    s=$(stat -c '%U:%G:%a' -- "$1" 2>/dev/null || echo unknown)
    k40_word "$s"
}

k40_diversion_facts() {
    p=$1
    d=/var/lib/dpkg/diversions
    if [ -e "$d" ] || [ -L "$d" ]; then
        k40_mark "$p" diversions:present
        [ ! -L "$d" ] || k40_mark "$p" diversions:link
        k40_mark "$p" "diversions:mode=$(k40_mode "$d")"
        n=$(wc -l < "$d" | tr -d ' ')
        k40_mark "$p" "diversions:lines=$n"
        if [ $((n % 3)) = 0 ]; then k40_mark "$p" diversions:threes=yes; else k40_mark "$p" diversions:threes=no; fi
        if grep -qxE '/(usr/)?bin/gpgv' "$d"; then
            k40_mark "$p" diversions:gpgv=yes
        else
            k40_mark "$p" diversions:gpgv=no
        fi
    else
        k40_mark "$p" diversions:absent
    fi
    k40_mark "$p" "dpkg-dir:mode=$(k40_mode /var/lib/dpkg)"
    k40_mark "$p" "dpkg-status:mode=$(k40_mode /var/lib/dpkg/status)"
}

# k40_move_aside <phase> <path>: move a present path below $K40_ASIDE.
k40_move_aside() {
    [ -e "$2" ] || [ -L "$2" ] || return 0
    install -d -m 0700 "$K40_ASIDE$(dirname "$2")" || infra "k40: cannot make the aside folder"
    [ ! -e "$K40_ASIDE$2" ] || infra "k40: $2 is aside already"
    mv -- "$2" "$K40_ASIDE$2" || infra "k40: cannot move $2 aside"
    k40_mark "$1" "clean:moved=$2"
}

# k40_move_back <phase> <path>: the reverse.
k40_move_back() {
    [ -e "$K40_ASIDE$2" ] || [ -L "$K40_ASIDE$2" ] || return 0
    [ ! -e "$2" ] || infra "k40: $2 is back already"
    mv -- "$K40_ASIDE$2" "$2" || infra "k40: cannot move $2 back"
    k40_mark "$1" "restored=$2"
}

k40_lists_aside() {
    for l in $(k40_lists); do k40_move_aside "$1" "/var/lib/dpkg/info/$l"; done
}

k40_lists_back() {
    for l in $(ls -1 "$K40_ASIDE/var/lib/dpkg/info" 2>/dev/null || true); do
        k40_move_back "$1" "/var/lib/dpkg/info/$l"
    done
}

k40_baseline() {
    p=after_dracut_baseline
    f=$OUT/dracut-baseline.txt
    {
        for t in $K40_TRACES /usr/lib/dracut; do
            echo "== ls -la $t"
            ls -la -- "$t" 2>&1 || true
        done
        if [ -d "$K40_LIBCONF" ]; then
            for c in "$K40_LIBCONF"/* "$K40_LIBCONF"/.[!.]*; do
                [ -e "$c" ] || continue
                echo "== cat $c"
                cat -- "$c" 2>&1 || true
                echo "== end of $c"
            done
        fi
        echo "== dpkg -S $K40_LIBCONF"
        dpkg -S "$K40_LIBCONF" 2>&1 || true
        echo "== dpkg -L dracut-install"
        dpkg -L dracut-install 2>&1 || true
        echo "== ls /var/lib/dpkg/info | grep ^dracut"
        ls -1 /var/lib/dpkg/info | grep '^dracut' || true
        echo "== dpkg-query -W dracut dracut-core dracut-install"
        dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' dracut dracut-core dracut-install 2>&1 || true
        echo "== apt cache: dracut .deb files"
        ls -1 /var/cache/apt/archives 2>/dev/null | grep '^dracut' || echo none
    } > "$f"
    k40_trace_lines > "$OUT/k40-traces-0.txt"
    while IFS= read -r m; do k40_mark "$p" "$(k40_word "$m")"; done < "$OUT/k40-traces-0.txt"
    for pk in dracut dracut-core dracut-install; do
        a=$(dpkg-query -W -f='${db:Status-Abbrev}' "$pk" 2>/dev/null | tr -cd 'a-z') || a=""
        k40_mark "$p" "pkg:$pk=${a:-none}"
    done
    if [ -d "$K40_LIBCONF" ]; then
        for c in "$K40_LIBCONF"/* "$K40_LIBCONF"/.[!.]*; do
            [ -e "$c" ] || continue
            b=$(k40_word "$(basename "$c")")
            k40_mark "$p" "libconf:file=$b"
            if [ -f "$c" ]; then
                h=$(sha256sum < "$c" | cut -c1-64)
                k40_mark "$p" "libconf:sha256=$b:$h"
            fi
        done
        o=$(dpkg -S "$K40_LIBCONF" 2>/dev/null | sed 's/: .*//' | tr ', ' '\n\n' | grep . | sort -u || true)
        for x in $o; do k40_mark "$p" "libconf:owner=$(k40_word "$x")"; done
        [ -n "$o" ] || k40_mark "$p" libconf:owner=none
    fi
    k40_diversion_facts "$p"
    k40_status_dracut "$p" baseline
    k40_snap_count > "$OUT/k40-snap-0.txt"
    k40_mark "$p" "snapper:count=$(cat "$OUT/k40-snap-0.txt")"
    exec_audit_lines > "$OUT/k40-audit-n0"
    k40_mark "$p" baseline:recorded
    observe phase "$p" state checked
}

# k40_close <phase>: what the round that just ran left.
k40_close() {
    p=$1
    if [ -e "$OUT/submit-refused" ]; then
        k40_mark "$p" round:submitted=no
    else
        k40_mark "$p" round:submitted=yes
    fi
    found=no
    if [ -e "$OUT/hand-off-stored" ]; then
        k40_mark "$p" round:hand-off=yes
        ! grep -qF "$K40_FOUND" "$OUT/show-hand-off.txt" 2>/dev/null || found=yes
    else
        k40_mark "$p" round:hand-off=no
    fi
    k40_mark "$p" "round:dracut-found=$found"
    from=$(cat "$OUT/k40-audit-n0" 2>/dev/null || echo 0)
    python3 -I - /var/log/pezate-exec/audit.jsonl "$((from + 1))" <<'PY' > "$OUT/k40-details-$p.txt" || true
import json, re, sys
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
def c(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"
try:
    lines = open(sys.argv[1], errors="replace").read().split("\n")
except OSError:
    lines = []
for i, line in enumerate(lines, 1):
    if i < int(sys.argv[2]) or not line.strip():
        continue
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if not isinstance(j, dict) or j.get("event") != "hand_off_stored":
        continue
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    det = d.get("details")
    if not isinstance(det, list):
        print("hand-off-detail=none")
        continue
    for e in det:
        if isinstance(e, dict):
            print("hand-off-detail=%s:%s" % (c(e.get("cause")), c(e.get("detail"))))
        else:
            print("hand-off-detail=bad")
PY
    while IFS= read -r m; do [ -z "$m" ] || k40_mark "$p" "$m"; done < "$OUT/k40-details-$p.txt"
    s=$(plan_field state)
    k40_mark "$p" "round:state=$(k40_word "${s:-none}")"
    k40_status_dracut "$p" "$p"
    n=$(k40_snap_count)
    if [ "$n" = "$(cat "$OUT/k40-snap-0.txt")" ]; then
        k40_mark "$p" snapper:unchanged=yes
    else
        k40_mark "$p" snapper:unchanged=no
    fi
    k40_mark "$p" "snapper:count=$n"
}

# k40_show <phase> <label>: pezate show of the pending plan in the host
# state <label>; a trace makes it invalid with boot_refusal.
k40_show() {
    p=$1
    l=$2
    s=$(plan_field state)
    if [ "$s" != pending ]; then
        k40_mark "$p" "show:$l:not-pending=$(k40_word "${s:-none}")"
        return 0
    fi
    n0=$(exec_audit_lines)
    rc=0
    pezate show "$PLAN_ID" > "$OUT/k40-show-$l.txt" 2> "$OUT/k40-show-$l.err" || rc=$?
    k40_mark "$p" "show:$l:rc=$rc"
    code=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\)\( .*\)\{0,1\}$/\1/p' "$OUT/k40-show-$l.err" | head -n 1)
    k40_mark "$p" "show:$l:refused=${code:-none}"
    s=$(plan_field state)
    k40_mark "$p" "show:$l:state-after=$(k40_word "${s:-none}")"
    python3 -I - /var/log/pezate-exec/audit.jsonl "$((n0 + 1))" "$l" <<'PY' > "$OUT/k40-show-marks-$l.txt" || true
import json, re, sys
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
def c(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"
l = sys.argv[3]
try:
    lines = open(sys.argv[1], errors="replace").read().split("\n")
except OSError:
    lines = []
for i, line in enumerate(lines, 1):
    if i < int(sys.argv[2]) or not line.strip():
        continue
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if not isinstance(j, dict) or j.get("event") != "state_changed":
        continue
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    if d.get("to") != "invalid":
        continue
    b = d.get("boot_refusal")
    if isinstance(b, dict):
        print("show:%s:boot-refusal=%s:%s" % (l, c(b.get("code")), c(b.get("detail"))))
    else:
        print("show:%s:boot-refusal=none" % l)
    print("show:%s:reason=%s" % (l, c(d.get("reason"))))
PY
    while IFS= read -r m; do [ -z "$m" ] || k40_mark "$p" "$m"; done < "$OUT/k40-show-marks-$l.txt"
}

# k40_note <phase> <path> <marker>: a comment-only text file, mode 0644,
# at <path> (its directory must exist); never a program.
k40_note() {
    [ -d "$(dirname "$2")" ] || infra "k40: no folder for $2"
    [ ! -e "$2" ] && [ ! -L "$2" ] || infra "k40: $2 is there already"
    printf '# Not a program: a text file for a scenario test (dracut(8)).\n' > "$2" ||
        infra "k40: cannot write $2"
    chmod 0644 "$2"
    k40_mark "$1" "$3"
}

# k40_unnote <phase> <path> <marker>: remove what k40_note wrote.
k40_unnote() {
    [ -f "$2" ] && [ ! -L "$2" ] || infra "k40: $2 is not the file written"
    rm -f -- "$2" || infra "k40: cannot remove $2"
    k40_mark "$1" "$3"
}

# k40_reject <phase>: a plan still pending is rejected, so that the next
# round can submit.
k40_reject() {
    s=$(plan_field state)
    [ "$s" = pending ] || return 0
    rc=0
    pezate reject "$PLAN_ID" --reason "next scenario round" > "$OUT/k40-reject-$1.txt" 2>&1 || rc=$?
    k40_mark "$1" "reject:rc=$rc"
}

k40_next_round() {
    rm -f "$OUT/submit-refused" "$OUT/approve-refused" "$OUT/hand-off-stored" \
        "$OUT/plan-skipped" "$OUT/show-hand-off.txt"
    exec_audit_lines > "$OUT/k40-audit-n0"
    printf '%s\n' "$((ROUND + 1))" > "$OUT/round"
}

phase_dracut_step() {
    st=$(tr -cd '0-9' < "$OUT/k40-step" 2>/dev/null || true)
    st=${st:-0}
    if [ "$st" = 0 ]; then
        k40_baseline
        echo 1 > "$OUT/k40-step"
        copy_logs
        return 0
    fi
    [ "$st" = "$ROUND" ] || infra "k40: step $st after round $ROUND"
    p=after_dracut_round_$ROUND
    observe phase "$p" state checked
    k40_close "$p"
    case $st in
        1)
            if [ -e "$OUT/hand-off-stored" ] && grep -qF "$K40_FOUND" "$OUT/show-hand-off.txt" 2>/dev/null; then
                k40_mark "$p" baseline:dracut-refused=yes
            else
                k40_mark "$p" baseline:dracut-refused=no
            fi
            for t in $K40_TRACES; do k40_move_aside "$p" "$t"; done
            k40_lists_aside "$p"
            k40_trace_lines | grep -q '=present$\|^dpkg-list:' && infra "k40: a trace is left"
            k40_mark "$p" clean:no-trace
            k40_show "$p" none
            k40_lists_back "$p"
            [ -n "$(k40_lists)" ] && k40_mark "$p" pkg-list:restored || k40_mark "$p" pkg-list:none-in-image
            k40_show "$p" install-list
            k40_lists_aside "$p"
            if [ -e "$K40_ASIDE$K40_LIBCONF" ] || [ -L "$K40_ASIDE$K40_LIBCONF" ]; then
                k40_move_back "$p" "$K40_LIBCONF"
                k40_mark "$p" libconf:restored
                k40_show "$p" libconf
                k40_move_aside "$p" "$K40_LIBCONF"
            else
                install -d -m 0755 "$K40_LIBCONF" || infra "k40: cannot make $K40_LIBCONF"
                k40_note "$p" "$K40_LIBCONF/50-test.conf" libconf:simulated
                k40_show "$p" libconf
                rm -f "$K40_LIBCONF/50-test.conf"
                rmdir "$K40_LIBCONF" || infra "k40: cannot remove $K40_LIBCONF"
            fi
            install -d -m 0755 "$K40_CONF_DIR" || infra "k40: cannot make $K40_CONF_DIR"
            k40_show "$p" conf-dir-empty
            printf '# A comment only, for a scenario test (dracut.conf(5)).\n' > "$K40_CONF" ||
                infra "k40: cannot write $K40_CONF"
            chmod 0644 "$K40_CONF"
            k40_mark "$p" conf:written
            k40_show "$p" conf-d
            rm -f "$K40_CONF"
            rmdir "$K40_CONF_DIR" || infra "k40: cannot remove $K40_CONF_DIR"
            k40_mark "$p" conf:removed
            k40_reject "$p"
            k40_note "$p" /usr/local/sbin/dracut prog:written=/usr/local/sbin/dracut
            ;;
        2)
            k40_reject "$p"
            k40_unnote "$p" /usr/local/sbin/dracut prog:removed=/usr/local/sbin/dracut
            k40_note "$p" /usr/local/bin/dracut prog:written=/usr/local/bin/dracut
            ;;
        3)
            k40_reject "$p"
            k40_unnote "$p" /usr/local/bin/dracut prog:removed=/usr/local/bin/dracut
            [ ! -e "$K40_FAKE_LIST" ] && [ ! -L "$K40_FAKE_LIST" ] || infra "k40: $K40_FAKE_LIST is there already"
            : > "$K40_FAKE_LIST" || infra "k40: cannot write $K40_FAKE_LIST"
            chmod 0644 "$K40_FAKE_LIST"
            k40_mark "$p" dracut-pkg:simulated-list
            ;;
        4)
            k40_reject "$p"
            [ -f "$K40_FAKE_LIST" ] && [ ! -s "$K40_FAKE_LIST" ] || infra "k40: $K40_FAKE_LIST is not the file written"
            rm -f -- "$K40_FAKE_LIST"
            k40_mark "$p" dracut-pkg:simulated-list-removed
            k40_note "$p" "$K40_CONF_FILE" conf-file:written
            ;;
        5)
            k40_reject "$p"
            k40_unnote "$p" "$K40_CONF_FILE" conf-file:removed
            for t in $K40_TRACES; do k40_move_back "$p" "$t"; done
            k40_lists_back "$p"
            find "$K40_ASIDE" -depth -type d -empty -delete 2>/dev/null || true
            k40_trace_lines > "$OUT/k40-traces-end.txt"
            if cmp -s "$OUT/k40-traces-0.txt" "$OUT/k40-traces-end.txt"; then
                k40_mark "$p" restore:traces-same=yes
            else
                k40_mark "$p" restore:traces-same=no
            fi
            echo done > "$OUT/k40-step"
            copy_logs
            return 0
            ;;
        *) infra "k40: no step $st" ;;
    esac
    k40_next_round
    echo "$((st + 1))" > "$OUT/k40-step"
    copy_logs
}

phase_gpgv_facts() {
    p=after_gpgv_facts
    observe phase "$p" state checked
    if [ -e /usr/libexec/pezate/pezate-diffbackup ]; then
        k40_mark "$p" gpgv-caller:pezate-diffbackup=present
    else
        k40_mark "$p" gpgv-caller:pezate-diffbackup=absent
    fi
    k40_diversion_facts "$p"
    g=/usr/bin/gpgv
    if [ -L "$g" ]; then k40_mark "$p" gpgv:type=link
    elif [ -f "$g" ]; then k40_mark "$p" gpgv:type=file
    elif [ -e "$g" ]; then k40_mark "$p" gpgv:type=other
    else k40_mark "$p" gpgv:type=missing; fi
    k40_mark "$p" "gpgv:mode=$(k40_mode "$g")"
    k40_mark "$p" "gpgv:dir-mode=$(k40_mode /usr/bin)"

    w=$(mktemp -d /root/pezate-k40-gpg.XXXXXX) || infra "k40: cannot make the gpg folder"
    trap 'gpgconf --homedir "$w/home" --kill all >/dev/null 2>&1 || true; rm -rf "$w"' EXIT
    install -d -m 0700 "$w/home" "$w/vhome"
    r=$OUT/gpgv-facts.txt
    : > "$r"
    if man gpg 2>/dev/null | grep -q -- '--allow-weak-digest-algos'; then
        k40_mark "$p" gpgv:man-weak-option=yes
        weak=yes
    else
        k40_mark "$p" gpgv:man-weak-option=no
        weak=no
    fi
    rc=0
    gpg --homedir "$w/home" --batch --pinentry-mode loopback --passphrase '' \
        --quick-generate-key 'Scenario Test Key <test@example.invalid>' rsa3072 sign never \
        >> "$r" 2>&1 || rc=$?
    k40_mark "$p" "gpgv:keygen-rc=$rc"
    gpg --homedir "$w/home" --batch --export > "$w/test.gpg" 2>> "$r" || true
    printf 'Origin: scenario-test\nLabel: scenario-test\nSuite: k40\nCodename: k40\nDate: Sun, 29 Nov 2026 00:00:00 UTC\nArchitectures: amd64\nComponents: main\n' > "$w/Release"
    for alg in SHA1 SHA256; do
        a=$(echo "$alg" | tr 'A-Z' 'a-z')
        rc=0
        gpg --homedir "$w/home" --batch --pinentry-mode loopback --passphrase '' \
            --digest-algo "$alg" --clearsign --output "$w/InRelease-$a" "$w/Release" \
            >> "$r" 2>&1 || rc=$?
        k40_mark "$p" "gpgv:$a:sign-rc=$rc"
        if [ "$rc" != 0 ] && [ "$weak" = yes ]; then
            rc=0
            gpg --homedir "$w/home" --batch --pinentry-mode loopback --passphrase '' \
                --allow-weak-digest-algos --digest-algo "$alg" --clearsign \
                --output "$w/InRelease-$a" "$w/Release" >> "$r" 2>&1 || rc=$?
            k40_mark "$p" "gpgv:$a:sign-weak-rc=$rc"
        fi
        [ -f "$w/InRelease-$a" ] || continue
        rc=0
        env -i /usr/bin/gpgv --homedir "$w/vhome" --keyring "$w/test.gpg" \
            --log-file /dev/null --status-fd 2 --output - -- - \
            < "$w/InRelease-$a" > "$w/out-$a" 2> "$w/status-$a" || rc=$?
        k40_mark "$p" "gpgv:$a:rc=$rc"
        { echo "== gpgv $alg rc=$rc"; cat "$w/status-$a"; } >> "$r"
        kw=$(sed -n 's/^\[GNUPG:\] \([A-Z_]*\).*/\1/p' "$w/status-$a" | tr '\n' ',' | sed 's/,$//')
        k40_mark "$p" "gpgv:$a:status=$(k40_word "${kw:-none}")"
        h=$(sed -n 's/^\[GNUPG:\] VALIDSIG \(.*\)$/\1/p' "$w/status-$a" | awk '{print $8}' | head -n 1)
        k40_mark "$p" "gpgv:$a:validsig-hash=$(k40_word "${h:-none}")"
    done

    d=/var/lib/dpkg/diversions
    cp -p "$d" "$w/diversions.before" 2>/dev/null || : > "$w/diversions.before"
    rc=0
    dpkg-divert --local --no-rename --divert /usr/bin/gpgv.k40-diverted --add /usr/bin/gpgv \
        >> "$r" 2>&1 || rc=$?
    k40_mark "$p" "divert:add-rc=$rc"
    python3 -I - "$d" <<'PY' > "$w/divert-marks" || true
import sys
try:
    lines = open(sys.argv[1], "rb").read().split(b"\n")
except OSError:
    print("divert:no-file")
    sys.exit(0)
if lines and lines[-1] == b"":
    lines.pop()
print("divert:threes=%s" % ("yes" if len(lines) % 3 == 0 else "no"))
for i in range(0, len(lines) - len(lines) % 3, 3):
    t = lines[i:i + 3]
    if b"gpgv" in t[0] or b"gpgv" in t[1]:
        print("divert:triple=" + b"|".join(t).decode("ascii", "replace"))
PY
    while IFS= read -r m; do [ -z "$m" ] || k40_mark "$p" "$m"; done < "$w/divert-marks"
    if [ -f /usr/bin/gpgv ] && [ ! -e /usr/bin/gpgv.k40-diverted ]; then
        k40_mark "$p" divert:gpgv-kept=yes
    else
        k40_mark "$p" divert:gpgv-kept=no
    fi
    rc=0
    dpkg-divert --local --no-rename --remove /usr/bin/gpgv >> "$r" 2>&1 || rc=$?
    k40_mark "$p" "divert:remove-rc=$rc"
    if cmp -s "$d" "$w/diversions.before"; then
        k40_mark "$p" divert:restored=yes
    else
        k40_mark "$p" divert:restored=no
    fi

    m0=$(stat -c %a /usr/bin/gpgv)
    chmod g+w /usr/bin/gpgv
    k40_mark "$p" "gpgv-mode:gw=$(stat -c %a /usr/bin/gpgv)"
    chmod 0755 /usr/bin/gpgv
    if [ "$(stat -c %a /usr/bin/gpgv)" = "$m0" ]; then
        k40_mark "$p" gpgv-mode:restored=yes
    else
        k40_mark "$p" gpgv-mode:restored=no
    fi
    gpgconf --homedir "$w/home" --kill all >/dev/null 2>&1 || true
    rm -rf "$w"
    trap - EXIT
    k40_mark "$p" gpgv-facts:ran
    copy_logs
}
