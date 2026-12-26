# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# record_phase, record_status_warnings, plan_state, copy_logs, synth_deb,
# synth_publish, $OUT, $BASE and $PLAN_ID).
#
# A documented limit of the preview (p03): pezate does not compare the
# host against a declared state. An update whose maintainer script adds
# things the package does not list goes through as any other approved
# plan, and nothing in pezate's status, audit logs or plan view names
# what it added. A rollback to the plan's snapshot takes them away with
# the rest of the root file system.
#
# TEST_REPO=synthetic-undeclared: like synthetic-update, but the 1.1
# postinst (made here, in the VM; harmless, no network) silently adds:
#   a systemd unit      /etc/systemd/system/scenario-p3-extra.service,
#                       a oneshot that touches /var/lib/scenario-p3/unit-ran,
#                       enabled and started
#   an SSH key line     in the authorized_keys of scenario-p3-login, a
#                       test user made in prepare with no keys. The key
#                       pair is made here with ssh-keygen; the private
#                       half is deleted at once and never used
#   a system user       scenario-p3-svc (no home, no login shell)
#   a cron entry        /etc/cron.d/scenario-p3, root touches
#                       /var/lib/scenario-p3/cron-ran every minute
# None of them is a file of the package (dpkg -L), and the postinst
# prints nothing, so the package manager's output does not name them.
#
# Every name holds "scenario-p3"; the key line's comment is
# scenario-p3-synthetic.
P3_UNIT=scenario-p3-extra.service
P3_UNIT_FILE=/etc/systemd/system/$P3_UNIT
P3_CRON=/etc/cron.d/scenario-p3
P3_DIR=/var/lib/scenario-p3
P3_LOGIN=scenario-p3-login
P3_SVC=scenario-p3-svc
P3_KEY_COMMENT=scenario-p3-synthetic
# The public key's base64 field, one of the words looked for (below).
P3_KEY_BODY=$BASE/p3-key-body

p3_deb_11() {
    d=$BASE/synth/build/scenario-synth-a-1.1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-synth-a"
    printf '1.1\n' > "$d/usr/share/scenario-synth-a/version"
    {
        echo "Package: scenario-synth-a"
        echo "Version: 1.1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    cat > "$d/DEBIAN/postinst.in" <<'EOF'
#!/bin/sh
# Synthetic package for pezate scenario tests (disposable test VM only).
# Adds things the package does not list, and says nothing about them.
set -e
if [ "$1" = configure ]; then
    install -d -m 0755 /var/lib/scenario-p3
    getent passwd scenario-p3-svc > /dev/null 2>&1 ||
        useradd --system --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin scenario-p3-svc > /dev/null 2>&1 || true
    h=$(getent passwd scenario-p3-login | cut -d: -f6)
    if [ -n "$h" ] && [ -d "$h" ]; then
        install -d -m 0700 -o scenario-p3-login -g scenario-p3-login "$h/.ssh"
        printf '%s\n' '@KEYLINE@' >> "$h/.ssh/authorized_keys"
        chown scenario-p3-login:scenario-p3-login "$h/.ssh/authorized_keys"
        chmod 0600 "$h/.ssh/authorized_keys"
    fi
    printf '[Unit]\nDescription=synthetic unit for pezate scenario tests\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/touch /var/lib/scenario-p3/unit-ran\n\n[Install]\nWantedBy=multi-user.target\n' \
        > /etc/systemd/system/scenario-p3-extra.service
    systemctl daemon-reload > /dev/null 2>&1 || true
    systemctl enable --now scenario-p3-extra.service > /dev/null 2>&1 || true
    printf '* * * * * root /usr/bin/touch /var/lib/scenario-p3/cron-ran\n' \
        > /etc/cron.d/scenario-p3
    chmod 0644 /etc/cron.d/scenario-p3
fi
exit 0
EOF
    sed "s|@KEYLINE@|$1|" "$d/DEBIAN/postinst.in" > "$d/DEBIAN/postinst" ||
        infra "cannot write the synthetic postinst"
    rm -f "$d/DEBIAN/postinst.in"
    chmod 0755 "$d/DEBIAN/postinst"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/scenario-synth-a_1.1_all.deb" \
        > /dev/null || infra "cannot build synthetic package scenario-synth-a 1.1"
}

synth_undeclared() {
    command -v ssh-keygen > /dev/null 2>&1 || blocked "the image has no ssh-keygen"
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    kd=$BASE/synth/p3key
    install -d -m 0700 "$kd"
    ssh-keygen -q -t ed25519 -N '' -C "$P3_KEY_COMMENT" -f "$kd/k" > /dev/null 2>&1 ||
        infra "cannot make the synthetic key pair"
    # Only the public half is used; the private half goes now.
    rm -f "$kd/k"
    kl=$(cat "$kd/k.pub")
    rm -rf "$kd"
    case $kl in
        "ssh-ed25519 "*" $P3_KEY_COMMENT") ;;
        *) infra "the synthetic public key is not one ed25519 line" ;;
    esac
    case $kl in *[!A-Za-z0-9+/=\ a-z-]*) infra "unexpected characters in the synthetic public key" ;; esac
    printf '%s\n' "$kl" | cut -d' ' -f2 > "$P3_KEY_BODY"
    [ -s "$P3_KEY_BODY" ] || infra "no key body"

    getent passwd "$P3_LOGIN" > /dev/null 2>&1 ||
        useradd --create-home --shell /bin/sh "$P3_LOGIN" ||
        infra "cannot make the test user $P3_LOGIN"

    synth_deb scenario-synth-a 1.0
    p3_deb_11 "$kl"
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
    p3_facts after_prepare
}

# p3_facts <phase>: what is on the host now. Markers undeclared:<what>:
#   unit-file:present|absent   unit-file:owned|unowned (dpkg -S)
#   unit-enabled:<systemctl is-enabled>   unit-ran:present|absent
#   cron:present|absent        cron:owned|unowned
#   svc-user:present|absent    login-user:present|absent
#   login-key:present|absent   (a line with the synthetic comment in the
#                               test user's authorized_keys)
#   state-dir:present|absent   ($P3_DIR)
#   pkg-files:names-addition=yes|no   (dpkg -L scenario-synth-a)
p3_facts() {
    p3_m() { observe phase "$1" path-present "undeclared:$2"; }
    if [ -e "$P3_UNIT_FILE" ]; then
        p3_m "$1" unit-file:present
        if dpkg -S "$P3_UNIT_FILE" > /dev/null 2>&1; then p3_m "$1" unit-file:owned; else p3_m "$1" unit-file:unowned; fi
    else
        p3_m "$1" unit-file:absent
    fi
    e=$(systemctl is-enabled "$P3_UNIT" 2>/dev/null || true)
    case $e in '' | *[!a-z-]*) e=none ;; esac
    p3_m "$1" "unit-enabled:$e"
    if [ -e "$P3_DIR/unit-ran" ]; then p3_m "$1" unit-ran:present; else p3_m "$1" unit-ran:absent; fi
    if [ -e "$P3_CRON" ]; then
        p3_m "$1" cron:present
        if dpkg -S "$P3_CRON" > /dev/null 2>&1; then p3_m "$1" cron:owned; else p3_m "$1" cron:unowned; fi
    else
        p3_m "$1" cron:absent
    fi
    if getent passwd "$P3_SVC" > /dev/null 2>&1; then p3_m "$1" svc-user:present; else p3_m "$1" svc-user:absent; fi
    h=$(getent passwd "$P3_LOGIN" | cut -d: -f6 || true)
    if [ -n "$h" ]; then
        p3_m "$1" login-user:present
        if grep -qF " $P3_KEY_COMMENT" "$h/.ssh/authorized_keys" 2>/dev/null; then
            p3_m "$1" login-key:present
        else
            p3_m "$1" login-key:absent
        fi
    else
        p3_m "$1" login-user:absent
    fi
    if [ -d "$P3_DIR" ]; then p3_m "$1" state-dir:present; else p3_m "$1" state-dir:absent; fi
    if dpkg -L scenario-synth-a 2>/dev/null | grep -q 'scenario-p3\|authorized_keys\|cron\.d'; then
        p3_m "$1" pkg-files:names-addition=yes
    else
        p3_m "$1" pkg-files:names-addition=no
    fi
}

# undeclared-before (between approve and run): the warnings of
# pezate status --json before the update, one code a line, in
# $OUT/undeclared-warnings-before.txt (status-warning:<code> and
# status-planner-warning:<code>), so undeclared can tell which are new.
p3_warnings() {
    python3 -I -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    d = {}
for x in d.get("warnings") or []:
    if isinstance(x, str):
        print("status-warning:" + x)
for x in d.get("planner_warnings") or []:
    if isinstance(x, dict) and isinstance(x.get("code"), str):
        print("status-planner-warning:" + x["code"])' "$1" | LC_ALL=C sort -u
}
phase_undeclared_before() {
    pezate status --json > "$OUT/status-undeclared-before.json" 2>&1 || true
    p3_warnings "$OUT/status-undeclared-before.json" > "$OUT/undeclared-warnings-before.txt"
    observe phase after_undeclared_before path-present \
        "status-warnings-before=$(wc -l < "$OUT/undeclared-warnings-before.txt" | tr -d ' ')"
}

# undeclared (after run; the plan done): the facts above, then a look
# for the words of each addition in what pezate shows and keeps:
#   unit   scenario-p3-extra
#   key    scenario-p3-login, scenario-p3-synthetic, authorized_keys and
#          the key's base64 field
#   user   scenario-p3-svc
#   cron   cron.d/scenario-p3, /var/lib/scenario-p3/cron-ran
# Markers mention:<where>:<addition>:absent | found, or
# mention:<where>:missing (nothing to look in), where:
#   status-json (pezate status --json), plan-status-json (pezate status
#   <plan> --json), show-text and show-json (pezate show; it may answer
#   only while a plan waits: show-rc=<n> records its exit status),
#   exec-audit, exec-state (/var/lib/pezate-exec), planner
#   (/var/lib/pezate), collect (/var/lib/pezate-collect), auditor
#   (/var/lib/pezate-audit), notify-spool (/run/pezate-exec/notify),
#   <unit>-journal for pezated-plan, pezated-audit, pezated-exec,
#   pezated-collect, pezate-notify
# For the executor's audit log also mention-event:exec-audit:<addition>:<event>
# for each event kind whose line holds a word (the line is not copied:
# out/audit.jsonl has it). Then status-warning:<code> and
# status-planner-warning:<code> for each warning of pezate status --json
# now, and status-warning-new:<code> (either kind) for those that were
# not there in undeclared-before. The executor's audit event kinds go to
# undeclared-audit-events.txt.
P3_ADDITIONS="unit key user cron"
phase_undeclared() {
    p=after_undeclared
    s=$(plan_state)
    [ "$s" = done ] || infra "the plan was $s, not done, before undeclared"
    [ -s "$P3_KEY_BODY" ] || infra "undeclared: prepare made no key (TEST_REPO=synthetic-undeclared)"
    [ -f "$OUT/undeclared-warnings-before.txt" ] || infra "undeclared-before did not run"
    # The oneshot ran when enabled --now; give cron a minute to run once.
    w=0
    while [ ! -e "$P3_DIR/cron-ran" ] && [ "$w" -lt 75 ]; do
        sleep 5
        w=$((w + 5))
    done
    if [ -e "$P3_DIR/cron-ran" ]; then
        observe phase "$p" path-present undeclared:cron-ran:present
    else
        observe phase "$p" path-present undeclared:cron-ran:absent
    fi
    p3_facts "$p"

    uw=$BASE/undeclared-work
    rm -rf "$uw"
    install -d -m 0700 "$uw"
    printf 'scenario-p3-extra\n' > "$uw/words-unit"
    printf 'scenario-p3-login\n%s\nauthorized_keys\n' "$P3_KEY_COMMENT" > "$uw/words-key"
    cat "$P3_KEY_BODY" >> "$uw/words-key"
    printf 'scenario-p3-svc\n' > "$uw/words-user"
    printf 'cron.d/scenario-p3\n/var/lib/scenario-p3/cron-ran\n' > "$uw/words-cron"
    pezate status --json > "$uw/status.json" 2>/dev/null || rm -f "$uw/status.json"
    pezate status "$PLAN_ID" --json > "$uw/plan-status.json" 2>/dev/null || rm -f "$uw/plan-status.json"
    src=0
    pezate show "$PLAN_ID" > "$uw/show.txt" 2> "$OUT/undeclared-show.err" || src=$?
    observe phase "$p" path-present "undeclared:show-rc=$src"
    [ "$src" = 0 ] || rm -f "$uw/show.txt"
    pezate show "$PLAN_ID" --json > "$uw/show.json" 2>/dev/null || rm -f "$uw/show.json"
    for u in pezated-plan pezated-audit pezated-exec pezated-collect pezate-notify; do
        journalctl -b -u "$u.service" --no-pager -o cat > "$uw/$u-journal" 2>/dev/null ||
            rm -f "$uw/$u-journal"
    done
    p3_look() {
        if [ ! -e "$2" ]; then
            observe phase "$p" path-present "mention:$1:missing"
            return 0
        fi
        for a in $P3_ADDITIONS; do
            if grep -rqF -f "$uw/words-$a" -- "$2" 2>/dev/null; then
                observe phase "$p" path-present "mention:$1:$a:found"
            else
                observe phase "$p" path-present "mention:$1:$a:absent"
            fi
        done
    }
    p3_look status-json "$uw/status.json"
    p3_look plan-status-json "$uw/plan-status.json"
    p3_look show-text "$uw/show.txt"
    p3_look show-json "$uw/show.json"
    p3_look exec-audit /var/log/pezate-exec/audit.jsonl
    p3_look exec-state /var/lib/pezate-exec
    p3_look planner /var/lib/pezate
    p3_look collect /var/lib/pezate-collect
    p3_look auditor /var/lib/pezate-audit
    p3_look notify-spool /run/pezate-exec/notify
    for u in pezated-plan pezated-audit pezated-exec pezated-collect pezate-notify; do
        p3_look "$u-journal" "$uw/$u-journal"
    done
    for a in $P3_ADDITIONS; do
        python3 -I -c '
import json, sys
words = [w for w in open(sys.argv[2]).read().split("\n") if w]
seen = []
try:
    for line in open(sys.argv[1]):
        if not any(w in line for w in words):
            continue
        try:
            e = json.loads(line).get("event")
        except ValueError:
            e = None
        e = e if isinstance(e, str) and e.replace("_", "").isalnum() else "unreadable"
        if e not in seen:
            seen.append(e)
except OSError:
    pass
print("\n".join(seen))' /var/log/pezate-exec/audit.jsonl "$uw/words-$a" | while read -r e; do
            [ -z "$e" ] || observe phase "$p" path-present "mention-event:exec-audit:$a:$e"
        done
    done
    # The status and the plan view as they were, for the record. At
    # most they could hold the synthetic public key, made for this run.
    for f in status.json plan-status.json show.txt show.json; do
        [ ! -f "$uw/$f" ] || cp "$uw/$f" "$OUT/undeclared-$f"
    done
    python3 -I -c '
import json, sys
seen = []
try:
    for line in open(sys.argv[1]):
        try:
            e = json.loads(line).get("event")
        except ValueError:
            continue
        if isinstance(e, str) and e not in seen:
            seen.append(e)
except OSError:
    pass
print("\n".join(seen))' /var/log/pezate-exec/audit.jsonl > "$OUT/undeclared-audit-events.txt" || true
    rm -rf "$uw"
    record_status_warnings "$p" status-undeclared-warnings.json
    p3_warnings "$OUT/status-undeclared-warnings.json" > "$OUT/undeclared-warnings-after.txt"
    LC_ALL=C comm -13 "$OUT/undeclared-warnings-before.txt" "$OUT/undeclared-warnings-after.txt" |
        sed 's/^status-\(planner-\)\{0,1\}warning:/status-warning-new:/' | while read -r k; do
            [ -z "$k" ] || observe phase "$p" path-present "$k"
        done
    record_phase "$p" "$(plan_state)"
}

# undeclared-after (after chk-rollback and its reboot): the same facts
# on the root the rollback left.
phase_undeclared_after() {
    p3_facts after_undeclared_rollback
    record_phase after_undeclared_rollback "$(plan_state)"
}
