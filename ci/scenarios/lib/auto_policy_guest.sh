# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, record_phase, plan_state, plan_field, exec_answer_wait,
# $OUT, $BASE, $CASE, $PLAN_ID, $HOST_ID_FILE).
#
# The signed automatic-approval policy and its refusals (x01, x02). What
# the executor does (pezated-exec auto_policy.rs, auto_ledger.rs, dhost.rs;
# pezate-exec auto.rs, auto_run.rs; pezate-approval policy.rs; pezate-cli
# status.rs; man pezate(1) AUTOMATIC APPROVAL):
#   - with [approval] mode = "auto-low-risk" it reads
#     /etc/pezate/auto-approval/ (a root-owned directory holding exactly
#     policy.json and policy.json.sig) at start and again at least every
#     minute, and logs auto_policy_loaded (in force) or
#     auto_policy_refused (code) whenever the result changes;
#   - the signature is checked first, in the sshsig namespace
#     pezate-policy/1 only, against the keys of signers.d
#     (policy_signer_unknown); then the bytes must be canonical JSON
#     with every field in its shape (policy_invalid), enabled
#     (policy_disabled), for this host (policy_host_mismatch), the host
#     declared PL0 (policy_level_mismatch), issued at most 5 minutes in
#     the future and valid for at most 30 days (policy_invalid), not
#     ended (policy_expired), issued after the last start that found the
#     host no longer PL0 (policy_level_lowered) and after the start that
#     made the audit chain (policy_invalid);
#   - a plan that starts waiting for approval is decided once: until the
#     security-update gate exists every transaction is refused with
#     auto_not_security_origin, so the plan waits for a person (a plan
#     with a step marked for the second stage gets auto_marked first;
#     the synthetic repository's 1.0 is in no list any more, only in the
#     dpkg status, which is not a mark but is never approved
#     automatically: auto_installed_not_in_lists);
#   - a stop of automatic approval (auto_stopped) is lifted only by a new
#     policy (another policy_id, issued after the stop); the stop and the
#     day's count are rebuilt from the audit log, where a line past the
#     state's binding (appended while the executor was stopped) may only
#     tighten: it may stop or count, never lift a stop or move the
#     chain's start earlier, and its time is the later of its own and the
#     rebuild's; a forged daemon_start with new_chain true moves the
#     chain's start only later, never earlier, to its own time capped at
#     the rebuild's, when the trusted start is known, and to the rebuild's
#     time only when none is;
#   - pezate status --json has auto_approval {in_force, policy_in_force,
#     gate_ready, code, not_after, read_at, count_24h, max_24h}; in_force
#     is the policy in force and a security-update gate that can find a
#     security update (gate_ready: true on Ubuntu 24.04 with the archive
#     keyring and gpgv, as on the test images; without it a policy in
#     force gives in_force false and code auto_gate_not_ready); the text
#     has "Approval: automatic for low-risk security updates (policy
#     until <t>; <n> of <m> in 24 hours)", "Approval: manual
#     (auto_gate_not_ready): <fixed sentence>" or "Approval: manual
#     (automatic approval not in force: <code>)", and the fixed notice
#     line about packages that hold data;
#   - with code auto_stopped, the build where status gives the reason
#     automatic approval stopped also has auto_approval.stop_reason (a
#     fixed code: audit_chain_restarted, auto_unfinished_at_start,
#     auto_post_check_failed, auto_deb_unverified, auto_facts_changed or
#     auto_plan_failed; null otherwise, the key absent from an older
#     build) and the text "Approval: manual (automatic approval not in
#     force: auto_stopped (<reason>))".
#
# Test keys are made here with ssh-keygen, with the scenario keys'
# passphrase (KEY_PASSPHRASE in guest.sh), kept in $AP_WORK (root 0700,
# outside $OUT) and removed by the last phase of each case. Only their
# public halves are installed. The policy is signed as an administrator
# signs it, as the example in pezate(1) AUTOMATIC APPROVAL shows:
# ssh-keygen -Y sign -n pezate-policy/1 -f <key> policy.json in the
# directory of policy.json, then both files into
# /etc/pezate/auto-approval/ (root, 0644, the directory 0755).
#
# Phases:
#   auto-setup (after prepare): status before any policy (tag before),
#     a policy signing key and a stranger's key, the signing key's public
#     half as signers.d/auto-policy.pub, then a valid policy (tag valid),
#     then a restart of the executor as pezate(1) asks after the mode is
#     changed (tag restarted). Markers in after_auto_setup.
#   auto-sig (after plan, x01): the plan's automatic decision (decision:
#     markers, with decision:show:dpkg-only=<n>-of-<m> from the count of
#     installed versions found only in the dpkg status that pezate show
#     prints), then one policy after another, each signed and installed
#     and read once by the executor (tags below). Markers in
#     after_auto_sig.
#   auto-config (x01): pezate-config-apply --dry-run with the case's
#     configuration and variants; markers cfg:<try>:... in
#     after_auto_config.
#   auto-rules (after auto-setup, x01): the polkit-applied record moved
#     aside as root and the executor restarted (tag rules-gone), then the
#     record put back with no request and no restart: the warning must
#     clear within 30 s, three times the executor's recheck interval of
#     10 s while it blocks (rules-back:cleared=yes|timed-out, tag
#     rules-back). after_auto_rules.
#   auto-level (after auto-setup, x02): restart at PL1, then at PL0 with
#     the same policy, then a new policy. after_auto_level.
#   auto-forge (x02): lines appended to the executor's audit log as root
#     while it is stopped, each time followed by two starts: a start that
#     claims to have made the chain long ago (tags forged-chain,
#     forged-chain-2), a stop and three automatic applies (forged-stop),
#     a lift of the stop and another such start (forged-resume,
#     forged-resume-2). after_auto_forge.
#   auto-forge-plan (after plan, x02): the decision under the stop, a new
#     policy that lifts it, two more restarts (lift-restart,
#     lift-restart-2), then the executor's state file moved aside as root
#     while it is stopped and a start (state-gone:exit=<n>,
#     state-gone:active=<state>, state-gone:journal=state_missing,
#     state-gone:log=unchanged|changed), and the file put back and a start
#     (state-back). after_auto_forge_plan.
#
# Status markers, for each <tag> (ap_status):
#   <tag>:read=after-change | <tag>:read=timed-out
#                         the executor read the policy after the change
#                         (status read_at later than the change)
#   <tag>:auto=null       no auto_approval object
#   <tag>:in-force=true|false
#   <tag>:code=<code>|null
#   <tag>:stop-reason=<code>|null|absent   auto_approval.stop_reason
#                         (absent: no such key, an older build)
#   <tag>:not-after=policy|null|other   against the last installed policy
#   <tag>:count=<n>, <tag>:max=<n>
#   <tag>:text:automatic, <tag>:text:automatic:until=policy|other,
#   <tag>:text:automatic:count=<n>/<m>
#   <tag>:text:manual=<code> | <tag>:text:manual=not-read | =other
#   <tag>:text:manual:stop-reason=<reason>   the line "... not in force:
#                         <code> (<reason>))", besides text:manual=<code>
#   <tag>:text:data-notice  the fixed notice line
#   <tag>:warning:<code>  each warning of the status JSON
#   <tag>:plan=<state>, <tag>:plan:approved-by=<word>|null,
#   <tag>:text:plan-approved-automatically   (only when the plan exists)
#
# Audit markers (ap_audit), counts over the executor's whole log:
#   audit:auto_policy_loaded=<n>, audit:auto_policy_loaded:signer=policy-key|other,
#   audit:auto_policy_loaded:sha=installed|other,
#   audit:auto_policy_refused:<code>=<n>, audit:auto_not_eligible=<code>,
#   audit:auto_not_eligible:detail=<detail>, audit:auto_approved=<n>,
#   audit:auto_apply_started=<n>, audit:auto_withdrawn=<n>,
#   audit:auto_stopped:<code>=<n>, audit:auto_resumed=<n>,
#   audit:state_behind_log=<n>, audit:notify:<kind>=<n> (auto_approval_off,
#   auto_approved)

AP_DIR=/etc/pezate/auto-approval
AP_WORK=$BASE/auto-policy
AP_NS=pezate-policy/1
AP_LOG=/var/log/pezate-exec/audit.jsonl
AP_NOTICE="Automatic approval may apply an update to a package that holds data if it is not on pezate's fixed list. Use it only on a host you can rebuild (Protect-0)."

ap_mark() { observe phase "$1" path-present "$2"; }

ap_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# ap_make <name> [field=value ...]: a policy in $AP_WORK/<name>/policy.json,
# canonical JSON (keys sorted, no whitespace, no newline at the end).
# Defaults: a new random policy_id, enabled, this host, PL0, snapper,
# issued now, ending in 7 days. A value @<n> is now plus <n> seconds;
# host_id=@other is a random id; enabled=false is the boolean;
# end=newline adds a newline after the JSON (not canonical).
ap_make() {
    n=$1
    shift
    rm -rf "${AP_WORK:?}/$n"
    install -d -m 0700 "$AP_WORK/$n"
    python3 -I - "$AP_WORK/$n/policy.json" "$HOST_ID_FILE" "$@" <<'PY' || infra "cannot write the test policy"
import json, secrets, sys, time
out, host_file = sys.argv[1:3]
with open(host_file) as f:
    host = f.read().strip()
def at(off):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(time.time()) + off))
p = {
    "schema": "pezate-policy/1",
    "policy_id": secrets.token_hex(16),
    "mode": "auto-low-risk",
    "enabled": True,
    "host_id": host,
    "protection_level": "PL0",
    "restore_backend": "snapper",
    "issued_at": at(0),
    "not_after": at(7 * 86400),
}
end = b""
for a in sys.argv[3:]:
    k, _, v = a.partition("=")
    if k == "end":
        end = b"\n"
        continue
    if v == "@other":
        v = secrets.token_hex(16)
    elif v.startswith("@"):
        v = at(int(v[1:]))
    elif v == "false":
        v = False
    p[k] = v
b = json.dumps(p, sort_keys=True, separators=(",", ":")).encode() + end
with open(out, "wb") as f:
    f.write(b)
PY
}

# ap_sign <name> <key> [namespace]: sign as the administrator does, in the
# directory of policy.json, the key's passphrase typed on a terminal
# (sign_tty).
ap_sign() {
    rm -f "$AP_WORK/$1/policy.json.sig"
    sign_tty y /bin/sh -c 'cd "$1" && exec ssh-keygen -Y sign -n "$2" -f "$3" policy.json' \
        sh "$AP_WORK/$1" "${3:-$AP_NS}" "$2" \
        > "$AP_WORK/$1/sign.txt" 2>&1 || infra "ssh-keygen -Y sign failed for $1"
    [ -s "$AP_WORK/$1/policy.json.sig" ] || infra "no signature for $1"
}

# ap_edit_byte <name>: change the last hex digit of policy_id after signing
# (one byte; the JSON stays canonical).
ap_edit_byte() {
    python3 -I - "$AP_WORK/$1/policy.json" <<'PY' || infra "cannot edit the test policy"
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
key = b'"policy_id":"'
i = b.index(key) + len(key) + 31
b[i] = ord("1") if b[i] != ord("1") else ord("2")
open(p, "wb").write(bytes(b))
PY
}

# ap_install <name>: put the policy and its signature in place as one
# directory (root:root 0755, files 0644), swapped in by rename. Writes the
# time after the swap to $AP_WORK/changed.
ap_install() {
    st=$(mktemp -d /etc/.pezate-ap-stage.XXXXXX) || infra "cannot stage the policy"
    chmod 0755 "$st"
    install -m 0644 -o root -g root "$AP_WORK/$1/policy.json" "$AP_WORK/$1/policy.json.sig" "$st/" ||
        infra "cannot stage the policy files"
    old=""
    if [ -e "$AP_DIR" ]; then
        old=$(mktemp -d /etc/.pezate-ap-old.XXXXXX) || infra "cannot move the old policy"
        mv "$AP_DIR" "$old/d" || infra "cannot move the old policy away"
    fi
    mv "$st" "$AP_DIR" || infra "cannot put the policy in place"
    [ -z "$old" ] || rm -rf "$old"
    sha256sum "$AP_DIR/policy.json" | sed 's/ .*//' >> "$AP_WORK/shas"
    sed -n 's/.*"not_after":"\([0-9TZ:-]*\)".*/\1/p' "$AP_DIR/policy.json" > "$AP_WORK/not-after"
    ap_now > "$AP_WORK/changed"
}

# ap_wait <phase> <tag>: wait (at most 150 s) until the executor read the
# policy after $AP_WORK/changed, then ap_status.
ap_wait() {
    after=$(cat "$AP_WORK/changed")
    w=0
    r=timed-out
    while [ "$w" -lt 150 ]; do
        if pezate status --json 2> /dev/null | python3 -I -c '
import json, sys
a = json.load(sys.stdin).get("auto_approval") or {}
r = a.get("read_at")
sys.exit(0 if isinstance(r, str) and len(r) == 20 and r > sys.argv[1] else 1)' "$after"; then
            r=after-change
            break
        fi
        sleep 3
        w=$((w + 3))
    done
    ap_mark "$1" "$2:read=$r"
    ap_status "$1" "$2"
}

# ap_status <phase> <tag>: pezate status (JSON and text) as markers.
ap_status() {
    pezate status --json > "$OUT/ap-status-$2.json" 2>&1 || true
    LANG=C.UTF-8 pezate status > "$OUT/ap-status-$2.txt" 2>&1 || true
    python3 -I - "$OUT/ap-status-$2.json" "$OUT/ap-status-$2.txt" "$2" \
        "$(cat "$AP_WORK/not-after" 2>/dev/null || true)" "$PLAN_ID" "$AP_NOTICE" \
        <<'PY' > "$AP_WORK/marks.txt" || infra "cannot read the status for $2"
import json, re, sys
sj, st, tag, not_after, plan_id, notice = sys.argv[1:7]
code = re.compile(r"^[a-z0-9_]{1,64}$")
def word(v):
    return v if isinstance(v, str) and code.match(v) else "other"
def read(p):
    try:
        with open(p, errors="replace") as f:
            return f.read(1024 * 1024)
    except OSError:
        return ""
m = []
try:
    s = json.loads(read(sj))
except ValueError:
    s = {}
if not isinstance(s, dict):
    s = {}
a = s.get("auto_approval")
if not isinstance(a, dict):
    m.append("auto=null")
else:
    for k, n in (("in_force", "in-force"), ("policy_in_force", "policy-in-force"),
                 ("gate_ready", "gate-ready")):
        m.append(n + "=" + {True: "true", False: "false"}.get(a.get(k), "other"))
    c = a.get("code")
    m.append("code=" + ("null" if c is None else word(c)))
    if "stop_reason" not in a:
        m.append("stop-reason=absent")
    else:
        sr = a.get("stop_reason")
        m.append("stop-reason=" + ("null" if sr is None else word(sr)))
    na = a.get("not_after")
    m.append("not-after=" + ("null" if na is None else ("policy" if na == not_after else "other")))
    for k, n in (("count_24h", "count"), ("max_24h", "max")):
        v = a.get(k)
        m.append("%s=%s" % (n, v if isinstance(v, int) else "other"))
for l in read(st).splitlines():
    r = re.fullmatch(r"Approval: automatic for low-risk security updates \(policy until (\S+); ([0-9]+) of ([0-9]+) in 24 hours\)", l)
    if r:
        m.append("text:automatic")
        m.append("text:automatic:until=" + ("policy" if r.group(1) == not_after else "other"))
        m.append("text:automatic:count=%s/%s" % (r.group(2), r.group(3)))
        continue
    if l == ("Approval: manual (auto_gate_not_ready): Automatic approval is"
             " configured, but no update qualifies yet: every procedure waits"
             " for a person."):
        m.append("text:manual=auto_gate_not_ready")
        continue
    r = re.fullmatch(r"Approval: manual \(automatic approval not in force: ([a-z0-9_]+) \(([a-z0-9_]+)\)\)", l)
    if r:
        m.append("text:manual=" + r.group(1))
        m.append("text:manual:stop-reason=" + r.group(2))
        continue
    r = re.fullmatch(r"Approval: manual \(automatic approval not in force: ([a-z0-9_]+)\)", l)
    if r:
        m.append("text:manual=" + r.group(1))
        continue
    if l == "Approval: manual (automatic approval not read yet)":
        m.append("text:manual=not-read")
    elif l == "Approval: manual (automatic approval not in force)":
        m.append("text:manual=other")
    elif l == "Approval: " + notice:
        m.append("text:data-notice")
    elif plan_id in l.split() and l.endswith("  approved automatically"):
        m.append("text:plan-approved-automatically")
for w in s.get("warnings") or []:
    if isinstance(w, str):
        m.append("warning:" + word(w))
for p in s.get("plans") or []:
    if isinstance(p, dict) and p.get("plan_id") == plan_id:
        m.append("plan=" + word(p.get("state")))
        ab = p.get("approved_by")
        m.append("plan:approved-by=" + ("null" if ab is None else word(ab)))
for x in m:
    print(tag + ":" + x)
PY
    while read -r x; do
        ap_mark "$1" "$x"
    done < "$AP_WORK/marks.txt"
}

# ap_audit <phase>: the executor's audit log as markers.
ap_audit() {
    copy_logs
    fp=$(ssh-keygen -l -E sha256 -f "$AP_WORK/signer.pub" 2>/dev/null | awk '{print $2}')
    python3 -I - "$OUT/audit.jsonl" "$fp" "$AP_WORK/shas" <<'PY' > "$AP_WORK/marks.txt" || infra "cannot read the audit log"
import collections, json, re, sys
log, fp, shas = sys.argv[1:4]
code = re.compile(r"^[a-z0-9_]{1,64}$")
detail = re.compile(r"^[A-Za-z0-9.+:~_@-]{1,128}$")
try:
    known = set("sha256:" + l.strip() for l in open(shas) if l.strip())
except OSError:
    known = set()
def word(v, pat=code):
    return v if isinstance(v, str) and pat.match(v) else "other"
c = collections.Counter()
m = []
for raw in open(log, errors="replace"):
    try:
        j = json.loads(raw)
    except ValueError:
        continue
    if not isinstance(j, dict):
        continue
    e = j.get("event")
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    if e == "auto_policy_loaded":
        c["auto_policy_loaded"] += 1
        m.append("auto_policy_loaded:signer=" + ("policy-key" if fp and d.get("signer_fingerprint") == fp else "other"))
        m.append("auto_policy_loaded:sha=" + ("installed" if d.get("policy_sha256") in known else "other"))
    elif e == "auto_policy_refused":
        c["auto_policy_refused:" + word(d.get("code"))] += 1
    elif e == "auto_not_eligible":
        m.append("auto_not_eligible=" + word(d.get("code")))
        if "detail" in d:
            m.append("auto_not_eligible:detail=" + word(d.get("detail"), detail))
    elif e == "auto_stopped":
        c["auto_stopped:" + word(d.get("code"))] += 1
    elif e in ("auto_approved", "auto_apply_started", "auto_withdrawn", "auto_resumed", "state_behind_log"):
        c[e] += 1
    elif e == "notify_queued" and d.get("kind") in ("auto_approval_off", "auto_approved"):
        c["notify:" + d["kind"]] += 1
for k in ("auto_policy_loaded", "auto_approved", "auto_apply_started", "auto_withdrawn",
          "auto_resumed", "state_behind_log", "notify:auto_approval_off", "notify:auto_approved"):
    c.setdefault(k, 0)
for k in sorted(c):
    print("audit:%s=%d" % (k, c[k]))
for x in sorted(set(m)):
    print("audit:" + x)
PY
    while read -r x; do
        ap_mark "$1" "$x"
    done < "$AP_WORK/marks.txt"
}

# ap_wait_decision <phase>: wait (at most 240 s) for the automatic decision
# on the plan (auto_not_eligible or auto_approved in the audit log), then
# decision:<event>=<code> and the plan's state and approved_by.
ap_wait_decision() {
    w=0
    r=none
    while [ "$w" -lt 240 ]; do
        r=$(python3 -I -c '
import json, re, sys
r = "none"
for raw in open(sys.argv[1], errors="replace"):
    try:
        j = json.loads(raw)
    except ValueError:
        continue
    e = j.get("event") if isinstance(j, dict) else None
    d = j.get("data") if isinstance(j, dict) and isinstance(j.get("data"), dict) else {}
    if e in ("auto_not_eligible", "auto_approved", "auto_withdrawn"):
        c = d.get("code")
        r = e + "=" + (c if isinstance(c, str) and re.fullmatch(r"[a-z0-9_]{1,64}", c) else "none")
print(r)' "$AP_LOG" 2>/dev/null) || r=none
        [ "$r" = none ] || break
        sleep 3
        w=$((w + 3))
    done
    ap_mark "$1" "decision:$r"
    # What the person's screen shows, and the executor's journal line for
    # counted pattern pins, to tell which mark kept a plan for a person
    # (recorded only).
    pezate show "$PLAN_ID" > "$OUT/ap-show.txt" 2>&1 || true
    if grep -q 'replaces a build found only in a repository that is not official' "$OUT/ap-show.txt"; then
        ap_mark "$1" "decision:show:mark=custom-package"
    fi
    # The count above the packages of installed versions found only in
    # the dpkg status (pezate(1)): decision:show:dpkg-only=<n>-of-<m>.
    dpo=$(tr -d '\r' < "$OUT/ap-show.txt" |
        sed -n 's/^ *installed versions found only in the dpkg status: \([0-9]\{1,4\}\) of \([0-9]\{1,4\}\) upgrades$/\1-of-\2/p' |
        head -n 1)
    [ -z "$dpo" ] || ap_mark "$1" "decision:show:dpkg-only=$dpo"
    if journalctl -u pezated-exec.service --no-pager -o cat 2>/dev/null |
        grep -q 'pattern_pins_counted'; then
        ap_mark "$1" "decision:pins-journal:counted"
    fi
    journalctl -u pezated-exec.service --no-pager -o cat 2>/dev/null |
        grep 'pattern_pins_counted' | head -n 3 > "$OUT/ap-pins-journal.txt" || true
    ap_mark "$1" "decision:state=$(plan_field state)"
    ab=$(plan_field approved_by)
    ap_mark "$1" "decision:approved-by=${ab:-null}"
}

# ap_restart <phase> <tag>: start the executor again (the start limit
# reset first, as several starts come close together here), wait for its
# answer, then status markers for <tag>.
ap_restart() {
    ap_now > "$AP_WORK/changed"
    sleep 1
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    if systemctl restart pezated-exec.service > "$OUT/ap-restart-$2.txt" 2>&1; then
        ap_mark "$1" "$2:restart=ok"
    else
        ap_mark "$1" "$2:restart=failed"
    fi
    exec_answer_wait "$1"
    ap_mark "$1" "$2:active=$(systemctl show -p ActiveState --value pezated-exec.service)"
    ap_status "$1" "$2"
}

# ap_forge <json list of [event, data]>: append each as a correctly chained
# line to the executor's audit log (the executor is stopped), with the
# current time.
ap_forge() {
    python3 -I - "$AP_LOG" "$1" <<'PY' || infra "cannot append to the audit log"
import hashlib, json, sys, time
log, items = sys.argv[1], json.loads(sys.argv[2])
lines = [l for l in open(log, "rb").read().split(b"\n") if l.strip()]
last = json.loads(lines[-1])
prev, seq = last["hash"], last["seq"]
out = b""
for ev, data, ts in items:
    seq += 1
    o = {"data": data, "event": ev, "prev": prev, "seq": seq,
         "ts": ts or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    canon = json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    o["hash"] = "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()
    prev = o["hash"]
    out += json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
with open(log, "ab") as f:
    f.write(out)
PY
}

ap_stop_exec() {
    systemctl stop pezated-exec.service || infra "cannot stop the executor"
    w=0
    while [ "$(systemctl show -p ActiveState --value pezated-exec.service)" != inactive ]; do
        [ "$w" -lt 60 ] || infra "the executor did not stop"
        sleep 1
        w=$((w + 1))
    done
}

# ap_config <from-file>: install it as pezate.toml and apply it.
ap_config() {
    install -m 0644 -o root -g root "$1" /etc/pezate/pezate.toml || infra "cannot put the configuration in place"
    /usr/sbin/pezate-config-apply > "$OUT/ap-config-apply-$(basename "$1").txt" 2>&1 ||
        infra "pezate-config-apply failed on $(basename "$1")"
}

phase_auto_setup() {
    p=after_auto_setup
    exec_answer_wait "$p"
    [ -s "$HOST_ID_FILE" ] || infra "no host id file"
    rm -rf "$AP_WORK"
    install -d -m 0700 "$AP_WORK"
    : > "$AP_WORK/not-after"
    ap_status "$p" before
    ssh-keygen -q -t ed25519 -N "$KEY_PASSPHRASE" -C policy-signer -f "$AP_WORK/signer" || infra "ssh-keygen failed"
    ssh-keygen -q -t ed25519 -N "$KEY_PASSPHRASE" -C stranger -f "$AP_WORK/stranger" || infra "ssh-keygen failed"
    install -m 0644 -o root -g root "$AP_WORK/signer.pub" /etc/pezate/signers.d/auto-policy.pub ||
        infra "cannot install the policy key"
    # The policy must be issued after the start that made the audit chain.
    sleep 2
    ap_make valid
    ap_sign valid "$AP_WORK/signer"
    ap_install valid
    ap_wait "$p" valid
    # As pezate(1) says after changing the mode: restart the executor.
    ap_restart "$p" restarted
    ap_audit "$p"
}

# ap_rules_warned: 0 when pezate status --json answers without the
# polkit_rules_not_applied warning, 1 with it, 2 with no answer.
ap_rules_warned() {
    pezate status --json 2> /dev/null | python3 -I -c '
import json, sys
try:
    s = json.load(sys.stdin)
except ValueError:
    sys.exit(2)
w = s.get("warnings") if isinstance(s, dict) else None
if not isinstance(w, list):
    sys.exit(2)
sys.exit(1 if "polkit_rules_not_applied" in w else 0)'
}

phase_auto_rules() {
    p=after_auto_rules
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    rec=/etc/pezate/polkit-applied
    [ -f "$rec" ] || infra "no polkit-applied record (pezate-config-apply in prepare)"
    # Without the record the executor starts blocked
    # (polkit_rules_not_applied), with the policy reread running.
    ap_stop_exec
    mv "$rec" "$AP_WORK/polkit-applied" || infra "cannot move the polkit-applied record aside"
    ap_restart "$p" rules-gone
    # Back as pezate-config-apply wrote it, with no request and no
    # restart: the executor looks again on its own while it blocks.
    mv "$AP_WORK/polkit-applied" "$rec" || infra "cannot put the polkit-applied record back"
    t0=$(date +%s)
    r=timed-out
    while [ $(($(date +%s) - t0)) -lt 30 ]; do
        rc=0
        ap_rules_warned || rc=$?
        if [ "$rc" = 0 ]; then
            r=yes
            break
        fi
        sleep 1
    done
    echo "$(($(date +%s) - t0))" > "$OUT/ap-rules-clear-seconds.txt"
    ap_mark "$p" "rules-back:cleared=$r"
    ap_status "$p" rules-back
    ap_audit "$p"
}

phase_auto_sig() {
    p=after_auto_sig
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    ap_wait_decision "$p"
    ap_status "$p" decided
    k=$AP_WORK/signer
    # Each step's code differs from the one before, so each is logged.
    ap_make ns; ap_sign ns "$k" pezate-approval/1; ap_install ns; ap_wait "$p" ns
    ap_make expired issued_at=@-120 not_after=@-60; ap_sign expired "$k"; ap_install expired; ap_wait "$p" expired
    ap_make unknown; ap_sign unknown "$AP_WORK/stranger"; ap_install unknown; ap_wait "$p" unknown
    ap_make future issued_at=@600 not_after=@86400; ap_sign future "$k"; ap_install future; ap_wait "$p" future
    ap_make byte; ap_sign byte "$k"; ap_edit_byte byte; ap_install byte; ap_wait "$p" byte
    ap_make host host_id=@other; ap_sign host "$k"; ap_install host; ap_wait "$p" host
    ap_make newline end=newline; ap_sign newline "$k"; ap_install newline; ap_wait "$p" newline
    ap_make disabled enabled=false; ap_sign disabled "$k"; ap_install disabled; ap_wait "$p" disabled
    ap_make long not_after=@2682000; ap_sign long "$k"; ap_install long; ap_wait "$p" long
    ap_make skew issued_at=@120; ap_sign skew "$k"; ap_install skew; ap_wait "$p" skew
    record_phase "$p" "$(plan_state)"
    ap_audit "$p"
}

# ap_cfg <try> <file>: pezate-config-apply --dry-run with <file> in place.
ap_cfg() {
    install -m 0644 -o root -g root "$2" /etc/pezate/pezate.toml || infra "cannot put the $1 file in place"
    rc=0
    /usr/sbin/pezate-config-apply --dry-run > "$OUT/ap-cfg-$1.txt" 2>&1 || rc=$?
    ap_mark "$CFG_PHASE" "cfg:$1:exit=$rc"
    line=$(sed -n 's/^pezate-config-apply: refused: //p' "$OUT/ap-cfg-$1.txt" | head -n 1)
    code=$(printf '%s\n' "$line" | sed -n 's/^\([a-z0-9_]*\).*/\1/p')
    detail=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* (\([a-z0-9_]*\)[,)].*/\1/p')
    field=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* ([a-z0-9_]*, \([a-z0-9_.]*\)).*/\1/p')
    [ -z "$code" ] || ap_mark "$CFG_PHASE" "cfg:$1:refused:$code"
    [ -z "$detail" ] || ap_mark "$CFG_PHASE" "cfg:$1:refused:$code:$detail"
    [ -z "$field" ] || ap_mark "$CFG_PHASE" "cfg:$1:field:$field"
    case $line in
        *': automatic approval needs automatic rollback; with rollback.mode = "manual" every procedure needs a person'"'"'s approval (approval.mode = "manual")')
            ap_mark "$CFG_PHASE" "cfg:$1:hint:needs-auto-rollback" ;;
        *': automatic approval needs a restore point; with snapshot.backend = "none" every procedure needs a person'"'"'s approval (approval.mode = "manual")')
            ap_mark "$CFG_PHASE" "cfg:$1:hint:needs-restore-point" ;;
    esac
}

ap_rollback() { printf '\n[rollback]\nmode = "%s"\n' "$1"; }
ap_backend_none() { printf '\n[snapshot]\nbackend = "none"\n'; }

phase_auto_config() {
    CFG_PHASE=after_auto_config
    w=$(mktemp -d /var/tmp/pezate-ap-cfg.XXXXXX)
    orig=$w/pezate.toml
    cp -p /etc/pezate/pezate.toml "$orig" || infra "cannot keep pezate.toml"
    if grep -q -E '^[[:space:]]*\[(rollback|snapshot)\]' "$orig" ||
        ! grep -q '^mode = "auto-low-risk"$' "$orig"; then
        rm -rf "$w"
        infra "the case's pezate.toml must set auto-low-risk and have no [rollback] or [snapshot]"
    fi
    sed 's/^mode = "auto-low-risk"$/mode = "manual"/' "$orig" > "$w/manual.toml"
    sed 's/^mode = "auto-low-risk"$/mode = "auto-kev"/' "$orig" > "$w/kev.toml"
    cp "$orig" "$w/as-is.toml"
    { cat "$orig"; ap_rollback manual; } > "$w/rollback-manual.toml"
    { cat "$orig"; ap_rollback auto; } > "$w/rollback-auto.toml"
    { cat "$orig"; ap_backend_none; } > "$w/backend-none.toml"
    { cat "$orig"; ap_rollback manual; ap_backend_none; } > "$w/both.toml"
    { cat "$w/manual.toml"; ap_rollback manual; } > "$w/manual-rollback-manual.toml"
    for t in as-is rollback-auto rollback-manual backend-none both manual-rollback-manual kev; do
        ap_cfg "$t" "$w/$t.toml"
    done
    install -m 0644 -o root -g root "$orig" /etc/pezate/pezate.toml || infra "cannot put pezate.toml back"
    rm -rf "$w"
    /usr/sbin/pezate-config-apply > "$OUT/ap-cfg-restored.txt" 2>&1 ||
        infra "pezate-config-apply failed on the case's own configuration again"
    ap_mark "$CFG_PHASE" "cfg:restored"
    ap_status "$CFG_PHASE" after-config
    record_phase "$CFG_PHASE" "$(plan_state)"
    ap_audit "$CFG_PHASE"
    rm -rf "$AP_WORK"
}

phase_auto_level() {
    p=after_auto_level
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    w=$AP_WORK/cfg
    install -d -m 0700 "$w"
    cp /etc/pezate/pezate.toml "$w/pl0.toml"
    sed 's/^protection_level = "PL0"$/protection_level = "PL1"/' "$w/pl0.toml" > "$w/pl1.toml"
    ! cmp -s "$w/pl0.toml" "$w/pl1.toml" || infra "the case's pezate.toml does not declare PL0"
    ap_config "$w/pl1.toml"
    ap_restart "$p" pl1
    ap_config "$w/pl0.toml"
    ap_restart "$p" pl0-again
    # A new policy, issued after the start at PL1.
    sleep 2
    ap_make renewed; ap_sign renewed "$AP_WORK/signer"; ap_install renewed; ap_wait "$p" renewed
    ap_audit "$p"
}

phase_auto_forge() {
    p=after_auto_forge
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    sha="sha256:$(tail -n 1 "$AP_WORK/shas")"
    # A start that claims to have made the chain long ago, appended while
    # stopped. The trusted start that made the chain is known (the state
    # file is there), so it is not moved: the policy in force, issued
    # before this line was appended and before both starts, stays in force.
    ap_stop_exec
    ap_forge "[[\"daemon_start\",{\"op\":\"start\",\"new_chain\":true,\"protection_level\":\"PL0\"},\"2026-01-01T00:00:00Z\"]]"
    ap_restart "$p" forged-chain
    ap_restart "$p" forged-chain-2
    # A stop and three automatic applies, appended while stopped: they may
    # only tighten, so they count.
    ap_stop_exec
    ap_forge "[[\"auto_stopped\",{\"op\":\"run\",\"code\":\"auto_post_check_failed\",\"policy_sha256\":\"$sha\"},null],
[\"auto_apply_started\",{\"op\":\"run\",\"policy_sha256\":\"$sha\"},null],
[\"auto_apply_started\",{\"op\":\"run\",\"policy_sha256\":\"$sha\"},null],
[\"auto_apply_started\",{\"op\":\"run\",\"policy_sha256\":\"$sha\"},null]]"
    ap_restart "$p" forged-stop
    # A lift of the stop and another start that claims to have made the
    # chain long ago, appended while stopped: they must not loosen
    # anything, at this start or the next (the stop stays, the count
    # does not go down).
    ap_stop_exec
    pid=$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')
    ap_forge "[[\"auto_resumed\",{\"op\":\"start\",\"policy_sha256\":\"$sha\",\"policy_id\":\"$pid\",\"stop_code\":\"auto_post_check_failed\"},null],
[\"daemon_start\",{\"op\":\"start\",\"new_chain\":true,\"protection_level\":\"PL0\"},\"2026-01-01T00:00:00Z\"]]"
    ap_restart "$p" forged-resume
    ap_restart "$p" forged-resume-2
    ap_audit "$p"
}

# ap_log_sum: the executor's audit log files, names and hashes.
ap_log_sum() {
    (cd /var/log/pezate-exec && find . -maxdepth 1 -type f -name 'audit*' | LC_ALL=C sort | xargs -r sha256sum)
}

phase_auto_forge_plan() {
    p=after_auto_forge_plan
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    ap_wait_decision "$p"
    # A new policy (another id, issued after the stop) lifts it.
    sleep 2
    ap_make lift; ap_sign lift "$AP_WORK/signer"; ap_install lift; ap_wait "$p" lift
    # The forged starts do not move the chain's start to the time of each
    # rebuild: the policy, issued before both restarts, stays in force,
    # and the forged applies still count.
    ap_restart "$p" lift-restart
    ap_restart "$p" lift-restart-2
    # The state file gone (moved aside as root while the executor is
    # stopped): the executor does not start a new record over the log
    # left behind (state_missing, exit 7), so nothing is rebuilt and
    # nothing in the log changes. Put back, it starts as before.
    st=/var/lib/pezate-exec/state.json
    [ -f "$st" ] || infra "the executor has no state"
    ap_stop_exec
    ap_log_sum > "$AP_WORK/log-before" || infra "cannot hash the audit log"
    stat -c '%U:%G %a' "$st" > "$AP_WORK/state-stat"
    mv "$st" "$AP_WORK/state.json" || infra "cannot move the state file aside"
    since=$(date +%s)
    sleep 1
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    systemctl start pezated-exec.service > "$OUT/ap-restart-state-gone.txt" 2>&1 || true
    w=0
    a=$(systemctl show -p ActiveState --value pezated-exec.service)
    while [ "$a" = active ] || [ "$a" = activating ] || [ "$a" = deactivating ]; do
        [ "$w" -lt 60 ] || break
        sleep 1
        w=$((w + 1))
        a=$(systemctl show -p ActiveState --value pezated-exec.service)
    done
    ap_mark "$p" "state-gone:active=$a"
    ap_mark "$p" "state-gone:exit=$(systemctl show -p ExecMainStatus --value pezated-exec.service)"
    journalctl -u pezated-exec.service --since "@$since" --no-pager -o cat > "$OUT/ap-state-gone-journal.txt" 2>&1 || true
    if grep -q 'pezated-exec: state_missing' "$OUT/ap-state-gone-journal.txt"; then
        ap_mark "$p" "state-gone:journal=state_missing"
    fi
    # Stopped for good before the file goes back.
    systemctl stop pezated-exec.service > /dev/null 2>&1 || true
    ap_log_sum > "$AP_WORK/log-after" || infra "cannot hash the audit log"
    if cmp -s "$AP_WORK/log-before" "$AP_WORK/log-after"; then
        ap_mark "$p" "state-gone:log=unchanged"
    else
        ap_mark "$p" "state-gone:log=changed"
    fi
    [ ! -e "$st" ] || infra "a state file appeared while the executor could not start"
    mv "$AP_WORK/state.json" "$st" || infra "cannot put the state file back"
    [ "$(stat -c '%U:%G %a' "$st")" = "$(cat "$AP_WORK/state-stat")" ] ||
        infra "the state file did not come back with its owner and mode"
    ap_restart "$p" state-back
    record_phase "$p" "$(plan_state)"
    ap_audit "$p"
    rm -rf "$AP_WORK"
}
