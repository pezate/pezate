# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, copy_logs, $OUT, $BASE and $LIB, and gp_os of
# lib/install_pezate_guest.sh). Inside a disposable test VM only.
#
# k58: the executor's apt-lists signature gate (the security-update gate
# of automatic approval, pezate-apt-index autogate.rs and lists.rs,
# pezated-exec auto_gate.rs) on Debian 12, Debian 13 and Ubuntu 26.04,
# after install_pezate.sh as k25 runs it.
#
# What pezate lets a test see of that gate on these images:
#   - pezate status --json, auto_approval.gate_ready (pezate-cli
#     status.rs): present only while pezate.toml sets
#     [approval] mode = "auto-low-risk"; true when the trusted roots of
#     the release's row are in place (Gate::ready in pezated-exec
#     auto_gate.rs: the row's keyring and /usr/bin/gpgv, root's regular
#     files reached with no link). The row's keyring is
#     debian-archive-keyring.gpg on Debian 12, debian-archive-keyring.pgp
#     on Debian 13 (its .gpg name is a link there, which the gate
#     refuses: auto_keyring_unsafe) and ubuntu-archive-keyring.gpg on
#     Ubuntu. gate_ready does not read the lists.
#   - The signatures of the InRelease files themselves are checked only
#     when an automatic decision runs (AutoGate::check: a signed policy
#     in force, a host declared PL0, snapper, a reviewed plan of a
#     package from the security suite) and in the diff backup helper's
#     scan. Neither runs in this flow on these ext4 images, so whether
#     the gate accepts the image's own InRelease files (several
#     signatures on Debian), refuses a changed one, or refuses an
#     expired security suite (auto_inrelease_expired, detail
#     valid_until or valid_until_missing) is not judged here. What the
#     gate would read is recorded instead (lib/apt_gate_facts.py).
#
# Phases:
#   apt-gate-keep (first, before install-pezate-setup, which moves the
#     image's apt sources aside and runs apt-get update, so apt drops
#     the image's lists): the image's *_InRelease files copied with
#     cp -p to $BASE/apt-gate/lists (root, 0700), the polkit directories
#     (agf_polkit_dirs) and the time of the
#     copy. Nothing is observed (install-pezate-setup starts the record);
#     a failure exits 2.
#   apt-gate (after install-pezate-os and rules-dir-pass): markers in after_apt_gate.
#
# Markers in after_apt_gate:
#   lists:kept=<n>, lists:kept-at=<epoch>   the copies of apt-gate-keep
#     (also in out/apt-gate-image-lists/)
#   gate:row-keyring=<file>   the keyring of the release's row (above)
#   keyring:<name>=regular|link|other|absent, keyring:<name>:target=<base
#     name of the link target>, keyring:<name>:owner-mode=<u>:<g>:<mode>
#     for debian-archive-keyring.gpg, debian-archive-keyring.pgp and
#     ubuntu-archive-keyring.gpg (ls -l /usr/share/keyrings/ in
#     apt-gate-keyrings-ls.txt)
#   facts:rc=<n>, apt-gate:facts-ran   lib/apt_gate_facts.py ran (rc 0
#     and its last line facts:done)
#   from lib/apt_gate_facts.py, recorded only (gpgv runs as nobody with
#   pezate's fixed arguments on each copy piped to stdin; the commands
#   and stderr verbatim in apt-gate-gpgv.txt):
#     image:now=<epoch>, image:now-date=<YYYY-MM-DD>
#     gpgv:version=<v> (gpgv --version | head -1), gpgv:keyring=<file>,
#     gpgv:keyring-format=binary|armored|unreadable
#     inrelease:count=<n>
#     inrelease:<suite>:codename=<c>, :security=yes|no (the release's
#       security suite as the gate names it), :mtime=, :date=<epoch>|
#       missing, :age-hours=<n>, :valid-until=<epoch>|missing,
#       :valid-until-state=future|past|missing, :hours-past-valid-until=,
#       :valid-until-rule=pass|refuse-valid-until|
#       refuse-valid-until-missing|pass-no-valid-until (security suite
#       only; the gate's documented rule applied by the script, not
#       observed), :gpgv-rc=<n>, and the count of each status keyword:
#       :newsig= (the signatures), :goodsig=, :validsig=, :expkeysig=,
#       :revkeysig=, :badsig=, :expsig=, :errsig=, :no-pubkey=,
#       :nodata=, :failure=, :error=
#     tamper:<suite>:changed=<field>-first-byte, then the same gpgv
#       markers for the copy with that byte changed (in memory only)
#     facts:done
#   gate:config=auto-low-risk     pezate.toml rewritten (atomically) with
#     [approval] mode = "auto-low-risk", nothing else changed
#   gate:config-apply-rc=<n>, gate:restart-rc=<n>
#   gate:status-wait=seen|timed-out, gate:status-wait-seconds=<n>
#     pezate status --json polled every 2 s (at most 90 s) until its
#     auto_approval object has a read_at
#   gate:auto-approval=present|absent
#   gate:ready=true|false|other   auto_approval.gate_ready
#   gate:in-force=, gate:policy-in-force=, gate:code=<c>|null|other
#   gate:text=<word>              the "Approval:" line of pezate status
#     (manual-not-in-force:<code>, manual-gate-not-ready, automatic,
#     not-read, other, none)
#   (apt-gate-status.json, apt-gate-status.txt)
#   gate:config-restored, gate:restored-config-apply-rc=<n>,
#   gate:restored-restart-rc=<n>, gate:restored-answers=yes|no
#     (pezate status answers within 90 s of the restart)
#   unit-active pezated-exec.service   after the restore
#   apt-gate:done

AGF_KEEP=$BASE/apt-gate
AGF_W=/var/tmp/pzt-agf
AGF_PHASE=after_apt_gate
AGF_CFG=/etc/pezate/pezate.toml

agf_mark() { observe phase "$AGF_PHASE" path-present "$1"; }

# agf_polkit_dirs: one line per polkit directory: path, uid, gid, mode,
# type ("absent" when missing). The keep phase writes it before pezate
# is installed; the gate phase compares it after (the package must not
# change the owner or mode of polkit's own directories).
AGF_POLKIT_DIRS="/etc/polkit-1 /etc/polkit-1/rules.d /usr/share/polkit-1 /usr/share/polkit-1/rules.d"
agf_polkit_dirs() {
    for d in $AGF_POLKIT_DIRS; do
        if [ -e "$d" ] || [ -L "$d" ]; then
            stat -c '%n %u %g %a %F' -- "$d" 2> /dev/null || echo "$d unreadable"
        else
            echo "$d absent"
        fi
    done
}

phase_apt_gate_keep() {
    rm -rf "$AGF_KEEP"
    install -d -m 0700 "$AGF_KEEP" "$AGF_KEEP/lists" || {
        echo "infra: cannot make $AGF_KEEP" >&2
        exit 2
    }
    date -u +%s > "$AGF_KEEP/kept-at"
    agf_polkit_dirs > "$AGF_KEEP/polkit-dirs-before"
    for f in /var/lib/apt/lists/*_InRelease; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        cp -p "$f" "$AGF_KEEP/lists/" || {
            echo "infra: cannot copy $f" >&2
            exit 2
        }
    done
    return 0
}

# agf_keyrings: what /usr/share/keyrings holds of the archive keyrings.
agf_keyrings() {
    ls -l /usr/share/keyrings/ > "$OUT/apt-gate-keyrings-ls.txt" 2>&1 || true
    for k in debian-archive-keyring.gpg debian-archive-keyring.pgp ubuntu-archive-keyring.gpg; do
        p=/usr/share/keyrings/$k
        if [ -L "$p" ]; then
            agf_mark "keyring:$k=link"
            t=$(readlink "$p" 2> /dev/null || true)
            t=$(basename "${t:-none}" | tr -cd 'A-Za-z0-9._-')
            agf_mark "keyring:$k:target=${t:-none}"
        elif [ -f "$p" ]; then
            agf_mark "keyring:$k=regular"
            agf_mark "keyring:$k:owner-mode=$(stat -c '%U:%G:%a' "$p")"
        elif [ -e "$p" ]; then
            agf_mark "keyring:$k=other"
        else
            agf_mark "keyring:$k=absent"
        fi
    done
}

# agf_config <from-file>: put <from-file> in place as pezate.toml
# (a temporary file in /etc/pezate, then mv), apply it and restart the
# executor. Sets AGF_APPLY_RC and AGF_RESTART_RC.
agf_config() {
    install -m 0644 -o root -g root "$1" "$AGF_CFG.agf-tmp" || infra "cannot write $AGF_CFG.agf-tmp"
    mv -f "$AGF_CFG.agf-tmp" "$AGF_CFG" || infra "cannot put $AGF_CFG in place"
    AGF_APPLY_RC=0
    /usr/sbin/pezate-config-apply > "$OUT/apt-gate-config-apply-$2.txt" 2>&1 || AGF_APPLY_RC=$?
    AGF_RESTART_RC=0
    systemctl restart pezated-exec.service > "$OUT/apt-gate-restart-$2.txt" 2>&1 || AGF_RESTART_RC=$?
}

# agf_status_wait: pezate status --json every 2 s, at most 90 s, until
# auto_approval has a read_at (the executor read the policy once).
agf_status_wait() {
    n=0
    seen=timed-out
    while [ "$n" -lt 90 ]; do
        pezate status --json > "$OUT/apt-gate-status.json" 2> "$OUT/apt-gate-status.err" || true
        if python3 -I -c '
import json, sys
try:
    with open(sys.argv[1]) as f:
        s = json.load(f)
except (OSError, ValueError):
    sys.exit(1)
a = s.get("auto_approval") if isinstance(s, dict) else None
sys.exit(0 if isinstance(a, dict) and a.get("read_at") else 1)' "$OUT/apt-gate-status.json"; then
            seen=seen
            break
        fi
        sleep 2
        n=$((n + 2))
    done
    agf_mark "gate:status-wait=$seen"
    agf_mark "gate:status-wait-seconds=$n"
}

# agf_status_marks: the auto_approval object and the Approval line.
agf_status_marks() {
    LANG=C.UTF-8 pezate status > "$OUT/apt-gate-status.txt" 2>&1 || true
    python3 -I - "$OUT/apt-gate-status.json" "$OUT/apt-gate-status.txt" \
        <<'PY' > "$AGF_W/status-marks.txt" || infra "cannot read the status"
import json, re, sys
code = re.compile(r"^[a-z0-9_]{1,64}$")
def word(v):
    return v if isinstance(v, str) and code.match(v) else "other"
def read(p):
    try:
        with open(p, errors="replace") as f:
            return f.read(1024 * 1024)
    except OSError:
        return ""
try:
    s = json.loads(read(sys.argv[1]))
except ValueError:
    s = {}
a = s.get("auto_approval") if isinstance(s, dict) else None
tf = {True: "true", False: "false"}
if not isinstance(a, dict):
    print("gate:auto-approval=absent")
else:
    print("gate:auto-approval=present")
    print("gate:ready=" + tf.get(a.get("gate_ready"), "other"))
    print("gate:in-force=" + tf.get(a.get("in_force"), "other"))
    print("gate:policy-in-force=" + tf.get(a.get("policy_in_force"), "other"))
    c = a.get("code")
    print("gate:code=" + ("null" if c is None else word(c)))
text = "none"
for l in read(sys.argv[2]).splitlines():
    if not l.startswith("Approval: "):
        continue
    r = re.fullmatch(r"Approval: manual \(automatic approval not in force: ([a-z0-9_]+)\)", l)
    if r:
        text = "manual-not-in-force:" + r.group(1)
    elif l.startswith("Approval: manual (auto_gate_not_ready)"):
        text = "manual-gate-not-ready"
    elif l.startswith("Approval: automatic for low-risk security updates"):
        text = "automatic"
    elif l == "Approval: manual (automatic approval not read yet)":
        text = "not-read"
    else:
        continue
    break
print("gate:text=" + text)
PY
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        agf_mark "$m"
    done < "$AGF_W/status-marks.txt"
}

phase_apt_gate() {
    observe phase "$AGF_PHASE" state checked
    gp_os
    [ -f "$AGF_KEEP/kept-at" ] || infra "the apt-gate-keep phase did not run"
    case "$GP_OS_ID $GP_OS_VERSION" in
        "debian 12") kr=/usr/share/keyrings/debian-archive-keyring.gpg ;;
        "debian 13") kr=/usr/share/keyrings/debian-archive-keyring.pgp ;;
        "ubuntu 24.04" | "ubuntu 26.04") kr=/usr/share/keyrings/ubuntu-archive-keyring.gpg ;;
        *) blocked "the gate has no row for ID=$GP_OS_ID VERSION_ID=$GP_OS_VERSION" ;;
    esac
    agf_mark "gate:row-keyring=$(basename "$kr")"
    agf_keyrings
    agf_polkit_dirs > "$OUT/apt-gate-polkit-dirs-after.txt"
    cp "$AGF_KEEP/polkit-dirs-before" "$OUT/apt-gate-polkit-dirs-before.txt" 2> /dev/null || true
    if [ -s "$AGF_KEEP/polkit-dirs-before" ] &&
        cmp -s "$AGF_KEEP/polkit-dirs-before" "$OUT/apt-gate-polkit-dirs-after.txt"; then
        agf_mark "polkit:dirs-same"
    else
        agf_mark "polkit:dirs-changed"
    fi
    for d in $AGF_POLKIT_DIRS; do
        [ -d "$d" ] && ls -lna -- "$d" >> "$OUT/apt-gate-polkit-ls.txt" 2>&1
    done
    # The paths pezate-config-apply checks (owner must be uid 0, no group
    # or other write): recorded only, to find which one it refuses.
    for d in /etc/polkit-1 /etc/polkit-1/rules.d /etc/pezate /etc/pezate/pezate.toml \
        /etc/pezate/polkit-applied /usr/share/pezate/polkit \
        /usr/share/pezate/polkit/pezate-config.rules.in; do
        if [ -e "$d" ] || [ -L "$d" ]; then
            stat -c '%n %u:%g %U:%G %a %F' -- "$d" 2> /dev/null || echo "$d unreadable"
        else
            echo "$d absent"
        fi
    done > "$OUT/apt-gate-config-apply-paths.txt"
    dpkg-statoverride --list > "$OUT/apt-gate-statoverride.txt" 2>&1 || true
    grep -q polkit "$OUT/apt-gate-statoverride.txt" && agf_mark "polkit:statoverride=present"
    dpkg-query -W -f '${Package} ${Version}\n' polkitd > "$OUT/apt-gate-polkitd-version.txt" 2>&1 || true
    dpkg -S /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d > "$OUT/apt-gate-polkit-owners.txt" 2>&1 || true

    install -d -m 0755 "$OUT/apt-gate-image-lists"
    cp -p "$AGF_KEEP"/lists/*_InRelease "$OUT/apt-gate-image-lists/" 2> /dev/null || true
    agf_mark "lists:kept=$(find "$AGF_KEEP/lists" -maxdepth 1 -name '*_InRelease' | wc -l)"
    agf_mark "lists:kept-at=$(tr -cd '0-9' < "$AGF_KEEP/kept-at")"

    # Outside $BASE and 0755, so nobody can reach its home directories.
    rm -rf "$AGF_W"
    mkdir -m 0755 "$AGF_W"
    rc=0
    python3 -I "$LIB/apt_gate_facts.py" "$OUT" "$AGF_W" "$AGF_KEEP/lists" "$kr" \
        "$GP_OS_ID" "$GP_SUITE" > "$AGF_W/marks.txt" 2>> "$OUT/apt-gate-facts.err" || rc=$?
    agf_mark "facts:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        agf_mark "$m"
    done < "$AGF_W/marks.txt"
    [ "$rc" = 0 ] && [ "$(tail -n 1 "$AGF_W/marks.txt")" = facts:done ] && agf_mark apt-gate:facts-ran

    # The gate's readiness, with automatic approval asked for: the
    # [approval] table gets mode = "auto-low-risk" right below its
    # header and loses any mode line in use; nothing else changes.
    [ -f "$AGF_CFG" ] && [ ! -L "$AGF_CFG" ] || infra "no regular $AGF_CFG"
    cp -p "$AGF_CFG" "$AGF_W/pezate.toml.orig" || infra "cannot keep $AGF_CFG"
    awk '
        /^\[/ { inapp = ($0 == "[approval]") }
        inapp && /^[ \t]*mode[ \t]*=/ { next }
        { print }
        $0 == "[approval]" { print "mode = \"auto-low-risk\""; done = 1 }
        END { if (!done) { print ""; print "[approval]"; print "mode = \"auto-low-risk\"" } }
    ' "$AGF_W/pezate.toml.orig" > "$AGF_W/pezate.toml.auto" || infra "cannot write the auto-low-risk configuration"
    diff "$AGF_W/pezate.toml.orig" "$AGF_W/pezate.toml.auto" > "$OUT/apt-gate-config.diff" || true
    agf_config "$AGF_W/pezate.toml.auto" auto
    agf_mark gate:config=auto-low-risk
    agf_mark "gate:config-apply-rc=$AGF_APPLY_RC"
    agf_mark "gate:restart-rc=$AGF_RESTART_RC"
    agf_status_wait
    agf_status_marks

    # Back as it was.
    agf_config "$AGF_W/pezate.toml.orig" restored
    cmp -s "$AGF_W/pezate.toml.orig" "$AGF_CFG" && agf_mark gate:config-restored
    agf_mark "gate:restored-config-apply-rc=$AGF_APPLY_RC"
    agf_mark "gate:restored-restart-rc=$AGF_RESTART_RC"
    n=0
    ans=no
    while [ "$n" -lt 90 ]; do
        if pezate status > /dev/null 2>&1; then
            ans=yes
            break
        fi
        sleep 2
        n=$((n + 2))
    done
    agf_mark "gate:restored-answers=$ans"
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase "$AGF_PHASE" unit-active pezated-exec.service
    fi
    rm -rf "$AGF_W"
    agf_mark apt-gate:done
    copy_logs
}
