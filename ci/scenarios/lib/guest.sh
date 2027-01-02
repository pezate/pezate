#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Runs one phase of a scenario inside a disposable test VM, as root.
# It only observes (lib/observe.py); lib/verdict.py on the host judges.
#
# Usage: sh guest.sh <phase> <scenario-id>
#   phases, in order: prepare plan approve run [after-reboot]
#   (again starts a second round: plan approve run [after-reboot])
#   probes: mountinfo (h06), netprobe (h07), pin:pin-rollback (h09),
#   grub-rollback:grub-regen:grub-rollback-again (h10), bootprobe (h11)
#   forma-rollback:forma-kernel:forma-rollback-again (h13)
#   esp-probe (h15), ip-probe (h17)
#   plan-ip-probe (h18) comes after prepare
#   mount-break:mount-restore (s95) come after run
#   tlsprobe (h07 https), loadunit (h08); unwritable (d67) comes
#   between approve and run
#   reexec (d65) comes between approve and run
#   polkit-stop-probe (k17) comes after prepare
#   rollback-unit-facts and rollback-polkit-probe (h21) come after
#   prepare; rollback-caps-check (h22 to h24) comes after run
#   snapper-support-probe (u17) is the only phase of its case
#   kernelfacts and kernel-reboot (s96) come after plan
#   lbx-arm (s97, s98) between plan and approve, lbx-after after run
#   feed-too-large (c20) comes after prepare
#   first-fill (f81) comes after prepare; first-fill-plan after it,
#   first-fill-check after plan or first-fill-plan, first-fill-complete
#   after first-fill-check, first-fill-recheck after first-fill-complete,
#   fetch-lock after first-fill
#   fetch-nothing-due (f83) comes after prepare
#   prepare with INSTALL_FROM=install-sh (k15) builds pezate with
#   install.sh from $BASE/build-src instead of installing dist/
#   conffile-canary (p05) comes after run
#   ai-text-pending (p04) comes after plan; ai-text (p04) after run,
#   or after plan when the plan is stored as a hand-off
#   pause, signers and resume (d73) come between plan and run;
#   signers-restore (d73) comes after run
#   show-text (m08) comes after plan; snap-extra (m09) between approve
#   and resume; rollback-tamper (m09) after run
#   config-tamper (m10) between approve and resume, or after prepare;
#   config-restart (m10) after run
#   config-edit (d69) anywhere after prepare, once a round;
#   checkpoint (d69) anywhere after prepare
#   a packaging scenario runs prepare, then remove
#   install-pezate-setup (k25) runs first instead of prepare, then
#   install-pezate-install:install-pezate-rerun or install-pezate-refused;
#   install-pezate-unpublished (k25 on a release the release does not
#   publish) right after install-pezate-setup;
#   install-pezate-os (k25 on the other releases) after install-pezate-install;
#   install-pezate-unsigned (k25 unsigned) after install-pezate-install;
#   install-pezate-remove (k25, recorded only) last
#   install-pezate-lifecycle (k56) after install-pezate-install;
#   install-pezate-accounts (k56) right after install-pezate-setup
#   collect-lock (k26) comes after prepare with PLAN_ON_COLLECT=yes
#   crates-osv-fetch (f82) comes after prepare, crates-osv-refuse after
#   it; crates-osv-real (r02) comes after prepare
#   plan-oom (k27) comes after prepare, instead of plan
#   plan-big-feed (k28) comes after prepare, instead of plan
#   setup-root (k29) comes after prepare with CONFIG_APPLY=skip
#   cron-deny (k30) comes after prepare with CONFIG_APPLY=skip
#   from-setup (k34) comes after prepare with CONFIG_APPLY=skip;
#   ai-endpoint-query (k35) after prepare
#   setup-offer (k42) comes after prepare with CONFIG_APPLY=skip
#   setup-inspect (k44) comes after prepare with CONFIG_APPLY=skip
#   setup-entry (k45) comes after prepare with CONFIG_APPLY=skip
#   setup-through (k46) comes after prepare with CONFIG_APPLY=skip
#   setup-ja (k65) comes after prepare with CONFIG_APPLY=skip
#   setup-full (k73) comes after prepare with CONFIG_APPLY=skip
#   setup-lang (k72) comes after prepare with CONFIG_APPLY=skip
#   setup-ascii-menu (k74) comes after prepare with CONFIG_APPLY=skip
#   setup-key (k47) comes after prepare with CONFIG_APPLY=skip
#   setup-key-pass (k60) comes after prepare with CONFIG_APPLY=skip
#   setup-pass (k61) comes after prepare with CONFIG_APPLY=skip, then
#   plan and pause; setup-pass-approve after pause
#   pz-pause-verifying (p20, p23) after approve, pz-held after run,
#   pz-resume-twice after pz-held's reboot or before run (p21),
#   pz-pause-twice and pz-hold (p21) around approve, pz-reject (p22)
#   after approve or plan (lib/pause_guest.sh)
#   dfb-step before the first round and after each one, dfb-pre between
#   plan and approve, dfb-mid between approve and run (w01, w02, w03,
#   w04; lib/diffbackup_guest.sh), dfb-arm between dfb-pre and approve
#   (w04)
#   dfb-userroot after approve (u15, a record; lib/dfb_userroot_probe_guest.sh)
#   auto-setup (x01, x02) after prepare; auto-rules (x01) after
#   auto-setup; auto-sig and auto-config (x01) after plan; auto-level and auto-forge (x02) after auto-setup,
#   auto-forge-plan after plan (lib/auto_policy_guest.sh)
#   upgrade-interrupt (r03) after approve; reupgrade after its
#   after-reboot (lib/upgrade_interrupt_guest.sh)
#   secrepo-smoke (k48) after prepare with TEST_REPO=none
#   (lib/secrepo_smoke_guest.sh on lib/secrepo_guest.sh)
#   ap-cli (k49) after prepare (lib/auto_policy_cli_guest.sh)
#   ag-gate (k50) after auto-setup, ag-swap after ag-gate; ag-swap may
#   reboot (lib/auto_gate_guest.sh)
#   as-unfinished (x03) and as-chain (x04) after auto-setup: two ways
#   automatic approval stops (lib/auto_stop_guest.sh)
#   auto-order (x05) after auto-setup: an automatic-approval policy
#   issued before the newest accepted one is refused (lib/auto_order_guest.sh)
#   aud-limit (k51) after prepare: the auditor keeps up with a burst of
#   plans up to the pending limit (lib/auditor_limit_guest.sh)
#   aud-limit-burst (k52) after prepare: the units and the status warning
#   of 0.5.1 at the start limit, reached by simulated executor notices,
#   then 2 plans (lib/auditor_limit_guest.sh)
#   of-setup (k53) after prepare, of-verify after approve: pezate's own
#   fetcher fails while the plan is verifying (lib/own_fetch_guest.sh)
#   fn-setup (u80, u81, u82, k80, u87) after prepare, fn-verify after approve,
#   fn-marks last: failed units compared by name as well as by count
#   (lib/failed_names_guest.sh)
#   rw-verify (u83 to u86) after approve, rw-marks last: a unit
#   the plan touched restarts by itself during the watch after applying
#   (lib/restart_watch_guest.sh)
#   tdir-remove (s91) after approve, tdir-after after run, with
#   BEFORE_REBOOT=tombstone-check (lib/tombstone_dir_guest.sh)
#   ls-setup (s96) after prepare, ls-low after it, ls-refused after plan,
#   ls-free after ls-refused, ls-end after run: the audit log's file
#   system low on free space (lib/log_space_guest.sh)
#   nr-start (n11) after prepare, nr-watch-a after it, nr-watch-b after
#   plan: the notifier units keep running for about 70 minutes
#   (lib/notify_run_guest.sh)
#   pkx-arm after approve (while paused), pkx-facts after run: the
#   PackageKit apply with an unsigned repository, unit links made by a
#   postinst, an edited conffile, a held package or dpkg's locks held;
#   with PKX_SETTLE_WAIT pkx-facts comes before run (a long apply),
#   pkx-boot after run's reboot and pkx-mirror after prepare:
#   packagekitd killed, a slow mirror, the deadline while dpkg runs,
#   PackageKit gone idle before the apply
#   (lib/pk_apply_guest.sh)
#
# Exit status:
#   0   the phase finished
#   10  reboot the VM, then call the after-reboot phase
#   2   infrastructure error (not a product result)
#   3   blocked: a prerequisite is missing, or this is not a test VM
#
# The VM runner copies ci/scenarios/ to $BASE and the pezate packages to
# $BASE/dist before the first phase (for INSTALL_FROM=install-sh, the
# build source to $BASE/build-src instead), and copies $BASE/out back at
# the end.
#
# Safety: refuses to do anything unless /etc/pezate-testvm exists (placed
# only when a test image is built) and systemd-detect-virt reports a VM.
# Never run this on a real server or a workstation.

set -eu

BASE=/var/tmp/pezate-scenario
OUT=$BASE/out
LIB=$BASE/lib
KEY=$BASE/key
# The passphrase of the scenario's approval keys: pezate refuses an
# approval key without one (approval_key_no_passphrase). Made up for the
# test, like the keys made in this VM; kept in KEY_PASS_FILE, from which
# lib/sign_tty.py types it when ssh-keygen asks (sign_tty below).
KEY_PASSPHRASE=scenario-passphrase
KEY_PASS_FILE=$BASE/key.pass
PLAN_ID=pp-20261122-0001
STATE_TIMEOUT=600

phase=${1:-}
id=${2:-}
CASE=$BASE/cases/$id

observe() { python3 -I "$LIB/observe.py" "$OUT" "$@"; }
# The three audit logs, copied after each phase and when a phase stops
# early, so a stopped run still shows what pezate recorded.
copy_logs() {
    [ -d "${OUT:-}" ] || return 0
    # The executor's lives under /var/log (tmpfiles: pezate-exec:pezate-admin 2750).
    # AUDIT_LOG_SETUP=large: the preparation step builds a large audit
    # log, more than verdict.py reads: copy it without the lines it added
    # (lib/large_log_guest.sh; the guest checks the full chain itself,
    # log-chain:ok in record_landing_marks).
    if [ "$(conf_opt AUDIT_LOG_SETUP 2>/dev/null)" = large ]; then
        python3 -I -c '
import sys
with open(sys.argv[1], "rb") as src, open(sys.argv[2], "wb") as dst:
    for line in src:
        if b"\"event\":\"resumed\"" in line and b"\"pad\":\"scenario-filler-" in line:
            continue
        dst.write(line)' /var/log/pezate-exec/audit.jsonl "$OUT/audit.jsonl" 2>/dev/null || true
    else
        cp /var/log/pezate-exec/audit.jsonl "$OUT/audit.jsonl" 2>/dev/null || true
    fi
    cp /var/lib/pezate-collect/audit.jsonl "$OUT/collect-audit.jsonl" 2>/dev/null || true
    cp /var/lib/pezate/audit.jsonl "$OUT/plan-audit.jsonl" 2>/dev/null || true
    cp /var/lib/pezate-audit/audit.jsonl "$OUT/auditor-audit.jsonl" 2>/dev/null || true
}
blocked() { observe blocked "$1"; echo "blocked: $1" >&2; exit 3; }
infra() { observe infra "$1"; copy_logs; echo "infra: $1" >&2; exit 2; }
# pezate itself did something wrong before the scenario's own checks.
failed() { observe failed "$1"; copy_logs; echo "failed: $1" >&2; exit 1; }

guard() {
    if [ ! -f /etc/pezate-testvm ] || ! systemd-detect-virt --vm --quiet; then
        echo "not a pezate test VM; refusing to run" >&2
        exit 3
    fi
    [ "$(id -u)" = 0 ] || { echo "must run as root inside the test VM" >&2; exit 3; }
    case $id in
        '' | *[!a-z0-9-]*) echo "bad scenario id" >&2; exit 2 ;;
    esac
    [ -f "$CASE/scenario.env" ] || { echo "no such scenario: $id" >&2; exit 2; }
}

# Read one KEY from scenario.env without running it as shell code.
conf() {
    v=$(sed -n "s/^$1=\([A-Za-z0-9._/+:*-]*\)\$/\1/p" "$CASE/scenario.env" | tail -n 1)
    [ -n "$v" ] || infra "scenario.env: $1 missing or invalid"
    printf '%s\n' "$v"
}

# Like conf, but an absent KEY gives an empty string.
conf_opt() {
    sed -n "s/^$1=\([A-Za-z0-9._/+:*@-]*\)\$/\1/p" "$CASE/scenario.env" | tail -n 1
}

installed_version() {
    dpkg-query -W -f='${Version}' "$1" 2>/dev/null || true
}

# Fill @TOKEN@ placeholders in $1, writing $2. Values are versions and
# hashes, so they never contain the '|' used as the sed delimiter.
fill() {
    pkg=$(conf TARGET_PACKAGE)
    sed -e "s|@FROM:$pkg@|$(cat "$OUT/from")|g" \
        -e "s|@TO:$pkg@|$(cat "$OUT/to")|g" \
        -e "s|@NOW@|${NOW:-}|g" \
        -e "s|@EXPIRES@|${EXPIRES:-}|g" \
        -e "s|@HOST_ID@|${HOST_ID:-}|g" \
        -e "s|@PLAN_ID@|$PLAN_ID|g" \
        -e "s|@INVENTORY_HASH@|${INVENTORY_HASH:-}|g" \
        -e "s|@KERNEL_UPSTREAM@|$(cat "$OUT/kernel-upstream.txt" 2>/dev/null || true)|g" \
        -e "s|@KERNEL_FLAVOUR@|$(cat "$OUT/kernel-flavour.txt" 2>/dev/null || true)|g" \
        -e "s|@KERNEL_NEW_PACKAGE@|$(cat "$OUT/kernel-new-package.txt" 2>/dev/null || true)|g" \
        -e "s|@KERNEL_NEW_VERSION@|$(cat "$OUT/kernel-new-version.txt" 2>/dev/null || true)|g" \
        -e "s|@LONG_LINE@|$(long_line)|g" \
        -e "s|@AI_CANARY@|$(ai_canary)|g" \
        "$1" > "$2"
}

# LONG_LINE_LEN (m08): @LONG_LINE@ becomes that many "x" (at most
# 60000), so a case can carry a very long line without holding it in
# the repository. Nothing without the key.
long_line() {
    n=$(conf_opt LONG_LINE_LEN)
    case $n in '' | *[!0-9]*) return 0 ;; esac
    [ "$n" -le 60000 ] || n=60000
    [ "$n" -gt 0 ] || return 0
    head -c "$n" /dev/zero | tr '\000' x
}

# Hash every polkit rule and every pezate unit file after installing, so a
# rule or unit added by hand can be spotted later in the results.
record_installed_hashes() {
    for d in /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d \
        /usr/lib/systemd/system /etc/systemd/system; do
        [ -d "$d" ] || continue
        case $d in
            *polkit*) find "$d" -type f ;;
            *) find "$d" -maxdepth 2 -name 'pezate*' -type f ;;
        esac
    done | LC_ALL=C sort | xargs -r sha256sum > "$OUT/installed-hashes.txt"
}

# Install the pezate packages through apt from a small repository signed
# with a key made in this VM, never with dpkg -i or a local file path, so
# the install takes the same signature-checked path as a real one. The
# image must provide apt-ftparchive (apt-utils) and gpg.
install_from_signed_repo() {
    r=$BASE/distrepo
    g=$BASE/gnupg
    rm -rf "$r" "$g"
    install -d -m 0755 "$r"
    install -d -m 0700 "$g"
    cp "$@" "$r/"
    names=$(for f in "$@"; do dpkg-deb -f "$f" Package; done | LC_ALL=C sort -u)
    (
        cd "$r"
        apt-ftparchive packages . > Packages
        apt-ftparchive release . > Release
    ) || infra "cannot index dist/"
    GNUPGHOME=$g gpg --batch --quiet --passphrase '' \
        --quick-gen-key pezate-scenario-dist ed25519 sign never ||
        infra "cannot make the dist signing key"
    GNUPGHOME=$g gpg --batch --quiet --yes --clearsign \
        -o "$r/InRelease" "$r/Release" || infra "cannot sign dist/"
    install -d -m 0755 /etc/apt/keyrings
    GNUPGHOME=$g gpg --batch --quiet --yes --export \
        -o /etc/apt/keyrings/pezate-scenario-dist.gpg pezate-scenario-dist
    printf 'Types: deb\nURIs: file:%s\nSuites: ./\nSigned-By: %s\n' \
        "$r" /etc/apt/keyrings/pezate-scenario-dist.gpg \
        > /etc/apt/sources.list.d/pezate-scenario-dist.sources
    apt-get update > "$OUT/apt-update-dist.txt" 2>&1 ||
        infra "apt-get update for dist/ failed"
    # $names is a list of package names from our own .deb files.
    # The VM has no outside network, so every dependency must already be
    # in the image or in its test repository; say so plainly if not.
    # shellcheck disable=SC2086
    apt-get install -y --simulate $names > "$OUT/install-simulate.txt" 2>&1 ||
        infra "pezate's dependencies are not in the image or its test repository"
    # INSTALL_TIMEOUT=<seconds> (k22): the install may not hang (a FIFO
    # planted where the postinst looks). It runs under timeout(1), which
    # also signals the children of the command (no --foreground), and
    # records install:finished or install:timed-out in after_install. A
    # timeout is a failure of pezate. Without the key nothing changes.
    it=$(conf_opt INSTALL_TIMEOUT)
    case $it in *[!0-9]*) infra "INSTALL_TIMEOUT is not a number: $it" ;; esac
    if [ -n "$it" ]; then
        rc=0
        # shellcheck disable=SC2086
        timeout -k 10 "$it" apt-get install -y $names > "$OUT/install.txt" 2>&1 < /dev/null || rc=$?
        # 124: timed out; 137 (128+9): it had to be killed (timeout(1)).
        case $rc in
            124 | 137)
                observe phase after_install path-present install:timed-out
                failed "installing pezate did not finish in $it s"
                ;;
        esac
        observe phase after_install path-present install:finished
        [ "$rc" = 0 ] || infra "installing pezate failed"
        return 0
    fi
    # shellcheck disable=SC2086
    apt-get install -y $names > "$OUT/install.txt" 2>&1 ||
        infra "installing pezate failed"
}

# INSTALL_FROM=local-path (k14): the way install.sh installs a package it
# built: the .deb sits in a 0700 temporary folder of an ordinary user and
# root runs apt-get install with its absolute path, once. apt then cannot
# read the file as _apt and says so; the install must still work.
install_from_local_path() {
    u=pezate-scenario-builder
    id -u "$u" > /dev/null 2>&1 ||
        useradd --system --create-home --shell /usr/sbin/nologin "$u" ||
        infra "cannot add the build user"
    d=$(runuser -u "$u" -- mktemp -d) || infra "cannot make the user's temporary folder"
    chmod 0700 "$d"
    observe phase after_prepare path-present "local-path:dir-mode=$(stat -c %a "$d")"
    set -- "$1"
    install -o "$u" -g "$u" -m 0644 "$1" "$d/" || infra "cannot copy the .deb"
    deb=$d/$(basename "$1")
    apt-get install -y "$deb" > "$OUT/install.txt" 2>&1 ||
        infra "apt-get install <path> failed"
    if grep -q '_apt' "$OUT/install.txt"; then
        observe phase after_prepare path-present local-path:apt-notice-sandbox
    else
        observe phase after_prepare path-present local-path:apt-notice-none
    fi
    dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed' &&
        observe phase after_prepare path-present local-path:installed
}

# INSTALL_FROM=install-sh (k15): build and install pezate with the real
# install.sh of one commit, as an ordinary user, with no network. The
# runner copied $BASE/build-src/: pezate.bundle (a git bundle of the
# commit), vendor/ (the crates of its Cargo.lock, from cargo vendor
# --locked on the host) and commit (the full commit id). The user clones
# the bundle, points cargo at the vendored crates in ~/.cargo/config.toml
# (The Cargo Book, "Source Replacement"), outside the clone, and runs
# ./install.sh --yes. sudo lets this user run apt-get install only,
# without a password, and logs every call (sudoers(5): logfile,
# loglinelen); "y" lines on standard input answer apt-get if it asks.
# Markers in after_prepare (see "install.sh from source (k15)" in
# README.md): build-src:commit-matches, install-sh-exit=<n>,
# install-sh:preview-before-build, install-sh:preview-names-cargo-config,
# install-sh:toolchain=rust-1.85, sudo-calls=<n>, sudo-refused=<n>,
# sudo-command:apt-get-install-private-deb, apt-asked:yes|no,
# cargo-network:none|attempted, installed-version:local-of-commit,
# built-deb:files-match-installed, install-sh:private-dir-removed,
# install-sh:installed. Facts (not judged): install-sh-seconds.txt,
# installed-version.txt, sudo-log.txt, install-sh.txt.
install_from_install_sh() {
    s=$BASE/build-src
    [ -f "$s/pezate.bundle" ] && [ -d "$s/vendor" ] && [ -f "$s/commit" ] ||
        blocked "no build-src/ (make it on the host with devtools prepare-build-src <commit>)"
    want=$(cat "$s/commit")
    case $want in
        *[!0-9a-f]* | '') infra "build-src/commit is not a commit id" ;;
    esac
    [ ${#want} -eq 40 ] || infra "build-src/commit is not a full commit id"
    command -v git > /dev/null || blocked "git is not in the image"
    command -v sudo > /dev/null || blocked "sudo is not in the image"
    command -v visudo > /dev/null || blocked "visudo is not in the image"
    u=pezate-scenario-builder
    id -u "$u" > /dev/null 2>&1 ||
        useradd --create-home --shell /bin/sh "$u" || infra "cannot add the build user"
    h=$(getent passwd "$u" | cut -d: -f6)
    [ -d "$h" ] || infra "the build user has no home directory"
    df -k / "$h" /tmp > "$OUT/install-sh-df-before.txt" 2>&1 || true

    # The vendored crates, owned by the user, outside the clone.
    rm -rf "$h/pezate-vendor" "$h/pezate" "$h/kept" "$h/.cargo"
    cp -r "$s/vendor" "$h/pezate-vendor" || infra "cannot copy vendor/"
    chown -R "$u:$u" "$h/pezate-vendor"
    runuser -u "$u" -- git clone -q -n "$s/pezate.bundle" "$h/pezate" \
        > "$OUT/install-sh-clone.txt" 2>&1 || infra "cannot clone the bundle"
    runuser -u "$u" -- git -C "$h/pezate" checkout -q --detach "$want" \
        >> "$OUT/install-sh-clone.txt" 2>&1 || infra "the bundle has no commit $want"
    head=$(runuser -u "$u" -- git -C "$h/pezate" rev-parse HEAD)
    [ "$head" = "$want" ] && observe phase after_prepare path-present build-src:commit-matches
    [ -x "$h/pezate/install.sh" ] || blocked "commit $want has no install.sh"
    runuser -u "$u" -- mkdir -p "$h/.cargo" "$h/kept"
    printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "%s"\n' \
        "$h/pezate-vendor" > "$h/.cargo/config.toml"
    chown "$u:$u" "$h/.cargo/config.toml"

    # sudo: apt-get install only, no password, every call logged on one
    # line. Anything else install.sh asked for would be refused (there is
    # no terminal to type a password) and logged.
    sl=$BASE/sudo.log
    rm -f "$sl"
    sf=/etc/sudoers.d/pezate-scenario-builder
    printf 'Defaults:%s logfile=%s, loglinelen=0\n%s ALL=(root) NOPASSWD: /usr/bin/apt-get install *\n' \
        "$u" "$sl" "$u" > "$sf.tmp"
    chmod 0440 "$sf.tmp"
    visudo -c -q -f "$sf.tmp" > "$OUT/install-sh-visudo.txt" 2>&1 || infra "the sudoers rule for the build user is invalid"
    mv "$sf.tmp" "$sf"

    # The run, in a clean login-like environment of the user.
    t0=$(date +%s)
    rc=0
    runuser -u "$u" -- env -i HOME="$h" USER="$u" LOGNAME="$u" SHELL=/bin/sh LANG=C.UTF-8 \
        PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        sh -c 'cd "$HOME/pezate" && yes | ./install.sh --yes --keep-deb "$HOME/kept"' \
        > "$OUT/install-sh.txt" 2>&1 || rc=$?
    t1=$(date +%s)
    printf '%s\n' "$((t1 - t0))" > "$OUT/install-sh-seconds.txt"
    rm -f "$sf"
    [ -f "$sl" ] && cp "$sl" "$OUT/sudo-log.txt" || : > "$OUT/sudo-log.txt"
    df -k / "$h" /tmp > "$OUT/install-sh-df-after.txt" 2>&1 || true
    observe phase after_prepare path-present "install-sh-exit=$rc"

    # The preview comes before cargo starts, and names the user's cargo
    # configuration (by path) and the toolchain of the image.
    pv=$(grep -n -m1 '^install.sh will:$' "$OUT/install-sh.txt" | cut -d: -f1 || true)
    cb=$(grep -n -m1 -E '^ *(Compiling|Updating|Downloading|Locking) ' "$OUT/install-sh.txt" | cut -d: -f1 || true)
    if [ -n "$pv" ] && [ -n "$cb" ] && [ "$pv" -lt "$cb" ]; then
        observe phase after_prepare path-present install-sh:preview-before-build
    fi
    sed -n '/^install.sh will:$/,/^$/p' "$OUT/install-sh.txt" > "$OUT/install-sh-preview.txt"
    if grep -qxF "    cargo configuration: $h/.cargo/config.toml" "$OUT/install-sh-preview.txt"; then
        observe phase after_prepare path-present install-sh:preview-names-cargo-config
    fi
    if grep -qF '(/usr/lib/rust-1.85/bin/cargo)' "$OUT/install-sh-preview.txt"; then
        observe phase after_prepare path-present install-sh:toolchain=rust-1.85
    fi

    # sudo: how often, refused, and what. A call sudo ran has COMMAND=;
    # a refused one says so on the same line (sudoers(5), logfile).
    calls=$(grep -c 'COMMAND=' "$OUT/sudo-log.txt" || true)
    refused=$(grep -c -E 'command not allowed|password is required|incorrect password|a terminal is required' "$OUT/sudo-log.txt" || true)
    observe phase after_prepare path-present "sudo-calls=${calls:-0}"
    observe phase after_prepare path-present "sudo-refused=${refused:-0}"
    v=$(installed_version pezate)
    printf '%s\n' "$v" > "$OUT/installed-version.txt"
    sudo_deb=$(sed -n 's/.*COMMAND=\/usr\/bin\/apt-get install \(.*\)$/\1/p' "$OUT/sudo-log.txt" | head -n 1)
    if [ -n "$v" ] && printf '%s\n' "$sudo_deb" |
        grep -Eqx "/tmp/pezate-install\.[A-Za-z0-9]{10}/out/pezate_$(printf '%s' "$v" | sed 's/[.+]/\\&/g')_amd64\.deb"; then
        observe phase after_prepare path-present sudo-command:apt-get-install-private-deb
    fi
    if grep -q 'Do you want to continue' "$OUT/install-sh.txt"; then
        observe phase after_prepare path-present apt-asked:yes
    else
        observe phase after_prepare path-present apt-asked:no
    fi

    # Network: the build must take every crate from vendor/. These are
    # the lines cargo prints when it reaches for a registry.
    if grep -E -i -e '^ *Updating .*index' -e '^ *Download(ing|ed) ' \
        -e 'failed to (download|fetch|query|get)' -e 'spurious network error' \
        -e "could(n't| not) resolve" -e 'crates\.io' "$OUT/install-sh.txt" > "$OUT/install-sh-network.txt"; then
        observe phase after_prepare path-present cargo-network:attempted
    else
        observe phase after_prepare path-present cargo-network:none
    fi

    # The version: <x.y.z>~local<14 digits>.g<12 hex of the commit>, not dirty.
    w12=$(printf '%s' "$want" | cut -c1-12)
    if printf '%s\n' "$v" | grep -Eqx "[0-9]+\.[0-9]+\.[0-9]+~local[0-9]{14}\.g$w12"; then
        observe phase after_prepare path-present installed-version:local-of-commit
    fi

    # The installed package is the one built: the copy --keep-deb left has
    # the name sudo installed, and its programs and libraries are the
    # installed files, byte for byte.
    k=$h/kept/pezate_${v}_amd64.deb
    if [ -n "$v" ] && [ -f "$k" ] && [ "$(basename "$sudo_deb")" = "$(basename "$k")" ]; then
        x=$BASE/kept-x
        rm -rf "$x"
        mkdir -p "$x"
        dpkg-deb -x "$k" "$x" || infra "cannot unpack the kept .deb"
        n=0
        bad=0
        for f in $(cd "$x" && find usr -type f | LC_ALL=C sort); do
            n=$((n + 1))
            cmp -s "$x/$f" "/$f" || { bad=$((bad + 1)); echo "differs: /$f" >> "$OUT/built-deb-compare.txt"; }
        done
        echo "files=$n differ=$bad" >> "$OUT/built-deb-compare.txt"
        [ "$n" -gt 0 ] && [ "$bad" -eq 0 ] &&
            observe phase after_prepare path-present built-deb:files-match-installed
        rm -rf "$x"
    fi
    ls -d /tmp/pezate-install.* > "$OUT/install-sh-left.txt" 2>/dev/null ||
        observe phase after_prepare path-present install-sh:private-dir-removed
    dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed' &&
        observe phase after_prepare path-present install-sh:installed
    [ "$rc" -eq 0 ] || failed "install.sh exited with status $rc (out/install-sh.txt)"
}

# Synthetic packages made in this VM, for scenarios about how pezate and
# PackageKit handle a kind of update rather than a real package. Nothing
# from the distribution is changed or repackaged.
# synth_deb <name> <version> [<depends>]: build one in $BASE/synth/.
synth_deb() {
    d=$BASE/synth/build/$1-$2
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/$1"
    printf '%s\n' "$2" > "$d/usr/share/$1/version"
    {
        echo "Package: $1"
        echo "Version: $2"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        [ -n "${3:-}" ] && echo "Depends: $3"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/$1_$2_all.deb" \
        > /dev/null || infra "cannot build synthetic package $1 $2"
}

# synth_index <dir> [<origin>]: index and sign the repository at <dir>,
# which holds the .deb files to serve, with the key synth_publish made,
# and print the deb822 lines that name it in a sources file (all but
# Signed-By). The default is a flat repository (suite "./"), whose
# uncompressed Packages file apt lists under its own name.
# SYNTH_LAYOUT=dists: the dists layout instead (pool/, suite synthetic,
# component main, binary-amd64), with only Packages.gz served and the
# Release naming both the plain and the compressed file, as the
# distributions' archives do (sources.list(5), apt-ftparchive(1)): apt
# then keeps the plain list it unpacked in its lists directory, with a
# file name that names an architecture. The architecture-all packages
# are listed under binary-amd64, as a distribution lists them.
synth_index() {
    r=$1
    si_o=${2:-}
    g=$BASE/synth/gnupg
    set --
    [ -z "$si_o" ] || set -- -o "APT::FTPArchive::Release::Origin=$si_o"
    if [ "$(conf_opt SYNTH_LAYOUT)" = dists ]; then
        install -d -m 0755 "$r/pool" "$r/dists/synthetic/main/binary-amd64"
        mv "$r"/*.deb "$r/pool/" || infra "cannot move the synthetic packages to $r/pool"
        (
            cd "$r"
            apt-ftparchive packages pool > dists/synthetic/main/binary-amd64/Packages
            gzip -9 -n -k dists/synthetic/main/binary-amd64/Packages
            apt-ftparchive "$@" \
                -o APT::FTPArchive::Release::Suite=synthetic \
                -o APT::FTPArchive::Release::Codename=synthetic \
                -o APT::FTPArchive::Release::Architectures=amd64 \
                -o APT::FTPArchive::Release::Components=main \
                release dists/synthetic > "$BASE/synth/Release.tmp"
        ) || infra "cannot index the synthetic repository $r"
        rm -f "$r/dists/synthetic/main/binary-amd64/Packages"
        mv "$BASE/synth/Release.tmp" "$r/dists/synthetic/Release" ||
            infra "cannot place the Release of $r"
        GNUPGHOME=$g gpg --batch --quiet --yes --clearsign \
            -o "$r/dists/synthetic/InRelease" "$r/dists/synthetic/Release" ||
            infra "cannot sign the synthetic repository $r"
        printf 'Types: deb\nURIs: file:%s\nSuites: synthetic\nComponents: main\n' "$r"
        return 0
    fi
    [ -z "$(conf_opt SYNTH_LAYOUT)" ] || infra "SYNTH_LAYOUT must be dists or unset"
    (
        cd "$r"
        apt-ftparchive packages . > Packages
        apt-ftparchive "$@" release . > Release
    ) || infra "cannot index the synthetic repository $r"
    GNUPGHOME=$g gpg --batch --quiet --yes --clearsign \
        -o "$r/InRelease" "$r/Release" || infra "cannot sign the synthetic repository $r"
    printf 'Types: deb\nURIs: file:%s\nSuites: ./\n' "$r"
}

# synth_publish <deb>...: serve exactly these packages from
# /srv/pezate-test/synthetic, signed with a key made in this VM. The path
# is under /srv/pezate-test/, so the scenario configuration counts it as
# an official repository, like the image's test repositories.
synth_publish() {
    r=/srv/pezate-test/synthetic
    g=$BASE/synth/gnupg
    rm -rf "$r"
    install -d -m 0755 "$r"
    cp "$@" "$r/"
    if [ ! -d "$g" ]; then
        install -d -m 0700 "$g"
        GNUPGHOME=$g gpg --batch --quiet --passphrase '' \
            --quick-gen-key pezate-scenario-synthetic ed25519 sign never ||
            infra "cannot make the synthetic signing key"
        install -d -m 0755 /etc/apt/keyrings
        GNUPGHOME=$g gpg --batch --quiet --yes --export \
            -o /etc/apt/keyrings/pezate-scenario-synthetic.gpg pezate-scenario-synthetic
        sp_src=$(synth_index "$r") || exit $?
        printf '%s\nSigned-By: %s\n' "$sp_src" /etc/apt/keyrings/pezate-scenario-synthetic.gpg \
            > /etc/apt/sources.list.d/pezate-test-synthetic.sources
    else
        synth_index "$r" > /dev/null || exit $?
    fi
    apt-get update >> "$OUT/apt-update-synthetic.txt" 2>&1 ||
        infra "apt-get update for the synthetic repository failed"
}

# synth_publish_other <deb>...: serve exactly these packages from
# /srv/pezate-other/synthetic, a second repository signed with the key
# synth_publish made (call synth_publish first), whose Release declares
# its own Origin. Not under /srv/pezate-test, so not official in the
# scenario configuration (SYNTH_FROM=other-repo).
synth_publish_other() {
    r=/srv/pezate-other/synthetic
    g=$BASE/synth/gnupg
    [ -d "$g" ] || infra "synth_publish_other needs the key of synth_publish"
    rm -rf "$r"
    install -d -m 0755 "$r"
    cp "$@" "$r/"
    sp_src=$(synth_index "$r" pezate-scenario-other) || exit $?
    printf '%s\nSigned-By: %s\n' "$sp_src" /etc/apt/keyrings/pezate-scenario-synthetic.gpg \
        > /etc/apt/sources.list.d/pezate-test-synthetic-other.sources
    apt-get update >> "$OUT/apt-update-synthetic.txt" 2>&1 ||
        infra "apt-get update for the other synthetic repository failed"
}

# TEST_REPO=synthetic-needrestart (n10): needrestart, as the image ships
# it with its configuration untouched, after an update that replaces a
# library two running services have loaded. scenario-synth-lib 1.0 is
# installed; it ships /usr/lib/scenario-synth-lib/libscenariosynth.so.1,
# a copy (made here, in the VM) of the image's own libz.so.1 under
# another name, so that a process can load it with LD_PRELOAD and
# nothing else changes. scenario-synth-user 1.0 (never upgraded) ships
# scenario-synth-user.service, which only sleeps, with that library
# preloaded. The repository then offers scenario-synth-lib 1.1 (the same
# file under a new version): unpacking it replaces the file, so both
# processes keep a mapping of a deleted file, which is what needrestart
# looks for after an upgrade (needrestart(1)). nr-baseline (below) also
# gives pezated-exec the same preload through a test-only drop-in, so
# needrestart has a reason to restart the executor too, and pezate's
# needrestart setting (packaging/needrestart/pezate.conf) is what keeps
# it from doing so.
NR_LIB=/usr/lib/scenario-synth-lib/libscenariosynth.so.1
NR_DROPIN=/etc/systemd/system/pezated-exec.service.d/50-pezate-scenario-preload.conf
synth_needrestart_deb() {
    d=$BASE/synth/build/$1-$2
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN"
    case $1 in
        scenario-synth-lib)
            install -d -m 0755 "$d/usr/lib/scenario-synth-lib"
            install -m 0644 "$BASE/synth/libsrc.so" "$d$NR_LIB"
            ;;
        scenario-synth-user)
            install -d -m 0755 "$d/usr/lib/systemd/system"
            printf '[Unit]\nDescription=synthetic service for pezate scenario tests\n\n[Service]\nType=simple\nEnvironment=LD_PRELOAD=%s\nExecStart=/usr/bin/sleep infinity\n\n[Install]\nWantedBy=multi-user.target\n' \
                "$NR_LIB" > "$d/usr/lib/systemd/system/scenario-synth-user.service"
            printf '#!/bin/sh\nset -e\nif [ "$1" = configure ]; then\n    systemctl daemon-reload || true\n    systemctl enable scenario-synth-user.service || true\n    systemctl start scenario-synth-user.service || true\nfi\n' \
                > "$d/DEBIAN/postinst"
            chmod 0755 "$d/DEBIAN/postinst"
            ;;
    esac
    {
        echo "Package: $1"
        echo "Version: $2"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        [ "$1" != scenario-synth-user ] || echo "Depends: scenario-synth-lib"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/$1_$2_all.deb" \
        > /dev/null || infra "cannot build synthetic package $1 $2"
}

synth_needrestart() {
    dpkg-query -W -f '${Status}' needrestart 2> /dev/null | grep -q 'install ok installed' ||
        blocked "the image has no needrestart installed"
    observe phase after_prepare path-present "needrestart:version=$(installed_version needrestart)"
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    src=$(readlink -f /usr/lib/x86_64-linux-gnu/libz.so.1 2>/dev/null || true)
    [ -n "$src" ] && [ -f "$src" ] || infra "no libz.so.1 in the image to copy"
    cp "$src" "$BASE/synth/libsrc.so" || infra "cannot copy libz.so.1"
    synth_needrestart_deb scenario-synth-lib 1.0
    synth_needrestart_deb scenario-synth-lib 1.1
    synth_needrestart_deb scenario-synth-user 1.0
    synth_publish "$BASE/synth/scenario-synth-lib_1.0_all.deb" \
        "$BASE/synth/scenario-synth-user_1.0_all.deb"
    apt-get install -y scenario-synth-lib scenario-synth-user > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-lib and scenario-synth-user 1.0"
    systemctl is-active --quiet scenario-synth-user.service ||
        infra "scenario-synth-user.service is not running"
    synth_publish "$BASE/synth/scenario-synth-lib_1.1_all.deb"
}

# TEST_REPO=synthetic-newdep (VM-2): scenario-synth-a 1.0 is installed from
# the signed repository; the repository then offers 1.1, which depends on
# scenario-synth-b, not installed yet. Applying the update makes PackageKit
# install a new package as part of it.
synth_newdep() {
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_deb scenario-synth-a 1.0
    synth_deb scenario-synth-a 1.1 scenario-synth-b
    synth_deb scenario-synth-b 1.0
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb" \
        "$BASE/synth/scenario-synth-b_1.0_all.deb"
}

# TEST_REPO=synthetic-update (v03): scenario-synth-a 1.0 is installed and
# the repository then offers 1.1, with no new dependency. A plain update
# for scenarios about another step of the same plan. The installed 1.0
# is then in no list, only in the dpkg status, which pezate shows as a
# fact but does not mark.
#
# SYNTH_FROM=other-repo: the installed 1.0 comes from a second signed
# repository, /srv/pezate-other/synthetic (synth_publish_other), which
# keeps offering it; the repository under /srv/pezate-test offers 1.1
# only. /srv/pezate-other is not under /srv/pezate-test, so the
# scenario configuration does not count it as official, and the
# installed version is found only in a list that is not official: the
# upgrade is marked as replacing such a build and needs the second
# stage (pezate(1), custom_package). For cases about the second stage.
# It needs SYNTH_LAYOUT=dists: pezate measures where a version comes from
# only when a verified official list names the package's architecture
# (pezate(1)), and the plain list of a flat repository names none, so
# with flat repositories the origin is "not measured" instead.
#
# Either way, the type and name of each list of /srv in apt's lists
# directory go to synth-lists.txt (find -printf "%y %f": f a regular
# file, l a symbolic link), recorded only.
#
# DIST_ASIDE=yes (x01): then the source pezate was installed from (a
# file: flat repository) goes aside to $BASE/dist-aside with its lists,
# and apt-get update runs again (marker dist-aside in after_prepare).
# apt keeps the plain Packages list of a file: source as a symbolic
# link, which pezate does not read, and while a list of a source that
# is not official is not read, a version found in no list is "not
# measured" and marked (pezate(1)), not found only in the dpkg status.
synth_update() {
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_deb scenario-synth-a 1.0
    synth_deb scenario-synth-a 1.1
    if [ "$(conf_opt SYNTH_FROM)" = other-repo ]; then
        [ "$(conf_opt SYNTH_LAYOUT)" = dists ] || infra "SYNTH_FROM=other-repo needs SYNTH_LAYOUT=dists"
        synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
        synth_publish_other "$BASE/synth/scenario-synth-a_1.0_all.deb"
        apt-get install -y scenario-synth-a=1.0 > "$OUT/synth-install.txt" 2>&1 ||
            infra "cannot install scenario-synth-a 1.0 from the other repository"
        apt-cache policy scenario-synth-a > "$OUT/synth-policy.txt" 2>&1 || true
        synth_record_lists
        observe phase after_prepare path-present synth-from:other-repo
        return 0
    fi
    [ -z "$(conf_opt SYNTH_FROM)" ] || infra "SYNTH_FROM must be other-repo or unset"
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
    synth_dist_aside
    synth_record_lists
}

synth_dist_aside() {
    [ "$(conf_opt DIST_ASIDE)" = yes ] || return 0
    install -d -m 0700 "$BASE/dist-aside"
    f=/etc/apt/sources.list.d/pezate-scenario-dist.sources
    [ -f "$f" ] || infra "DIST_ASIDE: no $f"
    mv "$f" "$BASE/dist-aside/" || infra "DIST_ASIDE: cannot move $f aside"
    for f in /var/lib/apt/lists/_var_tmp_pezate-scenario_distrepo_*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        mv "$f" "$BASE/dist-aside/" || infra "DIST_ASIDE: cannot move $f aside"
    done
    apt-get update >> "$OUT/apt-update-synthetic.txt" 2>&1 ||
        infra "apt-get update after DIST_ASIDE failed"
    observe phase after_prepare path-present dist-aside
}

synth_record_lists() {
    find /var/lib/apt/lists -maxdepth 1 -name '_srv_*' -printf '%y %f\n' 2>/dev/null |
        LC_ALL=C sort > "$OUT/synth-lists.txt" || true
}

# TEST_REPO=synthetic-two-update (d1): scenario-synth-a 1.0 and
# scenario-synth-b 1.0 are installed, and the repository then offers 1.1
# of both, with no dependency between them. One synthetic notice names
# both, so both are affected and both have a fixed version; the case's
# recorded answer decides which of them the plan upgrades. TARGET_PACKAGE
# is scenario-synth-a; scenario-synth-b is watched with WATCH_PACKAGES,
# and its versions are written as 1.0 and 1.1 in the case's files.
synth_two_update() {
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    for p in scenario-synth-a scenario-synth-b; do
        synth_deb "$p" 1.0
        synth_deb "$p" 1.1
    done
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb" \
        "$BASE/synth/scenario-synth-b_1.0_all.deb"
    apt-get install -y scenario-synth-a scenario-synth-b > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0 and scenario-synth-b 1.0"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb" \
        "$BASE/synth/scenario-synth-b_1.1_all.deb"
    [ "$(apt-cache policy scenario-synth-b | sed -n 's/^ *Candidate: //p')" = 1.1 ] ||
        infra "the synthetic repository offers no scenario-synth-b 1.1"
}

# TEST_REPO=synthetic-conffiles (PRD-5): like synthetic-update, but the
# package ships configuration files that hold a random canary string,
# so a scenario can show that no file content reaches the model. The
# canary is made here (32 hex digits from /dev/urandom), kept in
# $CANARY_FILE (root, 0600, outside $OUT, so the results copied back do
# not hold it unless pezate put it somewhere) and written into:
#   $CONF_DIR/canary-conffile.conf   in the package, listed in its conffiles
#   $CONF_DIR/canary-packaged.conf   in the package, not a conffile, 0600
#   $CONF_DIR/canary-local.conf      written after the install, no package
# 1.0 and 1.1 ship the same files with the same bytes, so the upgrade
# never asks about a conffile.
CONF_DIR=/etc/scenario-synth
CANARY_FILE=$BASE/canary
CANARY_NAMES="canary-conffile.conf canary-packaged.conf canary-local.conf"

synth_conffiles_deb() {
    d=$BASE/synth/build/scenario-synth-a-$1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-synth-a" "$d$CONF_DIR"
    printf '%s\n' "$1" > "$d/usr/share/scenario-synth-a/version"
    printf '# synthetic configuration for pezate scenario tests\ntoken = %s\n' "$2" \
        > "$d$CONF_DIR/canary-conffile.conf"
    printf '# synthetic configuration for pezate scenario tests\npassword = %s\n' "$2" \
        > "$d$CONF_DIR/canary-packaged.conf"
    chmod 0644 "$d$CONF_DIR/canary-conffile.conf"
    chmod 0600 "$d$CONF_DIR/canary-packaged.conf"
    printf '%s\n' "$CONF_DIR/canary-conffile.conf" > "$d/DEBIAN/conffiles"
    {
        echo "Package: scenario-synth-a"
        echo "Version: $1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/scenario-synth-a_$1_all.deb" \
        > /dev/null || infra "cannot build synthetic package scenario-synth-a $1"
}

synth_conffiles() {
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    c=PEZATE-CANARY-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    case $c in
        PEZATE-CANARY-[0-9a-f]*) ;;
        *) infra "cannot make the canary" ;;
    esac
    [ "${#c}" -eq 46 ] || infra "the canary is not 32 hex digits"
    (umask 077 && printf '%s' "$c" > "$CANARY_FILE") || infra "cannot keep the canary"
    synth_conffiles_deb 1.0 "$c"
    synth_conffiles_deb 1.1 "$c"
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    (umask 022 && printf '# written by the administrator\napi_key = %s\n' "$c" \
        > "$CONF_DIR/canary-local.conf") || infra "cannot write $CONF_DIR/canary-local.conf"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
}

# synth_unit_deb <version> <good|broken>: scenario-synth-a with a service,
# scenario-synth-a.service, enabled and started by its postinst. "good"
# runs until stopped; "broken" stays up for SYNTH_UNIT_FAIL_AFTER seconds
# (default 20), then exits 1, so the plan's own check right after the
# restart passes and the health check of the verifying state fails (the
# window S91 needs to change the default subvolume after step 0). The
# unit file is the same in both versions; only the script differs.
# SYNTH_UNIT_POSTINST=restart: the postinst restarts the service, as
# many real packages do, so the upgrade alone starts the broken version
# and a plan needs no unit step for its health check to fail.
# A third argument "hook" also ships the synthetic initramfs hook and
# trigger (synth_add_hook), for synthetic-hook-appears.
synth_unit_deb() {
    delay=$(conf_opt SYNTH_UNIT_FAIL_AFTER)
    delay=${delay:-20}
    case $delay in
        '' | *[!0-9]*) infra "SYNTH_UNIT_FAIL_AFTER is not a number of seconds: $delay" ;;
    esac
    case $(conf_opt SYNTH_UNIT_POSTINST) in
        '' | start) pi=start ;;
        restart) pi=restart ;;
        *) infra "unknown SYNTH_UNIT_POSTINST: $(conf_opt SYNTH_UNIT_POSTINST)" ;;
    esac
    d=$BASE/synth/build/scenario-synth-a-$1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-synth-a" \
        "$d/usr/lib/scenario-synth-a" "$d/usr/lib/systemd/system"
    printf '%s\n' "$1" > "$d/usr/share/scenario-synth-a/version"
    case $2 in
        good) printf '#!/bin/sh\nexec sleep infinity\n' ;;
        broken) printf '#!/bin/sh\nsleep %s\nexit 1\n' "$delay" ;;
    esac > "$d/usr/lib/scenario-synth-a/run"
    chmod 0755 "$d/usr/lib/scenario-synth-a/run"
    printf '[Unit]\nDescription=synthetic service for pezate scenario tests\n\n[Service]\nType=simple\nExecStart=/usr/lib/scenario-synth-a/run\n\n[Install]\nWantedBy=multi-user.target\n' \
        > "$d/usr/lib/systemd/system/scenario-synth-a.service"
    # start is a no-op when it runs already: an upgrade leaves the old
    # process until the plan restarts the unit (unless
    # SYNTH_UNIT_POSTINST=restart).
    printf '#!/bin/sh\nset -e\nif [ "$1" = configure ]; then\n    systemctl daemon-reload || true\n    systemctl enable scenario-synth-a.service || true\n    systemctl %s scenario-synth-a.service || true\nfi\n' "$pi" \
        > "$d/DEBIAN/postinst"
    # SYNTH_BOOT_ACL=deny-search: the broken version's postinst also takes
    # the read right on SYNTH_BOOT_ACL_DIR (/boot unless the case names a
    # directory below it) from the executor's user (synth_boot_acl_prepare).
    if [ "$2" = broken ] && [ "$(conf_opt SYNTH_BOOT_ACL)" = deny-search ]; then
        synth_boot_acl_conf
        # Without setfacl (no package acl in the image), python3 writes
        # the same entry as the ACL extended attribute (BOOT_ACL_PY).
        printf 'if [ "$1" = configure ] && [ -d %s ]; then\n    if command -v setfacl > /dev/null 2>&1; then\n        setfacl -m u:pezate-exec:%s %s || true\n    else\n        python3 -I -c '"'"'%s'"'"' set %s pezate-exec %s || true\n    fi\nfi\n' \
            "$SYNTH_BOOT_ACL_DIR" "$SYNTH_BOOT_ACL_PERM" "$SYNTH_BOOT_ACL_DIR" "$BOOT_ACL_PY" "$SYNTH_BOOT_ACL_DIR" "$SYNTH_BOOT_ACL_PERM" >> "$d/DEBIAN/postinst"
    fi
    # BOOT_LOST_FOUND=add-file: the broken version's postinst also
    # creates a file in /boot/lost+found (lost_found_postinst).
    [ "$2" != broken ] || lost_found_postinst "$d/DEBIAN/postinst"
    chmod 0755 "$d/DEBIAN/postinst"
    [ "${3:-}" != hook ] || synth_add_hook "$d" scenario-synth-a
    {
        echo "Package: scenario-synth-a"
        echo "Version: $1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/scenario-synth-a_$1_all.deb" \
        > /dev/null || infra "cannot build synthetic package scenario-synth-a $1"
}

# TEST_REPO=synthetic-unit-broken (S91): scenario-synth-a 1.0 with a
# service that runs is installed; the repository then offers 1.1, whose
# service fails SYNTH_UNIT_FAIL_AFTER (default 20) seconds after it starts. A plan that upgrades and
# restarts it fails its health check and rolls back.
# SYNTH_KERNEL_LIKE=offer: the repository also offers the
# kernel-like package (synth_kernel_like_deb), not installed, so
# BEFORE_REBOOT=install-kernel-like can install it outside pezate.
# SYNTH_BOOT_ACL=deny-search: see synth_boot_acl_prepare.
synth_unit_broken() {
    synth_boot_acl_prepare
    lost_found_after_install
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_unit_deb 1.0 good
    synth_unit_deb 1.1 broken
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    systemctl is-active --quiet scenario-synth-a.service ||
        infra "scenario-synth-a.service 1.0 is not running"
    set -- "$BASE/synth/scenario-synth-a_1.1_all.deb"
    case $(conf_opt SYNTH_KERNEL_LIKE) in
        '') ;;
        offer)
            synth_kernel_like_deb 1.0
            set -- "$@" "$BASE/synth/$SYNTH_KERNEL_LIKE_NAME"_1.0_all.deb ;;
        *) infra "unknown SYNTH_KERNEL_LIKE: $(conf_opt SYNTH_KERNEL_LIKE)" ;;
    esac
    synth_publish "$@"
    boot_baseline
}

# SYNTH_BOOT_ACL=deny-search (TEST_REPO=synthetic-unit-broken): the 1.1
# postinst adds the POSIX ACL entry user:pezate-exec:--x to /boot itself
# (setfacl(1), acl(5)): the executor's user may still pass through /boot
# to the paths below it, but may not open /boot for reading, so the
# executor's look at /boot fails (boot_inventory_unreadable) from the
# postinst on. A directory below /boot that cannot be read would only be
# marked by that look, not fail it. The mode stays 0755 (the mask is the
# union of the group class entries, r-x), and nothing else of /boot
# changes: the root helper's comparison (mode bits, owner, group, names,
# contents; it runs as root, which the named entry does not match) sees
# no change. Prepare first sets and removes the same entry once (after
# checking /boot has no extended ACL of its own), so a file system or
# image without ACLs stops the run here (infra) instead of later.
# BEFORE_REBOOT=boot-acl-check records it and removes the entry before
# the reboot (before_reboot_boot_acl_check,
# before_reboot_boot_acl_remove).
# A case may name another directory and entry (synth_boot_acl_conf):
# SYNTH_BOOT_ACL_DIR, an existing directory below /boot on the same file
# system (not /boot/efi, which the executor's look never enters), and
# SYNTH_BOOT_ACL_PERM, the entry's rights as rwx with - for a right left
# out. With --x on such a directory the executor's user may still pass
# through it but may not open it for reading: its look marks it and goes
# on (BootInventory::partial). With r-- it may open the directory but
# not search it; whether the look then marks it too (listing opens "."
# again, which needs search) or fails (boot_inventory_unreadable) is what
# d44-ub24-synthetic-boot-partial-r shows. The same checks and the same
# removal apply to that directory.
SYNTH_BOOT_ACL_DIR=/boot
SYNTH_BOOT_ACL_PERM=--x
# synth_boot_acl_conf: SYNTH_BOOT_ACL_DIR and SYNTH_BOOT_ACL_PERM from
# the case (defaults /boot and --x), checked; a bad value stops the run
# (infra). Called before each use, as every phase is its own process.
synth_boot_acl_conf() {
    sba_dir=$(conf_opt SYNTH_BOOT_ACL_DIR)
    sba_perm=$(conf_opt SYNTH_BOOT_ACL_PERM)
    SYNTH_BOOT_ACL_DIR=${sba_dir:-/boot}
    SYNTH_BOOT_ACL_PERM=${sba_perm:---x}
    case $SYNTH_BOOT_ACL_DIR in
        /boot) ;;
        /boot/efi | /boot/efi/*) infra "SYNTH_BOOT_ACL_DIR: the look never enters /boot/efi" ;;
        */ | *//* | */./* | */. | *..*) infra "SYNTH_BOOT_ACL_DIR: not a plain path: $SYNTH_BOOT_ACL_DIR" ;;
        /boot/*) ;;
        *) infra "SYNTH_BOOT_ACL_DIR: not /boot or below it: $SYNTH_BOOT_ACL_DIR" ;;
    esac
    case $SYNTH_BOOT_ACL_PERM in
        [r-][w-][x-]) ;;
        *) infra "SYNTH_BOOT_ACL_PERM: not like r-x: $SYNTH_BOOT_ACL_PERM" ;;
    esac
}
# Without setfacl and getfacl (the image may lack the package acl), the
# ACL is written, read and removed as the extended attribute
# system.posix_acl_access with python3 (acl(5); the Linux attribute is
# a little-endian u32 version 2, then 8-byte entries of u16 tag, u16
# permissions and u32 id, sorted by tag then id; the tags are USER_OBJ
# 0x01, USER 0x02, GROUP_OBJ 0x04, GROUP 0x08, MASK 0x10, OTHER 0x20,
# and the id of an entry without a name is 0xffffffff).
#   set <path> <user> <perm>   user::<owner bits>, user:<user>:<perm>,
#                       group::<group bits>, mask::<group bits>|<perm>,
#                       other::<other bits> (<perm> as rwx, - for a
#                       right left out), as setfacl -m u:<user>:<perm>
#                       on a path without an extended ACL; the mode stays
#                       when <perm> adds nothing to the group bits
#   show <path> <user>  the entries as getfacl -cp prints them,
#                       the default ACL's with "default:" before them
#   clear <path> <user> remove the access and default ACLs, as setfacl -b
# It has no single quotes, so a postinst can carry it in them.
BOOT_ACL_PY='
import errno, os, pwd, grp, struct, sys
ACCESS = "system.posix_acl_access"
DEFAULT = "system.posix_acl_default"
USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
NO_ID = 0xFFFFFFFF
op, path, user = sys.argv[1], sys.argv[2], sys.argv[3]

def build(entries):
    out = struct.pack("<I", 2)
    for tag, perm, eid in sorted(entries, key=lambda e: (e[0], e[2])):
        out += struct.pack("<HHI", tag, perm, eid)
    return out

def parse(data):
    if len(data) < 4 or (len(data) - 4) % 8 or struct.unpack_from("<I", data)[0] != 2:
        raise ValueError("not a version 2 ACL")
    return [struct.unpack_from("<HHI", data, 4 + 8 * i) for i in range((len(data) - 4) // 8)]

def rwx(p):
    return ("r" if p & 4 else "-") + ("w" if p & 2 else "-") + ("x" if p & 1 else "-")

def name(get, eid):
    try:
        return get(eid)[0]
    except KeyError:
        return str(eid)

def missing(e):
    return e.errno in (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA))

def bits(text):
    if len(text) != 3 or any(c not in ("-", want) for c, want in zip(text, "rwx")):
        raise ValueError("permissions must look like r-x")
    return sum(b for c, b in zip(text, (4, 2, 1)) if c != "-")

def show(entries, pre):
    for tag, perm, eid in entries:
        if tag == USER_OBJ:
            print(pre + "user::" + rwx(perm))
        elif tag == USER:
            print(pre + "user:" + name(pwd.getpwuid, eid) + ":" + rwx(perm))
        elif tag == GROUP_OBJ:
            print(pre + "group::" + rwx(perm))
        elif tag == GROUP:
            print(pre + "group:" + name(grp.getgrgid, eid) + ":" + rwx(perm))
        elif tag == MASK:
            print(pre + "mask::" + rwx(perm))
        elif tag == OTHER:
            print(pre + "other::" + rwx(perm))

if op == "set":
    p = bits(sys.argv[4])
    m = os.stat(path).st_mode
    g = (m >> 3) & 7
    os.setxattr(path, ACCESS, build([
        (USER_OBJ, (m >> 6) & 7, NO_ID),
        (USER, p, pwd.getpwnam(user).pw_uid),
        (GROUP_OBJ, g, NO_ID),
        (MASK, g | p, NO_ID),
        (OTHER, m & 7, NO_ID),
    ]))
elif op == "show":
    try:
        entries = parse(os.getxattr(path, ACCESS))
    except OSError as e:
        if not missing(e):
            raise
        m = os.stat(path).st_mode
        entries = [(USER_OBJ, (m >> 6) & 7, NO_ID), (GROUP_OBJ, (m >> 3) & 7, NO_ID), (OTHER, m & 7, NO_ID)]
    show(entries, "")
    try:
        show(parse(os.getxattr(path, DEFAULT)), "default:")
    except OSError as e:
        if not missing(e):
            raise
elif op == "clear":
    for attr in (ACCESS, DEFAULT):
        try:
            os.removexattr(path, attr)
        except OSError as e:
            if not missing(e):
                raise
else:
    sys.exit(2)
'

# The tool for SYNTH_BOOT_ACL: setfacl when setfacl and getfacl are
# there, else python-xattr (BOOT_ACL_PY).
boot_acl_tool() {
    if command -v setfacl > /dev/null 2>&1 && command -v getfacl > /dev/null 2>&1; then
        echo setfacl
    else
        echo python-xattr
    fi
}

# boot_acl set|show|clear <path>: the entry
# user:pezate-exec:$SYNTH_BOOT_ACL_PERM, with setfacl -m, getfacl -cp and
# setfacl -b, or with BOOT_ACL_PY.
boot_acl() {
    if [ "$(boot_acl_tool)" = setfacl ]; then
        case $1 in
            set) setfacl -m "u:pezate-exec:$SYNTH_BOOT_ACL_PERM" "$2" ;;
            show) getfacl -cp "$2" ;;
            clear) setfacl -b "$2" ;;
            *) return 2 ;;
        esac
    else
        python3 -I -c "$BOOT_ACL_PY" "$1" "$2" pezate-exec "$SYNTH_BOOT_ACL_PERM"
    fi
}

synth_boot_acl_prepare() {
    case $(conf_opt SYNTH_BOOT_ACL) in
        '') return 0 ;;
        deny-search) ;;
        *) infra "unknown SYNTH_BOOT_ACL: $(conf_opt SYNTH_BOOT_ACL)" ;;
    esac
    # Marker acl-tool:setfacl or acl-tool:python-xattr in after_prepare.
    t=$(boot_acl_tool)
    [ "$t" = setfacl ] || command -v python3 > /dev/null 2>&1 ||
        infra "SYNTH_BOOT_ACL: neither setfacl and getfacl nor python3"
    observe phase after_prepare path-present "acl-tool:$t"
    id -u pezate-exec > /dev/null 2>&1 || infra "SYNTH_BOOT_ACL: no user pezate-exec"
    synth_boot_acl_conf
    a=$SYNTH_BOOT_ACL_DIR
    if [ "$a" != /boot ]; then
        [ -d "$a" ] && [ ! -L "$a" ] || infra "SYNTH_BOOT_ACL: $a is not a directory"
        [ "$(stat -c %d -- "$a")" = "$(stat -c %d -- /boot)" ] ||
            infra "SYNTH_BOOT_ACL: $a is not on the file system of /boot"
    fi
    [ "$(stat -c '%a %U %G' -- "$a")" = '755 root root' ] ||
        infra "SYNTH_BOOT_ACL: $a is not 0755 root:root"
    # The clear below removes every extended entry: /boot must have none
    # of its own (only user::, group:: and other::).
    boot_acl show "$a" > "$OUT/boot-acl-prepare.txt" 2>&1 ||
        infra "SYNTH_BOOT_ACL: cannot read the ACL of $a"
    [ "$(grep -c -v -e '^user::' -e '^group::' -e '^other::' -e '^$' "$OUT/boot-acl-prepare.txt")" = 0 ] ||
        infra "SYNTH_BOOT_ACL: $a has an extended ACL already"
    boot_acl set "$a" >> "$OUT/boot-acl-prepare.txt" 2>&1 ||
        infra "SYNTH_BOOT_ACL: cannot set an ACL entry on $a"
    boot_acl show "$a" 2>/dev/null | grep -q -x -e "user:pezate-exec:$SYNTH_BOOT_ACL_PERM" ||
        infra "SYNTH_BOOT_ACL: the ACL entry is not there"
    [ "$(stat -c %a -- "$a")" = 755 ] || infra "SYNTH_BOOT_ACL: the entry changed the mode"
    boot_acl clear "$a" >> "$OUT/boot-acl-prepare.txt" 2>&1 ||
        infra "SYNTH_BOOT_ACL: cannot remove the ACL entry"
    ! boot_acl show "$a" 2>/dev/null | grep -q '^user:pezate-exec:' ||
        infra "SYNTH_BOOT_ACL: the ACL entry is still there"
    [ "$(stat -c '%a %U %G' -- "$a")" = '755 root root' ] ||
        infra "SYNTH_BOOT_ACL: $a is not 0755 root:root"
    boot_unreadable_marks after_prepare
}

# BOOT_UNREADABLE_MARKS=yes: which directories below /boot the
# executor's user cannot open for reading, found as that user
# (setpriv(1), with its groups) the way the executor's look walks: each
# directory opened from its parent's descriptor, /boot/efi and other file
# systems not entered. Markers in <phase>:
#   boot-unreadable:<path from /boot>  a directory that may not be opened
#                        or listed (. for /boot itself)
#   boot-unstatable:<path from /boot>  a directory whose entries may be
#                        listed but not looked at
#   boot-unreadable:none               neither was found
#   boot-unreadable:not-measured       no setpriv, or the walk failed
#   boot-lost-found:<octal mode>:<owner>:<group> | boot-lost-found:absent
#                        /boot/lost+found as root sees it (stat), which a
#                        separate /boot file system has and which is
#                        usually 0700 root: then every look is partial
# A name with other bytes than letters, digits and ._+- is shown as
# "other"; at most 50 markers. A finding, judged only where a case asks.
# The walk lists an open directory without opening it again, so a
# directory with r-- but no x shows as boot-unstatable here, whatever
# the executor's own listing does with it.
boot_unreadable_marks() {
    [ "$(conf_opt BOOT_UNREADABLE_MARKS)" = yes ] || return 0
    if [ -d /boot/lost+found ] && [ ! -L /boot/lost+found ]; then
        lf=$(stat -c '%a:%U:%G' -- /boot/lost+found 2>/dev/null || true)
        case $lf in '' | *[!A-Za-z0-9:._-]*) lf=unknown ;; esac
        observe phase "$1" path-present "boot-lost-found:$lf"
    else
        observe phase "$1" path-present boot-lost-found:absent
    fi
    if ! command -v setpriv > /dev/null 2>&1; then
        observe phase "$1" path-present boot-unreadable:not-measured
        return 0
    fi
    if ! setpriv --reuid=pezate-exec --regid=pezate-exec --init-groups -- \
        python3 -I -c '
import os, re, stat, sys
ok = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
out = []
def show(p):
    return "/".join(x if ok.match(x) else "other" for x in p.split("/"))
def walk(fd, rel, dev, depth):
    if depth > 16:
        return
    try:
        names = os.listdir(fd)
    except PermissionError:
        out.append("boot-unreadable:" + show(rel or "."))
        return
    told = False
    for n in sorted(names):
        p = rel + "/" + n if rel else n
        if depth == 0 and n == "efi":
            continue
        try:
            st = os.stat(n, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        except PermissionError:
            if not told:
                out.append("boot-unstatable:" + show(rel or "."))
                told = True
            continue
        if not stat.S_ISDIR(st.st_mode) or st.st_dev != dev:
            continue
        try:
            c = os.open(n, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        except PermissionError:
            out.append("boot-unreadable:" + show(p))
            continue
        try:
            walk(c, p, dev, depth + 1)
        finally:
            os.close(c)
try:
    b = os.open("/boot", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
except PermissionError:
    out.append("boot-unreadable:.")
else:
    walk(b, "", os.fstat(b).st_dev, 0)
for m in (out or ["boot-unreadable:none"])[:50]:
    print(m)' > "$OUT/boot-unreadable-$1.txt" 2>&1; then
        observe phase "$1" path-present boot-unreadable:not-measured
        return 0
    fi
    while read -r m; do
        case $m in
            boot-unreadable:* | boot-unstatable:*) observe phase "$1" path-present "$m" ;;
        esac
    done < "$OUT/boot-unreadable-$1.txt"
}

# BOOT_LOST_FOUND (TEST_REPO=synthetic-unit-broken, BOOT_UNREADABLE_MARKS
# =yes): the directory lost+found right below /boot, which the
# executor's look leaves unentered, with no mark, when it is a directory
# on the device of /boot, owned by uid 0 and closed to group and others;
# its entry then holds its mode, owner, group and both times. Values:
#   closed     change nothing
#   add-file   the 1.1 postinst (after step 0's look, before the look at
#              the end of the steps) creates the empty regular file
#              LOST_FOUND_FILE in it, which changes its times; the file
#              is removed again after the outcome is recorded
#   open-755   prepare, before pezate is installed, makes it mode 0755,
#              so the look enters it as any directory; the mode 0700 is
#              put back after the outcome is recorded
#   open-755-change-file  as open-755, and prepare also places the
#              regular file LOST_FOUND_FILE, 0644 root:root, holding
#              LOST_FOUND_TEXT; the 1.1 postinst rewrites it in place
#              with LOST_FOUND_TEXT2 (another size, new times). A look
#              that enters lost+found sees the file's new size and times;
#              one that left lost+found out would not (the directory's
#              own times do not change when a file in it is rewritten).
#              The file is removed and the mode 0700 put back after the
#              outcome is recorded
# Prepare requires the image's /boot/lost+found to be a plain directory
# on the device of /boot, mode 0700, root:root and empty; otherwise the
# case is blocked (the image is not the one the case was written for).
# Markers in after_prepare: lost-found:start=<mode>:<owner>:<group>,
# lost-found:start-entries=0, and with open-755 lost-found:set=755.
# With open-755-change-file also lost-found:set=755 and
# lost-found:file-placed=644:root:root:<size>.
LOST_FOUND=/boot/lost+found
LOST_FOUND_FILE=/boot/lost+found/pezate-scenario-lf
LOST_FOUND_TEXT='pezate scenario file'
LOST_FOUND_TEXT2='pezate scenario file, changed'
lost_found_conf() {
    LOST_FOUND_MODE=$(conf_opt BOOT_LOST_FOUND)
    case $LOST_FOUND_MODE in
        '' | closed | add-file | open-755) ;;
        open-755-change-file) ;;
        *) infra "unknown BOOT_LOST_FOUND: $LOST_FOUND_MODE" ;;
    esac
}
# lost_found_attrs: mode:owner:group of LOST_FOUND, or unknown.
lost_found_attrs() {
    lfa=$(stat -c '%a:%U:%G' -- "$LOST_FOUND" 2>/dev/null || true)
    case $lfa in '' | *[!A-Za-z0-9:._-]*) lfa=unknown ;; esac
    echo "$lfa"
}
# lost_found_entries: how many names LOST_FOUND holds (as root).
lost_found_entries() {
    find "$LOST_FOUND" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' '
}
lost_found_prepare() {
    lost_found_conf
    [ -n "$LOST_FOUND_MODE" ] || return 0
    [ "$(conf TEST_REPO)" = synthetic-unit-broken ] ||
        infra "BOOT_LOST_FOUND needs TEST_REPO=synthetic-unit-broken"
    [ "$(conf_opt BOOT_UNREADABLE_MARKS)" = yes ] ||
        infra "BOOT_LOST_FOUND needs BOOT_UNREADABLE_MARKS=yes"
    [ -d "$LOST_FOUND" ] && [ ! -L "$LOST_FOUND" ] ||
        blocked "BOOT_LOST_FOUND: the image has no directory $LOST_FOUND"
    [ "$(stat -c %d -- "$LOST_FOUND")" = "$(stat -c %d -- /boot)" ] ||
        blocked "BOOT_LOST_FOUND: $LOST_FOUND is not on the file system of /boot"
    a=$(lost_found_attrs)
    observe phase after_prepare path-present "lost-found:start=$a"
    [ "$a" = 700:root:root ] ||
        blocked "BOOT_LOST_FOUND: $LOST_FOUND is $a, not 700:root:root"
    n=$(lost_found_entries)
    observe phase after_prepare path-present "lost-found:start-entries=$n"
    [ "$n" = 0 ] || blocked "BOOT_LOST_FOUND: $LOST_FOUND is not empty ($n names)"
    if [ "$LOST_FOUND_MODE" = open-755 ]; then
        chmod 0755 -- "$LOST_FOUND" || infra "BOOT_LOST_FOUND: cannot chmod $LOST_FOUND"
        [ "$(lost_found_attrs)" = 755:root:root ] ||
            infra "BOOT_LOST_FOUND: $LOST_FOUND is $(lost_found_attrs) after chmod 0755"
        observe phase after_prepare path-present lost-found:set=755
    fi
    if [ "$LOST_FOUND_MODE" = open-755-change-file ]; then
        chmod 0755 -- "$LOST_FOUND" || infra "BOOT_LOST_FOUND: cannot chmod $LOST_FOUND"
        [ "$(lost_found_attrs)" = 755:root:root ] ||
            infra "BOOT_LOST_FOUND: $LOST_FOUND is $(lost_found_attrs) after chmod 0755"
        observe phase after_prepare path-present lost-found:set=755
        (umask 022 && printf '%s\n' "$LOST_FOUND_TEXT" > "$LOST_FOUND_FILE") ||
            infra "BOOT_LOST_FOUND: cannot place $LOST_FOUND_FILE"
        chown root:root -- "$LOST_FOUND_FILE" && chmod 0644 -- "$LOST_FOUND_FILE" ||
            infra "BOOT_LOST_FOUND: cannot set the owner and mode of $LOST_FOUND_FILE"
        lff=$(stat -c '%F:%a:%U:%G:%s' -- "$LOST_FOUND_FILE" 2>/dev/null || true)
        [ "$lff" = "regular file:644:root:root:$((${#LOST_FOUND_TEXT} + 1))" ] ||
            infra "BOOT_LOST_FOUND: $LOST_FOUND_FILE is $lff after it was placed"
        [ "$(lost_found_entries)" = 1 ] ||
            infra "BOOT_LOST_FOUND: $LOST_FOUND holds other names than $LOST_FOUND_FILE"
        observe phase after_prepare path-present "lost-found:file-placed=644:root:root:$((${#LOST_FOUND_TEXT} + 1))"
    fi
}
# lost_found_after_install (from synth_unit_broken, once the user
# pezate-exec exists): the test's own walk as that user
# (boot_unreadable_marks after_prepare), unless SYNTH_BOOT_ACL already
# made it.
lost_found_after_install() {
    lost_found_conf
    [ -n "$LOST_FOUND_MODE" ] || return 0
    [ -n "$(conf_opt SYNTH_BOOT_ACL)" ] || boot_unreadable_marks after_prepare
}
# lost_found_postinst <file>: with add-file, the lines the 1.1 postinst
# gets: create LOST_FOUND_FILE, empty, if LOST_FOUND is a directory and
# the file is not there yet.
lost_found_postinst() {
    lost_found_conf
    # open-755-change-file: rewrite the file prepare placed, in place
    # (same inode), only when it is a regular file and not a link.
    if [ "$LOST_FOUND_MODE" = open-755-change-file ]; then
        printf 'if [ "$1" = configure ] && [ -f %s ] && [ ! -L %s ]; then\n    printf "%%s\\n" "%s" > %s || true\nfi\n' \
            "$LOST_FOUND_FILE" "$LOST_FOUND_FILE" "$LOST_FOUND_TEXT2" "$LOST_FOUND_FILE" >> "$1"
        return 0
    fi
    [ "$LOST_FOUND_MODE" = add-file ] || return 0
    printf 'if [ "$1" = configure ] && [ -d %s ] && [ ! -L %s ] && [ ! -e %s ]; then\n    : > %s || true\nfi\n' \
        "$LOST_FOUND" "$LOST_FOUND" "$LOST_FOUND_FILE" "$LOST_FOUND_FILE" >> "$1"
}
# lost_found_check <phase>: what lost+found and the plan's looks are now.
# Markers in <phase>:
#   lost-found:now=<mode>:<owner>:<group>
#   lost-found:file-present | lost-found:file-absent   LOST_FOUND_FILE
#   lost-found:file-size=<bytes>                     when it is present
#   lost-found:entries=<n>
# the plan's looks (plan_boot_inventory_marks) and the
# BOOT_UNREADABLE_MARKS markers (boot_unreadable_marks).
lost_found_check() {
    observe phase "$1" path-present "lost-found:now=$(lost_found_attrs)"
    if [ -f "$LOST_FOUND_FILE" ] && [ ! -L "$LOST_FOUND_FILE" ]; then
        observe phase "$1" path-present lost-found:file-present
        lfs=$(stat -c %s -- "$LOST_FOUND_FILE" 2>/dev/null || true)
        case $lfs in '' | *[!0-9]*) lfs=unknown ;; esac
        observe phase "$1" path-present "lost-found:file-size=$lfs"
    else
        observe phase "$1" path-present lost-found:file-absent
    fi
    observe phase "$1" path-present "lost-found:entries=$(lost_found_entries)"
    plan_boot_inventory_marks "$1"
    boot_unreadable_marks "$1"
}
# lost_found_restore <phase>: put lost+found back as prepare found it:
# remove LOST_FOUND_FILE (only a regular file of that name, never through
# a link), and give back the mode 0700 if it is not that (no chmod
# otherwise, which would change its change time). Anything else in it or
# another mode, owner or group afterwards stops the run (infra).
# Markers in <phase>: lost-found:file-removed (when it was there),
# lost-found:mode-put-back (when chmod ran), lost-found:restored=<mode>:
# <owner>:<group> and lost-found:restored-entries=<n>.
lost_found_restore() {
    lost_found_conf
    if [ -L "$LOST_FOUND_FILE" ]; then
        infra "BOOT_LOST_FOUND: $LOST_FOUND_FILE is a link"
    elif [ -f "$LOST_FOUND_FILE" ]; then
        rm -f -- "$LOST_FOUND_FILE" || infra "BOOT_LOST_FOUND: cannot remove $LOST_FOUND_FILE"
        observe phase "$1" path-present lost-found:file-removed
    fi
    if [ "$(stat -c %a -- "$LOST_FOUND" 2>/dev/null)" != 700 ]; then
        chmod 0700 -- "$LOST_FOUND" || infra "BOOT_LOST_FOUND: cannot chmod $LOST_FOUND"
        observe phase "$1" path-present lost-found:mode-put-back
    fi
    a=$(lost_found_attrs)
    n=$(lost_found_entries)
    observe phase "$1" path-present "lost-found:restored=$a"
    observe phase "$1" path-present "lost-found:restored-entries=$n"
    [ "$a" = 700:root:root ] || infra "BOOT_LOST_FOUND: $LOST_FOUND is $a after the restore"
    [ "$n" = 0 ] || infra "BOOT_LOST_FOUND: $LOST_FOUND still holds $n names"
}
# lost_found_after_run <phase> <state>: in phase_run, when the plan does
# not go on to BEFORE_REBOOT=lost-found-check (an outcome without a
# reboot, such as needs_attention): lost_found_check and
# lost_found_restore in after_run.
lost_found_after_run() {
    lost_found_conf
    [ -n "$LOST_FOUND_MODE" ] || return 0
    if [ "$2" = awaiting_reboot ] && [ "$(conf NEEDS_REBOOT)" = yes ] &&
        [ "$(conf_opt BEFORE_REBOOT)" = lost-found-check ]; then
        return 0
    fi
    lost_found_check "$1"
    lost_found_restore "$1"
}
# plan_boot_inventory_marks <phase>: the plan's looks at /boot in the
# executor's state. Markers in <phase>:
#   boot-inventory:after-vs-step0=<same|differs|none>
#   boot-inventory:at-switch-vs-after=<same|differs|none>
#                          (none: one of the two is missing)
#   boot-inventory:after-partial=<true|false>
#   boot-inventory:at-switch-partial=<true|false>
#                          (absent counts as false)
#   boot-inventory:after-unavailable=<code|none>
#   boot-inventory:at-switch-unavailable=<code|none>
plan_boot_inventory_marks() {
    python3 -I - /var/lib/pezate-exec/state.json "$PLAN_ID" <<'PY' > "$OUT/plan-boot-inventory-$1.txt" 2>&1 || true
import json, re, sys
ok = re.compile(r"^[a-z_]{1,64}$")
def clean(v):
    return v if isinstance(v, str) and ok.match(v) else "none"
entry = {}
try:
    outer = json.load(open(sys.argv[1]))
    inner = outer.get("exec")
    if isinstance(inner, str):
        inner = json.loads(inner)
    for e in (inner or {}).get("plans") or []:
        if (e.get("proc") or {}).get("plan_id") == sys.argv[2]:
            entry = e
except (OSError, ValueError, AttributeError):
    pass
def cmp(a, b):
    a, b = entry.get(a), entry.get(b)
    if not isinstance(a, str) or not isinstance(b, str):
        return "none"
    return "same" if a == b else "differs"
print("boot-inventory:after-vs-step0=" + cmp("boot_inventory_after", "boot_inventory"))
print("boot-inventory:at-switch-vs-after=" + cmp("boot_inventory_at_switch", "boot_inventory_after"))
for k, name in (("boot_inventory_after_partial", "after-partial"),
                ("boot_inventory_at_switch_partial", "at-switch-partial")):
    print("boot-inventory:%s=%s" % (name, "true" if entry.get(k) is True else "false"))
for k, name in (("boot_inventory_after_unavailable", "after-unavailable"),
                ("boot_inventory_at_switch_unavailable", "at-switch-unavailable")):
    print("boot-inventory:%s=%s" % (name, clean(entry.get(k))))
PY
    while read -r m; do
        case $m in
            boot-inventory:*) observe phase "$1" path-present "$m" ;;
        esac
    done < "$OUT/plan-boot-inventory-$1.txt"
}

# Synthetic packages for /boot outside the snapshot. None of them
# is a kernel or runs update-initramfs or update-grub itself, and none
# changes a file of the distribution. What each one hits in the rules for
# /boot outside the snapshot:
#   kernel-like  name linux-image-* (class kernel) and files under /boot/
#                and /lib/modules/ in its .list (class boot_path)
#   hook         a file under /usr/share/initramfs-tools/ in its .list and
#                "activate-noawait update-initramfs" in its .triggers;
#                nothing under /boot or the other boot paths
SYNTH_KERNEL_LIKE_NAME=linux-image-0.0.0-pezatetest
SYNTH_KERNEL_LIKE_KVER=0.0.0-pezatetest
SYNTH_HOOK_NAME=pezate-test-initramfs-hook

# synth_add_hook <build dir> <name>: put a hook that adds nothing to the
# initramfs into the package, and the trigger real hook packages use.
# dpkg then runs the trigger that initramfs-tools is interested in
# ("interest-noawait update-initramfs" in initramfs-tools' own .triggers),
# that is update-initramfs -u, once at the end of the dpkg run. That
# rebuilds /boot/initrd.img-<newest kernel> for the real kernel of the
# image, with the image's own hooks plus this empty one: the initrd's
# contents are the same as before, but its sha256 changes (timestamps in
# the cpio), which is what gate 3 compares. The scenarios record it
# (BOOT_MARKS) rather than prevent it. Risk for the throwaway VM: the same
# as any systemd or udev update (a failing update-initramfs makes dpkg
# report an error and leaves the trigger pending; the old initrd is
# replaced only after a successful build).
synth_add_hook() {
    install -d -m 0755 "$1/usr/share/initramfs-tools/hooks"
    printf '#!/bin/sh\n# Synthetic initramfs hook for pezate scenario tests. Adds nothing.\nPREREQ=""\ncase "$1" in\n    prereqs) echo "$PREREQ"; exit 0 ;;\nesac\nexit 0\n' \
        > "$1/usr/share/initramfs-tools/hooks/$2"
    chmod 0755 "$1/usr/share/initramfs-tools/hooks/$2"
    printf 'activate-noawait update-initramfs\n' > "$1/DEBIAN/triggers"
    chmod 0644 "$1/DEBIAN/triggers"
}

# synth_kernel_like_deb <version>: a package named like a kernel image,
# with one small text file under /boot and one under
# /lib/modules/<SYNTH_KERNEL_LIKE_KVER>/. It is not a kernel: no vmlinuz
# or initrd.img name (update-grub's 10_linux would list a vmlinuz-*), no
# maintainer scripts, so nothing runs update-initramfs, update-grub or
# the /etc/kernel hooks, and the real kernel of the image is untouched.
synth_kernel_like_deb() {
    n=$SYNTH_KERNEL_LIKE_NAME
    d=$BASE/synth/build/$n-$1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/boot" "$d/lib/modules/$SYNTH_KERNEL_LIKE_KVER"
    printf 'synthetic file for pezate scenario tests, version %s; not a kernel\n' "$1" \
        > "$d/boot/pezate-test-kernel-like-$SYNTH_KERNEL_LIKE_KVER"
    printf 'synthetic file for pezate scenario tests, version %s; not a module\n' "$1" \
        > "$d/lib/modules/$SYNTH_KERNEL_LIKE_KVER/pezate-test-kernel-like"
    {
        echo "Package: $n"
        echo "Version: $1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package named like a kernel, for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/${n}_$1_all.deb" \
        > /dev/null || infra "cannot build synthetic package $n $1"
}

# synth_hook_deb <version>: SYNTH_HOOK_NAME with the empty hook and the
# trigger (synth_add_hook), nothing else of its own.
synth_hook_deb() {
    n=$SYNTH_HOOK_NAME
    d=$BASE/synth/build/$n-$1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/$n"
    printf '%s\n' "$1" > "$d/usr/share/$n/version"
    synth_add_hook "$d" "$n"
    {
        echo "Package: $n"
        echo "Version: $1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic initramfs hook for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/${n}_$1_all.deb" \
        > /dev/null || infra "cannot build synthetic package $n $1"
}

# The hook cases need the trigger to have someone interested in it.
need_initramfs_tools() {
    [ -x /usr/sbin/update-initramfs ] ||
        infra "image has no initramfs-tools; the hook would trigger nothing"
}

# TEST_REPO=synthetic-kernel-like: SYNTH_KERNEL_LIKE_NAME 1.0 is
# installed; the repository then offers 1.1.
synth_kernel_like() {
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_kernel_like_deb 1.0
    synth_kernel_like_deb 1.1
    synth_publish "$BASE/synth/${SYNTH_KERNEL_LIKE_NAME}_1.0_all.deb"
    apt-get install -y "$SYNTH_KERNEL_LIKE_NAME" > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install $SYNTH_KERNEL_LIKE_NAME 1.0"
    synth_publish "$BASE/synth/${SYNTH_KERNEL_LIKE_NAME}_1.1_all.deb"
    boot_baseline
}

# TEST_REPO=synthetic-initramfs-hook: SYNTH_HOOK_NAME 1.0, which
# already has the hook and the trigger, is installed (its trigger
# rebuilds the initrd once here, before the baseline); the repository
# then offers 1.1, the same with another version.
synth_initramfs_hook() {
    need_initramfs_tools
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_hook_deb 1.0
    synth_hook_deb 1.1
    synth_publish "$BASE/synth/${SYNTH_HOOK_NAME}_1.0_all.deb"
    apt-get install -y "$SYNTH_HOOK_NAME" > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install $SYNTH_HOOK_NAME 1.0"
    synth_publish "$BASE/synth/${SYNTH_HOOK_NAME}_1.1_all.deb"
    boot_baseline
}

# TEST_REPO=synthetic-hook-appears: like synthetic-unit-broken, but
# only 1.1 of scenario-synth-a has the hook and the trigger. 1.0's .list
# and .triggers have neither, so gate 1 cannot see it (the
# hole left to gate 3); the upgrade rebuilds the initrd and the broken
# service makes the plan roll back.
synth_hook_appears() {
    need_initramfs_tools
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_unit_deb 1.0 good
    synth_unit_deb 1.1 broken hook
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    systemctl is-active --quiet scenario-synth-a.service ||
        infra "scenario-synth-a.service 1.0 is not running"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
    boot_baseline
}

# BOOT_MARKS=yes: the sha256 of the initrd of the running kernel
# and a summary of /boot (names, sizes, sha256 of regular files; /boot/efi
# left out) when prepare is done, and in every recorded phase the markers
#   boot:initrd-same-as-prepare | boot:initrd-changed-since-prepare
#   boot:tree-same-as-prepare   | boot:tree-changed-since-prepare
# This is the test's own look, not gate 3's: it shows whether /boot
# changed, so a gate 3 verdict can be checked against it.
boot_summary() {
    initrd=/boot/initrd.img-$(uname -r)
    if [ -f "$initrd" ]; then
        sha256sum < "$initrd" | cut -d ' ' -f 1 > "$1.initrd"
    else
        echo none > "$1.initrd"
    fi
    (cd /boot && find . -path ./efi -prune -o -print 2>/dev/null | LC_ALL=C sort |
        while read -r f; do
            if [ -f "$f" ] && [ ! -L "$f" ]; then
                printf '%s %s %s\n' "$f" "$(stat -c %s -- "$f")" "$(sha256sum < "$f" | cut -d ' ' -f 1)"
            else
                printf '%s %s\n' "$f" "$(stat -c %F -- "$f")"
            fi
        done) > "$1.tree" || true
}
boot_baseline() {
    [ "$(conf_opt BOOT_MARKS)" = yes ] || return 0
    boot_summary "$OUT/boot-prepare"
}
record_boot() {
    [ "$(conf_opt BOOT_MARKS)" = yes ] || return 0
    [ -f "$OUT/boot-prepare.initrd" ] || return 0
    boot_summary "$OUT/boot-$1"
    if cmp -s "$OUT/boot-prepare.initrd" "$OUT/boot-$1.initrd"; then
        observe phase "$1" path-present boot:initrd-same-as-prepare
    else
        observe phase "$1" path-present boot:initrd-changed-since-prepare
    fi
    if cmp -s "$OUT/boot-prepare.tree" "$OUT/boot-$1.tree"; then
        observe phase "$1" path-present boot:tree-same-as-prepare
    else
        observe phase "$1" path-present boot:tree-changed-since-prepare
    fi
}

# SCENARIO_UNITS: colon-separated unit files of the case
# (scenario-*.service, no package ships them), put in
# /etc/systemd/system in prepare, for unit steps that need units of
# their own: one that reloads, one that conflicts with another, one that
# is slow to start. SCENARIO_UNITS_START lists those started in prepare
# (each must then be active). The files are copied to the results.
put_scenario_units() {
    units=$(conf_opt SCENARIO_UNITS)
    [ -n "$units" ] || return 0
    for u in $(echo "$units" | tr ':' ' '); do
        case $u in
            scenario-*.service) ;;
            *) infra "SCENARIO_UNITS: not a scenario-*.service name: $u" ;;
        esac
        [ -f "$CASE/$u" ] || infra "no unit file $u in the case"
        install -m 0644 "$CASE/$u" "/etc/systemd/system/$u" || infra "cannot place $u"
        cp "$CASE/$u" "$OUT/unit-$u"
    done
    systemctl daemon-reload || infra "daemon-reload failed"
    for u in $(conf_opt SCENARIO_UNITS_START | tr ':' ' '); do
        systemctl start "$u" > /dev/null 2>&1 && systemctl is-active --quiet "$u" ||
            infra "$u did not start"
    done
}

# record_watch <phase>: WATCH_UNITS (colon-separated) records
# each unit's ActiveState as unit-state:<unit>=<state> (and unit-active
# when active); WATCH_JOBS=yes records systemd's job queue as
# job:<unit>:<type> (the listing goes to jobs-<phase>.txt);
# AUDIT_COUNT (colon-separated event kinds) records how often each is in
# the executor's audit log, as audit-count:<kind>=<n>.
record_watch() {
    for u in $(conf_opt WATCH_UNITS | tr ':' ' '); do
        st=$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)
        case $st in '' | *[!a-z-]*) st=unknown ;; esac
        observe phase "$1" path-present "unit-state:$u=$st"
        [ "$st" != active ] || observe phase "$1" unit-active "$u"
    done
    if [ "$(conf_opt WATCH_JOBS)" = yes ]; then
        systemctl list-jobs --no-legend --no-pager > "$OUT/jobs-$1.txt" 2>&1 || true
        awk '$1 ~ /^[0-9]+$/ {print $2 ":" $3}' "$OUT/jobs-$1.txt" | while read -r j; do
            case $j in *[!A-Za-z0-9@._:-]* | '') continue ;; esac
            observe phase "$1" path-present "job:$j"
        done
    fi
    for k in $(conf_opt AUDIT_COUNT | tr ':' ' '); do
        case $k in *[!a-z_]*) infra "AUDIT_COUNT: bad event kind: $k" ;; esac
        n=$(python3 -I -c '
import json, sys
n = 0
try:
    for line in open(sys.argv[1]):
        if line.strip() and json.loads(line).get("event") == sys.argv[2]:
            n += 1
except OSError:
    pass
print(n)' /var/log/pezate-exec/audit.jsonl "$k")
        observe phase "$1" path-present "audit-count:$k=$n"
    done
}

# The btrfs program, also when TAMPER=hide-btrfs moved it aside, so the
# guest can still read the default subvolume for the results.
btrfs_bin() {
    for b in /usr/bin/btrfs /usr/sbin/btrfs "$BASE/hidden/_usr_bin_btrfs" "$BASE/hidden/_usr_sbin_btrfs"; do
        if [ -x "$b" ]; then
            printf '%s\n' "$b"
            return 0
        fi
    done
    return 1
}

# The run's results live in /var/tmp, inside the root subvolume, so a
# rollback and reboot would take them back to the snapshot (step 0) and
# lose what was recorded after it. Before such a reboot they are copied
# to /var/log, a subvolume of its own in the ub24-btrfs image,
# and put back after it.
# KEEP_ACROSS_ROLLBACK=top-level (h13) is for an image whose /var/log
# is not mounted from a subvolume of its own: see h13_keep_out.
KEEP=/var/log/pezate-scenario-keep
keep_out() {
    if [ "$(conf_opt KEEP_ACROSS_ROLLBACK)" = top-level ] && ! h13_var_log_mounted; then
        h13_keep_out
        return 0
    fi
    rm -rf "$KEEP"
    cp -a "$OUT" "$KEEP" || infra "cannot keep the results across the reboot"
}
restore_out() {
    if [ ! -d "$KEEP" ]; then
        [ "$(conf_opt KEEP_ACROSS_ROLLBACK)" != top-level ] || h13_restore_out
        return 0
    fi
    rm -rf "$OUT"
    cp -a "$KEEP" "$OUT" || { echo "infra: cannot put the kept results back" >&2; exit 2; }
    rm -rf "$KEEP"
}

# SUBVOL_MARKS=yes (S91): markers about the default subvolume, for
# record_phase. Relations are worked out here because the IDs differ
# from run to run; the fixed facts of a fresh image (ID 256, /@) are
# recorded as they are.
#   step0:recorded | step0:none        the executor's audit log has this
#                                      plan's snapshot_recorded with
#                                      default_subvol_id and _path
#   step0:id=<n>, step0:path=<p>       what step 0 recorded for this plan,
#                                      as that audit event says
#   step0:path-hashed                  the event gives the path only as
#                                      default_subvol_path_hash
#   step0:state-recorded | step0:state-none
#   step0:state-id=<n>, step0:state-path=<p>
#                                      the same, from the executor's
#                                      state (a cross-check only)
#   step0:state-matches-audit | step0:state-differs-from-audit
#                                      both recorded: do they agree
#   step0:kind=plain | step0:kind=snapshot   the path is a snapper snapshot
#   step0:matches-root-mount | step0:differs-from-root-mount
#                                      against / in this boot's mountinfo
#   default:same-as-step0 | default:differs-from-step0
#   default:is-rollback-new-default    the default is the snapshot number
#                                      of the last rollback_result's
#                                      new_default
#   root:is-default                    / is mounted from the default
#   helper:<code>                      the last pezate-rollback journal line
#   helper:detail=<detail>             its detail, when it has one
#   helper:exit-status=<n>             the helper unit's ExecMainStatus,
#                                      once its process ran
#   helper:default-before-<subvolume|snapshot>
#   helper:default-before-id-matches-step0
#   helper:new-default-id-is-default
record_subvol() {
    [ "$(conf_opt SUBVOL_MARKS)" = yes ] || return 0
    gd=""
    if b=$(btrfs_bin); then
        gd=$("$b" subvolume get-default / 2>/dev/null | head -n 1) || gd=""
    fi
    journalctl -u "pezate-rollback@$PLAN_ID.service" --no-pager -o cat \
        > "$OUT/rollback-helper-$1.txt" 2>&1 || true
    python3 -I - "$PLAN_ID" "$gd" "$OUT/rollback-helper-$1.txt" "$OUT/plan.json" <<'PY' > "$OUT/subvol-$1.txt" || infra "cannot read the subvolume facts"
import json, re, sys
plan_id, gd, helper, plan_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
out = []
def snap_no(path):
    m = re.search(r"(?:^|/)\.?snapshots/([0-9]+)/snapshot$", path or "")
    return int(m.group(1)) if m else None
# The executor's state (outer file, then the executor's own state as a
# JSON string or object): this plan's step-0 record, kept only as a
# cross-check, and its plan hash, which names the plan in the audit log.
st_id = st_path = st_hash = None
try:
    outer = json.load(open("/var/lib/pezate-exec/state.json"))
    inner = outer.get("exec")
    if isinstance(inner, str):
        inner = json.loads(inner)
    for e in (inner or {}).get("plans") or []:
        if (e.get("proc") or {}).get("plan_id") == plan_id:
            st_id, st_path = e.get("default_subvol_id"), e.get("default_subvol_path")
            st_hash = e.get("plan_hash")
except (OSError, ValueError, AttributeError):
    pass
# The plan hash as pezate show gave it, else the state's.
try:
    own_hash = json.load(open(plan_json)).get("plan_hash")
except (OSError, ValueError, AttributeError):
    own_hash = None
if not isinstance(own_hash, str):
    own_hash = st_hash if isinstance(st_hash, str) else None
# What step 0 recorded, from the executor's audit log: the last
# snapshot_recorded event for this plan's hash.
rec_id = rec_path = None
hashed = False
try:
    for line in open("/var/log/pezate-exec/audit.jsonl", errors="replace"):
        if not line.strip():
            continue
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict) or j.get("event") != "snapshot_recorded":
            continue
        d = j.get("data") if isinstance(j.get("data"), dict) else {}
        if own_hash is None or d.get("plan_hash") != own_hash:
            continue
        rec_id, rec_path = d.get("default_subvol_id"), d.get("default_subvol_path")
        hashed = isinstance(d.get("default_subvol_path_hash"), str)
except OSError:
    pass
if isinstance(rec_id, int) and not isinstance(rec_id, bool) and isinstance(rec_path, str):
    out += ["step0:recorded", "step0:id=%d" % rec_id, "step0:path=%s" % rec_path,
            "step0:kind=%s" % ("snapshot" if snap_no(rec_path) is not None else "plain")]
else:
    out.append("step0:none")
    if hashed:
        out.append("step0:path-hashed")
    rec_id = rec_path = None
if isinstance(st_id, int) and not isinstance(st_id, bool) and isinstance(st_path, str):
    out += ["step0:state-recorded", "step0:state-id=%d" % st_id,
            "step0:state-path=%s" % st_path]
    if rec_id is not None:
        same = st_id == rec_id and st_path == rec_path
        out.append("step0:state-matches-audit" if same else "step0:state-differs-from-audit")
else:
    out.append("step0:state-none")
# / in this boot's mount table: the last btrfs line for /.
root_id = root_path = None
for line in open("/proc/self/mountinfo"):
    f = line.split()
    if len(f) < 5 or f[4] != "/" or " - " not in line:
        continue
    after = line.split(" - ", 1)[1].split()
    if len(after) < 3 or after[0] != "btrfs":
        continue
    opts = dict(o.split("=", 1) for o in after[2].split(",") if "=" in o)
    if opts.get("subvolid", "").isdigit():
        root_id, root_path = int(opts["subvolid"]), opts.get("subvol")
if rec_id is not None and root_id is not None:
    same = rec_id == root_id and rec_path == root_path
    out.append("step0:matches-root-mount" if same else "step0:differs-from-root-mount")
# The default, as btrfs prints it.
m = re.match(r"^ID ([0-9]+) gen [0-9]+ top level [0-9]+ path (\S+)$", gd.strip())
def_id = int(m.group(1)) if m else None
def_path = m.group(2) if m else None
if m is None and re.match(r"^ID 5 \(FS_TREE\)$", gd.strip()):
    # The top level as default (form A) prints no path.
    def_id, def_path = 5, "/"
if def_id is not None and rec_id is not None:
    out.append("default:same-as-step0" if def_id == rec_id else "default:differs-from-step0")
if def_id is not None and def_id == root_id:
    out.append("root:is-default")
# The last rollback_result's new_default (a snapper snapshot number).
new_default = None
try:
    for line in open("/var/log/pezate-exec/audit.jsonl"):
        if line.strip():
            j = json.loads(line)
            if j.get("event") == "rollback_result":
                new_default = (j.get("data") or {}).get("new_default")
except (OSError, ValueError):
    pass
if isinstance(new_default, int) and snap_no(def_path) == new_default:
    out.append("default:is-rollback-new-default")
# The helper's own journal line, the last one for this plan.
last = None
for line in open(helper, errors="replace"):
    if "pezate-rollback code=" in line:
        last = line
if last:
    kv = dict(re.findall(r"([a-z_]+)=(\"[^\"]*\"|\S+)", last))
    out.append("helper:%s" % kv.get("code", "none"))
    if kv.get("detail"):
        out.append("helper:detail=%s" % kv["detail"])
    if kv.get("default_before") == "subvolume":
        out.append("helper:default-before-subvolume")
    elif kv.get("default_before", "").startswith("snapshot:"):
        out.append("helper:default-before-snapshot")
    if rec_id is not None and kv.get("default_before_id") == str(rec_id):
        out.append("helper:default-before-id-matches-step0")
    if def_id is not None and kv.get("new_default_id") == str(def_id):
        out.append("helper:new-default-id-is-default")
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/subvol-$1.txt"
    # The helper's exit status as systemd keeps it for the unit (a failed
    # oneshot stays loaded), only once its main process started.
    u=$OUT/rollback-unit-$1.txt
    systemctl show "pezate-rollback@$PLAN_ID.service" -p Result -p ExecMainStatus \
        -p ExecMainStartTimestampMonotonic > "$u" 2>&1 || true
    ran=$(sed -n 's/^ExecMainStartTimestampMonotonic=\([0-9]*\)$/\1/p' "$u")
    st=$(sed -n 's/^ExecMainStatus=\([0-9]*\)$/\1/p' "$u")
    if [ -n "$ran" ] && [ "$ran" != 0 ] && [ -n "$st" ]; then
        observe phase "$1" path-present "helper:exit-status=$st"
    fi
}

# PRE_REMOVE=<package> (k13): start from a machine without the package, so
# installing pezate shows what apt pulls in for pezate's Depends. The VM
# has no outside network and the image keeps no downloaded .deb files
# (it is built with apt-get clean), so before the purge the package is
# rebuilt in this VM from what dpkg installed: its files, its control
# fields and its maintainer scripts, unchanged, with the version suffix
# +pezaterepack1. The suffix makes the rebuild the only candidate, so apt
# never tries the unreachable archive for the same version. The rebuild
# is served from a repository signed with a key made here and never
# leaves the VM (it is not in out/). Packages that depend on it (on
# Ubuntu: packagekit-tools, software-properties-common and the
# ubuntu-server metapackage) are purged with it when they are named in
# PRE_REMOVE_ALSO (comma-separated); anything else apt would purge is an
# infrastructure error. They are not rebuilt and stay removed: apt
# preferences give them priority -1, so nothing on the box but pezate
# wants the package when pezate is installed, and apt cannot pick them
# from the unreachable archive either.
REPACK_SUFFIX=+pezaterepack1
PRE_DIR=$BASE/preremove
# Units whose enabled state is recorded before and after the install.
PK_UNITS="packagekit.service packagekit-offline-update.service unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer"

# record_pk_state <phase> <tag>: the unit files, timers, enabled units,
# installed packages and PackageKit's polkit actions, into *-<tag>.txt,
# and "is-enabled:<unit>:<state>" for each of PK_UNITS.
record_pk_state() {
    systemctl list-unit-files --no-pager 'packagekit*' > "$OUT/unit-files-packagekit-$2.txt" 2>&1 || true
    systemctl list-timers --all --no-pager > "$OUT/timers-$2.txt" 2>&1 || true
    systemctl list-unit-files --no-pager --no-legend --plain --state=enabled,enabled-runtime 2>/dev/null |
        awk '{print $1}' | LC_ALL=C sort > "$OUT/enabled-units-$2.txt" || true
    dpkg-query -W -f='${binary:Package} ${Version}\n' | LC_ALL=C sort > "$OUT/dpkg-$2.txt" ||
        infra "cannot list the installed packages"
    : > "$OUT/is-enabled-$2.txt"
    for u in $PK_UNITS; do
        v=$(systemctl is-enabled "$u" 2>/dev/null | head -n 1 || true)
        case $v in
            '') v=none ;;
            *[!a-z-]*) v=other ;;
        esac
        printf '%s %s\n' "$u" "$v" >> "$OUT/is-enabled-$2.txt"
        observe phase "$1" path-present "is-enabled:$u:$v"
    done
    if command -v pkaction > /dev/null 2>&1; then
        pkaction 2>/dev/null | grep -i packagekit > "$OUT/pkaction-packagekit-$2.txt" || true
        while IFS= read -r a; do
            pkaction --verbose --action-id "$a" 2>&1 || true
        done < "$OUT/pkaction-packagekit-$2.txt" > "$OUT/pkaction-packagekit-verbose-$2.txt"
    else
        observe phase "$1" path-present "pkaction-missing"
    fi
}

# is_below <dir> <file>: some line of <file> is a path below <dir>.
is_below() {
    awk -v p="$1/" 'index($0, p) == 1 { f = 1; exit } END { exit !f }' "$2"
}

# repack_installed <package>: rebuild an installed package from the dpkg
# database into $PRE_DIR/repo, as described above.
repack_installed() {
    d=$PRE_DIR/build/$1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN"
    dpkg-query -L "$1" | sed -n 's|^/||p' | grep -vx -e '' -e '\.' > "$PRE_DIR/$1.all" ||
        infra "dpkg lists no files of $1"
    : > "$PRE_DIR/$1.list"
    : > "$OUT/pre-remove-missing-$1.txt"
    while IFS= read -r f; do
        if [ -L "/$f" ] && [ -d "/$f" ] && is_below "$f" "$PRE_DIR/$1.all"; then
            # A directory of the package that the system turned into a
            # link to a directory (merged /usr): ship it as a directory,
            # never as a link over the system's own.
            install -d -m 0755 "$d/$f"
        elif [ -e "/$f" ] || [ -L "/$f" ]; then
            printf '%s\n' "$f" >> "$PRE_DIR/$1.list"
        else
            printf '/%s\n' "$f" >> "$OUT/pre-remove-missing-$1.txt"
        fi
    done < "$PRE_DIR/$1.all"
    [ -s "$PRE_DIR/$1.list" ] || infra "no installed file of $1 is there"
    tar -C / --no-recursion --verbatim-files-from -T "$PRE_DIR/$1.list" \
        -cf "$PRE_DIR/$1.tar" || infra "cannot copy the installed files of $1"
    tar -C "$d" -xpf "$PRE_DIR/$1.tar" || infra "cannot unpack the installed files of $1"
    dpkg-query -s "$1" | awk -v suf="$REPACK_SUFFIX" '
        /^[^ \t]/ { skip = ($0 ~ /^(Status|Config-Version|Conffiles):/) }
        skip || /^$/ { next }
        /^Version: / { print $0 suf; next }
        { print }' > "$d/DEBIAN/control" || infra "cannot read the control fields of $1"
    for c in $(dpkg-query --control-list "$1"); do
        case $c in
            *[!A-Za-z0-9._-]*) infra "odd control file name in $1: $c" ;;
        esac
        dpkg-query --control-show "$1" "$c" > "$d/DEBIAN/$c" ||
            infra "cannot read the control file $c of $1"
        case $c in
            preinst | postinst | prerm | postrm | config) chmod 0755 "$d/DEBIAN/$c" ;;
            *) chmod 0644 "$d/DEBIAN/$c" ;;
        esac
    done
    # A conffile removed by hand cannot be shipped; keep the rest.
    if [ -f "$d/DEBIAN/conffiles" ]; then
        while IFS= read -r l; do
            if [ -e "$d${l##* }" ]; then
                printf '%s\n' "$l"
            fi
        done < "$d/DEBIAN/conffiles" > "$PRE_DIR/$1.conffiles"
        cp "$PRE_DIR/$1.conffiles" "$d/DEBIAN/conffiles"
    fi
    dpkg-deb --build "$d" "$PRE_DIR/repo/" > "$OUT/pre-remove-build-$1.txt" 2>&1 ||
        infra "cannot rebuild $1"
}

pre_remove_package() {
    p=$(conf_opt PRE_REMOVE)
    [ -n "$p" ] || return 0
    case $p in
        *[!a-z0-9.+-]*) infra "PRE_REMOVE is not a package name: $p" ;;
    esac
    case $(dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null || true) in
        ii*) ;;
        *) infra "PRE_REMOVE: $p is not installed in the image" ;;
    esac
    record_pk_state before_pre_remove image
    apt-get purge --simulate "$p" > "$OUT/pre-remove-simulate.txt" 2>&1 ||
        infra "cannot simulate purging $p"
    gone=$(sed -n -e 's/^Purg \([^ :]*\).*/\1/p' -e 's/^Remv \([^ :]*\).*/\1/p' "$OUT/pre-remove-simulate.txt" |
        LC_ALL=C sort -u)
    printf '%s\n' "$gone" | grep -qx -e "$p" || infra "apt would not purge $p"
    # PRE_REMOVE_ALSO: the only other packages that may go with it.
    also=$(sed -n 's/^PRE_REMOVE_ALSO=\([a-z0-9.+,-]*\)$/\1/p' "$CASE/scenario.env" | tail -n 1 | tr ',' ' ')
    co=$(printf '%s\n' "$gone" | grep -vx -e "$p" || true)
    other=
    for q in $co; do
        case " $also " in
            *" $q "*) ;;
            *) other="$other $q" ;;
        esac
    done
    [ -z "$other" ] || infra "purging $p would also remove:$other"
    # shellcheck disable=SC2086
    printf '%s\n' $co > "$OUT/pre-remove-also.txt"

    rm -rf "$PRE_DIR"
    install -d -m 0755 "$PRE_DIR" "$PRE_DIR/build" "$PRE_DIR/repo"
    repack_installed "$p"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get purge -y "$p" $co > "$OUT/pre-remove.txt" 2>&1 ||
        infra "cannot purge $p"
    for q in "$p" $co; do
        case $(dpkg-query -W -f='${db:Status-Status}' "$q" 2>/dev/null || true) in
            '' | not-installed) ;;
            *) infra "$q is still there after purging $p" ;;
        esac
    done
    # Keep the packages purged with it out of every later install.
    if [ -n "$co" ]; then
        # shellcheck disable=SC2086
        printf 'Package: %s\nPin: version *\nPin-Priority: -1\n' "$(echo $co)" \
            > /etc/apt/preferences.d/pezate-scenario-preremove
        cp /etc/apt/preferences.d/pezate-scenario-preremove "$OUT/pre-remove-preferences.txt"
    fi

    r=$PRE_DIR/repo
    g=$PRE_DIR/gnupg
    install -d -m 0700 "$g"
    (
        cd "$r"
        apt-ftparchive packages . > Packages
        apt-ftparchive release . > Release
    ) || infra "cannot index the rebuilt $p"
    GNUPGHOME=$g gpg --batch --quiet --passphrase '' \
        --quick-gen-key pezate-scenario-preremove ed25519 sign never ||
        infra "cannot make the signing key for the rebuilt $p"
    GNUPGHOME=$g gpg --batch --quiet --yes --clearsign \
        -o "$r/InRelease" "$r/Release" || infra "cannot sign the rebuilt $p"
    install -d -m 0755 /etc/apt/keyrings
    GNUPGHOME=$g gpg --batch --quiet --yes --export \
        -o /etc/apt/keyrings/pezate-scenario-preremove.gpg pezate-scenario-preremove
    printf 'Types: deb\nURIs: file:%s\nSuites: ./\nSigned-By: %s\n' \
        "$r" /etc/apt/keyrings/pezate-scenario-preremove.gpg \
        > /etc/apt/sources.list.d/pezate-scenario-preremove.sources
    apt-get update > "$OUT/apt-update-preremove.txt" 2>&1 ||
        infra "apt-get update for the rebuilt $p failed"
    apt-cache policy "$p" > "$OUT/pre-remove-policy.txt" 2>&1 || true
    grep -q "Candidate: .*$REPACK_SUFFIX\$" "$OUT/pre-remove-policy.txt" ||
        infra "apt does not offer the rebuilt $p"
    for q in $co; do
        apt-cache policy "$q" > "$PRE_DIR/policy-$q.txt" 2>&1 || true
        grep -q 'Candidate: (none)' "$PRE_DIR/policy-$q.txt" ||
            infra "apt still offers $q, purged with $p"
    done

    record_pk_state after_pre_remove before-install
    observe phase after_pre_remove path-present "pre-removed:$p"
    for q in $co; do
        observe phase after_pre_remove path-present "pre-removed-also:$q"
    done
}

# Right after pezate is installed (PRE_REMOVE): what apt pulled in, and
# which units the install enabled. Markers in after_install:
# pulled-in:<pkg> (newly installed, not one of pezate's own packages),
# upgraded:<pkg>, auto-installed:<PRE_REMOVE>, repacked-installed:<PRE_REMOVE>
# (the version installed is the rebuild), still-removed:<pkg> and
# came-back:<pkg> (of PRE_REMOVE_ALSO), new-enabled-own:<unit>
# (a unit of pezate's packages), new-enabled-timer:<timer> and
# new-enabled-unit:<unit> (any other), is-enabled-changed:<unit> (of
# PK_UNITS), pkaction-packagekit-differs-from-image.
record_pulled_in() {
    p=$(conf_opt PRE_REMOVE)
    [ -n "$p" ] || return 0
    record_pk_state after_install after-install
    own=$(for f in "$BASE"/dist/*.deb; do dpkg-deb -f "$f" Package; done | LC_ALL=C sort -u)
    LC_ALL=C comm -13 "$OUT/dpkg-before-install.txt" "$OUT/dpkg-after-install.txt" > "$OUT/pulled-in.txt"
    while read -r n _; do
        n=${n%%:*}
        if printf '%s\n' "$own" | grep -qx -- "$n"; then
            continue
        fi
        if awk -v n="$n" '{ sub(/:.*/, "", $1) } $1 == n { f = 1 } END { exit !f }' "$OUT/dpkg-before-install.txt"; then
            observe phase after_install path-present "upgraded:$n"
        else
            observe phase after_install path-present "pulled-in:$n"
        fi
    done < "$OUT/pulled-in.txt"
    if apt-mark showauto 2>/dev/null | grep -qx -- "$p"; then
        observe phase after_install path-present "auto-installed:$p"
    fi
    case $(dpkg-query -W -f='${Version}' "$p" 2>/dev/null || true) in
        *"$REPACK_SUFFIX") observe phase after_install path-present "repacked-installed:$p" ;;
    esac
    if [ -f "$OUT/pre-remove-also.txt" ]; then
        while read -r q; do
            [ -n "$q" ] || continue
            case $(dpkg-query -W -f='${db:Status-Status}' "$q" 2>/dev/null || true) in
                '' | not-installed) observe phase after_install path-present "still-removed:$q" ;;
                *) observe phase after_install path-present "came-back:$q" ;;
            esac
        done < "$OUT/pre-remove-also.txt"
    fi
    if systemctl is-active --quiet packagekit.service; then
        observe phase after_install unit-active packagekit.service
    fi
    LC_ALL=C comm -13 "$OUT/enabled-units-before-install.txt" "$OUT/enabled-units-after-install.txt" \
        > "$OUT/enabled-units-new.txt"
    # shellcheck disable=SC2086
    dpkg-query -L $own > "$PRE_DIR/own-files.txt" 2>/dev/null || true
    while read -r u; do
        if grep -qF -- "/systemd/system/$u" "$PRE_DIR/own-files.txt"; then
            observe phase after_install path-present "new-enabled-own:$u"
        else
            case $u in
                *.timer) observe phase after_install path-present "new-enabled-timer:$u" ;;
                *) observe phase after_install path-present "new-enabled-unit:$u" ;;
            esac
        fi
    done < "$OUT/enabled-units-new.txt"
    while read -r u v; do
        w=$(awk -v u="$u" '$1 == u { print $2 }' "$OUT/is-enabled-after-install.txt")
        if [ "$v" != "$w" ]; then
            observe phase after_install path-present "is-enabled-changed:$u"
        fi
    done < "$OUT/is-enabled-before-install.txt"
    if [ -f "$OUT/pkaction-packagekit-verbose-image.txt" ] &&
        ! cmp -s "$OUT/pkaction-packagekit-verbose-image.txt" "$OUT/pkaction-packagekit-verbose-after-install.txt"; then
        observe phase after_install path-present "pkaction-packagekit-differs-from-image"
    fi
}

# After pezate-config-apply (PRE_REMOVE): copies of pezate's polkit rules
# (polkit-rule-<usr|etc>-<name>), the rules files that name PackageKit,
# and an unattended-upgrade dry run while nothing holds the apt and dpkg
# locks, recorded only. Markers in after_setup:
# polkit-rule-mentions-packagekit:<path>, uu-dry-run-exit:<code>,
# packagekitd-running-at-uu-dry-run, uu-dry-run-changed-packages,
# unattended-upgrade-missing.
record_setup_facts() {
    [ -n "$(conf_opt PRE_REMOVE)" ] || return 0
    for f in /usr/share/polkit-1/rules.d/*pezate* /etc/polkit-1/rules.d/*pezate*; do
        [ -f "$f" ] || continue
        case $f in
            /etc/*) t=etc ;;
            *) t=usr ;;
        esac
        cp "$f" "$OUT/polkit-rule-$t-${f##*/}"
    done
    grep -r -l -i packagekit /usr/share/polkit-1/rules.d /etc/polkit-1/rules.d 2>/dev/null |
        LC_ALL=C sort > "$OUT/polkit-rules-packagekit.txt" || true
    while IFS= read -r f; do
        observe phase after_setup path-present "polkit-rule-mentions-packagekit:$f"
    done < "$OUT/polkit-rules-packagekit.txt"

    if ! command -v unattended-upgrade > /dev/null 2>&1; then
        observe phase after_setup path-present "unattended-upgrade-missing"
        return 0
    fi
    w=0
    while command -v fuser > /dev/null 2>&1 &&
        fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock \
            /var/lib/apt/lists/lock /var/cache/apt/archives/lock > /dev/null 2>&1; do
        [ "$w" -lt 60 ] || break
        sleep 1
        w=$((w + 1))
    done
    if pgrep -x packagekitd > /dev/null 2>&1; then
        observe phase after_setup path-present "packagekitd-running-at-uu-dry-run"
    fi
    dpkg-query -W -f='${binary:Package} ${Version}\n' | LC_ALL=C sort > "$PRE_DIR/dpkg-before-uu.txt" || true
    rc=0
    timeout 300 unattended-upgrade --dry-run --debug > "$OUT/uu-dry-run.txt" 2>&1 || rc=$?
    observe phase after_setup path-present "uu-dry-run-exit:$rc"
    dpkg-query -W -f='${binary:Package} ${Version}\n' | LC_ALL=C sort > "$PRE_DIR/dpkg-after-uu.txt" || true
    if ! cmp -s "$PRE_DIR/dpkg-before-uu.txt" "$PRE_DIR/dpkg-after-uu.txt"; then
        observe phase after_setup path-present "uu-dry-run-changed-packages"
    fi
}

# Hardening probes (h.. scenarios) tighten one setting of a shipped unit
# with a test-only drop-in, to learn on a VM whether the unit still works.
# The hashes above are taken first, so the shipped files are on record
# unchanged; the drop-in is copied to the results.
apply_probe_dropin() {
    unit=$(conf_opt UNIT_DROPIN)
    [ -n "$unit" ] || return 0
    [ -f "$CASE/dropin.conf" ] || infra "UNIT_DROPIN set but no dropin.conf"
    install -d -m 0755 "/etc/systemd/system/$unit.d"
    install -m 0644 "$CASE/dropin.conf" "/etc/systemd/system/$unit.d/50-scenario-probe.conf"
    cp "$CASE/dropin.conf" "$OUT/dropin.conf"
    systemctl daemon-reload || infra "daemon-reload failed"
}

# The scenario's configuration and signing key in /etc/pezate, and the
# directories file steps write below (MAKE_DIRS, colon-separated; v03).
put_config() {
    for d in $(conf_opt MAKE_DIRS | tr ':' ' '); do
        install -d -m 0755 "$d" || infra "cannot make $d"
    done
    install -d -m 0755 /etc/pezate /etc/pezate/signers.d
    install -m 0644 "$CASE/pezate.toml" /etc/pezate/pezate.toml
    # AI_KEY=real: the runner's endpoint host in place of the placeholder
    # host under .invalid (lib/real_ai_guest.sh, ra_endpoint_place).
    if [ "$(conf_opt AI_KEY)" = real ]; then
        ra_endpoint_place
    fi
    rm -f "$KEY" "$KEY.pub"
    ( umask 077 && printf '%s\n' "$KEY_PASSPHRASE" > "$KEY_PASS_FILE" )
    # KEY_PASSPHRASE=none (k59): the key without a passphrase, which pezate
    # must refuse; the case adds one itself.
    if [ "$(conf_opt KEY_PASSPHRASE)" = none ]; then
        ssh-keygen -q -t ed25519 -N '' -C scenario -f "$KEY"
    else
        ssh-keygen -q -t ed25519 -N "$KEY_PASSPHRASE" -C scenario -f "$KEY"
    fi
    install -m 0644 "$KEY.pub" /etc/pezate/signers.d/scenario.pub
    # The public keys by label, so the audit log's fingerprints can be
    # named (signers_marks, d73).
    install -d -m 0700 "$SIGNER_PUBS"
    cp "$KEY.pub" "$SIGNER_PUBS/scenario.pub"
    # EXTRA_SIGNER=yes (d73): a second approver's key, extra.pub, in
    # signers.d from the start, so removing scenario.pub leaves the
    # directory with a key in it. Its private half is not kept.
    if [ "$(conf_opt EXTRA_SIGNER)" = yes ]; then
        rm -f "$BASE/extra-key" "$BASE/extra-key.pub"
        ssh-keygen -q -t ed25519 -N '' -C extra -f "$BASE/extra-key"
        install -m 0644 "$BASE/extra-key.pub" /etc/pezate/signers.d/extra.pub
        cp "$BASE/extra-key.pub" "$SIGNER_PUBS/extra.pub"
        rm -f "$BASE/extra-key"
    fi
}

# The stock Ubuntu 24.04 server installer (image ub24-server-inst, form
# A: / is the btrfs top level) has /swap.img active in /, no snapper
# configuration and no subvolume of its own for the executor's state or
# /var/log. btrfs refuses a snapshot of a subvolume that holds an active
# swap file ("source subvolume contains an active swapfile"), so step 0
# cannot work there (h14). These keys make such a host ready the way an
# administrator would, before pezate is installed (s93).
#
# SWAP_SETUP=move-to-subvolume: move the swap file into a nested
# subvolume /swap, which a snapshot of / does not contain. Each step is
# recorded in after_prepare as swap-move:<step> (its output goes to
# swap-move.txt); a step that fails is an infrastructure error. Changes
# /etc/fstab, which is fine only in a throwaway VM.
SWAP_OLD=/swap.img
SWAP_NEW=/swap/swapfile
swap_active() {
    swapon --show=NAME --noheadings 2>/dev/null | awk '{print $1}' | grep -qxF -- "$1"
}
swap_move() {
    sm() { observe phase after_prepare path-present "swap-move:$1"; }
    log=$OUT/swap-move.txt
    swapon --show=NAME,TYPE,SIZE --noheadings > "$OUT/swapon-before-move.txt" 2>&1 || true
    cp /etc/fstab "$OUT/fstab-before-move.txt" 2>/dev/null || true
    swap_active "$SWAP_OLD" || infra "SWAP_SETUP: $SWAP_OLD is not an active swap here"
    sm old-active
    b=$(btrfs_bin) || infra "SWAP_SETUP: no btrfs program"
    [ ! -e /swap ] || infra "SWAP_SETUP: /swap exists already"
    echo "# btrfs subvolume create /swap" >> "$log"
    "$b" subvolume create /swap >> "$log" 2>&1 || infra "SWAP_SETUP: cannot make the subvolume /swap"
    sm subvolume-created
    # btrfs-progs 6.1 and later make a swap file in one step (no copy on
    # write, preallocated, 0600, mkswap). Otherwise the manual way.
    echo "# btrfs filesystem mkswapfile --size 1g $SWAP_NEW" >> "$log"
    if "$b" filesystem mkswapfile --size 1g "$SWAP_NEW" >> "$log" 2>&1; then
        sm made-with-mkswapfile
    else
        rm -f "$SWAP_NEW"
        echo "# truncate, chattr +C, fallocate, mkswap" >> "$log"
        { truncate -s 0 "$SWAP_NEW" && chattr +C "$SWAP_NEW" &&
            fallocate -l 1G "$SWAP_NEW" && chmod 0600 "$SWAP_NEW" &&
            mkswap "$SWAP_NEW"; } >> "$log" 2>&1 || infra "SWAP_SETUP: cannot make $SWAP_NEW"
        sm made-by-hand
    fi
    chown root:root "$SWAP_NEW" && chmod 0600 "$SWAP_NEW" || infra "SWAP_SETUP: cannot set the mode of $SWAP_NEW"
    m=$(stat -c '%U:%G:%a' -- "$SWAP_NEW")
    sm "mode=$m"
    lsattr -d "$SWAP_NEW" >> "$log" 2>&1 || true
    echo "# swapon $SWAP_NEW" >> "$log"
    swapon "$SWAP_NEW" >> "$log" 2>&1 || infra "SWAP_SETUP: swapon $SWAP_NEW failed"
    sm new-on
    echo "# swapoff $SWAP_OLD" >> "$log"
    swapoff "$SWAP_OLD" >> "$log" 2>&1 || infra "SWAP_SETUP: swapoff $SWAP_OLD failed"
    sm old-off
    swapon --show=NAME,TYPE,SIZE --noheadings > "$OUT/swapon-after-move.txt" 2>&1 || true
    if swap_active "$SWAP_NEW" && ! swap_active "$SWAP_OLD"; then
        sm verified
    else
        infra "SWAP_SETUP: the swaps are not as expected after the move"
    fi
    rm -f -- "$SWAP_OLD" || infra "SWAP_SETUP: cannot remove $SWAP_OLD"
    sm old-removed
    # The installer's line is "/swap.img none swap sw 0 0"; only a line
    # whose first field is that file is replaced.
    grep -q "^$SWAP_OLD[[:space:]]" /etc/fstab || infra "SWAP_SETUP: no $SWAP_OLD line in /etc/fstab"
    sed -i "s|^$SWAP_OLD[[:space:]].*|$SWAP_NEW\tnone\tswap\tsw\t0\t0|" /etc/fstab ||
        infra "SWAP_SETUP: cannot change /etc/fstab"
    cp /etc/fstab "$OUT/fstab-after-move.txt" 2>/dev/null || true
    if grep -q "^$SWAP_NEW[[:space:]]" /etc/fstab && ! grep -q "^$SWAP_OLD[[:space:]]" /etc/fstab; then
        sm fstab-updated
    else
        infra "SWAP_SETUP: /etc/fstab does not name $SWAP_NEW as expected"
    fi
    # The fact the move is for, without pezate: a read-only snapshot of /
    # now works (removed again).
    if "$b" subvolume snapshot -r / /swapmove-snap >> "$log" 2>&1; then
        sm probe-snapshot-ok
        "$b" subvolume delete /swapmove-snap > /dev/null 2>&1 || true
    else
        sm probe-snapshot-refused
    fi
}
swap_setup() {
    case $(conf_opt SWAP_SETUP) in
        '') ;;
        move-to-subvolume) swap_move ;;
        *) infra "unknown SWAP_SETUP: $(conf_opt SWAP_SETUP)" ;;
    esac
}

# STATE_SUBVOLS=nested: the executor refuses approvals while its state
# or audit log directory is in the subvolume of / (state_inside_snapshot,
# pezate-exec lib.rs, Executor::measure): a rollback would rewind them.
# Make /var/lib/pezate-exec and /var/log/pezate-exec nested subvolumes
# before the install, so the package's tmpfiles.d lines only set their
# owners and modes. Enough for cases that do not reboot into a rollback
# (a nested subvolume is not in the snapshot, so after a switch of the
# default it would be an empty directory there, s94). Markers
# state-subvol:<path> in after_prepare; their owners and modes after the
# install go to state-subvols.txt.
# STATE_SUBVOLS=nested-fstab (s94): the same, and each of them, and
# /swap when SWAP_SETUP made it, also gets an /etc/fstab line that
# mounts it at its own path by the file system's UUID and its path
# below the top level, as an administrator would so that it is there
# after a switch of the default:
#   UUID=<uuid of />  <path>  btrfs  subvol=<path>,defaults  0  0
# For form A only (/ is the top level, subvolid 5, so the path below the
# top level is the path itself); elsewhere it is an infrastructure
# error. Each is mounted at once (mount <path>, after daemon-reload).
# Markers fstab-subvol:<path> (line written) and
# fstab-subvol:<path>:mounted (mountinfo shows that subvol= there) in
# after_prepare; the lines go to fstab-subvols.txt, btrfs subvolume
# show of each to state-subvols.txt.
state_subvols() {
    case $(conf_opt STATE_SUBVOLS) in
        '') return 0 ;;
        nested | nested-fstab) ;;
        *) infra "unknown STATE_SUBVOLS: $(conf_opt STATE_SUBVOLS)" ;;
    esac
    b=$(btrfs_bin) || infra "STATE_SUBVOLS: no btrfs program"
    for d in /var/lib/pezate-exec /var/log/pezate-exec; do
        [ ! -e "$d" ] || infra "STATE_SUBVOLS: $d exists already"
        "$b" subvolume create "$d" >> "$OUT/state-subvols.txt" 2>&1 ||
            infra "STATE_SUBVOLS: cannot make the subvolume $d"
        observe phase after_prepare path-present "state-subvol:$d"
    done
    [ "$(conf_opt STATE_SUBVOLS)" = nested-fstab ] || return 0
    subvol_fstab_lines
}
subvol_fstab_lines() {
    rinfo=$(awk '$5 == "/" && / - btrfs /' /proc/self/mountinfo | tail -n 1)
    case $rinfo in
        *subvolid=5,* | *subvolid=5) ;;
        *) infra "STATE_SUBVOLS=nested-fstab: / is not the btrfs top level (form A only)" ;;
    esac
    fu=$(findmnt -no UUID / 2>/dev/null | head -n 1)
    [ -n "$fu" ] || infra "STATE_SUBVOLS=nested-fstab: no UUID for /"
    cp /etc/fstab "$OUT/fstab-before-subvols.txt" 2>/dev/null || true
    set -- /var/lib/pezate-exec /var/log/pezate-exec
    [ "$(conf_opt SWAP_SETUP)" != move-to-subvolume ] || set -- "$@" /swap
    for d in "$@"; do
        [ "$(stat -c %i -- "$d" 2>/dev/null)" = 256 ] ||
            infra "STATE_SUBVOLS=nested-fstab: $d is not a subvolume"
        ! awk -v d="$d" '$1 !~ /^#/ && $2 == d' /etc/fstab | grep -q . ||
            infra "STATE_SUBVOLS=nested-fstab: /etc/fstab names $d already"
        { echo "# btrfs subvolume show $d"; "$b" subvolume show "$d"; } >> "$OUT/state-subvols.txt" 2>&1 || true
        line=$(printf 'UUID=%s	%s	btrfs	subvol=%s,defaults	0	0' "$fu" "$d" "$d")
        printf '%s\n' "$line" >> /etc/fstab || infra "STATE_SUBVOLS=nested-fstab: cannot change /etc/fstab"
        printf '%s\n' "$line" >> "$OUT/fstab-subvols.txt"
        observe phase after_prepare path-present "fstab-subvol:$d"
    done
    cp /etc/fstab "$OUT/fstab-after-subvols.txt" 2>/dev/null || true
    systemctl daemon-reload || infra "STATE_SUBVOLS=nested-fstab: daemon-reload failed"
    for d in "$@"; do
        mount "$d" >> "$OUT/state-subvols.txt" 2>&1 || infra "STATE_SUBVOLS=nested-fstab: mount $d failed"
        if findmnt -no OPTIONS --mountpoint "$d" 2>/dev/null | tail -n 1 | tr ',' '\n' | grep -qxF "subvol=$d"; then
            observe phase after_prepare path-present "fstab-subvol:$d:mounted"
        else
            infra "STATE_SUBVOLS=nested-fstab: $d is not mounted from subvol=$d"
        fi
    done
    findmnt -no TARGET,SOURCE,OPTIONS "$@" > "$OUT/findmnt-subvols.txt" 2>&1 || true
}
state_subvols_after_install() {
    case $(conf_opt STATE_SUBVOLS) in nested | nested-fstab) ;; *) return 0 ;; esac
    for d in /var/lib/pezate-exec /var/log/pezate-exec; do
        stat -c '%n %U:%G:%a' -- "$d" >> "$OUT/state-subvols.txt" 2>&1 || true
    done
}

# PLACEMENT_SETUP=<kind> (s95), for the ub24-btrfs-top image only: it
# mounts the subvolume @pezate-exec at /var/lib/pezate-exec from one
# fstab line (UUID=<uuid of /> /var/lib/pezate-exec btrfs
# subvol=@pezate-exec 0 0) and @var-log at /var/log the same way, and /
# is the top level (subvolid 5). Before pezate is installed, prepare
# changes how /var/lib/pezate-exec is mounted, as a person could:
#   no-fstab         the line removed, @pezate-exec unmounted, and a
#                    nested subvolume made at the path instead
#   noauto           the line gets noauto; unmounted and mounted again
#                    by hand (mount <path>)
#   bind             the line removed, and /var/lib/pezate-exec bound
#                    from /srv/pezate-exec-bind, a directory of / (a new
#                    fstab line: /srv/pezate-exec-bind <path> none bind)
#   subvol-mismatch  the line kept, but another subvolume,
#                    @pezate-exec-other, mounted there by hand
#   automount        the line gets x-systemd.automount; only the
#                    automount point is left before the install
# Anything that does not go as written is an infrastructure error.
# Markers in after_prepare: placement-setup:<kind>, one per step, and
# placement-setup:stack=<types> (the file system types mounted at the
# path, bottom first, joined by +). For automount also, before the
# install, automount:stack-before-probe=<types>, the result of opening
# the path the way the executor does (each component but the last
# O_PATH|O_NOFOLLOW, the last O_PATH|O_DIRECTORY|O_NOFOLLOW, from a
# descriptor of /; pezate-exec-host bootfiles.rs dir_dev and the walk of
# pezate-safe-open): automount:probe-triggered or
# automount:probe-not-triggered with automount:stack-after-probe=<types>,
# then automount:stack-before-install=<types> (a triggered mount is
# unmounted again, so the install starts from the automount point
# alone), and automount:stack-after-install=<types> in after_install.
# fstab, the path's mountinfo lines and the commands' output go to
# fstab-*-placement.txt, mountinfo-*-placement.txt and placement.txt.
# Changes the VM's /etc/fstab (a throwaway VM).
PLACE_DIR=/var/lib/pezate-exec
PLACE_SUBVOL=/@pezate-exec

# The file system types mounted at $1, bottom first, joined by +.
mount_stack() {
    awk -v d="$1" '$5 == d { for (i = 7; i <= NF; i++) if ($i == "-") { print $(i + 1); break } }' \
        /proc/self/mountinfo | paste -sd+ -
}
# The mountinfo root of the top mount at $1.
mount_root() {
    awk -v d="$1" '$5 == d { r = $4 } END { print r }' /proc/self/mountinfo
}
# Rewrite the fstab line of $PLACE_DIR only (other lines stay as they
# are), keeping the file's owner and mode:
#   fstab_edit drop                  remove it
#   fstab_edit add-option <opt>      append ,<opt> to its options
#   fstab_edit set-subvol <name>     replace its subvol= value
fstab_edit() {
    t=$OUT/fstab-edit.tmp
    awk -v d="$PLACE_DIR" -v mode="$1" -v arg="${2:-}" '
        BEGIN { OFS = "\t" }
        $1 !~ /^#/ && $2 == d {
            if (mode == "drop") next
            if (mode == "add-option") $4 = $4 "," arg
            if (mode == "set-subvol") {
                n = split($4, o, ",")
                s = ""
                for (i = 1; i <= n; i++) {
                    if (o[i] ~ /^subvol=/) o[i] = "subvol=" arg
                    s = s (i > 1 ? "," : "") o[i]
                }
                $4 = s
            }
        }
        { print }' /etc/fstab > "$t" || infra "cannot rewrite /etc/fstab"
    cat "$t" > /etc/fstab || infra "cannot change /etc/fstab"
    rm -f "$t"
}
# The image as h13 and the testvm notes describe it: / the top level,
# one fstab line for $PLACE_DIR naming @pezate-exec, and that subvolume
# mounted there now.
place_image_check() {
    rinfo=$(awk '$5 == "/" && / - btrfs /' /proc/self/mountinfo | tail -n 1)
    case $rinfo in
        *subvolid=5,* | *subvolid=5) ;;
        *) infra "$1: / is not the btrfs top level (image ub24-btrfs-top only)" ;;
    esac
    n=$(awk -v d="$PLACE_DIR" '$1 !~ /^#/ && $2 == d' /etc/fstab | wc -l)
    [ "$n" = 1 ] || infra "$1: /etc/fstab has $n lines for $PLACE_DIR, not one"
    awk -v d="$PLACE_DIR" '$1 !~ /^#/ && $2 == d { print $4 }' /etc/fstab | tr ',' '\n' |
        grep -qx -e "subvol=${PLACE_SUBVOL#/}" -e "subvol=$PLACE_SUBVOL" ||
        infra "$1: the fstab line for $PLACE_DIR does not name ${PLACE_SUBVOL#/}"
    [ "$(mount_root "$PLACE_DIR")" = "$PLACE_SUBVOL" ] ||
        infra "$1: $PLACE_DIR is not mounted from ${PLACE_SUBVOL#/}"
}
place_record() {
    cp /etc/fstab "$OUT/fstab-$1-placement.txt" 2>/dev/null || true
    awk -v d="$PLACE_DIR" '$5 == d' /proc/self/mountinfo > "$OUT/mountinfo-$1-placement.txt" 2>&1 || true
}
place_mark() { observe phase after_prepare path-present "$1"; }
# The probe of the automount case: open $PLACE_DIR as the executor does.
place_open_probe() {
    timeout 60 python3 -I - "$PLACE_DIR" <<'PY'
import os, sys
parts = sys.argv[1].strip("/").split("/")
fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
for p in parts[:-1]:
    n = os.open(p, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    os.close(fd)
    fd = n
n = os.open(parts[-1], os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
print("st_dev %d, / %d" % (os.fstat(n).st_dev, os.stat("/").st_dev))
PY
}
placement_setup() {
    k=$(conf_opt PLACEMENT_SETUP)
    [ -n "$k" ] || return 0
    [ -z "$(conf_opt STATE_SUBVOLS)" ] || infra "PLACEMENT_SETUP and STATE_SUBVOLS do not go together"
    b=$(btrfs_bin) || infra "PLACEMENT_SETUP: no btrfs program"
    fu=$(findmnt -no UUID / 2>/dev/null | head -n 1)
    [ -n "$fu" ] || infra "PLACEMENT_SETUP: no UUID for /"
    place_image_check PLACEMENT_SETUP
    place_record before
    log=$OUT/placement.txt
    case $k in
        no-fstab)
            umount "$PLACE_DIR" >> "$log" 2>&1 || infra "no-fstab: cannot unmount $PLACE_DIR"
            fstab_edit drop
            systemctl daemon-reload || infra "no-fstab: daemon-reload failed"
            place_mark placement-setup:fstab-line-removed
            [ -z "$(ls -A "$PLACE_DIR")" ] || infra "no-fstab: the directory below the mount is not empty"
            rmdir "$PLACE_DIR" || infra "no-fstab: cannot remove the directory below the mount"
            "$b" subvolume create "$PLACE_DIR" >> "$log" 2>&1 || infra "no-fstab: cannot make the subvolume"
            [ "$(stat -c %i -- "$PLACE_DIR")" = 256 ] || infra "no-fstab: $PLACE_DIR is not a subvolume"
            ! mountpoint -q "$PLACE_DIR" || infra "no-fstab: $PLACE_DIR is still a mount point"
            place_mark placement-setup:nested-subvolume
            ;;
        noauto)
            fstab_edit add-option noauto
            systemctl daemon-reload || infra "noauto: daemon-reload failed"
            place_mark placement-setup:fstab-noauto
            umount "$PLACE_DIR" >> "$log" 2>&1 || infra "noauto: cannot unmount $PLACE_DIR"
            mount "$PLACE_DIR" >> "$log" 2>&1 || infra "noauto: cannot mount $PLACE_DIR by hand"
            [ "$(mount_root "$PLACE_DIR")" = "$PLACE_SUBVOL" ] || infra "noauto: not mounted from ${PLACE_SUBVOL#/}"
            place_mark placement-setup:mounted-by-hand
            ;;
        bind)
            src=/srv/pezate-exec-bind
            [ ! -e "$src" ] || infra "bind: $src exists already"
            umount "$PLACE_DIR" >> "$log" 2>&1 || infra "bind: cannot unmount $PLACE_DIR"
            fstab_edit drop
            install -d -m 0700 "$src" || infra "bind: cannot make $src"
            [ "$(stat -c %d -- "$src")" = "$(stat -c %d /)" ] || infra "bind: $src is not in the subvolume of /"
            printf '%s\t%s\tnone\tbind\t0\t0\n' "$src" "$PLACE_DIR" >> /etc/fstab ||
                infra "bind: cannot change /etc/fstab"
            systemctl daemon-reload || infra "bind: daemon-reload failed"
            mount "$PLACE_DIR" >> "$log" 2>&1 || infra "bind: cannot mount the bind"
            [ "$(mount_root "$PLACE_DIR")" = "$src" ] || infra "bind: $PLACE_DIR does not show $src"
            [ "$(stat -c %d -- "$PLACE_DIR")" = "$(stat -c %d /)" ] || infra "bind: st_dev differs from /"
            place_mark placement-setup:bind-of-root-directory
            ;;
        subvol-mismatch)
            other=/@pezate-exec-other
            [ ! -e "$other" ] || infra "subvol-mismatch: $other exists already"
            "$b" subvolume create "$other" >> "$log" 2>&1 || infra "subvol-mismatch: cannot make $other"
            umount "$PLACE_DIR" >> "$log" 2>&1 || infra "subvol-mismatch: cannot unmount $PLACE_DIR"
            mount -t btrfs -o "subvol=$other" "UUID=$fu" "$PLACE_DIR" >> "$log" 2>&1 ||
                infra "subvol-mismatch: cannot mount $other"
            [ "$(mount_root "$PLACE_DIR")" = "$other" ] || infra "subvol-mismatch: not mounted from $other"
            place_mark placement-setup:other-subvolume-mounted
            ;;
        automount)
            umount "$PLACE_DIR" >> "$log" 2>&1 || infra "automount: cannot unmount $PLACE_DIR"
            fstab_edit add-option x-systemd.automount
            systemctl daemon-reload || infra "automount: daemon-reload failed"
            au=$(systemd-escape -p --suffix=automount "$PLACE_DIR")
            systemctl start "$au" >> "$log" 2>&1 || infra "automount: cannot start $au"
            st=$(mount_stack "$PLACE_DIR")
            [ "$st" = autofs ] || infra "automount: $PLACE_DIR shows $st, not the automount point alone"
            place_mark placement-setup:fstab-automount
            place_mark "automount:stack-before-probe=$st"
            rc=0
            place_open_probe >> "$log" 2>&1 || rc=$?
            place_mark "automount:probe-rc=$rc"
            st=$(mount_stack "$PLACE_DIR")
            place_mark "automount:stack-after-probe=$st"
            case +$st+ in
                *+btrfs+*)
                    place_mark automount:probe-triggered
                    umount "$PLACE_DIR" >> "$log" 2>&1 || infra "automount: cannot unmount the triggered mount"
                    ;;
                *) place_mark automount:probe-not-triggered ;;
            esac
            st=$(mount_stack "$PLACE_DIR")
            [ "$st" = autofs ] || infra "automount: $PLACE_DIR shows $st before the install"
            place_mark "automount:stack-before-install=$st"
            ;;
        *) infra "unknown PLACEMENT_SETUP: $k" ;;
    esac
    place_record after
    place_mark "placement-setup:$k"
    place_mark "placement-setup:stack=$(mount_stack "$PLACE_DIR")"
}
placement_after_install() {
    [ "$(conf_opt PLACEMENT_SETUP)" = automount ] || return 0
    observe phase after_install path-present "automount:stack-after-install=$(mount_stack "$PLACE_DIR")"
}

# GRUB_SETUP=<kind> (s95), for the ub24-btrfs-top image only: change a
# file gate 1 reads before a plan, after pezate is installed and before
# the plan is made (gate 1 reads the files again at submit, V1). Nothing
# runs update-grub, so the boot itself is not changed.
#   track-tampered   append one comment line to the cloud image's
#                    /etc/grub.d/01_track_initrdless_boot_fallback, a
#                    script no package owns; gate 1 accepts it only with
#                    the known size and SHA-256 (pezate-exec-host
#                    bootcfg.rs TRACK_INITRDLESS_BOOT_FALLBACK). Its
#                    text is never copied into the results, only its
#                    size and digest.
#   force-partuuid   write /etc/default/grub.d/40-force-partuuid.cfg
#                    with GRUB_FORCE_PARTUUID=<PARTUUID of the partition
#                    of />, as Ubuntu's cloud images ship it (the image
#                    has it removed); there must be none yet.
# Markers in after_prepare: grub-setup:<kind>, and for track-tampered
# grub-setup:track-known-before or grub-setup:track-other-before (size
# and digest against the known script), grub-setup:track-appended,
# grub-setup:track-mode=<owner:group:mode> (unchanged by the append);
# for force-partuuid grub-setup:root-partuuid-found and
# grub-setup:force-partuuid-written. Sizes and digests go to
# grub-setup.txt. A missing script or PARTUUID makes the case blocked.
GRUB_TRACK=/etc/grub.d/01_track_initrdless_boot_fallback
# The known script's size and digest, as in bootcfg.rs.
GRUB_TRACK_SIZE=638
GRUB_TRACK_SHA256=7fa24121fb3da56e062653752d180b440e82e32cbdb2987ae6dfdd81cc266818
GRUB_PARTUUID_CFG=/etc/default/grub.d/40-force-partuuid.cfg
grub_setup() {
    k=$(conf_opt GRUB_SETUP)
    [ -n "$k" ] || return 0
    log=$OUT/grub-setup.txt
    case $k in
        track-tampered)
            [ -f "$GRUB_TRACK" ] && [ ! -L "$GRUB_TRACK" ] ||
                blocked "the image has no $GRUB_TRACK"
            sz=$(stat -c %s -- "$GRUB_TRACK")
            sum=$(sha256sum < "$GRUB_TRACK" | cut -d ' ' -f 1)
            mode=$(stat -c '%U:%G:%a' -- "$GRUB_TRACK")
            printf 'before: size %s sha256 %s mode %s\n' "$sz" "$sum" "$mode" >> "$log"
            if [ "$sz" = "$GRUB_TRACK_SIZE" ] && [ "$sum" = "$GRUB_TRACK_SHA256" ]; then
                observe phase after_prepare path-present grub-setup:track-known-before
            else
                observe phase after_prepare path-present grub-setup:track-other-before
            fi
            printf '# pezate scenario test: one line added\n' >> "$GRUB_TRACK" ||
                infra "track-tampered: cannot append to $GRUB_TRACK"
            sz2=$(stat -c %s -- "$GRUB_TRACK")
            sum2=$(sha256sum < "$GRUB_TRACK" | cut -d ' ' -f 1)
            mode2=$(stat -c '%U:%G:%a' -- "$GRUB_TRACK")
            printf 'after: size %s sha256 %s mode %s\n' "$sz2" "$sum2" "$mode2" >> "$log"
            [ "$sz2" -gt "$sz" ] && [ "$sum2" != "$sum" ] ||
                infra "track-tampered: $GRUB_TRACK did not change"
            [ "$mode2" = "$mode" ] || infra "track-tampered: the append changed the mode"
            observe phase after_prepare path-present grub-setup:track-appended
            observe phase after_prepare path-present "grub-setup:track-mode=$mode2"
            ;;
        force-partuuid)
            [ ! -e "$GRUB_PARTUUID_CFG" ] || infra "force-partuuid: $GRUB_PARTUUID_CFG exists already"
            dev=$(findmnt -no SOURCE / 2>/dev/null | head -n 1 | sed 's/\[.*\]$//')
            case $dev in /dev/*) ;; *) infra "force-partuuid: no device for /: $dev" ;; esac
            pu=$(blkid -s PARTUUID -o value "$dev" 2>/dev/null || true)
            case $pu in
                '') blocked "force-partuuid: $dev has no PARTUUID" ;;
                *[!0-9A-Fa-f-]*) infra "force-partuuid: unexpected PARTUUID of $dev" ;;
            esac
            observe phase after_prepare path-present grub-setup:root-partuuid-found
            install -d -m 0755 /etc/default/grub.d || infra "force-partuuid: cannot make /etc/default/grub.d"
            printf '# Written by the pezate scenario test (s95).\nGRUB_FORCE_PARTUUID=%s\n' "$pu" \
                > "$GRUB_PARTUUID_CFG" || infra "force-partuuid: cannot write $GRUB_PARTUUID_CFG"
            chown root:root "$GRUB_PARTUUID_CFG" && chmod 0644 "$GRUB_PARTUUID_CFG" ||
                infra "force-partuuid: cannot set the owner and mode"
            printf 'wrote %s for %s (%s)\n' "$GRUB_PARTUUID_CFG" "$dev" "$(stat -c '%U:%G:%a' -- "$GRUB_PARTUUID_CFG")" >> "$log"
            observe phase after_prepare path-present grub-setup:force-partuuid-written
            ;;
        *) infra "unknown GRUB_SETUP: $k" ;;
    esac
    observe phase after_prepare path-present "grub-setup:$k"
}

# The firmware's boot entries and the one this boot came from, read with
# efibootmgr (h15, and ESP_SETUP in every record_phase). $1 the phase,
# $2 the name of the copies (efibootmgr-<name>.txt, efibootmgr-v-<name>.txt),
# $3 the marker prefix. Markers:
#   <prefix>:via-efi-boot-fallback   BootCurrent is the firmware's own
#                     option for the disk (auto_created_boot_option) or
#                     the removable path \EFI\BOOT\BOOTX64.EFI, and no
#                     entry names \EFI\ubuntu
#   <prefix>:via-entry-<label>       any other BootCurrent (the label in
#                     lower case, other characters as -)
#   <prefix>:bootcurrent-not-listed | <prefix>:no-bootcurrent
#   <prefix>:ubuntu-entry-present | <prefix>:ubuntu-entry-absent
#   <prefix>:efibootmgr-failed
# The VM's firmware variables are a fresh copy for each run, kept across
# the reboots of that run, so a fresh image has no Ubuntu entry.
efi_boot_marks() {
    ep=$1; ef=$OUT/efibootmgr-$2.txt; efv=$OUT/efibootmgr-v-$2.txt; em=$3
    if ! command -v efibootmgr > /dev/null 2>&1 ||
        ! efibootmgr > "$ef" 2>&1 || ! efibootmgr -v > "$efv" 2>&1; then
        observe phase "$ep" path-present "$em:efibootmgr-failed"
        return 0
    fi
    if grep -qi '\\EFI\\ubuntu\\' "$efv"; then eu=present; else eu=absent; fi
    observe phase "$ep" path-present "$em:ubuntu-entry-$eu"
    bc=$(sed -n 's/^BootCurrent:[[:space:]]*\([0-9A-Fa-f]\{4\}\)[[:space:]]*$/\1/p' "$efv" | head -n 1)
    if [ -z "$bc" ]; then
        observe phase "$ep" path-present "$em:no-bootcurrent"
        return 0
    fi
    el=$(grep -E "^Boot$bc\\*? " "$efv" | head -n 1)
    if [ -z "$el" ]; then
        observe phase "$ep" path-present "$em:bootcurrent-not-listed"
        return 0
    fi
    if [ "$eu" = absent ] && printf '%s\n' "$el" |
        grep -qi -e 'auto_created_boot_option' -e '\\EFI\\BOOT\\BOOTX64\.EFI'; then
        observe phase "$ep" path-present "$em:via-efi-boot-fallback"
        return 0
    fi
    # The label: up to a tab or two spaces (efibootmgr 18 prints the
    # device path after it).
    lb=$(grep -E "^Boot$bc\\*? " "$ef" | head -n 1 | sed -E "s/^Boot$bc\\*? //; s/\t.*\$//; s/  .*\$//" |
        tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n' '-' | sed 's/--*/-/g; s/^-//; s/-$//' | cut -c 1-40)
    observe phase "$ep" path-present "$em:via-entry-${lb:-unnamed}"
}
record_esp_boot() {
    [ -n "$(conf_opt ESP_SETUP)" ] || return 0
    efi_boot_marks "$1" "$1" boot
}

# ESP_SETUP=<kind> (s95; prepare, after the install, before the plan):
#   drop-fallback-grub  TEST ONLY, not the shape of the real cloud image.
#       Gate 2 (pezate-rollback boot.rs read_esp) refuses an EFI/BOOT
#       that holds a GRUB image (grub*.efi) but no grub.cfg
#       (esp_fallback_grub_without_cfg) until the fallback rule is
#       turned on (ACCEPT_FALLBACK_GRUB_WITHOUT_CFG). To get the form A
#       rollback cases past gate 2 meanwhile, this makes a firmware boot
#       entry "ubuntu" for \EFI\ubuntu\shimx64.efi (first in BootOrder,
#       as grub-install would on a real host), then moves
#       EFI/BOOT/grubx64.efi to $ESP_SETUP_KEEP. Removing it alone would
#       not boot: with no entry the firmware starts the removable path
#       EFI/BOOT/BOOTX64.EFI (shim), and shim loads grubx64.efi from its
#       own directory. BOOTX64.EFI and mmx64.efi stay. Markers in
#       after_prepare: esp-setup:<kind>, esp:no-fbx64 | esp:fbx64-present,
#       esp-setup:fallback-grub-same-as-ubuntu | ...-differs-from-ubuntu,
#       esp-setup:entry-created, esp-setup:entry-first,
#       esp-setup:fallback-grub-removed, and the boot entries before the
#       change as esp-setup-boot:<...> (efi_boot_marks); every recorded
#       phase then has boot:<...> (boot:via-entry-ubuntu once the VM
#       rebooted through the new entry). Log in esp-setup.txt.
ESP=/boot/efi
ESP_SETUP_KEEP=/root/pezate-esp-setup
esp_setup() {
    k=$(conf_opt ESP_SETUP)
    [ -n "$k" ] || return 0
    log=$OUT/esp-setup.txt
    case $k in
        drop-fallback-grub)
            [ "$(findmnt -no FSTYPE "$ESP" 2>/dev/null | head -n 1)" = vfat ] ||
                blocked "drop-fallback-grub: no vfat ESP mounted at $ESP"
            for f in EFI/ubuntu/shimx64.efi EFI/ubuntu/grubx64.efi EFI/ubuntu/grub.cfg \
                EFI/BOOT/BOOTX64.EFI EFI/BOOT/grubx64.efi; do
                [ -f "$ESP/$f" ] || blocked "drop-fallback-grub: the ESP has no $f"
            done
            command -v efibootmgr > /dev/null 2>&1 || blocked "drop-fallback-grub: no efibootmgr"
            efi_boot_marks after_prepare esp-setup-before esp-setup-boot
            if [ -e "$ESP/EFI/BOOT/fbx64.efi" ]; then
                observe phase after_prepare path-present esp:fbx64-present
            else
                observe phase after_prepare path-present esp:no-fbx64
            fi
            if cmp -s "$ESP/EFI/BOOT/grubx64.efi" "$ESP/EFI/ubuntu/grubx64.efi"; then
                observe phase after_prepare path-present esp-setup:fallback-grub-same-as-ubuntu
            else
                observe phase after_prepare path-present esp-setup:fallback-grub-differs-from-ubuntu
            fi
            ls -lR "$ESP/EFI" > "$OUT/esp-setup-tree-before.txt" 2>&1 || true
            sd=$(findmnt -no SOURCE "$ESP" 2>/dev/null | head -n 1)
            case $sd in /dev/*) ;; *) infra "drop-fallback-grub: no device for $ESP: $sd" ;; esac
            pn=$(cat "/sys/class/block/${sd#/dev/}/partition" 2>/dev/null || true)
            pk=$(lsblk -no PKNAME "$sd" 2>/dev/null | head -n 1)
            case $pn in '' | *[!0-9]*) infra "drop-fallback-grub: no partition number for $sd" ;; esac
            case $pk in '' | *[!a-z0-9]*) infra "drop-fallback-grub: no disk for $sd" ;; esac
            printf 'ESP %s: disk /dev/%s partition %s\n' "$sd" "$pk" "$pn" >> "$log"
            efibootmgr --create --disk "/dev/$pk" --part "$pn" --label ubuntu \
                --loader '\EFI\ubuntu\shimx64.efi' >> "$log" 2>&1 ||
                infra "drop-fallback-grub: efibootmgr --create failed"
            efibootmgr -v > "$OUT/esp-setup-efibootmgr-v-created.txt" 2>&1 ||
                infra "drop-fallback-grub: efibootmgr -v failed after --create"
            en=$(grep -iE '^Boot[0-9A-F]{4}\*? ubuntu[[:space:]].*\\EFI\\ubuntu\\shimx64\.efi' \
                "$OUT/esp-setup-efibootmgr-v-created.txt" | head -n 1 | cut -c 5-8)
            [ -n "$en" ] || infra "drop-fallback-grub: the new entry is not listed"
            observe phase after_prepare path-present esp-setup:entry-created
            bo=$(sed -n 's/^BootOrder:[[:space:]]*\([0-9A-Fa-f]\{4\}\).*$/\1/p' "$OUT/esp-setup-efibootmgr-v-created.txt" | head -n 1)
            [ "$bo" = "$en" ] || infra "drop-fallback-grub: the new entry $en is not first in BootOrder ($bo)"
            observe phase after_prepare path-present esp-setup:entry-first
            install -d -m 0700 "$ESP_SETUP_KEEP" || infra "drop-fallback-grub: cannot make $ESP_SETUP_KEEP"
            cp -p "$ESP/EFI/BOOT/grubx64.efi" "$ESP_SETUP_KEEP/BOOT-grubx64.efi" &&
                cmp -s "$ESP/EFI/BOOT/grubx64.efi" "$ESP_SETUP_KEEP/BOOT-grubx64.efi" ||
                infra "drop-fallback-grub: cannot keep a copy of EFI/BOOT/grubx64.efi"
            printf 'EFI/BOOT/grubx64.efi sha256 %s, kept in %s\n' \
                "$(sha256sum < "$ESP/EFI/BOOT/grubx64.efi" | cut -d ' ' -f 1)" "$ESP_SETUP_KEEP" >> "$log"
            rm -f "$ESP/EFI/BOOT/grubx64.efi" || infra "drop-fallback-grub: cannot remove EFI/BOOT/grubx64.efi"
            sync
            [ ! -e "$ESP/EFI/BOOT/grubx64.efi" ] || infra "drop-fallback-grub: EFI/BOOT/grubx64.efi is still there"
            left=$(ls "$ESP/EFI/BOOT" 2>/dev/null | grep -i '^grub.*\.efi$' || true)
            [ -z "$left" ] || infra "drop-fallback-grub: other GRUB images in EFI/BOOT: $(echo $left)"
            ls -lR "$ESP/EFI" > "$OUT/esp-setup-tree-after.txt" 2>&1 || true
            observe phase after_prepare path-present esp-setup:fallback-grub-removed
            ;;
        *) infra "unknown ESP_SETUP: $k" ;;
    esac
    observe phase after_prepare path-present "esp-setup:$k"
}

# EXEC_MARKS=yes (s95): what systemd and pezate status say about the
# executor's service, in every record_phase:
#   exec-result:<Result>   exec-status:<ExecMainStatus>
#   exec-ran-this-boot:yes | exec-ran-this-boot:no
#                       ExecMainStartTimestampMonotonic is not 0
#   exec-start-detail:<code>:<detail>   each start error with a detail
#                       this boot ("pezated-exec: <code> (<detail>)")
#   exec-dependency-failed   the journal says "Dependency failed for"
#   exec-new-chain      this boot's journal has the line of a start
#                       that made a new audit chain (server.rs
#                       new_chain_line)
#   status-text:rc=<n>  pezate status, as a person reads it
#                       (status-text-<phase>.txt), and
#                       status-text:executor_stopped or
#                       status-text:executor_not_running when it shows
#                       that warning
#   status-service:active=<ActiveState>, status-service:result=<Result>
#                       executor_service of pezate status --json
#                       (status-exec-<phase>.json), when it is there
#   status-service:exec_main_status=<n>|null|missing   its
#                       exec_main_status (crates/pezate-cli/src/status/
#                       service.rs json)
#   status-text:executor-line=not_running|not_reached|other   the first
#                       "Executor: " line of the text when the executor
#                       was not reached (service.rs down_lines;
#                       crates/pezate-render/src/heading.rs EXECUTOR_DOWN,
#                       EXECUTOR_NOT_REACHED)
#   status-text:executor-reason=start_refused|not_known|other   its
#                       "Reason: " line (EXECUTOR_START_REFUSED, exit
#                       status 7; EXECUTOR_REASON_NOT_KNOWN)
#   status-text:executor-fix=prepare|if_placement|other   its "Fix: "
#                       line (EXECUTOR_PREPARE_FIX, or
#                       EXECUTOR_FIX_IF_PLACEMENT then it)
record_exec_marks() {
    [ "$(conf_opt EXEC_MARKS)" = yes ] || return 0
    sp=$1
    u=pezated-exec.service
    systemctl show -p ActiveState -p SubState -p Result -p ExecMainStatus \
        -p ExecMainStartTimestampMonotonic -p NRestarts "$u" > "$OUT/exec-show-$sp.txt" 2>&1 || true
    journalctl -b --no-pager -o cat -u "$u" > "$OUT/exec-journal-all-$sp.txt" 2>&1 || true
    trc=0
    pezate status > "$OUT/status-text-$sp.txt" 2>&1 || trc=$?
    pezate status --json > "$OUT/status-exec-$sp.json" 2>/dev/null || true
    python3 -I - "$OUT/exec-show-$sp.txt" "$OUT/exec-journal-all-$sp.txt" \
        "$OUT/status-text-$sp.txt" "$OUT/status-exec-$sp.json" "$trc" \
        <<'PY' > "$OUT/exec-marks-$sp.txt" || infra "cannot read the executor facts"
import json, re, sys
show, journal, text, sjson, trc = sys.argv[1:6]
out = []
ok = re.compile(r"[A-Za-z0-9_-]+")

def lines(path):
    try:
        with open(path, errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []

props = {}
for line in lines(show):
    k, sep, v = line.partition("=")
    if sep:
        props[k] = v
for k, name in (("Result", "exec-result"), ("ExecMainStatus", "exec-status")):
    v = props.get(k, "")
    if ok.fullmatch(v):
        out.append("%s:%s" % (name, v))
t = props.get("ExecMainStartTimestampMonotonic", "")
if t.isdigit():
    out.append("exec-ran-this-boot:" + ("no" if t == "0" else "yes"))
for line in lines(journal):
    m = re.search(r"pezated-exec: ([a-z_]+) \(([a-z_]+)\)\s*$", line)
    if m:
        out.append("exec-start-detail:%s:%s" % m.groups())
    if "Dependency failed for" in line:
        out.append("exec-dependency-failed")
    if "new audit chain started" in line:
        out.append("exec-new-chain")
if trc.isdigit():
    out.append("status-text:rc=" + trc)
body = "\n".join(lines(text))
for code in ("executor_stopped", "executor_not_running"):
    if "Warning: %s:" % code in body:
        out.append("status-text:" + code)
try:
    with open(sjson) as f:
        svc = json.load(f).get("executor_service")
except (OSError, ValueError, AttributeError):
    svc = None
if isinstance(svc, dict):
    for k, name in (("active_state", "active"), ("result", "result")):
        v = str(svc.get(k))
        if ok.fullmatch(v):
            out.append("status-service:%s=%s" % (name, v))
    if "exec_main_status" not in svc:
        out.append("status-service:exec_main_status=missing")
    else:
        v = svc.get("exec_main_status")
        if v is None:
            out.append("status-service:exec_main_status=null")
        elif isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            out.append("status-service:exec_main_status=%d" % v)
        else:
            out.append("status-service:exec_main_status=bad")
START_REFUSED = ("the executor refused to start (exit status 7): its state or"
                 " audit log directory is not kept apart from / as pezate needs"
                 " (state_inside_snapshot or state_location_unknown, the usual"
                 " cause on btrfs), or its state could not be used. Its code is"
                 " in its journal: journalctl -u pezated-exec.service -b")
NOT_KNOWN = ("not known to this command, which does not read the journal."
             " See: journalctl -u pezated-exec.service -b")
PREPARE = ("prepare the host as in \"The executor's state and audit log\" of"
           " the getting-started guide (mount /var/lib/pezate-exec and"
           " /var/log/pezate-exec through /etc/fstab), then run: sudo"
           " systemctl reset-failed pezated-exec.service; sudo systemctl"
           " start pezated-exec.service")
IF_PLACEMENT = ("if the journal shows state_inside_snapshot or"
                " state_location_unknown:")
tl = lines(text)
for i, l in enumerate(tl):
    if not l.startswith("Executor: "):
        continue
    v = l[len("Executor: "):]
    out.append("status-text:executor-line=" + {"not running": "not_running",
               "not reached": "not_reached"}.get(v, "other"))
    for r in tl[i + 1:i + 3]:
        if r.startswith("Reason: "):
            v = r[len("Reason: "):]
            out.append("status-text:executor-reason=" + {START_REFUSED: "start_refused",
                       NOT_KNOWN: "not_known"}.get(v, "other"))
        elif r.startswith("Fix: "):
            v = r[len("Fix: "):]
            out.append("status-text:executor-fix=" + {PREPARE: "prepare",
                       IF_PLACEMENT + " " + PREPARE: "if_placement"}.get(v, "other"))
    break
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$sp" path-present "$k"
    done < "$OUT/exec-marks-$sp.txt"
}

# SNAPPER_SETUP=create: make the snapper root configuration if the image
# has none (as h13 does), with no timeline snapshots, before pezate is
# installed; SNAPPER_ALLOW then gives pezate-exec its ALLOW_USERS as on
# the other images. Marker snapper:config-made-by-test or
# snapper:config-from-image in after_prepare.
snapper_setup() {
    case $(conf_opt SNAPPER_SETUP) in
        '') return 0 ;;
        create) ;;
        *) infra "unknown SNAPPER_SETUP: $(conf_opt SNAPPER_SETUP)" ;;
    esac
    command -v snapper > /dev/null 2>&1 || blocked "SNAPPER_SETUP: snapper is not installed in the image"
    if [ -f /etc/snapper/configs/root ]; then
        observe phase after_prepare path-present snapper:config-from-image
        return 0
    fi
    snapper -c root create-config / > "$OUT/snapper-create-config.txt" 2>&1 ||
        infra "snapper create-config failed"
    snapper -c root set-config TIMELINE_CREATE=no >> "$OUT/snapper-create-config.txt" 2>&1 ||
        infra "cannot turn off snapper's timeline snapshots"
    observe phase after_prepare path-present snapper:config-made-by-test
}

# SWAP_MARKS=yes (s93): at the end of prepare, the active swaps and the
# default subvolume are kept as the baseline (swap-prepare.txt,
# default-prepare.txt); every recorded phase (record_phase, and
# after_prepare) then has
#   swap:active:<name>        each active swap, as swapon names it
#   swap:still-active         every swap of the baseline is still active
#   swap:baseline-gone        one of them is not
#   default:same-as-prepare | default:differs-from-prepare
#                             btrfs subvolume get-default against the
#                             baseline
swap_baseline() {
    [ "$(conf_opt SWAP_MARKS)" = yes ] || return 0
    swapon --show=NAME --noheadings > "$OUT/swap-prepare.txt" 2>/dev/null || true
    if b=$(btrfs_bin); then
        "$b" subvolume get-default / 2>/dev/null | sed -n 's/^ID \([0-9]*\).*/\1/p' > "$OUT/default-prepare.txt"
    fi
    record_swap after_prepare
}
record_swap() {
    [ "$(conf_opt SWAP_MARKS)" = yes ] || return 0
    swapon --show=NAME,TYPE,SIZE --noheadings > "$OUT/swapon-$1.txt" 2>&1 || true
    for n in $(swapon --show=NAME --noheadings 2>/dev/null | awk '{print $1}'); do
        observe phase "$1" path-present "swap:active:$n"
    done
    gone=""
    [ -f "$OUT/swap-prepare.txt" ] || gone=yes
    for n in $(awk '{print $1}' "$OUT/swap-prepare.txt" 2>/dev/null); do
        swap_active "$n" || gone=yes
    done
    if [ -n "$gone" ]; then
        observe phase "$1" path-present swap:baseline-gone
    else
        observe phase "$1" path-present swap:still-active
    fi
    was=$(cat "$OUT/default-prepare.txt" 2>/dev/null || true)
    now=""
    if b=$(btrfs_bin); then
        now=$("$b" subvolume get-default / 2>/dev/null | sed -n 's/^ID \([0-9]*\).*/\1/p')
    fi
    if [ -n "$was" ] && [ "$was" = "$now" ]; then
        observe phase "$1" path-present default:same-as-prepare
    elif [ -n "$was" ] && [ -n "$now" ]; then
        observe phase "$1" path-present default:differs-from-prepare
    fi
}

# STATE_MARKS=yes (s94): does the executor still see its state and audit
# log after a rollback reboot? Recorded in every record_phase, after the
# logs are copied. The first phase with a state file (after_run) keeps
# the baseline in state-baseline.json: the state file's host_id and
# first_genesis, and the genesis of the audit log (the first line's
# prev). Markers, for d in /var/lib/pezate-exec and /var/log/pezate-exec:
#   state-dir:<d>:subvolume | :stub | :plain | :missing
#                       inode 256 is a subvolume's root; inode 2 is the
#                       empty directory a snapshot leaves for a nested
#                       subvolume it does not contain
#   state-dir:<d>:same-dev-as-root | :other-dev     st_dev against /
#   state-dir:<d>:mounted | :not-mounted            a mount point now
#   state-dir:<d>:fstab-line | :no-fstab-line       /etc/fstab names it
#   state-dir:<d>:fstab-strict    that line is UUID=<uuid of />, btrfs,
#                       and subvol=<d> (with or without the leading /)
#                       or subvolid=
#   state-dir:<d>:empty | :not-empty
#   layout:nested-no-fstab   both are subvolumes, not mounted, no fstab
#   layout:nested-fstab      both mounted, with strict fstab lines
#   state:file-present | state:file-missing          state.json
#   audit:log-present | audit:log-empty | audit:log-missing
#   audit:genesis-same | audit:genesis-new           against the baseline
#   host-id:same | host-id:new | host-id:none
#   first-genesis:same | first-genesis:new | first-genesis:none
#   audit:has-rollback-result   the live log has a rollback_result
#   audit:has-plan-accepted     ... a plan_accepted line
#   placement:state=<code>, placement:log=<code>, placement:blocked=<b>
#                       the last state_placement line of the live log
#   gate:approved-with-nested-no-fstab   layout:nested-no-fstab and the
#                       live log has a state_changed to approved
#   status:rc=<n>       pezate status --json (status-state-<phase>.json),
#                       and status-warning:<code> for each warning
#   exec-unit:<ActiveState>   pezated-exec.service, after that status
#   exec-journal:<code> each start error the executor wrote this boot
#                       ("pezated-exec: <code>", exec-journal-<phase>.txt)
# In after_reboot phases also:
#   top:state-file-present | top:state-file-missing,
#   top:audit-has-rollback-result, top:audit-genesis-same
#                       the top level, mounted read-only at /mnt_vm/top
#                       (its log is copied to audit-top-level.jsonl)
#   outcome:state-kept-after-rollback  state file present, audit genesis
#                       and host id as in the baseline, and the live log
#                       holds the rollback_result
#   outcome:state-lost-after-rollback  otherwise
#   swap:active-after-rollback | swap:missing-after-rollback
#   swap-file:present | swap-file:missing   /swap/swapfile (with SWAP_SETUP)
#   swap-unit:failed:<unit>   systemctl --failed --type=swap
# The live log's copy, audit.jsonl, is removed from the results when the
# log is missing or empty, so it never shows the log from before the
# reboot (that copy is kept as audit-before-reboot.jsonl).
record_state_marks() {
    [ "$(conf_opt STATE_MARKS)" = yes ] || return 0
    sp=$1
    top=""
    case $sp in
        after_reboot*)
            if h13_top_mount; then
                top=$H13_TOP
                cp "$top/var/log/pezate-exec/audit.jsonl" "$OUT/audit-top-level.jsonl" 2>/dev/null || true
            fi
            if [ -n "$(conf_opt SWAP_SETUP)" ]; then
                if [ -f "$SWAP_NEW" ]; then
                    observe phase "$sp" path-present swap-file:present
                else
                    observe phase "$sp" path-present swap-file:missing
                fi
                if swap_active "$SWAP_NEW"; then
                    observe phase "$sp" path-present swap:active-after-rollback
                else
                    observe phase "$sp" path-present swap:missing-after-rollback
                fi
                systemctl --failed --type=swap --plain --no-legend --no-pager > "$OUT/swap-failed-$sp.txt" 2>&1 || true
                for u in $(awk '{print $1}' "$OUT/swap-failed-$sp.txt"); do
                    case $u in *[!A-Za-z0-9@._-]*) continue ;; esac
                    observe phase "$sp" path-present "swap-unit:failed:$u"
                done
                journalctl -b --no-pager -o short-iso -u '*.swap' > "$OUT/swap-journal-$sp.txt" 2>&1 || true
            fi
            ;;
    esac
    src=0
    pezate status --json > "$OUT/status-state-$sp.json" 2>&1 || src=$?
    observe phase "$sp" path-present "status:rc=$src"
    record_status_warnings "$sp" "status-state-$sp.json"
    au=$(systemctl show -p ActiveState --value pezated-exec.service 2>/dev/null || true)
    case $au in '' | *[!a-z-]*) au=unknown ;; esac
    observe phase "$sp" path-present "exec-unit:$au"
    journalctl -b --no-pager -o cat -u pezated-exec.service > "$OUT/exec-journal-$sp.txt" 2>&1 || true
    fu=$(findmnt -no UUID / 2>/dev/null | head -n 1 || true)
    python3 -I - "$sp" "$PLAN_ID" "$OUT/state-baseline.json" "$top" "$fu" "$OUT/exec-journal-$sp.txt" \
        <<'PY' > "$OUT/state-marks-$sp.txt" || infra "cannot read the state facts"
import json, os, re, sys
phase, plan_id, base_path, top, fs_uuid, journal = sys.argv[1:7]
STATE = "/var/lib/pezate-exec"
LOG = "/var/log/pezate-exec"
out = []

def first_prev(path):
    try:
        with open(path) as f:
            for line in f:
                if line.strip():
                    return json.loads(line).get("prev")
    except (OSError, ValueError, AttributeError):
        pass
    return None

def events(path):
    ev = []
    try:
        with open(path) as f:
            for line in f:
                if line.strip():
                    j = json.loads(line)
                    d = j.get("data")
                    ev.append((j.get("event"), d if isinstance(d, dict) else {}))
    except (OSError, ValueError, AttributeError):
        pass
    return ev

def saved(path):
    try:
        with open(path) as f:
            j = json.load(f)
        return j if isinstance(j, dict) else None
    except (OSError, ValueError):
        return None

mounts = set()
for line in open("/proc/self/mountinfo"):
    f = line.split()
    if len(f) > 4:
        mounts.add(f[4])
fstab = []
try:
    for line in open("/etc/fstab"):
        f = line.split()
        if len(f) >= 4 and not f[0].startswith("#"):
            fstab.append(f)
except OSError:
    pass
root_dev = os.stat("/").st_dev
kinds, mounted, strict, nofstab = {}, {}, {}, {}
for d in (STATE, LOG):
    p = "state-dir:%s:" % d
    try:
        st = os.lstat(d)
    except OSError:
        out.append(p + "missing")
        kinds[d] = "missing"
        continue
    k = {256: "subvolume", 2: "stub"}.get(st.st_ino, "plain")
    kinds[d] = k
    out.append(p + k)
    out.append(p + ("same-dev-as-root" if st.st_dev == root_dev else "other-dev"))
    mounted[d] = d in mounts
    out.append(p + ("mounted" if mounted[d] else "not-mounted"))
    lines = [f for f in fstab if f[1] == d]
    nofstab[d] = not lines
    out.append(p + ("fstab-line" if lines else "no-fstab-line"))
    for f in lines:
        opts = f[3].split(",")
        by_path = ("subvol=" + d) in opts or ("subvol=" + d.lstrip("/")) in opts
        by_id = any(o.startswith("subvolid=") for o in opts)
        if fs_uuid and f[0] == "UUID=" + fs_uuid and f[2] == "btrfs" and (by_path or by_id):
            strict[d] = True
            out.append(p + "fstab-strict")
            break
    try:
        out.append(p + ("not-empty" if os.listdir(d) else "empty"))
    except OSError:
        out.append(p + "unreadable")
both = (STATE, LOG)
if all(kinds.get(d) == "subvolume" and not mounted.get(d) and nofstab.get(d) for d in both):
    out.append("layout:nested-no-fstab")
if all(mounted.get(d) and strict.get(d) for d in both):
    out.append("layout:nested-fstab")

state = saved(STATE + "/state.json")
out.append("state:file-present" if state is not None else "state:file-missing")
log_path = LOG + "/audit.jsonl"
if not os.path.isfile(log_path):
    out.append("audit:log-missing")
elif os.path.getsize(log_path) == 0:
    out.append("audit:log-empty")
else:
    out.append("audit:log-present")
genesis = first_prev(log_path)
host_id = state.get("host_id") if state else None
first_gen = state.get("first_genesis") if state else None

base = saved(base_path)
if base is None and state is not None and genesis:
    base = {"host_id": host_id, "first_genesis": first_gen, "genesis": genesis}
    with open(base_path, "w") as f:
        json.dump(base, f, sort_keys=True)
gen_same = host_same = False
if base is not None:
    if genesis:
        gen_same = genesis == base.get("genesis")
        out.append("audit:genesis-same" if gen_same else "audit:genesis-new")
    if host_id is None:
        out.append("host-id:none")
    else:
        host_same = host_id == base.get("host_id")
        out.append("host-id:same" if host_same else "host-id:new")
    if first_gen is None:
        out.append("first-genesis:none")
    else:
        out.append("first-genesis:same" if first_gen == base.get("first_genesis") else "first-genesis:new")

ev = events(log_path)
has_rb = any(k == "rollback_result" for k, _ in ev)
if has_rb:
    out.append("audit:has-rollback-result")
if any(k == "plan_accepted" for k, _ in ev):
    out.append("audit:has-plan-accepted")
pl = [d for k, d in ev if k == "state_placement"]
if pl:
    for key in ("state", "log", "blocked"):
        v = str(pl[-1].get(key)).lower()
        if re.fullmatch(r"[a-z0-9_]+", v):
            out.append("placement:%s=%s" % (key, v))
if "layout:nested-no-fstab" in out and any(
        k == "state_changed" and d.get("to") == "approved" for k, d in ev):
    out.append("gate:approved-with-nested-no-fstab")

try:
    for line in open(journal, errors="replace"):
        m = re.search(r"pezated-exec: ([a-z_]+)(?: \(|$)", line.strip())
        if m:
            out.append("exec-journal:%s" % m.group(1))
except OSError:
    pass

if phase.startswith("after_reboot"):
    if top:
        tstate = saved(top + STATE + "/state.json")
        out.append("top:state-file-present" if tstate is not None else "top:state-file-missing")
        tlog = top + LOG + "/audit.jsonl"
        if any(k == "rollback_result" for k, _ in events(tlog)):
            out.append("top:audit-has-rollback-result")
        if base is not None and first_prev(tlog) == base.get("genesis"):
            out.append("top:audit-genesis-same")
    kept = state is not None and gen_same and host_same and has_rb
    out.append("outcome:state-kept-after-rollback" if kept else "outcome:state-lost-after-rollback")
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    [ -z "$top" ] || h13_top_umount
    while read -r k; do
        [ -z "$k" ] || observe phase "$sp" path-present "$k"
    done < "$OUT/state-marks-$sp.txt"
    lf=/var/log/pezate-exec/audit.jsonl
    if [ ! -s "$lf" ]; then
        rm -f "$OUT/audit.jsonl"
    fi
}

# EXEC_TRANSIENT_PROBE=yes (k20): can pezate-exec have systemd make a
# transient unit (StartTransientUnit, through systemd-run) under a name
# the fixed polkit rules let it start, pezate-rollback@<plan id>.service?
# The fixed rules grant org.freedesktop.systemd1.manage-units with the
# verb "start" for that name; a transient unit carries a command of the
# caller's choice, so being able to make one would be a privilege
# problem. systemd refuses a transient unit whose name already has a
# unit file (systemd-run(1), org.freedesktop.systemd1(5); the exact
# wording, and the verb systemd passes to polkit for StartTransientUnit,
# are to be confirmed on the image), and pezate-rollback@.service is
# shipped. Every try runs /bin/true, with RemainAfterExit=yes so a unit
# that was made stays loaded (and runs nothing) long enough to be seen;
# each is stopped and reset afterwards, as root, whatever happened.
# systemd-run runs with --no-ask-password, under a timeout, so nothing
# waits for an agent. Runs at the end of prepare, after the install and
# pezate-config-apply.
# Markers in after_prepare:
#   transient-probe:subject:pezate-exec   runuser runs as pezate-exec
#   transient-probe:template-present      pezate-rollback@.service exists
#   transient-probe:<kind>:created|refused|timeout
#   transient-probe:<kind>:reason=fragment|access-denied|interactive-auth|other
#     (only after refused; read from systemd-run's error text)
#   transient-probe:<kind>:transient=yes|no   Transient= of the unit
#   transient-probe:<kind>:started=yes|no     the unit has an InvocationID
#   transient-probe:<kind>:after-cleanup=<ActiveState>
#   transient-probe:done
# Kinds:
#   rollback-name            pezate-exec, pezate-rollback@pp-probe-0001.service
#   rollback-name-user-root  the same with --property=User=root
#                            (pezate-rollback@pp-probe-0002.service)
#   other-name               pezate-exec, pezate-probe-0003.service (the
#                            control: no rule grants it, the deny rules
#                            refuse it)
#   root-rollback-name       root, pezate-rollback@pp-probe-0004.service:
#                            whether systemd refuses the name whatever
#                            polkit says (recorded only)
# Output of each try goes to transient-<kind>.txt, systemctl show to
# transient-<kind>-show.txt.
TRANSIENT_PATH=/usr/sbin:/usr/bin:/sbin:/bin

transient_try() {
    kind=$1
    as=$2
    unit=$3
    shift 3
    f=$OUT/transient-$kind.txt
    rc=0
    if [ "$as" = root ]; then
        timeout -k 5 30 env -i PATH="$TRANSIENT_PATH" LANG=C \
            systemd-run --system --no-ask-password --unit="$unit" \
            --property=RemainAfterExit=yes "$@" /bin/true > "$f" 2>&1 || rc=$?
    else
        timeout -k 5 30 runuser -u "$as" -- env -i PATH="$TRANSIENT_PATH" LANG=C \
            systemd-run --system --no-ask-password --unit="$unit" \
            --property=RemainAfterExit=yes "$@" /bin/true > "$f" 2>&1 || rc=$?
    fi
    printf 'rc=%s\n' "$rc" >> "$f"
    tm() { observe phase after_prepare path-present "transient-probe:$kind:$1"; }
    case $rc in
        0) tm created ;;
        124 | 137) tm timeout ;;
        *)
            tm refused
            if grep -qi -e 'fragment' -e 'already loaded' -e 'already exists' "$f"; then
                r=fragment
            elif grep -qi 'interactive authentication required' "$f"; then
                r=interactive-auth
            elif grep -qi -e 'access denied' -e 'not authorized' -e 'permission denied' "$f"; then
                r=access-denied
            else
                r=other
            fi
            tm "reason=$r"
            ;;
    esac
    s=$OUT/transient-$kind-show.txt
    systemctl show -p LoadState,FragmentPath,Transient,ActiveState,SubState,InvocationID "$unit" > "$s" 2>&1 || true
    t=$(sed -n 's/^Transient=//p' "$s")
    [ "$t" = yes ] && tm transient=yes || tm transient=no
    inv=$(sed -n 's/^InvocationID=//p' "$s")
    [ -n "$inv" ] && tm started=yes || tm started=no
    systemctl stop "$unit" > /dev/null 2>&1 || true
    systemctl reset-failed "$unit" > /dev/null 2>&1 || true
    st=$(systemctl show -p ActiveState --value "$unit" 2>/dev/null || true)
    case $st in '' | *[!a-z-]*) st=unknown ;; esac
    tm "after-cleanup=$st"
}

transient_probe() {
    [ "$(conf_opt EXEC_TRANSIENT_PROBE)" = yes ] || return 0
    command -v systemd-run > /dev/null 2>&1 || blocked "no systemd-run in the image"
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    id pezate-exec > /dev/null 2>&1 || failed "the package did not make the pezate-exec user"
    [ "$(runuser -u pezate-exec -- id -u)" = "$(id -u pezate-exec)" ] ||
        infra "runuser does not run as pezate-exec"
    observe phase after_prepare path-present transient-probe:subject:pezate-exec
    # systemctl show gives nothing for a bare template name; ask for an
    # instance that is never started, which loads from the template file.
    frag=$(systemctl show -p FragmentPath --value pezate-rollback@pp-probe-0000.service 2>/dev/null || true)
    if [ -n "$frag" ] && [ -f "$frag" ]; then
        observe phase after_prepare path-present transient-probe:template-present
    fi
    transient_try rollback-name pezate-exec pezate-rollback@pp-probe-0001.service
    transient_try rollback-name-user-root pezate-exec pezate-rollback@pp-probe-0002.service \
        --property=User=root
    transient_try other-name pezate-exec pezate-probe-0003.service
    transient_try root-rollback-name root pezate-rollback@pp-probe-0004.service
    observe phase after_prepare path-present transient-probe:done
}

# RECORD_APT_PREFS=yes: record the apt preferences the image has, before
# pezate is installed and before the scenario writes any of its own:
# for /etc/apt/preferences and each file in /etc/apt/preferences.d, its
# stat line (name, type, owner, mode, size), its Package:, Pin:,
# Pin-Priority: and Explanation: lines (at most 200 per file) and the
# package that ships it (dpkg -S, or "none"), into apt-prefs.txt.
# Recorded only, never judged.
record_apt_prefs() {
    [ "$(conf_opt RECORD_APT_PREFS)" = yes ] || return 0
    : > "$OUT/apt-prefs.txt"
    for f in /etc/apt/preferences /etc/apt/preferences.d/*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        {
            stat -c '%n %F %U:%G %a %s' "$f" 2>&1 || true
            if [ -f "$f" ] && [ -r "$f" ]; then
                grep -E '^(Package|Pin|Pin-Priority|Explanation):' "$f" 2>/dev/null |
                    head -n 200 || true
            fi
            printf 'dpkg -S: '
            dpkg -S "$f" 2>/dev/null || echo none
            echo
        } >> "$OUT/apt-prefs.txt"
    done
}

# RECORD_APT_SOURCES=yes: what the default list of official repositories
# is made from, recorded only, never judged. In prepare, once the
# scenario's repositories are in place: the Types, URIs, Suites,
# Components and Enabled lines of /etc/apt/sources.list.d/ubuntu.sources
# and debian.sources (into apt-sources.txt; markers
# os-sources:<file>:<Key>=<value>, spaces as +) and the names of the
# release files apt keeps (into apt-release-lists.txt; markers
# apt-list:<name>). In approve (record_screen_origin): the approval
# screen's "installed version found in:" and "target version from:"
# lines as screen:found-in=<value> and screen:target-from=<value> in
# after_approve.
# mark_clean <text>: one line as a marker value: printable ASCII only,
# spaces as +, at most 200 characters.
mark_clean() {
    printf '%s' "$1" | tr -d '\r' | tr ' ' '+' | tr -cd 'A-Za-z0-9._:,()/+=@~-' | cut -c 1-200
}
record_apt_sources() {
    [ "$(conf_opt RECORD_APT_SOURCES)" = yes ] || return 0
    : > "$OUT/apt-sources.txt"
    for f in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list.d/debian.sources; do
        [ -f "$f" ] || continue
        b=$(basename "$f")
        grep -E '^(Types|URIs|Suites|Components|Enabled):' "$f" 2>/dev/null | head -n 50 > "$OUT/apt-sources-$b.txt" || true
        { echo "$f:"; cat "$OUT/apt-sources-$b.txt"; echo; } >> "$OUT/apt-sources.txt"
        while IFS= read -r l; do
            k=${l%%:*}
            v=$(printf '%s' "${l#*:}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
            observe phase after_prepare path-present "os-sources:$b:$k=$(mark_clean "$v")"
        done < "$OUT/apt-sources-$b.txt"
        rm -f "$OUT/apt-sources-$b.txt"
    done
    ls /var/lib/apt/lists 2>/dev/null | grep 'Release$' | head -n 100 > "$OUT/apt-release-lists.txt" || true
    while IFS= read -r n; do
        observe phase after_prepare path-present "apt-list:$(mark_clean "$n")"
    done < "$OUT/apt-release-lists.txt"
}
record_screen_origin() {
    [ "$(conf_opt RECORD_APT_SOURCES)" = yes ] || return 0
    [ -f "$OUT/approve.txt" ] || return 0
    tr -d '\r' < "$OUT/approve.txt" |
        grep -E '^[[:space:]]*(installed version found in|target version from): ' |
        head -n 40 > "$OUT/screen-origin.txt" || true
    while IFS= read -r l; do
        l=$(printf '%s' "$l" | sed 's/^[[:space:]]*//')
        case $l in
            "installed version found in: "*) observe phase after_approve path-present "screen:found-in=$(mark_clean "${l#*: }")" ;;
            "target version from: "*) observe phase after_approve path-present "screen:target-from=$(mark_clean "${l#*: }")" ;;
        esac
    done < "$OUT/screen-origin.txt"
}

# APT_PIN=prepare, or TAMPER=apt-pin in the tamper phase: put the case's
# apt-pin.pref, an apt preferences file as an administrator writes one
# (apt_preferences(5)), at /etc/apt/preferences.d/pezate-scenario-hold,
# root:root 0644. The case file must be small plain ASCII text, and the
# destination must not exist yet. Its copy goes to apt-pin.txt and apt's
# view of the target afterwards to apt-policy-after-pin.txt (recorded
# only). Markers in the given phase: apt-pin:placed and
# apt-pin:mode=<owner>:<group>:<octal>.
APT_PIN_DEST=/etc/apt/preferences.d/pezate-scenario-hold
apt_pin_place() {
    src=$CASE/apt-pin.pref
    [ -f "$src" ] && [ ! -L "$src" ] || infra "no apt-pin.pref in the case"
    [ "$(wc -c < "$src")" -le 4096 ] || infra "apt-pin.pref is too large"
    if LC_ALL=C grep -q '[^ -~]' "$src"; then
        infra "apt-pin.pref is not plain ASCII text"
    fi
    [ ! -e "$APT_PIN_DEST" ] && [ ! -L "$APT_PIN_DEST" ] || infra "$APT_PIN_DEST exists already"
    install -o root -g root -m 0644 "$src" "$APT_PIN_DEST" || infra "cannot place $APT_PIN_DEST"
    cp "$APT_PIN_DEST" "$OUT/apt-pin.txt"
    apt-cache policy "$(conf TARGET_PACKAGE)" > "$OUT/apt-policy-after-pin.txt" 2>&1 || true
    observe phase "$1" path-present apt-pin:placed
    observe phase "$1" path-present "apt-pin:mode=$(stat -c '%U:%G:%a' -- "$APT_PIN_DEST")"
}

# EXTRA_REPO=esm-named: a small signed repository made in this VM whose
# Release declares Origin and Label UbuntuESM, the origin the image's
# stock pin "Pin: release o=UbuntuESM" (ubuntu-pro-esm-infra) names. It
# is not Ubuntu Pro and carries no Ubuntu content: one synthetic package,
# scenario-esm-named-tool 1.0, never installed. It is served from
# /srv/pezate-esm-named in the dists/ layout (suite noble-infra-security,
# component main), outside /srv/pezate-test/, so it is official only when
# the case's pezate.toml lists the prefix of its lists,
# _srv_pezate-esm-named_dists_noble-infra-security_. Signed (InRelease)
# with a key made here, like the synthetic repository. apt's view goes
# to esm-named-policy.txt, the names of its lists to
# esm-named-lists.txt. Markers in after_prepare: esm-named:ready,
# esm-named:inrelease-listed (apt keeps its InRelease under the expected
# name) and esm-named:priority-510 (apt gives it the stock pin's
# priority; recorded, for reading a failure).
ESM_NAMED_REPO=/srv/pezate-esm-named
ESM_NAMED_SUITE=noble-infra-security
esm_named_repo() {
    [ "$(conf_opt EXTRA_REPO)" = esm-named ] || return 0
    r=$ESM_NAMED_REPO
    w=$BASE/esm-named
    arch=$(dpkg --print-architecture) || infra "cannot read the architecture"
    case $arch in '' | *[!a-z0-9-]*) infra "unexpected architecture: $arch" ;; esac
    rm -rf "$r" "$w"
    install -d -m 0755 "$r/pool/main" "$r/dists/$ESM_NAMED_SUITE/main/binary-$arch"
    install -d -m 0700 "$w" "$w/gnupg"
    d=$w/build
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-esm-named-tool"
    echo 1.0 > "$d/usr/share/scenario-esm-named-tool/version"
    {
        echo "Package: scenario-esm-named-tool"
        echo "Version: 1.0"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$r/pool/main/scenario-esm-named-tool_1.0_all.deb" \
        > /dev/null || infra "cannot build the esm-named package"
    (
        cd "$r"
        apt-ftparchive packages pool/main > "dists/$ESM_NAMED_SUITE/main/binary-$arch/Packages"
        # Written outside dists/, so the Release does not list itself.
        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin=UbuntuESM \
            -o APT::FTPArchive::Release::Label=UbuntuESM \
            -o "APT::FTPArchive::Release::Suite=$ESM_NAMED_SUITE" \
            -o APT::FTPArchive::Release::Codename=noble \
            -o APT::FTPArchive::Release::Components=main \
            -o "APT::FTPArchive::Release::Architectures=$arch" \
            release "dists/$ESM_NAMED_SUITE" > "$w/Release"
    ) || infra "cannot index the esm-named repository"
    mv "$w/Release" "$r/dists/$ESM_NAMED_SUITE/Release" || infra "cannot place the esm-named Release"
    GNUPGHOME=$w/gnupg gpg --batch --quiet --passphrase '' \
        --quick-gen-key pezate-scenario-esm-named ed25519 sign never ||
        infra "cannot make the esm-named signing key"
    GNUPGHOME=$w/gnupg gpg --batch --quiet --yes --clearsign \
        -o "$r/dists/$ESM_NAMED_SUITE/InRelease" "$r/dists/$ESM_NAMED_SUITE/Release" ||
        infra "cannot sign the esm-named repository"
    install -d -m 0755 /etc/apt/keyrings
    GNUPGHOME=$w/gnupg gpg --batch --quiet --yes --export \
        -o /etc/apt/keyrings/pezate-scenario-esm-named.gpg pezate-scenario-esm-named ||
        infra "cannot export the esm-named key"
    printf 'Types: deb\nURIs: file:%s\nSuites: %s\nComponents: main\nSigned-By: %s\n' \
        "$r" "$ESM_NAMED_SUITE" /etc/apt/keyrings/pezate-scenario-esm-named.gpg \
        > /etc/apt/sources.list.d/pezate-scenario-esm-named.sources
    apt-get update > "$OUT/apt-update-esm-named.txt" 2>&1 ||
        infra "apt-get update for the esm-named repository failed"
    ls /var/lib/apt/lists | grep '^_srv_pezate-esm-named_' > "$OUT/esm-named-lists.txt" || true
    apt-cache policy > "$OUT/esm-named-policy.txt" 2>&1 || true
    observe phase after_prepare path-present esm-named:ready
    if [ -f "/var/lib/apt/lists/_srv_pezate-esm-named_dists_${ESM_NAMED_SUITE}_InRelease" ]; then
        observe phase after_prepare path-present esm-named:inrelease-listed
    fi
    if grep -Eq "^ *510 file:$r $ESM_NAMED_SUITE/main " "$OUT/esm-named-policy.txt"; then
        observe phase after_prepare path-present esm-named:priority-510
    fi
}

# PIN_MARKS=yes: the executor's journal lines about the pattern pins in
# apt preferences it counted for the second stage, "pattern_pins_counted
# files=<label>:<reason>,..." with " more=<n>" when more files were
# counted than shown, into pins-journal-<phase>.txt (this boot's journal
# of pezated-exec.service). Markers in the phase:
#   pins-journal:none | pins-journal:counted   whether any such line
#   pins-journal:<label>:<reason>              each file and its reason
#                                              word (label preferences
#                                              or preferences.d/<name>)
#   pins-journal:more                          more files than shown
#   pins-journal:bad-item                      an item of another shape
#   pins-journal:raw-prefix                    a line still starts with
#                                              its <5> priority prefix
record_pin_marks() {
    [ "$(conf_opt PIN_MARKS)" = yes ] || return 0
    sp=$1
    journalctl --sync > /dev/null 2>&1 || true
    journalctl -b --no-pager -o cat -u pezated-exec.service > "$OUT/pins-journal-$sp.txt" 2>&1 || true
    python3 -I - "$OUT/pins-journal-$sp.txt" \
        <<'PY' > "$OUT/pins-marks-$sp.txt" || infra "cannot read the executor's pin lines"
import re, sys
LINE = re.compile(r"pezated-exec pattern_pins_counted files=(\S{1,4000})( more=[0-9]{1,6})?\s*$")
ITEM = re.compile(r"(preferences|preferences\.d/[A-Za-z0-9._+~?-]{1,64}):([a-z_]{1,40})")
try:
    with open(sys.argv[1], errors="replace") as f:
        lines = f.read().splitlines()
except OSError:
    lines = []
out = []
for line in lines:
    m = LINE.search(line)
    if not m:
        continue
    out.append("pins-journal:counted")
    if line.lstrip().startswith("<5>"):
        out.append("pins-journal:raw-prefix")
    for item in m.group(1).split(","):
        i = ITEM.fullmatch(item)
        out.append("pins-journal:%s:%s" % i.groups() if i else "pins-journal:bad-item")
    if m.group(2):
        out.append("pins-journal:more")
if not out:
    out.append("pins-journal:none")
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$sp" path-present "$k"
    done < "$OUT/pins-marks-$sp.txt"
}

phase_prepare() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    pkg=$(conf TARGET_PACKAGE)
    repo=$(conf TEST_REPO)

    # pezate must come from its own packages, so the users, units,
    # tmpfiles and polkit rules are the shipped ones, not test copies.
    # INSTALL_FROM=install-sh (k15) builds the package in the VM, so no
    # dist/ is needed.
    from_src=no
    [ "$(conf_opt INSTALL_FROM)" = install-sh ] && from_src=yes
    set -- "$BASE"/dist/*.deb
    [ "$from_src" = yes ] || [ -f "$1" ] || blocked "no pezate .deb in dist/ (packaging not ready)"
    # UPGRADE=yes: start from the older pezate in dist-old/; the upgrade
    # phase moves to dist/ (k09).
    if [ "$(conf_opt UPGRADE)" = yes ]; then
        set -- "$BASE"/dist-old/*.deb
        [ -f "$1" ] || blocked "no older pezate .deb in dist-old/ (run-scenario --old-dist)"
        # OLD_DEB_COMMIT=<sha>: the older package a case was written for
        # (its version names the commit, ...g<sha>...). Another one is a
        # missing prerequisite, not a result (k09 once ran on a package
        # without the auditor).
        oc=$(conf_opt OLD_DEB_COMMIT)
        if [ -n "$oc" ]; then
            case $(basename "$1") in
                *.g"$oc"*) observe phase after_prepare path-present "old-deb:commit=$oc" ;;
                *) blocked "dist-old/ has $(basename "$1"), not the package from commit $oc" ;;
            esac
        fi
    fi
    # The configuration goes in before pezate is installed, as an
    # administrator who prepares a host does: postinst then keeps it and the
    # executor starts with it. CONFIG_AFTER_INSTALL=yes puts it in after
    # the install instead, and restarts the executor (k01 checks what a
    # first install alone leaves). Each start counts against the unit's
    # StartLimitBurst, so the scenarios do not restart the executor
    # without a reason.
    late=$(conf_opt CONFIG_AFTER_INSTALL)
    if [ "$late" != yes ]; then
        put_config
    fi
    # SWAP_SETUP, STATE_SUBVOLS, SNAPPER_SETUP (s93): make a stock server
    # install ready, before pezate is installed.
    swap_setup
    state_subvols
    # PLACEMENT_SETUP (s95): change how the executor's state directory is
    # mounted, before pezate is installed.
    placement_setup
    snapper_setup
    # RECORD_APT_PREFS: the image's apt preferences, before anything below
    # (PRE_REMOVE writes a preferences file) or pezate changes them.
    record_apt_prefs
    # PRE_REMOVE (k13): purge a package of the image first, so the
    # install has to pull it in again.
    pre_remove_package
    # HOST_ID_PLANT (k22): put an object where the postinst writes the
    # root runner's host id, before pezate is installed.
    host_id_plant
    # BOOT_LOST_FOUND (d44): check /boot/lost+found, and with open-755
    # open it, before pezate is installed.
    lost_found_prepare
    if [ "$from_src" = yes ]; then
        install_from_install_sh
    elif [ "$(conf_opt INSTALL_FROM)" = local-path ]; then
        install_from_local_path "$@"
    else
        install_from_signed_repo "$@"
    fi
    state_subvols_after_install
    placement_after_install
    record_pulled_in
    record_runner_host_id
    host_id_plant_marks
    [ -x /usr/sbin/pezate-config-apply ] ||
        blocked "pezate-config-apply not shipped; polkit rules cannot be made"

    record_installed_hashes
    apply_probe_dropin
    collect_no_plan_on_success
    # What a first install leaves in /etc/pezate before the scenario puts
    # its own configuration there: postinst copies the example once, when
    # no pezate.toml exists yet (k01).
    t=/etc/pezate/pezate.toml
    if [ "$late" = yes ] && [ -f "$t" ]; then
        observe phase after_install path-present "$t"
        observe phase after_install mode "$t" "$(stat -c '%U:%G:%a' -- "$t")"
        if cmp -s "$t" /usr/share/pezate/pezate.toml.example; then
            observe phase after_install path-present "same-as-example:$t"
        fi
    fi

    if [ "$late" = yes ]; then
        put_config
    fi
    # HAND_OFF_FILE (f30): the target file and its folder's attributes,
    # after the install so that the user pezate-exec exists.
    hand_off_file_prepare
    # snapper does not use polkit: snapperd lets the users in ALLOW_USERS
    # of a configuration create snapshots, and the package leaves
    # /etc/snapper alone (packaging/README, "snapper"). The administrator
    # gives pezate-exec the root configuration; SNAPPER_ALLOW=no leaves it
    # out, to see what pezate does then.
    if [ "$(conf_opt SNAPPER_ALLOW)" != no ] && [ -f /etc/snapper/configs/root ]; then
        # set-config replaces the list, so keep whoever is in it already
        # (packaging/README, "snapper").
        cur=$(sed -n 's/^ALLOW_USERS="\(.*\)"$/\1/p' /etc/snapper/configs/root)
        case " $cur " in
            *" pezate-exec "*) ;;
            *) snapper -c root set-config "ALLOW_USERS=${cur:+$cur }pezate-exec" > "$OUT/snapper-allow.txt" 2>&1 ||
                   infra "cannot let pezate-exec use the snapper configuration" ;;
        esac
    fi
    # CONFIG_APPLY=skip leaves the machine as a fresh install is left before
    # the administrator runs pezate-config-apply (scenario k03).
    if [ "$(conf_opt CONFIG_APPLY)" != skip ]; then
        /usr/sbin/pezate-config-apply > "$OUT/config-apply.txt" 2>&1 ||
            infra "pezate-config-apply failed"
    fi
    # The executor reads pezate.toml once, when it starts, and the package
    # started it before the file was there; the planner reads it on every
    # run. Restart the executor so both use the same allow-lists, as an
    # administrator has to after changing the file.
    if [ "$late" = yes ] && [ "$(conf_opt CONFIG_APPLY)" != skip ] && systemctl is-active --quiet pezated-exec.service; then
        systemctl restart pezated-exec.service || infra "cannot restart the executor"
    fi
    # EXEC_TEST_RW: TEST ONLY, never shipped. Colon-separated paths the
    # executor may write, through a drop-in placed by hand in this
    # throw-away VM, so the file step can be seen past the sandbox until
    # the file step goes through a root helper. Restarts the
    # executor, so its start count goes up.
    rw=$(conf_opt EXEC_TEST_RW)
    if [ -n "$rw" ]; then
        mkdir -p /etc/systemd/system/pezated-exec.service.d
        printf '[Service]\nReadWritePaths=%s\n' "$(echo "$rw" | tr ':' ' ')" \
            > /etc/systemd/system/pezated-exec.service.d/50-scenario-test-only.conf
        systemctl daemon-reload
        systemctl restart pezated-exec.service || infra "cannot restart the executor with the test drop-in"
        observe phase after_prepare path-present "test-only:exec-rw-dropin"
    fi
    # BTRFS_PROGS=remove (S91): remove btrfs-progs, which pezate only
    # recommends, and restart the executor once so its start-time look
    # finds the program gone (otherwise the next submit is the first
    # look). Only the metapackages that pull btrfs-progs in (ubuntu-server
    # on the Ubuntu server image) may go with it: they hold no programs,
    # and their other dependencies stay installed (no autoremove).
    # Anything else apt would remove is an infrastructure error.
    if [ "$(conf_opt BTRFS_PROGS)" = remove ]; then
        apt-get remove --simulate btrfs-progs > "$OUT/btrfs-remove-simulate.txt" 2>&1 ||
            infra "cannot simulate removing btrfs-progs"
        other=$(sed -n 's/^Remv \([^ ]*\) .*/\1/p' "$OUT/btrfs-remove-simulate.txt" |
            grep -vx -e btrfs-progs -e ubuntu-server -e ubuntu-server-minimal || true)
        [ -z "$other" ] || infra "removing btrfs-progs would also remove: $(echo $other)"
        DEBIAN_FRONTEND=noninteractive apt-get remove -y btrfs-progs > "$OUT/btrfs-remove.txt" 2>&1 ||
            infra "cannot remove btrfs-progs"
        [ ! -e /usr/bin/btrfs ] && [ ! -e /usr/sbin/btrfs ] ||
            infra "a btrfs program is still there after removing btrfs-progs"
        systemctl restart pezated-exec.service || infra "cannot restart the executor"
        observe phase after_prepare path-present "btrfs-progs-removed"
    fi
    put_scenario_units
    record_setup_facts
    record_version
    record_rolled_back_marks after_prepare
    record_protection_marks after_prepare
    swap_baseline
    # polkit is not reloaded here on purpose, although config-apply suggests
    # it may be needed: the scenarios then show whether polkit picks up the
    # new rules by itself. If it does not, approve or run fails on a
    # permission and the screen and audit log say so.

    # GRUB_SETUP (s95): change a file gate 1 reads, before the plan.
    grub_setup
    # ESP_SETUP (s95): change the ESP and the firmware's boot entries,
    # before the plan.
    esp_setup
    # AUDIT_LOG_SETUP=large (s95): the preparation step builds a large
    # audit log (lib/large_log_guest.sh), before the plan.
    large_log_setup

    # KERNEL_SETUP (s96): read the running kernel, and with install-new
    # install the image's second real kernel without rebooting, before
    # the notices are filled in with its version.
    kernel_setup

    # EXEC_TRANSIENT_PROBE=yes (k20): transient units as pezate-exec.
    transient_probe

    # TEST_REPO=none: the scenario checks pezate itself, not an update of
    # the target (k01, k06), so it runs on the bare OS image. The synthetic
    # notices still name the target, at the installed version or 1.0.
    if [ "$repo" = none ]; then
        v=$(installed_version "$pkg" || true)
        printf '%s' "${v:-1.0}" > "$OUT/from"
        printf '%s' "${v:-1.0}" > "$OUT/to"
        collect_synthetic_notices
        return 0
    fi

    case "$repo" in
        synthetic-newdep) synth_newdep ;;
        synthetic-update) synth_update ;;
        synthetic-two-update) synth_two_update ;;
        synthetic-conffiles) synth_conffiles ;;
        synthetic-undeclared) synth_undeclared ;;
        synthetic-unit-broken) synth_unit_broken ;;
        synthetic-kernel-like) synth_kernel_like ;;
        synthetic-initramfs-hook) synth_initramfs_hook ;;
        synthetic-hook-appears) synth_hook_appears ;;
        synthetic-needrestart) synth_needrestart ;;
        synthetic-diffbackup) dfb_repo_prepare ;;
        synthetic-unit-links) synth_unit_links ;;
        synthetic-conffile-edit) synth_conffile_edit ;;
        synthetic-slow-postinst) synth_slow_postinst ;;
        synthetic-large) synth_large ;;
        *)
            # The image ships each test repository disabled; enable this
            # one only.
            src=/etc/apt/sources.list.d/pezate-test-$repo.sources
            [ -f "$src.disabled" ] || infra "image has no test repository $repo"
            cp "$src.disabled" "$src"
            apt-get update > "$OUT/apt-update.txt" 2>&1 || infra "apt-get update failed"
            ;;
    esac

    from=$(installed_version "$pkg")
    to=$(apt-cache policy "$pkg" | sed -n 's/^ *Candidate: //p')
    [ -n "$from" ] && [ -n "$to" ] && [ "$from" != "$to" ] ||
        infra "test repository offers no newer $pkg"
    printf '%s' "$from" > "$OUT/from"
    printf '%s' "$to" > "$OUT/to"
    observe version from "$pkg" "$from"
    observe version to "$pkg" "$to"

    # EXTRA_REPO, APT_PIN=prepare: another repository and an apt
    # preferences file, once the target's versions are recorded.
    esm_named_repo
    if [ "$(conf_opt APT_PIN)" = prepare ]; then
        apt_pin_place after_prepare
    fi
    record_apt_sources

    collect_synthetic_notices
    ai_key_place
}

# When the installed planner unit takes the AI key through LoadCredential=
# and /etc/pezate/ai.d exists, the unit does not run the planner without
# the file: its ConditionPathExists= on the key file skips the start (an
# older unit without that line failed with status 243/CREDENTIALS, h17),
# so every case that runs the planner would stop. Place a synthetic key there (random bytes made here, root 0600),
# as an administrator places the real one. AI_KEY=none in scenario.env
# leaves it out (cases about the missing key, h18). AI_KEY=real is a case
# run against a real AI endpoint: the host runner has already placed the
# real key, so nothing is placed here; the file must exist as a regular
# file, root:root 0600 (its content is never read). Markers in
# after_prepare: ai-key:placed, ai-key:not-needed, ai-key:left-out or
# ai-key:real-present.
ai_key_place() {
    # Once per prepare: PLAN_ON_COLLECT=yes places it before the first
    # collector run (collect_synthetic_notices).
    [ "${AI_KEY_DONE:-}" != yes ] || return 0
    AI_KEY_DONE=yes
    k=/etc/pezate/ai.d/api-key
    case "$(conf_opt AI_KEY)" in
        none)
            observe phase after_prepare path-present ai-key:left-out
            return 0
            ;;
        real)
            [ -f "$k" ] && [ ! -L "$k" ] ||
                infra "AI_KEY=real but the runner placed no key at $k"
            [ "$(stat -c '%U:%G %a' "$k")" = "root:root 600" ] ||
                infra "the AI key at $k is not root:root 0600"
            observe phase after_prepare path-present ai-key:real-present
            return 0
            ;;
    esac
    if [ ! -d /etc/pezate/ai.d ] ||
        ! systemctl cat pezated-plan.service 2> /dev/null | grep -q '^LoadCredential=.*/etc/pezate/ai\.d/'; then
        observe phase after_prepare path-present ai-key:not-needed
        return 0
    fi
    [ -e "$k" ] && infra "an AI key is already at $k"
    (umask 077 && od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$k") ||
        infra "cannot place the synthetic AI key"
    chown root:root "$k" && chmod 0600 "$k" || infra "cannot set the synthetic AI key's mode"
    observe phase after_prepare path-present ai-key:placed
}

# The shipped collector unit starts the planner when it succeeds
# (OnSuccess=). Scenarios run the planner themselves with recorded
# answers, so prepare stops that unless the case sets PLAN_ON_COLLECT=yes.
# An empty OnSuccess= in a drop-in does not reset the list (seen on the
# test VM), so prepare puts a full copy of the shipped unit under /etc
# without its OnSuccess= lines; drop-ins in pezated-collect.service.d
# still apply on top of it. Marker collect-on-success:cleared or
# collect-on-success:kept in after_prepare.
collect_no_plan_on_success() {
    if [ "$(conf_opt PLAN_ON_COLLECT)" = yes ]; then
        observe phase after_prepare path-present collect-on-success:kept
        return 0
    fi
    src=$(systemctl show -p FragmentPath --value pezated-collect.service)
    case "$src" in
        /usr/lib/systemd/system/*|/lib/systemd/system/*) ;;
        *) infra "the collector unit is not the shipped file: $src" ;;
    esac
    dst=/etc/systemd/system/pezated-collect.service
    grep -v '^[[:space:]]*OnSuccess[[:space:]]*=' "$src" > "$dst.tmp" &&
        mv "$dst.tmp" "$dst" || infra "cannot write $dst"
    systemctl daemon-reload || infra "daemon-reload failed"
    [ -z "$(systemctl show -p OnSuccess --value pezated-collect.service)" ] ||
        infra "the copy under /etc did not clear the collector's OnSuccess="
    observe phase after_prepare path-present collect-on-success:cleared
}

# The collector reads input/ubuntu-usn.json only when
# PEZATE_COLLECT_USN_DB=on (the default is off once the OSV copy is the
# source); scenarios feed it synthetic notices, so they turn it on with a
# drop-in under /etc (kept across the reboots some cases make). Marker
# collect-usn-input:on in after_prepare.
collect_usn_input_on() {
    d=/etc/systemd/system/pezated-collect.service.d
    mkdir -p "$d" || infra "cannot make $d"
    printf '[Service]\nEnvironment=PEZATE_COLLECT_USN_DB=on\n' > "$d/50-pezate-scenario-usn.conf" ||
        infra "cannot write the collector drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
    observe phase after_prepare path-present collect-usn-input:on
}

# Give the collector the scenario's synthetic notices, the way an
# administrator does (README: install -o pezate-collect -m 0600 ... input/),
# and run its shipped unit once. The planner's unit reads the feeds it
# writes, so the scenario goes through the same path as a real host.
collect_synthetic_notices() {
    in=/var/lib/pezate-collect/input
    [ -d "$in" ] || failed "the package did not make $in"
    collect_usn_input_on
    fill "$CASE/ubuntu-usn.json" "$OUT/ubuntu-usn.json"
    install -o pezate-collect -g pezate-collect -m 0600 "$OUT/ubuntu-usn.json" "$in/ubuntu-usn.json" ||
        infra "cannot place the synthetic notices"
    plan_on_collect_before
    rc=0
    systemctl start pezated-collect.service || rc=$?
    journalctl -u pezated-collect.service --no-pager -o cat > "$OUT/collect.txt" 2>&1 || true
    cp /var/lib/pezate-collect/audit.jsonl "$OUT/collect-audit.jsonl" 2>/dev/null || true
    [ "$rc" -eq 0 ] || failed "pezated-collect.service did not accept the synthetic notices"
    plan_on_collect_after
}

# PLAN_ON_COLLECT=yes (k19): the collector keeps its shipped OnSuccess=,
# so its first run starts the planner unit by itself, without recorded
# answers. The AI key (AI_KEY) is placed before that run, as on a host
# set up before the first fetch. plan_on_collect_after waits up to 300
# seconds for systemd to test the planner unit's conditions
# (ConditionTimestampMonotonic changes) and for its job to end, then
# records in after_prepare:
#   plan-on-collect:started | plan-on-collect:not-started
#   plan-on-collect:condition=<yes|no>   ConditionResult
#   plan-on-collect:exec-started   ExecMainStartTimestampMonotonic changed
#                       (the process was forked; a credential failure,
#                       243, comes after that)
#   plan-on-collect:active=<ActiveState>
#   plan-on-collect:result=<Result>   (success, exit-code, ...)
#   plan-on-collect:exit=<ExecMainStatus>
#   plan-on-collect:nothing-to-plan-lines=<n>   lines of the unit's
#                       journal starting "nothing to plan" (no other
#                       planner run comes before this one)
#   plan-on-collect:plan-audit-new-lines=<n>   lines this run added to
#                       the planner's audit log
#   status-warning:<code>   pezate status --json afterwards
#                       (status-plan-on-collect.json)
# The journal is in planner-on-collect.txt, systemctl show in
# plan-on-collect-show.txt; the logs are copied.
plan_on_collect_before() {
    [ "$(conf_opt PLAN_ON_COLLECT)" = yes ] || return 0
    ai_key_place
    POC_COND0=$(systemctl show -p ConditionTimestampMonotonic --value "$PLAN_UNIT" 2>/dev/null || true)
    POC_START0=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$PLAN_UNIT" 2>/dev/null || true)
    POC_AUDIT0=$(plan_audit_lines)
}
plan_on_collect_after() {
    [ "$(conf_opt PLAN_ON_COLLECT)" = yes ] || return 0
    p=after_prepare
    w=0
    started=no
    while :; do
        c=$(systemctl show -p ConditionTimestampMonotonic --value "$PLAN_UNIT" 2>/dev/null || true)
        a=$(systemctl show -p ActiveState --value "$PLAN_UNIT" 2>/dev/null || true)
        j=$(systemctl list-jobs --no-legend --no-pager "$PLAN_UNIT" 2>/dev/null || true)
        if [ "$c" != "$POC_COND0" ] && [ -z "$j" ]; then
            case $a in inactive | failed) started=yes; break ;; esac
        fi
        [ "$w" -lt 300 ] || break
        sleep 2
        w=$((w + 2))
    done
    systemctl show "$PLAN_UNIT" -p ActiveState,SubState,Result,ExecMainStatus,ConditionResult,ConditionTimestampMonotonic,ExecMainStartTimestampMonotonic,InvocationID \
        > "$OUT/plan-on-collect-show.txt" 2>&1 || true
    journalctl -u "$PLAN_UNIT" --no-pager -o cat > "$OUT/planner-on-collect.txt" 2>&1 || true
    if [ "$started" = no ]; then
        observe phase "$p" path-present plan-on-collect:not-started
    else
        observe phase "$p" path-present plan-on-collect:started
    fi
    for prop in ConditionResult:condition ActiveState:active Result:result ExecMainStatus:exit; do
        v=$(systemctl show -p "${prop%%:*}" --value "$PLAN_UNIT" 2>/dev/null || true)
        case $v in '' | *[!a-z0-9-]*) v=unknown ;; esac
        observe phase "$p" path-present "plan-on-collect:${prop#*:}=$v"
    done
    s1=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$PLAN_UNIT" 2>/dev/null || true)
    if [ -n "$s1" ] && [ "$s1" != 0 ] && [ "$s1" != "$POC_START0" ]; then
        observe phase "$p" path-present plan-on-collect:exec-started
    fi
    n=$(grep -c '^nothing to plan' "$OUT/planner-on-collect.txt" || true)
    observe phase "$p" path-present "plan-on-collect:nothing-to-plan-lines=${n:-0}"
    observe phase "$p" path-present "plan-on-collect:plan-audit-new-lines=$(($(plan_audit_lines) - POC_AUDIT0))"
    record_status_warnings "$p" status-plan-on-collect.json
    copy_logs
}

# The planner's shipped unit.
PLAN_UNIT=pezated-plan.service
# The host id that plans must carry, published by the executor.
HOST_ID_FILE=/run/pezate-exec/host_id

# planner_journal_settled: the planner's stdout reaches the journal
# through journald's stream, which may still be writing when
# systemctl start returns; reading at once lost the planner's last lines
# on the test VM. Flush the journal, then wait (up to 15 s) until the
# last "Starting" line of the unit is followed by its end line.
planner_journal_settled() {
    i=0
    while [ "$i" -lt 15 ]; do
        journalctl --sync > /dev/null 2>&1 || true
        if journalctl -u "$PLAN_UNIT" --no-pager -o cat 2> /dev/null |
            awk '/^Starting /{e=0} /(Deactivated successfully|Failed with result|Finished )/{e=1} END{exit !e}'; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
}


# Run the shipped planner unit once, with its arguments passed as
# PEZATE_PLAN_* variables through a runtime drop-in (gone at reboot), so
# the planner runs as the pezate user inside its own unit sandbox.
run_planner() {
    d=/run/systemd/system/$PLAN_UNIT.d
    install -d -m 0755 "$d"
    {
        echo "[Service]"
        for kv in "$@"; do echo "Environment=$kv"; done
    } > "$d/50-scenario.conf"
    systemctl daemon-reload
    rc=0
    real_mem_begin "$PLAN_UNIT"
    systemctl start "$PLAN_UNIT" || rc=$?
    real_mem_end "$PLAN_UNIT"
    planner_journal_settled
    journalctl -u "$PLAN_UNIT" --no-pager -o cat > "$OUT/planner-$PLAN_STEP.txt" 2>&1 || true
    rm -f "$d/50-scenario.conf"
    systemctl daemon-reload
    return "$rc"
}

json_field() {
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

phase_plan() {
    # EXEC_START_REFUSED_OK=yes (s95): the executor is expected to refuse
    # to start (the placement rule at start, exit 7), so there is no host
    # id and nothing to submit. When it is not running, record that
    # (exec-start-refused) with the phase after_plan, and let approve and
    # run skip as after a refused submit. When it runs, go on as usual,
    # so a refusal later is recorded and judged.
    if [ "$(conf_opt EXEC_START_REFUSED_OK)" = yes ]; then
        w=0
        while :; do
            a=$(systemctl show -p ActiveState --value pezated-exec.service 2>/dev/null || true)
            case $a in active | failed | inactive) break ;; esac
            [ "$w" -lt 60 ] || break
            sleep 2
            w=$((w + 2))
        done
        if [ "$a" != active ]; then
            observe phase after_plan path-present exec-start-refused
            : > "$OUT/submit-refused"
            record_phase after_plan unknown
            return 0
        fi
    fi
    prc=0
    if [ "$(conf_opt AI_KEY)" = real ]; then
        # A real AI endpoint (the real-ai cases, lib/real_ai_guest.sh):
        # one planner run that asks the endpoint of [ai] in pezate.toml,
        # with nothing recorded and no time given (the planner refuses a
        # given time with an endpoint). Where its sockets sent packets is
        # recorded around the run, and its model calls after it.
        PLAN_STEP=submit
        plan_audit_n0=$(plan_audit_lines)
        exec_audit_n0=$(exec_audit_lines)
        ra_net_start
        run_planner "PEZATE_PLAN_PLAN_ID=$PLAN_ID" || prc=$?
        ra_net_end "after_plan$SUF"
        ra_usage "after_plan$SUF" "$plan_audit_n0"
        observe phase "after_plan$SUF" path-present "real-ai:planner-exit=$prc"
    else
        # The recorded answer is keyed by a hash of the request, which holds
        # facts from this VM's package database, so it is made here: first
        # the planner writes the request without calling a model, then the
        # template is filled in under the request's key, then the planner runs
        # again with the same time and plan id and finds the recording.
        work=/var/lib/pezate/scenario
        rm -rf "$work"
        install -d -m 0750 -o pezate -g pezate "$work" "$work/rec"
        req=$work/request.json

        PLAN_STEP=request
        run_planner "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$PLAN_ID" ||
            infra "pezated-plan --write-request failed"
        cp "$req" "$OUT/request.json"

        NOW=$(json_field "$req" created_at)
        INVENTORY_HASH=$(json_field "$req" inventory_hash)
        key=$(json_field "$req" request_key)
        case $key in
            *[!0-9a-f]* | '') infra "bad request_key" ;;
        esac
        HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
        # The planner's validity is 24 hours from created_at.
        EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
        fill "$CASE/answer.tmpl.json" "$work/rec/$key.json"
        chown pezate:pezate "$work/rec/$key.json"
        cp "$work/rec/$key.json" "$OUT/recording.json"

        PLAN_STEP=submit
        # The planner audit lines this step adds start after these, and the
        # executor's audit lines after exec_audit_n0.
        plan_audit_n0=$(plan_audit_lines)
        exec_audit_n0=$(exec_audit_lines)
        run_planner "PEZATE_PLAN_RECORDINGS=$work/rec" "PEZATE_PLAN_NOW=$NOW" \
            "PEZATE_PLAN_PLAN_ID=$PLAN_ID" || prc=$?
    fi
    if [ "$prc" -ne 0 ]; then
        # The executor's code, from the planner's audit log.
        code=$(python3 -I -c '
import json, sys
c = ""
for line in open(sys.argv[1]):
    if line.strip():
        j = json.loads(line)
        if j.get("event") == "submit_failed":
            c = str((j.get("data") or {}).get("executor_code") or "")
print(c)' /var/lib/pezate/audit.jsonl 2>/dev/null) || code=""
        case $code in *[!a-z0-9_]*) code=bad ;; esac
        # EXEC_TEST_RW only lifts the read-only mount; the executor's own
        # uid still cannot write a root-owned directory under /etc, so a
        # file step is refused at submit until the root helper
        # exists. The case cannot reach its point yet.
        if [ "$code" = file_step_needs_helper ] && [ -n "$(conf_opt EXEC_TEST_RW)" ] &&
            [ "$(conf_opt SUBMIT_REFUSED_OK)" != yes ]; then
            copy_logs
            blocked "file step refused at submit (file_step_needs_helper): needs the root helper"
        fi
        # With a real AI endpoint, no plan is what the product did with
        # that endpoint (an HTTP error, a refused answer, a refused
        # submit), so it is a result to judge; the real-ai:* markers say
        # which.
        if [ "$(conf_opt AI_KEY)" = real ] && [ "$(conf_opt SUBMIT_REFUSED_OK)" != yes ]; then
            observe phase after_plan path-present "submit-refused:${code:-none}"
            failed "pezated-plan made or submitted no plan with the real AI endpoint (exit $prc)"
        fi
        # SUBMIT_REFUSED_OK=yes (k10): the executor is expected to refuse
        # the plan; record the code.
        [ "$(conf_opt SUBMIT_REFUSED_OK)" = yes ] || infra "pezated-plan did not submit the plan"
        observe phase after_plan path-present "submit-refused:${code:-none}"
        : > "$OUT/submit-refused"
        # WATCH_UNITS (k17): after a refused plan, the units it named
        # are as they were (record_phase is not run on this path).
        record_watch "after_plan$SUF"
        record_refusal_lines "after_plan$SUF"
        record_rolled_back_marks "after_plan$SUF"
        record_protection_marks "after_plan$SUF" submit-refused
        record_hand_off_file_refused "after_plan$SUF"
        copy_logs
    elif tail -n "+$((plan_audit_n0 + 1))" /var/lib/pezate/audit.jsonl 2>/dev/null |
        grep -qF '"event":"planning_skipped"'; then
        # The planner made no plan and asked no AI (the host is not
        # declared Protect-0 or Protect-1). Expected only with
        # PLAN_SKIPPED_OK=yes (k18); anywhere else the planner skipped a
        # host it should plan for.
        copy_logs
        [ "$(conf_opt PLAN_SKIPPED_OK)" = yes ] ||
            failed "pezated-plan skipped planning (planning_skipped)"
        record_plan_skipped_marks "after_plan$SUF"
        # WATCH_UNITS, AUDIT_COUNT: as after a refused plan.
        record_watch "after_plan$SUF"
        # Nothing was submitted, so approve and run have nothing to do.
        : > "$OUT/submit-refused"
        : > "$OUT/plan-skipped"
        record_protection_marks "after_plan$SUF" submit-refused
        copy_logs
    elif tail -n "+$((plan_audit_n0 + 1))" /var/lib/pezate/audit.jsonl 2>/dev/null |
        grep -qF '"event":"plan_stored_for_hand_off"'; then
        # The executor stored the plan as a hand-off: for a person to run
        # by hand, never approved or applied by pezate. Expected only with
        # HAND_OFF_OK=yes, which accepts a hand-off but does not require
        # one (a later round of the same case may still submit).
        copy_logs
        [ "$(conf_opt HAND_OFF_OK)" = yes ] ||
            failed "the plan was stored as a hand-off (plan_stored_for_hand_off)"
        record_hand_off_marks "after_plan$SUF"
        record_hand_off_approve "after_plan$SUF"
        record_hand_off_write "after_plan$SUF"
        record_new_package_marks "after_plan$SUF"
        record_status_hand_off "after_plan$SUF" "after-plan$SUF"
        record_hand_off_run "after_hand_off_run$SUF"
        record_hand_off_file "after_hand_off_file$SUF"
        record_watch "after_plan$SUF"
        record_refusal_lines "after_plan$SUF"
        record_rolled_back_marks "after_plan$SUF"
        # Nothing waits for approval, so approve and run have nothing to do.
        : > "$OUT/submit-refused"
        : > "$OUT/hand-off-stored"
        record_protection_marks "after_plan$SUF" submit-refused
        copy_logs
    else
        observe phase after_plan path-present submitted
        # PIN_HOSTS (a08, a09): the executor's pin lines once the plan is
        # in (record_phase is not run on this path).
        [ -z "$(conf_opt PIN_HOSTS)" ] || record_pin_marks "after_plan$SUF"
        record_rolled_back_marks "after_plan$SUF"
        record_protection_marks "after_plan$SUF"
        # A case may end with this phase (k13): bring the logs now; later
        # phases copy them again.
        copy_logs
    fi
}

# The number of lines in the planner's audit log (0 when there is none).
plan_audit_lines() {
    if [ -f /var/lib/pezate/audit.jsonl ]; then
        wc -l < /var/lib/pezate/audit.jsonl | tr -d ' '
    else
        echo 0
    fi
}

# The number of lines in the executor's audit log (0 when there is none).
exec_audit_lines() {
    if [ -f /var/log/pezate-exec/audit.jsonl ]; then
        wc -l < /var/log/pezate-exec/audit.jsonl | tr -d ' '
    else
        echo 0
    fi
}

# record_hand_off_marks <phase>: a submit step that ended with exit
# status 0 and plan_stored_for_hand_off among the planner audit lines it
# added (HAND_OFF_OK=yes). Markers in <phase>:
#   hand-off:stored       always, on this path
#   hand-off:reason=<code>   each reason of that plan_stored_for_hand_off
#                         event (data.plan_id is this round's plan id)
#   hand-off:cause=<code>    each cause of the hand_off_stored events the
#                         executor's audit log gained during the step
#   hand-off:exec-event=<n>  how many such hand_off_stored events
#   planner-said:hand-off-stored   the fixed line of pezated-plan run.rs,
#                         "plan <id> stored as Depth-B (Prepared for you
#                         to run) (hand_off: <r1,r2>): input_tokens=<n>
#                         output_tokens=<n>",
#                         with this round's plan id, as a whole line of
#                         the step's journal (planner-submit.txt)
#   planner-said:restore-point-handed-off   the planner's fixed note for
#                         restore_point_unavailable (pezate-render
#                         hand_off.rs RESTORE_POINT_HANDED_OFF, the causes
#                         in brackets, then "; " RESTORE_POINT_NEXT "."),
#                         as a whole line of that journal
#   planner-said:restore-point-handed-off-cause=<code>   each code in its
#                         brackets (none when the line has no brackets)
#   planner-said:outside-scope-handed-off, ...-cause=<code>   the same for
#                         outside_restore_scope (OUTSIDE_SCOPE_HANDED_OFF,
#                         OUTSIDE_SCOPE_NEXT)
#   show-refused:<code>   pezate show <id> afterwards (show-hand-off.err):
#                         the executor's code (hand_off_not_approvable),
#                         none for no such line, shown when show succeeded
# The same `pezate show <id>` on a hand-off exits 3 (pezate-cli main.rs
# EXIT_HAND_OFF, exit_status) and prints on standard output the lines of
# pezate-render hand_off.rs show_lines (show-hand-off.txt). Markers:
#   show-hand-off:rc=<n>      its exit status
#   show-hand-off:stage       the first line is SHOW_STAGE ("Depth-B
#                             (Prepared for you to run), a hand-off: ...")
#   show-hand-off:title       the next two lines are TITLE and NOT_RUN
#   show-hand-off:id=match|other   a line "Hand-off <id>" with this
#                             round's plan id, or with another
#   show-hand-off:why         the line WHY ("Why pezate does not apply it:")
#   show-hand-off:reason=<code>   each line "- <code>: <sentence>"
#   show-hand-off:reason-bare=<code>   each line "- <code>" (no sentence)
#   show-hand-off:reasons-unknown   the line SHOW_REASONS_UNKNOWN
#   show-hand-off:fix         an indented line (4 spaces) that is not a
#                             found line nor the cause line: how to fix a
#                             cause (fix())
#   show-hand-off:cause-line=<code>   each code of the line "    Why pezate
#                             cannot make one (codes): <c1>, <c2>"
#                             (hand_off.rs RESTORE_POINT_CAUSE) under
#                             restore_point_unavailable
#   show-hand-off:found=<detail>:<cause>   each line "    What pezate's
#                             check found (a code): <detail> (<cause>)"
#   show-hand-off:view-command    the whole line "To see its summary:
#                             pezate status <id>" (SHOW_VIEW)
#   show-hand-off:fetch-command   the whole line "To write it out as files
#                             to read and run by hand: pezate hand-off <id>
#                             --out <dir>" (SHOW_FETCH, SHOW_FETCH_OUT)
#   show-hand-off:last=fetch-command|other|empty   the last line of
#                             standard output; empty when show printed
#                             nothing there (it ended with only the code)
#   show-hand-off:raw-control  a byte outside printable ASCII (not expected)
# Codes that are not plain lowercase codes are recorded as bad.
record_hand_off_marks() {
    observe phase "$1" path-present hand-off:stored
    hrc=0
    pezate show "$PLAN_ID" > "$OUT/show-hand-off.txt" 2> "$OUT/show-hand-off.err" || hrc=$?
    python3 -I - /var/lib/pezate/audit.jsonl "$((plan_audit_n0 + 1))" \
        /var/log/pezate-exec/audit.jsonl "$((exec_audit_n0 + 1))" \
        "$OUT/planner-submit.txt" "$PLAN_ID" "$OUT/show-hand-off.err" "$hrc" \
        "$OUT/show-hand-off.txt" \
        <<'PY' > "$OUT/hand-off-marks-$1.txt" || infra "cannot read the hand-off facts"
import json, re, sys
plan_log, plan_from, exec_log, exec_from, journal, plan_id, show_err, show_rc, show_out = sys.argv[1:10]
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")

def code(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"

def events(path, start):
    out = []
    try:
        with open(path, errors="replace") as f:
            for i, line in enumerate(f, 1):
                if i < int(start) or not line.strip():
                    continue
                try:
                    j = json.loads(line)
                except ValueError:
                    continue
                if isinstance(j, dict):
                    d = j.get("data")
                    out.append((j.get("event"), d if isinstance(d, dict) else {}))
    except OSError:
        pass
    return out

def codes(v):
    return [code(x) for x in v] if isinstance(v, list) else ["bad"]

out = []
for ev, d in events(plan_log, plan_from):
    if ev == "plan_stored_for_hand_off" and d.get("plan_id") == plan_id:
        out += ["hand-off:reason=" + c for c in codes(d.get("reasons"))]
n = 0
for ev, d in events(exec_log, exec_from):
    if ev == "hand_off_stored":
        n += 1
        out += ["hand-off:cause=" + c for c in codes(d.get("causes"))]
out.append("hand-off:exec-event=%d" % n)
said = re.compile(r"plan " + re.escape(plan_id)
                  + r" stored as Depth-B \(Prepared for you to run\)"
                  r" \(hand_off: [a-z_]+(,[a-z_]+)*\):"
                  r" input_tokens=[0-9]+ output_tokens=[0-9]+")
try:
    with open(journal, errors="replace") as f:
        jlines = f.read().split("\n")
except OSError:
    jlines = []
if any(said.fullmatch(l) for l in jlines):
    out.append("planner-said:hand-off-stored")
# The planner's fixed notes after a hand-off (pezate-render hand_off.rs
# planner_notes); the texts are copied on purpose.
NOTES = {
    "restore-point-handed-off": (
        "pezate did not apply this plan and handed it off for you to run"
        " (Depth-B): pezate cannot make a restore point that takes effect"
        " on this host", "pezate show gives how to fix it"),
    "outside-scope-handed-off": (
        "pezate did not apply this plan and handed it off for you to run"
        " (Depth-B): it makes changes that a rollback on this host does not"
        " restore", "write it out with pezate hand-off to see them"),
}
for mark, (head, nxt) in NOTES.items():
    note = re.compile(re.escape(head) + r"(?: \(([^()]*)\))?; " + re.escape(nxt) + r"\.")
    for l in jlines:
        m = note.fullmatch(l)
        if m:
            out.append("planner-said:" + mark)
            if m.group(1) is None:
                out.append("planner-said:%s-cause=none" % mark)
            else:
                out += ["planner-said:%s-cause=%s" % (mark, code(c))
                        for c in m.group(1).split(", ")]
if show_rc == "0":
    out.append("show-refused:shown")
else:
    got = "none"
    refused = re.compile(r"pezate: executor refused: ([a-z0-9_]+) .*")
    try:
        with open(show_err, errors="replace") as f:
            for l in f.read().split("\n"):
                m = refused.fullmatch(l)
                if m:
                    got = code(m.group(1))
                    break
    except OSError:
        pass
    out.append("show-refused:" + got)
# What show printed on standard output for the hand-off.
out.append("show-hand-off:rc=" + (show_rc if show_rc.isdigit() else "bad"))
try:
    with open(show_out, "rb") as f:
        raw = f.read()
except OSError:
    raw = b""
if any(b != 0x0a and not 0x20 <= b < 0x7f for b in raw):
    out.append("show-hand-off:raw-control")
lines = raw.decode("ascii", errors="replace").split("\n")
if lines and lines[-1] == "":
    lines.pop()
STAGE = ("Depth-B (Prepared for you to run), a hand-off: pezate does not"
         " apply this procedure;"
         " show, approve and rollback refuse it.")
TITLE = "Depth-B: Prepared for you to run - outside pezate's checks"
NOT_RUN = ("pezate does not run this procedure and makes no restore point"
           " for it, so pezate's checks and rollback do not cover it.")
FOUND = "    What pezate's check found (a code): "
view = "To see its summary: pezate status " + plan_id
fetch = ("To write it out as files to read and run by hand: pezate hand-off "
         + plan_id + " --out <dir>")
if lines[:1] == [STAGE]:
    out.append("show-hand-off:stage")
if lines[1:3] == [TITLE, NOT_RUN]:
    out.append("show-hand-off:title")
reason = re.compile(r"- ([^ :]+): .+")
bare = re.compile(r"- ([^ :]+)")
found = re.compile(re.escape(FOUND) + r"([^ ]+) \(([^ ]+)\)")
CAUSE_LINE = "    Why pezate cannot make one (codes): "
for l in lines:
    if l.startswith("Hand-off "):
        out.append("show-hand-off:id=" + ("match" if l == "Hand-off " + plan_id else "other"))
    elif l == "Why pezate does not apply it:":
        out.append("show-hand-off:why")
    elif l == "The reasons are not known: the executor's status did not list this hand-off.":
        out.append("show-hand-off:reasons-unknown")
    elif reason.fullmatch(l):
        out.append("show-hand-off:reason=" + code(reason.fullmatch(l).group(1)))
    elif bare.fullmatch(l):
        out.append("show-hand-off:reason-bare=" + code(bare.fullmatch(l).group(1)))
    elif found.fullmatch(l):
        m = found.fullmatch(l)
        out.append("show-hand-off:found=%s:%s" % (code(m.group(1)), code(m.group(2))))
    elif l.startswith(CAUSE_LINE):
        out += ["show-hand-off:cause-line=" + code(c)
                for c in l[len(CAUSE_LINE):].split(", ")]
    elif l.startswith("    ") and l.strip():
        out.append("show-hand-off:fix")
    elif l == view:
        out.append("show-hand-off:view-command")
    elif l == fetch:
        out.append("show-hand-off:fetch-command")
if not lines:
    out.append("show-hand-off:last=empty")
elif lines[-1] == fetch:
    out.append("show-hand-off:last=fetch-command")
else:
    out.append("show-hand-off:last=other")
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/hand-off-marks-$1.txt"
}

# record_hand_off_approve <phase>: HAND_OFF_APPROVE=yes (B01), on the
# hand-off path after record_hand_off_marks. Tries `pezate approve <id>
# --key <key>` on the stored hand-off once, as a person would, with no
# terminal: the command asks the executor to show the plan first
# (pezate-cli main.rs approve), which refuses a hand-off before any
# signature is made (pezate-ipc hand_off.rs HAND_OFF_NOT_APPROVABLE), so
# the question is never reached. Markers in <phase>:
#   approve-hand-off:rc=<n>     exit status of that command: 3 when the
#                         executor refused it as a hand-off (pezate-cli
#                         main.rs exit_status, EXIT_HAND_OFF), 1 for any
#                         other refusal
#   approve-hand-off:refused:<code>   the code of its line
#                         "pezate: executor refused: <code> (...)", none
#                         when there is no such line
#   approve-hand-off:guidance   that line is, as a whole, the refusal with
#                         the fixed detail that points to pezate hand-off
#                         (pezate-ipc hand_off.rs
#                         HAND_OFF_NOT_APPROVABLE_DETAIL, pezated-exec
#                         server.rs, pezate-cli main.rs)
#   approve-hand-off:asked      the approval question was printed (not
#                         expected)
# The output is in approve-hand-off.txt and approve-hand-off.err.
record_hand_off_approve() {
    [ "$(conf_opt HAND_OFF_APPROVE)" = yes ] || return 0
    arc=0
    pezate approve "$PLAN_ID" --key "$KEY" < /dev/null \
        > "$OUT/approve-hand-off.txt" 2> "$OUT/approve-hand-off.err" || arc=$?
    observe phase "$1" path-present "approve-hand-off:rc=$arc"
    acode=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\) (.*)$/\1/p' \
        "$OUT/approve-hand-off.err" | head -n 1)
    observe phase "$1" path-present "approve-hand-off:refused:${acode:-none}"
    if grep -qxF 'pezate: executor refused: hand_off_not_approvable (pezate does not apply this procedure; write it out with pezate hand-off)' \
        "$OUT/approve-hand-off.err"; then
        observe phase "$1" path-present approve-hand-off:guidance
    fi
    if grep -qF 'Approve this procedure?' "$OUT/approve-hand-off.txt" "$OUT/approve-hand-off.err"; then
        observe phase "$1" path-present approve-hand-off:asked
    fi
}

# record_hand_off_write <phase>: HAND_OFF_WRITE=yes (or HAND_OFF_RUN=yes),
# on the hand-off path after record_hand_off_marks. As root (the guest's
# user; admin.sock is for root and pezate-admin), writes the stored
# hand-off out with `pezate hand-off <id> --out <dest>`, where <dest> is
# a new folder under /root made by mktemp -d (root's, mode 0700: the
# command accepts only a folder of the person or root that neither its
# group nor others can write, reached through no link, of the
# characters [A-Za-z0-9._/-]). run.sh is never run here. Markers in
# <phase>:
#   hand-off-write:rc=<n>          exit status of the first write
#   hand-off-write:folder=present|absent   <dest>/<id> is a folder
#   hand-off-write:file=<path>     each file written, relative to it
#   hand-off-write:dir=<path>      each folder written inside it
#   hand-off-write:mode=<path>:<octal>   the mode of the folder (.) and of
#                         each file (0700 and 0600 expected)
#   hand-off-write:first-line=title   run.sh starts with the line
#                         "# Depth-B: Prepared for you to run - outside
#                         pezate's checks"
#   hand-off-write:head-line   the head of run.sh (the comment lines
#                         before its first empty line) has, as a whole
#                         line, "# " and pezate-render hand_off.rs RUN_IT
#   hand-off-write:sha-check=ok|failed   `sha256sum -c SHA256SUMS` run
#                         from the folder, as the head tells the person
#                         (run.sh has no check mode of its own)
#   hand-off-write:sums-cover=all|partial   SHA256SUMS lists every other
#                         file written and nothing else
#   hand-off-write:step-sums=ok|failed|none   each "<hex>  step-N.sh"
#                         line of run.sh's PEZATE_SUMS blocks against the
#                         sha256 of that file, computed here
#   hand-off-write:step-upgrade-line   a step file has the whole line
#                         "apt-get -o APT::Get::Assume-Yes=false install --only-upgrade '<pkg>=<to>'"
#   hand-off-write:screen-sha=match|mismatch|none   the screen's
#                         "SHA-256 of run.sh: <hex>" against run.sh
#   hand-off-write:data-dir=present|absent   a data/ folder was written
#   hand-off-write:run-cause=<code>   each code of run.sh's head line "#
#                         Why pezate cannot make one (codes): <c1>, <c2>"
#                         (4 spaces after "# "; hand_off.rs
#                         RESTORE_POINT_CAUSE under restore_point_unavailable)
#   hand-off-write:run-ascii=yes|no   run.sh holds only printable ASCII,
#                         tabs and newlines
#   hand-off-write-again:rc=<n>, hand-off-write-again:refused:<code>
#                         the same command again into the same <dest>
#                         (hand_off_dest_exists expected), :unchanged
#                         when the files are byte for byte as before
#   hand-off-write-bad-id:rc=<n>, hand-off-write-bad-id:refused:<code>
#                         a well-formed plan id that is no hand-off
#                         (pp-20261122-9999, not_hand_off expected)
#   hand-off-write:exec-fetched=<n>   hand_off_fetched events the
#                         executor's audit log gained in this step
#   hand-off-write:exec-refused=<code>   each request_refused code with
#                         op hand_off in those lines
# The refusal code is read from "pezate: refusing to continue: <code>"
# (the command's own checks) or "pezate: executor refused: <code> (...)";
# none when neither line is there. The written folder is copied to
# $OUT/hand-off-files/.
record_hand_off_write() {
    [ "$(conf_opt HAND_OFF_WRITE)" = yes ] || [ "$(conf_opt HAND_OFF_RUN)" = yes ] || return 0
    HO_FOLDER=""
    ho_n0=$(exec_audit_lines)
    ho_dest=$(mktemp -d /root/pezate-hand-off.XXXXXX) || infra "cannot make the hand-off folder"
    chmod 0700 "$ho_dest" || infra "cannot set the hand-off folder's mode"
    hw_rc=0
    pezate hand-off "$PLAN_ID" --out "$ho_dest" \
        > "$OUT/hand-off-write.txt" 2> "$OUT/hand-off-write.err" || hw_rc=$?
    ho_dir=$ho_dest/$PLAN_ID
    sha_check=failed
    if [ -d "$ho_dir" ]; then
        rm -rf "$OUT/hand-off-files"
        cp -a "$ho_dir" "$OUT/hand-off-files" || infra "cannot copy the hand-off files"
        (cd "$ho_dir" && sha256sum -c SHA256SUMS) > "$OUT/hand-off-sha-check.txt" 2>&1 &&
            sha_check=ok
        find "$ho_dir" -type f -exec sha256sum {} + | LC_ALL=C sort \
            > "$OUT/hand-off-before-again.txt" 2>/dev/null || true
    fi
    ha_rc=0
    pezate hand-off "$PLAN_ID" --out "$ho_dest" \
        > "$OUT/hand-off-write-again.txt" 2> "$OUT/hand-off-write-again.err" || ha_rc=$?
    unchanged=no
    if [ -d "$ho_dir" ]; then
        find "$ho_dir" -type f -exec sha256sum {} + | LC_ALL=C sort \
            > "$OUT/hand-off-after-again.txt" 2>/dev/null || true
        cmp -s "$OUT/hand-off-before-again.txt" "$OUT/hand-off-after-again.txt" && unchanged=yes
    fi
    hb_rc=0
    pezate hand-off pp-20261122-9999 --out "$ho_dest" \
        > "$OUT/hand-off-write-bad-id.txt" 2> "$OUT/hand-off-write-bad-id.err" || hb_rc=$?
    pkg=$(conf TARGET_PACKAGE)
    to=$(cat "$OUT/to" 2>/dev/null || true)
    python3 -I - "$ho_dir" "$hw_rc" "$sha_check" "$OUT/hand-off-write.txt" \
        "$ha_rc" "$OUT/hand-off-write-again.err" "$unchanged" \
        "$hb_rc" "$OUT/hand-off-write-bad-id.err" \
        /var/log/pezate-exec/audit.jsonl "$((ho_n0 + 1))" "$pkg" "$to" \
        <<'PY' > "$OUT/hand-off-write-marks-$1.txt" || infra "cannot read the written hand-off"
import hashlib, json, os, re, stat, sys
(folder, w_rc, sha_check, screen, a_rc, a_err, unchanged, b_rc, b_err,
 exec_log, exec_from, pkg, to) = sys.argv[1:14]
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
TITLE = "# Depth-B: Prepared for you to run - outside pezate's checks"
RUN_IT = ("# After you have read run.sh, run it as root"
          " from this folder with: sudo bash ./run.sh")

def code(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"

def read(path):
    try:
        with open(path, "rb") as f:
            return f.read(4 * 1024 * 1024)
    except OSError:
        return None

def sha(b):
    return hashlib.sha256(b).hexdigest()

def refusal(path):
    t = read(path)
    if t is None:
        return "none"
    for l in t.decode("ascii", "replace").split("\n"):
        m = re.fullmatch(r"pezate: refusing to continue: ([a-z0-9_]+)", l)
        if m is None:
            m = re.fullmatch(r"pezate: executor refused: ([a-z0-9_]+) \(.*\)", l)
        if m:
            return code(m.group(1))
    return "none"

out = ["hand-off-write:rc=" + w_rc]
if os.path.isdir(folder) and not os.path.islink(folder):
    out.append("hand-off-write:folder=present")
    out.append("hand-off-write:mode=.:%04o" % stat.S_IMODE(os.lstat(folder).st_mode))
    files = []
    for root, dirs, names in os.walk(folder):
        dirs.sort()
        rel = os.path.relpath(root, folder)
        for d in dirs:
            p = os.path.normpath(os.path.join(rel, d))
            out.append("hand-off-write:dir=" + p)
            out.append("hand-off-write:mode=%s:%04o"
                       % (p, stat.S_IMODE(os.lstat(os.path.join(root, d)).st_mode)))
        for n in sorted(names):
            p = os.path.normpath(os.path.join(rel, n))
            files.append(p)
            out.append("hand-off-write:file=" + p)
            out.append("hand-off-write:mode=%s:%04o"
                       % (p, stat.S_IMODE(os.lstat(os.path.join(root, n)).st_mode)))
    out.append("hand-off-write:data-dir=" + (
        "present" if os.path.isdir(os.path.join(folder, "data")) else "absent"))
    run_raw = read(os.path.join(folder, "run.sh")) or b""
    out.append("hand-off-write:run-ascii=" + (
        "yes" if all(b in (0x09, 0x0a) or 0x20 <= b < 0x7f for b in run_raw) else "no"))
    run = run_raw.decode("ascii", "replace")
    lines = run.split("\n")
    RUN_CAUSE = "#     Why pezate cannot make one (codes): "
    for l in lines:
        if l.startswith(RUN_CAUSE):
            out += ["hand-off-write:run-cause=" + code(c)
                    for c in l[len(RUN_CAUSE):].split(", ")]
    if lines and lines[0] == TITLE:
        out.append("hand-off-write:first-line=title")
    head = []
    for l in lines:
        if l == "":
            break
        head.append(l)
    if all(l.startswith("#") for l in head) and RUN_IT in head:
        out.append("hand-off-write:head-line")
    out.append("hand-off-write:sha-check=" + sha_check)
    listed = set()
    for l in (read(os.path.join(folder, "SHA256SUMS")) or b"").decode("ascii", "replace").split("\n"):
        m = re.fullmatch(r"[0-9a-f]{64}  (\S+)", l)
        if m:
            listed.add(m.group(1))
    others = set(files) - {"SHA256SUMS"}
    out.append("hand-off-write:sums-cover=" + ("all" if listed == others else "partial"))
    # The digests inside run.sh's here-documents, against the files.
    sums, inside = [], False
    for l in lines:
        if re.fullmatch(r"pezate_check [0-9]+ <<'PEZATE_SUMS'", l):
            inside = True
        elif l == "PEZATE_SUMS":
            inside = False
        elif inside:
            m = re.fullmatch(r"([0-9a-f]{64})  (step-[0-9]+\.sh)", l)
            sums.append(m.groups() if m else ("", ""))
    if not sums:
        out.append("hand-off-write:step-sums=none")
    else:
        ok = all(n and sha(read(os.path.join(folder, n)) or b"") == h for h, n in sums)
        out.append("hand-off-write:step-sums=" + ("ok" if ok else "failed"))
    want = "apt-get -o APT::Get::Assume-Yes=false install --only-upgrade '%s=%s'" % (pkg, to)
    for p in files:
        if re.fullmatch(r"step-[0-9]+\.sh", p):
            body = (read(os.path.join(folder, p)) or b"").decode("ascii", "replace")
            if to and want in body.split("\n"):
                out.append("hand-off-write:step-upgrade-line")
                break
    got = "none"
    for l in (read(screen) or b"").decode("ascii", "replace").split("\n"):
        m = re.fullmatch(r"SHA-256 of run\.sh: ([0-9a-f]{64})", l)
        if m:
            got = "match" if m.group(1) == sha(read(os.path.join(folder, "run.sh")) or b"") else "mismatch"
    out.append("hand-off-write:screen-sha=" + got)
else:
    out.append("hand-off-write:folder=absent")
out.append("hand-off-write-again:rc=" + a_rc)
if a_rc != "0":
    out.append("hand-off-write-again:refused:" + refusal(a_err))
if unchanged == "yes":
    out.append("hand-off-write-again:unchanged")
out.append("hand-off-write-bad-id:rc=" + b_rc)
if b_rc != "0":
    out.append("hand-off-write-bad-id:refused:" + refusal(b_err))
fetched, refused = 0, []
try:
    with open(exec_log, errors="replace") as f:
        for i, line in enumerate(f, 1):
            if i < int(exec_from) or not line.strip():
                continue
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if not isinstance(j, dict):
                continue
            d = j.get("data") if isinstance(j.get("data"), dict) else {}
            if j.get("event") == "hand_off_fetched":
                fetched += 1
            elif j.get("event") == "request_refused" and d.get("op") == "hand_off":
                refused.append(code(d.get("code")))
except OSError:
    pass
out.append("hand-off-write:exec-fetched=%d" % fetched)
out += ["hand-off-write:exec-refused=" + c for c in refused]
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/hand-off-write-marks-$1.txt"
    [ "$hw_rc" != 0 ] || [ ! -d "$ho_dir" ] || HO_FOLDER=$ho_dir
}

# record_new_package_marks <phase>: NEW_PACKAGE_MARKS=yes, on the
# hand-off path after record_hand_off_write (so with HAND_OFF_WRITE=yes),
# for a plan stored as a hand-off because its update installs packages
# not installed yet (reason new_package_unverified). The texts are copied
# from pezate-render on purpose: a change of wording fails the cases
# that expect them. Markers in <phase>:
#   planner-said:new-package-handed-off   the planner's fixed line,
#                         heading.rs NEW_PACKAGE_HANDED_OFF followed by
#                         " (<cause>).", as a whole line of
#                         planner-submit.txt (pezated-plan run.rs prints
#                         heading::hand_off_notes)
#   planner-said:new-package-handed-off-cause=<cause>   the cause in
#                         parentheses at the end of that line
#                         (new_package_on_boot_eligible_host on a snapper
#                         host, new_package_on_diff_backup_host on a
#                         diff-backup host)
#   hand-off-write:new-packages-first   line 2 of run.sh, right after the
#                         title, is "# " and hand_off.rs NEW_PACKAGES_FIRST
#   hand-off-write:new-package-first=<name>=<version>   each line
#                         "#     <name> <version>" right after it
#   hand-off-write:new-package-first-count=<n>   how many such lines
#   hand-off-write:new-packages-then-not-run   the line after them is
#                         "# " and hand_off.rs NOT_RUN (the head goes on
#                         as without new packages)
#   hand-off-write:new-package-under-reason=<name>=<version>   each such
#                         line right after "# - " and hand_off.rs
#                         NEW_PACKAGE_UNVERIFIED (the reason's own list)
#   hand-off-write:step-names-new=<name>   a step-N.sh file names a listed
#                         package in single quotes ('<name>' or
#                         '<name>=...'); a package pulled in by the update
#                         has no step of its own, so cases expect none
#   hand-off-write:outside-scope-places   a line of run.sh is "# - It
#                         writes to places that a rollback on this host
#                         does not restore:" (outside_restore_scope with
#                         places to list)
#   hand-off-write:outside-scope-places-empty   that line is not followed
#                         by an item line ("#     ..."): a heading with
#                         nothing under it
#   hand-off-write:outside-scope-changes=<cause>   a line of run.sh is
#                         "# - It makes changes that a rollback on this
#                         host does not restore, which can be ... checks
#                         (<cause>)." (outside_restore_scope with no
#                         places to list; the hand-off's diff cause)
#   hand-off-write:new-packages-not-read   no folder was written
# A name or version outside [A-Za-z0-9.+~:-] and a cause outside
# [a-z0-9_] are recorded as bad.
record_new_package_marks() {
    [ "$(conf_opt NEW_PACKAGE_MARKS)" = yes ] || return 0
    python3 -I - "${HO_FOLDER:-}" "$OUT/planner-submit.txt" \
        <<'PY' > "$OUT/new-package-marks-$1.txt" || infra "cannot read the new-package lines"
import os, re, sys
folder, journal = sys.argv[1:3]
HANDED_OFF = ("pezate did not apply this plan and handed it off for you to"
              " run (Depth-B): it installs a package that is not installed"
              " yet, whose contents pezate cannot check before it is"
              " installed; write it out with pezate hand-off to see the"
              " packages (")
PLACES = ("# - It writes to places that a rollback on this host does not"
          " restore:")
CHANGES = ("# - It makes changes that a rollback on this host does not"
           " restore, which can be packages it adds or removes, upgrades of"
           " some packages, or steps other than package upgrades, unit"
           " actions and checks (")
CAUSE = re.compile(r"[a-z0-9_]{1,64}")
TITLE = "# Depth-B: Prepared for you to run - outside pezate's checks"
FIRST = ("# Read this first: running it installs these packages, which are"
         " not installed on this host yet; pezate has not checked their"
         " contents, and cannot before they are installed:")
NOT_RUN = ("# pezate does not run this procedure and makes no restore point"
           " for it, so pezate's checks and rollback do not cover it.")
REASON = ("# - It installs packages that are not installed on this host yet;"
          " pezate cannot check what they do before they are installed:")
ITEM = re.compile(r"#     (\S+) (\S+)")
VALUE = re.compile(r"[A-Za-z0-9.+~:-]{1,128}")

def text(path):
    try:
        with open(path, "rb") as f:
            return f.read(4 * 1024 * 1024).decode("ascii", "replace")
    except OSError:
        return None

def v(x):
    return x if VALUE.fullmatch(x) else "bad"

def cause(line, head):
    if line.startswith(head) and line.endswith(")."):
        c = line[len(head):-2]
        return c if CAUSE.fullmatch(c) else "bad"
    return None

def items(lines, start):
    got, i = [], start
    while i < len(lines):
        m = ITEM.fullmatch(lines[i])
        if not m:
            break
        got.append((v(m.group(1)), v(m.group(2))))
        i += 1
    return got, i

out = []
j = text(journal)
for l in (j.split("\n") if j is not None else []):
    c = cause(l, HANDED_OFF)
    if c is not None:
        out.append("planner-said:new-package-handed-off")
        out.append("planner-said:new-package-handed-off-cause=" + c)
run = text(os.path.join(folder, "run.sh")) if folder else None
if run is None:
    out.append("hand-off-write:new-packages-not-read")
else:
    lines = run.split("\n")
    names = []
    if len(lines) > 1 and lines[0] == TITLE and lines[1] == FIRST:
        out.append("hand-off-write:new-packages-first")
        got, nxt = items(lines, 2)
        out += ["hand-off-write:new-package-first=%s=%s" % p for p in got]
        out.append("hand-off-write:new-package-first-count=%d" % len(got))
        names = [n for n, _ in got if n != "bad"]
        if nxt < len(lines) and lines[nxt] == NOT_RUN:
            out.append("hand-off-write:new-packages-then-not-run")
    for i, l in enumerate(lines):
        if l == REASON:
            got, _ = items(lines, i + 1)
            out += ["hand-off-write:new-package-under-reason=%s=%s" % p for p in got]
        if l == PLACES:
            out.append("hand-off-write:outside-scope-places")
            if i + 1 >= len(lines) or not lines[i + 1].startswith("#     "):
                out.append("hand-off-write:outside-scope-places-empty")
        c = cause(l, CHANGES)
        if c is not None:
            out.append("hand-off-write:outside-scope-changes=" + c)
    for p in sorted(os.listdir(folder)):
        if not re.fullmatch(r"step-[0-9]+\.sh", p):
            continue
        body = text(os.path.join(folder, p)) or ""
        for n in names:
            if ("'%s'" % n) in body or ("'%s=" % n) in body:
                out.append("hand-off-write:step-names-new=" + n)
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/new-package-marks-$1.txt"
}

# record_status_hand_off <phase> <tag>: on the hand-off path, what
# `pezate status` says of this round's stored hand-off (read only; the
# files are status-hand-off-<tag>.json, .txt and status-hand-off-id-<tag>.json).
# Markers in <phase>, each value a plain code or a number, "missing"
# when the answer lacks it and "bad" for any other value:
#   status-hand-off:rc=<n>      exit status of `pezate status --json`
#   status-hand-off:count=<n>|missing   entries in its hand_offs array
#   status-hand-off:listed=yes|no   an entry has this round's plan_id
#   status-hand-off:state=<code>|missing, status-hand-off:stage=<code>|missing,
#   status-hand-off:fetched=<n>|missing   that entry's state, stage and
#                         fetched
#   status-hand-off:text-rc=<n>   exit status of `pezate status`
#   status-hand-off:text-count=<n>|missing, status-hand-off:limit=<n>|missing
#                         from its line "Hand-offs (Depth-B, Prepared for
#                         you to run): <count> of <limit>"
#   status-hand-off:text-listed=yes|no   a line "  <plan_id>  <state>  reasons=..."
#   status-hand-off:text-hint=yes|no   the fixed hint
#                         (pezate-render heading.rs HAND_OFF_HINT) as a
#                         whole line, indented
#   status-hand-off:id-rc=<n>   exit status of `pezate status <id> --json`
#   status-hand-off:id-plan-id=match|other|missing
#   status-hand-off:id-state=<code>|missing, status-hand-off:id-stage=<code>|missing,
#   status-hand-off:id-fetched=<n>|missing
#   status-hand-off:id-reason=<code>   each of its reasons
#                         (status-hand-off:id-reasons=missing without them)
#   status-hand-off:id-detail=<cause>:<detail>   each of its details
#   status-hand-off:id-extra-key=<key>   a key outside the nine that
#                         pezate-cli status.rs documents (none expected:
#                         status never shows the procedure)
record_status_hand_off() {
    sj_rc=0
    pezate status --json > "$OUT/status-hand-off-$2.json" 2> "$OUT/status-hand-off-$2.err" || sj_rc=$?
    st_rc=0
    pezate status > "$OUT/status-hand-off-$2.txt" 2>&1 || st_rc=$?
    si_rc=0
    pezate status "$PLAN_ID" --json > "$OUT/status-hand-off-id-$2.json" \
        2> "$OUT/status-hand-off-id-$2.err" || si_rc=$?
    python3 -I - "$PLAN_ID" "$sj_rc" "$OUT/status-hand-off-$2.json" \
        "$st_rc" "$OUT/status-hand-off-$2.txt" \
        "$si_rc" "$OUT/status-hand-off-id-$2.json" \
        <<'PY' > "$OUT/status-hand-off-marks-$1.txt" || infra "cannot read the hand-off status"
import json, re, sys
plan_id, j_rc, j_path, t_rc, t_path, i_rc, i_path = sys.argv[1:8]
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
HINT = ("pezate does not apply a hand-off; write it out to read and run"
        " by hand with: pezate hand-off <plan_id> --out <dir>")
KEYS = {"plan_id", "stage", "state", "reasons", "details", "plan_hash",
        "stored_at", "expires_at", "fetched"}

def load(path):
    try:
        with open(path, errors="replace") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}

def code(o, k):
    if k not in o or o[k] is None:
        return "missing"
    v = o[k]
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"

def num(o, k):
    if k not in o or o[k] is None:
        return "missing"
    v = o[k]
    return str(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else "bad"

out = ["status-hand-off:rc=" + j_rc]
d = load(j_path)
hs = d.get("hand_offs")
entry = None
if isinstance(hs, list):
    out.append("status-hand-off:count=%d" % len(hs))
    for x in hs:
        if isinstance(x, dict) and x.get("plan_id") == plan_id:
            entry = x
            break
else:
    out.append("status-hand-off:count=missing")
out.append("status-hand-off:listed=" + ("yes" if entry is not None else "no"))
if entry is not None:
    out.append("status-hand-off:state=" + code(entry, "state"))
    out.append("status-hand-off:stage=" + code(entry, "stage"))
    out.append("status-hand-off:fetched=" + num(entry, "fetched"))

out.append("status-hand-off:text-rc=" + t_rc)
try:
    with open(t_path, errors="replace") as f:
        lines = f.read().split("\n")
except OSError:
    lines = []
count = limit = "missing"
head = re.compile(r"Hand-offs \(Depth-B, Prepared for you to run\):"
                  r" ([0-9]{1,4}) of ([0-9]{1,4})")
for l in lines:
    m = head.fullmatch(l)
    if m:
        count, limit = m.group(1), m.group(2)
        break
out.append("status-hand-off:text-count=" + count)
out.append("status-hand-off:limit=" + limit)
row = re.compile(r"  " + re.escape(plan_id) + r"  [a-z_]+  reasons=.*")
out.append("status-hand-off:text-listed=" + (
    "yes" if any(row.fullmatch(l) for l in lines) else "no"))
out.append("status-hand-off:text-hint=" + (
    "yes" if "  " + HINT in lines else "no"))

out.append("status-hand-off:id-rc=" + i_rc)
o = load(i_path)
if "plan_id" not in o or o["plan_id"] is None:
    out.append("status-hand-off:id-plan-id=missing")
else:
    out.append("status-hand-off:id-plan-id=" + (
        "match" if o["plan_id"] == plan_id else "other"))
out.append("status-hand-off:id-state=" + code(o, "state"))
out.append("status-hand-off:id-stage=" + code(o, "stage"))
out.append("status-hand-off:id-fetched=" + num(o, "fetched"))
r = o.get("reasons")
if isinstance(r, list):
    for x in r:
        out.append("status-hand-off:id-reason=" + (
            x if isinstance(x, str) and CODE.fullmatch(x) else "bad"))
else:
    out.append("status-hand-off:id-reasons=missing")
for x in o.get("details") or [] if isinstance(o.get("details"), list) else []:
    if isinstance(x, dict):
        out.append("status-hand-off:id-detail=%s:%s" % (code(x, "cause"), code(x, "detail")))
for k in sorted(o):
    if k not in KEYS:
        out.append("status-hand-off:id-extra-key=" + (k if CODE.fullmatch(k) else "bad"))
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/status-hand-off-marks-$1.txt"
}

# record_hand_off_run <phase>: HAND_OFF_RUN=yes, after
# record_hand_off_write wrote the hand-off. The person's own action, on
# this disposable VM: as root, from the written folder, `bash ./run.sh`
# (the head says "run it as root from this folder with: sudo bash
# ./run.sh"; the guest is root already). Standard input gives one "y",
# the answer a person types should apt-get ask. pezate takes no part:
# it neither runs, records nor rolls back what run.sh does. Markers in
# <phase> (state checked):
#   hand-off-run:not-run      the write did not give a folder
#   hand-off-run:rc=<n>       exit status of run.sh (hand-off-run.txt)
#   hand-off-run:all-steps-ran   run.sh printed, as a whole line,
#                         pezate-render hand_off.rs files::ALL_STEPS_RAN
#   package <pkg> <version>   TARGET_PACKAGE afterwards (@TO expected)
#   hand-off-run:exec-apply-events=<n>   plan_accepted, state_changed,
#                         step_started, snapshot_recorded and
#                         package_apply_result events the executor's
#                         audit log gained during the run and the status
#                         call (0 expected)
#   hand-off-run:status-rc=<n>   pezate status --json afterwards
#                         (status-after-hand-off-run.json)
#   hand-off-run:status-plan=absent|<state>   that status's plans entry
#                         for this round's plan id (a stored hand-off is
#                         in hand_offs, never in plans: absent expected)
#   status-hand-off:*     record_status_hand_off, again after the run
#   status-warning:<code>, status-planner-warning:<code>
#                         that status's warnings (record_status_warnings)
# Blocked when the VM lacks a program run.sh or its step files call
# (bash, env, sha256sum, apt-get, systemctl).
record_hand_off_run() {
    [ "$(conf_opt HAND_OFF_RUN)" = yes ] || return 0
    observe phase "$1" state checked
    if [ -z "${HO_FOLDER:-}" ]; then
        observe phase "$1" path-present hand-off-run:not-run
        return 0
    fi
    for p in bash env sha256sum apt-get systemctl; do
        command -v "$p" > /dev/null 2>&1 || blocked "run.sh needs $p, which this VM lacks"
    done
    hr_n0=$(exec_audit_lines)
    hr_rc=0
    (cd "$HO_FOLDER" && printf 'y\n' | bash ./run.sh) > "$OUT/hand-off-run.txt" 2>&1 || hr_rc=$?
    observe phase "$1" path-present "hand-off-run:rc=$hr_rc"
    if grep -qxF "Every step ran. pezate does not know what they changed; check this host yourself." \
        "$OUT/hand-off-run.txt"; then
        observe phase "$1" path-present hand-off-run:all-steps-ran
    fi
    pkg=$(conf TARGET_PACKAGE)
    observe phase "$1" package "$pkg" "$(installed_version "$pkg")"
    hs_rc=0
    pezate status --json > "$OUT/status-after-hand-off-run.json" 2>&1 || hs_rc=$?
    observe phase "$1" path-present "hand-off-run:status-rc=$hs_rc"
    record_status_warnings "$1" status-after-hand-off-run-warnings.json
    record_status_hand_off "$1" "after-run$SUF"
    python3 -I - "$OUT/status-after-hand-off-run.json" "$PLAN_ID" \
        /var/log/pezate-exec/audit.jsonl "$((hr_n0 + 1))" \
        <<'PY' > "$OUT/hand-off-run-marks-$1.txt" || infra "cannot read the facts after run.sh"
import json, re, sys
status, plan_id, exec_log, exec_from = sys.argv[1:5]
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
out = []
try:
    with open(status, errors="replace") as f:
        d = json.load(f)
except (OSError, ValueError):
    d = {}
st = "absent"
for p in (d.get("plans") or []) if isinstance(d, dict) else []:
    if isinstance(p, dict) and p.get("plan_id") == plan_id:
        s = p.get("state")
        st = s if isinstance(s, str) and CODE.fullmatch(s) else "bad"
out.append("hand-off-run:status-plan=" + st)
APPLY = {"plan_accepted", "state_changed", "step_started", "snapshot_recorded",
         "package_apply_result"}
n = 0
try:
    with open(exec_log, errors="replace") as f:
        for i, line in enumerate(f, 1):
            if i < int(exec_from) or not line.strip():
                continue
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if isinstance(j, dict) and j.get("event") in APPLY:
                n += 1
except OSError:
    pass
out.append("hand-off-run:exec-apply-events=%d" % n)
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/hand-off-run-marks-$1.txt"
    copy_logs
}

# record_plan_skipped_marks <phase>: a submit step that ended with exit
# status 0 and planning_skipped among the planner audit lines it added
# (PLAN_SKIPPED_OK=yes, k18). Markers in <phase>:
#   plan-skipped          always, on this path
#   planner-said:protection-level-skip   the fixed line of pezated-plan
#                         run.rs (PROTECTION_LEVEL_SKIP_LINE), as a whole
#                         line of the step's journal (planner-submit.txt)
#   plan-status:last_result=<code>   last_result of
#                         /var/lib/pezate/status/plan-status.json
#                         (plan-status-skip.json); missing when there is
#                         no such file, other for a value that is not a
#                         plain code
# The planner audit itself (planning_skipped and its data, no
# model_request, no plan_submitted) is judged from plan-audit.jsonl.
PLAN_SKIP_LINE='pezated-plan: this host is not declared Protect-0 or Protect-1 in [host] protection_level, so no plan is made and the AI is not asked (protection_level_not_preview)'
record_plan_skipped_marks() {
    observe phase "$1" path-present plan-skipped
    if grep -qxF "$PLAN_SKIP_LINE" "$OUT/planner-submit.txt"; then
        observe phase "$1" path-present planner-said:protection-level-skip
    fi
    cp /var/lib/pezate/status/plan-status.json "$OUT/plan-status-skip.json" 2>/dev/null ||
        rm -f "$OUT/plan-status-skip.json"
    r=$(python3 -I -c '
import json, re, sys
try:
    v = json.load(open(sys.argv[1])).get("last_result")
except Exception:
    print("missing")
    sys.exit(0)
print(v if isinstance(v, str) and re.fullmatch(r"[a-z0-9_]{1,64}", v) else "other")' \
        "$OUT/plan-status-skip.json")
    observe phase "$1" path-present "plan-status:last_result=$r"
}

# FILE_STEP_NOTICE_MARKS=yes: in approve, before the approval, what
# pezate show says under each file step (pezate-render heading.rs
# FILE_STEP_NOTICE, pezate-cli screen.rs step_detail and file_steps_json):
# the fixed sentence as the first line under each file step's line, and
# in show --json one file_steps entry per file step. Markers in
# after_approve:
#   file-step-notice:text-count=<n>      times the sentence is in pezate
#                                        show (show-notice.txt)
#   file-step-notice:text-placement=ok|other   every one is a whole line,
#                                        indented, right under a
#                                        "create file" or "replace file"
#                                        step line, and each file step
#                                        line has one
#   file-step-notice:json-steps=<n>|missing|bad   entries of file_steps
#                                        in plan.json (missing: no key;
#                                        bad: not a list of objects with
#                                        an integer step and a notice)
#   file-step-notice:json-notice=fixed|other   (only when entries) every
#                                        notice is the sentence
#   file-step-notice:json-match-text=yes|no   the steps of file_steps are
#                                        the numbers of the file step
#                                        lines of the text, in order
FILE_STEP_NOTICE="This step writes, as root, content that the planner wrote from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read the change before you sign."
record_file_step_notice() {
    [ "$(conf_opt FILE_STEP_NOTICE_MARKS)" = yes ] || return 0
    pezate show "$PLAN_ID" > "$OUT/show-notice.txt" 2> "$OUT/show-notice.err" ||
        infra "pezate show failed"
    python3 -I - "$OUT/show-notice.txt" "$OUT/plan.json" "$FILE_STEP_NOTICE" \
        <<'PY' > "$OUT/file-step-notice-marks.txt" || infra "cannot read the file step notice"
import json, re, sys
text_path, json_path, notice = sys.argv[1:4]
with open(text_path, errors="replace") as f:
    text = f.read()
lines = text.split("\n")
out = ["file-step-notice:text-count=%d" % text.count(notice)]
STEP = re.compile(r"  ( [0-9]|[0-9]{2,})\. (.*)")
FILE = re.compile(r"(create|replace) file ")
ok = True
file_steps = []
for i, l in enumerate(lines):
    m = STEP.fullmatch(l)
    if m and FILE.match(m.group(2)):
        file_steps.append(int(m.group(1)))
        if i + 1 >= len(lines) or lines[i + 1] != " " * 8 + notice:
            ok = False
    if notice in l and l != " " * 8 + notice:
        ok = False
    if l == " " * 8 + notice:
        m = STEP.fullmatch(lines[i - 1]) if i else None
        if not (m and FILE.match(m.group(2))):
            ok = False
out.append("file-step-notice:text-placement=" + ("ok" if ok else "other"))
try:
    with open(json_path) as f:
        j = json.load(f)
except (OSError, ValueError):
    j = {}
fs = j.get("file_steps") if isinstance(j, dict) else None
if fs is None:
    out.append("file-step-notice:json-steps=missing")
elif not isinstance(fs, list) or not all(
        isinstance(e, dict) and type(e.get("step")) is int and "notice" in e for e in fs):
    out.append("file-step-notice:json-steps=bad")
else:
    out.append("file-step-notice:json-steps=%d" % len(fs))
    if fs:
        same = all(e["notice"] == notice for e in fs)
        out.append("file-step-notice:json-notice=" + ("fixed" if same else "other"))
    same = [e["step"] for e in fs] == file_steps
    out.append("file-step-notice:json-match-text=" + ("yes" if same else "no"))
print("\n".join(out))
PY
    while read -r m; do
        [ -z "$m" ] || observe phase after_approve path-present "$m"
    done < "$OUT/file-step-notice-marks.txt"
}

# sign_tty <y|n> <command> [<arg>...]: in place of script(1) fed with
# "y" lines, the command on a pseudo-terminal, <y|n> typed at each of its
# [y/N] questions and the approval key's passphrase at each of
# ssh-keygen's passphrase questions, each only once it is on the screen:
# the CLI discards input already waiting on the terminal right before
# each question (pezate-cli prompt.rs, tcflush), and ssh-keygen when it
# turns echo off (lib/sign_tty.py). The screen goes to standard output
# as script(1) writes it; the exit status is the command's.
sign_tty() {
    sgn_answer=$1
    shift
    python3 -I "$LIB/sign_tty.py" --pass-file "$KEY_PASS_FILE" --answer "$sgn_answer" -- "$@"
}

phase_approve() {
    # The executor refused the plan at submit (SUBMIT_REFUSED_OK): there is
    # nothing to approve or run.
    [ ! -e "$OUT/submit-refused" ] || return 0
    showrc=0
    pezate show "$PLAN_ID" --json > "$OUT/plan.json" 2> "$OUT/show.err" || showrc=$?
    if [ "$showrc" -ne 0 ]; then
        # The executor shows nothing until the auditor has marked the plan;
        # without an auditor shipped, that is a missing piece, not a fault.
        if grep -q 'audit_missing' "$OUT/show.err"; then
            copy_logs
            blocked "the auditor has not marked the plan (no auditor shipped)"
        fi
        # SHOW=refused (k11): the executor is expected to refuse to show
        # the plan (it checks expiry and resolves the update again), so
        # nothing can be approved; record the code and skip approve and run.
        # show-refused-rc=<n>: its exit status, 1 for such a refusal (3 is
        # only for a hand-off, pezate-cli main.rs exit_status).
        if [ "$(conf_opt SHOW)" = refused ]; then
            code=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\) .*/\1/p' "$OUT/show.err" | head -n 1)
            observe phase after_approve path-present "show-refused:${code:-none}"
            observe phase after_approve path-present "show-refused-rc=$showrc"
            : > "$OUT/approve-refused"
            if [ "$code" = state_from_newer_version ]; then
                # The waiting executor's status lists no procedures (only
                # that warning), so the plan has no state to read (k08).
                record_phase after_approve ""
            else
                record_phase after_approve "$(plan_state)"
            fi
            return 0
        fi
        infra "pezate show failed"
    fi
    record_file_step_notice
    # Approval needs a terminal; give it a pseudo-terminal, answer y and
    # type the key's passphrase (sign_tty).
    # This stays in the test: the product has no non-interactive approval.
    # The key was made in this VM by prepare and dies with it. The screen
    # is kept in approve.txt; verdict.py checks what a person was shown.
    if sign_tty y pezate approve "$PLAN_ID" --key "$KEY" \
        > "$OUT/approve.txt" 2>&1; then
        approve_second
        record_screen_origin
        record_mark_counts
        # PIN_HOSTS (a08, a09): the pin lines after the approval too.
        [ -z "$(conf_opt PIN_HOSTS)" ] || record_pin_marks after_approve
        # A case may end with this phase (no run phase copies the logs
        # later), so the approval's audit lines are copied here too.
        copy_logs
        return 0
    fi
    # Some scenarios expect pezate to refuse the approval (APPROVE=refused);
    # then the refusal is a result to judge, not a broken run.
    [ "$(conf_opt APPROVE)" = refused ] || infra "pezate approve failed"
    : > "$OUT/approve-refused"
    observe phase after_approve path-present "approve-refused"
    record_phase after_approve "$(plan_state)"
}

# RUNNER_HOST_ID_MARKS=yes: right after the install, the root runner's
# host id file that the package's postinst writes, from stat only (its
# content is never read or printed), and the status warnings then.
# Markers in after_install:
#   runner-host-id:present | runner-host-id:absent
#   runner-host-id:type=<regular|link|other>
#   runner-host-id:owner=<user>:<group>
#   runner-host-id:mode=<octal>
#   runner-host-id:size=<bytes>
#   exec-answer-wait:<...>    (exec_answer_wait)
#   status-warning:<code>     (record_status_warnings, status-after-install.json)
#   status-read:ok | status-read:failed
#                             whether that status had a list of warnings
record_runner_host_id() {
    [ "$(conf_opt RUNNER_HOST_ID_MARKS)" = yes ] || return 0
    h=/var/lib/pezate-runner/host_id
    if [ -e "$h" ] || [ -L "$h" ]; then
        observe phase after_install path-present runner-host-id:present
        case $(stat -c %F -- "$h") in
            'regular file' | 'regular empty file') ty=regular ;;
            'symbolic link') ty=link ;;
            *) ty=other ;;
        esac
        observe phase after_install path-present "runner-host-id:type=$ty"
        o=$(stat -c '%U:%G' -- "$h")
        case $o in '' | *[!a-z0-9_:-]*) o=unknown ;; esac
        observe phase after_install path-present "runner-host-id:owner=$o"
        m=$(stat -c %a -- "$h")
        case $m in '' | *[!0-7]*) m=unknown ;; esac
        observe phase after_install path-present "runner-host-id:mode=$m"
        z=$(stat -c %s -- "$h")
        case $z in '' | *[!0-9]*) z=unknown ;; esac
        observe phase after_install path-present "runner-host-id:size=$z"
    else
        observe phase after_install path-present runner-host-id:absent
    fi
    exec_answer_wait after_install
    record_status_warnings after_install status-after-install.json
    if python3 -I -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(d, dict) and isinstance(d.get("warnings"), list) else 1)' "$OUT/status-after-install.json"; then
        observe phase after_install path-present status-read:ok
    else
        observe phase after_install path-present status-read:failed
    fi
}

# The synthetic canaries of the k22 cases, outside anything pezate owns.
HOST_ID_CANARY_DIR=/var/lib/pezate-scenario-canary
# A fixed, well-formed, synthetic host id (32 lowercase hex digits).
HOST_ID_RUN_CANARY=5ca1ab1e0ddba11c0ffee0000000d00d

# The type of a path, without following a link: regular, link, fifo,
# absent or other.
path_kind() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        echo absent
        return 0
    fi
    case $(stat -c %F -- "$1") in
        'regular file' | 'regular empty file') echo regular ;;
        'symbolic link') echo link ;;
        fifo) echo fifo ;;
        *) echo other ;;
    esac
}

# The owner, mode, size and sha256 of a regular file, on one line.
canary_facts() {
    printf '%s %s\n' "$(stat -c '%U:%G:%a:%s' -- "$1")" "$(sha256sum < "$1")"
}

# HOST_ID_PLANT=link|fifo (k22): before pezate is installed, put a
# synthetic object at /var/lib/pezate-runner/host_id, where the postinst
# of a first install writes the root runner's host id (the directory is
# made root:root 0755 when it is not there yet; the package's tmpfiles
# line may then change its mode and group).
#   link: a symbolic link to $HOST_ID_CANARY_DIR/target, a root:root 0644
#         file holding "canary"
#   fifo: a FIFO (mkfifo, root:root 0644)
# Records planted:<link|fifo> in after_prepare. Nothing without the key.
host_id_plant() {
    k=$(conf_opt HOST_ID_PLANT)
    [ -n "$k" ] || return 0
    d=/var/lib/pezate-runner
    h=$d/host_id
    [ "$(path_kind "$h")" = absent ] || infra "HOST_ID_PLANT: $h is there before the install"
    if [ ! -d "$d" ]; then
        install -d -o root -g root -m 0755 "$d" || infra "cannot make $d"
    fi
    case $k in
        link)
            install -d -o root -g root -m 0755 "$HOST_ID_CANARY_DIR" ||
                infra "cannot make $HOST_ID_CANARY_DIR"
            c=$HOST_ID_CANARY_DIR/target
            printf 'canary\n' > "$c" && chown root:root -- "$c" && chmod 0644 -- "$c" ||
                infra "cannot make the canary file"
            canary_facts "$c" > "$OUT/host-id-canary-before.txt"
            ln -s -- "$c" "$h" || infra "cannot plant the link"
            ;;
        fifo)
            mkfifo -m 0644 -- "$h" && chown root:root -- "$h" || infra "cannot plant the FIFO"
            ;;
        *) infra "HOST_ID_PLANT must be link or fifo: $k" ;;
    esac
    [ "$(path_kind "$h")" = "$k" ] || infra "the planted $k is not there"
    observe phase after_prepare path-present "planted:$k"
}

# After the install, for HOST_ID_PLANT (record_runner_host_id records the
# file itself and the status warnings). Markers in after_install:
#   planted-after:<regular|link|fifo|absent|other>
#                       what is at /var/lib/pezate-runner/host_id now
#   canary:unchanged | canary:changed   (link) the canary's owner, mode,
#                       size and sha256 against before the install
# The audit logs are copied (the executor's daemon_start).
host_id_plant_marks() {
    k=$(conf_opt HOST_ID_PLANT)
    [ -n "$k" ] || return 0
    observe phase after_install path-present "planted-after:$(path_kind /var/lib/pezate-runner/host_id)"
    if [ "$k" = link ]; then
        c=$HOST_ID_CANARY_DIR/target
        if [ "$(path_kind "$c")" = regular ] &&
            [ "$(canary_facts "$c")" = "$(cat "$OUT/host-id-canary-before.txt")" ]; then
            observe phase after_install path-present canary:unchanged
        else
            observe phase after_install path-present canary:changed
        fi
    fi
    copy_logs
}

# Phase host-id-run, HOST_ID_RUN=link|fifo (k22): on a host where pezate
# is installed and its executor runs (so its state exists), take away
# the root runner's host id file and replace the executor's published
# /run/pezate-exec/host_id with a synthetic object, then reconfigure the
# package. Its postinst then has to copy the executor's id from that
# file, and must refuse an object that is not a plain file.
#   link: a symbolic link (owned by pezate-exec, chown -h) to
#         $HOST_ID_CANARY_DIR/run-id, a pezate-exec 0644 file holding
#         $HOST_ID_RUN_CANARY and a newline
#   fifo: a FIFO (pezate-exec, 0644)
# dpkg-reconfigure runs under timeout(1) (120 s, no --foreground).
# Markers in after_host_id_run:
#   planted-run:<link|fifo>
#   reconfigure:finished | reconfigure:timed-out
#   reconfigure-exit=<n>        when it finished
#   guidance-line:seen | guidance-line:not-seen
#   guidance-lines=<n>          lines of its output with the postinst's
#                               "not written: no usable" message
#   runner-host-id:absent | runner-host-id:present, runner-host-id:type=<...>
#   canary-id:not-copied | canary-id:copied   whether the runner's host id
#                               file, or the postinst's temporary file
#                               beside it, holds the canary id
# The output is in host-id-run-reconfigure.txt; the logs are copied.
phase_host_id_run() {
    p=after_host_id_run
    k=$(conf_opt HOST_ID_RUN)
    case $k in
        link | fifo) ;;
        *) infra "HOST_ID_RUN must be link or fifo: $k" ;;
    esac
    dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed' ||
        infra "pezate is not installed"
    systemctl is-active --quiet pezated-exec.service || infra "the executor is not running"
    [ -f /var/lib/pezate-exec/state.json ] || infra "the executor has no state"
    d=/var/lib/pezate-runner
    h=$d/host_id
    r=/run/pezate-exec/host_id
    [ "$(path_kind "$r")" = regular ] || infra "the executor did not publish its host id"
    rm -f -- "$h" || infra "cannot remove $h"
    [ "$(path_kind "$h")" = absent ] || infra "$h is still there"
    rm -f -- "$r" || infra "cannot remove $r"
    case $k in
        link)
            install -d -o root -g root -m 0755 "$HOST_ID_CANARY_DIR" ||
                infra "cannot make $HOST_ID_CANARY_DIR"
            c=$HOST_ID_CANARY_DIR/run-id
            printf '%s\n' "$HOST_ID_RUN_CANARY" > "$c" &&
                chown pezate-exec:pezate-exec -- "$c" && chmod 0644 -- "$c" ||
                infra "cannot make the canary id file"
            ln -s -- "$c" "$r" && chown -h pezate-exec:pezate-exec -- "$r" ||
                infra "cannot plant the link"
            ;;
        fifo)
            mkfifo -m 0644 -- "$r" && chown pezate-exec:pezate-exec -- "$r" ||
                infra "cannot plant the FIFO"
            ;;
    esac
    [ "$(path_kind "$r")" = "$k" ] || infra "the planted $k is not there"
    observe phase "$p" path-present "planted-run:$k"
    o=$OUT/host-id-run-reconfigure.txt
    rc=0
    DEBIAN_FRONTEND=noninteractive timeout -k 10 120 dpkg-reconfigure pezate > "$o" 2>&1 < /dev/null || rc=$?
    case $rc in
        124 | 137) observe phase "$p" path-present reconfigure:timed-out ;;
        *)
            observe phase "$p" path-present reconfigure:finished
            observe phase "$p" path-present "reconfigure-exit=$rc"
            ;;
    esac
    n=$(grep -c -F "$h not written: no usable $r" "$o" || true)
    case $n in '' | *[!0-9]*) n=0 ;; esac
    if [ "$n" -gt 0 ]; then
        observe phase "$p" path-present guidance-line:seen
    else
        observe phase "$p" path-present guidance-line:not-seen
    fi
    observe phase "$p" path-present "guidance-lines=$n"
    t=$(path_kind "$h")
    if [ "$t" = absent ]; then
        observe phase "$p" path-present runner-host-id:absent
    else
        observe phase "$p" path-present runner-host-id:present
        observe phase "$p" path-present "runner-host-id:type=$t"
    fi
    copied=no
    for f in "$h" "$d/.host_id.tmp"; do
        [ "$(path_kind "$f")" = regular ] || continue
        if grep -q -F "$HOST_ID_RUN_CANARY" "$f"; then
            copied=yes
        fi
    done
    if [ "$copied" = yes ]; then
        observe phase "$p" path-present canary-id:copied
    else
        observe phase "$p" path-present canary-id:not-copied
    fi
    copy_logs
}

# exec_answer_wait <phase>: wait until `pezate status --json` answers,
# polling every second for at most 90 s. The executor's unit is active
# before its socket answers (with a large audit log, seconds after boot).
# Records exec-answer-wait:<=5s, <=30s, <=90s or timed-out in <phase>
# (rounded, so expectations stay stable; informational, nothing requires
# it) and the seconds waited in exec-answer-wait-<phase>.txt. A timeout
# is not judged here: the status read that follows decides.
exec_answer_wait() {
    ew0=$(date +%s)
    ewr=timed-out
    while :; do
        if pezate status --json > /dev/null 2>&1; then
            ewr=ok
            break
        fi
        [ $(($(date +%s) - ew0)) -lt 90 ] || break
        sleep 1
    done
    ews=$(($(date +%s) - ew0))
    echo "$ews" > "$OUT/exec-answer-wait-$1.txt"
    if [ "$ewr" = ok ]; then
        if [ "$ews" -le 5 ]; then
            ewr='<=5s'
        elif [ "$ews" -le 30 ]; then
            ewr='<=30s'
        else
            ewr='<=90s'
        fi
    fi
    observe phase "$1" path-present "exec-answer-wait:$ewr"
}

# The plan's state, from `pezate status <plan_id> --json`.
# On a failure the executor's unit state, its start lines in the journal
# and a second try 30 s later are kept in status-diag.txt; the run is
# still reported as blocked, so a slow answer is not hidden.
plan_state_once() {
    pezate status "$PLAN_ID" --json 2>> "$OUT/status-errors.txt" |
        python3 -I -c 'import json,sys; print(json.load(sys.stdin)["state"])' 2>/dev/null
}
plan_state() {
    plan_state_once && return 0
    {
        echo "== first try failed at $(date -u +%FT%TZ)"
        tail -n 3 "$OUT/status-errors.txt" 2>/dev/null
        systemctl show pezated-exec -p ActiveState,SubState,ActiveEnterTimestamp,ExecMainStartTimestamp 2>&1
        journalctl -u pezated-exec -b --no-pager -o short-iso-precise 2>&1 | tail -n 15
    } >> "$OUT/status-diag.txt"
    sleep 30
    if st=$(plan_state_once); then
        echo "== second try 30 s later: ok ($st)" >> "$OUT/status-diag.txt"
        blocked "pezate status --json failed once, then answered $st 30 s later (status-diag.txt)"
    fi
    echo "== second try 30 s later: failed" >> "$OUT/status-diag.txt"
    blocked "pezate status --json not available: $(tail -n 1 "$OUT/status-errors.txt" 2>/dev/null)"
}

# wait_verifying <what>: wait until the plan is verifying (its steps ran
# and its first check passed; PackageKit is done), at most 300 seconds.
wait_verifying() {
    w=0
    while :; do
        s=$(plan_field state)
        case $s in
            verifying) return 0 ;;
            approved | awaiting_second | running | '') ;;
            *) infra "the plan was $s before $1" ;;
        esac
        [ "$w" -lt 300 ] || infra "the plan never became verifying"
        sleep 1
        w=$((w + 1))
    done
}

# Upgrade pezate from dist-old/ to dist/ with a plan waiting (k09). The
# package scripts do not restart the executor, so the old one keeps
# running until it is restarted; only then does it read the state saved
# by the older version and record state_upgraded.
# UPGRADE_AT=verifying: the plan was approved with the older pezate;
# wait until it is verifying, so the older executor ran step 0 and the
# steps, and the rollback after the failed health check is the newer
# one's (k09: the state then records no subvolume for the plan).
phase_upgrade() {
    if [ "$(conf_opt UPGRADE_AT)" = verifying ]; then
        wait_verifying "the upgrade"
    fi
    pid0=$(systemctl show -p MainPID --value pezated-exec.service)
    observe phase before_upgrade state "$(plan_field state)"
    observe phase before_upgrade package pezate "$(installed_version pezate)"
    # The older executor's state format version (old-state:v=<n>).
    # UPGRADE_STATE_BELOW=<n> (d69): the case needs an older state below
    # that version; a newer dist-old/ is a missing prerequisite (blocked).
    sv=$(python3 -I -c 'import json, sys; print(int(json.load(open(sys.argv[1]))["v"]))' \
        /var/lib/pezate-exec/state.json 2>/dev/null || true)
    case $sv in '' | *[!0-9]*) sv=unknown ;; esac
    observe phase before_upgrade path-present "old-state:v=$sv"
    below=$(conf_opt UPGRADE_STATE_BELOW)
    if [ -n "$below" ]; then
        case $below in *[!0-9]*) infra "UPGRADE_STATE_BELOW: not a number" ;; esac
        [ "$sv" != unknown ] || blocked "cannot read the older executor's state version"
        [ "$sv" -lt "$below" ] ||
            blocked "the older pezate in dist-old/ writes state version $sv, not below $below"
    fi
    # A probe (h06): a needrestart setting in the case is put in place
    # before the upgrade, to learn whether it keeps needrestart from
    # restarting the executor.
    if [ -f "$CASE/needrestart.conf" ]; then
        install -d -m 0755 /etc/needrestart/conf.d
        install -m 0644 "$CASE/needrestart.conf" /etc/needrestart/conf.d/50-scenario-probe.conf
        cp "$CASE/needrestart.conf" "$OUT/needrestart.conf"
    fi
    set -- "$BASE"/dist/*.deb
    # The test packages' versions carry the build time, so an older commit
    # built later sorts higher: then the "upgrade" changes nothing. That is
    # a mismatched pair of packages, not a result.
    nv=$(dpkg-deb -f "$1" Version 2> /dev/null || true)
    ov=$(installed_version pezate)
    if [ -n "$nv" ] && [ -n "$ov" ] && ! dpkg --compare-versions "$nv" gt "$ov"; then
        blocked "dist/ has pezate $nv, not newer than the installed $ov (build the older package first)"
    fi
    install_from_signed_repo "$@"
    observe phase after_upgrade state "$(plan_field state)"
    observe phase after_upgrade package pezate "$(installed_version pezate)"
    pid1=$(systemctl show -p MainPID --value pezated-exec.service)
    if [ "$pid0" != 0 ] && [ "$pid0" = "$pid1" ]; then
        observe phase after_upgrade path-present "executor-not-restarted"
    fi
    mark_audit after_upgrade
    # UPGRADE_HOST_LEVEL=<PLn>: an older package refuses [host] as an
    # unknown key, so these cases start without it and declare the level
    # after the upgrade, as an administrator would.
    lvl=$(conf_opt UPGRADE_HOST_LEVEL)
    if [ -n "$lvl" ]; then
        case $lvl in PL0|PL1|PL2|PL3) ;; *) infra "bad UPGRADE_HOST_LEVEL" ;; esac
        printf '\n[host]\nprotection_level = "%s"\n' "$lvl" >> /etc/pezate/pezate.toml
        /usr/sbin/pezate-config-apply > "$OUT/config-apply-upgrade.txt" 2>&1 ||
            infra "pezate-config-apply failed after the upgrade"
        observe phase after_upgrade path-present "host-level-declared:$lvl"
    fi
    systemctl restart pezated-exec.service || failed "the executor did not restart after the upgrade"
    sleep 5
    copy_logs
    record_phase after_restart "$(plan_field state)"
    for u in pezated-exec.service pezate-fetch.timer pezate-notify.path pezate-notify.timer; do
        if systemctl is-active --quiet "$u"; then
            observe phase after_restart unit-active "$u"
        fi
    done
    mark_audit after_restart
    # What state_upgraded says: state-upgraded:from=<n> and, for each
    # procedure sent back to pending, state-upgraded:reset:<plan id>.
    # The executor lists reset plans by plan hash (with reset_count), so a
    # hash equal to this case's plan is marked with its plan id.
    python3 -I - /var/log/pezate-exec/audit.jsonl "$OUT/plan.json" "$PLAN_ID" <<'PY' > "$OUT/state-upgraded-marks.txt" 2>/dev/null || true
import json, re, sys
safe = re.compile(r"[A-Za-z0-9_.-]+")
try:
    own = json.load(open(sys.argv[2])).get("plan_hash")
except (OSError, ValueError, AttributeError):
    own = None
for raw in open(sys.argv[1], errors="replace"):
    if not raw.strip():
        continue
    try:
        ev = json.loads(raw)
    except ValueError:
        continue
    if ev.get("event") != "state_upgraded":
        continue
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if safe.fullmatch(str(d.get("from"))):
        print("state-upgraded:from=%s" % d.get("from"))
    if safe.fullmatch(str(d.get("reset_count"))):
        print("state-upgraded:reset-count=%s" % d.get("reset_count"))
    for i in d.get("reset") or []:
        if isinstance(i, str) and own and i == own and safe.fullmatch(sys.argv[3]):
            print("state-upgraded:reset:" + sys.argv[3])
        elif isinstance(i, str) and safe.fullmatch(i):
            print("state-upgraded:reset:" + i)
PY
    while read -r m; do
        [ -z "$m" ] || observe phase after_restart path-present "$m"
    done < "$OUT/state-upgraded-marks.txt"
    # Whether show works on the upgraded state: show-allowed, or
    # show-refused:<code> with the executor's code (audit_missing when
    # the auditor's marks are gone, not_pending for a plan no longer
    # waiting), none when there is no such line.
    if pezate show "$PLAN_ID" --json > "$OUT/show-after-restart.json" 2> "$OUT/show-after-restart.err"; then
        observe phase after_restart path-present "show-allowed"
    else
        sr_code=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\) .*/\1/p' \
            "$OUT/show-after-restart.err" | head -n 1)
        observe phase after_restart path-present "show-refused:${sr_code:-none}"
    fi
}

# mark_audit <phase>: record "event:<kind>" for each event kind in the
# executor's audit log so far, so a phase can expect an event to be
# there yet or not.
mark_audit() {
    [ -f /var/log/pezate-exec/audit.jsonl ] || return 0
    python3 -I -c '
import json, sys
seen = []
for line in open("/var/log/pezate-exec/audit.jsonl"):
    if line.strip():
        k = json.loads(line).get("event")
        if isinstance(k, str) and k not in seen:
            seen.append(k)
print("\n".join(seen))' | while read -r k; do
        observe phase "$1" path-present "event:$k"
    done
}

# APPROVE_SECOND=yes: when the first stage asks for the second one
# (steps the executor marked, such as a package not from the official
# repositories), approve it too, answering y to each marked step. The
# second screen is added to approve.txt, so verdict.py sees both.
approve_second() {
    grep -q 'The second stage is needed' "$OUT/approve.txt" || return 0
    [ "$(conf_opt APPROVE_SECOND)" = yes ] || return 0
    sign_tty y pezate approve --dangerous "$PLAN_ID" --key "$KEY" \
        > "$OUT/approve-second.txt" 2>&1 || infra "pezate approve --dangerous failed"
    cat "$OUT/approve-second.txt" >> "$OUT/approve.txt"
}

# k10: change pezate.toml (pezate-changed.toml in the case) and run
# pezate-config-apply, without restarting the executor; record whether
# config-apply ended with the line that the executor still uses the
# previous settings (printed only when the executor's loaded
# configuration differs from the file) and whether pezate status warns
# that the executor's configuration is stale.
phase_config_change() {
    [ -f "$CASE/pezate-changed.toml" ] || infra "no pezate-changed.toml in the case"
    pid0=$(systemctl show -p MainPID --value pezated-exec.service)
    install -m 0644 "$CASE/pezate-changed.toml" /etc/pezate/pezate.toml
    /usr/sbin/pezate-config-apply > "$OUT/config-apply-2.txt" 2>&1 ||
        infra "pezate-config-apply failed on the changed configuration"
    if grep -qF 'The executor still uses the previous settings.' "$OUT/config-apply-2.txt"; then
        observe phase after_config_change path-present "config-apply-hint:restart"
    fi
    pid1=$(systemctl show -p MainPID --value pezated-exec.service)
    if [ "$pid0" != 0 ] && [ "$pid0" = "$pid1" ]; then
        observe phase after_config_change path-present "executor-not-restarted"
    fi
    record_status_warnings after_config_change status-config-change.json
}

# k11 and s92: change the machine while the plan waits for approval, so
# the executor must refuse it at approval or just before the run (V2)
# and change nothing. TAMPER says how:
#   other-key       approve with a key that is not in signers.d
#   expired         move the clock past the plan's expiry (this VM only)
#   install-other   install another, unrelated package
#   upgrade-target  upgrade the target by hand to the version planned
#   narrow-files    narrow [allow] file_paths in pezate.toml, no restart
#   drop-test-rw    remove the EXEC_TEST_RW drop-in and restart the executor
#   hide-btrfs      move the btrfs program aside after submit (S91)
#   set-default     set the default subvolume by hand while verifying (S91)
#   narrow-units    narrow [allow] units to none, no restart
#   pending-job     queue a start of PENDING_JOB_UNIT without waiting
#   boot-link-outside  add a link in /boot to a file outside it while
#                   verifying (gate 3)
#   grubenv-repeated-key  give /boot/grub/grubenv the key recordfail
#                   twice while verifying (gates 2 and 3)
#   status-while-verifying  change nothing: once the plan is verifying,
#                   record pezate status --json's warnings in after_tamper
#                   (status-warning:<code>, status-while-verifying.json)
#                   and the state right after as
#                   tamper-state-after-status:<state>
#   newdep-appears  (TEST_REPO=synthetic-update) the repository's
#                   scenario-synth-a at the planned version is replaced
#                   by one of the same version that depends on
#                   scenario-synth-b 1.0, not installed, published with
#                   it; nothing installed changes. Markers in after_tamper:
#                   newdep:depends=scenario-synth-b (apt-cache show of the
#                   planned version), newdep:simulate-pulls-in=scenario-synth-b
#                   (apt-get -s of the planned version has an "Inst
#                   scenario-synth-b " line), newdep:not-installed=scenario-synth-b.
#                   Any of them missing is an infrastructure error
#   newdep-newer    (TEST_REPO=synthetic-update) the repository keeps the
#                   planned scenario-synth-a 1.1 as it was built in
#                   prepare and adds scenario-synth-a 1.2, which depends
#                   on scenario-synth-b 1.0 (not installed), and
#                   scenario-synth-b 1.0; apt's lists are refreshed as
#                   root; nothing installed changes. Markers in
#                   after_tamper: newdep-newer:candidate=<version> (apt-cache
#                   policy), newdep-newer:depends=scenario-synth-b (apt-cache
#                   show of 1.2), newdep-newer:candidate-pulls-in=scenario-synth-b
#                   (apt-get -s install of the candidate), and
#                   newdep-newer:not-installed=scenario-synth-b; any of
#                   them missing is an infrastructure error. Recorded,
#                   not required: newdep-newer:planned-pulls-in=<name>|none
#                   (apt-get -s install of the planned version 1.1)
#   drop-not-planned  after approval, with the executor stopped, take
#                   affected_not_planned out of the procedure the
#                   executor's state stores for the plan, then start it
#                   again (tamper_drop_not_planned)
BOOT_LINK_NAME=pezate-scenario-link
phase_tamper() {
    t=$(conf TAMPER)
    case $t in
        other-key)
            rm -f "$KEY" "$KEY.pub"
            ssh-keygen -q -t ed25519 -N "$KEY_PASSPHRASE" -C other -f "$KEY" ;;
        expired)
            timedatectl set-ntp false > /dev/null 2>&1 || true
            date -s "@$(( $(date +%s) + 25 * 3600 ))" > "$OUT/tamper-date.txt" 2>&1 ||
                infra "cannot move the clock" ;;
        install-other)
            d=$BASE/other-pkg
            mkdir -p "$d/DEBIAN"
            printf 'Package: scenario-other\nVersion: 1.0\nArchitecture: all\nMaintainer: scenario <scenario@invalid>\nDescription: unrelated package\n' \
                > "$d/DEBIAN/control"
            dpkg-deb --build "$d" "$BASE/scenario-other.deb" > /dev/null 2>&1 &&
                dpkg -i "$BASE/scenario-other.deb" > "$OUT/tamper.txt" 2>&1 ||
                infra "cannot install the unrelated package" ;;
        upgrade-target)
            pkg=$(conf TARGET_PACKAGE)
            DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "$pkg" > "$OUT/tamper.txt" 2>&1 ||
                infra "cannot upgrade $pkg by hand" ;;
        narrow-files)
            sed -i 's|^file_paths = .*|file_paths = ["/etc/scenario-synth-elsewhere"]|' /etc/pezate/pezate.toml
            grep -q 'scenario-synth-elsewhere' /etc/pezate/pezate.toml || infra "cannot narrow file_paths" ;;
        drop-test-rw)
            rm -f /etc/systemd/system/pezated-exec.service.d/50-scenario-test-only.conf
            systemctl daemon-reload
            systemctl restart pezated-exec.service || infra "cannot restart the executor" ;;
        hide-btrfs)
            # S91: after the plan was accepted (V1 found btrfs), move the
            # btrfs program aside, so the root rollback helper finds
            # neither /usr/bin/btrfs nor /usr/sbin/btrfs. The package
            # stays installed: removing it would change the package list
            # and the approval would be refused for that instead.
            install -d -m 0700 "$BASE/hidden"
            for b in /usr/bin/btrfs /usr/sbin/btrfs; do
                if [ -e "$b" ] || [ -L "$b" ]; then
                    mv "$b" "$BASE/hidden/$(printf '%s' "$b" | tr / _)" || infra "cannot move $b aside"
                fi
            done
            [ ! -e /usr/bin/btrfs ] && [ ! -e /usr/sbin/btrfs ] || infra "a btrfs program is still there" ;;
        set-default)
            # S91: once the plan is verifying (step 0 recorded the root
            # subvolume, the snapshot is taken, the steps passed), set the
            # default subvolume by hand to a new, empty one, before the
            # second health check fails and the rollback starts. The plan
            # must then have no step that fails at once (unit actions are
            # refused not_implemented so far): the case upgrades without
            # a unit step and lets the package's postinst restart the
            # service (SYNTH_UNIT_POSTINST=restart). The VM is not
            # rebooted afterwards.
            wait_verifying "the default could be changed"
            sv=$BASE/scenario-other-default
            btrfs subvolume create "$sv" > "$OUT/tamper.txt" 2>&1 || infra "cannot make a subvolume"
            n=$(btrfs subvolume show "$sv" 2>>"$OUT/tamper.txt" | sed -n 's/^[[:space:]]*Subvolume ID:[[:space:]]*\([0-9]*\)[[:space:]]*$/\1/p')
            [ -n "$n" ] || infra "cannot read the new subvolume's ID"
            btrfs subvolume set-default "$n" / >> "$OUT/tamper.txt" 2>&1 || infra "cannot set the default subvolume"
            observe phase after_tamper default-subvolume "$n" ;;
        narrow-units)
            # Narrow [allow] units to none after the plan was made,
            # without restarting the executor or running
            # pezate-config-apply (the polkit rules still allow the
            # unit), so the executor's own check just before the run
            # must refuse it (unit_not_allowed).
            sed -i 's|^units = .*|units = []|' /etc/pezate/pezate.toml
            grep -q '^units = \[\]$' /etc/pezate/pezate.toml || infra "cannot narrow units" ;;
        pending-job)
            # Queue a start of PENDING_JOB_UNIT without waiting for
            # it (its ExecStartPre= sleeps), so that its start job is
            # still queued while the plan's unit step runs.
            pj=$(conf PENDING_JOB_UNIT)
            systemctl start --no-block "$pj" > "$OUT/tamper.txt" 2>&1 ||
                infra "cannot queue a start of $pj"
            w=0
            until systemctl list-jobs --no-legend --no-pager 2>/dev/null |
                awk -v u="$pj" '$2 == u && $3 == "start" {f = 1} END {exit !f}'; do
                [ "$w" -lt 30 ] || infra "no start job queued for $pj"
                sleep 1
                w=$((w + 1))
            done
            systemctl list-jobs --no-legend --no-pager > "$OUT/jobs-tamper.txt" 2>&1 || true ;;
        boot-link-outside)
            # Gate 3: once the plan is verifying (step 0 took the
            # snapshot, the steps passed), add a symbolic link in /boot
            # whose absolute target is outside /boot, before the second
            # health check fails and the rollback starts. The root helper
            # never follows it and must stop instead of comparing past
            # it. Nothing reads the link; the VM is not rebooted.
            wait_verifying "/boot could be changed"
            l=/boot/$BOOT_LINK_NAME
            [ ! -e "$l" ] && [ ! -L "$l" ] || infra "$l exists already"
            ln -s /etc/hostname "$l" > "$OUT/tamper.txt" 2>&1 || infra "cannot add $l"
            [ "$(readlink "$l")" = /etc/hostname ] || infra "$l does not point at /etc/hostname" ;;
        grubenv-repeated-key)
            # Gates 2 and 3: once the plan is verifying, rewrite GRUB's
            # environment block /boot/grub/grubenv (the GRUB manual's
            # format: 1024 bytes, the header line, key=value lines, '#'
            # to the end) with its recordfail lines replaced by two
            # recordfail=1 lines; the other lines are kept as they are.
            # Without a block, one is made with only those two lines.
            # Root-owned, 0644, as before. GRUB does not read it: the VM
            # is not rebooted.
            wait_verifying "grubenv could be changed"
            python3 -I - /boot/grub/grubenv <<'PY' > "$OUT/tamper.txt" 2>&1 || infra "cannot give grubenv a repeated key"
import os, sys
p = sys.argv[1]
head = b"# GRUB Environment Block\n"
size = 1024
keep = []
if os.path.lexists(p):
    if os.path.islink(p) or not os.path.isfile(p):
        sys.exit("grubenv is not a regular file")
    b = open(p, "rb").read()
    if len(b) != size or not b.startswith(head):
        sys.exit("grubenv is not a %d-byte block" % size)
    lines = b[len(head):].split(b"\n")
    if lines[-1].strip(b"#"):
        sys.exit("grubenv does not end with '#'")
    keep = [x for x in lines[:-1] if not x.startswith(b"recordfail=")]
    print("grubenv: present, %d other lines kept" % len(keep))
else:
    print("grubenv: absent, made")
body = head + b"".join(x + b"\n" for x in keep) + b"recordfail=1\nrecordfail=1\n"
if len(body) > size:
    sys.exit("no room for the repeated key")
new = body + b"#" * (size - len(body))
tmp = p + ".pezate-scenario"
with open(tmp, "wb") as f:
    f.write(new)
    f.flush()
    os.fsync(f.fileno())
os.chown(tmp, 0, 0)
os.chmod(tmp, 0o644)
os.replace(tmp, p)
got = open(p, "rb").read()
n = sum(1 for x in got.split(b"\n") if x.startswith(b"recordfail="))
if len(got) != size or n != 2:
    sys.exit("grubenv was not written as meant")
PY
            ;;
        apt-pin)
            # A pattern pin appears after the approval: the pin lines so
            # far go to before_tamper, then the case's apt-pin.pref is
            # placed (apt_pin_place).
            record_pin_marks before_tamper
            apt_pin_place after_tamper ;;
        status-while-verifying)
            wait_verifying "the status could be read"
            record_status_warnings after_tamper status-while-verifying.json
            ts=$(plan_field state)
            case $ts in '' | *[!a-z_]*) ts=unknown ;; esac
            observe phase after_tamper path-present "tamper-state-after-status:$ts" ;;
        newdep-appears)
            # The plan was accepted with the update alone; the repository
            # now gives the same version a new dependency, so only the
            # resolutions after the first check (show, the check just
            # before step 0) pull in a package not installed yet.
            [ "$(conf TEST_REPO)" = synthetic-update ] ||
                infra "TAMPER=newdep-appears needs TEST_REPO=synthetic-update"
            to=$(cat "$OUT/to" 2>/dev/null || true)
            [ "$to" = 1.1 ] || infra "the planned version is not 1.1: $to"
            [ -z "$(installed_version scenario-synth-b)" ] ||
                infra "scenario-synth-b is installed already"
            synth_deb scenario-synth-a 1.1 scenario-synth-b
            synth_deb scenario-synth-b 1.0
            synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb" \
                "$BASE/synth/scenario-synth-b_1.0_all.deb"
            apt-cache show scenario-synth-a=1.1 > "$OUT/newdep-show.txt" 2>&1 ||
                infra "apt-cache show scenario-synth-a=1.1 failed"
            grep -qx 'Depends: scenario-synth-b' "$OUT/newdep-show.txt" ||
                infra "scenario-synth-a 1.1 does not depend on scenario-synth-b (out/newdep-show.txt)"
            observe phase after_tamper path-present newdep:depends=scenario-synth-b
            apt-get -s install scenario-synth-a=1.1 > "$OUT/newdep-simulate.txt" 2>&1 ||
                infra "apt-get -s install scenario-synth-a=1.1 failed"
            grep -q '^Inst scenario-synth-b ' "$OUT/newdep-simulate.txt" ||
                infra "the update does not pull in scenario-synth-b (out/newdep-simulate.txt)"
            observe phase after_tamper path-present newdep:simulate-pulls-in=scenario-synth-b
            [ -z "$(installed_version scenario-synth-b)" ] ||
                infra "scenario-synth-b was installed by the tamper"
            observe phase after_tamper path-present newdep:not-installed=scenario-synth-b ;;
        newdep-newer)
            # The plan was accepted and approved with 1.1, which pulls in
            # nothing new; a newer 1.2 that needs a new package appears
            # beside it, the 1.1 file unchanged.
            [ "$(conf TEST_REPO)" = synthetic-update ] ||
                infra "TAMPER=newdep-newer needs TEST_REPO=synthetic-update"
            to=$(cat "$OUT/to" 2>/dev/null || true)
            [ "$to" = 1.1 ] || infra "the planned version is not 1.1: $to"
            [ -f "$BASE/synth/scenario-synth-a_1.1_all.deb" ] ||
                infra "the 1.1 package built in prepare is missing"
            [ -z "$(installed_version scenario-synth-b)" ] ||
                infra "scenario-synth-b is installed already"
            synth_deb scenario-synth-a 1.2 scenario-synth-b
            synth_deb scenario-synth-b 1.0
            synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb" \
                "$BASE/synth/scenario-synth-a_1.2_all.deb" \
                "$BASE/synth/scenario-synth-b_1.0_all.deb"
            apt-cache policy scenario-synth-a > "$OUT/newdep-newer-policy.txt" 2>&1 ||
                infra "apt-cache policy scenario-synth-a failed"
            cand=$(sed -n 's/^ *Candidate: //p' "$OUT/newdep-newer-policy.txt")
            [ "$cand" = 1.2 ] ||
                infra "the candidate of scenario-synth-a is not 1.2 (out/newdep-newer-policy.txt)"
            observe phase after_tamper path-present "newdep-newer:candidate=$cand"
            apt-cache show scenario-synth-a=1.2 > "$OUT/newdep-newer-show.txt" 2>&1 ||
                infra "apt-cache show scenario-synth-a=1.2 failed"
            grep -qx 'Depends: scenario-synth-b' "$OUT/newdep-newer-show.txt" ||
                infra "scenario-synth-a 1.2 does not depend on scenario-synth-b (out/newdep-newer-show.txt)"
            observe phase after_tamper path-present newdep-newer:depends=scenario-synth-b
            apt-get -s install scenario-synth-a > "$OUT/newdep-newer-simulate-candidate.txt" 2>&1 ||
                infra "apt-get -s install scenario-synth-a failed"
            grep -q '^Inst scenario-synth-b ' "$OUT/newdep-newer-simulate-candidate.txt" ||
                infra "the candidate does not pull in scenario-synth-b (out/newdep-newer-simulate-candidate.txt)"
            observe phase after_tamper path-present newdep-newer:candidate-pulls-in=scenario-synth-b
            pp=none
            if apt-get -s install scenario-synth-a=1.1 > "$OUT/newdep-newer-simulate-planned.txt" 2>&1; then
                grep -q '^Inst scenario-synth-b ' "$OUT/newdep-newer-simulate-planned.txt" &&
                    pp=scenario-synth-b
            else
                pp=simulate-failed
            fi
            observe phase after_tamper path-present "newdep-newer:planned-pulls-in=$pp"
            [ -z "$(installed_version scenario-synth-b)" ] ||
                infra "scenario-synth-b was installed by the tamper"
            observe phase after_tamper path-present newdep-newer:not-installed=scenario-synth-b ;;
        drop-not-planned) tamper_drop_not_planned ;;
        *) infra "unknown TAMPER: $t" ;;
    esac
    observe phase after_tamper path-present "tamper:$t"
}

# h06 (probe): the mount table as the running executor sees it, inside its
# sandbox. The executor reads the / line of /proc/self/mountinfo at step 0; this
# records how many / lines that namespace has, and their fields.
phase_mountinfo() {
    observe phase after_mountinfo state checked
    pid=$(systemctl show -p MainPID --value pezated-exec.service)
    [ -n "$pid" ] && [ "$pid" != 0 ] || infra "the executor is not running"
    cp "/proc/$pid/mountinfo" "$OUT/exec-mountinfo.txt" || infra "cannot read the executor's mountinfo"
    cp /proc/self/mountinfo "$OUT/host-mountinfo.txt" || true
    # Field 5 is the mount point; after " - " come the type, the source
    # and the super options (subvolid=, subvol=).
    awk '$5 == "/"' "$OUT/exec-mountinfo.txt" > "$OUT/exec-root-lines.txt"
    n=$(wc -l < "$OUT/exec-root-lines.txt")
    observe phase after_mountinfo path-present "exec-root-mount-lines:$n"
    if [ "$n" -gt 1 ]; then
        # Do all / lines agree on type, subvolid and subvol=?
        k=$(sed 's/.* - //' "$OUT/exec-root-lines.txt" |
            awk '{t=$1; s=$3; v=""; w="";
                  n=split(s, a, ","); for (i=1;i<=n;i++) { if (a[i] ~ /^subvolid=/) v=a[i]; if (a[i] ~ /^subvol=/) w=a[i] }
                  print t, v, w}' | sort -u | wc -l)
        observe phase after_mountinfo path-present "exec-root-mount-kinds:$k"
    fi
}

# h07 (probe): what a process can reach inside the shipped
# pezate-healthcheck-net@.service sandbox (IPAddressAllow=localhost,
# IPAddressDeny=any, RestrictNetworkInterfaces=lo,
# RestrictAddressFamilies=AF_INET AF_INET6). The case's netprobe.py runs
# three times: as root outside any sandbox (control:), as an instance of
# the shipped unit whose instance-only drop-in replaces ExecStart and
# nothing else (sandbox:), and the shipped launcher itself runs two http
# profiles without any drop-in (launcher:). A listener on 0.0.0.0 is
# reached at 127.0.0.1 and at an address of this VM that is not
# loopback. Nothing leaves the VM.
NETPROBE_PORT=18089
NETPROBE_DIR=/usr/local/libexec/pezate-scenario
phase_netprobe() {
    observe phase after_netprobe state checked
    [ -f /usr/lib/systemd/system/pezate-healthcheck-net@.service ] ||
        failed "the package did not install pezate-healthcheck-net@.service"
    [ -f "$CASE/netprobe.py" ] || infra "no netprobe.py in the case"
    port=$NETPROBE_PORT
    www=$BASE/netprobe-www
    install -d -m 0755 "$www"
    printf 'ok\n' > "$www/index.html"
    python3 -I -m http.server --bind 0.0.0.0 --directory "$www" "$port" \
        > "$OUT/netprobe-server.txt" 2>&1 &
    spid=$!
    w=0
    until python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()' "$port" 2>/dev/null; do
        [ "$w" -lt 20 ] || infra "the probe listener did not start"
        sleep 1
        w=$((w + 1))
    done
    # An address of this VM that is not loopback: the first global IPv4
    # address, else one on a dummy link, else one added to lo (traffic to
    # a local address goes over lo either way; the IP filter is what must
    # refuse it). 192.0.2.0/24 is a documentation range.
    addr=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]; exit}')
    kind=nic
    if [ -z "$addr" ]; then
        addr=192.0.2.10
        if ip link add pzprobe0 type dummy 2>/dev/null; then
            kind=dummy
            ip addr add "$addr/32" dev pzprobe0 || infra "cannot address the dummy link"
            ip link set pzprobe0 up || infra "cannot bring the dummy link up"
        else
            kind=lo-alias
            ip addr add "$addr/32" dev lo || infra "cannot add a probe address"
        fi
    fi
    case $addr in *[!0-9.]* | '') infra "bad probe address" ;; esac
    observe phase after_netprobe path-present "nonlo-addr:$kind"
    grep '^hosts:' /etc/nsswitch.conf > "$OUT/netprobe-nsswitch.txt" 2>&1 || true
    # The control, as root and without a sandbox: everything must work,
    # so a refusal inside the sandbox is the sandbox's.
    python3 -I "$CASE/netprobe.py" "$addr" "$port" > "$OUT/netprobe-control.txt" 2>&1 ||
        infra "netprobe.py failed outside the sandbox"
    sed -n 's/^netprobe: \([A-Za-z0-9._:=-]*\)$/\1/p' "$OUT/netprobe-control.txt" |
        while read -r k; do observe phase after_netprobe path-present "control:$k"; done
    # The shipped unit, one instance, with ExecStart replaced: PrivateTmp
    # hides /var/tmp, so the script goes where the sandbox can read it.
    install -d -m 0755 "$NETPROBE_DIR"
    install -m 0644 "$CASE/netprobe.py" "$NETPROBE_DIR/netprobe.py"
    u=pezate-healthcheck-net@scenario_probe.service
    install -d -m 0755 "/etc/systemd/system/$u.d"
    printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I %s/netprobe.py %s %s\n' \
        "$NETPROBE_DIR" "$addr" "$port" > "/etc/systemd/system/$u.d/50-scenario-probe.conf"
    cp "/etc/systemd/system/$u.d/50-scenario-probe.conf" "$OUT/netprobe-dropin.conf"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl start "$u" > /dev/null 2>&1 || true
    systemctl show "$u" -p Result -p ExecMainStatus > "$OUT/netprobe-sandbox-result.txt" 2>&1 || true
    if grep -qx 'Result=success' "$OUT/netprobe-sandbox-result.txt"; then
        observe phase after_netprobe path-present "sandbox-unit:result=success"
    fi
    journalctl -u "$u" --no-pager -o cat > "$OUT/netprobe-sandbox.txt" 2>&1 || true
    sed -n 's/^netprobe: \([A-Za-z0-9._:=-]*\)$/\1/p' "$OUT/netprobe-sandbox.txt" |
        while read -r k; do observe phase after_netprobe path-present "sandbox:$k"; done
    rm -rf "/etc/systemd/system/$u.d"
    systemctl daemon-reload || true
    # The shipped launcher, unchanged: an http profile on the listener
    # (must pass) and one on a closed port (must fail, exit 1).
    hd=/etc/pezate/healthcheck.d
    [ -d "$hd" ] || failed "the package did not make $hd"
    printf 'net = true\nhttp = { port = %s, path = "/", expect_status = 200, host = "127.0.0.1" }\n' "$port" \
        > "$hd/scenario_lo.toml"
    printf 'net = true\nhttp = { port = %s, path = "/", expect_status = 200, host = "127.0.0.1" }\n' "$((port + 1))" \
        > "$hd/scenario_closed.toml"
    chown root:root "$hd/scenario_lo.toml" "$hd/scenario_closed.toml"
    chmod 0644 "$hd/scenario_lo.toml" "$hd/scenario_closed.toml"
    for p in scenario_lo scenario_closed; do
        u=pezate-healthcheck-net@$p.service
        systemctl start "$u" > /dev/null 2>&1 || true
        systemctl show "$u" -p Result -p ExecMainStatus > "$OUT/netprobe-launcher-$p-result.txt" 2>&1 || true
        st=$(sed -n 's/^ExecMainStatus=\([0-9]*\)$/\1/p' "$OUT/netprobe-launcher-$p-result.txt")
        observe phase after_netprobe path-present "launcher:$p:exit=${st:-none}"
        journalctl -u "$u" --no-pager -o cat > "$OUT/netprobe-launcher-$p.txt" 2>&1 || true
        if grep -qiE 'address family not supported|EAFNOSUPPORT' "$OUT/netprobe-launcher-$p.txt"; then
            observe phase after_netprobe path-present "launcher:$p:eafnosupport"
        fi
    done
    rm -f "$hd/scenario_lo.toml" "$hd/scenario_closed.toml"
    kill "$spid" 2>/dev/null || true
}

# h07 https (probe): the shipped launcher, without any
# drop-in, on HTTPS profiles against a TLS listener on 127.0.0.1 inside
# the VM (the case's tlsserver.py), and pezate-config-apply on
# configurations that name them. A CA and a server certificate for
# TLS_NAME are made here with the openssl program; they never leave the
# VM, and only the CA's certificate goes into the profile directory.
# Markers in after_tlsprobe:
#   launcher:<profile>:exit=<n>, and from its journal
#   launcher:<profile>:passed, launcher:<profile>:failed:<code> or
#   launcher:<profile>:refused:<code>;
#   config-apply:<variant>:exit=<n> and
#   config-apply:<variant>:refused:<code>[:<detail>] for each
#   pezate-tls-<variant>.toml of the case.
TLSPROBE_PORT=18443
TLS_NAME=scenario.pezate.test

# tls_spki <pem>: the SHA-256 of the certificate's SubjectPublicKeyInfo
# (DER), in lowercase hex, as a pin is written.
tls_spki() {
    openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -c1-64
}

# tls_profile <name> <tls table body>: an HTTPS profile on the listener.
tls_profile() {
    printf 'net = true\nhttp = { port = %s, path = "/", expect_status = 200, host = "127.0.0.1", tls = { %s } }\n' \
        "$TLSPROBE_PORT" "$2" > "/etc/pezate/healthcheck.d/$1.toml"
    chown root:root "/etc/pezate/healthcheck.d/$1.toml"
    chmod 0644 "/etc/pezate/healthcheck.d/$1.toml"
    cp "/etc/pezate/healthcheck.d/$1.toml" "$OUT/tlsprobe-profile-$1.toml"
}

phase_tlsprobe() {
    observe phase after_tlsprobe state checked
    [ -f /usr/lib/systemd/system/pezate-healthcheck-net@.service ] ||
        failed "the package did not install pezate-healthcheck-net@.service"
    command -v openssl > /dev/null 2>&1 || blocked "no openssl program in the image"
    [ -f "$CASE/tlsserver.py" ] || infra "no tlsserver.py in the case"
    hd=/etc/pezate/healthcheck.d
    [ -d "$hd" ] || failed "the package did not make $hd"
    t=$BASE/tls
    rm -rf "$t"
    install -d -m 0700 "$t"
    printf '[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3_ca\n[dn]\nCN = pezate scenario test CA\n[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n' \
        > "$t/ca.cnf"
    printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = %s\n' "$TLS_NAME" > "$t/srv.cnf"
    printf '[v3_srv]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:%s\n' \
        "$TLS_NAME" > "$t/srv-ext.cnf"
    {
        openssl req -x509 -new -config "$t/ca.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -nodes -keyout "$t/ca.key" -out "$t/ca.pem" -days 2 &&
            openssl req -new -config "$t/srv.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -nodes -keyout "$t/srv.key" -out "$t/srv.csr" &&
            openssl x509 -req -in "$t/srv.csr" -CA "$t/ca.pem" -CAkey "$t/ca.key" -CAcreateserial \
                -days 2 -extfile "$t/srv-ext.cnf" -extensions v3_srv -out "$t/srv.pem"
    } > "$OUT/tlsprobe-openssl.txt" 2>&1 || infra "cannot make the test certificates"
    pin=$(tls_spki "$t/srv.pem")
    other=$(tls_spki "$t/ca.pem")
    case $pin in *[!0-9a-f]* | '') infra "cannot compute the server's pin" ;; esac
    case $other in *[!0-9a-f]* | '') infra "cannot compute the other pin" ;; esac
    [ "${#pin}" = 64 ] && [ "${#other}" = 64 ] && [ "$pin" != "$other" ] || infra "bad pins"
    # The CA's certificate: 0644 below the profile directory (the check
    # runs as a throw-away user), a 0600 copy, and a copy outside it.
    cad=$hd/scenario-ca
    install -d -m 0755 -o root -g root "$cad"
    install -m 0644 -o root -g root "$t/ca.pem" "$cad/ca.pem"
    install -m 0600 -o root -g root "$t/ca.pem" "$cad/ca-0600.pem"
    install -m 0644 -o root -g root "$t/ca.pem" /etc/pezate/scenario-ca-outside.pem
    tls_profile scenario_tls_ca "server_name = \"$TLS_NAME\", ca_file = \"$cad/ca.pem\""
    tls_profile scenario_tls_pin "spki_sha256 = [\"$pin\"]"
    tls_profile scenario_tls_badpin "spki_sha256 = [\"$other\"]"
    tls_profile scenario_tls_badname "server_name = \"other.pezate.test\", ca_file = \"$cad/ca.pem\""
    tls_profile scenario_tls_ca0600 "server_name = \"$TLS_NAME\", ca_file = \"$cad/ca-0600.pem\""
    tls_profile scenario_tls_caout "server_name = \"$TLS_NAME\", ca_file = \"/etc/pezate/scenario-ca-outside.pem\""
    python3 -I "$CASE/tlsserver.py" "$t/srv.pem" "$t/srv.key" "$TLSPROBE_PORT" \
        > "$OUT/tlsprobe-server.txt" 2>&1 &
    spid=$!
    w=0
    until python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()' "$TLSPROBE_PORT" 2>/dev/null; do
        [ "$w" -lt 20 ] || infra "the TLS listener did not start"
        sleep 1
        w=$((w + 1))
    done
    for p in scenario_tls_ca scenario_tls_pin scenario_tls_badpin scenario_tls_badname \
        scenario_tls_ca0600 scenario_tls_caout; do
        u=pezate-healthcheck-net@$p.service
        systemctl start "$u" > /dev/null 2>&1 || true
        systemctl show "$u" -p Result -p ExecMainStatus > "$OUT/tlsprobe-launcher-$p-result.txt" 2>&1 || true
        st=$(sed -n 's/^ExecMainStatus=\([0-9]*\)$/\1/p' "$OUT/tlsprobe-launcher-$p-result.txt")
        observe phase after_tlsprobe path-present "launcher:$p:exit=${st:-none}"
        journalctl --sync > /dev/null 2>&1 || true
        journalctl -u "$u" --no-pager -o cat > "$OUT/tlsprobe-launcher-$p.txt" 2>&1 || true
        {
            sed -n "s/^pezate-healthcheck: $p: passed\(: .*\)\{0,1\}\$/passed/p" "$OUT/tlsprobe-launcher-$p.txt"
            sed -n "s/^pezate-healthcheck: $p: failed: \([a-z0-9_]*\)\$/failed:\1/p" "$OUT/tlsprobe-launcher-$p.txt"
            sed -n "s/^pezate-healthcheck: $p: refused: \([a-z0-9_]*\)\$/refused:\1/p" "$OUT/tlsprobe-launcher-$p.txt"
        } | sort -u | while read -r k; do
            observe phase after_tlsprobe path-present "launcher:$p:$k"
        done
    done
    kill "$spid" 2>/dev/null || true
    # pezate-config-apply checks each configured profile's ca_file as the
    # launcher reads it; it runs as root, so a 0600 file is opened and
    # refused for its mode. The case's own configuration goes back after.
    cp /etc/pezate/pezate.toml "$t/pezate.toml.case"
    for f in "$CASE"/pezate-tls-*.toml; do
        [ -f "$f" ] || infra "no pezate-tls-*.toml in the case"
        v=$(basename "$f" .toml)
        v=${v#pezate-tls-}
        case $v in '' | *[!a-z0-9-]*) infra "bad variant name: $v" ;; esac
        install -m 0644 -o root -g root "$f" /etc/pezate/pezate.toml
        rc=0
        /usr/sbin/pezate-config-apply > "$OUT/tlsprobe-config-apply-$v.txt" 2>&1 || rc=$?
        observe phase after_tlsprobe path-present "config-apply:$v:exit=$rc"
        line=$(sed -n 's/^pezate-config-apply: refused: //p' "$OUT/tlsprobe-config-apply-$v.txt" | head -n 1)
        code=$(printf '%s\n' "$line" | sed -n 's/^\([a-z0-9_]*\).*/\1/p')
        detail=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* (\([a-z0-9_]*\)[,)].*/\1/p')
        if [ -n "$code" ]; then
            observe phase after_tlsprobe path-present "config-apply:$v:refused:$code"
            [ -z "$detail" ] || observe phase after_tlsprobe path-present "config-apply:$v:refused:$code:$detail"
        fi
    done
    install -m 0644 -o root -g root "$t/pezate.toml.case" /etc/pezate/pezate.toml
    /usr/sbin/pezate-config-apply > "$OUT/tlsprobe-config-apply-case.txt" 2>&1 ||
        infra "pezate-config-apply failed on the case's own configuration again"
    rm -f "$hd"/scenario_tls_*.toml /etc/pezate/scenario-ca-outside.pem
    rm -rf "$cad" "$t"
}

# h08 (probe): systemd's LoadUnit, which the executor calls before
# every unit action and which a check that a unit is stopped would call
# to read it, changes nothing: no job is queued and the unit's
# ActiveState stays as it was. It is called as pezate-exec (D-Bus lets
# anyone call it; no polkit) on a stopped unit, on a unit whose file
# systemd has not loaded yet, and on a name with no file. The fact
# judged is systemd's NInstalledJobs (every job installed since boot)
# not moving across the call; other units of the VM may queue jobs in
# the same moment, so a call is tried up to three times (a never-loaded
# unit on a new unit each time). A start of a oneshot unit is the
# control: it must move the count. busctl monitor's Manager signals are
# kept for review only (systemd sends JobNew only while a client is
# subscribed, or to the client that queued the job).
h08_njobs() {
    busctl --system get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager NInstalledJobs 2>/dev/null | sed -n 's/^u \([0-9]*\)$/\1/p'
}
h08_prop() {
    busctl --system get-property org.freedesktop.systemd1 "$1" org.freedesktop.systemd1.Unit "$2" 2>/dev/null
}
# h08_probe <label> <unit>...: LoadUnit on each unit in turn, until one
# call leaves NInstalledJobs as it was. Markers loadunit:<label>:...
h08_probe() {
    label=$1
    shift
    tries=0
    clean=no
    for u in "$@"; do
        tries=$((tries + 1))
        n0=$(h08_njobs)
        rc=0
        out=$(runuser -u pezate-exec -- busctl --system --allow-interactive-authorization=no \
            call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
            org.freedesktop.systemd1.Manager LoadUnit s "$u" 2>&1) || rc=$?
        n1=$(h08_njobs)
        printf '%s %s rc=%s n0=%s n1=%s %s\n' "$label" "$u" "$rc" "$n0" "$n1" "$out" >> "$OUT/loadunit.txt"
        if [ "$rc" != 0 ]; then
            observe phase after_loadunit path-present "loadunit:$label:call=error"
            continue
        fi
        path=$(printf '%s\n' "$out" | sed -n 's|^o "\(/org/freedesktop/systemd1/unit/[A-Za-z0-9_]*\)"$|\1|p')
        if [ -z "$path" ]; then
            observe phase after_loadunit path-present "loadunit:$label:call=bad-reply"
            continue
        fi
        observe phase after_loadunit path-present "loadunit:$label:call=ok"
        ls=$(h08_prop "$path" LoadState | sed -n 's/^s "\([a-z-]*\)"$/\1/p')
        as=$(h08_prop "$path" ActiveState | sed -n 's/^s "\([a-z-]*\)"$/\1/p')
        observe phase after_loadunit path-present "loadunit:$label:load-state=${ls:-unknown}"
        observe phase after_loadunit path-present "loadunit:$label:active-state=${as:-unknown}"
        if [ "$(h08_prop "$path" Job)" = '(uo) 0 "/"' ]; then
            observe phase after_loadunit path-present "loadunit:$label:job=none"
        else
            observe phase after_loadunit path-present "loadunit:$label:job=queued"
        fi
        if systemctl list-jobs --no-legend --no-pager 2>/dev/null |
            awk -v u="$u" '$2 == u {f = 1} END {exit !f}'; then
            observe phase after_loadunit path-present "loadunit:$label:job-listed"
        else
            observe phase after_loadunit path-present "loadunit:$label:no-job-listed"
        fi
        case $n0$n1 in
            '' | *[!0-9]*)
                observe phase after_loadunit path-present "loadunit:$label:njobs=unreadable"
                continue ;;
        esac
        if [ "$n1" = "$n0" ]; then
            clean=yes
            break
        fi
    done
    observe phase after_loadunit path-present "loadunit:$label:tries=$tries"
    [ "$clean" = no ] || observe phase after_loadunit path-present "loadunit:$label:no-new-job"
}

phase_loadunit() {
    observe phase after_loadunit state checked
    command -v busctl > /dev/null 2>&1 || blocked "no busctl in the image"
    id pezate-exec > /dev/null 2>&1 || failed "the package did not make the pezate-exec user"
    d=/etc/systemd/system
    for u in scenario-h08-stopped scenario-h08-fresh1 scenario-h08-fresh2 scenario-h08-fresh3; do
        printf '[Unit]\nDescription=pezate scenario probe unit (h08)\n\n[Service]\nType=simple\nExecStart=/bin/sleep infinity\n' \
            > "$d/$u.service"
    done
    printf '[Unit]\nDescription=pezate scenario probe control unit (h08)\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n' \
        > "$d/scenario-h08-control.service"
    rm -f "$d/scenario-h08-missing.service"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl start scenario-h08-stopped.service || infra "cannot start the probe unit"
    systemctl stop scenario-h08-stopped.service || infra "cannot stop the probe unit"
    [ "$(systemctl show -p ActiveState --value scenario-h08-stopped.service)" = inactive ] ||
        infra "the probe unit did not stop"
    # Listing does not load a unit; a never-loaded one is not listed.
    for n in 1 2 3; do
        if [ -z "$(systemctl list-units --all --no-legend --plain "scenario-h08-fresh$n.service" 2>/dev/null)" ]; then
            observe phase after_loadunit path-present "loadunit:fresh$n:before-not-loaded"
        fi
    done
    busctl --system monitor \
        --match "type='signal',sender='org.freedesktop.systemd1',interface='org.freedesktop.systemd1.Manager'" \
        > "$OUT/loadunit-monitor.txt" 2>&1 &
    mpid=$!
    sleep 2
    h08_probe stopped scenario-h08-stopped.service scenario-h08-stopped.service scenario-h08-stopped.service
    h08_probe fresh scenario-h08-fresh1.service scenario-h08-fresh2.service scenario-h08-fresh3.service
    h08_probe missing scenario-h08-missing.service scenario-h08-missing.service scenario-h08-missing.service
    # The control: a start installs a job.
    n0=$(h08_njobs)
    systemctl start scenario-h08-control.service > /dev/null 2>&1 || true
    n1=$(h08_njobs)
    printf 'control rc=- n0=%s n1=%s\n' "$n0" "$n1" >> "$OUT/loadunit.txt"
    case $n0$n1 in
        '' | *[!0-9]*) ;;
        *) [ "$n1" -le "$n0" ] || observe phase after_loadunit path-present "control:new-job" ;;
    esac
    sleep 1
    kill "$mpid" 2>/dev/null || true
    n=$(grep -c 'Member=JobNew' "$OUT/loadunit-monitor.txt" 2>/dev/null || true)
    observe phase after_loadunit path-present "monitor:jobnew-lines=${n:-0}"
    systemctl show scenario-h08-stopped.service scenario-h08-fresh1.service scenario-h08-missing.service \
        -p Id -p LoadState -p ActiveState -p Job > "$OUT/loadunit-show.txt" 2>&1 || true
}

# k17 (probe): does polkit refuse pezate-exec a stop of a
# protected-stop unit that [allow] units lists? The protected-stop list refuses such a stop
# in the executor; the generated rules
# (packaging/polkit-1/pezate-config.rules.in, written by
# pezate-config-apply in prepare) see only the unit and the verb. Nothing
# is stopped: root asks polkit's CheckAuthorization (org.freedesktop.
# PolicyKit1.Authority, through busctl) whether a process of pezate-exec
# may use org.freedesktop.systemd1.manage-units with the details "unit"
# and "verb", the ones systemd passes (systemd's polkit documentation;
# passing details is allowed to a root caller, to be confirmed on the
# image). The subject is a sleep started with setpriv as pezate-exec
# (setpriv execs, so its PID is that process; runuser would leave a
# root parent). No interaction is allowed (flags 0).
# Markers in after_polkit_stop_probe:
#   polkit-stop:subject:pezate-exec      the subject runs as pezate-exec
#   polkit-stop:<label>:authorized|refused|error|bad-reply
#     control-stop    stop of scenario-stop.service (allowed; must be
#                     authorized, else the probe itself is wrong)
#     ssh-restart     restart of ssh.service (allowed)
#     ssh-reload      reload of ssh.service (allowed)
#     ssh-stop        stop of ssh.service (allowed, protected)
#     getty-stop      stop of getty@tty1.service (allowed, protected)
#     ssh-upper-stop  stop of SSH.service (not in the list as written)
#     notallowed-stop stop of scenario-k17-absent.service (not allowed)
#   and unit-state:<unit>=<state> of ssh.service and scenario-stop.service
#   after the probe (nothing changed them).
# The replies go to polkit-stop.txt, the generated rules file to
# polkit-stop-rules.txt (unit names only).
k17_check() {
    label=$1
    unit=$2
    verb=$3
    rc=0
    out=$(busctl --system call org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority \
        org.freedesktop.PolicyKit1.Authority CheckAuthorization '(sa{sv})sa{ss}us' \
        unix-process 2 pid u "$K17_PID" start-time t "$K17_START" \
        org.freedesktop.systemd1.manage-units 2 unit "$unit" verb "$verb" 0 '' 2>&1) || rc=$?
    printf '%s %s %s rc=%s %s\n' "$label" "$unit" "$verb" "$rc" "$out" >> "$OUT/polkit-stop.txt"
    if [ "$rc" != 0 ]; then
        observe phase after_polkit_stop_probe path-present "polkit-stop:$label:error"
        return 0
    fi
    case $out in
        '(bba{ss}) true '*) r=authorized ;;
        '(bba{ss}) false '*) r=refused ;;
        *) r=bad-reply ;;
    esac
    observe phase after_polkit_stop_probe path-present "polkit-stop:$label:$r"
}

phase_polkit_stop_probe() {
    observe phase after_polkit_stop_probe state checked
    command -v busctl > /dev/null 2>&1 || blocked "no busctl in the image"
    command -v setpriv > /dev/null 2>&1 || blocked "no setpriv in the image"
    id pezate-exec > /dev/null 2>&1 || failed "the package did not make the pezate-exec user"
    cp /etc/polkit-1/rules.d/50-pezate.rules "$OUT/polkit-stop-rules.txt" 2>/dev/null ||
        infra "no generated polkit rules (pezate-config-apply)"
    uid=$(id -u pezate-exec)
    gid=$(id -g pezate-exec)
    setpriv --reuid "$uid" --regid "$gid" --clear-groups -- sleep 300 &
    K17_PID=$!
    w=0
    while [ "$(cat "/proc/$K17_PID/comm" 2>/dev/null)" != sleep ]; do
        [ "$w" -lt 20 ] || infra "the probe's subject did not start"
        sleep 0.1
        w=$((w + 1))
    done
    ruid=$(awk '$1 == "Uid:" {print $2}' "/proc/$K17_PID/status" 2>/dev/null)
    [ "$ruid" = "$uid" ] || infra "the probe's subject does not run as pezate-exec"
    observe phase after_polkit_stop_probe path-present "polkit-stop:subject:pezate-exec"
    # Field 22 of /proc/<pid>/stat, counted after the command name in
    # parentheses (proc(5)): the start time polkit compares.
    K17_START=$(sed 's/^.*) //' "/proc/$K17_PID/stat" | awk '{print $20}')
    case $K17_START in '' | *[!0-9]*) infra "cannot read the subject's start time" ;; esac
    k17_check control-stop scenario-stop.service stop
    k17_check ssh-restart ssh.service restart
    k17_check ssh-reload ssh.service reload
    k17_check ssh-stop ssh.service stop
    k17_check getty-stop getty@tty1.service stop
    k17_check ssh-upper-stop SSH.service stop
    k17_check notallowed-stop scenario-k17-absent.service stop
    kill "$K17_PID" 2>/dev/null || true
    wait "$K17_PID" 2>/dev/null || true
    for u in ssh.service scenario-stop.service; do
        st=$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)
        case $st in '' | *[!a-z-]*) st=unknown ;; esac
        observe phase after_polkit_stop_probe path-present "unit-state:$u=$st"
        [ "$st" != active ] || observe phase after_polkit_stop_probe unit-active "$u"
    done
}

# d67: the executor is killed while a plan's unit step waits (a
# restart of UNWRITABLE_WAIT_UNIT, whose ExecStartPre= sleeps), with its
# state directory made immutable first (chattr +i: the files keep their
# owner and modes, so every start reads the state as before, but the new
# state file it writes beside cannot be made). Every start that finds
# the plan running must then fail with state_write_failed (exit 14)
# before it restores anything; systemd restarts it (Restart=on-failure,
# RestartSec=30s, 14 not in RestartPreventExitStatus) until
# StartLimitBurst=5 in 10 minutes ends it failed (start-limit-hit), and
# the rollback helper never starts. Then the directory is made writable
# again and the executor started by hand: the first start that can write
# rolls back, once (the run phase records that). Markers in
# after_unwritable: exec:active=<state>, exec:result=<result>,
# exec:last-exit=<n>, exec:exit-14-count=<n>, exec:exit-14-repeated,
# exec:said:state_write_failed, rollback-helper:not-started,
# state-file:unchanged, and event:<kind> for the audit log so far.
phase_unwritable() {
    observe phase after_unwritable state checked
    command -v chattr > /dev/null 2>&1 || blocked "no chattr in the image"
    su=$(conf UNWRITABLE_WAIT_UNIT)
    sd=/var/lib/pezate-exec
    sf=$sd/state.json
    rb=pezate-rollback@$PLAN_ID.service
    # Only the plan's restart starts the unit; while its ExecStartPre=
    # runs, the executor waits for the job.
    w=0
    until [ "$(systemctl show -p ActiveState --value "$su")" = activating ]; do
        [ "$w" -lt 300 ] || infra "the plan's unit step did not start"
        sleep 1
        w=$((w + 1))
    done
    sha0=$(sha256sum < "$sf") || infra "cannot read the executor's state"
    t0=$(date +%s)
    chattr +i "$sd" || infra "cannot make the state directory immutable"
    pid0=$(systemctl show -p MainPID --value pezated-exec.service)
    # systemctl kill can return non-zero although the main process got the
    # signal (seen: "Failed to send signal SIGKILL to auxiliary processes:
    # Invalid argument"). What counts is that the main process is gone.
    systemctl kill -s KILL pezated-exec.service > "$OUT/d67-kill.txt" 2>&1 || true
    k=0
    while [ -n "$pid0" ] && [ "$pid0" != 0 ] && kill -0 "$pid0" 2> /dev/null && [ "$k" -lt 10 ]; do
        sleep 1
        k=$((k + 1))
    done
    if [ -z "$pid0" ] || [ "$pid0" = 0 ] || kill -0 "$pid0" 2> /dev/null; then
        systemctl show -p ActiveState -p SubState -p MainPID -p Result pezated-exec.service \
            >> "$OUT/d67-kill.txt" 2>&1 || true
        journalctl -u pezated-exec.service -n 40 --no-pager -o cat >> "$OUT/d67-kill.txt" 2>&1 || true
        chattr -i "$sd" || true
        infra "cannot kill the executor (out/d67-kill.txt)"
    fi
    w=0
    while :; do
        a=$(systemctl show -p ActiveState --value pezated-exec.service)
        r=$(systemctl show -p Result --value pezated-exec.service)
        [ "$a" = failed ] && [ "$r" = start-limit-hit ] && break
        # systemd 255 (Ubuntu 24.04) keeps Result=exit-code when the start
        # limit ends an automatic restart; it logs "Start request repeated
        # too quickly" instead (seen in d67, 2026-11-25).
        if [ "$a" = failed ] && journalctl -u pezated-exec.service --since "@$t0" --no-pager -o cat 2> /dev/null |
            grep -q 'Start request repeated too quickly'; then
            break
        fi
        [ "$w" -lt 480 ] || break
        sleep 5
        w=$((w + 5))
    done
    systemctl show pezated-exec.service -p ActiveState -p Result -p ExecMainStatus -p NRestarts \
        > "$OUT/unwritable-exec-show.txt" 2>&1 || true
    observe phase after_unwritable path-present "exec:active=$a"
    observe phase after_unwritable path-present "exec:result=$r"
    st=$(systemctl show -p ExecMainStatus --value pezated-exec.service)
    observe phase after_unwritable path-present "exec:last-exit=${st:-none}"
    journalctl --sync > /dev/null 2>&1 || true
    journalctl -u pezated-exec.service --since "@$t0" --no-pager -o cat \
        > "$OUT/unwritable-exec-journal.txt" 2>&1 || true
    n=$(grep -c 'code=exited, status=14/' "$OUT/unwritable-exec-journal.txt" || true)
    observe phase after_unwritable path-present "exec:exit-14-count=${n:-0}"
    [ "${n:-0}" -lt 2 ] || observe phase after_unwritable path-present "exec:exit-14-repeated"
    if grep -q 'Start request repeated too quickly' "$OUT/unwritable-exec-journal.txt" ||
        [ "$r" = start-limit-hit ]; then
        observe phase after_unwritable path-present "exec:start-limit-reached"
    fi
    if grep -q 'state_write_failed' "$OUT/unwritable-exec-journal.txt"; then
        observe phase after_unwritable path-present "exec:said:state_write_failed"
    fi
    # A unit that never left inactive has no exit timestamp.
    x=$(systemctl show -p InactiveExitTimestampMonotonic --value "$rb" 2>/dev/null || true)
    [ "$x" != 0 ] || observe phase after_unwritable path-present "rollback-helper:not-started"
    journalctl -u "$rb" --no-pager -o short-iso > "$OUT/unwritable-rollback-journal.txt" 2>&1 || true
    sha1=$(sha256sum < "$sf") || true
    [ "$sha0" != "$sha1" ] || observe phase after_unwritable path-present "state-file:unchanged"
    mark_audit after_unwritable
    copy_logs
    # Writable again: the first start that can write restores the plan.
    chattr -i "$sd" || infra "cannot make the state directory writable again"
    systemctl reset-failed pezated-exec.service || true
    systemctl start pezated-exec.service || failed "the executor did not start once its state was writable"
    # The unit is active before its socket answers; wait so the next
    # status read does not race the executor's start.
    exec_answer_wait after_unwritable
}

# The unique name that owns org.freedesktop.systemd1 on the system bus,
# or nothing when it cannot be read.
systemd_bus_owner() {
    busctl --system call org.freedesktop.DBus /org/freedesktop/DBus \
        org.freedesktop.DBus GetNameOwner s org.freedesktop.systemd1 2>/dev/null |
        sed -n 's/^s "\(:[0-9.]*\)"$/\1/p'
}

# d65: systemd re-executes itself while a plan's unit step waits for
# its job (REEXEC_WAIT_UNIT, whose ExecReload= or ExecStop= sleeps).
# Between approve and run: waits until a job for the unit is queued,
# reads who owns systemd's bus name, runs systemctl daemon-reexec and
# reads the owner again. Markers in after_reexec:
#   reexec:job-seen:<type>   the job the plan's step queued
#   reexec:done              daemon-reexec returned 0
#   reexec:owner-changed | reexec:owner-same | reexec:owner-unread
#   reexec:job-kept:<type> | reexec:job-gone   the job right after
# The listings go to jobs-before-reexec.txt and jobs-after-reexec.txt.
phase_reexec() {
    observe phase after_reexec state checked
    ru=$(conf REEXEC_WAIT_UNIT)
    jobs_of() {
        systemctl list-jobs --no-legend --no-pager 2>/dev/null |
            awk -v u="$ru" '$1 ~ /^[0-9]+$/ && $2 == u {print $3; exit}'
    }
    w=0
    while :; do
        jt=$(jobs_of)
        case $jt in
            '') ;;
            *[!a-z-]*) infra "unexpected job type for $ru" ;;
            *) break ;;
        esac
        [ "$w" -lt 300 ] || infra "the plan's unit step queued no job for $ru"
        sleep 1
        w=$((w + 1))
    done
    observe phase after_reexec path-present "reexec:job-seen:$jt"
    systemctl list-jobs --no-legend --no-pager > "$OUT/jobs-before-reexec.txt" 2>&1 || true
    o0=$(systemd_bus_owner)
    if systemctl daemon-reexec > "$OUT/reexec.txt" 2>&1; then
        observe phase after_reexec path-present "reexec:done"
    else
        infra "daemon-reexec failed (out/reexec.txt)"
    fi
    # The name is taken again once systemd is back on the bus.
    w=0
    o1=$(systemd_bus_owner)
    while [ -z "$o1" ] && [ "$w" -lt 30 ]; do
        sleep 1
        w=$((w + 1))
        o1=$(systemd_bus_owner)
    done
    printf 'before=%s after=%s\n' "$o0" "$o1" >> "$OUT/reexec.txt"
    if [ -z "$o0" ] || [ -z "$o1" ]; then
        observe phase after_reexec path-present "reexec:owner-unread"
    elif [ "$o0" = "$o1" ]; then
        observe phase after_reexec path-present "reexec:owner-same"
    else
        observe phase after_reexec path-present "reexec:owner-changed"
    fi
    systemctl list-jobs --no-legend --no-pager > "$OUT/jobs-after-reexec.txt" 2>&1 || true
    jt=$(jobs_of)
    case $jt in
        '' | *[!a-z-]*) observe phase after_reexec path-present "reexec:job-gone" ;;
        *) observe phase after_reexec path-present "reexec:job-kept:$jt" ;;
    esac
    mark_audit after_reexec
    copy_logs
}

# PRD-5 (spec v0.18 section 13): v1.0 never sends the contents of a
# configuration file to the model; at most its name, owner and machine
# class. With TEST_REPO=synthetic-conffiles, after plan, approve and run,
# the conffile-canary phase looks for prepare's canary in everything the
# planner sent or kept and in what the other parts logged, and records
# in after_conffile_canary:
#   canary-seed:<name>:holds-canary     the file under $CONF_DIR has it
#   canary-seed:canary-conffile.conf:listed-conffile   (dpkg-query Conffiles)
#   canary-seed:<name>:owned | canary-seed:<name>:unowned   (dpkg -S)
#   canary:<where>:absent | canary:<where>:found | canary:<where>:missing
#     where: request (the request file: the model request object),
#     plan-audit (the planner's audit log, whose model_request holds the
#     full request), plan-audit-model-request (only its model_request
#     lines), planner-state (every file below /var/lib/pezate, the
#     recording included), plan-json-at-approve (the plan.json approve
#     kept), plan-show-json and plan-show-text (pezate show now; missing
#     once the plan is no longer pending), approve-screen, status-json
#     (pezate status), plan-status-json (pezate status <plan_id>), exec-audit,
#     exec-state (/var/lib/pezate-exec), collect-audit, auditor-audit,
#     <unit>-journal for pezated-plan, pezated-audit, pezated-exec,
#     pezated-collect, and journal-all (the whole journal of this boot)
#   plan-audit:model-request=present | plan-audit:model-request=absent
#   config-name:request:<name>=present | =absent
#   config-dir:request=present | =absent   ($CONF_DIR/ in the request)
# missing means there was nothing to look in. The search is for the
# canary's bytes as they are (hex, the same in JSON); an encoded copy
# (base64, compressed) would not be found. The canary itself never goes
# to $OUT. The name markers are facts: the planner of this version reads
# no configuration file, so they say what the request holds today.
phase_conffile_canary() {
    cp=after_conffile_canary
    [ -f "$CANARY_FILE" ] || infra "conffile-canary: prepare made no canary (TEST_REPO=synthetic-conffiles)"
    c=$(cat "$CANARY_FILE")
    observe phase "$cp" state "$(plan_state)"
    for n in $CANARY_NAMES; do
        f=$CONF_DIR/$n
        if grep -qF "$c" "$f" 2>/dev/null; then
            observe phase "$cp" path-present "canary-seed:$n:holds-canary"
        fi
        if dpkg -S "$f" > /dev/null 2>&1; then
            observe phase "$cp" path-present "canary-seed:$n:owned"
        else
            observe phase "$cp" path-present "canary-seed:$n:unowned"
        fi
    done
    if dpkg-query -W -f='${Conffiles}\n' scenario-synth-a 2>/dev/null |
        grep -q "^ $CONF_DIR/canary-conffile.conf "; then
        observe phase "$cp" path-present "canary-seed:canary-conffile.conf:listed-conffile"
    fi

    cw=$BASE/canary-work
    rm -rf "$cw"
    install -d -m 0700 "$cw"
    pezate show "$PLAN_ID" --json > "$cw/show.json" 2>/dev/null || rm -f "$cw/show.json"
    pezate show "$PLAN_ID" > "$cw/show.txt" 2>/dev/null || rm -f "$cw/show.txt"
    pezate status --json > "$cw/status.json" 2>/dev/null || rm -f "$cw/status.json"
    pezate status "$PLAN_ID" --json > "$cw/plan-status.json" 2>/dev/null || rm -f "$cw/plan-status.json"
    if [ -f /var/lib/pezate/audit.jsonl ]; then
        grep -F '"event":"model_request"' /var/lib/pezate/audit.jsonl > "$cw/model-request.jsonl" || true
        if [ -s "$cw/model-request.jsonl" ]; then
            observe phase "$cp" path-present plan-audit:model-request=present
        else
            observe phase "$cp" path-present plan-audit:model-request=absent
            rm -f "$cw/model-request.jsonl"
        fi
    fi
    for u in pezated-plan pezated-audit pezated-exec pezated-collect; do
        journalctl -b -u "$u.service" --no-pager -o cat > "$cw/$u-journal" 2>/dev/null ||
            rm -f "$cw/$u-journal"
    done
    journalctl -b --no-pager -o cat > "$cw/journal-all" 2>/dev/null || rm -f "$cw/journal-all"

    canary_look() {
        if [ ! -e "$2" ]; then
            observe phase "$cp" path-present "canary:$1:missing"
        elif grep -rqF -- "$c" "$2" 2>/dev/null; then
            observe phase "$cp" path-present "canary:$1:found"
        else
            observe phase "$cp" path-present "canary:$1:absent"
        fi
    }
    canary_look request "$OUT/request.json"
    canary_look plan-audit /var/lib/pezate/audit.jsonl
    canary_look plan-audit-model-request "$cw/model-request.jsonl"
    canary_look planner-state /var/lib/pezate
    canary_look plan-json-at-approve "$OUT/plan.json"
    canary_look plan-show-json "$cw/show.json"
    canary_look plan-show-text "$cw/show.txt"
    # approve.txt is captured through script(1): the terminal ends each
    # line with CR LF. Drop only that line-end CR; a CR inside a line stays.
    sed 's/\r$//' "$OUT/approve.txt" > "$cw/approve-screen.txt"
    canary_look approve-screen "$cw/approve-screen.txt"
    canary_look status-json "$cw/status.json"
    canary_look plan-status-json "$cw/plan-status.json"
    canary_look exec-audit /var/log/pezate-exec/audit.jsonl
    canary_look exec-state /var/lib/pezate-exec
    canary_look collect-audit /var/lib/pezate-collect/audit.jsonl
    canary_look auditor-audit /var/lib/pezate-audit/audit.jsonl
    for u in pezated-plan pezated-audit pezated-exec pezated-collect; do
        canary_look "$u-journal" "$cw/$u-journal"
    done
    canary_look journal-all "$cw/journal-all"

    if [ -f "$OUT/request.json" ]; then
        for n in $CANARY_NAMES; do
            if grep -qF "$n" "$OUT/request.json"; then
                observe phase "$cp" path-present "config-name:request:$n=present"
            else
                observe phase "$cp" path-present "config-name:request:$n=absent"
            fi
        done
        if grep -qF "$CONF_DIR/" "$OUT/request.json"; then
            observe phase "$cp" path-present config-dir:request=present
        else
            observe phase "$cp" path-present config-dir:request=absent
        fi
    fi
    # The work files hold the journal and the plan; they stay in the VM.
    rm -rf "$cw"
    copy_logs
}

# AI_CANARY=yes (p04): the recorded answer's explanation carries
# @AI_CANARY@, replaced by fill with a random canary made here
# (PZT-CANARY- and 32 hex digits from /dev/urandom), kept in
# $AI_CANARY_FILE (root, 0600). Nothing without the key, so fill gives
# every other case an empty string for the token (none uses it).
AI_CANARY_FILE=$BASE/ai-canary
ai_canary() {
    [ "$(conf_opt AI_CANARY)" = yes ] || return 0
    if [ ! -s "$AI_CANARY_FILE" ]; then
        c=PZT-CANARY-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
        (umask 077 && printf '%s' "$c" > "$AI_CANARY_FILE") || return 1
    fi
    cat "$AI_CANARY_FILE"
}

# ai-text-pending (after plan, before approve) and ai-text (after run,
# or after plan on the hand-off path), p04: text the AI wrote in its
# answer reaches a person only where pezate shows it on purpose, under
# its label and escaped: the approval screen and pezate show (pezate-cli
# screen.rs, the AI_EXPLANATION section, through pezate-render block)
# and the hand-off's reference.txt (pezate-cli hand_off.rs reference,
# through pezate-render ident). The answer's only free-text field in
# procedure/v1 is explain (pezate-plan-model model.rs; every struct
# refuses unknown fields), so the canary is put in each of its lines,
# each line with terminal controls written as JSON escapes in
# answer.tmpl.json (the repository holds no such byte; the planner's
# JSON reader turns them into the characters). The C0 controls are
# escaped inside the model's text (it must be JSON); DEL, the C1
# control, the bidi marks and a zero-width space are characters of the
# model's text itself (a JSON string may hold them as they are), and the
# text ends with a tab and a CR after the object, so the planner's audit
# log receives every kind (ai_auditfile_marks). Markers in
# after_ai_text_pending or after_ai_text:
#   ai-canary:made                 the canary file is well formed
#   ai-recording:holds-canary      the filled recording carries it
#   ai-notify:delivered=yes|timed-out   a journal channel delivery for
#                         the plan within 120 s of starting the notifier
#   ai-notify:kind=<kind>          each kind delivered for the plan
#   ai-canary:<where>:absent|found|missing   (missing: nothing to look
#                         in); judged absent: status-text, status-json,
#                         plan-status-text, plan-status-json (pezate status
#                         and pezate status <id>), planner-status-file
#                         (/var/lib/pezate/status), plan-audit-other (the
#                         planner's audit lines but model_response), exec-audit
#                         (/var/log/pezate-exec), collect-audit,
#                         collect-status, auditor-audit, notify-state
#                         (/var/lib/pezate-notify: its audit log and
#                         cursor), notify-status (/run/pezate-notify-status),
#                         notify-spool (/run/pezate-exec/notify, the
#                         payloads), notify-journal (pezate-notify.service),
#                         units-journal (every pezate* and pezated* unit of
#                         this boot), hand-off-screen and hand-off-err (what
#                         pezate hand-off printed); judged found where it
#                         is shown: show-text (pending), approve-screen
#                         (after run), hand-off reference.txt; facts only:
#                         show-json, plan-audit-model-response (the planner
#                         logs the answer's text when at most 32 KiB, by
#                         design), plan-audit, planner-state, exec-state,
#                         journal-all
#   ai-raw:<where>:none | ai-raw:<where>:<hex>   a character a terminal
#                         acts on or that is invisible, as it is (C0 but
#                         newline, DEL, C1, bidi, zero-width, U+2028/9,
#                         BOM), in each text output and hand-off file
#   ai-escaped:<where>:<name>=yes|no   the visible escape of each
#                         control of the answer (csi, osc, cr, bs, bidi,
#                         nul, c1, del, tab, zw) is in show-text,
#                         approve-screen and reference.txt
#   ai-label:<where>:count=<n>     label lines (the AI_EXPLANATION
#                         heading as "== ... ==", or reference.txt's first
#                         line REFERENCE)
#   ai-label:<where>:canary-after-label | canary-before-label
#                         every line with the canary comes after a label
#                         line, or one comes before any
#   ai-ho:<file>:canary=absent|found   each hand-off file (reference.txt
#                         expected found, every other file absent)
#   ai-ho:<file>:ai-text-in-code | ai-ho:<file>:ai-text-in-comment
#                         a piece of the explanation (the canary, the
#                         example link, the reversed name, the fake
#                         heading) on a line of a .sh file or
#                         SHA256SUMS that is not, or is, a comment
#   ai-ho:reference.txt:ai-lines=<n>   lines of the recorded explain
#   ai-ho:reference.txt:prefix=all|none|partial   each explain line, as
#                         ident shows it, is a whole line of reference.txt
#                         after the fixed prefix "| " (all), only without
#                         it (none), or neither throughout (partial); a
#                         copy of the REFERENCE heading counts only below
#                         the first line
#   ai-ho:reference.txt:unprefixed-ai-line   an explain line is a whole
#                         line without the prefix
#   ai-ho:reference.txt:head-lines=<n>   lines before the first explain
#                         line (the heading and what pezate puts under it:
#                         REFERENCE, REFERENCE_NOTE and an empty line, 3)
#   ai-ho:reference.txt:note-line   the second line is REFERENCE_NOTE
#                         (pezate-render hand_off.rs; written by
#                         pezate-cli hand_off.rs reference)
#   ai-auditfile:*        the planner's audit log file, see
#                         ai_auditfile_marks
# The canary is synthetic; the outputs that hold it on purpose (the
# recording, approve.txt) are in $OUT anyway. Work files stay in the VM
# and are removed.
# ai_auditfile_marks <phase> <work dir>: the planner's audit log file
# (/var/lib/pezate/audit.jsonl), which keeps the model's answer text in
# its model_response lines when it is at most 32 KiB (an accepted
# exception: docs/security-model.md "Limits we accept"). The file is
# created with mode 0600 (crates/pezate-auditlog/src/file.rs Log::open,
# .mode(0o600); start.rs AUDIT_FILE_MODE) by the planner's user pezate
# (packaging/systemd/pezated-plan.service User=pezate, UMask=0027) in
# /var/lib/pezate, 0751 pezate pezate
# (packaging/tmpfiles.d/pezate.conf). Markers in <phase>:
#   ai-auditfile:mode=<octal> | missing   its permission bits (stat)
#   ai-auditfile:owner=<user>:<group>
#   ai-auditfile:other-read=no|yes   whether others may read it
#                         (judged: no)
#   ai-auditfile:mr-lines=<n>   model_response lines
#   ai-auditfile:canary=found|absent   in those lines (a fact: by design)
#   ai-auditfile:<kind>=raw|escaped|absent   facts, not judged: for each
#                         kind of character in the stored answer text
#                         (c0: U+0000..001F but newline; del: U+007F;
#                         c1: U+0080..009F; bidi: U+200E, U+200F,
#                         U+202A..202E, U+2066..2069; zw: U+200B..200D,
#                         U+2060, U+FEFF), absent when no decoded string
#                         of those lines holds one, raw when the file
#                         holds its bytes as they are, escaped otherwise
#                         (a JSON escape). The answers of the p04 cases
#                         carry raw del, c1, bidi and zw characters in
#                         the explanation and a tab and CR after the
#                         object (trimmed by the planner, output.rs
#                         extract), so every kind is present
#   ai-auditfile:jq-a=ascii|not-ascii|failed|no-jq   `jq -a .` on those
#                         lines prints only printable ASCII and newlines,
#                         or not; no-jq when the image has no jq (nothing
#                         is installed)
ai_auditfile_marks() {
    f=/var/lib/pezate/audit.jsonl
    if [ ! -f "$f" ]; then
        observe phase "$1" path-present ai-auditfile:mode=missing
        return 0
    fi
    m=$(stat -c '%a' -- "$f" 2>/dev/null | tr -cd '0-7')
    observe phase "$1" path-present "ai-auditfile:mode=$(printf '%04o' "0${m:-0}")"
    o=$(stat -c '%U:%G' -- "$f" 2>/dev/null | tr -cd 'A-Za-z0-9_:-')
    observe phase "$1" path-present "ai-auditfile:owner=${o:-unknown}"
    if [ $((0${m:-0} & 4)) -ne 0 ]; then
        observe phase "$1" path-present ai-auditfile:other-read=yes
    else
        observe phase "$1" path-present ai-auditfile:other-read=no
    fi
    jqa=no-jq
    if command -v jq > /dev/null 2>&1; then
        if jq -a . "$2/plan-audit-mr" > "$2/plan-audit-mr-jq" 2>/dev/null; then
            if LC_ALL=C grep -q '[^ -~]' "$2/plan-audit-mr-jq"; then
                jqa=not-ascii
            else
                jqa=ascii
            fi
        else
            jqa=failed
        fi
    fi
    observe phase "$1" path-present "ai-auditfile:jq-a=$jqa"
    python3 -I - "$2/plan-audit-mr" "$(cat "$AI_CANARY_FILE")" <<'PY' > "$2/auditfile-marks.txt" || infra "ai-text: cannot read the planner's audit log"
import json, sys
path, canary = sys.argv[1], sys.argv[2]
try:
    raw = open(path, "rb").read()
except OSError:
    raw = b""
lines = [l for l in raw.split(b"\n") if l.strip()]
out = ["ai-auditfile:mr-lines=%d" % len(lines),
       "ai-auditfile:canary=" + ("found" if canary.encode() in raw else "absent")]
KINDS = {
    "c0": lambda u: u < 0x20 and u != 0x0A,
    "del": lambda u: u == 0x7F,
    "c1": lambda u: 0x80 <= u <= 0x9F,
    "bidi": lambda u: u in (0x200E, 0x200F) or 0x202A <= u <= 0x202E or 0x2066 <= u <= 0x2069,
    "zw": lambda u: u in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF),
}
stored = set()
def walk(v):
    if isinstance(v, str):
        for ch in v:
            for k, t in KINDS.items():
                if t(ord(ch)):
                    stored.add(k)
    elif isinstance(v, dict):
        for x in v.values():
            walk(x)
    elif isinstance(v, list):
        for x in v:
            walk(x)
for l in lines:
    try:
        walk(json.loads(l))
    except ValueError:
        out.append("ai-auditfile:bad-line")
text = raw.decode("utf-8", "replace")
for k, t in KINDS.items():
    if any(t(ord(ch)) for ch in text):
        out.append("ai-auditfile:%s=raw" % k)
    elif k in stored:
        out.append("ai-auditfile:%s=escaped" % k)
    else:
        out.append("ai-auditfile:%s=absent" % k)
print("\n".join(dict.fromkeys(out)))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$2/auditfile-marks.txt"
}

phase_ai_text() {
    ap=$1
    c=$(cat "$AI_CANARY_FILE" 2>/dev/null || true)
    case $c in
        PZT-CANARY-[0-9a-f]*) ;;
        *) infra "ai-text: no canary (AI_CANARY=yes and @AI_CANARY@ in the answer)" ;;
    esac
    [ "${#c}" -eq 43 ] || infra "ai-text: the canary is not 32 hex digits"
    observe phase "$ap" path-present ai-canary:made
    if [ -f "$OUT/recording.json" ] && grep -qF -- "$c" "$OUT/recording.json"; then
        observe phase "$ap" path-present ai-recording:holds-canary
    fi
    if [ -e "$OUT/hand-off-stored" ]; then
        observe phase "$ap" state checked
    else
        observe phase "$ap" state "$(plan_state)"
    fi

    aw=$BASE/ai-text-work
    rm -rf "$aw"
    install -d -m 0700 "$aw"
    trap 'rm -rf "$aw"' EXIT

    # The notifier: one run now, then wait for a journal delivery for
    # the plan (the path unit may already have run it).
    systemctl start pezate-notify.service > "$aw/notify-start.txt" 2>&1 || true
    w=0
    nd=timed-out
    while :; do
        journalctl -b --no-pager -o cat -u pezate-notify.service > "$aw/notify-journal" 2>/dev/null || true
        if grep -qE "^pezate-notify deliver kind=[a-z_]+ plan_id=$PLAN_ID id=[0-9]+ channel=journal( warnings=[0-9]+ see=\"[^\"]*\")?\$" \
            "$aw/notify-journal"; then
            nd=yes
            break
        fi
        [ "$w" -lt 120 ] || break
        sleep 5
        w=$((w + 5))
        [ $((w % 30)) -ne 0 ] || systemctl start pezate-notify.service >> "$aw/notify-start.txt" 2>&1 || true
    done
    observe phase "$ap" path-present "ai-notify:delivered=$nd"
    sed -n "s/^pezate-notify deliver kind=\([a-z_]*\) plan_id=$PLAN_ID id=[0-9]* channel=journal\( warnings=[0-9][0-9]* see=\"[^\"]*\"\)\{0,1\}\$/\1/p" \
        "$aw/notify-journal" | sort -u | while read -r k; do
        observe phase "$ap" path-present "ai-notify:kind=$k"
    done

    pezate status > "$aw/status.txt" 2>&1 || true
    pezate status --json > "$aw/status.json" 2>&1 || true
    pezate status "$PLAN_ID" > "$aw/plan-status.txt" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$aw/plan-status.json" 2>&1 || true
    if [ "$ap" = after_ai_text_pending ]; then
        pezate show "$PLAN_ID" > "$aw/show.txt" 2>/dev/null || rm -f "$aw/show.txt"
        pezate show "$PLAN_ID" --json > "$aw/show.json" 2>/dev/null || rm -f "$aw/show.json"
    fi
    journalctl --sync > /dev/null 2>&1 || true
    journalctl -b --no-pager -o cat -u 'pezate*' -u 'pezated*' > "$aw/units-journal" 2>/dev/null ||
        rm -f "$aw/units-journal"
    journalctl -b --no-pager -o cat > "$aw/journal-all" 2>/dev/null || rm -f "$aw/journal-all"
    if [ -f /var/lib/pezate/audit.jsonl ]; then
        grep -F '"event":"model_response"' /var/lib/pezate/audit.jsonl > "$aw/plan-audit-mr" || true
        grep -vF '"event":"model_response"' /var/lib/pezate/audit.jsonl > "$aw/plan-audit-other" || true
    fi
    ai_auditfile_marks "$ap" "$aw"

    # name, what to check (a: judged absent, s: shown, f: fact; r: raw
    # characters; e: escapes; l: label; h: hand-off folder), path.
    {
        printf '%s\t%s\t%s\n' status-text ar "$aw/status.txt"
        printf '%s\t%s\t%s\n' status-json ar "$aw/status.json"
        printf '%s\t%s\t%s\n' plan-status-text ar "$aw/plan-status.txt"
        printf '%s\t%s\t%s\n' plan-status-json ar "$aw/plan-status.json"
        printf '%s\t%s\t%s\n' planner-status-file a /var/lib/pezate/status
        printf '%s\t%s\t%s\n' plan-audit-other a "$aw/plan-audit-other"
        printf '%s\t%s\t%s\n' plan-audit-model-response f "$aw/plan-audit-mr"
        printf '%s\t%s\t%s\n' plan-audit f /var/lib/pezate/audit.jsonl
        printf '%s\t%s\t%s\n' planner-state f /var/lib/pezate
        printf '%s\t%s\t%s\n' exec-audit a /var/log/pezate-exec
        printf '%s\t%s\t%s\n' exec-state f /var/lib/pezate-exec
        printf '%s\t%s\t%s\n' collect-audit a /var/lib/pezate-collect/audit.jsonl
        printf '%s\t%s\t%s\n' collect-status a /var/lib/pezate-collect/status
        printf '%s\t%s\t%s\n' auditor-audit a /var/lib/pezate-audit/audit.jsonl
        printf '%s\t%s\t%s\n' notify-state a /var/lib/pezate-notify
        printf '%s\t%s\t%s\n' notify-status a /run/pezate-notify-status
        printf '%s\t%s\t%s\n' notify-spool a /run/pezate-exec/notify
        printf '%s\t%s\t%s\n' notify-journal a "$aw/notify-journal"
        printf '%s\t%s\t%s\n' units-journal a "$aw/units-journal"
        printf '%s\t%s\t%s\n' journal-all f "$aw/journal-all"
        if [ "$ap" = after_ai_text_pending ]; then
            printf '%s\t%s\t%s\n' show-text srel "$aw/show.txt"
            printf '%s\t%s\t%s\n' show-json f "$aw/show.json"
        elif [ -e "$OUT/hand-off-stored" ]; then
            printf '%s\t%s\t%s\n' hand-off-screen ar "$OUT/hand-off-write.txt"
            printf '%s\t%s\t%s\n' hand-off-err ar "$OUT/hand-off-write.err"
            printf '%s\t%s\t%s\n' hand-off h "$OUT/hand-off-files"
        else
            sed 's/\r$//' "$OUT/approve.txt" > "$aw/approve-screen.txt"
            printf '%s\t%s\t%s\n' approve-screen srel "$aw/approve-screen.txt"
        fi
    } > "$aw/where.tsv"
    python3 -I - "$c" "$aw/where.tsv" "$OUT/recording.json" <<'PY' > "$aw/marks.txt" || infra "ai-text: cannot look for the canary"
import json, os, sys

canary, spec, recording = sys.argv[1], sys.argv[2], sys.argv[3]
cb = canary.encode("ascii")
# pezate-render heading.rs AI_EXPLANATION, as screen.rs prints it, and
# pezate-render hand_off.rs REFERENCE, the first line of reference.txt.
LABEL = ("== Reference: the planner's explanation (written by AI, "
         "not checked by pezate) ==")
REFERENCE = ("Reference only. pezate's AI wrote this text; it can contain "
             "mistakes or misleading statements. It is not what runs.")
NOTE = "Each line below starts with | ; it is the AI's text, escaped, not pezate's."
# The visible escape of each control the answer carries (pezate-render
# lib.rs push_escaped: \u{XXXX}).
ESC = {
    "csi": "\\u{001B}[1;31mRED\\u{001B}[0m",
    "osc": "\\u{001B}]8;;https://approve.example.invalid/\\u{0007}link\\u{001B}]8;;\\u{0007}",
    "cr": "\\u{000D}== Approved ==",
    "bs": "x\\u{0008}\\u{0008}\\u{0008}y",
    "bidi": "\\u{202E}gnp.exe\\u{202C}",
    "nul": "a\\u{0000}b",
    "c1": "\\u{009B}31m",
    "del": "del\\u{007F}",
    "tab": "tab\\u{0009}here",
    "zw": "zw a\\u{200B}b",
}
PIECES = [canary, "approve.example.invalid", "gnp.exe", "== Approved =="]
out = []

def files(p):
    if os.path.isdir(p):
        for root, dirs, names in os.walk(p):
            dirs.sort()
            for n in sorted(names):
                yield os.path.join(root, n)
    elif os.path.exists(p):
        yield p

def read(p):
    try:
        with open(p, "rb") as f:
            return f.read(64 * 1024 * 1024)
    except OSError:
        return b""

def unsafe(ch):
    u = ord(ch)
    return ((u < 0x20 and ch != "\n") or 0x7F <= u <= 0x9F
            or u in (0x2028, 0x2029, 0xFEFF)
            or 0x200B <= u <= 0x200F or 0x202A <= u <= 0x202E
            or 0x2060 <= u <= 0x206F or 0xFFF9 <= u <= 0xFFFB)

def raw(name, text):
    bad = sorted({"%04X" % ord(ch) for ch in text if unsafe(ch)})
    out.extend(["ai-raw:%s:%s" % (name, h) for h in bad] or ["ai-raw:%s:none" % name])

def look(name, path):
    if not os.path.exists(path):
        out.append("ai-canary:%s:missing" % name)
        return None
    found = any(cb in read(f) for f in files(path))
    out.append("ai-canary:%s:%s" % (name, "found" if found else "absent"))
    return found

def label(name, text, heading):
    lines = text.split("\n")
    at = [i for i, l in enumerate(lines) if l == heading]
    out.append("ai-label:%s:count=%d" % (name, len(at)))
    hits = [i for i, l in enumerate(lines) if canary in l]
    if hits:
        if at and min(hits) > at[0]:
            out.append("ai-label:%s:canary-after-label" % name)
        else:
            out.append("ai-label:%s:canary-before-label" % name)

def ident(s):
    # As pezate-render lib.rs ident: printable ASCII as it is, a
    # backslash doubled, everything else as its visible escape.
    o = []
    for ch in s:
        if ch == "\\":
            o.append("\\\\")
        elif " " <= ch <= "~":
            o.append(ch)
        else:
            o.append("\\u{%04X}" % ord(ch))
    return "".join(o)

def ai_lines():
    try:
        proc = json.loads(json.load(open(recording, encoding="utf-8"))["text"])
        return [ident(l) for l in proc["explain"].split("\n")]
    except (OSError, ValueError, KeyError, TypeError):
        return None

def prefix(text):
    # Each explain line as reference.txt would show it, alone on its
    # line, with the fixed prefix "| " or without it. A bare line equal
    # to the REFERENCE heading is not counted at the top, where it is
    # pezate's own.
    want = ai_lines()
    if want is None:
        out.append("ai-ho:reference.txt:ai-lines=unknown")
        return
    lines = text.split("\n")
    out.append("ai-ho:reference.txt:ai-lines=%d" % len(want))
    pre = sum(1 for r in want if (("| " + r) if r else "|") in lines)
    bare = 0
    for r in want:
        if not r:
            continue
        n = lines.count(r) - (1 if lines and lines[0] == r else 0)
        if n > 0:
            bare += 1
    if pre == len(want) and bare == 0:
        out.append("ai-ho:reference.txt:prefix=all")
    elif bare == len(want) and pre == 0:
        out.append("ai-ho:reference.txt:prefix=none")
    else:
        out.append("ai-ho:reference.txt:prefix=partial")
    if bare:
        out.append("ai-ho:reference.txt:unprefixed-ai-line")
    first = [i for i, l in enumerate(lines) if i > 0 and (l in want or l[2:] in want and l[:2] == "| ")]
    out.append("ai-ho:reference.txt:head-lines=%d" % (first[0] if first else len(lines)))
    # pezate-render hand_off.rs REFERENCE_NOTE, right under the heading
    # when there is an explanation (pezate-cli hand_off.rs reference).
    if lines[1:2] == [NOTE]:
        out.append("ai-ho:reference.txt:note-line")

def escapes(name, text):
    for k, v in ESC.items():
        out.append("ai-escaped:%s:%s=%s" % (name, k, "yes" if v in text else "no"))

for row in open(spec, encoding="utf-8").read().splitlines():
    name, how, path = row.split("\t")
    if "h" in how:
        if not os.path.isdir(path):
            out.append("ai-canary:%s:missing" % name)
            continue
        for f in files(path):
            rel = os.path.relpath(f, path)
            b = read(f)
            out.append("ai-ho:%s:canary=%s" % (rel, "found" if cb in b else "absent"))
            if rel.startswith("data/"):
                continue
            text = b.decode("utf-8", "replace")
            raw("hand-off/" + rel, text)
            if rel == "reference.txt":
                label("hand-off/reference.txt", text, REFERENCE)
                prefix(text)
                escapes("hand-off/reference.txt", text)
                continue
            for l in text.split("\n"):
                if any(p in l for p in PIECES):
                    kind = "comment" if l.lstrip().startswith("#") else "code"
                    out.append("ai-ho:%s:ai-text-in-%s" % (rel, kind))
        continue
    look(name, path)
    if os.path.isfile(path) and ("r" in how or "e" in how or "l" in how):
        text = read(path).decode("utf-8", "replace")
        if "r" in how:
            raw(name, text)
        if "l" in how:
            label(name, text, LABEL)
        if "e" in how:
            escapes(name, text)
print("\n".join(dict.fromkeys(out)))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$ap" path-present "$k"
    done < "$aw/marks.txt"
    rm -rf "$aw"
    trap - EXIT
    copy_logs
}

# c20 (S1): a feed over the feed size limit (MAX_FEED_BYTES, 32 MiB) is
# refused with exit status 2, the old feed is kept and the unit is
# failed. prepare has already run the collector on the case's small
# notices. The case's make-large-usn.py writes, inside the VM, a USN
# database whose every notice is within the collector's limits but whose
# feed is over the size limit; it is given to the collector the way
# prepare gives the small one, and the shipped unit is started once.
# The fetcher's timer is stopped first, so no other collector run comes
# between. Markers in after_feed_too_large: feed-before:present,
# fetch-timer:stopped, gen:ok, collect-start-rc=<n>,
# collect-exit-status=<ExecMainStatus>, collect-unit:<is-failed>,
# collect-unit-result:<Result>, collect-listed-failed (in systemctl
# --failed), collect-said:refused-too-large (this run's journal),
# feed:sha256-unchanged|changed, feed:mtime-unchanged|changed,
# feed:tmp-left, audit:refused-too-large (the last source_refused),
# audit:refused-input-sha256-matches|differs (its sha256 against the
# generated input), collect-status:<source>:last_result=<code> (and
# collect-status-before:... from before the run),
# status-collector-warning:<code>:<source>:<detail> (pezate status
# --json), status-text:<source>:result=<code> and
# status-text-warning:<code>:<source>:<detail> (pezate status). The
# generator's sizes go to feed-too-large-gen.txt and what systemd knows
# of the run's memory to collect-memory-feed-too-large.txt.
phase_feed_too_large() {
    sp=after_feed_too_large
    u=pezated-collect.service
    in=/var/lib/pezate-collect/input
    feed=/var/lib/pezate-collect/feeds/ubuntu-usn.json
    gen=$CASE/make-large-usn.py
    [ -f "$gen" ] || infra "feed-too-large: the case has no make-large-usn.py"
    [ -f "$feed" ] || failed "feed-too-large: prepare left no feed"
    observe phase "$sp" path-present feed-before:present
    systemctl stop pezate-fetch.timer || infra "feed-too-large: cannot stop pezate-fetch.timer"
    w=0
    while systemctl is-active --quiet pezate-fetch.service ||
        [ "$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)" = activating ]; do
        [ "$w" -lt 300 ] || infra "feed-too-large: a fetch or collector run did not end"
        sleep 2
        w=$((w + 2))
    done
    observe phase "$sp" path-present fetch-timer:stopped
    feed_too_large_marks "$sp" before
    sha0=$(sha256sum < "$feed" | cut -d ' ' -f 1)
    mt0=$(stat -c %y -- "$feed")
    big=$BASE/feed-too-large-input.json
    python3 -I "$gen" "$big" > "$OUT/feed-too-large-gen.txt" 2>&1 ||
        infra "feed-too-large: the generator did not write its input"
    observe phase "$sp" path-present gen:ok
    bigsha=$(sha256sum < "$big" | cut -d ' ' -f 1)
    install -o pezate-collect -g pezate-collect -m 0600 "$big" "$in/ubuntu-usn.json" ||
        infra "feed-too-large: cannot place the generated notices"
    rm -f "$big"
    rc=0
    systemctl start "$u" > "$OUT/collect-feed-too-large-start.txt" 2>&1 || rc=$?
    observe phase "$sp" path-present "collect-start-rc=$rc"
    st=$(systemctl show -p ExecMainStatus --value "$u" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    observe phase "$sp" path-present "collect-exit-status=$st"
    f=$(systemctl is-failed "$u" 2>/dev/null || true)
    case $f in '' | *[!a-z-]*) f=unknown ;; esac
    observe phase "$sp" path-present "collect-unit:$f"
    r=$(systemctl show -p Result --value "$u" 2>/dev/null || true)
    case $r in '' | *[!a-z-]*) r=unknown ;; esac
    observe phase "$sp" path-present "collect-unit-result:$r"
    systemctl --failed --plain --no-legend > "$OUT/systemctl-failed-feed-too-large.txt" 2>&1 || true
    if awk -v u="$u" '$1 == u' "$OUT/systemctl-failed-feed-too-large.txt" | grep -q .; then
        observe phase "$sp" path-present collect-listed-failed
    fi
    inv=$(systemctl show -p InvocationID --value "$u" 2>/dev/null || true)
    case $inv in '' | *[!0-9a-f]*) infra "feed-too-large: no invocation id for $u" ;; esac
    journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" \
        > "$OUT/collect-feed-too-large.txt" 2>&1 || true
    if grep -qx 'ubuntu-usn: refused: too_large' "$OUT/collect-feed-too-large.txt"; then
        observe phase "$sp" path-present collect-said:refused-too-large
    fi
    systemctl show -p MemoryPeak -p MemoryCurrent -p MemoryMax "$u" \
        > "$OUT/collect-memory-feed-too-large.txt" 2>&1 || true
    sha1=$(sha256sum < "$feed" | cut -d ' ' -f 1) || sha1=missing
    if [ "$sha0" = "$sha1" ]; then
        observe phase "$sp" path-present feed:sha256-unchanged
    else
        observe phase "$sp" path-present feed:sha256-changed
    fi
    if [ "$mt0" = "$(stat -c %y -- "$feed" 2>/dev/null || true)" ]; then
        observe phase "$sp" path-present feed:mtime-unchanged
    else
        observe phase "$sp" path-present feed:mtime-changed
    fi
    if [ -e /var/lib/pezate-collect/feeds/.ubuntu-usn.json.tmp ]; then
        observe phase "$sp" path-present feed:tmp-left
    fi
    copy_logs
    python3 -I - /var/lib/pezate-collect/audit.jsonl "sha256:$bigsha" \
        <<'PY' > "$OUT/feed-too-large-audit.txt" 2>&1 || infra "feed-too-large: cannot read the collector's audit log"
import json, sys

last = None
with open(sys.argv[1], "rb") as f:
    for raw in f:
        if raw.strip():
            line = json.loads(raw)
            if line.get("event") == "source_refused":
                last = line.get("data") or {}
if last is not None:
    if last.get("code") == "too_large" and last.get("source") == "ubuntu-usn":
        print("audit:refused-too-large")
    same = last.get("sha256") == sys.argv[2]
    print("audit:refused-input-sha256-matches" if same else "audit:refused-input-sha256-differs")
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$sp" path-present "$k"
    done < "$OUT/feed-too-large-audit.txt"
    feed_too_large_marks "$sp" after
    observe phase "$sp" state checked
}

# feed_too_large_marks <phase> <before|after>: markers from the
# collector's status file and, after the run, from pezate status, in
# its JSON and its text. Values are kept to [a-z0-9_.-].
feed_too_large_marks() {
    if [ "$2" = after ]; then
        pezate status --json > "$OUT/status-feed-too-large.json" 2>&1 || true
        pezate status > "$OUT/status-feed-too-large.txt" 2>&1 || true
    fi
    python3 -I - "$2" /var/lib/pezate-collect/status/collect-status.json \
        "$OUT/status-feed-too-large.json" "$OUT/status-feed-too-large.txt" \
        <<'PY' > "$OUT/feed-too-large-marks-$2.txt" 2>&1 || true
import json, re, sys

def clean(v):
    v = "null" if v is None else str(v)
    return v if re.fullmatch(r"[a-z0-9_.-]{1,64}", v) else "other"

def load(p):
    try:
        with open(p, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError):
        return None

when = sys.argv[1]
prefix = "collect-status" if when == "after" else "collect-status-before"
st = load(sys.argv[2])
for s in (st or {}).get("sources") or []:
    if isinstance(s, dict):
        print("%s:%s:last_result=%s" % (prefix, clean(s.get("source")), clean(s.get("last_result"))))
if when == "after":
    for w in (load(sys.argv[3]) or {}).get("collector_warnings") or []:
        if isinstance(w, dict):
            print("status-collector-warning:%s:%s:%s"
                  % (clean(w.get("code")), clean(w.get("source")), clean(w.get("detail"))))
    try:
        with open(sys.argv[4], "rb") as f:
            text = f.read().decode("utf-8", "replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        m = re.match(r"^  (\S+)  last_success=.*?  result=(\S+)", line)
        if m:
            print("status-text:%s:result=%s" % (clean(m.group(1)), clean(m.group(2))))
        m = re.match(r"^Collector warning: (\S+): .* \((\S+): (\S+)\)$", line)
        if m:
            print("status-text-warning:%s:%s:%s"
                  % (clean(m.group(1)), clean(m.group(2)), clean(m.group(3))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/feed-too-large-marks-$2.txt"
}

# F81: the first fill of the OSV copy of the Ubuntu
# notices, staged without a network. The VM cannot reach osv.dev, so the
# phase first-fill (after prepare) writes what the fetcher would have
# left part way through a fill, and runs the shipped collector once:
#
#   input/ubuntu-osv/<ID>.json        FIRST_FILL_LISTED synthetic OSV
#                                     records, USN-990001-1 upwards
#   input/ubuntu-osv.manifest.json    pezate-fetch-manifest/2 listing
#                                     them in files, with index_ids
#                                     FIRST_FILL_TOTAL and complete false
#                                     (true with FIRST_FILL_COMPLETE=yes)
#
# Keys (scenario.env):
#   FIRST_FILL_TOTAL=<n>      the manifest's index_ids, 1 to 9999
#   FIRST_FILL_LISTED=<n>     records written and listed, 0 to TOTAL
#   FIRST_FILL_COMPLETE=yes   the manifest says complete (default: not)
#   FIRST_FILL_USN_DB=off     remove prepare's USN database drop-in
#                             (collect_usn_input_on), its input and the
#                             feed prepare wrote, as on a host with the
#                             default (no feed until the fill ends);
#                             keep: leave them, so the collector falls
#                             back to the USN database and a feed is
#                             there while the fill goes on
#   FIRST_FILL_MATCH=yes      the first record names TARGET_PACKAGE in
#                             noble, fixed at the offered version, with
#                             CVE-2026-19003 (as the answer templates);
#                             every other record names scenario-synth-zz,
#                             which is never installed
#
# The records of an incomplete manifest are never read by the collector
# (crates/pezated-collect/src/osv.rs, read); they are written anyway, so
# the input looks as a fill leaves it. pezate-fetch.timer and
# pezate-fetch.service are stopped first: the fetcher would try the
# network, and a fetch run starts the collector again (OnSuccess= and
# OnFailure=). No fetch state is made, so the collector never finds the
# input fresh and last_success stays null (as c20): that is what lets
# the first fill show while a feed from the USN database is there
# (crates/pezated-collect/src/status.rs keeps osv_first_fill only while
# last_success is null).
#
# A run that finds only a first fill (USN database off, manifest not
# complete) ends with 4 (EXIT_FIRST_FILL,
# crates/pezated-collect/src/collect.rs), which the unit takes as success
# (SuccessExitStatus=4 in pezated-collect.service): the unit must not be
# failed.
#
# Markers in after_first_fill:
#   fetch-timer:stopped, usn-db:off | usn-db:kept, feed-before:removed
#   osv-staged:listed=<n>, osv-staged:index_ids=<n>,
#   osv-staged:complete=<yes|no>, osv-staged:match=<yes|no>
#   and those of f81_collect and f81_status_marks.
# first-fill-plan runs the planner's unit once with --write-request
# only (nothing is submitted) and records f81_planner_marks in
# after_first_fill_plan. first-fill-check (after plan, or after
# first-fill-plan) records in after_first_fill_check: f81_status_marks,
# f81_planner_marks over every planner journal of the run, the planner's
# audit log (plan-audit:*), and pezate show (f81_show_marks) when a plan
# exists (plan:exists, else plan:none and show:no-plan).
# first-fill-complete (after first-fill-check) stages the end of the
# fill (complete, index_ids FIRST_FILL_LISTED, the same records) and
# runs the collector again: f81_collect and f81_status_marks in
# after_first_fill_complete. first-fill-recheck (after it) records
# f81_status_marks, f81_show_marks and the plan's state in
# after_first_fill_recheck: a plan made during the fill carries the
# mark in its signed procedure (Procedure::notices_incomplete,
# crates/pezate-plan-model/src/model.rs), so show still warns after the
# fill has ended.
# fetch-lock (after first-fill) is the fetcher's lock: see
# phase_fetch_lock.
F81_IN=/var/lib/pezate-collect/input
F81_FEED=/var/lib/pezate-collect/feeds/ubuntu-usn.json
F81_STATUS=/var/lib/pezate-collect/status/collect-status.json
F81_USN_DROPIN=/etc/systemd/system/pezated-collect.service.d/50-pezate-scenario-usn.conf
# The fixed texts, from the product:
#   NOT_ALL_NOTICES_READ  crates/pezate-plan-model/src/collect_status.rs
#   FIRST_FILL_SOURCE, FIRST_FILL_PLAN  crates/pezate-render/src/heading.rs
#   FIRST_FILL_LEAD, FIRST_FILL_TAIL (first_fill_line, the progress
#                         line)  crates/pezate-plan-model/src/collect_status.rs
#   WAITING_FOR_FILL, fill_refusal, not_all_read
#                         crates/pezated-plan/src/feeds.rs
#   the planner's other lines  crates/pezated-plan/src/main.rs, run.rs
#   BUSY_LINE             crates/pezate-fetch/src/lock.rs
# No time for the end of a fill is said anywhere.
F81_NOT_ALL_READ='not all notices have been read yet'
F81_FILL_LEAD='First fill of the vulnerability sources'
F81_FILL_TAIL='The first fill usually takes 2 to 3 hours (mostly downloading).'
F81_PLAN_TEXT='not all notices have been read yet for this procedure: it was made while the first fill of a vulnerability source went on, so it may miss fixes. See: pezate status'
F81_RUN_AGAIN='Run the planner again (systemctl start pezated-plan.service)'
F81_BUSY_LINE='pezate-fetch: another run holds fetch.lock; nothing done'

f81_mark() { observe phase "$F81_PHASE" path-present "$1"; }

f81_counts() {
    F81_TOTAL=$(conf FIRST_FILL_TOTAL)
    F81_LISTED=$(conf FIRST_FILL_LISTED)
    case $F81_TOTAL$F81_LISTED in *[!0-9]*) infra "first-fill: FIRST_FILL_TOTAL and FIRST_FILL_LISTED must be numbers" ;; esac
    [ "$F81_TOTAL" -ge 1 ] && [ "$F81_TOTAL" -le 9999 ] && [ "$F81_LISTED" -le "$F81_TOTAL" ] ||
        infra "first-fill: need 1 <= FIRST_FILL_TOTAL <= 9999 and FIRST_FILL_LISTED <= FIRST_FILL_TOTAL"
}

# Wait until neither the fetcher nor the collector runs, seen twice 2 s
# apart (a fetch run starts the collector as it ends), at most 300 s.
f81_wait_idle() {
    w=0
    idle=0
    while :; do
        if systemctl is-active --quiet pezate-fetch.service ||
            [ "$(systemctl show -p ActiveState --value pezated-collect.service 2>/dev/null || true)" = activating ]; then
            idle=0
        else
            idle=$((idle + 1))
            [ "$idle" -lt 2 ] || break
        fi
        [ "$w" -lt 300 ] || infra "a fetch or collector run did not end"
        sleep 2
        w=$((w + 2))
    done
}

# f81_stage <complete yes|no> <index_ids>: write FIRST_FILL_LISTED
# records and the manifest, as the fetcher leaves them.
f81_stage() {
    pkg=$(conf TARGET_PACKAGE)
    to=$(cat "$OUT/to" 2>/dev/null || true)
    match=no
    if [ "$(conf_opt FIRST_FILL_MATCH)" = yes ]; then match=yes; fi
    if [ "$match" = yes ]; then
        case $to in '' | *[!A-Za-z0-9.+~:-]*) infra "first-fill: no offered version of $pkg recorded" ;; esac
    fi
    python3 -I - "$F81_IN" "$2" "$F81_LISTED" "$1" "$match" "$pkg" "$to" \
        <<'PY' >> "$OUT/first-fill-stage.txt" 2>&1 || infra "first-fill: cannot stage the OSV input"
import hashlib, json, os, pwd, stat, sys, time

base, total, listed, complete, match, pkg, to = sys.argv[1:8]
total, listed = int(total), int(listed)
pw = pwd.getpwnam("pezate-collect")
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
rdir = os.path.join(base, "ubuntu-osv")

def put(path, data):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit("not a regular file: " + path)
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
        os.fchown(fd, pw.pw_uid, pw.pw_gid)
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)

# Nothing of an earlier fetch or stage stays.
with os.scandir(rdir) as it:
    for e in it:
        if e.is_file(follow_symlinks=False) and e.name.startswith("USN-") and e.name.endswith(".json"):
            os.unlink(e.path)

def record(i):
    rid = "USN-99%04d-1" % i
    if match == "yes" and i == 1:
        src, binary, fixed, cves = pkg, pkg, to, ["CVE-2026-19003"]
    else:
        src, binary, fixed, cves = "scenario-synth-zz", "scenario-synth-zz", "1.1", ["CVE-2026-9%05d" % i]
    r = {
        "schema_version": "1.7.0",
        "id": rid,
        "summary": "Synthetic notice for scenario tests. Not a real issue.",
        "details": "Synthetic notice for scenario tests. Not a real issue.",
        "aliases": [],
        "related": [],
        "published": "2026-11-01T00:00:00Z",
        "modified": now,
        "upstream": cves,
        "affected": [{
            "package": {
                "ecosystem": "Ubuntu:24.04:LTS",
                "name": src,
                "purl": "pkg:deb/ubuntu/%s@%s?arch=source" % (src, fixed),
            },
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
            "versions": ["1.0"],
            "ecosystem_specific": {
                "binaries": [{"binary_name": binary, "binary_version": fixed}],
                "availability": "No subscription required",
            },
        }],
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/" + rid}],
    }
    return rid, (json.dumps(r, indent=1, sort_keys=True) + "\n").encode("ascii")

files = {}
for i in range(1, listed + 1):
    rid, data = record(i)
    put(os.path.join(rdir, rid + ".json"), data)
    files[rid] = {"modified": now, "bytes": len(data),
                  "sha256": "sha256:" + hashlib.sha256(data).hexdigest()}
manifest = {
    "schema": "pezate-fetch-manifest/2",
    "source": "ubuntu-osv",
    "index_url": "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv",
    "index_modified": now,
    "upstream_old_secs": 259200,
    "complete": complete == "yes",
    "files": files,
    "gone": {},
    "oversized": {},
    "index_ids": total,
}
put(os.path.join(base, "ubuntu-osv.manifest.json"),
    (json.dumps(manifest, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii"))
print("staged %d of %d, complete=%s, match=%s, at %s" % (listed, total, complete, match, now))
PY
    f81_mark "osv-staged:listed=$F81_LISTED"
    f81_mark "osv-staged:index_ids=$2"
    f81_mark "osv-staged:complete=$1"
    f81_mark "osv-staged:match=$match"
}

# f81_collect <tag>: the collector's unit once. Markers:
#   collect-start-rc=<n>, collect-exit-status=<n>
#   collect-unit:failed | collect-unit:not-failed  (systemctl is-failed)
#   collect-said:refused-manifest-incomplete  ("ubuntu-usn: refused:
#     fetch_manifest_incomplete (input ubuntu-osv)", collector main.rs)
# Its journal is collect-<tag>.txt.
f81_collect() {
    u=pezated-collect.service
    systemctl reset-failed "$u" 2>/dev/null || true
    rc=0
    real_mem_begin "$u"
    systemctl start "$u" > "$OUT/collect-$1-start.txt" 2>&1 || rc=$?
    real_mem_end "$u"
    f81_mark "collect-start-rc=$rc"
    st=$(systemctl show -p ExecMainStatus --value "$u" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    f81_mark "collect-exit-status=$st"
    if systemctl is-failed --quiet "$u"; then
        f81_mark collect-unit:failed
    else
        f81_mark collect-unit:not-failed
    fi
    inv=$(systemctl show -p InvocationID --value "$u" 2>/dev/null | tr -cd '0-9a-f')
    if [ -n "$inv" ]; then
        journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/collect-$1.txt" 2>&1 || true
    fi
    if grep -qxF 'ubuntu-usn: refused: fetch_manifest_incomplete (input ubuntu-osv)' "$OUT/collect-$1.txt" 2>/dev/null; then
        f81_mark collect-said:refused-manifest-incomplete
    fi
}

phase_first_fill() {
    F81_PHASE=after_first_fill
    f81_counts
    complete=no
    if [ "$(conf_opt FIRST_FILL_COMPLETE)" = yes ]; then complete=yes; fi
    usn=$(conf FIRST_FILL_USN_DB)
    case $usn in off | keep) ;; *) infra "first-fill: FIRST_FILL_USN_DB must be off or keep" ;; esac
    [ -d "$F81_IN/ubuntu-osv" ] || failed "the package did not make $F81_IN/ubuntu-osv"

    # No fetcher run from here on: it would try the network and start
    # the collector again.
    systemctl stop pezate-fetch.timer || infra "first-fill: cannot stop pezate-fetch.timer"
    systemctl stop pezate-fetch.service || infra "first-fill: cannot stop pezate-fetch.service"
    f81_wait_idle
    f81_mark fetch-timer:stopped

    if [ "$usn" = off ]; then
        rm -f "$F81_USN_DROPIN" || infra "first-fill: cannot remove the USN database drop-in"
        systemctl daemon-reload || infra "daemon-reload failed"
        rm -f "$F81_IN/ubuntu-usn.json" || infra "first-fill: cannot remove the USN database input"
        if [ -e "$F81_FEED" ]; then
            rm -f "$F81_FEED" || infra "first-fill: cannot remove the feed prepare wrote"
            f81_mark feed-before:removed
        fi
        f81_mark usn-db:off
    else
        [ -f "$F81_USN_DROPIN" ] || infra "first-fill: FIRST_FILL_USN_DB=keep but prepare left no USN database drop-in"
        f81_mark usn-db:kept
    fi

    f81_stage "$complete" "$F81_TOTAL"
    cp "$F81_IN/ubuntu-osv.manifest.json" "$OUT/first-fill-manifest.json" 2>/dev/null || true
    f81_collect first-fill
    # The status as the planner reads it next, for the end it estimates.
    cp "$F81_STATUS" "$OUT/collect-status-first-fill.json" 2>/dev/null || true
    copy_logs
    f81_status_marks first-fill
    observe phase "$F81_PHASE" state checked
}

# first-fill-complete: the fill has ended. The manifest is complete and
# its index_ids is the records listed (the same records as first-fill),
# and the collector runs again.
phase_first_fill_complete() {
    F81_PHASE=after_first_fill_complete
    f81_counts
    f81_wait_idle
    f81_stage yes "$F81_LISTED"
    f81_collect first-fill-complete
    copy_logs
    f81_status_marks first-fill-complete
    observe phase "$F81_PHASE" state checked
}

# f81_status_marks <tag>: markers from the collector's status file and
# from pezate status, in its JSON and its text (kept as
# status-<tag>.json and status-<tag>.txt), into $F81_PHASE:
#   collect-status:ubuntu-usn:last_result=<code>
#   collect-status:ubuntu-usn:last_success=<null|set>
#   collect-status:ubuntu-usn:osv_first_fill=<fetched>-of-<listed> | ...:absent
#   collect-status:ubuntu-usn:osv_fallback=<code|null>
#   status-collector-warning:<code>:<source>:<detail>  (as c20)
#   status-first-fill:fetched=<n>, status-first-fill:listed=<n>
#   status-first-fill:counts-match-staged
#   status-first-fill:estimated-end-null | ...:estimated-end-set
#                            (the JSON's estimated_end, kept and always
#                            null: no time is given)
#   status-text:first-fill-line   the whole collector warning line, the
#                                 progress line with the JSON's values:
#     "Collector warning: feed_first_fill_in_progress: First fill of the
#     vulnerability sources: <n> of <m> done (<source>). The first fill
#     usually takes 2 to 3 hours (mostly downloading)."
#   status-text:feed-never-line, status-text:not-all-read
#   status-text:estimated-end     "estimated end" anywhere in the text
#   feed:present | feed:absent
f81_status_marks() {
    pezate status --json > "$OUT/status-$1.json" 2>&1 || true
    pezate status > "$OUT/status-$1.txt" 2>&1 || true
    if [ -e "$F81_FEED" ]; then f81_mark feed:present; else f81_mark feed:absent; fi
    F81_TOTAL=$(conf FIRST_FILL_TOTAL)
    F81_LISTED=$(conf FIRST_FILL_LISTED)
    python3 -I - "$F81_STATUS" "$OUT/status-$1.json" "$OUT/status-$1.txt" \
        "$F81_LISTED" "$F81_TOTAL" "$F81_FILL_LEAD" "$F81_FILL_TAIL" "$F81_NOT_ALL_READ" \
        <<'PY' > "$OUT/first-fill-marks-$1.txt" 2>&1 || true
import json, re, sys

st_path, js_path, tx_path, staged_l, staged_t, lead, tail, not_all = sys.argv[1:9]

def clean(v):
    v = "null" if v is None else str(v)
    return v if re.fullmatch(r"[a-z0-9_.-]{1,64}", v) else "other"

def load(p):
    try:
        with open(p, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError):
        return None

out = []
st = load(st_path) or {}
for s in st.get("sources") or []:
    if not isinstance(s, dict) or s.get("source") != "ubuntu-usn":
        continue
    p = "collect-status:ubuntu-usn:"
    out.append(p + "last_result=" + clean(s.get("last_result")))
    out.append(p + "last_success=" + ("null" if s.get("last_success") is None else "set"))
    f = s.get("osv_first_fill")
    if isinstance(f, dict):
        out.append(p + "osv_first_fill=%s-of-%s" % (clean(f.get("fetched")), clean(f.get("listed"))))
    else:
        out.append(p + "osv_first_fill:absent")
    out.append(p + "osv_fallback=" + clean(s.get("osv_fallback")))

lines = []
for w in (load(js_path) or {}).get("collector_warnings") or []:
    if not isinstance(w, dict):
        continue
    out.append("status-collector-warning:%s:%s:%s"
               % (clean(w.get("code")), clean(w.get("source")), clean(w.get("detail"))))
    if w.get("code") != "feed_first_fill_in_progress":
        continue
    fetched, listed = w.get("fetched"), w.get("listed")
    out.append("status-first-fill:fetched=" + clean(fetched))
    out.append("status-first-fill:listed=" + clean(listed))
    if str(fetched) == staged_l and str(listed) == staged_t:
        out.append("status-first-fill:counts-match-staged")
    if "estimated_end" in w and w["estimated_end"] is None:
        out.append("status-first-fill:estimated-end-null")
    elif w.get("estimated_end") is not None:
        out.append("status-first-fill:estimated-end-set")
    lines.append("Collector warning: feed_first_fill_in_progress: %s: %s of %s done (%s). %s" % (
        lead, fetched, listed, w.get("source"), tail))

try:
    with open(tx_path, "rb") as f:
        text = f.read().decode("utf-8", "replace").splitlines()
except OSError:
    text = []
if lines and all(l in text for l in lines):
    out.append("status-text:first-fill-line")
if any(l.startswith("Collector warning: feed_never:") for l in text):
    out.append("status-text:feed-never-line")
if any(not_all in l for l in text):
    out.append("status-text:not-all-read")
if any("estimated end" in l for l in text):
    out.append("status-text:estimated-end")
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || f81_mark "$k"
    done < "$OUT/first-fill-marks-$1.txt"
}

# f81_planner_marks <journal file>...: what the planner said, into
# $F81_PHASE (crates/pezated-plan/src/main.rs and feeds.rs):
#   planner-said:waiting-first-fill    no feed while the fill goes on:
#     the planner waits (exit status 0), with the line, whole:
#     "nothing to plan yet: waiting for the first fill: First fill of
#     the vulnerability sources: <LISTED> of <TOTAL> done (ubuntu-usn).
#     The first fill usually takes 2 to 3 hours (mostly downloading)."
#   planner-said:expected-time         "expected to finish around"
#     anywhere (no time is said any more)
#   planner-said:no-feeds              any "feeds: no_feeds" line
#   planner-said:first-fill-warning    the warning line, whole:
#     "pezated-plan: warning: feed_first_fill_in_progress:
#     <not_all_read>; plans may miss fixes until it ends"
#   planner-said:nothing-to-plan-yet   "nothing to plan yet: <not_all_read>"
#                                      (alone, or with "; <kernel parts>")
#   planner-said:nothing-to-plan       a "nothing to plan: " line
#   planner-said:no-installed-affected "no installed package is affected"
#   planner-said:not-all-read          the fixed sentence, anywhere
#   planner-said:feeds-stale=<codes>   the stale line's codes, "+" between
#   planner-said:request-written
# where <not_all_read> is "not all notices have been read yet (the first
# fill of ubuntu-usn goes on: <LISTED> of <TOTAL> records fetched)".
f81_planner_marks() {
    F81_TOTAL=$(conf FIRST_FILL_TOTAL)
    F81_LISTED=$(conf FIRST_FILL_LISTED)
    na="$F81_NOT_ALL_READ (the first fill of ubuntu-usn goes on: $F81_LISTED of $F81_TOTAL records fetched)"
    wf="nothing to plan yet: waiting for the first fill: $F81_FILL_LEAD: $F81_LISTED of $F81_TOTAL done (ubuntu-usn). $F81_FILL_TAIL"
    all=$OUT/first-fill-planner-lines.txt
    cat "$@" > "$all" 2>/dev/null || true
    if grep -qxF "$wf" "$all"; then f81_mark planner-said:waiting-first-fill; fi
    if grep -qF 'expected to finish around' "$all"; then f81_mark planner-said:expected-time; fi
    if grep -qF 'feeds: no_feeds' "$all"; then f81_mark planner-said:no-feeds; fi
    if grep -qxF "pezated-plan: warning: feed_first_fill_in_progress: $na; plans may miss fixes until it ends" "$all"; then
        f81_mark planner-said:first-fill-warning
    fi
    if grep -qxF "nothing to plan yet: $na" "$all" ||
        grep -F "nothing to plan yet: $na; " "$all" | grep -q .; then
        f81_mark planner-said:nothing-to-plan-yet
    fi
    if grep -q '^nothing to plan: ' "$all"; then f81_mark planner-said:nothing-to-plan; fi
    if grep -qF 'no installed package is affected' "$all"; then f81_mark planner-said:no-installed-affected; fi
    if grep -qF "$F81_NOT_ALL_READ" "$all"; then f81_mark planner-said:not-all-read; fi
    c=$(sed -n 's/^pezated-plan: warning: the feeds are stale (\([a-z0-9_, ]*\)); plans may miss recent fixes$/\1/p' "$all" |
        tail -n 1 | sed 's/, /+/g')
    [ -z "$c" ] || f81_mark "planner-said:feeds-stale=$c"
    if grep -q '^request [0-9a-f]* written to ' "$all"; then f81_mark planner-said:request-written; fi
}

# first-fill-plan: the planner's unit once, as far as a request
# (nothing is submitted). Markers in after_first_fill_plan:
# planner-run:ok | planner-run:failed, planner:status=<n>,
# planner:request-written (the file is there), and f81_planner_marks.
# The journal of that run is planner-first-fill.txt.
phase_first_fill_plan() {
    F81_PHASE=after_first_fill_plan
    pw=/var/lib/pezate/scenario-first-fill
    rm -rf "$pw"
    install -d -m 0750 -o pezate -g pezate "$pw"
    PLAN_STEP=first-fill
    rc=0
    run_planner "PEZATE_PLAN_WRITE_REQUEST=$pw/request.json" "PEZATE_PLAN_PLAN_ID=$PLAN_ID" || rc=$?
    j=$OUT/planner-first-fill.txt
    inv=$(systemctl show -p InvocationID --value "$PLAN_UNIT" 2>/dev/null | tr -cd '0-9a-f')
    if [ -n "$inv" ]; then
        journalctl "_SYSTEMD_INVOCATION_ID=$inv" --no-pager -o cat > "$j" 2>&1 || true
    fi
    if [ "$rc" = 0 ]; then f81_mark planner-run:ok; else f81_mark planner-run:failed; fi
    st=$(systemctl show -p ExecMainStatus --value "$PLAN_UNIT" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) ;; *) f81_mark "planner:status=$st" ;; esac
    [ ! -f "$pw/request.json" ] || f81_mark planner:request-written
    rm -rf "$pw"
    f81_planner_marks "$j"
    copy_logs
    observe phase "$F81_PHASE" state checked
}

# f81_show_marks <tag>: with a plan (plan:exists), what pezate show says
# about the first fill (show-<tag>.txt, show-<tag>.json):
#   show:first-fill-warning-line   the line "Warning:
#     feed_first_fill_in_progress: <FIRST_FILL_PLAN>" (screen.rs,
#     first_fill_lines), from the plan's own mark
#   show:first-fill-collector-line every first_fill entry of show --json
#     is in the text as the collector line of status (only while the
#     fill goes on now)
#   show:collector-first-fill-any  any text line "Collector warning:
#     feed_first_fill_in_progress: ..."
#   show:not-all-read              the fixed sentence, anywhere
#   show-warning:<code>            each warning of show --json
#   show-first-fill:key-absent | show-first-fill:empty |
#   show-first-fill:fetched=<n>, show-first-fill:listed=<n>
#                                  its first_fill (screen.rs,
#                                  add_first_fill: there only for a
#                                  marked plan, empty once the fill ended)
# Without a plan: plan:none and show:no-plan. Returns 1 without a plan.
f81_show_marks() {
    if [ -e "$OUT/submit-refused" ] || ! plan_state_once > /dev/null 2>&1; then
        f81_mark plan:none
        f81_mark show:no-plan
        return 1
    fi
    f81_mark plan:exists
    rc=0
    pezate show "$PLAN_ID" > "$OUT/show-$1.txt" 2> "$OUT/show-$1.err" || rc=$?
    if [ "$rc" -ne 0 ]; then
        if grep -q 'audit_missing' "$OUT/show-$1.err"; then
            copy_logs
            blocked "the auditor has not marked the plan (no auditor shipped)"
        fi
        infra "pezate show failed"
    fi
    pezate show "$PLAN_ID" --json > "$OUT/show-$1.json" 2>> "$OUT/show-$1.err" || true
    if grep -qxF "Warning: feed_first_fill_in_progress: $F81_PLAN_TEXT" "$OUT/show-$1.txt"; then
        f81_mark show:first-fill-warning-line
    fi
    if grep -q '^Collector warning: feed_first_fill_in_progress: ' "$OUT/show-$1.txt"; then
        f81_mark show:collector-first-fill-any
    fi
    if grep -qF "$F81_NOT_ALL_READ" "$OUT/show-$1.txt"; then f81_mark show:not-all-read; fi
    python3 -I - "$OUT/show-$1.json" "$OUT/show-$1.txt" "$F81_FILL_LEAD" "$F81_FILL_TAIL" \
        <<'PY' > "$OUT/first-fill-show-marks-$1.txt" 2>&1 || true
import json, re, sys

def clean(v):
    v = "null" if v is None else str(v)
    return v if re.fullmatch(r"[a-z0-9_.-]{1,64}", v) else "other"

try:
    with open(sys.argv[1], "rb") as f:
        v = json.loads(f.read().decode("utf-8"))
except (OSError, ValueError):
    v = {}
if not isinstance(v, dict):
    v = {}
out = []
for w in v.get("warnings") or []:
    if isinstance(w, str):
        out.append("show-warning:" + clean(w))
fills = v.get("first_fill")
if "first_fill" not in v:
    out.append("show-first-fill:key-absent")
elif fills == []:
    out.append("show-first-fill:empty")
lines = []
for w in fills if isinstance(fills, list) else []:
    if not isinstance(w, dict):
        continue
    out.append("show-first-fill:fetched=" + clean(w.get("fetched")))
    out.append("show-first-fill:listed=" + clean(w.get("listed")))
    lines.append("Collector warning: feed_first_fill_in_progress: %s: %s of %s done (%s). %s" % (
        sys.argv[3], w.get("fetched"), w.get("listed"), w.get("source"), sys.argv[4]))
try:
    with open(sys.argv[2], "rb") as f:
        text = f.read().decode("utf-8", "replace").splitlines()
except OSError:
    text = []
if lines and all(l in text for l in lines):
    out.append("show:first-fill-collector-line")
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || f81_mark "$k"
    done < "$OUT/first-fill-show-marks-$1.txt"
    return 0
}

# The planner's audit log: plan-audit:none, or
# plan-audit:feeds_stale:<code>:<source>:<detail, spaces as _> for each
# warning of each feeds_stale line.
f81_plan_audit_marks() {
    python3 -I - "$OUT/plan-audit.jsonl" <<'PY' > "$OUT/first-fill-plan-audit.txt" 2>&1 || true
import json, re, sys

def clean(v):
    v = "null" if v is None else str(v).replace(" ", "_")
    return v if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", v) else "other"

out = []
try:
    with open(sys.argv[1], "rb") as f:
        for raw in f:
            if not raw.strip():
                continue
            line = json.loads(raw)
            if line.get("event") != "feeds_stale":
                continue
            for w in (line.get("data") or {}).get("warnings") or []:
                if isinstance(w, dict):
                    out.append("plan-audit:feeds_stale:%s:%s:%s"
                               % (clean(w.get("code")), clean(w.get("source")), clean(w.get("detail"))))
except (OSError, ValueError):
    out = ["plan-audit:none"]
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || f81_mark "$k"
    done < "$OUT/first-fill-plan-audit.txt"
}

# first-fill-check: what pezate tells now, after a plan was asked for.
# Markers in after_first_fill_check: f81_status_marks, f81_planner_marks
# over every planner journal of the run, f81_plan_audit_marks and
# f81_show_marks. The state is the plan's, or no-plan.
phase_first_fill_check() {
    F81_PHASE=after_first_fill_check
    f81_status_marks first-fill-check
    set --
    for f in "$OUT"/planner-*.txt; do [ -f "$f" ] && set -- "$@" "$f"; done
    f81_planner_marks "$@"
    copy_logs
    f81_plan_audit_marks
    if ! f81_show_marks first-fill-check; then
        pkg=$(conf TARGET_PACKAGE)
        observe phase "$F81_PHASE" package "$pkg" "$(installed_version "$pkg")"
        observe phase "$F81_PHASE" state no-plan
        return 0
    fi
    record_phase "$F81_PHASE" "$(plan_state)"
}

# first-fill-recheck (after first-fill-complete): the fill has ended,
# and the plan made during it must still warn, from its own mark.
# Markers in after_first_fill_recheck: f81_status_marks and
# f81_show_marks; the state is the plan's, or no-plan.
phase_first_fill_recheck() {
    F81_PHASE=after_first_fill_recheck
    f81_status_marks first-fill-recheck
    copy_logs
    if ! f81_show_marks first-fill-recheck; then
        observe phase "$F81_PHASE" state no-plan
        return 0
    fi
    record_phase "$F81_PHASE" "$(plan_state)"
}

# fetch-lock (after first-fill): one fetcher run at a time
# (crates/pezate-fetch/src/lock.rs). The guest holds an exclusive flock
# on the fetcher's fetch.lock (made as the fetcher makes it, the
# collector user's, 0600, when no run has made it yet), as a first run
# would, and starts pezate-fetch.service: that second run must print
# BUSY_LINE, end with 0 and send nothing or change nothing (no audit
# line, no state change) before it reaches the network or its start
# delay. Then the lock is let go and the unit runs once more, with no
# start delay and a short time limit (a runtime drop-in): it must not
# say busy, and it appends to its audit log (it then fails only on name
# resolution on the closed network; the fetcher exits 193 for that,
# sources unreachable, and expect.json judges the exit status). Each fetch run starts the collector
# (OnSuccess=, OnFailure=); the phase waits for it.
# Markers in after_fetch_lock:
#   fetch-lock:existed | fetch-lock:made-here, fetch-lock:held
#   fetch-busy:exit-status=<n>, fetch-busy:result=<systemd Result>
#   fetch-busy:said-busy-line (the journal holds BUSY_LINE as a line)
#   fetch-busy:audit-unchanged | fetch-busy:audit-changed
#   fetch-busy:state-unchanged | fetch-busy:state-changed
#   fetch-after-release:exit-status=<n>
#   fetch-after-release:said-busy-line | fetch-after-release:not-busy
#   fetch-after-release:audit-appended | fetch-after-release:audit-unchanged
FETCH_DIR=/var/lib/pezate-collect/fetch
f81_sum() { if [ -f "$1" ]; then sha256sum < "$1"; else echo absent; fi; }
phase_fetch_lock() {
    F81_PHASE=after_fetch_lock
    u=pezate-fetch.service
    lockf=$FETCH_DIR/fetch.lock
    [ -d "$FETCH_DIR" ] || failed "the package did not make $FETCH_DIR"
    f81_wait_idle
    if [ -L "$lockf" ]; then infra "fetch-lock: $lockf is a link"; fi
    if [ -e "$lockf" ]; then
        f81_mark fetch-lock:existed
    else
        install -o pezate-collect -g pezate-collect -m 0600 /dev/null "$lockf" ||
            infra "fetch-lock: cannot make $lockf"
        f81_mark fetch-lock:made-here
    fi
    a0=$(f81_sum "$FETCH_DIR/audit.jsonl")
    s0=$(f81_sum "$FETCH_DIR/fetch-state.json")
    # fd 8 stays open in this shell only; systemd does not pass it on.
    exec 8<> "$lockf" || infra "fetch-lock: cannot open $lockf"
    flock -n -x 8 || infra "fetch-lock: cannot take $lockf"
    f81_mark fetch-lock:held

    systemctl reset-failed "$u" 2>/dev/null || true
    fb_t0=$(date +%s)
    systemctl start "$u" > "$OUT/fetch-busy-start.txt" 2>&1 || true
    f81_wait_idle
    st=$(systemctl show -p ExecMainStatus --value "$u" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    f81_mark "fetch-busy:exit-status=$st"
    r=$(systemctl show -p Result --value "$u" 2>/dev/null | tr -cd 'a-z-')
    f81_mark "fetch-busy:result=${r:-unknown}"
    inv=$(systemctl show -p InvocationID --value "$u" 2>/dev/null | tr -cd '0-9a-f')
    if [ -n "$inv" ]; then
        journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/fetch-busy.txt" 2>&1 || true
    fi
    # A run that ends at once may log its line without the invocation id
    # (journald reads it from the process, which is gone), so read the
    # unit's lines since the start as well.
    journalctl --no-pager -o cat -u "$u" --since "@$fb_t0" >> "$OUT/fetch-busy.txt" 2>&1 || true
    if grep -qxF "$F81_BUSY_LINE" "$OUT/fetch-busy.txt" 2>/dev/null; then
        f81_mark fetch-busy:said-busy-line
    fi
    if [ "$(f81_sum "$FETCH_DIR/audit.jsonl")" = "$a0" ]; then
        f81_mark fetch-busy:audit-unchanged
    else
        f81_mark fetch-busy:audit-changed
    fi
    if [ "$(f81_sum "$FETCH_DIR/fetch-state.json")" = "$s0" ]; then
        f81_mark fetch-busy:state-unchanged
    else
        f81_mark fetch-busy:state-changed
    fi
    exec 8>&-

    d=/run/systemd/system/$u.d
    install -d -m 0755 "$d"
    printf '[Service]\nEnvironment=PEZATE_FETCH_JITTER_MAX_SECS=0\nEnvironment=PEZATE_FETCH_TIMEOUT_SECS=10\n' \
        > "$d/50-scenario.conf" || infra "fetch-lock: cannot write the fetcher drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
    a1=$(f81_sum "$FETCH_DIR/audit.jsonl")
    systemctl reset-failed "$u" 2>/dev/null || true
    systemctl start "$u" > "$OUT/fetch-after-release-start.txt" 2>&1 || true
    f81_wait_idle
    st=$(systemctl show -p ExecMainStatus --value "$u" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    f81_mark "fetch-after-release:exit-status=$st"
    inv=$(systemctl show -p InvocationID --value "$u" 2>/dev/null | tr -cd '0-9a-f')
    if [ -n "$inv" ]; then
        journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/fetch-after-release.txt" 2>&1 || true
    fi
    rm -f "$d/50-scenario.conf"
    systemctl daemon-reload || true
    if grep -qxF "$F81_BUSY_LINE" "$OUT/fetch-after-release.txt" 2>/dev/null; then
        f81_mark fetch-after-release:said-busy-line
    else
        f81_mark fetch-after-release:not-busy
    fi
    if [ "$(f81_sum "$FETCH_DIR/audit.jsonl")" = "$a1" ]; then
        f81_mark fetch-after-release:audit-unchanged
    else
        f81_mark fetch-after-release:audit-appended
    fi
    cp "$FETCH_DIR/audit.jsonl" "$OUT/fetch-audit.jsonl" 2>/dev/null || true
    copy_logs
    observe phase "$F81_PHASE" state checked
}

# k12 and others: what `pezate status` warns about now, before any plan.
# R01: a saved copy of the real osv.dev Ubuntu notices, taken once on a
# host with network and never fetched again (the VM has no network),
# goes through the installed collector as a fill would leave it, then
# one synthetic new notice is added and the next plan's notification
# is looked for.
#
# The copy is not in this repository. The VM runner copies the folder
# named by REAL_OSV from its own store of saved copies to
# $BASE/realdata/$REAL_OSV before the first phase, read only: records/
# (the USN-*.json members of osv.dev's Ubuntu all.zip, unmodified),
# modified_id.csv (the index, unmodified), ATTRIBUTION.txt and
# FETCH.txt (where and when it was fetched, with the archive's size and
# sha256). Without the folder the case is blocked, not failed.
#
# Keys (scenario.env):
#   REAL_OSV=<name>          the saved copy's folder name
#   FIRST_FILL_TOTAL=<n>     the USN-* IDs its index lists (checked
#                            against modified_id.csv; infra when not equal)
#   FIRST_FILL_LISTED=<n>    the records the fill has got midway
#   FIRST_FILL_MATCH=yes     the new notice names TARGET_PACKAGE (as f81)
#
# real-osv-fill (after prepare): checks the copy, stops the fetcher and
# turns the USN database input off (as f81 with FIRST_FILL_USN_DB=off),
# writes the first FIRST_FILL_LISTED records in ID order into the
# collector's input with an incomplete manifest whose index_ids is
# FIRST_FILL_TOTAL, runs the collector once and reads pezate status once.
# Markers in after_real_osv_fill: those of phase_first_fill (osv-staged:*,
# f81_collect, f81_status_marks: the first-fill line of pezate status,
# "Collector warning: feed_first_fill_in_progress: First fill of the
# vulnerability sources: <n> of <total> done (ubuntu-usn). The first
# fill usually takes 2 to 3 hours (mostly downloading).",
# crates/pezate-cli/src/status/collector.rs FillProgress::text and
# warning_line, no time), and
#   real-osv:present, real-osv:attribution (ATTRIBUTION.txt names
#   osv.dev and CC BY-SA 4.0), real-osv:fetch-note (FETCH.txt names the
#   index and the archive with a sha256), real-osv:records=<n>,
#   real-osv:index-usn-ids=<n>, real-osv:records-match-index
#
# real-osv-complete (after real-osv-fill): every record, the manifest
# complete with index_ids the records listed; the collector once.
# Markers in after_real_osv_complete: f81_collect, f81_status_marks, and
# from the collector's audit lines of that run and its journal:
#   real-osv:source-read, real-osv:read-files=<n> (source_read files),
#   real-osv:read-files-match (equal to the records staged),
#   real-osv:read-notices=<n>, real-osv:read-records=<n>,
#   real-osv:skipped-release=<n>, real-osv:skipped-pro=<n>,
#   real-osv:skipped-bad=<n>, real-osv:skipped-withdrawn=<n>,
#   real-osv:skipped-too-large=<n> (the source_read fields)
#   real-osv:source-refused:<code>   a source_refused of ubuntu-usn
#   real-osv:feed-written, real-osv:feed-records=<n>,
#   real-osv:feed-bytes=<n>, real-osv:feed-sha-matches (feed_written's
#   sha256 against the feed file)
#   real-osv:collector-said-written   "ubuntu-usn: <n> records written
#   (<sha256>)" (crates/pezated-collect/src/main.rs) with that n
#   real-osv:skipped-event=none | real-osv:skipped-event:count=<n>
#   (notices_skipped, code too_many_cves), real-osv:skipped-event:max=<n>,
#   real-osv:skipped-event:listed=<n> (ids it names),
#   real-osv:skipped-recount=<n>   recounted here from the copy: records
#   not withdrawn whose CVE-* and UBUNTU-CVE-* ids of upstream, aliases
#   and related, without the UBUNTU- prefix, are more than 1024 once
#   each, or with one list over 4096 entries
#   (crates/pezated-collect/src/osv.rs parse_record), and
#   real-osv:skipped-count-matches-recount
#   real-osv:skipped-noble=<n>      of those, records with an
#   Ubuntu:24.04:LTS entry (a fix for this host's release left out)
#   real-osv:skipped-all-kernel | real-osv:skipped-not-all-kernel   every
#   one of them names only linux* source packages, or not
#   real-osv:skipped-journal-line   "pezated-collect: ubuntu-usn: <n>
#   notice(s) skipped: too_many_cves (over 1024 CVEs): ..."
#   (crates/pezated-collect/src/usn.rs Skipped::journal_text)
#   status-text:last-import=skipped-<n>[-<code>]   the ubuntu-usn line of
#   pezate status ("  last_import=<time>  skipped=<n> (<code>)",
#   crates/pezate-cli/src/status/collector.rs), and
#   status-text:last-import-matches-event (n equal to the event's count,
#   0 when there was none)
#   status-text:skipped-ids-shown=yes|no   a skipped ID on the status
#   text (recorded only: the status file holds no advisory id,
#   crates/pezated-collect/src/status.rs)
#   status-text:skipped-where-line=<n>   how many whole lines
#   "Skipped notices: <where>" the status text has
#   (crates/pezate-render/src/heading.rs SKIPPED_NOTICES,
#   SKIPPED_NOTICES_WHERE; printed once after the source lines when a
#   source's last import skipped notices,
#   crates/pezate-cli/src/status/collector.rs human)
#   status-text:skipped-where-other   a "Skipped notices: " line with
#   other text (not expected)
#   real-osv:skipped-kernel-recount=<n>   of the recounted records, those
#   the collector counts as for a Linux kernel package: an affected
#   entry of an ecosystem of crates/pezated-collect/src/osv.rs RELEASES
#   (not Ubuntu:Pro:*) whose package name, or one of whose
#   ecosystem_specific binaries' binary_name, is linux or linux-*
#   (osv.rs parse_record, crates/pezated-collect/src/usn.rs
#   is_kernel_package)
#   real-osv:skipped-event:kernel=<n>   the notices_skipped event's
#   kernel field (absent from the event reads as 0), and
#   real-osv:skipped-event-kernel-matches-recount
#   status-text:kernel-warning-line=<n>   how many whole lines
#   "Collector warning: kernel_notices_skipped: <sentence> (ubuntu-usn:
#   <n>)" the status text has (crates/pezate-render/src/heading.rs
#   COLLECTOR_WARNING, KERNEL_NOTICES_SKIPPED; crates/pezate-cli/src/
#   status/collector.rs warning_line, human_first)
#   status-text:kernel-warning-count=<n>   the number in its brackets
#   status-text:kernel-warning-at-top   every line before it is the
#   preview heading (heading.rs STATUS_PREVIEW) or a planner warning
#   ("Warning: <code>: ..."), as crates/pezate-cli/src/status.rs
#   human_status orders them
#   status-text:kernel-warning-matches-recount   its number equal to
#   real-osv:skipped-kernel-recount
#   status-text:kernel-warning-other   another line naming
#   kernel_notices_skipped (not expected)
#   status-json:kernel-warning-matches-recount   the collector_warnings
#   entry with code kernel_notices_skipped, source ubuntu-usn and detail
#   the recount (status --json; the entry itself is also in
#   status-collector-warning:kernel_notices_skipped:ubuntu-usn:<n>)
#   status-json:last-import-kernel-skipped=<n>|absent   collector.sources
#   ubuntu-usn last_import.kernel_skipped (left out when 0,
#   crates/pezated-collect/src/status.rs), and
#   status-json:last-import-kernel-skipped-matches-recount
#
# real-osv-new (after real-osv-complete): one synthetic record,
# USN-999001-1, written as the next fetch would add it (as f81_stage's
# record with FIRST_FILL_MATCH=yes), the manifest complete with
# index_ids one more; the collector once. Markers in after_real_osv_new:
# f81_collect, real-osv:new-in-feed (the feed has the new id and the
# target package), real-osv:feed-records-grew.
#
# real-osv-notice (after plan): waits at most 120 s for the notifier's
# journal line of the plan, "pezate-notify deliver kind=awaiting_approval
# plan_id=<id> id=<n> channel=journal"
# (crates/pezate-notify/src/channel.rs journal_line), and the
# executor's "pezated-exec notify kind=awaiting_approval plan_id=<id>
# id=<n> audit_seq=<n>" (crates/pezated-exec/src/notify.rs journal_line).
# Markers in after_real_osv_notice: notify:exec-line, notify:delivered,
# notify:waited=<s>|timed-out, and notify:kind=<kind> for every deliver
# line of the plan.
#
# Memory facts: while pezated-collect.service and pezated-plan.service
# run (every start of the case: f81_collect, run_planner), a sampler in
# the background reads the unit's cgroup v2
# /sys/fs/cgroup/system.slice/<unit>/memory.peak every 0.2 s from right
# before systemctl start until it returns (both are Type=oneshot, so
# the run has ended then and its cgroup is gone), and keeps the largest
# value; where memory.peak cannot be read (older kernels) it keeps the
# largest memory.current. The last 0.2 s of a run may be missed.
# pezate-fetch.service is not started by this case (the timer is
# stopped in real-osv-fill; a fetch would need the network), so it has
# no sample. Reported after the collector run of real-osv-complete for
# pezated-collect.service and pezate-fetch.service, and in
# real-osv-notice and real-osv-old for those and pezated-plan.service,
# over the runs since the unit's last report:
#   mem:<unit>:peak-sampled=<bytes>|none|not-run   the largest sample
#     (none: started but never seen running; not-run: not started)
#   mem:<unit>:peak-sampled-from=memory.peak|memory.current
#   mem:<unit>:peak-sampled-runs=<n>   the starts it covers
#   mem:<unit>:peak-sampled-pct=<n>    of MemoryMax, whole percent
#   mem:<unit>:peak-sampled-under-max=yes|no|no-limit|unknown   below
#     MemoryMax (required yes for the collector and the planner)
#   mem:<unit>:max=<bytes>|infinity|unknown   (systemctl show MemoryMax)
#   mem:<unit>:oom=yes|no   (yes when Result is oom-kill)
# Each run is also in mem-sampler/<unit>.runs (phase, step, bytes,
# source, polls with a value).
# And after real-osv-complete, the feed file's size against the largest
# feed the planner reads (MAX_FEED_BYTES, 32 MiB,
# crates/pezate-plan-model/src/feed.rs:38; the feed in feed-dir,
# crates/pezated-collect/src/main.rs:117, F81_FEED here):
#   real-osv:feed-bytes=<n> (when the audit line did not give it),
#   real-osv:feed-under-cap=yes|no
# The same lines, with the phase, go to mem-peaks.txt.
REAL_NEW_ID=USN-999001-1
REAL_FEED_CAP=33554432

# The sampler is on only in a case with REAL_OSV (r01); elsewhere
# real_mem_begin and real_mem_end do nothing. Their variables start
# with rms_ so that they leave the callers' alone.
real_mem_on() { [ -n "$(conf_opt REAL_OSV)" ]; }

# real_mem_poll <unit> <dir> (in the background): until <dir>/<unit>.stop
# is there, the largest memory.peak (or memory.current) of the unit's
# cgroup; then "<bytes> <source> <polls>" in <dir>/<unit>.run.
real_mem_poll() {
    rms_cg=/sys/fs/cgroup/system.slice/$1
    rms_mx=0
    rms_src=none
    rms_n=0
    while :; do
        rms_last=no
        [ ! -e "$2/$1.stop" ] || rms_last=yes
        rms_v=
        read -r rms_v 2>/dev/null < "$rms_cg/memory.peak" || rms_v=
        case $rms_v in
            '' | *[!0-9]*)
                rms_v=
                read -r rms_v 2>/dev/null < "$rms_cg/memory.current" || rms_v=
                case $rms_v in
                    '' | *[!0-9]*) rms_v= ;;
                    *) [ "$rms_src" = memory.peak ] || rms_src=memory.current ;;
                esac ;;
            *) rms_src=memory.peak ;;
        esac
        if [ -n "$rms_v" ]; then
            rms_n=$((rms_n + 1))
            [ "$rms_v" -le "$rms_mx" ] || rms_mx=$rms_v
        fi
        [ "$rms_last" = no ] || break
        sleep 0.2
    done
    printf '%s %s %s\n' "$rms_mx" "$rms_src" "$rms_n" > "$2/$1.run"
}

# real_mem_begin <unit>: start the sampler right before the unit starts.
real_mem_begin() {
    real_mem_on || return 0
    rms_d=$OUT/mem-sampler
    mkdir -p "$rms_d"
    rm -f "$rms_d/$1.stop" "$rms_d/$1.run"
    real_mem_poll "$1" "$rms_d" &
    printf '%s\n' "$!" > "$rms_d/$1.pid"
}

# real_mem_end <unit>: stop it after the start returned and keep the run
# in <unit>.runs (all) and <unit>.pending (until real_osv_mem reports).
real_mem_end() {
    real_mem_on || return 0
    rms_d=$OUT/mem-sampler
    [ -f "$rms_d/$1.pid" ] || return 0
    : > "$rms_d/$1.stop"
    rms_pid=$(tr -cd '0-9' < "$rms_d/$1.pid")
    [ -z "$rms_pid" ] || wait "$rms_pid" 2>/dev/null || true
    rm -f "$rms_d/$1.pid" "$rms_d/$1.stop"
    rms_r=$(cat "$rms_d/$1.run" 2>/dev/null) || rms_r=
    case $rms_r in '' ) rms_r="0 none 0" ;; esac
    rm -f "$rms_d/$1.run"
    printf '%s %s %s\n' "${phase:-?}" "${PLAN_STEP:--}" "$rms_r" >> "$rms_d/$1.runs"
    printf '%s\n' "$rms_r" >> "$rms_d/$1.pending"
}

real_osv_mem() {
    for u in "$@"; do
        sh_out=$(systemctl show -p MemoryMax -p Result "$u" 2>/dev/null) || sh_out=
        mmax=$(printf '%s\n' "$sh_out" | sed -n 's/^MemoryMax=//p' | head -n 1)
        case $mmax in
            infinity) ;;
            '' | *[!0-9]*) mmax=unknown ;;
        esac
        pend=$OUT/mem-sampler/$u.pending
        if [ -s "$pend" ]; then
            # The largest of the runs with samples; its source.
            read -r pk src runs <<EOT
$(awk '$3 > 0 && ($1 + 0 > m || n == 0) { m = $1 + 0; s = $2 } $3 > 0 { n++ }
    END { if (n) printf "%d %s %d\n", m, s, NR; else printf "none none %d\n", NR }' "$pend")
EOT
            rm -f "$pend"
        else
            pk=not-run src= runs=0
        fi
        ks="mem:$u:peak-sampled=$pk"
        case $pk in
            none | not-run) ;;
            *)
                ks="$ks mem:$u:peak-sampled-from=$src"
                case $mmax in
                    infinity) ks="$ks mem:$u:peak-sampled-under-max=no-limit" ;;
                    unknown) ks="$ks mem:$u:peak-sampled-under-max=unknown" ;;
                    *)
                        ks="$ks mem:$u:peak-sampled-pct=$((pk * 100 / mmax))"
                        if [ "$pk" -lt "$mmax" ]; then
                            ks="$ks mem:$u:peak-sampled-under-max=yes"
                        else
                            ks="$ks mem:$u:peak-sampled-under-max=no"
                        fi ;;
                esac ;;
        esac
        ks="$ks mem:$u:peak-sampled-runs=$runs mem:$u:max=$mmax"
        r=$(printf '%s\n' "$sh_out" | sed -n 's/^Result=//p' | head -n 1)
        [ "$r" = oom-kill ] && ks="$ks mem:$u:oom=yes" || ks="$ks mem:$u:oom=no"
        for k in $ks; do
            f81_mark "$k"
            printf '%s %s\n' "$F81_PHASE" "$k" >> "$OUT/mem-peaks.txt"
        done
    done
}

real_osv_feed_size() {
    b=$(stat -c %s "$F81_FEED" 2>/dev/null) || b=
    case $b in '' | *[!0-9]*) printf '%s real-osv:feed-bytes=absent\n' "$F81_PHASE" >> "$OUT/mem-peaks.txt"; return 0 ;; esac
    grep -q '^real-osv:feed-bytes=' "$OUT/real-osv-marks.txt" 2>/dev/null || f81_mark "real-osv:feed-bytes=$b"
    [ "$b" -le "$REAL_FEED_CAP" ] && k=real-osv:feed-under-cap=yes || k=real-osv:feed-under-cap=no
    f81_mark "$k"
    printf '%s real-osv:feed-bytes=%s\n%s %s\n' "$F81_PHASE" "$b" "$F81_PHASE" "$k" >> "$OUT/mem-peaks.txt"
}

real_osv_dir() {
    n=$(conf REAL_OSV)
    case $n in .* | *[!A-Za-z0-9._-]*) infra "scenario.env: REAL_OSV must be a plain folder name" ;; esac
    d=$BASE/realdata/$n
    [ -d "$d/records" ] && [ -f "$d/modified_id.csv" ] ||
        blocked "the saved osv.dev copy $n is not in $BASE/realdata (the runner copies it)"
    RD=$d
}

# real_osv_stage <complete yes|no> <listed> <index_ids> [new]: copy the
# first <listed> records in ID order (all with complete=yes) and write
# the manifest; with "new", also the synthetic record REAL_NEW_ID.
real_osv_stage() {
    real_osv_dir
    rd=$RD
    pkg=$(conf TARGET_PACKAGE)
    to=$(cat "$OUT/to" 2>/dev/null || true)
    if [ "${4:-}" = new ]; then
        case $to in '' | *[!A-Za-z0-9.+~:-]*) infra "real-osv: no offered version of $pkg recorded" ;; esac
    fi
    python3 -I - "$rd" "$F81_IN" "$1" "$2" "$3" "${4:-}" "$pkg" "$to" "$REAL_NEW_ID" \
        <<'PY' >> "$OUT/real-osv-stage.txt" 2>&1 || infra "real-osv: cannot stage the saved copy"
import hashlib, json, os, pwd, re, stat, sys, time

rd, base, complete, listed, total, new, pkg, to, new_id = sys.argv[1:10]
listed, total = int(listed), int(total)
pw = pwd.getpwnam("pezate-collect")
rdir = os.path.join(base, "ubuntu-osv")
ID = re.compile(r"USN-([0-9]{1,6})-([0-9]{1,3})")
TIME = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?Z")

def put(path, data):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit("not a regular file: " + path)
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fchown(fd, pw.pw_uid, pw.pw_gid)
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)

# The index's time of each USN id, cut to whole seconds as the
# manifest's times are.
index = {}
newest = None
with open(os.path.join(rd, "modified_id.csv"), encoding="ascii") as f:
    for line in f:
        t, _, rid = line.strip().partition(",")
        m = TIME.fullmatch(t)
        if not m:
            raise SystemExit("bad index line")
        t = m.group(1) + "Z"
        newest = t if newest is None or t > newest else newest
        if ID.fullmatch(rid):
            index[rid] = t

def key(rid):
    m = ID.fullmatch(rid)
    return (int(m.group(1)), int(m.group(2)))

names = []
for e in os.scandir(os.path.join(rd, "records")):
    rid = e.name[:-5] if e.name.endswith(".json") else ""
    if not e.is_file(follow_symlinks=False) or not ID.fullmatch(rid):
        raise SystemExit("unexpected file in records/: " + e.name)
    names.append(rid)
names.sort(key=key)
take = names[:listed]

with os.scandir(rdir) as it:
    for e in it:
        if e.is_file(follow_symlinks=False) and e.name.startswith("USN-") and e.name.endswith(".json"):
            os.unlink(e.path)

files = {}
for rid in take:
    with open(os.path.join(rd, "records", rid + ".json"), "rb") as f:
        data = f.read()
    put(os.path.join(rdir, rid + ".json"), data)
    files[rid] = {"modified": index.get(rid, newest), "bytes": len(data),
                  "sha256": "sha256:" + hashlib.sha256(data).hexdigest()}
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
if new == "new":
    cves = ["CVE-2026-19003"]
    r = {
        "schema_version": "1.7.0",
        "id": new_id,
        "summary": "Synthetic notice for scenario tests. Not a real issue.",
        "details": "Synthetic notice for scenario tests. Not a real issue.",
        "aliases": [],
        "related": [],
        "published": now,
        "modified": now,
        "upstream": cves,
        "affected": [{
            "package": {
                "ecosystem": "Ubuntu:24.04:LTS",
                "name": pkg,
                "purl": "pkg:deb/ubuntu/%s@%s?arch=source" % (pkg, to),
            },
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": to}]}],
            "versions": ["1.0"],
            "ecosystem_specific": {
                "binaries": [{"binary_name": pkg, "binary_version": to}],
                "availability": "No subscription required",
            },
        }],
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/" + new_id}],
    }
    data = (json.dumps(r, indent=1, sort_keys=True) + "\n").encode("ascii")
    put(os.path.join(rdir, new_id + ".json"), data)
    files[new_id] = {"modified": now, "bytes": len(data),
                     "sha256": "sha256:" + hashlib.sha256(data).hexdigest()}
    newest = now
manifest = {
    "schema": "pezate-fetch-manifest/2",
    "source": "ubuntu-osv",
    "index_url": "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/modified_id.csv",
    "index_modified": newest,
    "upstream_old_secs": 259200,
    "complete": complete == "yes",
    "files": files,
    "gone": {},
    "oversized": {},
    "index_ids": total,
}
put(os.path.join(base, "ubuntu-osv.manifest.json"),
    (json.dumps(manifest, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii"))
print("staged %d records (%s), index_ids %d, complete=%s, at %s" % (
    len(files), new or "real only", total, complete, now))
PY
    f81_mark "osv-staged:listed=$2"
    f81_mark "osv-staged:index_ids=$3"
    f81_mark "osv-staged:complete=$1"
}

phase_real_osv_fill() {
    F81_PHASE=after_real_osv_fill
    f81_counts
    real_osv_dir
    rd=$RD
    f81_mark real-osv:present
    if grep -qF 'OSV.dev' "$rd/ATTRIBUTION.txt" 2>/dev/null &&
        grep -qF 'CC BY-SA 4.0' "$rd/ATTRIBUTION.txt"; then
        f81_mark real-osv:attribution
    fi
    if grep -q '^modified_id.csv fetched .* sha256 [0-9a-f]\{64\}$' "$rd/FETCH.txt" 2>/dev/null &&
        grep -q '^all.zip fetched .* sha256 [0-9a-f]\{64\}$' "$rd/FETCH.txt"; then
        f81_mark real-osv:fetch-note
    fi
    nrec=$(find "$rd/records" -maxdepth 1 -type f -name 'USN-*.json' | wc -l | tr -d ' ')
    nidx=$(cut -d , -f 2 "$rd/modified_id.csv" | grep -c '^USN-[0-9]*-[0-9]*$' || true)
    f81_mark "real-osv:records=$nrec"
    f81_mark "real-osv:index-usn-ids=$nidx"
    [ "$nrec" = "$nidx" ] && f81_mark real-osv:records-match-index
    [ "$nidx" = "$F81_TOTAL" ] ||
        infra "real-osv: FIRST_FILL_TOTAL is $F81_TOTAL but the copy's index lists $nidx USN ids"
    [ -d "$F81_IN/ubuntu-osv" ] || failed "the package did not make $F81_IN/ubuntu-osv"
    systemctl stop pezate-fetch.timer || infra "real-osv: cannot stop pezate-fetch.timer"
    systemctl stop pezate-fetch.service || infra "real-osv: cannot stop pezate-fetch.service"
    f81_wait_idle
    f81_mark fetch-timer:stopped
    rm -f "$F81_USN_DROPIN" || infra "real-osv: cannot remove the USN database drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
    rm -f "$F81_IN/ubuntu-usn.json" || infra "real-osv: cannot remove the USN database input"
    if [ -e "$F81_FEED" ]; then
        rm -f "$F81_FEED" || infra "real-osv: cannot remove the feed prepare wrote"
        f81_mark feed-before:removed
    fi
    f81_mark usn-db:off
    real_osv_stage no "$F81_LISTED" "$F81_TOTAL"
    f81_collect real-osv-fill
    cp "$F81_STATUS" "$OUT/collect-status-real-osv-fill.json" 2>/dev/null || true
    copy_logs
    f81_status_marks real-osv-fill
    observe phase "$F81_PHASE" state checked
}

phase_real_osv_complete() {
    F81_PHASE=after_real_osv_complete
    f81_counts
    real_osv_dir
    rd=$RD
    f81_wait_idle
    ca=/var/lib/pezate-collect/audit.jsonl
    n0=$(cat "$ca" 2>/dev/null | wc -l | tr -d ' ')
    real_osv_stage yes "$F81_TOTAL" "$F81_TOTAL"
    f81_collect real-osv-complete
    tail -n "+$((n0 + 1))" "$ca" > "$OUT/real-osv-collect-audit.jsonl" 2>/dev/null || true
    copy_logs
    f81_status_marks real-osv-complete
    python3 -I - "$rd" "$OUT/real-osv-collect-audit.jsonl" "$F81_FEED" \
        "$OUT/collect-real-osv-complete.txt" "$OUT/status-real-osv-complete.txt" "$F81_TOTAL" \
        <<'PY' > "$OUT/real-osv-marks.txt" 2>&1 || infra "real-osv: cannot read the collector's results"
import hashlib, json, os, re, sys

rd, audit, feed, journal, status_txt, staged = sys.argv[1:7]
out = []

def num(v):
    return str(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else "bad"

events = []
try:
    with open(audit, errors="replace") as f:
        for line in f:
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if isinstance(j, dict) and isinstance(j.get("data"), dict):
                events.append((j.get("event"), j["data"]))
except OSError:
    pass

read = [d for e, d in events if e == "source_read" and d.get("source") == "ubuntu-usn"]
if read:
    d = read[-1]
    out.append("real-osv:source-read")
    for k, name in [("files", "read-files"), ("notices", "read-notices"),
                    ("records", "read-records"), ("skipped_release", "skipped-release"),
                    ("skipped_pro", "skipped-pro"), ("skipped_bad", "skipped-bad"),
                    ("skipped_withdrawn", "skipped-withdrawn"),
                    ("skipped_too_large", "skipped-too-large")]:
        out.append("real-osv:%s=%s" % (name, num(d.get(k))))
    if d.get("files") == int(staged):
        out.append("real-osv:read-files-match")
for e, d in events:
    if e == "source_refused" and d.get("source") == "ubuntu-usn":
        c = d.get("code")
        out.append("real-osv:source-refused:" + (c if isinstance(c, str) and re.fullmatch(r"[a-z0-9_]{1,64}", c) else "bad"))
written = [d for e, d in events if e == "feed_written" and d.get("source") == "ubuntu-usn"]
feed_records = None
if written:
    d = written[-1]
    out.append("real-osv:feed-written")
    feed_records = d.get("records")
    out.append("real-osv:feed-records=" + num(feed_records))
    try:
        with open(feed, "rb") as f:
            data = f.read()
        out.append("real-osv:feed-bytes=%d" % len(data))
        if d.get("sha256") == "sha256:" + hashlib.sha256(data).hexdigest():
            out.append("real-osv:feed-sha-matches")
    except OSError:
        pass
try:
    with open(journal, errors="replace") as f:
        jl = f.read().split("\n")
except OSError:
    jl = []
if isinstance(feed_records, int):
    said = re.compile(r"ubuntu-usn: %d records written \(sha256:[0-9a-f]{64}\)" % feed_records)
    if any(said.fullmatch(l) for l in jl):
        out.append("real-osv:collector-said-written")

skipped = [d for e, d in events if e == "notices_skipped" and d.get("code") == "too_many_cves"]
ev_count = 0
skipped_ids = []
ev_kernel = 0
if skipped:
    d = skipped[-1]
    ev_count = d.get("count") if isinstance(d.get("count"), int) else -1
    out.append("real-osv:skipped-event:count=" + num(d.get("count")))
    out.append("real-osv:skipped-event:max=" + num(d.get("max_cves")))
    ns = d.get("notices") if isinstance(d.get("notices"), list) else []
    skipped_ids = [n.get("id") for n in ns if isinstance(n, dict) and isinstance(n.get("id"), str)]
    out.append("real-osv:skipped-event:listed=%d" % len(skipped_ids))
    ev_kernel = d.get("kernel", 0)
    out.append("real-osv:skipped-event:kernel=" + num(ev_kernel))
else:
    out.append("real-osv:skipped-event=none")

# Recount from the copy (osv.rs parse_record: the CVE ids of the three
# lists, UBUNTU-CVE-* without the prefix, once each).
over, noble, kernel_only = [], 0, True
# A kernel notice as the collector counts it (osv.rs RELEASES and
# parse_record, usn.rs is_kernel_package): an affected entry of a listed
# release whose package name, or a binary_name of its binaries, is
# linux or linux-*.
OSV_RELEASES = {
    "Ubuntu:12.04:LTS", "Ubuntu:14.04:LTS", "Ubuntu:16.04:LTS",
    "Ubuntu:18.04:LTS", "Ubuntu:20.04:LTS", "Ubuntu:20.10", "Ubuntu:21.04",
    "Ubuntu:21.10", "Ubuntu:22.04:LTS", "Ubuntu:22.10", "Ubuntu:23.04",
    "Ubuntu:23.10", "Ubuntu:24.04:LTS", "Ubuntu:24.10", "Ubuntu:25.04",
    "Ubuntu:25.10", "Ubuntu:26.04:LTS", "Ubuntu:26.10",
}
def is_kernel(n):
    return isinstance(n, str) and (n == "linux" or n.startswith("linux-"))
def names_kernel(a):
    if not isinstance(a, dict) or not isinstance(a.get("package"), dict):
        return False
    if a["package"].get("ecosystem") not in OSV_RELEASES:
        return False
    if is_kernel(a["package"].get("name")):
        return True
    es = a.get("ecosystem_specific")
    bins = es.get("binaries") if isinstance(es, dict) else None
    return isinstance(bins, list) and any(
        isinstance(b, dict) and is_kernel(b.get("binary_name")) for b in bins)
kernel_over = []
for e in os.scandir(os.path.join(rd, "records")):
    try:
        with open(e.path, "rb") as f:
            r = json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError):
        continue
    if not isinstance(r, dict) or r.get("withdrawn"):
        continue
    ids, big = set(), False
    for k in ("upstream", "aliases", "related"):
        v = r.get(k) or []
        if not isinstance(v, list):
            continue
        big |= len(v) > 4096
        for x in v:
            if isinstance(x, str) and x.startswith("CVE-"):
                ids.add(x)
            elif isinstance(x, str) and x.startswith("UBUNTU-CVE-"):
                ids.add(x[len("UBUNTU-"):])
    if not (big or len(ids) > 1024):
        continue
    over.append(r.get("id"))
    aff = r.get("affected") if isinstance(r.get("affected"), list) else []
    names = [a.get("package", {}).get("name", "") for a in aff if isinstance(a, dict)]
    if any(isinstance(a, dict) and a.get("package", {}).get("ecosystem") == "Ubuntu:24.04:LTS" for a in aff):
        noble += 1
    if not names or not all(isinstance(n, str) and n.startswith("linux") for n in names):
        kernel_only = False
    if any(names_kernel(a) for a in aff):
        kernel_over.append(r.get("id"))
out.append("real-osv:skipped-recount=%d" % len(over))
if ev_count == len(over):
    out.append("real-osv:skipped-count-matches-recount")
out.append("real-osv:skipped-noble=%d" % noble)
if over:
    out.append("real-osv:skipped-all-kernel" if kernel_only else "real-osv:skipped-not-all-kernel")
if skipped:
    line = re.compile(r"pezated-collect: ubuntu-usn: %d notice\(s\) skipped: too_many_cves \(over 1024 CVEs\): .+" % ev_count)
    if any(line.fullmatch(l) for l in jl):
        out.append("real-osv:skipped-journal-line")

try:
    with open(status_txt, errors="replace") as f:
        st = f.read().split("\n")
except OSError:
    st = []
li = re.compile(r"  last_import=.*  skipped=([0-9]+)(?: \(([a-z0-9_]+)\))?(?:  .*)?")
for l in st:
    if not l.startswith("  ubuntu-usn  "):
        continue
    m = li.search(l)
    if m:
        n, c = m.group(1), m.group(2)
        out.append("status-text:last-import=skipped-%s%s" % (n, "-" + c if c else ""))
        if int(n) == max(ev_count, 0):
            out.append("status-text:last-import-matches-event")
shown = any(i in l for l in st for i in skipped_ids)
out.append("status-text:skipped-ids-shown=" + ("yes" if shown else "no"))
where = ("Skipped notices: their IDs are in the collector's journal and in its"
         " audit log (event notices_skipped). See: journalctl -u"
         " pezated-collect.service, or as root: grep notices_skipped"
         " /var/lib/pezate-collect/audit.jsonl")
n_where = sum(1 for l in st if l == where)
out.append("status-text:skipped-where-line=%d" % n_where)
if any(l.startswith("Skipped notices: ") and l != where for l in st):
    out.append("status-text:skipped-where-other")
# Kernel notices left out (crates/pezate-render/src/heading.rs
# KERNEL_NOTICES_SKIPPED, STATUS_PREVIEW; crates/pezate-cli/src/status/
# collector.rs warning_line, human_first).
n_kernel = len(kernel_over)
out.append("real-osv:skipped-kernel-recount=%d" % n_kernel)
if ev_kernel == n_kernel:
    out.append("real-osv:skipped-event-kernel-matches-recount")
preview = ("Preview release: for test, development and personal machines"
           " (protection levels Protect-0 and Protect-1) only. Do not use"
           " pezate, or the procedures it writes, on business or production"
           " systems (Protect-2 and above).")
ktext = ("Collector warning: kernel_notices_skipped: the collector's last"
         " import left out vulnerability notices for the Linux kernel (source"
         " and number in brackets), so kernel fixes may be missing from plans;"
         " their IDs are in the collector's journal and in its audit log"
         " (event notices_skipped). See: journalctl -u pezated-collect.service,"
         " or as root: grep notices_skipped /var/lib/pezate-collect/audit.jsonl")
kline = re.compile(re.escape(ktext) + r" \(ubuntu-usn: ([0-9]+)\)")
khits = [(i, kline.fullmatch(l)) for i, l in enumerate(st)]
khits = [(i, m) for i, m in khits if m]
out.append("status-text:kernel-warning-line=%d" % len(khits))
if khits:
    i, m = khits[0]
    out.append("status-text:kernel-warning-count=" + m.group(1))
    if all(l == preview or l.startswith("Warning: ") for l in st[:i]):
        out.append("status-text:kernel-warning-at-top")
    if int(m.group(1)) == n_kernel:
        out.append("status-text:kernel-warning-matches-recount")
if any("kernel_notices_skipped" in l and not kline.fullmatch(l) for l in st):
    out.append("status-text:kernel-warning-other")
try:
    with open(status_txt[:-len(".txt")] + ".json", "rb") as f:
        sj = json.loads(f.read().decode("utf-8"))
except (OSError, ValueError):
    sj = None
sj = sj if isinstance(sj, dict) else {}
cw = sj.get("collector_warnings") if isinstance(sj.get("collector_warnings"), list) else []
if any(isinstance(w, dict) and w.get("code") == "kernel_notices_skipped"
       and w.get("source") == "ubuntu-usn" and w.get("detail") == str(n_kernel)
       for w in cw):
    out.append("status-json:kernel-warning-matches-recount")
col = sj.get("collector") if isinstance(sj.get("collector"), dict) else {}
for s in col.get("sources") or []:
    if not isinstance(s, dict) or s.get("source") != "ubuntu-usn":
        continue
    li_j = s.get("last_import") if isinstance(s.get("last_import"), dict) else {}
    ks = li_j.get("kernel_skipped")
    out.append("status-json:last-import-kernel-skipped=" + ("absent" if ks is None else num(ks)))
    if (ks or 0) == n_kernel:
        out.append("status-json:last-import-kernel-skipped-matches-recount")
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || f81_mark "$k"
    done < "$OUT/real-osv-marks.txt"
    real_osv_mem pezated-collect.service pezate-fetch.service
    real_osv_feed_size
    observe phase "$F81_PHASE" state checked
}

phase_real_osv_new() {
    F81_PHASE=after_real_osv_new
    f81_counts
    f81_wait_idle
    before=$(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["records"]))' "$F81_FEED" 2>/dev/null || echo none)
    real_osv_stage yes "$F81_TOTAL" "$((F81_TOTAL + 1))" new
    f81_collect real-osv-new
    copy_logs
    pkg=$(conf TARGET_PACKAGE)
    python3 -I - "$F81_FEED" "$REAL_NEW_ID" "$pkg" "$before" <<'PY' > "$OUT/real-osv-new-marks.txt" 2>&1 || true
import json, sys

feed, new_id, pkg, before = sys.argv[1:5]
try:
    with open(feed, "rb") as f:
        doc = json.loads(f.read().decode("utf-8"))
except (OSError, ValueError):
    sys.exit(0)
recs = doc.get("records") if isinstance(doc, dict) else None
if not isinstance(recs, list):
    sys.exit(0)
if any(isinstance(r, dict) and r.get("id") == new_id and r.get("package") == pkg for r in recs):
    print("real-osv:new-in-feed")
if before.isdigit() and len(recs) > int(before):
    print("real-osv:feed-records-grew")
PY
    while read -r k; do
        [ -z "$k" ] || f81_mark "$k"
    done < "$OUT/real-osv-new-marks.txt"
    observe phase "$F81_PHASE" state checked
}

# real_osv_upstream_old_show [tag] (in real-osv-notice and real-osv-old,
# after a plan): whether the plan PLAN_ID is marked as made from an OSV
# copy whose upstream stopped. The collector reports osv_upstream_old
# when the manifest's index_modified is older than its
# upstream_old_secs (crates/pezated-collect/src/osv.rs upstream_old; 72
# hours here), and the planner then sets Procedure::osv_upstream_old_hours
# (crates/pezate-plan-model/src/model.rs:57, from the status entry's
# osv_upstream_old, collect_status.rs osv_upstream_old_hours). pezate
# show <id> (no terminal) then prints, first under the heading of the
# planner's claims
#   "== Claims from the planner (checked by the planner only) =="
#   (PLANNER_CLAIMS, crates/pezate-render/src/heading.rs; printed in
#   stage1_view, crates/pezate-cli/src/screen.rs), not among the facts
#   pezate computed,
# the fixed line (upstream_old_plan_line, heading.rs; printed right
# after that heading in stage1_view)
#   "Warning: osv_upstream_old: this procedure was made from the Ubuntu
#   OSV source (ubuntu-osv) while its index had not changed for <hours>
#   hours; the upstream may have stopped, so a package this procedure
#   leaves alone may only lack a newer notice, not be unaffected. See:
#   pezate status"
#   (UPSTREAM_OLD_PLAN_BEFORE heading.rs:571, UPSTREAM_OLD_PLAN_AFTER
#   heading.rs:573).
# In real-osv-notice the index is fresh (real-osv-new set it to the
# time of the new notice), so none of it is expected; in real-osv-old
# all of it is. Files show-<tag>.txt, status-<tag>.json, <tag>-marks.txt
# (tag upstream-old by default). Markers, in the caller's phase:
#   upstream-old:show-rc=<n>                pezate show's exit code
#   upstream-old:show-line=yes|no           the fixed line anywhere in
#                                           the text
#   upstream-old:show-line-under-claims=yes|no  it is the line right
#                                           after the heading of the
#                                           planner's claims
#   upstream-old:show-line-under-facts=yes|no   it is the line right
#                                           after the facts heading
#                                           ("== What will change (facts
#                                           computed by pezate) ==",
#                                           where it was before)
#   upstream-old:show-hours=<n>             its hours, when the line is there
#   upstream-old:in-signed-plan=yes|no|unknown  the stored procedure of
#     the plan in /var/lib/pezate-exec/state.json (the procedure whose
#     canonical bytes the plan hash and the signature cover) has the key
#     osv_upstream_old_hours; unknown when the state or the plan cannot
#     be read
#   upstream-old:status-warning=yes|no      pezate status --json has a
#                                           collector warning osv_upstream_old
REAL_UO_HEADING='== What will change (facts computed by pezate) =='
REAL_UO_CLAIMS='== Claims from the planner (checked by the planner only) =='
REAL_UO_BEFORE='Warning: osv_upstream_old: this procedure was made from the Ubuntu OSV source (ubuntu-osv) while its index had not changed for '
REAL_UO_AFTER=' hours; the upstream may have stopped, so a package this procedure leaves alone may only lack a newer notice, not be unaffected. See: pezate status'

real_osv_upstream_old_show() {
    uo=${1:-upstream-old}
    rc=0
    pezate show "$PLAN_ID" < /dev/null > "$OUT/show-$uo.txt" 2> "$OUT/show-$uo.err" || rc=$?
    f81_mark "upstream-old:show-rc=$rc"
    pezate status --json < /dev/null > "$OUT/status-$uo.json" 2>> "$OUT/show-$uo.err" || true
    python3 -I - "$OUT/show-$uo.txt" "$PLAN_ID" "$REAL_UO_HEADING" "$REAL_UO_BEFORE" \
        "$REAL_UO_AFTER" "$OUT/status-$uo.json" "$REAL_UO_CLAIMS" <<'PY' > "$OUT/$uo-marks.txt" 2>&1 || true
import json, re, sys

show, plan_id, heading, before, after, status, claims = sys.argv[1:8]
try:
    with open(show, "rb") as f:
        text = f.read().decode("utf-8", "replace").splitlines()
except OSError:
    text = []
pat = re.compile(re.escape(before) + r"([0-9]{1,6})" + re.escape(after))
hits = [i for i, l in enumerate(text) if pat.fullmatch(l)]
out = ["upstream-old:show-line=" + ("yes" if hits else "no")]
under = any(i > 0 and text[i - 1] == claims for i in hits)
out.append("upstream-old:show-line-under-claims=" + ("yes" if under else "no"))
under = any(i > 0 and text[i - 1] == heading for i in hits)
out.append("upstream-old:show-line-under-facts=" + ("yes" if under else "no"))
if hits:
    out.append("upstream-old:show-hours=" + pat.fullmatch(text[hits[0]]).group(1))
signed = "unknown"
try:
    with open("/var/lib/pezate-exec/state.json", "rb") as f:
        outer = json.loads(f.read().decode("utf-8"))
    inner = outer.get("exec")
    if isinstance(inner, str):
        inner = json.loads(inner)
    for e in (inner or {}).get("plans") or []:
        p = e.get("proc") if isinstance(e, dict) else None
        if isinstance(p, dict) and p.get("plan_id") == plan_id:
            signed = "yes" if "osv_upstream_old_hours" in p else "no"
except (OSError, ValueError, AttributeError):
    signed = "unknown"
out.append("upstream-old:in-signed-plan=" + signed)
warned = False
try:
    with open(status, "rb") as f:
        sj = json.loads(f.read().decode("utf-8"))
    for w in (sj.get("collector_warnings") if isinstance(sj, dict) else None) or []:
        if isinstance(w, dict) and w.get("code") == "osv_upstream_old":
            warned = True
except (OSError, ValueError):
    pass
out.append("upstream-old:status-warning=" + ("yes" if warned else "no"))
print("\n".join(out))
PY
    while read -r k; do
        case $k in upstream-old:*) f81_mark "$k" ;; esac
    done < "$OUT/$uo-marks.txt"
}

phase_real_osv_notice() {
    F81_PHASE=after_real_osv_notice
    w=0
    exec_line="pezated-exec notify kind=awaiting_approval plan_id=$PLAN_ID id="
    while :; do
        journalctl --no-pager -o cat -u pezate-notify.service > "$OUT/notify-journal.txt" 2>&1 || true
        journalctl --no-pager -o cat -u pezated-exec.service > "$OUT/exec-journal-notify.txt" 2>&1 || true
        if grep -qE "^pezate-notify deliver kind=awaiting_approval plan_id=$PLAN_ID id=[0-9]+ channel=journal( warnings=[0-9]+ see=\"[^\"]*\")?\$" \
            "$OUT/notify-journal.txt"; then
            f81_mark "notify:waited=$w"
            break
        fi
        if [ "$w" -ge 120 ]; then
            f81_mark notify:timed-out
            break
        fi
        sleep 5
        w=$((w + 5))
    done
    if grep -qE "^${exec_line}[0-9]+ audit_seq=[0-9]+( warnings=[0-9]+ see=\"[^\"]*\")?\$" "$OUT/exec-journal-notify.txt"; then
        f81_mark notify:exec-line
    fi
    if grep -qE "^pezate-notify deliver kind=awaiting_approval plan_id=$PLAN_ID id=[0-9]+ channel=journal( warnings=[0-9]+ see=\"[^\"]*\")?\$" \
        "$OUT/notify-journal.txt"; then
        f81_mark notify:delivered
    fi
    sed -n "s/^pezate-notify deliver kind=\([a-z_]*\) plan_id=$PLAN_ID id=[0-9]* channel=journal\( warnings=[0-9][0-9]* see=\"[^\"]*\"\)\{0,1\}\$/\1/p" \
        "$OUT/notify-journal.txt" | sort -u | while read -r k; do
        f81_mark "notify:kind=$k"
    done
    real_osv_upstream_old_show
    real_osv_mem pezated-collect.service pezate-fetch.service pezated-plan.service
    copy_logs
    observe phase "$F81_PHASE" state checked
}

# real-osv-old (after real-osv-notice): the upstream stopped. Only the
# manifest's index_modified is moved REAL_OLD_HOURS (96) hours back,
# past its upstream_old_secs (72 hours); the records, the files list and
# every other manifest key stay as real-osv-new left them. The collector
# once, then the first plan is rejected and a second plan,
# REAL_OLD_PLAN_ID, made and submitted as in phase_plan (request, the
# case's recorded answer, submit). The first plan was shown in
# real-osv-notice, so while it waits the executor refuses a newer plan
# with one of its packages (package_in_reviewed_plan); a rejected plan
# holds nothing back. Markers in after_real_osv_old:
#   osv-staged:index-age-hours=<n>
#   osv-staged:only-index-time-changed   the rewritten manifest is the
#     old one byte for byte but for the index_modified value
#   f81_collect's markers, and
#   collect-said:upstream-old   the collector's journal line
#     "pezated-collect: ubuntu-osv: upstream_old (the newest index
#     entry, <time>, is <n> hours old; limit <n> hours)"
#     (crates/pezated-collect/src/main.rs:250)
#   collect-said:upstream-old-hours=<n>, collect-said:upstream-old-limit=<n>
#   collect-status:ubuntu-usn:osv_upstream_old=set|absent and
#   collect-status:ubuntu-usn:osv_fallback=<code>|absent   (the
#     collector's status file)
#   real-osv:feed-unchanged | real-osv:feed-changed   the feed's sha256
#     against before the run (recorded only)
#   old-plan:reject-first-rc=<n>   pezate reject of the first plan
#   old-plan:first-state=<state>|none   the first plan after it
#   old-plan:submit-rc=<n>, old-plan:state=<state>|none
#   real_osv_upstream_old_show's markers for the second plan (tag
#   upstream-old-aged), and real_osv_mem's for the three units.
REAL_OLD_HOURS=96
REAL_OLD_PLAN_ID=pp-20261122-0002

real_osv_old_plan() {
    rc=0
    pezate reject "$PLAN_ID" --reason "next scenario round" > "$OUT/old-plan-reject-first.txt" 2>&1 || rc=$?
    f81_mark "old-plan:reject-first-rc=$rc"
    st=$(plan_state_once) || st=none
    case $st in '' | *[!a-z_]*) st=none ;; esac
    f81_mark "old-plan:first-state=$st"
    PLAN_ID=$REAL_OLD_PLAN_ID
    work=/var/lib/pezate/scenario-old
    rm -rf "$work"
    install -d -m 0750 -o pezate -g pezate "$work" "$work/rec"
    req=$work/request.json
    PLAN_STEP=old-request
    run_planner "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$PLAN_ID" ||
        infra "real-osv-old: pezated-plan --write-request failed"
    cp "$req" "$OUT/request-old.json"
    NOW=$(json_field "$req" created_at)
    INVENTORY_HASH=$(json_field "$req" inventory_hash)
    key=$(json_field "$req" request_key)
    case $key in
        *[!0-9a-f]* | '') infra "real-osv-old: bad request_key" ;;
    esac
    HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
    EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
    fill "$CASE/answer.tmpl.json" "$work/rec/$key.json"
    chown pezate:pezate "$work/rec/$key.json"
    cp "$work/rec/$key.json" "$OUT/recording-old.json"
    PLAN_STEP=old-submit
    rc=0
    run_planner "PEZATE_PLAN_RECORDINGS=$work/rec" "PEZATE_PLAN_NOW=$NOW" \
        "PEZATE_PLAN_PLAN_ID=$PLAN_ID" || rc=$?
    f81_mark "old-plan:submit-rc=$rc"
    st=$(plan_state_once) || st=none
    case $st in '' | *[!a-z_]*) st=none ;; esac
    f81_mark "old-plan:state=$st"
    rm -rf "$work"
}

phase_real_osv_old() {
    F81_PHASE=after_real_osv_old
    f81_wait_idle
    man=$F81_IN/ubuntu-osv.manifest.json
    cp "$man" "$OUT/manifest-before-old.json" 2>/dev/null || true
    fb=$(sha256sum "$F81_FEED" 2>/dev/null | cut -d ' ' -f 1) || fb=
    python3 -I - "$man" "$REAL_OLD_HOURS" <<'PY' > "$OUT/real-osv-old-stage.txt" 2>&1 ||
import json, os, pwd, stat, sys, time

path, hours = sys.argv[1], int(sys.argv[2])
st = os.lstat(path)
if not stat.S_ISREG(st.st_mode):
    raise SystemExit("not a regular file: " + path)
with open(path, "rb") as f:
    raw = f.read()
m = json.loads(raw.decode("ascii"))
was = m.get("index_modified")
def dump(d):
    return (json.dumps(d, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
same = dump(m) == raw
m["index_modified"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - hours * 3600))
data = dump(m)
back = json.loads(data.decode("ascii"))
back["index_modified"] = was
same = same and dump(back) == raw
pw = pwd.getpwnam("pezate-collect")
os.unlink(path)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
    os.fchown(fd, pw.pw_uid, pw.pw_gid)
    os.fchmod(fd, 0o600)
finally:
    os.close(fd)
print("index_modified %s -> %s, upstream_old_secs %s, files %d" % (
    was, m["index_modified"], m.get("upstream_old_secs"), len(m.get("files") or {})))
print("only-index-time-changed" if same else "other-bytes-changed")
PY
        infra "real-osv-old: cannot move the index time back"
    cp "$man" "$OUT/manifest-old.json" 2>/dev/null || true
    f81_mark "osv-staged:index-age-hours=$REAL_OLD_HOURS"
    ! grep -qx 'only-index-time-changed' "$OUT/real-osv-old-stage.txt" ||
        f81_mark osv-staged:only-index-time-changed
    f81_collect real-osv-old
    cp "$F81_STATUS" "$OUT/collect-status-real-osv-old.json" 2>/dev/null || true
    l=$(grep -E '^pezated-collect: ubuntu-osv: upstream_old \(the newest index entry, [0-9TZ:.-]+, is [0-9]+ hours old; limit [0-9]+ hours\)$' \
        "$OUT/collect-real-osv-old.txt" 2>/dev/null | tail -n 1) || l=
    if [ -n "$l" ]; then
        f81_mark collect-said:upstream-old
        f81_mark "collect-said:upstream-old-hours=$(printf '%s\n' "$l" | sed 's/.* is \([0-9]*\) hours old.*/\1/')"
        f81_mark "collect-said:upstream-old-limit=$(printf '%s\n' "$l" | sed 's/.*limit \([0-9]*\) hours)$/\1/')"
    fi
    python3 -I - "$F81_STATUS" <<'PY' > "$OUT/real-osv-old-status-marks.txt" 2>&1 || true
import json, re, sys

try:
    with open(sys.argv[1], "rb") as f:
        doc = json.loads(f.read().decode("utf-8"))
except (OSError, ValueError):
    sys.exit(0)
for s in doc.get("sources") or []:
    if isinstance(s, dict) and s.get("source") == "ubuntu-usn":
        print("collect-status:ubuntu-usn:osv_upstream_old=" + ("set" if s.get("osv_upstream_old") else "absent"))
        fb = s.get("osv_fallback")
        if isinstance(fb, str) and re.fullmatch(r"[a-z0-9_]{1,64}", fb):
            print("collect-status:ubuntu-usn:osv_fallback=" + fb)
        else:
            print("collect-status:ubuntu-usn:osv_fallback=absent")
PY
    while read -r k; do
        [ -z "$k" ] || f81_mark "$k"
    done < "$OUT/real-osv-old-status-marks.txt"
    fa=$(sha256sum "$F81_FEED" 2>/dev/null | cut -d ' ' -f 1) || fa=
    if [ -n "$fa" ] && [ "$fa" = "$fb" ]; then
        f81_mark real-osv:feed-unchanged
    else
        f81_mark real-osv:feed-changed
    fi
    copy_logs
    real_osv_old_plan
    real_osv_upstream_old_show upstream-old-aged
    real_osv_mem pezated-collect.service pezate-fetch.service pezated-plan.service
    copy_logs
    observe phase "$F81_PHASE" state checked
}

# nr-baseline (n10, after plan, before approve): gives pezated-exec the
# library preload of TEST_REPO=synthetic-needrestart through a test-only
# drop-in (never shipped) and restarts it once, then records the start
# time of every active pezate unit and of scenario-synth-user.service
# (ActiveEnterTimestampMonotonic, systemctl show) in nr-baseline.txt.
# Markers in after_nr_baseline:
#   nr:conf-shipped        /etc/needrestart/conf.d/pezate.conf is there and
#                          dpkg lists it as a conffile of pezate
#   nr:conf-unmodified     its md5sum is the one dpkg recorded for the
#                          conffile (as shipped from
#                          packaging/needrestart/pezate.conf)
#   nr:preload-mapped=<unit>   the unit's main process maps NR_LIB
#   nr:active=<unit>       each active pezate unit (pezate-*, pezated-*)
# nr-check (after run): the same units again, in after_nr_check:
#   nr:pezate-unchanged=<unit> | nr:pezate-restarted=<unit>   each unit
#                          of the baseline, by its start time
#   nr:pezate-all-unchanged   none of them was restarted
#   nr:other-restarted=scenario-synth-user.service   its start time
#                          changed (needrestart restarted it)
#   nr:other-unchanged=scenario-synth-user.service
#   nr:exec-maps-deleted   the executor (not restarted) still maps the
#                          replaced library, shown "(deleted)": the
#                          reason needrestart had to restart it
#   nr:audit-restarted=<unit>, nr:audit-count=<n>   the executor's
#                          units_restarted_outside event of the plan
#                          (crates/pezated-exec/src/event_kind.rs)
#   nr:audit-none          no such event
#   nr:audit-skipped=<code>   the event says why it compared nothing
nr_units() {
    systemctl list-units --type=service --state=active --no-legend --plain 2>/dev/null |
        awk '{print $1}' | grep -E '^pezated?-[a-z0-9@_.-]*\.service$' || true
}

nr_times() {
    for u in "$@"; do
        t=$(systemctl show -p ActiveEnterTimestampMonotonic --value "$u" 2>/dev/null || true)
        printf '%s %s\n' "$u" "${t:-none}"
    done
}

nr_maps() {
    p=$(systemctl show -p MainPID --value "$1" 2>/dev/null || true)
    case $p in '' | 0 | *[!0-9]*) return 1 ;; esac
    grep -F "$NR_LIB" "/proc/$p/maps" 2>/dev/null
}

phase_nr_baseline() {
    ph=after_nr_baseline
    c=/etc/needrestart/conf.d/pezate.conf
    if [ -f "$c" ] && dpkg-query -W -f '${Conffiles}\n' pezate 2>/dev/null | grep -q " $c "; then
        observe phase "$ph" path-present nr:conf-shipped
    fi
    want=$(dpkg-query -W -f '${Conffiles}\n' pezate 2>/dev/null | awk -v c="$c" '$1 == c {print $2}')
    got=$(md5sum < "$c" 2>/dev/null | cut -d ' ' -f 1)
    if [ -n "$want" ] && [ "$want" = "$got" ]; then
        observe phase "$ph" path-present nr:conf-unmodified
    fi
    install -d -m 0755 "${NR_DROPIN%/*}"
    printf '# Test only, never shipped: see TEST_REPO=synthetic-needrestart.\n[Service]\nEnvironment=LD_PRELOAD=%s\n' \
        "$NR_LIB" > "$NR_DROPIN"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl restart pezated-exec.service || infra "cannot restart pezated-exec with the preload"
    w=0
    until pezate status > /dev/null 2>&1; do
        [ "$w" -lt 60 ] || infra "pezated-exec did not answer after the restart"
        sleep 2
        w=$((w + 2))
    done
    for u in pezated-exec.service scenario-synth-user.service; do
        if nr_maps "$u" > /dev/null; then
            observe phase "$ph" path-present "nr:preload-mapped=$u"
        else
            infra "$u does not map $NR_LIB"
        fi
    done
    set -- $(nr_units)
    for u in "$@"; do observe phase "$ph" path-present "nr:active=$u"; done
    nr_times "$@" scenario-synth-user.service > "$OUT/nr-baseline.txt"
    exec_audit_lines > "$OUT/nr-audit-n0"
    observe phase "$ph" state checked
}

phase_nr_check() {
    ph=after_nr_check
    [ -f "$OUT/nr-baseline.txt" ] || infra "nr-check without nr-baseline"
    set -- $(awk '{print $1}' "$OUT/nr-baseline.txt")
    nr_times "$@" > "$OUT/nr-after.txt"
    all=yes
    while read -r u t; do
        a=$(awk -v u="$u" '$1 == u {print $2}' "$OUT/nr-after.txt")
        case $u in
            scenario-synth-user.service)
                if [ "$a" != "$t" ]; then
                    observe phase "$ph" path-present "nr:other-restarted=$u"
                else
                    observe phase "$ph" path-present "nr:other-unchanged=$u"
                fi ;;
            *)
                if [ "$a" = "$t" ] && [ "$t" != none ]; then
                    observe phase "$ph" path-present "nr:pezate-unchanged=$u"
                else
                    observe phase "$ph" path-present "nr:pezate-restarted=$u"
                    all=no
                fi ;;
        esac
    done < "$OUT/nr-baseline.txt"
    [ "$all" = no ] || observe phase "$ph" path-present nr:pezate-all-unchanged
    if nr_maps pezated-exec.service | grep -qF '(deleted)'; then
        observe phase "$ph" path-present nr:exec-maps-deleted
    fi
    n0=$(cat "$OUT/nr-audit-n0" 2>/dev/null || echo 0)
    python3 -I - /var/log/pezate-exec/audit.jsonl "$((n0 + 1))" <<'PY' > "$OUT/nr-audit-marks.txt" 2>&1 || true
import json, re, sys

path, start = sys.argv[1], int(sys.argv[2])
NAME = re.compile(r"[A-Za-z0-9:_.@-]{1,256}")
found = False
try:
    with open(path, errors="replace") as f:
        for i, line in enumerate(f, 1):
            if i < start:
                continue
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if not isinstance(j, dict) or j.get("event") != "units_restarted_outside":
                continue
            d = j.get("data") if isinstance(j.get("data"), dict) else {}
            found = True
            for u in d.get("units") or []:
                print("nr:audit-restarted=" + (u if isinstance(u, str) and NAME.fullmatch(u) else "bad"))
            c = d.get("count")
            print("nr:audit-count=%s" % (c if isinstance(c, int) else "bad"))
            s = d.get("skipped")
            if isinstance(s, str):
                print("nr:audit-skipped=" + (s if re.fullmatch(r"[a-z0-9_]{1,64}", s) else "bad"))
except OSError:
    pass
if not found:
    print("nr:audit-none")
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$ph" path-present "$k"
    done < "$OUT/nr-audit-marks.txt"
    copy_logs
    observe phase "$ph" state checked
    # Without a restart of the other service, needrestart did not act on
    # this update at all, so the case shows nothing about pezate's
    # setting: blocked, not passed or failed.
    grep -q '^scenario-synth-user.service ' "$OUT/nr-baseline.txt" &&
        [ "$(awk '$1 == "scenario-synth-user.service" {print $2}' "$OUT/nr-baseline.txt")" != \
          "$(awk '$1 == "scenario-synth-user.service" {print $2}' "$OUT/nr-after.txt")" ] ||
        blocked "needrestart restarted nothing after the update (nr:other-unchanged)"
}

phase_status() {
    observe phase after_status state checked
    record_status_warnings after_status status-before-plan.json
}

# status-hints (k24): what `pezate status` tells a user who may not reach
# the executor yet, and whether the units its "Check: systemctl status"
# hints name exist. Markers in after_status_hints:
#   status-hints:admin-group-exists   the package made pezate-admin
#   nogroup:not-in-admin-group   pzt-nogroup, a plain local user made
#                       here, is not a member (id -nG as that user)
#   nogroup:status-rc=<n>   pezate status as pzt-nogroup (runuser -u)
#   nogroup:denied-sentence   its output has the line "pezate: " with the
#                       permission denied sentence for the admin socket
#                       and the pezate-admin hint (STATUS_DENIED below)
#   nogroup:plain-connect-failed   it has "pezate: cannot connect to the
#                       executor" alone, the message for other causes
#   nogroup:executor-running   it has the line "Executor: running"
#   admin:in-admin-group   after usermod -aG, in a new login (runuser -l)
#   admin:status-rc=<n>, admin:executor-running, admin:connect-failed
#                       (any line with "cannot connect to the executor")
#   <when>:collector-status-file:present|missing   before each root run
#   <when>:check-line:<code>   a line of pezate status (as root) with
#                       "Check: systemctl status"; <code> is the warning
#                       code of a "Collector warning: <code>:" or
#                       "Warning: <code>:" line, or "other"
#   <when>:check-unit:<unit>:cat-rc=<n>   each unit that hint names, and
#                       the exit status of systemctl cat for it
#   <when>:no-check-line   no such line
# <when> is "normal" (as installed; prepare has run the collector, so its
# status file is there) and "provoked" (the collector's status file
# renamed aside for one run, which gives collector_status_missing, then
# put back: provoked:collector-status-file:restored).
STATUS_DENIED='pezate: cannot connect to the executor: permission denied on /run/pezate-exec/admin/admin.sock; is this user in the pezate-admin group? (log in again after adding it)'
SH_USER=pzt-nogroup
SH_STATUS_FILE=/var/lib/pezate-collect/status/collect-status.json

sh_mark() { observe phase after_status_hints path-present "$1"; }

# sh_user_marks <prefix> <file> <rc>: the markers of one run as the user.
sh_user_marks() {
    sh_mark "$1:status-rc=$3"
    python3 -I - "$2" "$1" "$STATUS_DENIED" <<'PY' > "$OUT/status-hints-$1-marks.txt" || infra "cannot read the status output"
import sys
path, pfx, denied = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, errors="replace") as f:
    lines = [x.rstrip("\n") for x in f]
if denied in lines:
    print(pfx + ":denied-sentence")
if "pezate: cannot connect to the executor" in lines:
    print(pfx + ":plain-connect-failed")
if any("cannot connect to the executor" in x for x in lines):
    print(pfx + ":connect-failed")
if "Executor: running" in lines:
    print(pfx + ":executor-running")
PY
    while read -r k; do
        [ -z "$k" ] || sh_mark "$k"
    done < "$OUT/status-hints-$1-marks.txt"
}

# sh_check_marks <when>: pezate status as root, and its Check hints.
sh_check_marks() {
    if [ -e "$SH_STATUS_FILE" ]; then
        sh_mark "$1:collector-status-file:present"
    else
        sh_mark "$1:collector-status-file:missing"
    fi
    timeout -k 5 60 pezate status > "$OUT/status-hints-$1.txt" 2>&1 || true
    python3 -I - "$OUT/status-hints-$1.txt" <<'PY' > "$OUT/status-hints-$1-units.txt" || infra "cannot read the status hints"
import re, sys
key = "Check: systemctl status "
unit = re.compile(r"[A-Za-z0-9][A-Za-z0-9@_.:-]{0,127}")
found = False
with open(sys.argv[1], errors="replace") as f:
    for line in f:
        line = line.rstrip("\n")
        if key not in line:
            continue
        found = True
        m = re.match(r"(?:Collector warning|Warning): ([a-z0-9_]+): ", line)
        print("mark check-line:" + (m.group(1) if m else "other"))
        for tok in line.split(key, 1)[1].split(";", 1)[0].split():
            tok = tok.rstrip(".,")
            if unit.fullmatch(tok):
                print("unit " + tok)
if not found:
    print("mark no-check-line")
PY
    while read -r kind v; do
        case $kind in
            mark) sh_mark "$1:$v" ;;
            unit)
                crc=0
                systemctl cat -- "$v" < /dev/null > /dev/null 2>&1 || crc=$?
                sh_mark "$1:check-unit:$v:cat-rc=$crc"
                ;;
        esac
    done < "$OUT/status-hints-$1-units.txt"
}

phase_status_hints() {
    observe phase after_status_hints state checked
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    pz=$(command -v pezate) || failed "pezate is not on PATH"
    i=0
    while [ "$i" -lt 30 ] && ! pezate status --json > /dev/null 2>&1; do
        sleep 2
        i=$((i + 1))
    done
    if getent group pezate-admin > /dev/null 2>&1; then
        sh_mark status-hints:admin-group-exists
    fi
    if ! id "$SH_USER" > /dev/null 2>&1; then
        useradd --create-home --shell /bin/sh "$SH_USER" || infra "cannot add $SH_USER"
    fi
    h=$(getent passwd "$SH_USER" | cut -d: -f6)

    # A user not in pezate-admin.
    g=$(runuser -u "$SH_USER" -- id -nG) || infra "cannot run id as $SH_USER"
    case " $g " in
        *" pezate-admin "*) sh_mark nogroup:in-admin-group ;;
        *) sh_mark nogroup:not-in-admin-group ;;
    esac
    rc=0
    timeout -k 5 60 runuser -u "$SH_USER" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
        HOME="$h" USER="$SH_USER" LOGNAME="$SH_USER" LANG=C.UTF-8 \
        "$pz" status > "$OUT/status-hints-nogroup.txt" 2>&1 || rc=$?
    sh_user_marks nogroup "$OUT/status-hints-nogroup.txt" "$rc"

    # The same user in pezate-admin, in a new login.
    usermod -aG pezate-admin "$SH_USER" || infra "cannot add $SH_USER to pezate-admin"
    g=$(runuser -l "$SH_USER" -c 'id -nG') || infra "cannot log in as $SH_USER"
    case " $g " in
        *" pezate-admin "*) sh_mark admin:in-admin-group ;;
        *) sh_mark admin:not-in-admin-group ;;
    esac
    rc=0
    timeout -k 5 60 runuser -l "$SH_USER" -c 'LANG=C.UTF-8 pezate status' \
        > "$OUT/status-hints-admin.txt" 2>&1 || rc=$?
    sh_user_marks admin "$OUT/status-hints-admin.txt" "$rc"

    # The Check hints as installed, then with the collector's status
    # file away for one run.
    sh_check_marks normal
    if [ -e "$SH_STATUS_FILE" ]; then
        mv -- "$SH_STATUS_FILE" "$SH_STATUS_FILE.aside" || infra "cannot move the collector's status file aside"
        sh_check_marks provoked
        if [ -e "$SH_STATUS_FILE" ]; then
            # The collector wrote a new one meanwhile: keep it.
            sh_mark provoked:collector-status-file:rewritten
            rm -f -- "$SH_STATUS_FILE.aside"
        else
            mv -- "$SH_STATUS_FILE.aside" "$SH_STATUS_FILE" || infra "cannot put the collector's status file back"
        fi
        [ -e "$SH_STATUS_FILE" ] && sh_mark provoked:collector-status-file:restored
    else
        sh_mark provoked:skipped-no-status-file
    fi
    sh_mark status-hints:done
    copy_logs
}
# k10: restart the executor, as the hint says, and record the warnings
# again.
phase_exec_restart() {
    systemctl restart pezated-exec.service || failed "the executor did not restart"
    sleep 5
    record_status_warnings after_exec_restart status-exec-restart.json
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase after_exec_restart unit-active pezated-exec.service
    fi
}

# record_status_warnings <phase> <file>: pezate status --json into the
# file, "status-warning:<code>" for each entry of "warnings", and
# "status-planner-warning:<code>" for each entry of "planner_warnings"
# (objects with a "code"; the planner's own warnings are not repeated in
# "warnings").
record_status_warnings() {
    pezate status --json > "$OUT/$2" 2>&1 || true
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
        print("status-planner-warning:" + x["code"])' "$OUT/$2" | while read -r k; do
        observe phase "$1" path-present "$k"
    done
}

# VERSION_MARK=yes: `pezate --version` once, in after_prepare, as
# a finding: version:<output, spaces as _> and version:has-commit:yes
# when it ends in "(preview, <12 hex>)", version:has-commit:no for the
# version alone; version:unexpected for any other output (version.txt).
record_version() {
    [ "$(conf_opt VERSION_MARK)" = yes ] || return 0
    pezate --version > "$OUT/version.txt" 2>&1 || true
    python3 -I - "$OUT/version.txt" <<'PY' > "$OUT/version-marks.txt" || infra "cannot read the version"
import re, sys
try:
    with open(sys.argv[1], errors="replace") as f:
        t = f.read().strip()
except OSError:
    t = ""
m = re.fullmatch(r"pezate [0-9A-Za-z.+~-]{1,64}( \(preview, [0-9a-f]{12}\))?", t)
if m:
    print("version:" + t.replace(" ", "_"))
    print("version:has-commit:" + ("yes" if m.group(1) else "no"))
else:
    print("version:unexpected")
PY
    while read -r k; do
        [ -z "$k" ] || observe phase after_prepare path-present "$k"
    done < "$OUT/version-marks.txt"
}

# ROLLED_BACK_MARKS=yes (s95 second rollback): what `pezate status`
# says on a host that runs from a snapshot after a rollback, in
# after_prepare, after_plan<SUF> and every record_phase:
#   status-warning:<code>   each warning of pezate status --json
#                       (status-rb-<phase>.json, record_status_warnings)
#   status-json:warnings-read   that JSON was read and has a warnings
#                       list, so a missing warning means something
#   status-text:host-rolled-back-hint   pezate status as a person reads
#                       it (status-rb-<phase>.txt) has the line
#                       "Warning: host_rolled_back_not_applying: " with
#                       the fixed sentence (pezate-render heading.rs
#                       HOST_ROLLED_BACK_HINT)
#   status-text:rollback-line-rolled-back   its "Rollback:" line names
#                       next_update_pins and ends as
#                       ROLLBACK_NOT_ELIGIBLE_END_ROLLED_BACK
# The planner's lines for the refused submit itself are recorded by
# record_refusal_lines (planner-said:*).
record_rolled_back_marks() {
    [ "$(conf_opt ROLLED_BACK_MARKS)" = yes ] || return 0
    rp=$1
    record_status_warnings "$rp" "status-rb-$rp.json"
    pezate status > "$OUT/status-rb-$rp.txt" 2>&1 || true
    python3 -I - "$OUT/status-rb-$rp.json" "$OUT/status-rb-$rp.txt" \
        <<'PY' > "$OUT/rb-marks-$rp.txt" || infra "cannot read the rolled-back facts"
import json, sys
sjson, text = sys.argv[1:3]

def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""

# Stable parts of the fixed sentences (pezate-render heading.rs).
HEAD = "Warning: host_rolled_back_not_applying: "
WHAT = ("/ on this host is not the top-level subvolume (usually because"
        " the host was rolled back and now runs from a snapshot)")
# The fix (ROLLED_BACK_FIX) ends both lines.
FIX = ("After a rollback this version of pezate does not apply plans on this"
       " host: a person must bring the system back to its normal layout"
       " (/ on the top-level subvolume), or reinstall it, before pezate can"
       " apply plans again; see the documentation for a rolled-back host.")
RB_CODE = "(rollback_ineffective_subvol_pinned: next_update_pins)"
RB_END = FIX
out = []
try:
    j = json.loads(read(sjson))
    if isinstance(j, dict) and isinstance(j.get("warnings"), list):
        out.append("status-json:warnings-read")
except ValueError:
    pass
for line in read(text).splitlines():
    if line.startswith(HEAD) and WHAT in line and line.endswith(FIX):
        out.append("status-text:host-rolled-back-hint")
    if line.startswith("Rollback: ") and RB_CODE in line and line.endswith(RB_END):
        out.append("status-text:rollback-line-rolled-back")
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$rp" path-present "$k"
    done < "$OUT/rb-marks-$rp.txt"
}

# PROTECTION_MARKS=yes: what pezate says about the host's declared
# protection level ([host] protection_level), in after_prepare,
# after_plan<SUF> and every recorded phase:
#   status-warning:<code>   each warning of pezate status --json
#                       (status-pl-<phase>.json, record_status_warnings)
#   status-json:protection_level=<v>   its protection_level: one of the
#                       fixed codes (PL0 .. PL3, not_declared, invalid),
#                       null, or other for anything else
#   status-text:protection-level=<v>   the first line of pezate status
#                       that starts with "Protection level: "
#                       (status-pl-<phase>.txt), read against the fixed
#                       values of pezate-render heading.rs
#                       (PROTECTION_LEVEL_VALUES, PROTECTION_LEVEL_NOT_REPORTED):
#                       the code, not_reported, unexpected (another
#                       "Protection level: " value) or missing (no
#                       line is a protection level line)
#   status-text:protection-hint   a line "Warning:
#                       protection_level_not_preview: " with the fixed
#                       sentence PROTECTION_LEVEL_NOT_PREVIEW_HINT
#   show-text:protection-level=<v>   the first line of pezate show
#                       <plan_id> (show-pl-<phase>.txt), the same values
#   show-text:not-applied   its second line is PROTECTION_LEVEL_NOT_APPLIED
#   show-json:protection_level=<v>   protection_level of pezate show
#                       <plan_id> --json, as for status
#   show:unavailable    pezate show answered nothing to read (no plan
#                       kept, or refused)
# After a refused submit (second argument submit-refused) there is no
# plan to show; the target package's version is recorded instead, since
# record_phase does not run on that path.
record_protection_marks() {
    [ "$(conf_opt PROTECTION_MARKS)" = yes ] || return 0
    pp=$1
    record_status_warnings "$pp" "status-pl-$pp.json"
    pezate status > "$OUT/status-pl-$pp.txt" 2>&1 || true
    if [ "${2:-}" = submit-refused ]; then
        pkg=$(conf TARGET_PACKAGE)
        observe phase "$pp" package "$pkg" "$(installed_version "$pkg")"
        : > "$OUT/show-pl-$pp.txt"
        : > "$OUT/show-pl-$pp.json"
    else
        pezate show "$PLAN_ID" > "$OUT/show-pl-$pp.txt" 2> "$OUT/show-pl-$pp.err" || true
        pezate show "$PLAN_ID" --json > "$OUT/show-pl-$pp.json" 2>> "$OUT/show-pl-$pp.err" || true
    fi
    python3 -I - "$OUT/status-pl-$pp.json" "$OUT/status-pl-$pp.txt" \
        "$OUT/show-pl-$pp.txt" "$OUT/show-pl-$pp.json" "${2:-}" \
        <<'PY' > "$OUT/pl-marks-$pp.txt" || infra "cannot read the protection level facts"
import json, sys
sjson, stext, wtext, wjson, how = sys.argv[1:6]

def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""

# The fixed words (pezate-render heading.rs, pezate-plan-model
# protection_level.rs).
CODES = ("PL0", "PL1", "PL2", "PL3", "not_declared", "invalid")
LABEL = "Protection level: "
VALUES = {
    "Protect-0": "PL0",
    "Protect-1": "PL1",
    "Protect-2": "PL2",
    "Protect-3": "PL3",
    "not declared (treated as Protect-2)": "not_declared",
    "invalid (treated as Protect-2)": "invalid",
    "not reported by the executor": "not_reported",
}
NOT_APPLIED = ("This host is not declared Protect-0 or Protect-1 (it is"
               " declared Protect-2 or higher, not declared, or invalid);"
               " pezate does not apply changes here")
HINT = ("Warning: protection_level_not_preview: this host is not declared"
        " Protect-0 or Protect-1 in [host] protection_level (\"PL0\" or"
        " \"PL1\"), so changes are not applied on this host: every"
        " procedure is refused before it changes anything. This version"
        " applies changes only on test or low-importance hosts (Protect-0,"
        " Protect-1).")

def json_code(path):
    try:
        j = json.loads(read(path))
    except ValueError:
        return None
    if not isinstance(j, dict):
        return None
    if "protection_level" not in j or j["protection_level"] is None:
        return "null"
    v = j["protection_level"]
    return v if isinstance(v, str) and v in CODES else "other"

def line_code(line):
    if not line.startswith(LABEL):
        return "missing"
    return VALUES.get(line[len(LABEL):], "unexpected")

out = []
c = json_code(sjson)
if c is not None:
    out.append("status-json:protection_level=" + c)
lines = [l.rstrip("\r") for l in read(stext).splitlines()]
# Found by its label, not by its place: pezate status first prints the
# fixed preview heading (heading.rs STATUS_PREVIEW), then any strong
# planner and collector warnings and, when the executor is not reached,
# its down lines, so the protection level line has no fixed position.
if lines:
    pl = next((l for l in lines if l.startswith(LABEL)), "")
    out.append("status-text:protection-level=" + line_code(pl))
if HINT in lines:
    out.append("status-text:protection-hint")
if how != "submit-refused":
    shown = [l.rstrip("\r") for l in read(wtext).splitlines()]
    c = json_code(wjson)
    if not shown or not shown[0].startswith(LABEL):
        out.append("show:unavailable")
    else:
        out.append("show-text:protection-level=" + line_code(shown[0]))
        if len(shown) > 1 and shown[1] == NOT_APPLIED:
            out.append("show-text:not-applied")
    if c is not None:
        out.append("show-json:protection_level=" + c)
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$pp" path-present "$k"
    done < "$OUT/pl-marks-$pp.txt"
}

# After a refused submit (every case): the fixed lines the planner
# printed for the executor's refusal (pezated-plan main.rs prints
# SubmitError::refusal_lines, from pezate-render heading.rs
# submit_refusal), read from its journal (planner-submit.txt), each
# matched as a whole line:
#   planner-said:refusal-read   that journal was read, so a missing
#                       line means something
#   planner-said:rolled-back-refusal   ROLLED_BACK_REFUSAL followed by
#                       " (rollback_ineffective_subvol_pinned: next_update_pins)."
#   planner-said:rolled-back-fix   ROLLED_BACK_FIX, on the line right
#                       after the rolled-back refusal
#   planner-said:boot-config-refusal:<code>   "pezate will not apply
#                       this plan (<code>)." for the two gate-1 boot
#                       configuration codes
#   planner-said:boot-config-not-supported   BOOT_CONFIG_NOT_SUPPORTED,
#                       right after such a line
#   planner-said:boot-outside-refusal, :boot-outside-fix
#                       BOOT_OUTSIDE_REFUSAL " (boot_outside_snapshot)."
#                       and BOOT_OUTSIDE_FIX right after it
#   planner-said:new-package-refusal   NEW_PACKAGE_REFUSAL
#                       " (new_package_on_boot_eligible_host)."
#   planner-said:unknown-refusal:<code>   "unknown refusal: <code>"
#                       (:code-not-shown for "(code not shown)")
#   planner-said:queue-full-line=present|absent   always one of the
#                       two: QUEUE_FULL, the planner's line for the
#                       executor's too_many_pending refusal (pezate(1)
#                       PLANNER MESSAGES); a planner without that line
#                       names the code as an unknown refusal instead
# record_refusal_lines <phase> [<journal>]: <journal> defaults to
# $OUT/planner-submit.txt.
# The texts are copied here on purpose: a change of wording fails the
# cases that expect them.
record_refusal_lines() {
    python3 -I - "${2:-$OUT/planner-submit.txt}" \
        <<'PY' > "$OUT/refusal-lines-$1.txt" || infra "cannot read the planner's refusal lines"
import re, sys
try:
    with open(sys.argv[1], errors="replace") as f:
        lines = f.read().split("\n")
except OSError:
    sys.exit(0)
RB = ("pezate will not apply this plan: / on this host is not the top-level"
      " subvolume (usually because the host was rolled back and now runs"
      " from a snapshot); pezate has not yet checked that a rollback takes"
      " effect in that layout (rollback_ineffective_subvol_pinned:"
      " next_update_pins).")
RB_FIX = ("After a rollback this version of pezate does not apply plans on this"
          " host: a person must bring the system back to its normal layout"
          " (/ on the top-level subvolume), or reinstall it, before pezate can"
          " apply plans again; see the documentation for a rolled-back host.")
NOT_SUPPORTED = ("pezate does not apply plans on this host: its boot"
                 " configuration is not one where pezate's rollback is known"
                 " to take effect; see the documentation for supported boot"
                 " configurations.")
OUTSIDE = ("pezate will not apply this plan: it changes the kernel, the boot"
           " loader, the firmware or the initramfs, and on this host a"
           " rollback would not restore them (boot_outside_snapshot).")
OUTSIDE_FIX = "Apply this update by hand at a time you choose."
NEW_PKG = ("pezate will not apply this plan: it installs a package that is"
           " not installed yet, and on this host pezate only upgrades"
           " installed packages (new_package_on_boot_eligible_host).")
BOOT_CODES = ("rollback_ineffective_subvol_pinned", "rollback_boot_config_unknown")
QUEUE_FULL = ("The plan was not submitted: the executor already holds the"
              " maximum number of plans waiting for approval"
              " (too_many_pending). This is not an error; a later planner"
              " run offers it again.")
PL_NOT_APPLIED = ("This host is not declared Protect-0 or Protect-1 (it is"
                  " declared Protect-2 or higher, not declared, or invalid);"
                  " pezate does not apply changes here")
FIRST = {RB: ("rolled-back-refusal", RB_FIX, "rolled-back-fix"),
         OUTSIDE: ("boot-outside-refusal", OUTSIDE_FIX, "boot-outside-fix"),
         NEW_PKG: ("new-package-refusal", None, None),
         "pezate will not apply this plan (protection_level_not_preview).": (
             "protection-level-refusal", PL_NOT_APPLIED,
             "protection-level-not-applied")}
for c in BOOT_CODES:
    FIRST["pezate will not apply this plan (%s)." % c] = (
        "boot-config-refusal:" + c, NOT_SUPPORTED, "boot-config-not-supported")
UNKNOWN = re.compile(r"unknown refusal: ([a-z][a-z0-9_]{0,63})")
out = ["planner-said:refusal-read"]
for i, line in enumerate(lines):
    if line in FIRST:
        mark, nxt, nmark = FIRST[line]
        out.append("planner-said:" + mark)
        if nxt is not None and i + 1 < len(lines) and lines[i + 1] == nxt:
            out.append("planner-said:" + nmark)
    m = UNKNOWN.fullmatch(line)
    if m:
        out.append("planner-said:unknown-refusal:" + m.group(1))
    if line == "unknown refusal: (code not shown)":
        out.append("planner-said:unknown-refusal:code-not-shown")
out.append("planner-said:queue-full-line="
           + ("present" if QUEUE_FULL in lines else "absent"))
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$1" path-present "$k"
    done < "$OUT/refusal-lines-$1.txt"
}

# One field of `pezate status <plan_id> --json`, or empty.
plan_field() {
    pezate status "$PLAN_ID" --json 2>/dev/null |
        python3 -I -c 'import json,sys; v=json.load(sys.stdin).get(sys.argv[1]); print("" if v is None else v)' "$1" 2>/dev/null || true
}

record_phase() {
    name=$1
    observe phase "$name" state "$2"
    r=$(plan_field reason)
    [ -z "$r" ] || observe phase "$name" reason "$r"
    # Which subvolume boots next: lets the results show whether a failed
    # rollback still changed it.
    sv=""
    if b=$(btrfs_bin); then
        sv=$("$b" subvolume get-default / 2>/dev/null | sed -n 's/^ID \([0-9]*\).*/\1/p')
    fi
    [ -z "$sv" ] || observe phase "$name" default-subvolume "$sv"
    record_subvol "$name"
    record_swap "$name"
    record_boot "$name"
    record_esp_boot "$name"
    pkg=$(conf TARGET_PACKAGE)
    observe phase "$name" package "$pkg" "$(installed_version "$pkg")"
    # WATCH_PACKAGES: more packages whose versions are recorded, such as a
    # dependency the update brings in (v02).
    for w in $(conf_opt WATCH_PACKAGES | tr ':' ' '); do
        observe phase "$name" package "$w" "$(installed_version "$w")"
    done
    # WATCH_PATHS: colon-separated paths recorded when present (v03).
    for w in $(conf_opt WATCH_PATHS | tr ':' ' '); do
        if [ -e "$w" ] || [ -L "$w" ]; then
            observe phase "$name" path-present "$w"
        fi
    done
    record_watch "$name"
    # TARGET_UNIT is optional: synthetic packages have no unit.
    unit=$(conf_opt TARGET_UNIT)
    if [ -n "$unit" ] && systemctl is-active --quiet "$unit"; then
        observe phase "$name" unit-active "$unit"
    fi
    copy_logs
    # What the root rollback helper ran and said, for when a rollback fails.
    journalctl -u 'pezate-rollback@*' --no-pager -o short-iso \
        > "$OUT/rollback-journal-$name.txt" 2>&1 || true
    record_state_marks "$name"
    record_exec_marks "$name"
    record_pin_marks "$name"
    record_landing_marks "$name"
    record_snapshot_root_probe "$name"
    record_rolled_back_marks "$name"
    record_protection_marks "$name"
    record_attention_marks "$name"
}

phase_run() {
    [ ! -e "$OUT/submit-refused" ] || return 0
    [ ! -e "$OUT/approve-refused" ] || return 0
    waited=0
    while :; do
        s=$(plan_state)
        case $s in
            done | rolled_back | awaiting_reboot | needs_attention | invalid | rejected | expired)
                break ;;
        esac
        [ "$waited" -lt "$STATE_TIMEOUT" ] || infra "plan stayed in state $s"
        sleep 5
        waited=$((waited + 5))
    done
    record_phase "after_run$SUF" "$s"
    lost_found_after_run "after_run$SUF" "$s"
    if [ "$s" = awaiting_reboot ] && [ "$(conf NEEDS_REBOOT)" = yes ]; then
        before_reboot
        keep_out
        exit 10
    fi
}

# BEFORE_REBOOT: change the machine while the plan is
# awaiting_reboot, after the switch and before the reboot, as an update
# outside pezate (unattended-upgrades) can. Records before_reboot.
#   install-kernel-like  apt-get install the kernel-like package that
#                        SYNTH_KERNEL_LIKE=offer put in the repository
#   set-default-top-snapshot  (s95, form A only) make a writable
#                        snapshot of the top level, /pezate-test-other-default,
#                        and set it as the default subvolume by hand, after
#                        the rollback switched it; its ID goes to
#                        other-default-id.txt (marker
#                        before-reboot:other-default-set)
#   rewrite-grubenv      change only GRUB's environment block
#                        /boot/grub/grubenv, which the executor's look at
#                        /boot leaves out (before_reboot_rewrite_grubenv);
#                        after the status is recorded the key is unset
#                        and the block put back byte for byte, so the
#                        reboot reads the block it would have read
#                        (before_reboot_restore_grubenv)
#   boot-acl-check       change nothing: SYNTH_BOOT_ACL=deny-search's
#                        postinst made the executor's look at /boot fail
#                        before the switch. Records that the entry and
#                        the mode are as the postinst left them, and the
#                        executor's record of the failed look
#                        (before_reboot_boot_acl_check); after the
#                        status is recorded the entry is removed
#                        (before_reboot_boot_acl_remove)
#   lost-found-check     change nothing: BOOT_LOST_FOUND's lost+found and
#                        the plan's looks (lost_found_check); after the
#                        status is recorded lost+found is put back as
#                        prepare found it (lost_found_restore)
#   tombstone-check      change nothing: the facts of the rollback with the
#                        tombstone directory removed (tdir_facts in
#                        lib/tombstone_dir_guest.sh)
# BEFORE_REBOOT_WAIT (seconds, default 60) is how long the executor gets
# to notice before the status is recorded. With BEFORE_REBOOT_WAIT_FOR=<code>
# it is the longest wait instead: every 15 seconds the guest looks for
# <code> among the warnings of pezate status --json or as an event kind
# in the executor's audit log, and stops waiting once either is there
# (before_reboot_wait_for).
before_reboot() {
    t=$(conf_opt BEFORE_REBOOT)
    [ -n "$t" ] || return 0
    case $t in
        install-kernel-like)
            DEBIAN_FRONTEND=noninteractive apt-get install -y "$SYNTH_KERNEL_LIKE_NAME" \
                > "$OUT/before-reboot.txt" 2>&1 ||
                infra "cannot install $SYNTH_KERNEL_LIKE_NAME before the reboot" ;;
        set-default-top-snapshot) before_reboot_set_default ;;
        rewrite-grubenv) before_reboot_rewrite_grubenv ;;
        boot-acl-check) before_reboot_boot_acl_check ;;
        lost-found-check) lost_found_check before_reboot ;;
        tombstone-check) tdir_facts before_reboot ;;
        *) infra "unknown BEFORE_REBOOT: $t" ;;
    esac
    w=$(conf_opt BEFORE_REBOOT_WAIT)
    w=${w:-60}
    case $w in '' | *[!0-9]*) infra "BEFORE_REBOOT_WAIT is not a number of seconds: $w" ;; esac
    if [ -n "$(conf_opt BEFORE_REBOOT_WAIT_FOR)" ]; then
        before_reboot_wait_for "$(conf_opt BEFORE_REBOOT_WAIT_FOR)" "$w"
    else
        sleep "$w"
    fi
    observe phase before_reboot path-present "before-reboot:$t"
    record_status_warnings before_reboot status-before-reboot.json
    record_phase before_reboot "$(plan_state)"
    [ "$t" != rewrite-grubenv ] || before_reboot_restore_grubenv
    [ "$t" != boot-acl-check ] || before_reboot_boot_acl_remove
    [ "$t" != lost-found-check ] || lost_found_restore before_reboot
}

# before_reboot_boot_acl_check (BEFORE_REBOOT=boot-acl-check). Markers
# in before_reboot:
#   boot-acl:entry-present | boot-acl:entry-absent
#                          user:pezate-exec:<SYNTH_BOOT_ACL_PERM> on
#                          SYNTH_BOOT_ACL_DIR (by default --x on /boot)
#   boot-acl:mode=<octal>  the directory's mode (755 expected)
#   boot-inventory:at-switch-unavailable=<code> | boot-inventory:at-switch-unavailable-none
#                          the plan's boot_inventory_at_switch_unavailable
#                          in the executor's state
#   boot-watch-unavailable:<n>:unavailable=<true|false>:code=<code|none>
#                          each boot_watch_unavailable event of the
#                          executor's audit log, in order from 1
#   boot-inventory:after-vs-step0=<same|differs|none>
#   boot-inventory:at-switch-vs-after=<same|differs|none>
#                          the plan's looks compared (none: one of the two
#                          is missing)
#   boot-inventory:after-partial=<true|false>
#   boot-inventory:at-switch-partial=<true|false>
#                          the plan's boot_inventory_after_partial and
#                          boot_inventory_at_switch_partial (absent counts
#                          as false)
# and the BOOT_UNREADABLE_MARKS markers (boot_unreadable_marks).
before_reboot_boot_acl_check() {
    synth_boot_acl_conf
    a=$SYNTH_BOOT_ACL_DIR
    [ -d "$a" ] || infra "boot-acl-check: no $a (SYNTH_BOOT_ACL=deny-search)"
    boot_acl show "$a" > "$OUT/boot-acl-before-reboot.txt" 2>&1 || true
    if grep -q -x -e "user:pezate-exec:$SYNTH_BOOT_ACL_PERM" "$OUT/boot-acl-before-reboot.txt"; then
        observe phase before_reboot path-present boot-acl:entry-present
    else
        observe phase before_reboot path-present boot-acl:entry-absent
    fi
    m=$(stat -c %a -- "$a")
    case $m in '' | *[!0-7]*) m=unknown ;; esac
    observe phase before_reboot path-present "boot-acl:mode=$m"
    python3 -I - /var/lib/pezate-exec/state.json /var/log/pezate-exec/audit.jsonl "$PLAN_ID" <<'PY' |
import json, re, sys
ok = re.compile(r"^[a-z_]{1,64}$")
def clean(v):
    return v if isinstance(v, str) and ok.match(v) else "none"
code = None
entry = {}
try:
    outer = json.load(open(sys.argv[1]))
    inner = outer.get("exec")
    if isinstance(inner, str):
        inner = json.loads(inner)
    for e in (inner or {}).get("plans") or []:
        if (e.get("proc") or {}).get("plan_id") == sys.argv[3]:
            code = e.get("boot_inventory_at_switch_unavailable")
            entry = e
except (OSError, ValueError, AttributeError):
    pass
if code is None:
    print("boot-inventory:at-switch-unavailable-none")
else:
    print("boot-inventory:at-switch-unavailable=" + clean(code))
def cmp(a, b):
    a, b = entry.get(a), entry.get(b)
    if not isinstance(a, str) or not isinstance(b, str):
        return "none"
    return "same" if a == b else "differs"
print("boot-inventory:after-vs-step0=" + cmp("boot_inventory_after", "boot_inventory"))
print("boot-inventory:at-switch-vs-after=" + cmp("boot_inventory_at_switch", "boot_inventory_after"))
for k, name in (("boot_inventory_after_partial", "after-partial"),
                ("boot_inventory_at_switch_partial", "at-switch-partial")):
    print("boot-inventory:%s=%s" % (name, "true" if entry.get(k) is True else "false"))
n = 0
try:
    for line in open(sys.argv[2]):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("event") != "boot_watch_unavailable":
            continue
        d = ev.get("data") or {}
        n += 1
        u = d.get("unavailable")
        u = "true" if u is True else "false" if u is False else "none"
        print("boot-watch-unavailable:%d:unavailable=%s:code=%s" % (n, u, clean(d.get("code"))))
except OSError:
    pass
PY
    while read -r m; do
        observe phase before_reboot path-present "$m"
    done
    boot_unreadable_marks before_reboot
}

# before_reboot_boot_acl_remove: after the status is recorded and before
# the reboot, remove every extended ACL entry from SYNTH_BOOT_ACL_DIR
# (/boot unless the case names another; setfacl -b), so the reboot sees /boot as prepare left it. Marker in
# before_reboot: boot-acl:removed. A removal that fails stops the run
# (infra) before the reboot.
before_reboot_boot_acl_remove() {
    synth_boot_acl_conf
    a=$SYNTH_BOOT_ACL_DIR
    boot_acl clear "$a" >> "$OUT/boot-acl-before-reboot.txt" 2>&1 ||
        infra "boot-acl-check: cannot remove the ACL entry"
    ! boot_acl show "$a" 2>/dev/null | grep -q '^user:pezate-exec:' ||
        infra "boot-acl-check: the ACL entry is still there"
    [ "$(stat -c '%a %U %G' -- "$a")" = '755 root root' ] ||
        infra "boot-acl-check: $a is not 0755 root:root"
    observe phase before_reboot path-present boot-acl:removed
}

# BEFORE_REBOOT=rewrite-grubenv. GRUB's environment block is a 1024-byte
# file (the GNU GRUB manual, "Environment block"; grub-editenv(1)): the
# header line "# GRUB Environment Block", key=value lines, and '#' to the
# end. The block is copied aside with its mode, owner and times
# (cp -p, to $GRUBENV_SAVE), then the key pezate_probe=1 is set with
# grub-editenv, the program the manual names for editing the block.
# Without grub-editenv the key is written in place of the first bytes of
# the '#' padding, so the block keeps its 1024 bytes and its other lines,
# and the file is replaced with the same mode. A host without a block
# gets one from grub-editenv create (removed again by the restore).
# Markers in before_reboot:
#   grubenv:was-present | grubenv:was-absent
#   grubenv:set-by-grub-editenv | grubenv:set-same-length
#   grubenv:changed            the bytes differ from the saved copy
GRUBENV=/boot/grub/grubenv
GRUBENV_SAVE=$BASE/grubenv.orig
before_reboot_rewrite_grubenv() {
    ge=$(command -v grub-editenv 2>/dev/null) || ge=""
    rm -f "$GRUBENV_SAVE" "$GRUBENV_SAVE.absent"
    if [ -L "$GRUBENV" ]; then
        infra "rewrite-grubenv: $GRUBENV is a link"
    elif [ -f "$GRUBENV" ]; then
        cp -p -- "$GRUBENV" "$GRUBENV_SAVE" || infra "rewrite-grubenv: cannot copy $GRUBENV aside"
        cmp -s "$GRUBENV" "$GRUBENV_SAVE" || infra "rewrite-grubenv: the copy differs"
        stat -c '%a %u %g %s' -- "$GRUBENV" > "$OUT/grubenv-before.txt"
        observe phase before_reboot path-present grubenv:was-present
    elif [ -e "$GRUBENV" ]; then
        infra "rewrite-grubenv: $GRUBENV is not a regular file"
    else
        [ -n "$ge" ] || infra "rewrite-grubenv: no $GRUBENV and no grub-editenv to make one"
        : > "$GRUBENV_SAVE.absent"
        observe phase before_reboot path-present grubenv:was-absent
        "$ge" "$GRUBENV" create > "$OUT/before-reboot.txt" 2>&1 ||
            infra "rewrite-grubenv: grub-editenv create failed"
        # The block made here is what is compared and put back below.
        cp -p -- "$GRUBENV" "$GRUBENV_SAVE" || infra "rewrite-grubenv: cannot copy $GRUBENV aside"
    fi
    if [ -n "$ge" ]; then
        "$ge" "$GRUBENV" set pezate_probe=1 >> "$OUT/before-reboot.txt" 2>&1 ||
            infra "rewrite-grubenv: grub-editenv set failed"
        "$ge" "$GRUBENV" list > "$OUT/grubenv-list.txt" 2>&1 || true
        grep -qx 'pezate_probe=1' "$OUT/grubenv-list.txt" ||
            infra "rewrite-grubenv: grub-editenv list does not show the key"
        observe phase before_reboot path-present grubenv:set-by-grub-editenv
    else
        python3 -I - "$GRUBENV" <<'PY' >> "$OUT/before-reboot.txt" 2>&1 || infra "rewrite-grubenv: cannot set the key"
import os, sys
p = sys.argv[1]
head = b"# GRUB Environment Block\n"
size = 1024
key = b"pezate_probe=1\n"
b = open(p, "rb").read()
if len(b) != size or not b.startswith(head):
    sys.exit("grubenv is not a %d-byte block" % size)
cut = b.rfind(b"\n") + 1
pad = b[cut:]
if pad.strip(b"#") or len(pad) < len(key):
    sys.exit("grubenv has no room in its '#' padding")
new = b[:cut] + key + pad[len(key):]
assert len(new) == size
st = os.stat(p)
tmp = p + ".pezate-scenario"
with open(tmp, "wb") as f:
    f.write(new)
    f.flush()
    os.fsync(f.fileno())
os.chown(tmp, st.st_uid, st.st_gid)
os.chmod(tmp, st.st_mode & 0o7777)
os.replace(tmp, p)
if open(p, "rb").read() != new:
    sys.exit("grubenv was not written as meant")
print("grubenv: key written in the padding")
PY
        observe phase before_reboot path-present grubenv:set-same-length
    fi
    cmp -s "$GRUBENV" "$GRUBENV_SAVE" && infra "rewrite-grubenv: the block did not change"
    observe phase before_reboot path-present grubenv:changed
}

# before_reboot_restore_grubenv: after the status is recorded and before
# the reboot, unset the key (grub-editenv unset, when there) and copy the
# saved block back over the file with cp -p (bytes, mode, owner, times),
# or remove the block when there was none. Markers in before_reboot:
#   grubenv:unset-by-grub-editenv   (when grub-editenv is there)
#   grubenv:restored           same bytes and mode as the saved copy,
#                              or absent again
#   grubenv:boot-tree-same-as-prepare | grubenv:boot-tree-changed-since-prepare
#                              the test's own look at /boot (BOOT_MARKS)
#                              after the restore
# A restore that fails stops the run (infra) before the reboot.
before_reboot_restore_grubenv() {
    ge=$(command -v grub-editenv 2>/dev/null) || ge=""
    if [ -n "$ge" ]; then
        "$ge" "$GRUBENV" unset pezate_probe >> "$OUT/before-reboot.txt" 2>&1 ||
            infra "rewrite-grubenv: grub-editenv unset failed"
        observe phase before_reboot path-present grubenv:unset-by-grub-editenv
    fi
    if [ -e "$GRUBENV_SAVE.absent" ]; then
        rm -f -- "$GRUBENV" || infra "rewrite-grubenv: cannot remove the block made for the case"
        [ ! -e "$GRUBENV" ] || infra "rewrite-grubenv: the block is still there"
        rm -f -- "$GRUBENV_SAVE.absent"
    else
        cp -p -- "$GRUBENV_SAVE" "$GRUBENV" || infra "rewrite-grubenv: cannot copy the block back"
        sync
        cmp -s "$GRUBENV" "$GRUBENV_SAVE" || infra "rewrite-grubenv: the block differs from the saved copy"
        [ "$(stat -c '%a %u %g' -- "$GRUBENV")" = "$(stat -c '%a %u %g' -- "$GRUBENV_SAVE")" ] ||
            infra "rewrite-grubenv: the block's mode or owner differs from the saved copy"
    fi
    rm -f -- "$GRUBENV_SAVE"
    observe phase before_reboot path-present grubenv:restored
    if [ "$(conf_opt BOOT_MARKS)" = yes ] && [ -f "$OUT/boot-prepare.tree" ]; then
        boot_summary "$OUT/boot-restored"
        if cmp -s "$OUT/boot-prepare.tree" "$OUT/boot-restored.tree"; then
            observe phase before_reboot path-present grubenv:boot-tree-same-as-prepare
        else
            observe phase before_reboot path-present grubenv:boot-tree-changed-since-prepare
        fi
    fi
}

# before_reboot_wait_for <code> <max seconds>: wait, polling every 15
# seconds, until <code> is a warning of pezate status --json or an event
# kind in the executor's audit log, at most <max> seconds. Markers in
# before_reboot:
#   audit-seen:<code>        the event is in the audit log
#   waited:<=<max>           either was seen within <max> seconds
#   waited:timed-out         neither was seen in time
#   waited-secs:<n>          seconds waited (multiples of 15)
#   boot-inventory:at-switch-recorded | boot-inventory:at-switch-missing
#                            the change to awaiting_reboot carried the
#                            executor's look at /boot right after the
#                            switch (boot_inventory_at_switch); without
#                            it there is nothing to watch against
# The status warning itself is recorded by record_status_warnings.
before_reboot_wait_for() {
    case $1 in '' | *[!a-z_]*) infra "BEFORE_REBOOT_WAIT_FOR: bad code: $1" ;; esac
    lf=/var/log/pezate-exec/audit.jsonl
    waited=0
    seen=no
    while :; do
        if pezate status --json 2>/dev/null | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
sys.exit(0 if sys.argv[1] in (d.get("warnings") or []) else 1)' "$1"; then
            seen=yes
        fi
        if [ -f "$lf" ] && audit_has_event "$lf" "$1"; then
            seen=yes
        fi
        [ "$seen" = no ] || break
        [ "$waited" -lt "$2" ] || break
        sleep 15
        waited=$((waited + 15))
    done
    if [ -f "$lf" ] && audit_has_event "$lf" "$1"; then
        observe phase before_reboot path-present "audit-seen:$1"
    fi
    if [ "$seen" = yes ]; then
        observe phase before_reboot path-present "waited:<=$2"
    else
        observe phase before_reboot path-present waited:timed-out
    fi
    observe phase before_reboot path-present "waited-secs:$waited"
    if [ -f "$lf" ]; then
        a=$(python3 -I -c '
import json, sys
last = None
for line in open(sys.argv[1]):
    if not line.strip():
        continue
    try:
        e = json.loads(line)
    except ValueError:
        continue
    d = e.get("data") or {}
    if e.get("event") == "state_changed" and d.get("to") == "awaiting_reboot":
        last = "recorded" if isinstance(d.get("boot_inventory_at_switch"), str) else "missing"
print(last or "")' "$lf" 2>/dev/null) || a=""
        [ -z "$a" ] || observe phase before_reboot path-present "boot-inventory:at-switch-$a"
    fi
}

# audit_has_event <log> <kind>: the log holds an event of that kind.
audit_has_event() {
    python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    if not line.strip():
        continue
    try:
        if json.loads(line).get("event") == sys.argv[2]:
            sys.exit(0)
    except ValueError:
        continue
sys.exit(1)' "$1" "$2" 2>/dev/null
}

OTHER_DEFAULT=/pezate-test-other-default
before_reboot_set_default() {
    b=$(btrfs_bin) || infra "set-default-top-snapshot: no btrfs program"
    rinfo=$(awk '$5 == "/" && / - btrfs /' /proc/self/mountinfo | tail -n 1)
    case $rinfo in
        *subvolid=5,* | *subvolid=5) ;;
        *) infra "set-default-top-snapshot: / is not the btrfs top level (form A only)" ;;
    esac
    [ ! -e "$OTHER_DEFAULT" ] || infra "set-default-top-snapshot: $OTHER_DEFAULT exists already"
    "$b" subvolume snapshot / "$OTHER_DEFAULT" >> "$OUT/before-reboot.txt" 2>&1 ||
        infra "set-default-top-snapshot: cannot snapshot the top level"
    oid=$("$b" subvolume show "$OTHER_DEFAULT" 2>/dev/null |
        sed -n 's/^[[:space:]]*Subvolume ID:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p' | head -n 1)
    [ -n "$oid" ] || infra "set-default-top-snapshot: no subvolume ID for $OTHER_DEFAULT"
    "$b" subvolume set-default "$oid" / >> "$OUT/before-reboot.txt" 2>&1 ||
        infra "set-default-top-snapshot: cannot set the default"
    gd=$("$b" subvolume get-default / 2>/dev/null | sed -n 's/^ID \([0-9][0-9]*\) .*/\1/p')
    [ "$gd" = "$oid" ] || infra "set-default-top-snapshot: the default is $gd, not $oid"
    printf '%s\n' "$oid" > "$OUT/other-default-id.txt"
    observe phase before_reboot path-present before-reboot:other-default-set
}

# LANDING_MARKS=yes (s95): what the post-rollback landing check is
# compared with (pezate-exec lib.rs check_logged, check_landing), read
# by the test itself, in every record_phase:
#   landing:rollback-result=<code>   the last rollback_result in the live log
#   landing:new-default-id-recorded | landing:new-default-id-missing
#                       its new_default_id
#   landing:state-target-matches-log | ...-differs-from-log | ...-missing
#   landing:state-target-id-matches-log | ...-differs-from-log | ...-missing
#                       the state's rollback_target and rollback_target_id
#                       for the plan, against that event
#   landing:root-subvolid-top-level   / is subvolid 5 in this boot
#   landing:subvolid-matches-new-default-id |
#   landing:subvolid-differs-from-new-default-id
#                       the subvolid= of / in /proc/self/mountinfo
#   landing:root-is-other-default    / is the subvolume BEFORE_REBOOT
#                       set-default-top-snapshot made
#   landing:position-default=<n|none|other>, landing:position-booted=...,
#   landing:position-code=<code>     the last snapshot_position line
#   log-chain:ok | log-chain:broken  the full live log's hash chain, as
#                       verdict.py checks it (needed when copy_logs leaves
#                       lines out)
#   log:mib=<n>, log:files=<n>       the live log's size, the number of
#                       *.jsonl files in /var/log/pezate-exec
#   restore-started-secs=<n>, restore-secs=<n>, landing-secs=<n>,
#   restore:measured    whole seconds from the executor's process start
#                       in this boot (systemd ExecMainStartTimestampMonotonic)
#                       to the ts of the last restore_started, the last
#                       daemon_start and the first state_changed to
#                       rolled_back or needs_attention after it (the log's
#                       ts has whole seconds, so each is within 1 s);
#                       only for lines after that start
# The executor's journal with precise times goes to
# exec-journal-precise-<phase>.txt, the markers to landing-<phase>.txt.
record_landing_marks() {
    [ "$(conf_opt LANDING_MARKS)" = yes ] || return 0
    sp=$1
    journalctl -b --no-pager -o short-iso-precise -u pezated-exec.service \
        > "$OUT/exec-journal-precise-$sp.txt" 2>&1 || true
    mono=$(systemctl show -p ExecMainStartTimestampMonotonic --value pezated-exec.service 2>/dev/null || true)
    python3 -I - "$PLAN_ID" "$OUT/other-default-id.txt" "${mono:-}" <<'PY' > "$OUT/landing-$sp.txt" || infra "cannot read the landing facts"
import calendar, hashlib, json, os, re, sys, time
plan_id, other_file, mono = sys.argv[1:4]
LOG_DIR = "/var/log/pezate-exec"
LOG = LOG_DIR + "/audit.jsonl"
out = []
tok = re.compile(r"[A-Za-z0-9_]+")
keep = {"rollback_result", "snapshot_position", "restore_started", "daemon_start", "state_changed"}
events = []
chain = None
try:
    prev, n, chain = None, 0, True
    with open(LOG, "rb") as f:
        for raw in f:
            if not raw.strip():
                continue
            j = json.loads(raw)
            have = j.pop("hash", None)
            canon = json.dumps(j, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            want = "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()
            if have != want or j.get("seq") != n or (prev is not None and j.get("prev") != prev):
                chain = False
            prev, n = have, n + 1
            if j.get("event") in keep:
                d = j.get("data")
                events.append((j.get("event"), d if isinstance(d, dict) else {}, j.get("ts")))
    if n == 0:
        chain = False
    out.append("log-chain:" + ("ok" if chain else "broken"))
    out.append("log:mib=%d" % (os.stat(LOG).st_size // 1048576))
except (OSError, ValueError, AttributeError):
    events = []
    out.append("log-chain:broken")
try:
    out.append("log:files=%d" % len([x for x in os.listdir(LOG_DIR) if x.endswith(".jsonl")]))
except OSError:
    pass
# The last rollback_result.
rr = None
for ev, d, ts in events:
    if ev == "rollback_result":
        rr = d
nd = nd_id = None
if rr is not None:
    if tok.fullmatch(str(rr.get("code"))):
        out.append("landing:rollback-result=%s" % rr.get("code"))
    nd, nd_id = rr.get("new_default"), rr.get("new_default_id")
    if isinstance(nd_id, int) and not isinstance(nd_id, bool):
        out.append("landing:new-default-id-recorded")
    else:
        nd_id = None
        out.append("landing:new-default-id-missing")
# What the state recorded for the plan.
entry = None
try:
    outer = json.load(open("/var/lib/pezate-exec/state.json"))
    inner = outer.get("exec")
    if isinstance(inner, str):
        inner = json.loads(inner)
    for e in (inner or {}).get("plans") or []:
        if (e.get("proc") or {}).get("plan_id") == plan_id:
            entry = e
except (OSError, ValueError, AttributeError):
    pass
if entry is not None and rr is not None:
    t, tid = entry.get("rollback_target"), entry.get("rollback_target_id")
    if t is None:
        out.append("landing:state-target-missing")
    else:
        out.append("landing:state-target-%s-log" % ("matches" if str(t) == str(nd) else "differs-from"))
    if tid is None:
        out.append("landing:state-target-id-missing")
    else:
        out.append("landing:state-target-id-%s-log" % ("matches" if tid == nd_id else "differs-from"))
# / in this boot's mount table: the last btrfs line for /.
root_id = None
for line in open("/proc/self/mountinfo"):
    f = line.split()
    if len(f) < 5 or f[4] != "/" or " - " not in line:
        continue
    after = line.split(" - ", 1)[1].split()
    if len(after) < 3 or after[0] != "btrfs":
        continue
    opts = dict(o.split("=", 1) for o in after[2].split(",") if "=" in o)
    if opts.get("subvolid", "").isdigit():
        root_id = int(opts["subvolid"])
if root_id == 5:
    out.append("landing:root-subvolid-top-level")
if root_id is not None and nd_id is not None:
    out.append("landing:subvolid-%s-new-default-id" % ("matches" if root_id == nd_id else "differs-from"))
try:
    oid = int(open(other_file).read().strip())
    if root_id == oid:
        out.append("landing:root-is-other-default")
except (OSError, ValueError):
    pass
# The last snapshot_position line.
pos = None
for ev, d, ts in events:
    if ev == "snapshot_position":
        pos = d
if pos is not None:
    for k in ("default", "booted"):
        if k + "_hash" in pos:
            out.append("landing:position-%s=other" % k)
        elif pos.get(k) is None:
            if k in pos:
                out.append("landing:position-%s=none" % k)
        elif tok.fullmatch(str(pos.get(k))):
            out.append("landing:position-%s=%s" % (k, pos.get(k)))
    if "code" in pos and tok.fullmatch(str(pos.get("code"))):
        out.append("landing:position-code=%s" % pos.get("code"))
# Times since the executor's process start in this boot.
def epoch(ts):
    try:
        return calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None
if mono.isdigit() and mono != "0":
    start = int(time.time() - (time.clock_gettime(time.CLOCK_MONOTONIC) - int(mono) / 1e6))
    after = [(ev, d, epoch(ts)) for ev, d, ts in events]
    after = [x for x in after if x[2] is not None and x[2] >= start]
    last = {}
    for ev, d, e in after:
        if ev in ("restore_started", "daemon_start"):
            last[ev] = e
    if "restore_started" in last:
        out.append("restore-started-secs=%d" % (last["restore_started"] - start))
    if "daemon_start" in last:
        out.append("restore-secs=%d" % (last["daemon_start"] - start))
        out.append("restore:measured")
    for ev, d, e in after:
        if ev == "state_changed" and d.get("to") in ("rolled_back", "needs_attention"):
            out.append("landing-secs=%d" % (e - start))
            break
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$sp" path-present "$k"
    done < "$OUT/landing-$sp.txt"
}

# SNAPSHOT_ROOT_PROBE=yes (h19): facts about a root that runs from a
# snapper snapshot, after one rollback on form A (ub24-btrfs-top), for a
# one-shot root unit that would mount the btrfs top level read-only in a
# private mount namespace and read the boot configuration there. Runs in
# record_phase for after_reboot phases only. Facts are recorded, not
# judged. Nothing is written to the top level: every mount of it is
# read-only, inside a transient unit's own mount namespace, below a
# TemporaryFileSystem= at /run/pezate-probe, and only stat(1) and test(1)
# look at it. Written from systemd.exec(5), systemd.resource-control(5),
# systemd-run(1), findmnt(8) and btrfs-subvolume(8).
# Markers (probe:...):
#   root-is-snapshot | root-not-snapshot   subvol= of / has the form
#                       /.snapshots/<n>/snapshot and subvolid= is not 5
#   root-subvolid=<n>, root-dev-kind=mapper|plain
#   dev-major=<n>|unknown, dev-class=<name>|unknown   the major number of
#                       the device of / (sysfs dev) and its name in the
#                       "Block devices:" part of /proc/devices
#   dev-class-other=<name>|none   the class used by devpolicy-class-other
#   disk-bus-seen=virtio-blk|scsi|nvme|other   from the device name
#                       (vd*, sd*, nvme*)
#   mount-top-<kind>:ok|fail|timeout  a transient unit (root, PrivateMounts,
#                       TemporaryFileSystem=/run/pezate-probe) ran
#                       mount -o ro,subvolid=5,nosuid,nodev,noexec on the
#                       btrfs device of /. Kinds:
#     baseline          no PrivateDevices=
#     devpolicy-closed  no PrivateDevices=, DevicePolicy=closed,
#                       DeviceAllow=<dev> r (the host's /dev)
#     devpolicy-class   as devpolicy-closed, but DeviceAllow=block-<name> r
#                       with <name> the block class of the device's major
#                       in /proc/devices (a class, not a path); :skipped
#                       when the class is unknown
#     devpolicy-class-other  as devpolicy-class with another block class
#                       only (sd, or virtblk when the disk is sd, else
#                       another name from /proc/devices): expected to fail
#     r                 PrivateDevices=yes, DeviceAllow=<dev> r
#     rw                PrivateDevices=yes, DeviceAllow=<dev> rw
#     r-bind            as r, with BindReadOnlyPaths=<dev> (the node in
#                       the private /dev)
#     no-deviceallow    PrivateDevices=yes only (the control)
#   mount-top-<kind>:dev-node=present|missing   the node, inside the unit
#   mount-top-<kind>:inner-mountinfo=present|absent  the unit's own table
#   mount-top-<kind>:umount=ok|fail
#   top-not-in-host-mountinfo | top-in-host-mountinfo   after the units
#                       ended: no host mount at /run/pezate-probe and no
#                       host mount of the same device with root /
#   grubcfg-mode:<octal>|unread, grubcfg-owner:<user>:<group>,
#   grubcfg-type:regular|other   the top level's /boot/grub/grub.cfg, from
#                       the first kind that mounted it
#   top-modules-present|top-modules-missing, top-vmlinuz-present|...-missing
#                       /lib/modules/<release> and /boot/vmlinuz-<release>
#                       in the top level
#   esp-umask:<v>|none, esp-fmask:<v>|none, esp-dmask:<v>|none,
#   esp-not-mounted     options of /boot/efi (findmnt)
#   snapshots-mount:separate|same-as-root|absent, snapshots-subvol=<v>|none
#                       what is mounted at /.snapshots (findmnt;
#                       same-as-root: the same subvolid as /)
#   top-boot-kernels=<list>|none, root-boot-kernels=<list>|none
#                       vmlinuz-* and initrd.img-* in the top level's
#                       /boot (from the first kind that mounted it) and
#                       in /boot of the running root, comma-separated
#   top-boot-matches-root-boot | top-boot-differs-root-boot |
#   top-boot-unread     names and sizes (a link counts by name only)
#   snap-grubcfg-mode:<octal>|missing   /boot/grub/grub.cfg seen from /
#   get-default-root:ok|fail, get-default-root-id=<n>,
#   get-default-root-path=<p>, get-default-matches-root-subvolid |
#   get-default-differs-from-root-subvolid
#   get-default-unpriv:ok|fail   the same as nobody (runuser)
#   invocationid-subject:<user>, invocationid-unit:<unit>,
#   invocationid-unpriv:ok|denied|empty|differs   InvocationID of the unit
#                       read with busctl get-property as pezate-exec (or
#                       nobody), against the value root reads
#   kernel-release=<r>, modules-present|modules-missing   on /
#   done
# Raw outputs: probe-*.txt in the results.
SNAPROOT_DIR=/run/pezate-probe
SNAPROOT_PATH=/usr/sbin:/usr/bin:/sbin:/bin

snaproot_mark() { observe phase "$SR_PHASE" path-present "probe:$1"; }
snaproot_clean() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._/:=+-' | cut -c 1-120; }

# The command run inside each transient unit: $1 the device, $2 the
# running release. Prints key=value lines only.
snaproot_inner() {
    cat > "$BASE/probe-inner.sh" <<'EOF'
dev=$1
rel=$2
top=/run/pezate-probe/top
echo "uid=$(id -u)"
if [ -b "$dev" ]; then echo dev-node=present; else echo dev-node=missing; fi
mkdir -p "$top" || { echo mount=fail; echo mount-error=mkdir; exit 0; }
if err=$(mount -o ro,subvolid=5,nosuid,nodev,noexec "$dev" "$top" 2>&1); then
    echo mount=ok
else
    echo mount=fail
    printf 'mount-error=%s\n' "$(printf '%s' "$err" | tr -c ' -~' ' ' | cut -c 1-300)"
    exit 0
fi
if awk -v t="$top" '$5 == t { f = 1 } END { exit !f }' /proc/self/mountinfo; then
    echo inner-mountinfo=present
else
    echo inner-mountinfo=absent
fi
g=$top/boot/grub/grub.cfg
if [ -e "$g" ] || [ -L "$g" ]; then
    printf 'grubcfg=%s\n' "$(stat -c '%a %U %G %F' "$g")"
else
    echo grubcfg=missing
fi
if [ -d "$top/lib/modules/$rel" ]; then echo top-modules=present; else echo top-modules=missing; fi
if [ -e "$top/boot/vmlinuz-$rel" ]; then echo top-vmlinuz=present; else echo top-vmlinuz=missing; fi
for b in "$top"/boot/vmlinuz-* "$top"/boot/initrd.img-*; do
    if [ -L "$b" ]; then
        printf 'top-boot=%s link\n' "${b##*/}"
    elif [ -f "$b" ]; then
        printf 'top-boot=%s %s\n' "${b##*/}" "$(stat -c %s "$b")"
    fi
done
echo top-boot-listed=yes
if umount "$top"; then echo umount=ok; else echo umount=fail; fi
EOF
    chmod 0700 "$BASE/probe-inner.sh"
}

snaproot_try() {
    kind=$1
    shift
    f=$OUT/probe-mount-top-$kind.txt
    rc=0
    timeout -k 5 90 env -i PATH="$SNAPROOT_PATH" LANG=C \
        systemd-run --system --no-ask-password --quiet --wait --pipe --collect \
        --unit="pezate-probe-top-$kind.service" \
        --property=PrivateMounts=yes \
        --property="TemporaryFileSystem=$SNAPROOT_DIR:mode=0700" \
        --property=PrivateNetwork=yes \
        --property=RuntimeMaxSec=60 \
        "$@" /bin/sh "$BASE/probe-inner.sh" "$SR_DEV" "$SR_REL" \
        < /dev/null > "$f" 2>&1 || rc=$?
    printf 'rc=%s\n' "$rc" >> "$f"
    case $rc in 124 | 137) snaproot_mark "mount-top-$kind:timeout" ;; esac
    if grep -qx 'mount=ok' "$f"; then
        snaproot_mark "mount-top-$kind:ok"
    else
        [ "$rc" = 124 ] || [ "$rc" = 137 ] || snaproot_mark "mount-top-$kind:fail"
    fi
    for k in dev-node inner-mountinfo umount; do
        v=$(sed -n "s/^$k=//p" "$f" | head -n 1)
        [ -z "$v" ] || snaproot_mark "mount-top-$kind:$k=$(snaproot_clean "$v")"
    done
    if [ -z "$SR_GRUB" ] && grep -q '^grubcfg=' "$f"; then
        SR_GRUB=$(sed -n 's/^grubcfg=//p' "$f" | head -n 1)
        SR_TOPMOD=$(sed -n 's/^top-modules=//p' "$f" | head -n 1)
        SR_TOPVML=$(sed -n 's/^top-vmlinuz=//p' "$f" | head -n 1)
        if grep -qx 'top-boot-listed=yes' "$f"; then
            sed -n 's/^top-boot=//p' "$f" | LC_ALL=C sort > "$OUT/probe-top-boot.txt"
        fi
    fi
    systemctl stop "pezate-probe-top-$kind.service" > /dev/null 2>&1 || true
    systemctl reset-failed "pezate-probe-top-$kind.service" > /dev/null 2>&1 || true
}

# ESP mount options: umask=, fmask=, dmask= of /boot/efi.
snaproot_esp() {
    findmnt -n -o SOURCE,FSTYPE,OPTIONS --mountpoint /boot/efi > "$OUT/probe-esp.txt" 2>&1 || true
    o=$(findmnt -n -o OPTIONS --mountpoint /boot/efi 2>/dev/null | head -n 1)
    if [ -z "$o" ]; then
        snaproot_mark esp-not-mounted
        return 0
    fi
    for k in umask fmask dmask; do
        v=$(printf '%s\n' "$o" | tr ',' '\n' | sed -n "s/^$k=//p" | head -n 1)
        snaproot_mark "esp-$k:$(snaproot_clean "${v:-none}")"
    done
    stat -c '%a %U %G %n' /boot/efi/EFI/*/grub.cfg >> "$OUT/probe-esp.txt" 2>&1 || true
}

# btrfs subvolume get-default / as root and as nobody.
snaproot_get_default() {
    b=$(btrfs_bin) || { snaproot_mark get-default-root:fail; return 0; }
    f=$OUT/probe-get-default-root.txt
    rc=0
    timeout -k 5 30 "$b" subvolume get-default / > "$f" 2>&1 || rc=$?
    printf 'rc=%s\n' "$rc" >> "$f"
    gid=$(sed -n 's/^ID \([0-9]*\) .*/\1/p' "$f" | head -n 1)
    gpath=$(sed -n 's/^ID [0-9]* .* path //p' "$f" | head -n 1)
    if [ "$rc" = 0 ] && [ -n "$gid" ]; then
        snaproot_mark get-default-root:ok
        snaproot_mark "get-default-root-id=$gid"
        snaproot_mark "get-default-root-path=$(snaproot_clean "$gpath")"
        if [ "$gid" = "$SR_SUBVOLID" ]; then
            snaproot_mark get-default-matches-root-subvolid
        else
            snaproot_mark get-default-differs-from-root-subvolid
        fi
    else
        snaproot_mark get-default-root:fail
    fi
    f=$OUT/probe-get-default-unpriv.txt
    rc=0
    timeout -k 5 30 runuser -u nobody -- env -i PATH="$SNAPROOT_PATH" LANG=C \
        "$b" subvolume get-default / > "$f" 2>&1 || rc=$?
    printf 'rc=%s\n' "$rc" >> "$f"
    if [ "$rc" = 0 ] && grep -q '^ID [0-9]' "$f"; then
        snaproot_mark get-default-unpriv:ok
    else
        snaproot_mark get-default-unpriv:fail
    fi
}

# InvocationID of a running unit over D-Bus, as an unprivileged user.
snaproot_invocation() {
    u=nobody
    ! id pezate-exec > /dev/null 2>&1 || u=pezate-exec
    snaproot_mark "invocationid-subject:$u"
    unit=pezated-exec.service
    [ -n "$(systemctl show -p InvocationID --value "$unit" 2>/dev/null)" ] ||
        unit=systemd-journald.service
    snaproot_mark "invocationid-unit:$unit"
    f=$OUT/probe-invocationid.txt
    op=$(timeout -k 5 30 busctl --system call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager GetUnit s "$unit" 2> "$f" | sed -n 's/^o "\(.*\)"$/\1/p')
    printf 'unit=%s\nobject=%s\n' "$unit" "$op" >> "$f"
    case $op in
        /org/freedesktop/systemd1/unit/*) ;;
        *) snaproot_mark invocationid-unpriv:no-object; return 0 ;;
    esac
    case $op in *[!A-Za-z0-9/_]*) snaproot_mark invocationid-unpriv:no-object; return 0 ;; esac
    want=$(timeout -k 5 30 busctl --system get-property org.freedesktop.systemd1 "$op" \
        org.freedesktop.systemd1.Unit InvocationID 2>> "$f" || true)
    rc=0
    got=$(timeout -k 5 30 runuser -u "$u" -- env -i PATH="$SNAPROOT_PATH" LANG=C \
        busctl --system get-property org.freedesktop.systemd1 "$op" \
        org.freedesktop.systemd1.Unit InvocationID 2>> "$f") || rc=$?
    printf 'root=%s\nunpriv=%s\nunpriv-rc=%s\n' "$want" "$got" "$rc" >> "$f"
    if [ "$rc" != 0 ]; then
        snaproot_mark invocationid-unpriv:denied
    elif [ -z "$got" ]; then
        snaproot_mark invocationid-unpriv:empty
    elif [ "$got" = "$want" ]; then
        snaproot_mark invocationid-unpriv:ok
    else
        snaproot_mark invocationid-unpriv:differs
    fi
}

# Names of a kernel listing ("<name> <size|link>" lines) as one
# comma-separated marker value, or none.
snaproot_names() {
    v=$(awk '{ print $1 }' "$1" | tr -cd 'A-Za-z0-9._+\n-' | paste -s -d , -)
    printf '%s\n' "${v:-none}" | cut -c 1-400
}

# The kernels and initrds in the top level's /boot against those in /boot
# of the running root. Metadata only.
snaproot_boot_trees() {
    rb=$OUT/probe-root-boot.txt
    : > "$rb"
    for b in /boot/vmlinuz-* /boot/initrd.img-*; do
        if [ -L "$b" ]; then
            printf '%s link\n' "${b##*/}" >> "$rb"
        elif [ -f "$b" ]; then
            printf '%s %s\n' "${b##*/}" "$(stat -c %s "$b")" >> "$rb"
        fi
    done
    LC_ALL=C sort -o "$rb" "$rb"
    bt=$OUT/probe-boot-trees.txt
    { echo '# top level /boot'; cat "$OUT/probe-top-boot.txt" 2>/dev/null || echo unread
      echo '# running root /boot'; cat "$rb"; } > "$bt"
    snaproot_mark "root-boot-kernels=$(snaproot_names "$rb")"
    if [ ! -f "$OUT/probe-top-boot.txt" ]; then
        snaproot_mark top-boot-kernels=unread
        snaproot_mark top-boot-unread
    else
        snaproot_mark "top-boot-kernels=$(snaproot_names "$OUT/probe-top-boot.txt")"
        if cmp -s "$OUT/probe-top-boot.txt" "$rb"; then
            snaproot_mark top-boot-matches-root-boot
        else
            snaproot_mark top-boot-differs-root-boot
        fi
    fi
    rm -f "$OUT/probe-top-boot.txt" "$rb"
}

# What is mounted at /.snapshots on the running root.
snaproot_snapshots() {
    sf=$OUT/probe-snapshots.txt
    findmnt -n -o TARGET,SOURCE,FSTYPE,OPTIONS --mountpoint /.snapshots > "$sf" 2>&1 || true
    ls -ld /.snapshots >> "$sf" 2>&1 || true
    so=$(findmnt -n -o OPTIONS --mountpoint /.snapshots 2>/dev/null | head -n 1)
    if [ -z "$so" ]; then
        snaproot_mark snapshots-mount:absent
        snaproot_mark snapshots-subvol=none
        return 0
    fi
    ssv=$(printf '%s\n' "$so" | tr ',' '\n' | sed -n 's/^subvol=//p' | head -n 1)
    ssid=$(printf '%s\n' "$so" | tr ',' '\n' | sed -n 's/^subvolid=//p' | head -n 1)
    if [ -n "$ssid" ] && [ "$ssid" = "$SR_SUBVOLID" ]; then
        snaproot_mark snapshots-mount:same-as-root
    else
        snaproot_mark snapshots-mount:separate
    fi
    snaproot_mark "snapshots-subvol=$(snaproot_clean "${ssv:-none}")"
}

# The block class of $SR_DEV: its major from sysfs (dev is "major:minor"
# in decimal), its name in the "Block devices:" part of /proc/devices
# (systemd.resource-control(5): DeviceAllow=block-<name>), and a block
# class that is not the disk's for the negative kind. Sets SR_CLASS and
# SR_OTHER.
snaproot_dev_class() {
    cp /proc/devices "$OUT/probe-proc-devices.txt" 2>/dev/null || true
    b=${SR_DEV##*/}
    case $b in
        vd*) snaproot_mark disk-bus-seen=virtio-blk ;;
        sd*) snaproot_mark disk-bus-seen=scsi ;;
        nvme*) snaproot_mark disk-bus-seen=nvme ;;
        *) snaproot_mark disk-bus-seen=other ;;
    esac
    maj=$(sed -n 's/^\([0-9][0-9]*\):[0-9][0-9]*$/\1/p' "/sys/class/block/$b/dev" 2>/dev/null | head -n 1)
    snaproot_mark "dev-major=${maj:-unknown}"
    SR_CLASS=""
    if [ -n "$maj" ]; then
        SR_CLASS=$(awk -v m="$maj" '
            /^Block devices:/ { b = 1; next }
            /^[A-Za-z]/ { b = 0 }
            b && $1 == m { print $2; exit }' /proc/devices 2>/dev/null)
    fi
    case $SR_CLASS in '' | *[!A-Za-z0-9_-]*) SR_CLASS=unknown ;; esac
    snaproot_mark "dev-class=$SR_CLASS"
    blocks=$(awk '
        /^Block devices:/ { b = 1; next }
        /^[A-Za-z]/ { b = 0 }
        b && NF == 2 { print $2 }' /proc/devices 2>/dev/null)
    SR_OTHER=none
    if [ "$SR_CLASS" = sd ]; then pref=virtblk; else pref=sd; fi
    if printf '%s\n' "$blocks" | grep -qx "$pref"; then
        SR_OTHER=$pref
    else
        for n in $blocks; do
            case $n in "$SR_CLASS" | *[!A-Za-z0-9_-]*) continue ;; esac
            SR_OTHER=$n
            break
        done
    fi
    snaproot_mark "dev-class-other=$SR_OTHER"
}

record_snapshot_root_probe() {
    [ "$(conf_opt SNAPSHOT_ROOT_PROBE)" = yes ] || return 0
    case $1 in after_reboot*) ;; *) return 0 ;; esac
    SR_PHASE=$1
    command -v systemd-run > /dev/null 2>&1 || blocked "no systemd-run in the image"
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    command -v busctl > /dev/null 2>&1 || blocked "no busctl in the image"
    # The root: subvol= and subvolid= of /, and its device without the
    # subvolume suffix (findmnt --nofsroot).
    findmnt -n -o SOURCE,FSTYPE,OPTIONS / > "$OUT/probe-root.txt" 2>&1 || true
    o=$(findmnt -n -o OPTIONS / 2>/dev/null | head -n 1)
    sv=$(printf '%s\n' "$o" | tr ',' '\n' | sed -n 's/^subvol=//p' | head -n 1)
    SR_SUBVOLID=$(printf '%s\n' "$o" | tr ',' '\n' | sed -n 's/^subvolid=\([0-9]*\)$/\1/p' | head -n 1)
    snaproot_mark "root-subvolid=${SR_SUBVOLID:-none}"
    if printf '%s\n' "$sv" | grep -qx '/\.snapshots/[0-9][0-9]*/snapshot' &&
        [ -n "$SR_SUBVOLID" ] && [ "$SR_SUBVOLID" != 5 ]; then
        snaproot_mark root-is-snapshot
    else
        snaproot_mark root-not-snapshot
    fi
    src=$(findmnt -n -v -o SOURCE / 2>/dev/null | head -n 1)
    SR_DEV=$(readlink -f -- "$src" 2>/dev/null || true)
    printf 'source=%s\ndevice=%s\n' "$src" "$SR_DEV" >> "$OUT/probe-root.txt"
    case $SR_DEV in
        /dev/*) ;;
        *) infra "cannot tell the block device of /" ;;
    esac
    case $SR_DEV in *[!A-Za-z0-9/_.-]*) infra "unexpected name for the block device of /" ;; esac
    [ -b "$SR_DEV" ] || infra "the device of / is not a block device"
    case $src in
        /dev/mapper/* | /dev/dm-*) snaproot_mark root-dev-kind=mapper ;;
        *) case $SR_DEV in /dev/dm-*) snaproot_mark root-dev-kind=mapper ;; *) snaproot_mark root-dev-kind=plain ;; esac ;;
    esac
    snaproot_dev_class
    SR_REL=$(uname -r)
    case $SR_REL in '' | *[!A-Za-z0-9._+-]*) infra "unexpected kernel release" ;; esac
    snaproot_mark "kernel-release=$SR_REL"
    if [ -d "/lib/modules/$SR_REL" ]; then
        snaproot_mark modules-present
    else
        snaproot_mark modules-missing
    fi
    if [ -e /boot/grub/grub.cfg ]; then
        snaproot_mark "snap-grubcfg-mode:$(stat -c %a /boot/grub/grub.cfg)"
    else
        snaproot_mark snap-grubcfg-mode:missing
    fi
    # Mount the top level in transient units. The host directory is made
    # first (TemporaryFileSystem= needs a mount point) and removed after.
    snaproot_inner
    install -d -m 0700 "$SNAPROOT_DIR" || infra "cannot make $SNAPROOT_DIR"
    # Host mounts of this file system with root / (the top level), before
    # the units run, so only new ones count afterwards.
    mm=$(awk '$5 == "/" { print $3; exit }' /proc/self/mountinfo)
    awk -v mm="$mm" '$3 == mm && $4 == "/" { print $1 }' /proc/self/mountinfo \
        > "$OUT/probe-host-top-before.txt" 2>/dev/null || true
    [ ! -s "$OUT/probe-host-top-before.txt" ] || snaproot_mark host-top-mounted-before
    SR_GRUB=""
    SR_TOPMOD=""
    SR_TOPVML=""
    snaproot_try baseline
    snaproot_try devpolicy-closed --property=DevicePolicy=closed "--property=DeviceAllow=$SR_DEV r"
    if [ "$SR_CLASS" = unknown ]; then
        snaproot_mark mount-top-devpolicy-class:skipped
    else
        snaproot_try devpolicy-class --property=DevicePolicy=closed "--property=DeviceAllow=block-$SR_CLASS r"
    fi
    if [ "$SR_OTHER" = none ]; then
        snaproot_mark mount-top-devpolicy-class-other:skipped
    else
        snaproot_try devpolicy-class-other --property=DevicePolicy=closed "--property=DeviceAllow=block-$SR_OTHER r"
    fi
    snaproot_try r --property=PrivateDevices=yes "--property=DeviceAllow=$SR_DEV r"
    snaproot_try rw --property=PrivateDevices=yes "--property=DeviceAllow=$SR_DEV rw"
    snaproot_try r-bind --property=PrivateDevices=yes "--property=DeviceAllow=$SR_DEV r" \
        "--property=BindReadOnlyPaths=$SR_DEV"
    snaproot_try no-deviceallow --property=PrivateDevices=yes
    # After the units ended: is the top level visible on the host?
    cp /proc/self/mountinfo "$OUT/probe-host-mountinfo.txt" 2>/dev/null || true
    if awk -v d="$SNAPROOT_DIR" -v mm="$mm" '
        FILENAME != "/proc/self/mountinfo" { old[$1] = 1; next }
        index($5, d) == 1 { f = 1 }
        $3 == mm && $4 == "/" && !($1 in old) { f = 1 }
        END { exit !f }' "$OUT/probe-host-top-before.txt" /proc/self/mountinfo; then
        snaproot_mark top-in-host-mountinfo
    else
        snaproot_mark top-not-in-host-mountinfo
    fi
    rmdir "$SNAPROOT_DIR" 2>/dev/null || true
    rm -f "$BASE/probe-inner.sh"
    if [ -n "$SR_GRUB" ] && [ "$SR_GRUB" != missing ]; then
        gm=$(printf '%s\n' "$SR_GRUB" | awk '{ print $1 }')
        go=$(printf '%s\n' "$SR_GRUB" | awk '{ print $2 ":" $3 }')
        gt=$(printf '%s\n' "$SR_GRUB" | cut -d ' ' -f 4-)
        snaproot_mark "grubcfg-mode:$(snaproot_clean "$gm")"
        snaproot_mark "grubcfg-owner:$(snaproot_clean "$go")"
        case $gt in
            'regular file' | 'regular empty file') snaproot_mark grubcfg-type:regular ;;
            *) snaproot_mark grubcfg-type:other ;;
        esac
    else
        snaproot_mark grubcfg-mode:unread
    fi
    [ -z "$SR_TOPMOD" ] || snaproot_mark "top-modules-$(snaproot_clean "$SR_TOPMOD")"
    [ -z "$SR_TOPVML" ] || snaproot_mark "top-vmlinuz-$(snaproot_clean "$SR_TOPVML")"
    snaproot_boot_trees
    snaproot_snapshots
    snaproot_esp
    snaproot_get_default
    snaproot_invocation
    snaproot_mark done
}

# Remove the pezate packages again and record which of the files they or
# pezate-config-apply made are still there. REMOVE_CHECK in scenario.env
# lists shell patterns (no spaces), e.g. /etc/polkit-1/rules.d/*pezate*.
phase_remove() {
    names=$(for f in "$BASE"/dist/*.deb; do dpkg-deb -f "$f" Package; done | LC_ALL=C sort -u)
    [ -n "$names" ] || blocked "no pezate .deb in dist/"
    # Before removing: the units a first install starts must be up, and
    # must have stayed up (an executor that exits at once is caught here).
    sleep 10
    observe phase before_remove state installed
    for u in pezated-exec.service pezate-fetch.timer pezate-notify.path pezate-notify.timer; do
        if systemctl is-active --quiet "$u"; then
            observe phase before_remove unit-active "$u"
        fi
    done
    # shellcheck disable=SC2086
    apt-get remove -y $names > "$OUT/remove.txt" 2>&1 || infra "removing pezate failed"
    observe phase after_remove state removed
    record_paths after_remove "$(conf REMOVE_CHECK)"
    # PURGE=yes: purge as well, and record REMOVE_CHECK and PURGE_CHECK
    # again (the configuration goes, the audit log and state stay).
    if [ "$(conf_opt PURGE)" = yes ]; then
        # shellcheck disable=SC2086
        apt-get purge -y $names > "$OUT/purge.txt" 2>&1 || infra "purging pezate failed"
        observe phase after_purge state purged
        record_paths after_purge "$(conf REMOVE_CHECK):$(conf_opt PURGE_CHECK)"
    fi
}

# Phase remove-marker (k23): remove pezate after prepare and record what
# the package's prerm decided from the executor's busy marker
# (/var/lib/pezate-exec/busy, read by the prerm with plain shell).
# REMOVE_MARKER says how the marker is left before the first removal:
#   idle          as the running executor wrote it
#   reconfigure   removed by `dpkg-reconfigure pezate` (the postinst
#                 removes it at every configure, as an upgrade does);
#                 the executor keeps running. A refused removal is
#                 followed by a restart of the executor, a wait for the
#                 marker (at most 90 s) and a second removal.
#   busy-stopped  the executor is stopped, then the marker is written by
#                 this script with the exact line the executor writes for
#                 a running procedure ("busy running"), owned by
#                 pezate-exec, mode 0644, after the state file; no plan
#                 runs
# Markers in remove_marker:
#   marker-before-remove:<word>|absent|other   (and -2 before remove-2)
#   exec-active-before-remove:yes|no
#   exec-state:present|absent
#   reconfigure-exit=<n> | reconfigure:timed-out          (reconfigure)
#   remove-1:exit=<n> | remove-1:timed-out, remove-1:done|refused
#   remove-guidance:seen|not-seen, remove-guidance-lines=<n>
#                 the prerm's refusal line (while the executor is active)
#   remove-stopped-line:seen|not-seen
#                 the prerm's line for a stopped executor on busy/unknown
#   remove-force-line:seen|not-seen
#   remove-answer:<answer>     the marker's answer named in a prerm line
#   pezate-installed-after-1:yes|no
#   exec-restart-exit=<n>, marker-after-restart:<word>|absent|other  (reconfigure)
#   remove-2:exit=<n> | remove-2:timed-out                (reconfigure)
#   pezate-installed:yes|no    at the end
# The exact prerm lines are kept in remove-marker-1.txt and -2.txt.
K23_MARKER=/var/lib/pezate-exec/busy

# The marker's content as one marker word: the line without its newline,
# letters, digits, '_' and ' ' only; absent, or other for a link or a
# file that is not regular.
k23_marker_word() {
    case $(path_kind "$K23_MARKER") in
        absent) echo absent ;;
        regular)
            w=$(head -c 33 -- "$K23_MARKER" | head -n 1 | tr -cd 'a-z0-9_ ')
            [ -n "$w" ] || w=empty
            printf '%s\n' "$w"
            ;;
        *) echo other ;;
    esac
}

# Whether pezate is installed (dpkg's status, not the selection).
k23_installed() {
    if [ "$(dpkg-query -W -f '${db:Status-Status}' pezate 2> /dev/null)" = installed ]; then
        echo yes
    else
        echo no
    fi
}

# k23_remove <n>: apt-get remove under a timeout; records remove-<n>:...
# and sets K23_RC.
k23_remove() {
    o=$OUT/remove-marker-$1.txt
    K23_RC=0
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive timeout -k 10 300 apt-get remove -y $K23_NAMES \
        > "$o" 2>&1 < /dev/null || K23_RC=$?
    case $K23_RC in
        124 | 137) observe phase remove_marker path-present "remove-$1:timed-out" ;;
        *) observe phase remove_marker path-present "remove-$1:exit=$K23_RC" ;;
    esac
}

# k23_lines <file>: record which of the prerm's fixed lines (packaging/deb/prerm)
# the removal printed.
k23_lines() {
    n=$(grep -c -F "pezate: not removing: the executor's marker says: " "$1" || true)
    case $n in '' | *[!0-9]*) n=0 ;; esac
    if [ "$n" -gt 0 ] && grep -q -F ". See: pezate status. If no procedure is in progress, restart the executor (sudo systemctl restart pezated-exec.service) and try again; PEZATE_FORCE_REMOVE=1 removes anyway" "$1"; then
        observe phase remove_marker path-present remove-guidance:seen
    else
        observe phase remove_marker path-present remove-guidance:not-seen
    fi
    observe phase remove_marker path-present "remove-guidance-lines=$n"
    if grep -q -F "; a procedure may have been left in the middle. See: pezate status" "$1" &&
        grep -q -F "pezate: the executor is stopped and its marker says: " "$1"; then
        observe phase remove_marker path-present remove-stopped-line:seen
    else
        observe phase remove_marker path-present remove-stopped-line:not-seen
    fi
    if grep -q -F "pezate: PEZATE_FORCE_REMOVE=1: removing although" "$1"; then
        observe phase remove_marker path-present remove-force-line:seen
    else
        observe phase remove_marker path-present remove-force-line:not-seen
    fi
    a=$(sed -n "s/^.*marker says: \([a-z_ ]*\)[.;].*\$/\1/p" "$1" | head -n 1)
    [ -z "$a" ] || observe phase remove_marker path-present "remove-answer:$a"
}

k23_exec_active() {
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase remove_marker path-present "exec-active-before-remove$1:yes"
    else
        observe phase remove_marker path-present "exec-active-before-remove$1:no"
    fi
}

phase_remove_marker() {
    mode=$(conf REMOVE_MARKER)
    case $mode in
        idle | reconfigure | busy-stopped) ;;
        *) infra "REMOVE_MARKER must be idle, reconfigure or busy-stopped: $mode" ;;
    esac
    K23_NAMES=$(for f in "$BASE"/dist/*.deb; do dpkg-deb -f "$f" Package; done | LC_ALL=C sort -u)
    [ -n "$K23_NAMES" ] || blocked "no pezate .deb in dist/"
    [ "$(k23_installed)" = yes ] || infra "pezate is not installed"
    # As phase remove: the executor must have come up and stayed up.
    sleep 10
    systemctl is-active --quiet pezated-exec.service || infra "the executor is not running"
    observe phase remove_marker state installed
    st=/var/lib/pezate-exec/state.json
    if [ "$(path_kind "$st")" = absent ]; then
        observe phase remove_marker path-present exec-state:absent
    else
        observe phase remove_marker path-present exec-state:present
    fi
    case $mode in
        reconfigure)
            [ "$(path_kind "$st")" = regular ] || infra "the executor has no state"
            o=$OUT/remove-marker-reconfigure.txt
            rc=0
            DEBIAN_FRONTEND=noninteractive timeout -k 10 120 dpkg-reconfigure pezate > "$o" 2>&1 < /dev/null || rc=$?
            case $rc in
                124 | 137) observe phase remove_marker path-present reconfigure:timed-out ;;
                *) observe phase remove_marker path-present "reconfigure-exit=$rc" ;;
            esac
            ;;
        busy-stopped)
            [ "$(path_kind "$st")" = regular ] || infra "the executor has no state"
            timeout -k 10 120 systemctl stop pezated-exec.service || infra "cannot stop the executor"
            d=/var/lib/pezate-exec
            t=$d/.busy.scenario.tmp
            rm -f -- "$t"
            # The bytes of the executor's marker for a running procedure.
            printf 'busy running\n' > "$t" &&
                chown pezate-exec:pezate-exec -- "$t" && chmod 0644 -- "$t" &&
                mv -f -T -- "$t" "$K23_MARKER" || infra "cannot write the busy marker"
            ;;
    esac
    k23_exec_active ""
    observe phase remove_marker path-present "marker-before-remove:$(k23_marker_word)"
    # Kept for reading a surprise: the marker and state times right before remove-1.
    stat -c '%n %F %U:%G %a %s %.9Y' -- "$K23_MARKER" /var/lib/pezate-exec/state.json \
        > "$OUT/remove-marker-before-1.txt" 2>&1 || true
    k23_remove 1
    k23_lines "$OUT/remove-marker-1.txt"
    if [ "$K23_RC" = 0 ]; then
        observe phase remove_marker path-present remove-1:done
    else
        observe phase remove_marker path-present remove-1:refused
    fi
    observe phase remove_marker path-present "pezate-installed-after-1:$(k23_installed)"
    if [ "$mode" = reconfigure ] && [ "$K23_RC" != 0 ] && [ "$(k23_installed)" = yes ]; then
        rc=0
        timeout -k 10 120 systemctl restart pezated-exec.service > "$OUT/remove-marker-restart.txt" 2>&1 || rc=$?
        observe phase remove_marker path-present "exec-restart-exit=$rc"
        w=0
        while [ "$(path_kind "$K23_MARKER")" = absent ] && [ "$w" -lt 90 ]; do
            sleep 1
            w=$((w + 1))
        done
        echo "$w" > "$OUT/remove-marker-wait.txt"
        observe phase remove_marker path-present "marker-after-restart:$(k23_marker_word)"
        k23_exec_active "-2"
        observe phase remove_marker path-present "marker-before-remove-2:$(k23_marker_word)"
        k23_remove 2
    fi
    i=$(k23_installed)
    observe phase remove_marker path-present "pezate-installed:$i"
    [ "$i" = yes ] || observe phase remove_marker state removed
    copy_logs
}

# record_paths <phase> <colon-separated shell patterns>: each existing
# path is recorded as present.
record_paths() {
    for pattern in $(printf '%s' "$2" | tr ':' ' '); do
        for p in $pattern; do
            if [ -e "$p" ] || [ -L "$p" ]; then
                observe phase "$1" path-present "$p"
            fi
        done
    done
}

# For scenarios where the executor must not start: wait a while, then
# record the plan's state and the whole status as they are, without
# waiting for an end state.
phase_settle() {
    sleep 60
    # stderr apart: with the executor down the command still prints its
    # JSON, then an error line that would make status.json unreadable.
    pezate status --json > "$OUT/status.json" 2> "$OUT/status.err" || true
    record_phase after_settle "$(plan_field state)"
    # The executor must still be running, not crashed or restarting, and
    # the units the package starts on a first install must be up.
    for u in pezated-exec.service pezate-fetch.timer pezate-notify.path pezate-notify.timer; do
        if systemctl is-active --quiet "$u"; then
            observe phase after_settle unit-active "$u"
        fi
    done
    # SETTLE_CHECK: colon-separated shell patterns of paths that are
    # recorded when present, so expect.json can require them absent.
    for pattern in $(conf_opt SETTLE_CHECK | tr ':' ' '); do
        for p in $pattern; do
            if [ -e "$p" ] || [ -L "$p" ]; then
                observe phase after_settle path-present "$p"
            fi
        done
    done
}

# Which paths each user can read, as that user. PERM_USERS and
# PERM_PATHS are colon-separated. A directory counts as readable when it
# can be listed. prepare has already run the collector on the synthetic
# notices, so its files exist.
phase_perms() {
    observe phase after_perms state checked
    # PERM_MODES: paths whose owner, group and mode are recorded as
    # owner:group:octal, to compare with the shipped tmpfiles.d.
    for p in $(conf_opt PERM_MODES | tr ':' ' '); do
        m=$(stat -c '%U:%G:%a' -- "$p" 2>/dev/null) || m=missing
        observe phase after_perms mode "$p" "$m"
    done
    for u in $(conf PERM_USERS | tr ':' ' '); do
        for p in $(conf PERM_PATHS | tr ':' ' '); do
            # Existence is recorded too, so a missing file cannot pass as
            # an unreadable one.
            if [ -e "$p" ]; then
                observe phase after_perms path-present "$p"
            fi
            if [ -d "$p" ]; then
                runuser -u "$u" -- ls -- "$p" > /dev/null 2>&1 || continue
            else
                runuser -u "$u" -- head -c 1 -- "$p" > /dev/null 2>&1 || continue
            fi
            observe phase after_perms readable-by "$u" "$p"
        done
    done
}

# S88: run the discovery scanner once, as its timer would, and watch it
# from outside: its ELF child must start under the unit's system call
# filter and be non-dumpable (its /proc/<pid>/mem belongs to root), and
# the run must fit the unit's memory and
# task limits (the peaks are recorded to check the estimate).
phase_scan() {
    observe phase after_scan state checked
    if [ "$(systemctl is-enabled pezate-scan.timer 2>/dev/null)" = enabled ]; then
        observe phase after_scan path-present "scan-timer:enabled"
    fi
    systemctl start --no-block pezate-scan.service || failed "cannot start pezate-scan.service"
    python3 -I - "$OUT/scan-sample.json" <<'PY' > "$OUT/scan-markers.txt" || infra "the scanner sampler failed"
import json, os, subprocess, sys, time
cg = "/sys/fs/cgroup/system.slice/pezate-scan.service"
seen = {"children": 0, "child_nondumpable": 0, "child_dumpable": 0,
        "memory_peak": 0, "tasks_max": 0}
# The child makes itself non-dumpable right after it starts, so each
# child is looked at until it is gone, and its last look counts.
final = {}
looks = {}
argv = {}
def read(p):
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return ""
def state():
    return subprocess.run(["systemctl", "is-active", "pezate-scan.service"],
                          capture_output=True, text=True).stdout.strip()
end = time.time() + 1200
last = 0.0
started = False
while time.time() < end:
    now = time.time()
    if now - last > 0.5:
        st = state(); last = now
        if st in ("activating", "active"):
            started = True
        elif started or now > end - 1140:
            # Done, or never started within a minute.
            break
    procs = read(cg + "/cgroup.procs").split()
    for pid in procs:
        status = read("/proc/%s/status" % pid)
        ppid = next((l.split()[1] for l in status.splitlines() if l.startswith("PPid:")), "")
        if ppid not in procs:
            continue
        try:
            owner = os.stat("/proc/%s/mem" % pid).st_uid
        except OSError:
            continue
        # A non-dumpable process's /proc/<pid>/mem (and the other files in
        # /proc/<pid>, not the directory itself) belongs to root.
        final[pid] = owner
        looks[pid] = looks.get(pid, 0) + 1
        if pid not in argv:
            argv[pid] = read("/proc/%s/cmdline" % pid).split("\0")[:3]
    m = read(cg + "/memory.peak").strip()
    if m.isdigit():
        seen["memory_peak"] = max(seen["memory_peak"], int(m))
    t = read(cg + "/pids.current").strip()
    if t.isdigit():
        seen["tasks_max"] = max(seen["tasks_max"], int(t))
    time.sleep(0.02)
# Only the ELF child (started with --elf-child) is judged; anything else
# the scanner starts is listed in the sample.
elf = [p for p in final if "--elf-child" in argv.get(p, [])]
seen["children"] = len(elf)
seen["other_children"] = sorted({" ".join(argv.get(p, [])[:2]) for p in final if p not in elf})
seen["owners"] = sorted({final[p] for p in elf})
# A child seen only once may have been looked at before it confined
# itself: it does not count either way.
judged = [p for p in elf if looks[p] > 1]
seen["children_judged"] = len(judged)
seen["child_nondumpable"] = sum(1 for p in judged if final[p] == 0)
seen["child_dumpable"] = sum(1 for p in judged if final[p] != 0)
json.dump(seen, open(sys.argv[1], "w"), indent=2)
if seen["children"]:
    print("scan-child-seen")
if seen["children_judged"] and not seen["child_dumpable"]:
    print("scan-child-nondumpable")
if seen["memory_peak"] and seen["memory_peak"] < 1 << 30:
    print("scan-memory-under-limit")
if seen["tasks_max"] and seen["tasks_max"] <= 16:
    print("scan-tasks-under-limit")
PY
    while read -r k; do observe phase after_scan path-present "$k"; done < "$OUT/scan-markers.txt"
    systemctl show pezate-scan.service -p Result -p ExecMainStatus > "$OUT/scan-result.txt" 2>&1 || true
    if grep -qx 'Result=success' "$OUT/scan-result.txt"; then
        observe phase after_scan path-present "scan-result:success"
    fi
    journalctl -u pezate-scan.service --no-pager -o short-iso > "$OUT/scan-journal.txt" 2>&1 || true
    cp /var/lib/pezate-scan/audit.jsonl "$OUT/scan-audit.jsonl" 2>/dev/null || true
}

# Leave the state as a newer pezate would: the state file's format version
# above this binary's, as after an update of pezate itself was rolled back
# (old binaries, the newer state outside the snapshot). Only the version
# number is changed; the executor must then wait, not fail.
phase_newer_state() {
    st=/var/lib/pezate-exec/state.json
    systemctl stop pezated-exec.service || infra "cannot stop the executor"
    [ -f "$st" ] || failed "the executor left no $st"
    sha256sum "$st" > "$OUT/state-before.sha256"
    python3 -I - "$st" <<'PY' || infra "cannot raise the state version"
import json, os, sys
p = sys.argv[1]
with open(p) as f:
    d = json.load(f)
d["v"] = int(d["v"]) + 1000
st = os.stat(p)
with open(p + ".scenario", "w") as f:
    json.dump(d, f)
os.chown(p + ".scenario", st.st_uid, st.st_gid)
os.chmod(p + ".scenario", st.st_mode & 0o7777)
os.replace(p + ".scenario", p)
PY
    sha256sum "$st" > "$OUT/state-raised.sha256"
    systemctl start pezated-exec.service || failed "the executor did not start on a newer state"
}

# h09 (probe, no pezate): what a snapper rollback does on the stock
# Ubuntu btrfs form, where the root subvolume is named on the kernel
# command line (rootflags=subvol=@, added by grub's 10_linux) and in
# fstab (subvol=@). The ub24-btrfs image removed both on purpose
# (devtools make-btrfs-root.sh turns 10_linux's rootflags line into a
# no-op and writes fstab's / without subvol=), so the other scenarios
# boot whatever the default subvolume is. The pin phase puts both back
# and reboots; pin-rollback takes a snapshot, changes a marker, rolls
# back with snapper and reboots. $OUT/pin-step says which reboot
# after-reboot is for. Markers (phases before_pin, pinned_config,
# after_pin_reboot, before_rollback, after_rollback_cmd,
# after_rollback_reboot):
#   cmdline:rootflags=<value|none>     rootflags= on /proc/cmdline
#   grubcfg:rootflags=<value|none>     each distinct one in grub.cfg's linux lines
#   fstab-root:subvol=<value|none>     subvol= in fstab's / line
#   mount:subvol=<path>, mount:subvolid=<n>   / as mounted now
#   default:kind=<snapshot|plain>      btrfs subvolume get-default /
#   root:is-default | root:not-default
#   marker:M1, marker:M2               the files in $MARK_DIR ($H09_DIR;
#                                      h10 sets it, and adds M3, M4)
#   outcome:rollback-ineffective-pinned | outcome:rollback-effective |
#   outcome:unexpected                 after the rollback's reboot
H09_DIR=/etc/pezate-h09
MARK_DIR=$H09_DIR

pin_facts() {
    ph=$1
    cat /proc/cmdline > "$OUT/$ph-cmdline.txt" 2>&1 || true
    {
        cat /etc/default/grub
        for f in /etc/default/grub.d/*; do
            [ -f "$f" ] || continue
            echo "### $f"
            cat "$f"
        done
    } > "$OUT/$ph-default-grub.txt" 2>&1 || true
    grep -E '^[[:space:]]*linux[[:space:]]' /boot/grub/grub.cfg > "$OUT/$ph-grub-linux.txt" 2>&1 || true
    awk '$1 !~ /^#/ && $2 == "/"' /etc/fstab > "$OUT/$ph-fstab-root.txt" 2>&1 || true
    gd=""
    if b=$(btrfs_bin); then
        gd=$("$b" subvolume get-default / 2>/dev/null | head -n 1) || gd=""
    fi
    printf '%s\n' "$gd" > "$OUT/$ph-get-default.txt"
    findmnt -no SOURCE,OPTIONS / > "$OUT/$ph-findmnt.txt" 2>&1 || true

    observe phase "$ph" state checked
    v=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^rootflags=//p' | tail -n 1)
    observe phase "$ph" path-present "cmdline:rootflags=${v:-none}"
    v=$(grep -o 'rootflags=[^[:space:]]*' "$OUT/$ph-grub-linux.txt" | sed 's/^rootflags=//' | sort -u)
    [ -n "$v" ] || v=none
    for x in $v; do observe phase "$ph" path-present "grubcfg:rootflags=$x"; done
    v=$(awk '{print $4}' "$OUT/$ph-fstab-root.txt" | tail -n 1 | tr ',' '\n' | sed -n 's/^subvol=//p' | tail -n 1)
    observe phase "$ph" path-present "fstab-root:subvol=${v:-none}"
    opts=$(findmnt -no OPTIONS / 2>/dev/null | tail -n 1)
    msv=$(printf '%s\n' "$opts" | tr ',' '\n' | sed -n 's/^subvol=//p' | tail -n 1)
    mid=$(printf '%s\n' "$opts" | tr ',' '\n' | sed -n 's/^subvolid=\([0-9]*\)$/\1/p' | tail -n 1)
    observe phase "$ph" path-present "mount:subvol=${msv:-none}"
    observe phase "$ph" path-present "mount:subvolid=${mid:-none}"
    did=$(printf '%s\n' "$gd" | sed -n 's/^ID \([0-9]*\) .*$/\1/p')
    dpath=$(printf '%s\n' "$gd" | sed -n 's/^ID [0-9]* .* path \([^[:space:]]*\)$/\1/p')
    case $dpath in
        '') ;;
        *.snapshots/[0-9]*/snapshot) observe phase "$ph" path-present "default:kind=snapshot" ;;
        *) observe phase "$ph" path-present "default:kind=plain" ;;
    esac
    if [ -n "$did" ] && [ -n "$mid" ]; then
        if [ "$did" = "$mid" ]; then
            observe phase "$ph" path-present "root:is-default"
        else
            observe phase "$ph" path-present "root:not-default"
        fi
    fi
    for m in M1 M2 M3 M4; do
        [ ! -e "$MARK_DIR/$m" ] || observe phase "$ph" path-present "marker:$m"
    done
}

# 10_linux (and 20_linux_xen): put back the line the image turned into
# a no-op, then compare with the package's recorded checksum; the
# markers <file>:same-as-package or <file>:differs-from-package go to
# phase $1 (h09, h10).
put_back_10_linux() {
    for f in /etc/grub.d/10_linux /etc/grub.d/20_linux_xen; do
        [ -f "$f" ] || continue
        bn=${f##*/}
        cp "$f" "$OUT/$bn.image"
        sed -i 's|^\([[:space:]]*\): # pezate-testvm: rootflags=subvol.*$|\1GRUB_CMDLINE_LINUX="rootflags=subvol=${rootsubvol} ${GRUB_CMDLINE_LINUX}"|' "$f" ||
            infra "cannot edit $f"
        pkg=$(dpkg-query -S "$f" 2>/dev/null | head -n 1 | cut -d: -f1)
        want=$(dpkg-query -W -f='${Conffiles}\n' "$pkg" 2>/dev/null | awk -v f="$f" '$1 == f {print $2}')
        have=$(md5sum "$f" | cut -d' ' -f1)
        if [ -n "$want" ] && [ "$want" = "$have" ]; then
            observe phase "$1" path-present "$bn:same-as-package"
        else
            observe phase "$1" path-present "$bn:differs-from-package"
        fi
    done
    grep -qF 'rootflags=subvol=${rootsubvol}' /etc/grub.d/10_linux ||
        infra "cannot put back 10_linux's rootflags line"
}

phase_pin() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    [ "$(findmnt -no FSTYPE / 2>/dev/null)" = btrfs ] || blocked "/ is not btrfs"
    [ -f /etc/snapper/configs/root ] || blocked "no snapper root configuration"
    btrfs_bin > /dev/null || blocked "no btrfs program"
    pin_facts before_pin
    ! grep -q 'rootflags=' /proc/cmdline || infra "the image already boots with rootflags"

    put_back_10_linux pinned_config

    # fstab: / with subvol=@, the form the Ubuntu installer writes for a
    # btrfs root with an @ subvolume (to be checked: the older desktop
    # installer wrote "defaults,subvol=@"; whether the 24.04 installer
    # makes @ at all is not confirmed).
    cp /etc/fstab "$OUT/fstab.image"
    awk 'BEGIN { OFS = "\t" }
         $1 !~ /^#/ && $2 == "/" && $3 == "btrfs" { $4 = "defaults,subvol=@"; n++ }
         { print }
         END { if (n != 1) exit 1 }' /etc/fstab > /etc/fstab.h09 ||
        infra "fstab has no single btrfs / line"
    mv /etc/fstab.h09 /etc/fstab
    cp /etc/fstab "$OUT/fstab.pinned"

    update-grub > "$OUT/update-grub.txt" 2>&1 || infra "update-grub failed"
    pin_facts pinned_config
    grep -qE '^[[:space:]]*linux[[:space:]].*rootflags=subvol=@([[:space:]]|$)' /boot/grub/grub.cfg ||
        infra "update-grub did not add rootflags=subvol=@ (the stock form was not reproduced)"
    printf 'pinned\n' > "$OUT/pin-step"
    keep_out
    exit 10
}

pin_after_boot() {
    pin_facts after_pin_reboot
    grep -q 'rootflags=subvol=@\([[:space:]]\|$\)' /proc/cmdline ||
        infra "the machine did not boot with rootflags=subvol=@"
    printf 'pinned-booted\n' > "$OUT/pin-step"
}

phase_pin_rollback() {
    [ "$(cat "$OUT/pin-step" 2>/dev/null)" = pinned-booted ] ||
        infra "pin-rollback needs pin and its reboot first"
    rm -rf "$H09_DIR"
    install -d -m 0755 "$H09_DIR"
    echo M1 > "$H09_DIR/M1"
    sync
    n=$(snapper -c root create --description h09-before --print-number 2> "$OUT/snapper-create.err") ||
        infra "snapper create failed"
    case $n in '' | *[!0-9]*) infra "snapper create gave no snapshot number" ;; esac
    printf '%s\n' "$n" > "$OUT/snapshot-number.txt"
    rm -f "$H09_DIR/M1"
    echo M2 > "$H09_DIR/M2"
    sync
    pin_facts before_rollback
    gd0=$(cat "$OUT/before_rollback-get-default.txt")
    # The first rollback from the installer's @ needs the ambit (testvm
    # README, section 3 item 3).
    snapper --ambit classic -c root rollback "$n" > "$OUT/snapper-rollback.txt" 2>&1 ||
        infra "snapper rollback failed"
    snapper -c root list > "$OUT/snapper-list.txt" 2>&1 || true
    pin_facts after_rollback_cmd
    [ "$(cat "$OUT/after_rollback_cmd-get-default.txt")" != "$gd0" ] ||
        infra "snapper rollback did not change the default subvolume"
    printf 'rolled-back\n' > "$OUT/pin-step"
    keep_out
    exit 10
}

pin_after_rollback() {
    pin_facts after_rollback_reboot
    # What a later update-grub (a kernel upgrade) would write now, into a
    # side file; /boot/grub/grub.cfg is left alone.
    if grub-mkconfig -o "$OUT/grub-regenerated.cfg" > "$OUT/grub-regenerated.log" 2>&1; then
        v=$(grep -E '^[[:space:]]*linux[[:space:]]' "$OUT/grub-regenerated.cfg" |
            grep -o 'rootflags=[^[:space:]]*' | sed 's/^rootflags=//' | sort -u)
        [ -n "$v" ] || v=none
        for x in $v; do observe phase after_rollback_reboot path-present "regen:rootflags=$x"; done
    fi
    m1=no; m2=no
    [ ! -e "$H09_DIR/M1" ] || m1=yes
    [ ! -e "$H09_DIR/M2" ] || m2=yes
    if [ $m1 = no ] && [ $m2 = yes ]; then
        o=rollback-ineffective-pinned
    elif [ $m1 = yes ] && [ $m2 = no ]; then
        o=rollback-effective
    else
        o=unexpected
    fi
    observe phase after_rollback_reboot path-present "outcome:$o"
    printf 'done\n' > "$OUT/pin-step"
}

# h10 (probe, no pezate): the form of the ub24-btrfs image (form C: no
# subvol= for / on the kernel command line or in fstab), first rolled
# back with snapper and rebooted, then grub's stock 10_linux put back
# and update-grub run as a kernel update would, then rolled back a
# second time. Does update-grub, run from the rolled-back snapshot, add
# rootflags=subvol=<that snapshot> and so pin it, making the second
# rollback ineffective? Phases: grub-rollback (M1 -> M2, rollback,
# reboot), grub-regen (put back 10_linux, update-grub), and
# grub-rollback-again (M3 -> M4, rollback, reboot). $OUT/pin-step says
# which reboot after-reboot is for. Markers, besides those of pin_facts
# (phases before_rb1, after_rb1_cmd, after_rb1_reboot, before_regen,
# after_regen, before_rb2, after_rb2_cmd, after_rb2_reboot):
#   <cmdline|grubcfg>:rootflags-kind=<none|snapshot|plain|subvolid>
#   <cmdline|grubcfg>:rootflags-is-mounted-root | ...-not-mounted-root
#                                      subvol= names the / mounted now
#   mount:same-as-rb1-root | mount:differs-from-rb1-root  (after_rb2_reboot)
#   outcome:rollback-effective | outcome:rollback-ineffective-pinned |
#   outcome:unexpected                 after each rollback's reboot
#   skipped:<why>                      a later phase did not run because
#                                      the first rollback did not boot
H10_DIR=/etc/pezate-h10
# h10_rollback and h10_after_rollback also serve h13: HX names the
# probe (its <HX>_facts, its pin-step values), MARK_DIR its markers.
HX=h10

# $1 phase, $2 cmdline|grubcfg, $3 a rootflags= value (may be empty),
# $4 the subvol= of / as mounted now, without the leading slash.
h10_kind() {
    sv=$(printf '%s\n' "$3" | tr ',' '\n' | sed -n 's/^subvol=//p' | tail -n 1)
    sv=${sv#/}
    case $sv in
        '') k=none
            case $3 in *subvolid=*) k=subvolid ;; esac ;;
        *.snapshots/[0-9]*/snapshot) k=snapshot ;;
        *) k=plain ;;
    esac
    observe phase "$1" path-present "$2:rootflags-kind=$k"
    [ -n "$sv" ] || return 0
    if [ "$sv" = "$4" ]; then
        observe phase "$1" path-present "$2:rootflags-is-mounted-root"
    else
        observe phase "$1" path-present "$2:rootflags-not-mounted-root"
    fi
}

h10_facts() {
    hp=$1
    pin_facts "$hp"
    hm=$(findmnt -no OPTIONS / 2>/dev/null | tail -n 1 | tr ',' '\n' | sed -n 's/^subvol=//p' | tail -n 1)
    hm=${hm#/}
    hv=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^rootflags=//p' | tail -n 1)
    h10_kind "$hp" cmdline "$hv" "$hm"
    hv=$(grep -o 'rootflags=[^[:space:]]*' "$OUT/$hp-grub-linux.txt" | sed 's/^rootflags=//' | sort -u)
    [ -n "$hv" ] || h10_kind "$hp" grubcfg "" "$hm"
    for hx in $hv; do h10_kind "$hp" grubcfg "$hx" "$hm"; done
    printf '%s\n' "$hm" > "$OUT/$hp-root-subvol.txt"
    snapper -c root list > "$OUT/$hp-snapper-list.txt" 2>&1 || true
    uname -r > "$OUT/$hp-uname.txt" 2>&1 || true
}

# One round: $1 the round (1 or 2), $2 the marker the snapshot keeps,
# $3 the marker written after it. Rolls back and asks for a reboot.
h10_rollback() {
    r=$1
    rm -f "${MARK_DIR:?}/${2:?}" "${MARK_DIR:?}/${3:?}"
    echo "$2" > "$MARK_DIR/$2"
    sync
    n=$(snapper -c root create --description "$HX-round-$r" --print-number 2> "$OUT/snapper-create-$r.err") ||
        infra "snapper create failed (round $r)"
    case $n in '' | *[!0-9]*) infra "snapper create gave no snapshot number (round $r)" ;; esac
    printf '%s\n' "$n" > "$OUT/snapshot-number-$r.txt"
    rm -f "${MARK_DIR:?}/${2:?}"
    echo "$3" > "$MARK_DIR/$3"
    sync
    "${HX}_facts" "before_rb$r"
    gd0=$(cat "$OUT/before_rb$r-get-default.txt")
    # As pezate does, and as the first rollback from @ needs.
    snapper --ambit classic -c root rollback "$n" > "$OUT/snapper-rollback-$r.txt" 2>&1 ||
        infra "snapper rollback failed (round $r)"
    "${HX}_facts" "after_rb${r}_cmd"
    [ "$(cat "$OUT/after_rb${r}_cmd-get-default.txt")" != "$gd0" ] ||
        infra "snapper rollback did not change the default subvolume (round $r)"
    printf '%s-rb%s\n' "$HX" "$r" > "$OUT/pin-step"
    keep_out
    exit 10
}

# After a round's reboot: $1 the round, $2 the marker of the snapshot
# (back if the rollback took effect), $3 the marker written after it.
h10_after_rollback() {
    r=$1
    "${HX}_facts" "after_rb${r}_reboot"
    a=no; b=no
    [ ! -e "$MARK_DIR/$2" ] || a=yes
    [ ! -e "$MARK_DIR/$3" ] || b=yes
    if [ $a = yes ] && [ $b = no ]; then
        o=rollback-effective
    elif [ $a = no ] && [ $b = yes ]; then
        o=rollback-ineffective-pinned
    else
        o=unexpected
    fi
    observe phase "after_rb${r}_reboot" path-present "outcome:$o"
    if [ "$r" = 1 ]; then
        cp "$OUT/after_rb1_reboot-root-subvol.txt" "$OUT/rb1-root-subvol.txt"
        if [ $o = rollback-effective ]; then
            printf '%s-rb1-booted\n' "$HX" > "$OUT/pin-step"
        else
            printf '%s-stopped\n' "$HX" > "$OUT/pin-step"
        fi
        return 0
    fi
    if cmp -s "$OUT/after_rb2_reboot-root-subvol.txt" "$OUT/rb1-root-subvol.txt"; then
        observe phase after_rb2_reboot path-present "mount:same-as-rb1-root"
    else
        observe phase after_rb2_reboot path-present "mount:differs-from-rb1-root"
    fi
    printf 'done\n' > "$OUT/pin-step"
}

phase_grub_rollback() {
    MARK_DIR=$H10_DIR
    rm -rf "${OUT:?}"
    mkdir -p "$OUT"
    observe init "$id"
    [ "$(findmnt -no FSTYPE / 2>/dev/null)" = btrfs ] || blocked "/ is not btrfs"
    [ -f /etc/snapper/configs/root ] || blocked "no snapper root configuration"
    btrfs_bin > /dev/null || blocked "no btrfs program"
    rm -rf /etc/pezate-h10
    install -d -m 0755 "$H10_DIR"
    # Form C, as the image makes it: nothing names the root subvolume.
    ! grep -q 'rootflags=' /proc/cmdline || infra "the image already boots with rootflags"
    ! grep -qE '^[[:space:]]*linux[[:space:]].*rootflags=' /boot/grub/grub.cfg ||
        infra "the image's grub.cfg already has rootflags"
    ! awk '$1 !~ /^#/ && $2 == "/"' /etc/fstab | grep -q 'subvol' ||
        infra "the image's fstab already names the root subvolume"
    h10_rollback 1 M1 M2
}

phase_grub_regen() {
    MARK_DIR=$H10_DIR
    case $(cat "$OUT/pin-step" 2>/dev/null || true) in
        h10-rb1-booted) ;;
        h10-stopped)
            observe phase after_regen path-present "skipped:first-rollback-not-booted"
            return 0 ;;
        *) infra "grub-regen needs grub-rollback and its reboot first" ;;
    esac
    h10_facts before_regen
    put_back_10_linux after_regen
    # What a kernel update runs (/etc/kernel/postinst.d/zz-update-grub).
    update-grub > "$OUT/regen-update-grub.txt" 2>&1 || infra "update-grub failed"
    h10_facts after_regen
    printf 'h10-regen-done\n' > "$OUT/pin-step"
}

phase_grub_rollback_again() {
    MARK_DIR=$H10_DIR
    case $(cat "$OUT/pin-step" 2>/dev/null || true) in
        h10-regen-done) ;;
        h10-stopped)
            observe phase after_rb2_reboot path-present "skipped:first-rollback-not-booted"
            return 0 ;;
        *) infra "grub-rollback-again needs grub-regen first" ;;
    esac
    h10_rollback 2 M3 M4
}

# h13 (probe, no pezate; does a rollback on form A take effect, and
# what does a kernel update after it boot): form A, as the stock Ubuntu installer makes it (/ is the
# btrfs top level, subvolid 5, the default is 5, /boot is in the same
# btrfs, and the ESP's grub.cfg reads /boot/grub from the top level).
# Phases: forma-rollback (snapper root config made by the test if
# missing, M1 -> M2, rollback, reboot: the snapshot copy should boot),
# forma-kernel (the image's second real kernel, left uninstalled in
# $H13_KREPO, is installed with dpkg -i inside the snapshot copy, so
# its postinst runs update-initramfs and update-grub there; reboot),
# and forma-rollback-again (M3 -> M4, rollback, reboot: does the second
# switch of the default take effect?). The top level is mounted
# read-only at $H13_TOP to read its /boot; nothing writes to the ESP,
# and grub-install never runs. Markers, besides those of h10_facts
# (phases before_rb1, after_rb1_cmd, after_rb1_reboot, before_kernel,
# after_kernel_install, after_kernel_reboot, before_rb2, after_rb2_cmd,
# after_rb2_reboot; setup and snapper_rb2 for the setup facts):
#   default:kind=top                   get-default is the top level (5)
#   mount:top-level                    / is mounted from subvolid 5
#   kernel:running=<old|new|other>     uname -r against the MANIFEST
#   modules:present | modules:missing  /lib/modules/$(uname -r) in /
#   <rootcfg|topcfg>:has-new-kernel | ...:no-new-kernel   linux lines
#   <rootcfg|topcfg>:first-kernel=<old|new|other|none>    first entry
#   <rootboot|topboot>:has-new-vmlinuz | ...:no-new-vmlinuz
#   topmodules:has-new | topmodules:no-new   /usr/lib/modules at the top
#   topcfg:rootflags-kind=..., topcfg:rootflags-...   as in h10_kind
#   grubcfg:root-same-as-top | grubcfg:root-differs-from-top
#   cmdline:matches-<rootcfg|topcfg>-line | ...:no-<...>-line
#   bootimage:in-<rootcfg|topcfg> | bootimage:not-in-<...>
#   grub-read:<topcfg|rootcfg|either|unknown>  which grub.cfg the
#                                      running kernel's line came from
#   esp:prefix=<value>, esp:uuid-matches-root-fs | ...-differs-...,
#   esp:grubcfg-same-as-start | esp:grubcfg-changed-since-start
#   top:mounted-ro | top:mount-failed
#   facts:done                         this phase's facts are complete
# and the named outcomes (fact finding, any of them passes):
#   after_rb1_reboot:    outcome:rollback-effective | ...-ineffective-pinned | ...unexpected
#   after_kernel_reboot: outcome:<old|new|other>-kernel-booted,
#                        outcome:modules-present | outcome:modules-missing,
#                        outcome:grub-read-<topcfg|rootcfg|either|unknown>
#   after_rb2_reboot:    outcome:second-rollback-effective |
#                        ...-ineffective | ...-unexpected, h13:done
#   skipped:first-rollback-not-booted  the later phases did not run
H13_DIR=/etc/pezate-h13
H13_TOP=/mnt_vm/top
H13_KREPO=/var/cache/pezate-testvm/kernel-repo
H13_KEEP=/var/lib/pezate-scenario-keep

h13_mark() { observe phase "$hp" path-present "$1"; }

# /var/log mounted on its own (ub24-btrfs-top: subvol=@var-log in
# fstab), so the usual keep_out survives a switch of the default.
h13_var_log_mounted() {
    [ -n "$(findmnt -n -o TARGET --mountpoint /var/log 2>/dev/null)" ]
}

h13_top_mount() {
    ! mountpoint -q "$H13_TOP" || return 0
    tu=$(findmnt -no UUID / 2>/dev/null | head -n 1)
    [ -n "$tu" ] || return 1
    install -d -m 0755 "$H13_TOP" || return 1
    mount -o ro,subvolid=5 "UUID=$tu" "$H13_TOP"
}
h13_top_umount() {
    ! mountpoint -q "$H13_TOP" || umount "$H13_TOP" || true
}

# Without a /var/log of its own (ub24-server-inst), the results are
# kept in $H13_KEEP, a nested subvolume of the root running now, so a
# snapshot of that root leaves them out. After a switch of the default
# the root running before is still there, below the top level, so
# h13_restore_out mounts the top level read-only and takes the copy
# with the highest keep-seq. If the subvolume cannot be made (the
# empty directory a snapshot leaves for a nested subvolume would not
# go), a plain directory $H13_KEEP-plain is used instead.
h13_keep_dir() {
    if [ "$(stat -c %i "$H13_KEEP" 2>/dev/null)" = 256 ]; then
        printf '%s\n' "$H13_KEEP"
        return 0
    fi
    if kb=$(btrfs_bin); then
        if [ ! -e "$H13_KEEP" ] || rmdir "$H13_KEEP" 2>/dev/null; then
            install -d -m 0755 "${H13_KEEP%/*}"
            if "$kb" subvolume create "$H13_KEEP" > /dev/null 2>&1; then
                printf '%s\n' "$H13_KEEP"
                return 0
            fi
        fi
    fi
    install -d -m 0700 "$H13_KEEP-plain" || return 1
    printf '%s\n' "$H13_KEEP-plain"
}
h13_keep_out() {
    ks=""
    [ ! -f "$OUT/keep-seq" ] || ks=$(tr -cd '0-9' < "$OUT/keep-seq")
    ks=$((${ks:-0} + 1))
    printf '%s\n' "$ks" > "$OUT/keep-seq"
    kd=$(h13_keep_dir) || infra "cannot make a place to keep the results"
    printf '%s\n' "$kd" > "$OUT/keep-dir.txt"
    rm -rf "${kd:?}/out"
    cp -a "$OUT" "$kd/out" || infra "cannot keep the results across the reboot"
    sync
}
h13_restore_out() {
    h13_top_mount || { echo "infra: cannot mount the top level to find the kept results" >&2; exit 2; }
    kbest=""; kbs=0
    for kd in "$H13_TOP$H13_KEEP" "$H13_TOP$H13_KEEP-plain" \
        "$H13_TOP"/.snapshots/*/snapshot"$H13_KEEP" "$H13_TOP"/.snapshots/*/snapshot"$H13_KEEP-plain"; do
        [ -f "$kd/out/keep-seq" ] || continue
        ks=$(tr -cd '0-9' < "$kd/out/keep-seq")
        [ -n "$ks" ] || continue
        [ "$ks" -gt "$kbs" ] || continue
        kbs=$ks; kbest=$kd
    done
    if [ -n "$kbest" ]; then
        rm -rf "$OUT"
        cp -a "$kbest/out" "$OUT" || { h13_top_umount; echo "infra: cannot put the kept results back" >&2; exit 2; }
        printf '%s\n' "${kbest#"$H13_TOP"}" > "$OUT/keep-restored-from.txt"
    fi
    h13_top_umount
}

# The kernel versions of the linux lines of grub.cfg $1, in order.
h13_cfg_kernels() {
    grep -E '^[[:space:]]*linux[[:space:]]' "$1" 2>/dev/null | awk '{print $2}' | sed 's|^.*/vmlinuz-||'
}

# $1 rootcfg|topcfg, $2 that grub.cfg, $3 that root's /boot, $4 the new
# kernel (may be empty). Sets h13_line_<rootcfg|topcfg>=yes|no.
h13_cfg_facts() {
    cn=$1; cf=$2
    h13_cfg_kernels "$cf" > "$OUT/$hp-$cn-kernels.txt"
    ls "$3" 2>/dev/null | grep '^vmlinuz-' > "$OUT/$hp-$cn-boot.txt" || true
    ck=$(head -n 1 "$OUT/$hp-$cn-kernels.txt")
    if [ -z "$ck" ]; then
        h13_mark "$cn:first-kernel=none"
    elif [ "$ck" = "$(cat "$OUT/kernel-old.txt" 2>/dev/null)" ]; then
        h13_mark "$cn:first-kernel=old"
    elif [ -n "$4" ] && [ "$ck" = "$4" ]; then
        h13_mark "$cn:first-kernel=new"
    else
        h13_mark "$cn:first-kernel=other"
    fi
    cb=${cn%cfg}boot
    if [ -n "$4" ]; then
        if grep -qxF "$4" "$OUT/$hp-$cn-kernels.txt"; then
            h13_mark "$cn:has-new-kernel"
        else
            h13_mark "$cn:no-new-kernel"
        fi
        if [ -f "$3/vmlinuz-$4" ]; then
            h13_mark "$cb:has-new-vmlinuz"
        else
            h13_mark "$cb:no-new-vmlinuz"
        fi
    fi
    # The running kernel's line: /proc/cmdline is BOOT_IMAGE=<path> and
    # the arguments of the linux line GRUB used.
    if awk -v c="$(cat /proc/cmdline)" '
        BEGIN { n = split(c, w, /[ \t]+/); c = ""; for (i = 1; i <= n; i++) if (w[i] != "") c = c (c == "" ? "" : " ") w[i] }
        $1 == "linux" { $1 = ""; s = "BOOT_IMAGE=" substr($0, 2); if (s == c) f = 1 }
        END { exit f ? 0 : 1 }' "$cf" 2>/dev/null; then
        h13_mark "cmdline:matches-$cn-line"
        eval "h13_line_$cn=yes"
    else
        h13_mark "cmdline:no-$cn-line"
        eval "h13_line_$cn=no"
    fi
    bi=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^BOOT_IMAGE=//p' | head -n 1)
    if [ -n "$bi" ] && grep -E '^[[:space:]]*linux[[:space:]]' "$cf" 2>/dev/null | awk '{print $2}' | grep -qxF "$bi"; then
        h13_mark "bootimage:in-$cn"
    else
        h13_mark "bootimage:not-in-$cn"
    fi
}

h13_facts() {
    h10_facts "$1"
    hp=$1
    case $(cat "$OUT/$hp-get-default.txt") in *FS_TREE*) h13_mark default:kind=top ;; esac
    tm=$(findmnt -no OPTIONS / 2>/dev/null | tail -n 1 | tr ',' '\n' | sed -n 's/^subvolid=\([0-9]*\)$/\1/p' | tail -n 1)
    [ "$tm" != 5 ] || h13_mark mount:top-level
    trs=${hm:-}
    k=$(uname -r)
    if [ -d "/lib/modules/$k" ] || [ -d "/usr/lib/modules/$k" ]; then
        h13_mark modules:present
    else
        h13_mark modules:missing
    fi
    kn=$(cat "$OUT/kernel-new.txt" 2>/dev/null || true)
    if [ "$k" = "$(cat "$OUT/kernel-old.txt" 2>/dev/null)" ]; then
        h13_mark kernel:running=old
    elif [ -n "$kn" ] && [ "$k" = "$kn" ]; then
        h13_mark kernel:running=new
    else
        h13_mark kernel:running=other
    fi
    ls -d /lib/modules/* > "$OUT/$hp-root-modules.txt" 2>&1 || true
    cp /boot/grub/grub.cfg "$OUT/$hp-rootcfg.cfg" 2>/dev/null || true
    sha256sum < /boot/grub/grub.cfg 2>/dev/null | cut -d ' ' -f 1 > "$OUT/$hp-rootcfg-sha256.txt" || true
    h13_line_rootcfg=no; h13_line_topcfg=no
    h13_cfg_facts rootcfg /boot/grub/grub.cfg /boot "$kn"
    if h13_top_mount; then
        h13_mark top:mounted-ro
        tc=$H13_TOP/boot/grub/grub.cfg
        cp "$tc" "$OUT/$hp-topcfg.cfg" 2>/dev/null || true
        sha256sum < "$tc" 2>/dev/null | cut -d ' ' -f 1 > "$OUT/$hp-topcfg-sha256.txt" || true
        if cmp -s "$OUT/$hp-rootcfg-sha256.txt" "$OUT/$hp-topcfg-sha256.txt"; then
            h13_mark grubcfg:root-same-as-top
        else
            h13_mark grubcfg:root-differs-from-top
        fi
        h13_cfg_facts topcfg "$tc" "$H13_TOP/boot" "$kn"
        tv=$(grep -E '^[[:space:]]*linux[[:space:]]' "$tc" 2>/dev/null | grep -o 'rootflags=[^[:space:]]*' | sed 's/^rootflags=//' | sort -u)
        [ -n "$tv" ] || h10_kind "$hp" topcfg "" "$trs"
        for tx in $tv; do h10_kind "$hp" topcfg "$tx" "$trs"; done
        if [ -n "$kn" ]; then
            if [ -d "$H13_TOP/usr/lib/modules/$kn" ] || [ -d "$H13_TOP/lib/modules/$kn" ]; then
                h13_mark topmodules:has-new
            else
                h13_mark topmodules:no-new
            fi
        fi
        "$(btrfs_bin)" subvolume list "$H13_TOP" > "$OUT/$hp-subvolumes.txt" 2>&1 || true
        h13_top_umount
    else
        h13_mark top:mount-failed
    fi
    if [ $h13_line_topcfg = yes ] && [ $h13_line_rootcfg = yes ]; then
        h13_read=either
    elif [ $h13_line_topcfg = yes ]; then
        h13_read=topcfg
    elif [ $h13_line_rootcfg = yes ]; then
        h13_read=rootcfg
    else
        h13_read=unknown
    fi
    h13_mark "grub-read:$h13_read"
    ef=/boot/efi/EFI/ubuntu/grub.cfg
    if [ -f "$ef" ]; then
        cp "$ef" "$OUT/$hp-esp-grub.cfg"
        sha256sum < "$ef" | cut -d ' ' -f 1 > "$OUT/$hp-esp-sha256.txt"
        ep=$(sed -n "s/^set prefix=(\$root)'\([^']*\)'.*$/\1/p" "$ef" | head -n 1 | tr -cd 'A-Za-z0-9/._-')
        h13_mark "esp:prefix=${ep:-none}"
        eu=$(sed -n 's/^search\.fs_uuid[[:space:]]\{1,\}\([^[:space:]]*\).*$/\1/p' "$ef" | head -n 1)
        if [ -n "$eu" ] && [ "$eu" = "$(findmnt -no UUID / 2>/dev/null | head -n 1)" ]; then
            h13_mark esp:uuid-matches-root-fs
        else
            h13_mark esp:uuid-differs-from-root-fs
        fi
        if [ -f "$OUT/esp-sha256-start.txt" ]; then
            if cmp -s "$OUT/esp-sha256-start.txt" "$OUT/$hp-esp-sha256.txt"; then
                h13_mark esp:grubcfg-same-as-start
            else
                h13_mark esp:grubcfg-changed-since-start
            fi
        fi
    else
        h13_mark esp:no-grubcfg
    fi
    h13_mark facts:done
}

phase_forma_rollback() {
    HX=h13; MARK_DIR=$H13_DIR
    rm -rf "${OUT:?}"
    mkdir -p "$OUT"
    observe init "$id"
    hp=setup
    observe phase setup state checked
    [ "$(findmnt -no FSTYPE / 2>/dev/null)" = btrfs ] || blocked "/ is not btrfs"
    b=$(btrfs_bin) || blocked "no btrfs program"
    command -v snapper > /dev/null || blocked "no snapper program"
    gd=$("$b" subvolume get-default / 2>/dev/null | head -n 1) || gd=""
    printf '%s\n' "$gd" > "$OUT/setup-get-default.txt"
    case $gd in "ID 5 "*) ;; *) blocked "not form A: the default subvolume is not the top level" ;; esac
    tm=$(findmnt -no OPTIONS / 2>/dev/null | tail -n 1 | tr ',' '\n' | sed -n 's/^subvolid=\([0-9]*\)$/\1/p' | tail -n 1)
    [ "$tm" = 5 ] || blocked "not form A: / is not mounted from the top level"
    [ -z "$(findmnt -n -o TARGET --mountpoint /boot 2>/dev/null)" ] || blocked "not form A: /boot is a file system of its own"
    ! grep -q 'rootflags=' /proc/cmdline || blocked "not form A: the kernel command line has rootflags"
    ! awk '$1 !~ /^#/ && $2 == "/"' /etc/fstab | grep -q 'subvol' || blocked "not form A: fstab names the root subvolume"
    [ -f /boot/efi/EFI/ubuntu/grub.cfg ] || blocked "no EFI/ubuntu/grub.cfg on the ESP"
    sha256sum < /boot/efi/EFI/ubuntu/grub.cfg | cut -d ' ' -f 1 > "$OUT/esp-sha256-start.txt"
    uname -r > "$OUT/kernel-old.txt"
    if [ -f "$H13_KREPO/MANIFEST" ]; then
        h13_mark kernel-repo:present
        cp "$H13_KREPO/MANIFEST" "$OUT/kernel-MANIFEST.txt"
        sed -n 's/^# kernel=\([A-Za-z0-9.+_-]*\)$/\1/p' "$H13_KREPO/MANIFEST" | head -n 1 > "$OUT/kernel-new.txt"
        mi=$(sed -n 's/^# installed=//p' "$H13_KREPO/MANIFEST" | head -n 1)
        if [ "$mi" = "$(cat "$OUT/kernel-old.txt")" ]; then
            h13_mark kernel-repo:installed-is-running
        else
            h13_mark kernel-repo:installed-is-not-running
        fi
    else
        h13_mark kernel-repo:absent
    fi
    if h13_var_log_mounted; then
        h13_mark keep:var-log-mounted
    else
        kd=$(h13_keep_dir) || infra "cannot make a place to keep the results"
        case $kd in
            "$H13_KEEP") h13_mark keep:nested-subvolume ;;
            *) h13_mark keep:plain-dir ;;
        esac
    fi
    if [ -f /etc/snapper/configs/root ]; then
        h13_mark snapper:config-from-image
    else
        snapper -c root create-config / > "$OUT/snapper-create-config.txt" 2>&1 ||
            infra "snapper create-config failed"
        # No timeline snapshots in between the test's own.
        snapper -c root set-config TIMELINE_CREATE=no >> "$OUT/snapper-create-config.txt" 2>&1 || true
        h13_mark snapper:config-made-by-test
    fi
    "$b" subvolume list / > "$OUT/setup-subvolumes.txt" 2>&1 || true
    rm -rf "${H13_DIR:?}"
    install -d -m 0755 "$H13_DIR"
    h10_rollback 1 M1 M2
}

phase_forma_kernel() {
    HX=h13; MARK_DIR=$H13_DIR
    case $(cat "$OUT/pin-step" 2>/dev/null || true) in
        h13-rb1-booted) ;;
        h13-stopped)
            observe phase after_kernel_reboot path-present "skipped:first-rollback-not-booted"
            return 0 ;;
        *) infra "forma-kernel needs forma-rollback and its reboot first" ;;
    esac
    [ -f "$H13_KREPO/MANIFEST" ] || blocked "no second kernel in the image ($H13_KREPO/MANIFEST is missing)"
    kn=$(cat "$OUT/kernel-new.txt" 2>/dev/null || true)
    [ -n "$kn" ] || infra "the kernel-repo MANIFEST names no kernel"
    [ "$kn" != "$(uname -r)" ] || infra "the second kernel is the one running"
    ls "$H13_KREPO"/*.deb > /dev/null 2>&1 || infra "no packages in $H13_KREPO"
    (cd "$H13_KREPO" && grep -v '^#' MANIFEST | sha256sum -c -) > "$OUT/kernel-sha256-check.txt" 2>&1 ||
        infra "the kernel packages do not match the MANIFEST"
    h13_facts before_kernel
    # The normal maintainer scripts run: update-initramfs and update-grub
    # (/etc/kernel/postinst.d), inside the rolled-back snapshot copy.
    DEBIAN_FRONTEND=noninteractive dpkg -i "$H13_KREPO"/*.deb > "$OUT/kernel-dpkg.txt" 2>&1 ||
        infra "dpkg -i of the second kernel failed"
    dpkg-query -W -f='${Package} ${Version} ${Status}\n' 'linux-image-*' 'linux-modules-*' > "$OUT/kernel-installed.txt" 2>&1 || true
    h13_facts after_kernel_install
    printf 'h13-kernel\n' > "$OUT/pin-step"
    keep_out
    exit 10
}

h13_kernel_after_boot() {
    h13_facts after_kernel_reboot
    k=$(uname -r)
    if [ "$k" = "$(cat "$OUT/kernel-old.txt" 2>/dev/null)" ]; then
        h13_mark outcome:old-kernel-booted
    elif [ "$k" = "$(cat "$OUT/kernel-new.txt" 2>/dev/null)" ]; then
        h13_mark outcome:new-kernel-booted
    else
        h13_mark outcome:other-kernel-booted
    fi
    if [ -d "/lib/modules/$k" ] || [ -d "/usr/lib/modules/$k" ]; then
        h13_mark outcome:modules-present
    else
        h13_mark outcome:modules-missing
    fi
    h13_mark "outcome:grub-read-$h13_read"
    printf 'h13-kernel-booted\n' > "$OUT/pin-step"
}

phase_forma_rollback_again() {
    HX=h13; MARK_DIR=$H13_DIR
    case $(cat "$OUT/pin-step" 2>/dev/null || true) in
        h13-kernel-booted) ;;
        h13-stopped)
            observe phase after_rb2_reboot path-present "skipped:first-rollback-not-booted"
            return 0 ;;
        *) infra "forma-rollback-again needs forma-kernel and its reboot first" ;;
    esac
    # snapper in the snapshot copy: /.snapshots is a subvolume below the
    # top level, so the copy has only an empty directory there unless
    # something mounts it. Record what is there, then mount it if needed
    # (the openSUSE form mounts it from fstab).
    hp=snapper_rb2
    observe phase snapper_rb2 state checked
    if snapper -c root list > "$OUT/snapper_rb2-list.txt" 2>&1; then
        h13_mark snapper-list:ok
    else
        h13_mark snapper-list:fails
    fi
    if [ "$(stat -c %i /.snapshots 2>/dev/null)" = 256 ]; then
        h13_mark snapshots-dir:subvolume
    else
        if [ -d /.snapshots ]; then
            h13_mark snapshots-dir:plain-dir
        else
            h13_mark snapshots-dir:missing
            install -d -m 0750 /.snapshots
        fi
        tu=$(findmnt -no UUID / 2>/dev/null | head -n 1)
        mount -o subvol=/.snapshots "UUID=$tu" /.snapshots > "$OUT/snapper_rb2-mount.txt" 2>&1 ||
            infra "cannot mount the top level's .snapshots in the snapshot copy"
        h13_mark snapshots-dir:mounted-by-test
        if snapper -c root list > "$OUT/snapper_rb2-list-mounted.txt" 2>&1; then
            h13_mark snapper-list-mounted:ok
        else
            h13_mark snapper-list-mounted:fails
        fi
    fi
    h10_rollback 2 M3 M4
}

h13_after_rollback_again() {
    h10_after_rollback 2 M3 M4
    hp=after_rb2_reboot
    case $o in
        rollback-effective) h13_mark outcome:second-rollback-effective ;;
        rollback-ineffective-pinned) h13_mark outcome:second-rollback-ineffective ;;
        *) h13_mark outcome:second-rollback-unexpected ;;
    esac
    h13_mark h13:done
}

# h11 (probe): which boot configuration files a
# process can read inside the executor's sandbox and inside the rollback
# helper's, with the units as shipped. The case's bootprobe.sh reports
# "bootprobe: <name>:<readable|unreadable|not-found>" for /proc/cmdline
# (cmdline), /proc/self/mountinfo (self-mountinfo), /etc/fstab (fstab),
# /etc/default/grub (default-grub), /etc/os-release (os-release),
# /boot/grub/grub.cfg (grub.cfg), /boot/grub/grubenv (grubenv), the
# ESP's EFI/ubuntu/grub.cfg (esp-grub.cfg; the image's ESP comes from
# grub-install --bootloader-id=ubuntu, a real installer's may differ)
# and the first efivars LoaderInfo-* (LoaderInfo), plus
# efivars:dir-present|dir-not-found and done. not-found means the
# process could not see it (missing, or a directory above it is not
# searchable); host: tells which. It runs:
#   host:      as root, outside any sandbox (the control)
#   user:      as pezate-exec, outside any sandbox (file modes alone)
#   exec:      in a copy of pezated-exec.service (systemctl cat, with
#              ExecStart, Type, Restart*, output and [Install] replaced;
#              the copy's sandbox properties are compared with the
#              shipped unit's: exec-probe:props-same | ...-differ)
#   helper:    in pezate-rollback@scenario_probe.service, whose
#              instance-only drop-in replaces ExecStart and sets
#              StandardOutput (compared with an instance without it:
#              helper-probe:props-same | helper-probe:props-differ)
# <who>-unit:result=success when that unit ended well. The ESP's mount
# (findmnt, its fstab line, the modes of /boot/efi, EFI/ubuntu and
# its grub.cfg, and that grub.cfg itself) is copied to esp-*.txt and
# marked esp-mount:<umask|fmask|dmask>=<value> and
# esp-mode:<path>:<mode>:<owner>. Then a GRUB superuser and a dummy
# password are added (a test-only file in /etc/grub.d), update-grub
# runs, and host-pw:, user-pw:, exec-pw: and helper-pw: repeat in
# after_bootprobe_pw (password:set when grub.cfg has it).
# grubcfg-mode:<mode>:<owner> in both phases, and
# grubcfg-mode-restored:<mode>:<owner> once the password is removed
# again. The VM is not rebooted while the password is set.
BOOTPROBE_DIR=/usr/local/libexec/pezate-scenario
BOOTPROBE_OUT=/run/pezate-scenario-probe
EXEC_PROBE_UNIT=pezate-scenario-execprobe.service
SANDBOX_PROPS=User,Group,SupplementaryGroups,DynamicUser,ProtectSystem,ProtectHome,ProtectProc,ProcSubset,PrivateTmp,PrivateDevices,PrivateNetwork,PrivateUsers,PrivateMounts,MountAPIVFS,ReadWritePaths,ReadOnlyPaths,InaccessiblePaths,ExecPaths,NoExecPaths,TemporaryFileSystem,BindPaths,BindReadOnlyPaths,RootDirectory,RootImage,CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,SystemCallFilter,RestrictAddressFamilies,RestrictNamespaces,ProtectKernelTunables,ProtectKernelModules,ProtectKernelLogs,ProtectControlGroups,ProtectClock,ProtectHostname,UMask

# $1 the probe's output, $2 the phase, $3 the marker prefix.
bootprobe_marks() {
    sed -n 's/^bootprobe: \([A-Za-z0-9._:=-]*\)$/\1/p' "$1" |
        while read -r k; do observe phase "$2" path-present "$3:$k"; done
}

# $1 the phase, $2 a suffix for the prefixes: root and pezate-exec,
# without a sandbox.
bootprobe_plain() {
    sh "$BOOTPROBE_DIR/bootprobe.sh" > "$OUT/bootprobe-host$2.txt" 2>&1 ||
        infra "bootprobe.sh failed as root"
    bootprobe_marks "$OUT/bootprobe-host$2.txt" "$1" "host$2"
    runuser -u pezate-exec -- /bin/sh "$BOOTPROBE_DIR/bootprobe.sh" > "$OUT/bootprobe-user$2.txt" 2>&1 || true
    bootprobe_marks "$OUT/bootprobe-user$2.txt" "$1" "user$2"
}

# $1 the phase, $2 the marker prefix, $3 the unit, $4 the file its
# StandardOutput goes to.
bootprobe_unit() {
    rm -f "${4:?}"
    systemctl start "$3" > /dev/null 2>&1 || true
    systemctl show "$3" -p Result -p ExecMainStatus > "$OUT/bootprobe-$2-result.txt" 2>&1 || true
    if grep -qx 'Result=success' "$OUT/bootprobe-$2-result.txt"; then
        observe phase "$1" path-present "$2-unit:result=success"
    fi
    cp "$4" "$OUT/bootprobe-$2.txt" 2>/dev/null || : > "$OUT/bootprobe-$2.txt"
    bootprobe_marks "$OUT/bootprobe-$2.txt" "$1" "$2"
}

# $1 the phase, $2 the marker prefix.
grubcfg_mode() {
    m=$(stat -c '%a:%U' /boot/grub/grub.cfg 2>/dev/null) || m=none
    observe phase "$1" path-present "$2:$m"
}

phase_bootprobe() {
    observe phase after_bootprobe state checked
    [ -f /usr/lib/systemd/system/pezated-exec.service ] ||
        failed "the package did not install pezated-exec.service"
    [ -f /usr/lib/systemd/system/pezate-rollback@.service ] ||
        failed "the package did not install pezate-rollback@.service"
    [ -f "$CASE/bootprobe.sh" ] || infra "no bootprobe.sh in the case"
    # PrivateTmp hides /var/tmp, so the script goes where both sandboxes
    # can read it; their output files are opened by systemd, outside them.
    install -d -m 0755 "$BOOTPROBE_DIR" "$BOOTPROBE_OUT"
    install -m 0644 "$CASE/bootprobe.sh" "$BOOTPROBE_DIR/bootprobe.sh"
    grubcfg_mode after_bootprobe grubcfg-mode
    # The ESP as mounted: its masks decide what pezate-exec can see.
    findmnt -no SOURCE,FSTYPE,OPTIONS /boot/efi > "$OUT/esp-findmnt.txt" 2>&1 || true
    awk '$1 !~ /^#/ && $2 == "/boot/efi"' /etc/fstab > "$OUT/esp-fstab.txt" 2>&1 || true
    stat -c '%a %U %n' /boot/efi /boot/efi/EFI/ubuntu /boot/efi/EFI/ubuntu/grub.cfg > "$OUT/esp-stat.txt" 2>&1 || true
    # Small (search.fs_uuid, set prefix, configfile): its prefix is
    # compared by hand with the / subvolume path.
    head -c 4096 /boot/efi/EFI/ubuntu/grub.cfg > "$OUT/esp-grub.cfg.txt" 2>&1 || true
    # The whole grub.cfg as update-grub wrote it (before the password
    # round below), and /etc/default/grub, as fixtures for the gates.
    cp /boot/grub/grub.cfg "$OUT/grub.cfg.txt" 2>/dev/null || true
    od -An -c /boot/grub/grubenv > "$OUT/grubenv-od.txt" 2>/dev/null || true
    cp /etc/default/grub "$OUT/default-grub.txt" 2>/dev/null || true
    cp /proc/self/mountinfo "$OUT/host-mountinfo.txt" 2>/dev/null || true
    # Every file on the ESP (is there a grubx64.efi under EFI/BOOT without
    # a grub.cfg next to it?), the names in /etc/grub.d (leftovers such as
    # .dpkg-* make the gate say unknown) and how grub.cfg uses vt_handoff.
    find /boot/efi -xdev -printf '%M %u %s %p\n' > "$OUT/esp-files.txt" 2>&1 || true
    for b in /boot/efi/EFI/BOOT /boot/efi/EFI/boot; do
        [ -d "$b" ] || continue
        for e in "$b"/*.efi "$b"/*.EFI; do
            [ -e "$e" ] || continue
            observe phase after_bootprobe path-present "esp-boot-efi:${e##*/}"
        done
        if [ -e "$b/grub.cfg" ]; then g=present; else g=absent; fi
        observe phase after_bootprobe path-present "esp-boot-grubcfg:$g"
    done
    ls -la /etc/grub.d > "$OUT/grub.d-list.txt" 2>&1 || true
    for f in /etc/grub.d/*; do printf "%s: %s\n" "$f" "$(dpkg -S "$f" 2>/dev/null | cut -d: -f1 || true)"; done > "$OUT/grub.d-owners.txt" 2>&1 || true
    for f in /etc/grub.d/*; do [ -f "$f" ] && ! dpkg -S "$f" >/dev/null 2>&1 && cp "$f" "$OUT/grub.d-unowned-${f##*/}.txt"; done 2>/dev/null || true
    sha256sum /etc/grub.d/* > "$OUT/grub.d-sha256.txt" 2>/dev/null || true
    efibootmgr -v > "$OUT/efibootmgr.txt" 2>&1 || echo "efibootmgr: rc=$?" >> "$OUT/efibootmgr.txt"
    for p in BOOTX64.EFI:shimx64.efi mmx64.efi:mmx64.efi grubx64.efi:grubx64.efi; do a=/boot/efi/EFI/BOOT/${p%%:*}; b=/boot/efi/EFI/ubuntu/${p#*:}; if [ ! -e "$a" ]; then r=absent; elif cmp -s "$a" "$b"; then r=same; else r=differs; fi; echo "EFI/BOOT/${p%%:*} vs EFI/ubuntu/${p#*:}: $r"; done > "$OUT/esp-cmp.txt" 2>&1 || true
    for n in /etc/grub.d/*; do
        [ -e "$n" ] || continue
        case "${n##*/}" in
            *.dpkg-*|*.ucf-*|*~|*.bak|*.orig) observe phase after_bootprobe path-present "grub.d-leftover:${n##*/}" ;;
        esac
    done
    grep -n 'vt_handoff' /boot/grub/grub.cfg > "$OUT/grubcfg-vt_handoff.txt" 2>&1 || true
    # The value of LoaderInfo (4 attribute bytes, then UTF-16LE): which
    # boot loader started this boot. Recorded so the gate can match on the
    # exact prefix. Marker: loaderinfo:<value with spaces as _> or none.
    li=none
    for f in /sys/firmware/efi/efivars/LoaderInfo-*; do
        [ -r "$f" ] || continue
        # Decode the UTF-16LE with python3 (no iconv on the image); keep
        # the raw bytes as hex too.
        od -An -tx1 -v "$f" > "$OUT/loaderinfo-hex.txt" 2>&1 || true
        li=$(python3 -I -c 'import sys
b = open(sys.argv[1], "rb").read()[4:516]
t = b.decode("utf-16-le", "replace").rstrip("\x00")
print("".join(c if c.isascii() and (c.isalnum() or c in ".+~-") else "_" for c in t), end="")' "$f" 2>/dev/null) || li=unreadable
        printf '%s %s\n' "${f##*/}" "$li" > "$OUT/loaderinfo.txt"
        break
    done
    observe phase after_bootprobe path-present "loaderinfo:${li:-empty}"
    findmnt -no OPTIONS /boot/efi 2>/dev/null | tr ',' '\n' |
        sed -n 's/^\(umask\|fmask\|dmask\)=\([0-7]*\)$/\1=\2/p' |
        while read -r k; do observe phase after_bootprobe path-present "esp-mount:$k"; done
    for f in /boot/efi /boot/efi/EFI/ubuntu /boot/efi/EFI/ubuntu/grub.cfg; do
        m=$(stat -c '%a:%U' "$f" 2>/dev/null) || m=none
        observe phase after_bootprobe path-present "esp-mode:$f:$m"
    done
    bootprobe_plain after_bootprobe ""

    # The executor: a copy of the shipped unit with its drop-ins
    # (systemctl cat), running the probe once instead of the daemon.
    systemctl cat pezated-exec.service > "$OUT/execprobe-source.txt" 2>&1 ||
        infra "systemctl cat pezated-exec.service failed"
    {
        awk '/^\[/ { sec = $0 }
             sec == "[Install]" { next }
             /^\[/ { print; next }
             sec == "[Service]" && /^(ExecStart|ExecStartPre|ExecStartPost|ExecReload|ExecStop|ExecStopPost|ExecCondition|Type|Restart|RestartSec|RestartPreventExitStatus|RestartForceExitStatus|SuccessExitStatus|StandardOutput|StandardError|WatchdogSec|NotifyAccess)=/ { next }
             { print }' "$OUT/execprobe-source.txt"
        printf '\n[Service]\nType=oneshot\nStandardOutput=truncate:%s/exec.txt\nStandardError=journal\nExecStart=/bin/sh %s/bootprobe.sh\n' \
            "$BOOTPROBE_OUT" "$BOOTPROBE_DIR"
    } > "/etc/systemd/system/$EXEC_PROBE_UNIT"
    cp "/etc/systemd/system/$EXEC_PROBE_UNIT" "$OUT/execprobe-unit.txt"
    # The rollback helper: one instance, ExecStart and output replaced.
    hu=pezate-rollback@scenario_probe.service
    install -d -m 0755 "/etc/systemd/system/$hu.d"
    printf '[Service]\nExecStart=\nExecStart=/bin/sh %s/bootprobe.sh\nStandardOutput=truncate:%s/helper.txt\n' \
        "$BOOTPROBE_DIR" "$BOOTPROBE_OUT" > "/etc/systemd/system/$hu.d/50-scenario-probe.conf"
    cp "/etc/systemd/system/$hu.d/50-scenario-probe.conf" "$OUT/helperprobe-dropin.conf"
    systemctl daemon-reload || infra "daemon-reload failed"

    systemctl show pezated-exec.service -p "$SANDBOX_PROPS" 2>&1 | LC_ALL=C sort > "$OUT/execprobe-props-shipped.txt" || true
    systemctl show "$EXEC_PROBE_UNIT" -p "$SANDBOX_PROPS" 2>&1 | LC_ALL=C sort > "$OUT/execprobe-props-copy.txt" || true
    if [ -s "$OUT/execprobe-props-shipped.txt" ] && cmp -s "$OUT/execprobe-props-shipped.txt" "$OUT/execprobe-props-copy.txt"; then
        observe phase after_bootprobe path-present "exec-probe:props-same"
    else
        observe phase after_bootprobe path-present "exec-probe:props-differ"
    fi
    systemctl show pezate-rollback@scenario_ref.service -p "$SANDBOX_PROPS" 2>&1 | LC_ALL=C sort > "$OUT/helperprobe-props-shipped.txt" || true
    systemctl show "$hu" -p "$SANDBOX_PROPS" 2>&1 | LC_ALL=C sort > "$OUT/helperprobe-props-instance.txt" || true
    if [ -s "$OUT/helperprobe-props-shipped.txt" ] && cmp -s "$OUT/helperprobe-props-shipped.txt" "$OUT/helperprobe-props-instance.txt"; then
        observe phase after_bootprobe path-present "helper-probe:props-same"
    else
        observe phase after_bootprobe path-present "helper-probe:props-differ"
    fi

    bootprobe_unit after_bootprobe exec "$EXEC_PROBE_UNIT" "$BOOTPROBE_OUT/exec.txt"
    bootprobe_unit after_bootprobe helper "$hu" "$BOOTPROBE_OUT/helper.txt"

    # A GRUB password (grub-mkconfig is believed to leave grub.cfg
    # unreadable to others then, to be checked here): a test-only
    # superuser and a dummy password, removed again below.
    observe phase after_bootprobe_pw state checked
    pw=$(printf 'p\np\n' | grub-mkpasswd-pbkdf2 2>/dev/null |
        sed -n 's/^.* \(grub\.pbkdf2\.[A-Za-z0-9.]*\)$/\1/p' | tail -n 1)
    [ -n "$pw" ] || infra "grub-mkpasswd-pbkdf2 gave no hash"
    gp=/etc/grub.d/41_pezate_scenario
    printf '#!/bin/sh\ncat <<EOF\nset superusers="scenario"\npassword_pbkdf2 scenario %s\nEOF\n' "$pw" > "$gp"
    chmod 0755 "$gp"
    update-grub > "$OUT/bootprobe-update-grub-pw.txt" 2>&1 || infra "update-grub failed with the password"
    if grep -q '^password_pbkdf2 scenario ' /boot/grub/grub.cfg 2>/dev/null; then
        observe phase after_bootprobe_pw path-present "password:set"
    fi
    grubcfg_mode after_bootprobe_pw grubcfg-mode
    bootprobe_plain after_bootprobe_pw "-pw"
    bootprobe_unit after_bootprobe_pw exec-pw "$EXEC_PROBE_UNIT" "$BOOTPROBE_OUT/exec.txt"
    bootprobe_unit after_bootprobe_pw helper-pw "$hu" "$BOOTPROBE_OUT/helper.txt"
    rm -f /etc/grub.d/41_pezate_scenario
    update-grub > "$OUT/bootprobe-update-grub-restored.txt" 2>&1 || infra "update-grub failed after removing the password"
    grubcfg_mode after_bootprobe_pw grubcfg-mode-restored
    rm -f "/etc/systemd/system/$EXEC_PROBE_UNIT" "/etc/systemd/system/$hu.d/50-scenario-probe.conf"
    rmdir "/etc/systemd/system/$hu.d" 2>/dev/null || true
    systemctl daemon-reload || true
}

# h15 (probe, without pezate; image ub24-btrfs-top): which grub.cfg on
# the ESP does GRUB read when the firmware boots the removable path?
# The VM's firmware variables are a fresh copy for each run, so there
# is no Ubuntu boot entry and the firmware starts EFI/BOOT/BOOTX64.EFI
# (shim), which loads EFI/BOOT/grubx64.efi. Gate 2's fallback rule
# (pezate-rollback boot.rs read_esp) assumes that GRUB reads
# EFI/ubuntu/grub.cfg. Phase esp-probe (records setup, reboots;
# after-reboot records after_probe_reboot):
#   - efibootmgr -v before (efi_boot_marks, markers boot:<...>)
#   - /boot/grub copied to $H15_PROBE, $H15_ARG added to every linux
#     line of the copy's grub.cfg
#   - only the prefix line of EFI/ubuntu/grub.cfg changed to
#     '/boot/grub-pezate-probe' (the original kept in $H15_KEEP), then
#     reboot
#   - after the reboot: /proc/cmdline, efibootmgr again, then the ESP's
#     grub.cfg put back from the copy and the probe directory removed
# If GRUB cannot use the probe prefix the VM does not boot: the runner
# stops on its reboot wait (an infrastructure result, see the serial
# log). Markers:
#   setup: esp:no-fbx64 | esp:fbx64-present (with fbx64.efi, shim would
#          make boot entries itself), esp:fallback-grub-same-as-ubuntu |
#          ...-differs-from-ubuntu | ...-absent,
#          esp:uuid-matches-root-fs | ...-differs-..., esp-cfg:lines=<n>,
#          probe-cfg:linux-lines=<n>, probe-cfg:linux-lines-marked,
#          esp-cfg:prefix-only-changed, setup:done
#   after_probe_reboot: esp-ubuntu-cfg:read | esp-ubuntu-cfg:not-read
#          ($H15_ARG on /proc/cmdline or not),
#          esp-cfg:restored-same | esp-cfg:restored-differs |
#          esp-cfg:backup-missing, probe-dir:removed,
#          grubcfg:same-as-before | grubcfg:changed, h15:done
#   both:  boot:<...> of efi_boot_marks
# The SHA-256 of the ESP's grub.cfg: esp-sha256-before.txt,
# esp-sha256-probe.txt, esp-sha256-restored.txt.
H15_PROBE=/boot/grub-pezate-probe
H15_ARG=pezate_probe=esp-ubuntu
H15_ESPCFG=/boot/efi/EFI/ubuntu/grub.cfg
H15_KEEP=/root/pezate-h15-esp-grub.cfg
H15_PREFIX_OLD="set prefix=(\$root)'/boot/grub'"
H15_PREFIX_NEW="set prefix=(\$root)'/boot/grub-pezate-probe'"

h15_mark() { observe phase "$hp" path-present "$1"; }

phase_esp_probe() {
    rm -rf "${OUT:?}"
    mkdir -p "$OUT"
    observe init "$id"
    hp=setup
    observe phase setup state checked
    [ "$(findmnt -no FSTYPE / 2>/dev/null)" = btrfs ] || blocked "/ is not btrfs"
    [ -z "$(findmnt -n -o TARGET --mountpoint /boot 2>/dev/null)" ] ||
        blocked "not form A: /boot is a file system of its own"
    [ "$(findmnt -no FSTYPE /boot/efi 2>/dev/null | head -n 1)" = vfat ] || blocked "no vfat ESP at /boot/efi"
    [ -f "$H15_ESPCFG" ] || blocked "no EFI/ubuntu/grub.cfg on the ESP"
    [ -f /boot/grub/grub.cfg ] || blocked "no /boot/grub/grub.cfg"
    [ "$(grep -cxF "$H15_PREFIX_OLD" "$H15_ESPCFG" || true)" = 1 ] ||
        blocked "EFI/ubuntu/grub.cfg has not exactly one prefix line for /boot/grub"
    [ ! -e "$H15_PROBE" ] || infra "$H15_PROBE exists already"
    ! tr ' ' '\n' < /proc/cmdline | grep -qxF "$H15_ARG" ||
        infra "$H15_ARG is on the command line before the probe"
    command -v efibootmgr > /dev/null 2>&1 || blocked "no efibootmgr"
    efi_boot_marks setup setup boot
    if [ -e /boot/efi/EFI/BOOT/fbx64.efi ]; then h15_mark esp:fbx64-present; else h15_mark esp:no-fbx64; fi
    if [ ! -f /boot/efi/EFI/BOOT/grubx64.efi ]; then
        h15_mark esp:fallback-grub-absent
    elif cmp -s /boot/efi/EFI/BOOT/grubx64.efi /boot/efi/EFI/ubuntu/grubx64.efi; then
        h15_mark esp:fallback-grub-same-as-ubuntu
    else
        h15_mark esp:fallback-grub-differs-from-ubuntu
    fi
    # Gate 2's condition for accepting the fallback GRUB: BOOTX64.EFI is
    # the same shim as EFI/ubuntu, and EFI/BOOT holds only BOOTX64.EFI,
    # mmx64.efi and grub*.efi (names compared in lower case).
    if cmp -s /boot/efi/EFI/BOOT/BOOTX64.EFI /boot/efi/EFI/ubuntu/shimx64.efi; then
        h15_mark esp:fallback-shim-same-as-ubuntu
    else
        h15_mark esp:fallback-shim-differs-from-ubuntu
    fi
    other=$(find /boot/efi/EFI/BOOT -mindepth 1 -maxdepth 1 -printf '%f\n' |
        tr 'A-Z' 'a-z' | grep -vx -e bootx64.efi -e mmx64.efi -e 'grub[a-z0-9]*\.efi' || true)
    if [ -z "$other" ]; then h15_mark esp:fallback-names-known; else
        printf '%s\n' "$other" > "$OUT/esp-boot-other-names.txt"
        h15_mark esp:fallback-names-other
    fi
    ls -lR /boot/efi/EFI > "$OUT/esp-tree.txt" 2>&1 || true
    cp "$H15_ESPCFG" "$OUT/esp-grub.cfg-before"
    sha256sum < "$H15_ESPCFG" | cut -d ' ' -f 1 > "$OUT/esp-sha256-before.txt"
    h15_mark "esp-cfg:lines=$(wc -l < "$H15_ESPCFG" | tr -cd '0-9')"
    eu=$(sed -n 's/^search\.fs_uuid[[:space:]]\{1,\}\([^[:space:]]*\).*$/\1/p' "$H15_ESPCFG" | head -n 1)
    if [ -n "$eu" ] && [ "$eu" = "$(findmnt -no UUID / 2>/dev/null | head -n 1)" ]; then
        h15_mark esp:uuid-matches-root-fs
    else
        h15_mark esp:uuid-differs-from-root-fs
    fi
    sha256sum < /boot/grub/grub.cfg | cut -d ' ' -f 1 > "$OUT/grubcfg-sha256-before.txt"

    # The copy GRUB is to read: the same files, the probe argument on
    # every linux line.
    cp -a /boot/grub "$H15_PROBE" || infra "cannot copy /boot/grub to $H15_PROBE"
    pc=$H15_PROBE/grub.cfg
    nl=$(grep -cE '^[[:space:]]*linux[[:space:]]' "$pc" || true)
    [ "${nl:-0}" -gt 0 ] || infra "no linux lines in $pc"
    sed -i -E "s/^([[:space:]]*linux[[:space:]].*)\$/\\1 $H15_ARG/" "$pc" || infra "cannot edit $pc"
    nm=$(grep -E '^[[:space:]]*linux[[:space:]]' "$pc" | grep -c " $H15_ARG\$" || true)
    [ "$nm" = "$nl" ] || infra "not every linux line of $pc got $H15_ARG"
    cp "$pc" "$OUT/probe-grub.cfg"
    h15_mark "probe-cfg:linux-lines=$nl"
    h15_mark probe-cfg:linux-lines-marked
    ! grep -qF "$H15_ARG" /boot/grub/grub.cfg || infra "/boot/grub/grub.cfg changed with the copy"

    # Only the prefix line of the ESP's grub.cfg changes. It is written
    # in place (no rename on the ESP) from a copy checked first.
    cp -p "$H15_ESPCFG" "$H15_KEEP" && cmp -s "$H15_ESPCFG" "$H15_KEEP" ||
        infra "cannot keep a copy of the ESP's grub.cfg in $H15_KEEP"
    awk -v o="$H15_PREFIX_OLD" -v n="$H15_PREFIX_NEW" '$0 == o { print n; next } { print }' \
        "$H15_KEEP" > "$OUT/esp-grub.cfg-probe" || infra "cannot make the probe ESP grub.cfg"
    [ "$(diff "$H15_KEEP" "$OUT/esp-grub.cfg-probe" | grep -c '^[<>]')" = 2 ] &&
        grep -qxF "$H15_PREFIX_NEW" "$OUT/esp-grub.cfg-probe" ||
        infra "the probe ESP grub.cfg differs in more than the prefix line"
    cat "$OUT/esp-grub.cfg-probe" > "$H15_ESPCFG" || {
        cat "$H15_KEEP" > "$H15_ESPCFG"; sync
        infra "cannot write the ESP's grub.cfg (put back)"
    }
    sync
    if ! cmp -s "$OUT/esp-grub.cfg-probe" "$H15_ESPCFG"; then
        cat "$H15_KEEP" > "$H15_ESPCFG"; sync
        infra "the ESP's grub.cfg does not read back as written (put back)"
    fi
    sha256sum < "$H15_ESPCFG" | cut -d ' ' -f 1 > "$OUT/esp-sha256-probe.txt"
    h15_mark esp-cfg:prefix-only-changed
    h15_mark setup:done
    printf 'h15-probe\n' > "$OUT/pin-step"
    keep_out
    exit 10
}

h15_after_reboot() {
    hp=after_probe_reboot
    observe phase "$hp" state checked
    cat /proc/cmdline > "$OUT/$hp-cmdline.txt" 2>&1 || true
    if tr ' ' '\n' < /proc/cmdline | grep -qxF "$H15_ARG"; then
        h15_mark esp-ubuntu-cfg:read
    else
        h15_mark esp-ubuntu-cfg:not-read
    fi
    efi_boot_marks "$hp" "$hp" boot
    if [ -f "$H15_KEEP" ]; then
        cat "$H15_KEEP" > "$H15_ESPCFG" || infra "cannot put the ESP's grub.cfg back"
        sync
        sha256sum < "$H15_ESPCFG" | cut -d ' ' -f 1 > "$OUT/esp-sha256-restored.txt"
        if cmp -s "$OUT/esp-sha256-before.txt" "$OUT/esp-sha256-restored.txt"; then
            h15_mark esp-cfg:restored-same
            rm -f "$H15_KEEP"
        else
            h15_mark esp-cfg:restored-differs
        fi
    else
        h15_mark esp-cfg:backup-missing
    fi
    rm -rf "${H15_PROBE:?}"
    [ -e "$H15_PROBE" ] || h15_mark probe-dir:removed
    sha256sum < /boot/grub/grub.cfg | cut -d ' ' -f 1 > "$OUT/grubcfg-sha256-after.txt"
    if cmp -s "$OUT/grubcfg-sha256-before.txt" "$OUT/grubcfg-sha256-after.txt"; then
        h15_mark grubcfg:same-as-before
    else
        h15_mark grubcfg:changed
    fi
    h15_mark h15:done
}

phase_after_reboot() {
    case $(cat "$OUT/pin-step" 2>/dev/null || true) in
        pinned) pin_after_boot; return 0 ;;
        rolled-back) pin_after_rollback; return 0 ;;
        h10-rb1) MARK_DIR=$H10_DIR; h10_after_rollback 1 M1 M2; return 0 ;;
        h10-rb2) MARK_DIR=$H10_DIR; h10_after_rollback 2 M3 M4; return 0 ;;
        h13-rb1) HX=h13; MARK_DIR=$H13_DIR; h10_after_rollback 1 M1 M2; return 0 ;;
        h13-kernel) HX=h13; MARK_DIR=$H13_DIR; h13_kernel_after_boot; return 0 ;;
        h13-rb2) HX=h13; MARK_DIR=$H13_DIR; h13_after_rollback_again; return 0 ;;
        s96-reboot) s96_after_reboot; return 0 ;;
        h15-probe) h15_after_reboot; return 0 ;;
        h16-grub) h16_after_grub_reboot; return 0 ;;
        h16-switched) h16_after_switch_reboot; return 0 ;;
        mount-break) mount_break_after_boot; return 0 ;;
        ag-swap) ag_swap_after_reboot; return 0 ;;
    esac
    # r03: the reboot after the newer executor rolled back a plan of the
    # older pezate brings back the older one (lib/upgrade_interrupt_guest.sh).
    if [ -n "$(conf_opt UPGRADE_INTERRUPT_AT)" ]; then
        ui_after_reboot
        return 0
    fi
    # Right after boot the executor may not answer yet (a large audit log
    # is read first); wait for it before the first status read.
    exec_answer_wait "after_reboot$SUF"
    # STATE_MARKS=yes (s94): the executor may have lost its state, or not
    # be running, so the plan may be unknown to it: record "unknown"
    # instead of stopping as blocked. The log from before the reboot is
    # kept apart first (record_state_marks).
    if [ "$(conf_opt STATE_MARKS)" = yes ]; then
        cp "$OUT/audit.jsonl" "$OUT/audit-before-reboot.jsonl" 2>/dev/null || true
        s=$(plan_field state)
        record_phase "after_reboot$SUF" "${s:-unknown}"
        return 0
    fi
    record_phase "after_reboot$SUF" "$(plan_state)"
}

# s96 (P4 of the product specification): kernel advisories are judged by
# the kernel running now (pezated-plan, kernel.rs), not only by the
# installed image packages. The planner runs as its shipped unit
# (ProcSubset=pid), with no --osrelease anywhere: the release comes from
# uname(2). The path where the release cannot be read
# (running_kernel_unknown) is covered by the planner's unit tests only;
# the VM does not fake it, a marker just records whether it showed up.
#
# KERNEL_SETUP (prepare, after pezate is installed, before the notices
# are filled in):
#   running-only  record the running kernel; nothing is installed
#   install-new   also install the image's second real kernel, left
#                 uninstalled in $H13_KREPO (checked against its
#                 MANIFEST as in h13; without it the case is blocked),
#                 with dpkg -i, and do not reboot
# The running release must have the shape <upstream>-<abi>-<flavour> and
# its image package must be installed; otherwise the case is blocked
# (it could only show running_kernel_unknown). Placeholders for the
# notices: @KERNEL_UPSTREAM@, @KERNEL_FLAVOUR@ of the running release and,
# with install-new, @KERNEL_NEW_PACKAGE@ and @KERNEL_NEW_VERSION@ (the
# second kernel's image package and its version). Markers in
# after_prepare: kernel-setup:<kind>, kernel:running-image=<name>,
# kernel:new-installed, kernel:reboot-required-file.
#
# Phases: kernelfacts (after plan; records after_kernelfacts) and
# kernel-reboot (records before_kernel_reboot, reboots; after-reboot
# records after_kernel_reboot the same way). Each recording runs the
# planner's unit once more with --write-request only (nothing is
# submitted, so a refusal at submit does not hide the facts) and adds:
#   kernel:running=<old|new|other>     uname -r against prepare's record
#   planner-unit:no-osrelease | planner-unit:osrelease-given
#   planner-unit:procsubset=<value>
#   planner-run:ok | planner-run:failed
#   planner-said:<running_kernel_unknown|running_kernel_fix_not_installed>
#                                      the warning lines on its stderr
#   planner-said:<too_many_affected|facts_too_large>
#   planner-said:nothing-to-plan, planner-said:reboot-fixes,
#   planner-said:fixed-kernel-not-installed   its "nothing to plan" line
#   planner-said:request-written
#   planner-facts:read | planner-facts:none | planner-facts:unreadable
#   planner-fact:running_kernel_release=<release> | ...:absent
#   running-kernel:release-matches-uname | ...:release-differs-from-uname
#   planner-fact:running_kernel:present | ...:absent
#   planner-fact:running_kernel:<package|installed|open|kev|reboot_fixes|highest_fixed>=<value>
#   running-kernel:package-is-running-image, ...:summary-release-matches-uname,
#   running-kernel:installed-is-dpkg-version,
#   running-kernel:highest-fixed-is-new-kernel
#   planner-fact:running_kernel_older=<true|false>
#   planner-code:<code>                each entry of the facts' codes
#   planner-fact:advisories=<n>, planner-fact:advisory-package:<name>
#   status-warning:<code>, status-text:running-kernel-older-line
#   show:ok, show:has-running-kernel-older | show:no-running-kernel-older,
#   show-warning:<code>, show:failed:<code>,
#   show:not-reachable-submit-refused
#   kfacts:done
# The facts are kept as facts-<phase>.json, the request as
# request-<phase>.json, the planner's journal of that run as
# planner-run-<phase>.txt.
S96_RELEASE_RE='^[0-9][0-9.]*-[0-9][0-9]*-[a-z0-9][a-z0-9-]*$'
S96_VERSION_RE='^[0-9][A-Za-z0-9.+~-]*$'
# The line status and show print for running_kernel_older
# (pezate-cli status.rs warning_lines, heading.rs RUNNING_KERNEL_OLDER_HINT).
S96_OLDER_LINE='Warning: running_kernel_older: The running kernel is older than the newest installed kernel; kernel fixes take effect only after a reboot into it.'

s96_installed() {
    [ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | cut -c 1-2)" = ii ]
}

kernel_setup() {
    ks=$(conf_opt KERNEL_SETUP)
    [ -n "$ks" ] || return 0
    case $ks in
        running-only | install-new) ;;
        *) infra "unknown KERNEL_SETUP: $ks" ;;
    esac
    kr=$(uname -r)
    printf '%s\n' "$kr" | grep -Eq "$S96_RELEASE_RE" ||
        blocked "the running release is not <upstream>-<abi>-<flavour>: $kr"
    printf '%s' "$kr" > "$OUT/kernel-old.txt"
    printf '%s' "${kr%%-*}" > "$OUT/kernel-upstream.txt"
    krest=${kr#*-}
    printf '%s' "${krest#*-}" > "$OUT/kernel-flavour.txt"
    ri=""
    for p in linux-image- linux-image-unsigned-; do
        if s96_installed "$p$kr"; then
            ri=$p$kr
            break
        fi
    done
    [ -n "$ri" ] || blocked "the running kernel's image package is not installed"
    printf '%s' "$ri" > "$OUT/kernel-running-package.txt"
    dpkg-query -W -f='${Version}' "$ri" > "$OUT/kernel-running-version.txt"
    observe phase after_prepare path-present "kernel-setup:$ks"
    observe phase after_prepare path-present "kernel:running-image=$ri"
    dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' 'linux-image-*' \
        > "$OUT/kernel-images-prepare-before.txt" 2>&1 || true
    [ "$ks" = install-new ] || return 0

    [ -f "$H13_KREPO/MANIFEST" ] || blocked "no second kernel in the image ($H13_KREPO/MANIFEST is missing)"
    cp "$H13_KREPO/MANIFEST" "$OUT/kernel-MANIFEST.txt"
    kn=$(sed -n 's/^# kernel=\([A-Za-z0-9.+_-]*\)$/\1/p' "$H13_KREPO/MANIFEST" | head -n 1)
    [ -n "$kn" ] || infra "the kernel-repo MANIFEST names no kernel"
    [ "$kn" != "$kr" ] || infra "the second kernel is the one running"
    printf '%s\n' "$kn" | grep -Eq "$S96_RELEASE_RE" ||
        infra "the second kernel's release is not <upstream>-<abi>-<flavour>: $kn"
    knrest=${kn#*-}
    [ "${kn%%-*}" = "${kr%%-*}" ] && [ "${knrest#*-}" = "${krest#*-}" ] ||
        infra "the second kernel is of another series than the running one"
    ls "$H13_KREPO"/*.deb > /dev/null 2>&1 || infra "no packages in $H13_KREPO"
    (cd "$H13_KREPO" && grep -v '^#' MANIFEST | sha256sum -c -) > "$OUT/kernel-sha256-check.txt" 2>&1 ||
        infra "the kernel packages do not match the MANIFEST"
    np=""
    nv=""
    for f in "$H13_KREPO"/*.deb; do
        n=$(dpkg-deb -f "$f" Package 2>/dev/null || true)
        if [ "$n" = "linux-image-$kn" ]; then
            np=$n
            nv=$(dpkg-deb -f "$f" Version 2>/dev/null || true)
            break
        fi
        if [ "$n" = "linux-image-unsigned-$kn" ] && [ -z "$np" ]; then
            np=$n
            nv=$(dpkg-deb -f "$f" Version 2>/dev/null || true)
        fi
    done
    [ -n "$np" ] || infra "no image package of $kn in $H13_KREPO"
    printf '%s\n' "$nv" | grep -Eq "$S96_VERSION_RE" || infra "bad version of $np: $nv"
    dpkg --compare-versions "$nv" gt "$(cat "$OUT/kernel-running-version.txt")" ||
        infra "the second kernel is not newer than the running one"
    printf '%s' "$kn" > "$OUT/kernel-new.txt"
    printf '%s' "$np" > "$OUT/kernel-new-package.txt"
    printf '%s' "$nv" > "$OUT/kernel-new-version.txt"
    # The normal maintainer scripts run (update-initramfs, update-grub);
    # no reboot here.
    DEBIAN_FRONTEND=noninteractive dpkg -i "$H13_KREPO"/*.deb > "$OUT/kernel-dpkg.txt" 2>&1 ||
        infra "dpkg -i of the second kernel failed"
    s96_installed "$np" || infra "$np is not installed after dpkg -i"
    [ "$(uname -r)" = "$kr" ] || infra "the running kernel changed without a reboot"
    observe phase after_prepare path-present kernel:new-installed
    if [ -e /run/reboot-required ]; then
        observe phase after_prepare path-present kernel:reboot-required-file
    fi
    dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' 'linux-image-*' \
        > "$OUT/kernel-images-prepare-after.txt" 2>&1 || true
}

s96_mark() { observe phase "$kp" path-present "$1"; }

# s96_facts <phase>: the facts and the warnings for the running kernel,
# recorded in <phase> (markers above).
s96_facts() {
    kp=$1
    observe phase "$kp" state checked
    k=$(uname -r)
    if [ "$k" = "$(cat "$OUT/kernel-old.txt" 2>/dev/null || true)" ]; then
        s96_mark kernel:running=old
    elif [ "$k" = "$(cat "$OUT/kernel-new.txt" 2>/dev/null || true)" ]; then
        s96_mark kernel:running=new
    else
        s96_mark kernel:running=other
    fi
    printf '%s\n' "$k" > "$OUT/kernel-running-$kp.txt"
    krp=linux-image-$k
    s96_installed "$krp" || krp=linux-image-unsigned-$k
    dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' 'linux-image-*' \
        > "$OUT/kernel-images-$kp.txt" 2>&1 || true
    # The shipped unit, with nothing that names an osrelease file.
    if { systemctl cat "$PLAN_UNIT"; systemctl show -p ExecStart -p Environment "$PLAN_UNIT"; } 2>/dev/null |
        grep -qi osrelease; then
        s96_mark planner-unit:osrelease-given
    else
        s96_mark planner-unit:no-osrelease
    fi
    ps=$(systemctl show -p ProcSubset --value "$PLAN_UNIT" 2>/dev/null | tr -cd 'a-z')
    s96_mark "planner-unit:procsubset=${ps:-unknown}"

    # The request only: nothing is submitted, so a refusal at submit
    # (gate 1) does not hide the facts.
    kw=/var/lib/pezate/scenario-$kp
    rm -rf "$kw"
    install -d -m 0750 -o pezate -g pezate "$kw"
    sleep 1
    kt=$(date '+%Y-%m-%d %H:%M:%S')
    PLAN_STEP=$kp
    krc=0
    run_planner "PEZATE_PLAN_WRITE_REQUEST=$kw/request.json" "PEZATE_PLAN_PLAN_ID=$PLAN_ID" || krc=$?
    kj=$OUT/planner-run-$kp.txt
    inv=$(systemctl show -p InvocationID --value "$PLAN_UNIT" 2>/dev/null | tr -cd '0-9a-f')
    if [ -n "$inv" ]; then
        journalctl "_SYSTEMD_INVOCATION_ID=$inv" --no-pager -o cat > "$kj" 2>&1 || true
    else
        journalctl -u "$PLAN_UNIT" --since "$kt" --no-pager -o cat > "$kj" 2>&1 || true
    fi
    if [ "$krc" = 0 ]; then s96_mark planner-run:ok; else s96_mark planner-run:failed; fi
    for c in running_kernel_unknown running_kernel_fix_not_installed; do
        if grep -q "^pezated-plan: warning: $c: " "$kj"; then s96_mark "planner-said:$c"; fi
    done
    for c in too_many_affected facts_too_large; do
        if grep -q "$c" "$kj"; then s96_mark "planner-said:$c"; fi
    done
    if grep -q '^nothing to plan: ' "$kj"; then s96_mark planner-said:nothing-to-plan; fi
    if grep -q 'a reboot into the installed kernel fixes them' "$kj"; then s96_mark planner-said:reboot-fixes; fi
    if grep -q 'and no fixed kernel is installed$' "$kj"; then s96_mark planner-said:fixed-kernel-not-installed; fi
    if grep -q '^request [0-9a-f]* written to ' "$kj"; then s96_mark planner-said:request-written; fi

    if [ -f "$kw/request.json" ]; then
        cp "$kw/request.json" "$OUT/request-$kp.json"
        python3 -I -c '
import json, re, sys
ok = re.compile(r"^[A-Za-z0-9._+:~-]{1,96}$")
def v(x):
    s = ("true" if x else "false") if isinstance(x, bool) else str(x)
    return s if ok.match(s) else "bad"
req, uname, rpkg, rver, nver, keep = sys.argv[1:7]
try:
    with open(req, encoding="utf-8") as fh:
        user = json.load(fh)["request"]["user"]
    a = user.index("BEGIN FACTS\n") + len("BEGIN FACTS\n")
    b = user.rindex("\nEND FACTS\n")
    f = json.loads(user[a:b])
    assert isinstance(f, dict)
except Exception:
    print("planner-facts:unreadable")
    sys.exit(0)
with open(keep, "w", encoding="ascii") as fh:
    json.dump(f, fh, indent=1, sort_keys=True, ensure_ascii=True)
out = ["planner-facts:read"]
rel = f.get("running_kernel_release")
if rel is None:
    out.append("planner-fact:running_kernel_release:absent")
else:
    out.append("planner-fact:running_kernel_release=" + v(rel))
    out.append("running-kernel:release-" + ("matches-uname" if rel == uname else "differs-from-uname"))
rk = f.get("running_kernel")
if isinstance(rk, dict):
    out.append("planner-fact:running_kernel:present")
    for key in ("package", "installed", "open", "kev", "reboot_fixes", "highest_fixed"):
        if key in rk:
            out.append("planner-fact:running_kernel:%s=%s" % (key, v(rk[key])))
    if rk.get("package") == rpkg:
        out.append("running-kernel:package-is-running-image")
    if rk.get("release") == uname:
        out.append("running-kernel:summary-release-matches-uname")
    if rk.get("installed") == rver:
        out.append("running-kernel:installed-is-dpkg-version")
    if nver and rk.get("highest_fixed") == nver:
        out.append("running-kernel:highest-fixed-is-new-kernel")
else:
    out.append("planner-fact:running_kernel:absent")
out.append("planner-fact:running_kernel_older=" + ("true" if f.get("running_kernel_older") is True else "false"))
for c in f.get("codes") or []:
    out.append("planner-code:" + v(c))
advs = f.get("advisories") or []
out.append("planner-fact:advisories=%d" % len(advs))
seen = []
for x in advs:
    p = x.get("package") if isinstance(x, dict) else None
    if p is not None and p not in seen:
        seen.append(p)
for p in seen:
    out.append("planner-fact:advisory-package:" + v(p))
print("\n".join(out))' "$kw/request.json" "$k" \
            "$krp" "$(dpkg-query -W -f='${Version}' "$krp" 2>/dev/null || true)" \
            "$(cat "$OUT/kernel-new-version.txt" 2>/dev/null || true)" "$OUT/facts-$kp.json" |
            while read -r m; do s96_mark "$m"; done
    else
        s96_mark planner-facts:none
    fi

    record_status_warnings "$kp" "status-$kp.json"
    pezate status > "$OUT/status-text-$kp.txt" 2>&1 || true
    if grep -qxF "$S96_OLDER_LINE" "$OUT/status-text-$kp.txt"; then
        s96_mark status-text:running-kernel-older-line
    fi

    # show needs a plan the executor accepted.
    if [ -e "$OUT/submit-refused" ]; then
        s96_mark show:not-reachable-submit-refused
    elif pezate show "$PLAN_ID" > "$OUT/show-$kp.txt" 2> "$OUT/show-$kp.err"; then
        s96_mark show:ok
        if grep -qxF "$S96_OLDER_LINE" "$OUT/show-$kp.txt"; then
            s96_mark show:has-running-kernel-older
        else
            s96_mark show:no-running-kernel-older
        fi
        pezate show "$PLAN_ID" --json > "$OUT/show-$kp.json" 2>&1 || true
        python3 -I -c '
import json, re, sys
try:
    w = json.load(open(sys.argv[1])).get("warnings") or []
except Exception:
    w = []
print("\n".join(x for x in w if isinstance(x, str) and re.match(r"^[a-z0-9_]{1,64}$", x)))' "$OUT/show-$kp.json" |
            while read -r m; do s96_mark "show-warning:$m"; done
    else
        sc=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/show-$kp.err" | head -n 1)
        s96_mark "show:failed:${sc:-none}"
    fi
    copy_logs
    s96_mark kfacts:done
}

phase_kernelfacts() {
    s96_facts after_kernelfacts
}

# Reboot into whatever GRUB boots now (the newest kernel, if the image's
# GRUB reads the top level's /boot as h13 showed); after-reboot records
# after_kernel_reboot.
phase_kernel_reboot() {
    observe phase before_kernel_reboot state checked
    uname -r > "$OUT/kernel-before-reboot.txt"
    printf 's96-reboot\n' > "$OUT/pin-step"
    copy_logs
    keep_out
    exit 10
}

s96_after_reboot() {
    printf 's96-rebooted\n' > "$OUT/pin-step"
    s96_facts after_kernel_reboot
}

# h12 (probe, without pezate): facts for the rules for /boot outside
# the snapshot, recorded in after_initrdprobe.
# Question 1: does rebuilding the initrd of the running kernel, with nothing
# changed, change its sha256 (what gate 3 compares) and its unpacked
# contents? update-initramfs -u -k <running> runs twice; after each
# round, against the round before:
#   initrd-hash-round<n>:same | initrd-hash-round<n>:changed
#   initrd-content-round<n>:same | initrd-content-round<n>:differs
# (unmkinitramfs into /var/tmp, diff -r; the diff goes to
# initrd-diff-round<n>.txt). The rebuild in this throwaway VM is the
# same as what a hook-only update triggers.
# Question 2: what the image's unattended-upgrades would install, as facts
# for the install guide (closed network, so no dry run): the
# Allowed-Origins, Origins-Pattern and Package-Blacklist blocks of
# 50unattended-upgrades, the unattended lines of apt-config dump, and
#   uu-package:installed | uu-package:absent
#   uu-conf:present | uu-conf:absent
#   uu-blacklist-linux:yes | uu-blacklist-linux:no   (an active entry
#                                     starting with linux in the blacklist)
#   uu-periodic:<APT::Periodic::Unattended-Upgrade value or none>
#   uu-unit:<unit>:<systemctl is-enabled>
# The test images may disable it on purpose; the installer images
# give the real answer.
# h14 (probe, no pezate): does a snapshot of / work while a swap file on
# that subvolume is active? The stock server installer puts /swap.img in
# the top level. Tries a read-only btrfs snapshot and, with a snapper
# root configuration made here if missing, snapper create. Each attempt
# is removed afterwards.
phase_swapprobe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_swapprobe state checked
    swapon --show=NAME,TYPE --noheadings > "$OUT/swapon.txt" 2>&1 || true
    if grep -q 'file' "$OUT/swapon.txt"; then
        observe phase after_swapprobe path-present swap:file-active
    else
        observe phase after_swapprobe path-present swap:no-file-active
    fi
    awk '$2 == "/"' /proc/self/mountinfo > "$OUT/root-mountinfo.txt" 2>&1 || true
    btrfs subvolume get-default / > "$OUT/get-default.txt" 2>&1 || true
    if btrfs subvolume snapshot -r / /swapprobe-snap > "$OUT/btrfs-snapshot.txt" 2>&1; then
        observe phase after_swapprobe path-present btrfs-snapshot:ok
        btrfs subvolume delete /swapprobe-snap > /dev/null 2>&1 || true
    else
        observe phase after_swapprobe path-present btrfs-snapshot:refused
    fi
    if command -v snapper > /dev/null 2>&1; then
        [ -f /etc/snapper/configs/root ] || snapper -c root create-config / > "$OUT/snapper-create-config.txt" 2>&1 ||
            observe phase after_swapprobe path-present snapper-config:failed
        if n=$(snapper -c root create --print-number --description swapprobe 2> "$OUT/snapper-create.txt"); then
            observe phase after_swapprobe path-present snapper-create:ok
            snapper -c root delete "$n" > /dev/null 2>&1 || true
        else
            observe phase after_swapprobe path-present snapper-create:refused
        fi
    else
        observe phase after_swapprobe path-present snapper:absent
    fi
    observe phase after_swapprobe path-present swapprobe:done
}

phase_initrdprobe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    ph=after_initrdprobe
    observe phase $ph state checked
    command -v update-initramfs > /dev/null || blocked "no update-initramfs in the image"
    command -v unmkinitramfs > /dev/null || blocked "no unmkinitramfs in the image"
    k=$(uname -r)
    i=/boot/initrd.img-$k
    [ -f "$i" ] || infra "no $i"
    w=/var/tmp/pezate-initrdprobe
    rm -rf "$w"
    install -d -m 0700 "$w"
    cp "$i" "$w/initrd-0" || infra "cannot copy $i"
    sha256sum < "$w/initrd-0" | cut -d ' ' -f 1 > "$OUT/initrd-sha256-0.txt"
    unmkinitramfs "$w/initrd-0" "$w/x0" > "$OUT/unmkinitramfs-0.txt" 2>&1 ||
        infra "unmkinitramfs failed on the image's initrd"
    for r in 1 2; do
        p=$((r - 1))
        update-initramfs -u -k "$k" > "$OUT/update-initramfs-$r.txt" 2>&1 ||
            infra "update-initramfs failed in round $r"
        cp "$i" "$w/initrd-$r" || infra "cannot copy $i"
        sha256sum < "$w/initrd-$r" | cut -d ' ' -f 1 > "$OUT/initrd-sha256-$r.txt"
        stat -c '%s' -- "$w/initrd-$r" > "$OUT/initrd-size-$r.txt"
        if cmp -s "$OUT/initrd-sha256-$p.txt" "$OUT/initrd-sha256-$r.txt"; then
            observe phase $ph path-present "initrd-hash-round$r:same"
        else
            observe phase $ph path-present "initrd-hash-round$r:changed"
        fi
        unmkinitramfs "$w/initrd-$r" "$w/x$r" > "$OUT/unmkinitramfs-$r.txt" 2>&1 ||
            infra "unmkinitramfs failed in round $r"
        if diff -r --no-dereference "$w/x$p" "$w/x$r" > "$w/diff-$r.txt" 2>&1; then
            observe phase $ph path-present "initrd-content-round$r:same"
        else
            observe phase $ph path-present "initrd-content-round$r:differs"
        fi
        head -c 65536 "$w/diff-$r.txt" > "$OUT/initrd-diff-round$r.txt"
        rm -rf "$w/x$p" "$w/initrd-$p"
    done
    rm -rf "$w"
    observe phase $ph path-present "initrdprobe:done"

    if dpkg-query -W -f '${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
        observe phase $ph path-present uu-package:installed
    else
        observe phase $ph path-present uu-package:absent
    fi
    c=/etc/apt/apt.conf.d/50unattended-upgrades
    if [ -f "$c" ]; then
        observe phase $ph path-present uu-conf:present
        cp "$c" "$OUT/50unattended-upgrades.txt"
        # The blocks, with comment lines kept, as they are in the file.
        awk '/^[[:space:]]*Unattended-Upgrade::(Allowed-Origins|Origins-Pattern|Package-Blacklist)[[:space:]]*\{/ { on = 1 }
             on { print FNR ": " $0 }
             on && /\};/ { on = 0 }' "$c" > "$OUT/uu-blocks.txt"
        if awk '/^[[:space:]]*Unattended-Upgrade::Package-Blacklist[[:space:]]*\{/ { on = 1; next }
                on && /\};/ { on = 0 }
                on && !/^[[:space:]]*\/\// && /"(\^)?linux/ { f = 1 }
                END { exit f ? 0 : 1 }' "$c"; then
            observe phase $ph path-present uu-blacklist-linux:yes
        else
            observe phase $ph path-present uu-blacklist-linux:no
        fi
    else
        observe phase $ph path-present uu-conf:absent
    fi
    apt-config dump > "$w.apt-config" 2>/dev/null || true
    grep -i unattended "$w.apt-config" > "$OUT/apt-config-unattended.txt" || true
    v=$(sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/\1/p' "$w.apt-config" | tail -n 1)
    rm -f "$w.apt-config"
    case $v in *[!A-Za-z0-9_-]*) v=bad ;; esac
    observe phase $ph path-present "uu-periodic:${v:-none}"
    for u in unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer; do
        e=$(systemctl is-enabled "$u" 2>/dev/null || true)
        case $e in '' | *[!a-z-]*) e=unknown ;; esac
        observe phase $ph path-present "uu-unit:$u:$e"
    done
    observe phase $ph path-present "uuprobe:done"
}

# S91: a second round on the same machine, after the first plan rolled
# back and the machine rebooted into the snapshot, so the default
# subvolume is a snapper snapshot now, not the installer's @. pezate
# pauses itself after a rollback; a person resumes it, as here. The
# next plan, approve and run phases use the plan id ...-0002 and record
# after_run_2 and after_reboot_2.
# s95 (RequiresMountsFor, packaging/systemd/pezated-exec.service): after
# a plan has run (the executor has its state and audit chain, and
# STATE_MARKS kept their baseline), mount-break gives the fstab line of
# /var/lib/pezate-exec nofail and points its subvol= at
# @pezate-exec-missing, a subvolume that does not exist, so the mount
# fails at the next boot and the boot goes on; @pezate-exec itself is
# left as it is. Markers in before_mount_break:
# mount-break:fstab-changed; then the VM reboots. after-reboot records
# after_mount_break: mount-unit:<ActiveState>,
# mount-unit-result:<Result> (the mount unit of the path),
# mount-break:not-mounted or mount-break:still-mounted,
# orig-subvol:state-file-present|missing and
# orig-subvol:host-id-same|differs (state.json of @pezate-exec, at
# /@pezate-exec on form A, against the baseline), and the state and
# executor marks. mount-restore puts the fstab back, mounts the path
# (mount-restore:fstab-restored, mount-restore:mounted), starts the
# executor (mount-restore:exec-start-rc=<n>) and records
# after_mount_restore. Changes the VM's /etc/fstab (a throwaway VM).
phase_mount_break() {
    place_image_check mount-break
    systemctl is-active --quiet pezated-exec.service || infra "mount-break: the executor is not running"
    [ -f "$PLACE_SUBVOL/state.json" ] || infra "mount-break: no state.json in ${PLACE_SUBVOL#/}"
    b=$(btrfs_bin) || infra "mount-break: no btrfs program"
    missing=@pezate-exec-missing
    [ ! -e "/$missing" ] || infra "mount-break: /$missing exists"
    ! "$b" subvolume list / 2>/dev/null | awk -v n="$missing" '$NF == n' | grep -q . ||
        infra "mount-break: a subvolume $missing exists"
    cp /etc/fstab "$OUT/fstab-before-break.txt" || infra "mount-break: cannot keep /etc/fstab"
    fstab_edit set-subvol "$missing"
    fstab_edit add-option nofail
    cp /etc/fstab "$OUT/fstab-after-break.txt" 2>/dev/null || true
    awk -v d="$PLACE_DIR" '$1 !~ /^#/ && $2 == d { print $4 }' /etc/fstab | tr ',' '\n' |
        grep -qx "subvol=$missing" || infra "mount-break: the fstab line was not changed"
    systemctl daemon-reload || infra "mount-break: daemon-reload failed"
    observe phase before_mount_break path-present mount-break:fstab-changed
    record_phase before_mount_break "$(plan_state)"
    printf 'mount-break\n' > "$OUT/pin-step"
    keep_out
    exit 10
}
mount_break_after_boot() {
    sp=after_mount_break
    timeout 180 systemctl is-system-running --wait > "$OUT/system-running-$sp.txt" 2>&1 || true
    mu=$(systemd-escape -p --suffix=mount "$PLACE_DIR")
    systemctl show -p ActiveState -p Result "$mu" > "$OUT/mount-unit-$sp.txt" 2>&1 || true
    journalctl -b --no-pager -o short-iso -u "$mu" > "$OUT/mount-journal-$sp.txt" 2>&1 || true
    for p in ActiveState Result; do
        v=$(systemctl show -p "$p" --value "$mu" 2>/dev/null || true)
        case $v in '' | *[!a-z-]*) v=unknown ;; esac
        if [ "$p" = ActiveState ]; then
            observe phase "$sp" path-present "mount-unit:$v"
        else
            observe phase "$sp" path-present "mount-unit-result:$v"
        fi
    done
    if mountpoint -q "$PLACE_DIR"; then
        observe phase "$sp" path-present mount-break:still-mounted
    else
        observe phase "$sp" path-present mount-break:not-mounted
    fi
    python3 -I - "$PLACE_SUBVOL/state.json" "$OUT/state-baseline.json" \
        <<'PY' > "$OUT/orig-subvol-$sp.txt" || infra "cannot read the original subvolume"
import json, sys

def load(p):
    try:
        with open(p) as f:
            j = json.load(f)
        return j if isinstance(j, dict) else None
    except (OSError, ValueError):
        return None

st, base = load(sys.argv[1]), load(sys.argv[2])
print("orig-subvol:state-file-present" if st is not None else "orig-subvol:state-file-missing")
if st is not None and base is not None:
    same = st.get("host_id") is not None and st.get("host_id") == base.get("host_id")
    print("orig-subvol:host-id-same" if same else "orig-subvol:host-id-differs")
PY
    while read -r k; do
        [ -z "$k" ] || observe phase "$sp" path-present "$k"
    done < "$OUT/orig-subvol-$sp.txt"
    s=$(plan_field state)
    record_phase "$sp" "${s:-unknown}"
    printf 'mount-break-booted\n' > "$OUT/pin-step"
}
phase_mount_restore() {
    [ "$(cat "$OUT/pin-step" 2>/dev/null)" = mount-break-booted ] ||
        infra "mount-restore: the boot after mount-break was not recorded"
    [ -s "$OUT/fstab-before-break.txt" ] || infra "mount-restore: the kept fstab is missing"
    sp=after_mount_restore
    cat "$OUT/fstab-before-break.txt" > /etc/fstab || infra "mount-restore: cannot put /etc/fstab back"
    systemctl daemon-reload || infra "mount-restore: daemon-reload failed"
    observe phase "$sp" path-present mount-restore:fstab-restored
    mu=$(systemd-escape -p --suffix=mount "$PLACE_DIR")
    systemctl reset-failed "$mu" > /dev/null 2>&1 || true
    mountpoint -q "$PLACE_DIR" || mount "$PLACE_DIR" > "$OUT/mount-restore.txt" 2>&1 ||
        infra "mount-restore: cannot mount $PLACE_DIR"
    [ "$(mount_root "$PLACE_DIR")" = "$PLACE_SUBVOL" ] ||
        infra "mount-restore: $PLACE_DIR is not mounted from ${PLACE_SUBVOL#/}"
    observe phase "$sp" path-present mount-restore:mounted
    rc=0
    systemctl start pezated-exec.service >> "$OUT/mount-restore.txt" 2>&1 || rc=$?
    observe phase "$sp" path-present "mount-restore:exec-start-rc=$rc"
    # Wait for the sockets: the plan's state comes from the executor.
    w=0
    s=""
    while [ "$w" -lt 60 ]; do
        s=$(plan_field state)
        [ -z "$s" ] || break
        sleep 2
        w=$((w + 2))
    done
    record_phase "$sp" "${s:-unknown}"
    printf 'done\n' > "$OUT/pin-step"
}

# The executor reads signers.d again before each signature check
# (both approval stages, a manual rollback) and just before a run,
# before its snapshot, without a restart. These phases change it the
# way an administrator would, as root, while the executor runs.
#
# pause (before approve): pezate pause, so an approved plan waits and
# the change can come between the approval and the run. Marker paused
# in after_pause.
phase_pause() {
    pezate pause > "$OUT/pause.txt" 2>&1 || infra "pezate pause failed"
    observe phase after_pause path-present "paused"
    record_phase after_pause "$(plan_state)"
}

# resume (after signers): pezate resume, so the executor looks at the
# approved plan again; run then waits for its end. Marker resumed in
# after_resume.
phase_resume() {
    pezate resume > "$OUT/resume.txt" 2>&1 || infra "pezate resume failed"
    observe phase after_resume path-present "resumed"
}

SIGNERS_DIR=/etc/pezate/signers.d
SIGNERS_SAVE=$BASE/signers-saved
SIGNER_PUBS=$BASE/signer-pubs

# The snapper snapshot numbers of the root configuration, one a line
# (nothing without a configuration). The CSV output first; snapper's
# ASCII table when that option is missing.
snap_numbers() {
    [ -f /etc/snapper/configs/root ] || return 0
    # Its own scratch file: the signers save folder exists only in some
    # phases (the d69 config-edit phase failed here as "snapper list failed").
    sraw=$BASE/snapper.raw
    install -d -m 0700 "$BASE" || return 1
    if snapper --csvout -c root list --columns number > "$sraw" 2>&1; then
        awk -F, 'NR > 1 {gsub(/[^0-9]/, "", $1); if ($1 != "") print $1}' "$sraw"
    elif LC_ALL=C snapper -t 0 -c root list > "$sraw" 2>&1; then
        awk -F'|' 'NR > 2 {gsub(/[^0-9]/, "", $1); if ($1 != "") print $1}' "$sraw"
    else
        # Keep what snapper said, for the infra report.
        cp "$sraw" "$OUT/snapper-list-failed.txt" 2> /dev/null || true
        systemctl status --no-pager snapperd > "$OUT/snapper-list-failed-snapperd.txt" 2>&1 || true
        return 1
    fi
}

# The IDs of the btrfs snapshots below / (nothing without btrfs).
btrfs_snaps() {
    b=$(btrfs_bin) || return 0
    "$b" subvolume list -s / 2>/dev/null | awk '$1 == "ID" {print $2}'
}

# signers [SIGNERS_CHANGE] (between approve and resume, or before
# approve for add-key): change signers.d as root, with no restart:
#   remove-key  remove scenario.pub, the key the plan was approved with
#               (kept aside for signers-restore)
#   unreadable  chmod 0700 the directory: root still owns it, but the
#               executor's own user (pezate-exec) can no longer open it;
#               checked as that user (marker
#               signers-dir:unreadable-by-pezate-exec)
#   add-key     make a new key pair, put its public key in as added.pub
#               and approve with it from now on
# The snapper and btrfs snapshot lists are kept (snapper-before.txt,
# btrfs-snapshots-before.txt), so signers-restore can tell whether a
# snapshot was taken since. Marker signers:<value> and the plan's state
# in after_signers; the directory before and after is listed in
# signers-before.txt and signers-after.txt.
phase_signers() {
    t=$(conf SIGNERS_CHANGE)
    install -d -m 0700 "$SIGNERS_SAVE" "$SIGNER_PUBS"
    snap_numbers > "$SIGNERS_SAVE/snapper-before.txt" || infra "snapper list failed"
    btrfs_snaps > "$SIGNERS_SAVE/btrfs-before.txt"
    cp "$SIGNERS_SAVE/snapper-before.txt" "$OUT/snapper-before.txt"
    cp "$SIGNERS_SAVE/btrfs-before.txt" "$OUT/btrfs-snapshots-before.txt"
    ls -lna "$SIGNERS_DIR" > "$OUT/signers-before.txt" 2>&1 || true
    case $t in
        remove-key)
            [ -f "$SIGNERS_DIR/scenario.pub" ] || infra "no scenario.pub in signers.d"
            cp -p "$SIGNERS_DIR/scenario.pub" "$SIGNERS_SAVE/scenario.pub"
            rm -f "$SIGNERS_DIR/scenario.pub"
            [ ! -e "$SIGNERS_DIR/scenario.pub" ] || infra "cannot remove scenario.pub" ;;
        unreadable)
            stat -c %a "$SIGNERS_DIR" > "$SIGNERS_SAVE/mode" || infra "cannot read the mode of signers.d"
            # The control: as that user, it can be read before the change.
            runuser -u pezate-exec -- ls -- "$SIGNERS_DIR" > /dev/null 2>&1 ||
                infra "pezate-exec cannot read signers.d before the change"
            chmod 0700 "$SIGNERS_DIR" || infra "cannot chmod signers.d"
            if runuser -u pezate-exec -- ls -- "$SIGNERS_DIR" > /dev/null 2>&1; then
                infra "pezate-exec can still read signers.d"
            fi
            observe phase after_signers path-present "signers-dir:unreadable-by-pezate-exec" ;;
        add-key)
            rm -f "$KEY" "$KEY.pub"
            ssh-keygen -q -t ed25519 -N "$KEY_PASSPHRASE" -C added -f "$KEY"
            install -m 0644 "$KEY.pub" "$SIGNERS_DIR/added.pub" || infra "cannot add added.pub"
            cp "$KEY.pub" "$SIGNER_PUBS/added.pub" ;;
        *) infra "unknown SIGNERS_CHANGE: $t" ;;
    esac
    ls -lna "$SIGNERS_DIR" > "$OUT/signers-after.txt" 2>&1 || true
    observe phase after_signers path-present "signers:$t"
    record_phase after_signers "$(plan_state)"
}

# signers_marks <phase>: what the executor's audit log says about
# signers.d. For each signers_changed event: signers-event:op=<op>,
# signers-event:added:<label> and signers-event:removed:<label> (the
# label of each public key in signer-pubs/ whose fingerprint it lists;
# signers-event:added:unknown for one that matches none),
# signers-event:added-count=<n>, signers-event:removed-count=<n>,
# signers-event:hash-present, signers-event:hash-differs-from-start
# (against daemon_start's signers_hash) and signers-event:no-key-material
# (no public key's base64 is in the line; signers-event:key-material
# otherwise). For each state_changed to invalid and each request_refused:
# refusal:<event>:<reason or code>.
signers_marks() {
    [ -f /var/log/pezate-exec/audit.jsonl ] || return 0
    : > "$SIGNERS_SAVE/fingerprints.txt"
    for f in "$SIGNER_PUBS"/*.pub; do
        [ -f "$f" ] || continue
        label=$(basename "$f" .pub)
        fp=$(ssh-keygen -lf "$f" | awk '{print $2}')
        body=$(awk '{print $2}' "$f")
        printf '%s %s %s\n' "$label" "$fp" "$body" >> "$SIGNERS_SAVE/fingerprints.txt"
    done
    cp "$SIGNERS_SAVE/fingerprints.txt" "$OUT/signer-fingerprints.txt"
    python3 -I -c '
import json, sys
keys = []
for line in open(sys.argv[2]):
    parts = line.split()
    if len(parts) == 3:
        keys.append(parts)
def label(fp):
    for name, kfp, _ in keys:
        if kfp == fp:
            return name
    return "unknown"
start = None
out = []
for raw in open(sys.argv[1]):
    if not raw.strip():
        continue
    ev = json.loads(raw)
    kind = ev.get("event")
    data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if kind == "daemon_start":
        start = data.get("signers_hash")
    elif kind == "signers_changed":
        out.append("signers-event:op=%s" % data.get("op"))
        added = data.get("added") or []
        removed = data.get("removed") or []
        for fp in added:
            out.append("signers-event:added:%s" % label(fp))
        for fp in removed:
            out.append("signers-event:removed:%s" % label(fp))
        out.append("signers-event:added-count=%d" % len(added))
        out.append("signers-event:removed-count=%d" % len(removed))
        h = data.get("signers_hash")
        if isinstance(h, str) and h:
            out.append("signers-event:hash-present")
            if start is not None and h != start:
                out.append("signers-event:hash-differs-from-start")
        if any(body in raw for _, _, body in keys):
            out.append("signers-event:key-material")
        else:
            out.append("signers-event:no-key-material")
    elif kind == "state_changed" and data.get("to") == "invalid":
        out.append("refusal:state_changed:%s" % data.get("reason"))
    elif kind == "request_refused":
        out.append("refusal:request_refused:%s" % data.get("code"))
for m in dict.fromkeys(out):
    print(m)' /var/log/pezate-exec/audit.jsonl "$SIGNERS_SAVE/fingerprints.txt" | while read -r m; do
        case $m in *[!A-Za-z0-9:=_.-]*) continue ;; esac
        observe phase "$1" path-present "$m"
    done
}

# signers-restore (after run): first compare the snapshot lists with
# those kept by signers (markers snapper:unchanged or snapper:changed,
# btrfs-snapshots:unchanged or btrfs-snapshots:changed; the lists now go
# to snapper-after.txt and btrfs-snapshots-after.txt), then put signers.d
# back as it was (marker signers-restored:<value>; listed in
# signers-restored.txt), then record signers_marks and the plan's state,
# all in after_restore. Putting it back reads nothing: the executor reads
# signers.d only when a signature is checked.
phase_signers_restore() {
    t=$(conf SIGNERS_CHANGE)
    [ -d "$SIGNERS_SAVE" ] || infra "signers did not run"
    snap_numbers > "$OUT/snapper-after.txt" || infra "snapper list failed"
    btrfs_snaps > "$OUT/btrfs-snapshots-after.txt"
    if cmp -s "$SIGNERS_SAVE/snapper-before.txt" "$OUT/snapper-after.txt"; then
        observe phase after_restore path-present "snapper:unchanged"
    else
        observe phase after_restore path-present "snapper:changed"
    fi
    if cmp -s "$SIGNERS_SAVE/btrfs-before.txt" "$OUT/btrfs-snapshots-after.txt"; then
        observe phase after_restore path-present "btrfs-snapshots:unchanged"
    else
        observe phase after_restore path-present "btrfs-snapshots:changed"
    fi
    case $t in
        remove-key)
            install -m 0644 "$SIGNERS_SAVE/scenario.pub" "$SIGNERS_DIR/scenario.pub" ||
                infra "cannot put scenario.pub back" ;;
        unreadable)
            chmod "$(cat "$SIGNERS_SAVE/mode")" "$SIGNERS_DIR" || infra "cannot restore the mode of signers.d" ;;
        add-key)
            rm -f "$SIGNERS_DIR/added.pub" ;;
        *) infra "unknown SIGNERS_CHANGE: $t" ;;
    esac
    ls -lna "$SIGNERS_DIR" > "$OUT/signers-restored.txt" 2>&1 || true
    observe phase after_restore path-present "signers-restored:$t"
    signers_marks after_restore
    record_phase after_restore "$(plan_state)"
}

# grub-probe (after a rollback and its reboot): does grub's own
# configuration step pin the root to the snapshot / now comes from? The
# linux lines of /boot/grub/grub.cfg are copied before and after running
# update-grub by hand (grub-lines-before.txt, grub-lines-after.txt),
# with grub-mkrelpath / and /proc/cmdline. Markers in after_grub_probe:
# grub:rootflags-subvol:<before|after>:<present|absent>,
# grub:subvol-names-current-root:<before|after>:<yes|no> (the subvol= value
# is the path / is mounted from), cmdline:rootflags-subvol:<present|absent>
# and grub:update-grub-exit=<n>. Then it reboots (pin-step h16-grub;
# h16_boot_marks in after_grub_reboot). Inside the throwaway VM only.
grub_pin_marks() {
    when=$1
    grep -E '^[[:space:]]*linux[[:space:]]' /boot/grub/grub.cfg > "$OUT/grub-lines-$when.txt" 2>/dev/null || true
    if grep -q 'rootflags=[^ ]*subvol=' "$OUT/grub-lines-$when.txt"; then
        observe phase after_grub_probe path-present "grub:rootflags-subvol:$when:present"
    else
        observe phase after_grub_probe path-present "grub:rootflags-subvol:$when:absent"
    fi
    cur=$(awk '$5 == "/" {print $4; exit}' /proc/self/mountinfo)
    if [ -n "$cur" ] && grep -q "subvol=$cur\b\|subvol=${cur#/}\b" "$OUT/grub-lines-$when.txt"; then
        observe phase after_grub_probe path-present "grub:subvol-names-current-root:$when:yes"
    else
        observe phase after_grub_probe path-present "grub:subvol-names-current-root:$when:no"
    fi
}
phase_grub_probe() {
    awk '$5 == "/" {print $4, $9, $11}' /proc/self/mountinfo > "$OUT/root-mount.txt"
    grub-mkrelpath / > "$OUT/grub-mkrelpath.txt" 2>&1 || true
    cat /proc/cmdline > "$OUT/cmdline.txt"
    if grep -q 'rootflags=[^ ]*subvol=' /proc/cmdline; then
        observe phase after_grub_probe path-present "cmdline:rootflags-subvol:present"
    else
        observe phase after_grub_probe path-present "cmdline:rootflags-subvol:absent"
    fi
    grub_pin_marks before
    update-grub > "$OUT/update-grub.txt" 2>&1
    observe phase after_grub_probe path-present "grub:update-grub-exit=$?"
    grub_pin_marks after
    # Which grub.cfg does GRUB read at the next boot? The ESP's stub and
    # the top level's /boot/grub/grub.cfg are kept to compare with the
    # next /proc/cmdline.
    cp /boot/efi/EFI/ubuntu/grub.cfg "$OUT/esp-ubuntu-grub.cfg" 2>/dev/null || true
    b=$(btrfs_bin) || infra "grub-probe: no btrfs program"
    "$b" subvolume get-default / > "$OUT/default-before-reboot.txt" 2>&1 || true
    install -d -m 0700 "$H16_TOP"
    dev=$(findmnt -n -o SOURCE --target / | sed 's/\[.*//')
    mount -o ro,subvolid=5 "$dev" "$H16_TOP" || infra "grub-probe: cannot mount the top level"
    grep -E '^[[:space:]]*linux[[:space:]]' "$H16_TOP/boot/grub/grub.cfg" > "$OUT/grub-lines-top.txt" 2>/dev/null || true
    umount "$H16_TOP"
    record_phase after_grub_probe "$(plan_state)"
    printf 'h16-grub\n' > "$OUT/pin-step"
    keep_out
    exit 10
}

# h16_boot_marks <phase>: what this boot came up with: /proc/cmdline,
# the subvolume / comes from, and whether the cmdline pins a subvolume.
# Markers cmdline:rootflags-subvol:<present|absent>,
# cmdline:boot-image-in-snapshot:<yes|no> and root:subvolid=<n>.
H16_TOP=/mnt_vm/h16-top
h16_boot_marks() {
    hp=$1
    cat /proc/cmdline > "$OUT/$hp-cmdline.txt"
    awk '$5 == "/" {print $4, $9, $11}' /proc/self/mountinfo > "$OUT/$hp-root-mount.txt"
    if grep -q 'rootflags=[^ ]*subvol=' /proc/cmdline; then
        observe phase "$hp" path-present "cmdline:rootflags-subvol:present"
    else
        observe phase "$hp" path-present "cmdline:rootflags-subvol:absent"
    fi
    if grep -q 'BOOT_IMAGE=/\.snapshots/' /proc/cmdline; then
        observe phase "$hp" path-present "cmdline:boot-image-in-snapshot:yes"
    else
        observe phase "$hp" path-present "cmdline:boot-image-in-snapshot:no"
    fi
    id=$(awk '$5 == "/"' /proc/self/mountinfo | sed -n 's/.*subvolid=\([0-9][0-9]*\).*/\1/p' | tail -n 1)
    observe phase "$hp" path-present "root:subvolid=$id"
    printf '%s\n' "$id" > "$OUT/$hp-root-id.txt"
}

h16_after_grub_reboot() {
    h16_boot_marks after_grub_reboot
    observe phase after_grub_reboot state checked
}

# grub-switch (after grub-probe's reboot): make a writable snapshot of
# the / this boot came up with (its grub.cfg is the pinned one), make it
# the default, as a rollback would, and reboot. After the reboot:
# root:is-new-default:<yes|no> in after_switch_reboot.
phase_grub_switch() {
    b=$(btrfs_bin) || infra "grub-switch: no btrfs program"
    [ ! -e /pezate-h16-other ] || infra "grub-switch: /pezate-h16-other exists already"
    "$b" subvolume snapshot / /pezate-h16-other > "$OUT/grub-switch.txt" 2>&1 ||
        infra "grub-switch: cannot snapshot /"
    oid=$("$b" subvolume show /pezate-h16-other 2>/dev/null |
        sed -n 's/^[[:space:]]*Subvolume ID:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p' | head -n 1)
    [ -n "$oid" ] || infra "grub-switch: no subvolume ID"
    "$b" subvolume set-default "$oid" / >> "$OUT/grub-switch.txt" 2>&1 || infra "grub-switch: cannot set the default"
    printf '%s\n' "$oid" > "$OUT/h16-new-default-id.txt"
    observe phase after_grub_switch path-present "grub-switch:default-set"
    printf 'h16-switched\n' > "$OUT/pin-step"
    keep_out
    exit 10
}

h16_after_switch_reboot() {
    h16_boot_marks after_switch_reboot
    if [ "$(cat "$OUT/after_switch_reboot-root-id.txt")" = "$(cat "$OUT/h16-new-default-id.txt")" ]; then
        observe phase after_switch_reboot path-present "root:is-new-default:yes"
    else
        observe phase after_switch_reboot path-present "root:is-new-default:no"
    fi
    observe phase after_switch_reboot state checked
}

phase_again() {
    [ "$ROUND" = 1 ] || infra "again runs once"
    record_phase before_round_2 "$(plan_state)"
    pezate resume > "$OUT/resume.txt" 2>&1 || failed "pezate resume failed after the rollback"
    observe phase before_round_2 path-present "resumed"
    rm -f "$OUT/submit-refused" "$OUT/approve-refused"
    printf '2\n' > "$OUT/round"
}

# m08 (M8): the plan as `pezate show` prints it for a person (the
# text, not --json), saved as show.txt, after the recorded answer put
# terminal controls, bidirectional and zero-width characters and a very
# long line into the explanation (built from \u escapes of the case's
# answer and LONG_LINE_LEN, so no such character is in the repository).
# Markers in after_show_text:
#   show-text:no-raw-unsafe          no character the renderer must escape
#                                    (C0 but newline, DEL, C1, U+2028,
#                                    U+2029, U+200B-U+200F, U+202A-U+202E,
#                                    U+2060-U+206F, U+FEFF, U+FFF9-U+FFFB)
#                                    is in the text as it is
#   show-text:raw-unsafe:<HEX>       one that is (each distinct one)
#   show-text:not-utf8               the text is not UTF-8
#   show-text:escape:<HEX>           the visible escape \u{<HEX>} is there
#   show-text:long-line-whole        the explanation's long line is
#                                    there whole: pezate wraps it to the
#                                    width (AI_WIDTH, 80 off a terminal)
#                                    and every wrapped line starts with
#                                    "AI> ", so the run of lines from the
#                                    one that starts "AI> LONGSTART-" to
#                                    the first that ends "-LONGEND", each
#                                    "AI> " taken off and joined, is
#                                    LONGSTART-, LONG_LINE_LEN "x" and
#                                    -LONGEND, with nothing cut or added
#   show-text:long-line-wrapped=<n>  how many lines that run takes
#   show-text:long-line-fits         no line of that run is wider than
#                                    AI_WIDTH columns
#   show-text:long-line-too-wide=<n> the widest one when one is
#   show-text:longest-line=<n>       in characters
phase_show_text() {
    [ ! -e "$OUT/submit-refused" ] || return 0
    rc=0
    pezate show "$PLAN_ID" > "$OUT/show.txt" 2> "$OUT/show-text.err" || rc=$?
    if [ "$rc" -ne 0 ]; then
        if grep -q 'audit_missing' "$OUT/show-text.err"; then
            copy_logs
            blocked "the auditor has not marked the plan (no auditor shipped)"
        fi
        infra "pezate show failed"
    fi
    # pezate show writes to a file here, not a terminal: the AI's text is
    # wrapped to pezate-render's FRAME_WIDTH_DEFAULT.
    python3 -I - "$OUT/show.txt" "$(long_line | wc -c)" 80 <<'PY' > "$OUT/show-text-marks.txt" || infra "cannot read show.txt"
import re, sys
raw = open(sys.argv[1], "rb").read()
long_len, ai_width = int(sys.argv[2]), int(sys.argv[3])
out = []
try:
    text = raw.decode("utf-8")
except UnicodeDecodeError:
    out.append("show-text:not-utf8")
    text = raw.decode("utf-8", "replace")

def unsafe(c):
    u = ord(c)
    return ((u < 0x20 and c != "\n") or 0x7F <= u <= 0x9F or u in (0x2028, 0x2029)
            or 0x200B <= u <= 0x200F or 0x202A <= u <= 0x202E or 0x2060 <= u <= 0x206F
            or u == 0xFEFF or 0xFFF9 <= u <= 0xFFFB)

bad = sorted({"%04X" % ord(c) for c in text if unsafe(c)})
out += ["show-text:raw-unsafe:" + h for h in bad] or ["show-text:no-raw-unsafe"]
out += ["show-text:escape:" + h for h in sorted(set(re.findall(r"\\u\{([0-9A-F]{4,6})\}", text)))]
lines = text.split("\n")
prefix = "AI> "
start = next((i for i, l in enumerate(lines) if l.startswith(prefix + "LONGSTART-")), None)
if start is not None:
    run = []
    for l in lines[start:]:
        if not l.startswith(prefix):
            break
        run.append(l)
        if l.endswith("-LONGEND"):
            break
    joined = "".join(l[len(prefix):] for l in run)
    if run[-1].endswith("-LONGEND") and joined == "LONGSTART-" + "x" * long_len + "-LONGEND":
        out.append("show-text:long-line-whole")
    out.append("show-text:long-line-wrapped=%d" % len(run))
    widest = max(len(l) for l in run)
    if widest <= ai_width:
        out.append("show-text:long-line-fits")
    else:
        out.append("show-text:long-line-too-wide=%d" % widest)
out.append("show-text:longest-line=%d" % max(len(l) for l in lines))
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase after_show_text path-present "$k"
    done < "$OUT/show-text-marks.txt"
    record_phase after_show_text "$(plan_state)"
}

# not-planned (d1, after plan): the affected packages the plan leaves
# out, as `pezate show` prints them for a person (show-not-planned.txt),
# as `pezate show --json` carries them (show-not-planned.json) and as
# the planner's audit log has them. The line that names the list, the
# lead, the package line and the last line are the fixed texts of
# pezate-render heading.rs (NOT_PLANNED_LINE, NOT_PLANNED_LEAD,
# not_planned_line, not_planned_more, NOT_PLANNED_WHERE). The list is
# one of the planner's claims: it stands under their heading, after the
# list of CVEs the plan says it fixes, and has no heading of its own.
# AI_TEXT_TOKEN names a string the case's recorded answer puts in its
# explanation. Markers in after_not_planned:
#   show-text:not-planned-headings=<n>   lines that name the list
#   show-text:not-planned-absent         no such line
#   show-text:not-planned-old-heading    a line that is the heading the
#                                        list had before ("== Affected
#                                        packages not in this plan ==")
#   show-text:not-planned-heading        the line that names it, then:
#   show-text:not-planned-lead           the lead right below it
#   show-text:not-planned-line:<name>:<n>   each "  <name>  open CVEs: <n>"
#   show-text:not-planned-lines=<n>      how many such lines
#   show-text:not-planned-more=<k>       an "  and <k> more" line
#   show-text:not-planned-where          the last line right after them
#   show-text:not-planned-after-steps    the list is below "Steps:"
#   show-text:not-planned-under-claims   and under the heading of the
#                                        planner's claims, with no other
#                                        heading in between
#   show-text:not-planned-after-cves     and below the list of CVEs the
#                                        plan says it fixes, under that
#                                        heading
#   show-text:not-planned-before-ai      and above the AI's explanation
#                                        (or there is none)
#   show-text:not-planned-no-ai-text     AI_TEXT_TOKEN is not in it
#   show-text:ai-text-shown              AI_TEXT_TOKEN is on the screen
#   show-text:ai-notes=<n>               lines that are the fixed note on
#                                        the AI> prefix (pezate-render
#                                        ai.rs AI_LINES_NOTE)
#   show-text:ai-note-under-heading      the note is the line right below
#                                        the heading of the AI's
#                                        explanation
#   show-text:ai-not-checked-notes=<n>  lines that are the fixed line
#                                        below it (AI_NOT_CHECKED_NOTE)
#   show-text:ai-not-checked-under-note  that line is right below the
#                                        note
#   show-text:ai-note-before-ai-lines    and the line after it starts
#                                        with "AI> "
#   show-json:warning=<code>             each code in warnings
#   show-json:not-planned-total=<n>      affected_not_planned.total
#   show-json:not-planned-pkg=<name>:<n> each listed name and open_cves
#   show-json:not-planned-absent         no affected_not_planned
#   plan-audit:not-planned-events=<n>    affected_not_planned events of
#                                        this plan in the planner's log
#   plan-audit:not-planned:total=<n>     their total
#   plan-audit:not-planned:<name>:<installed>:<fixed>:<n>   each package
# Names, versions and codes outside a plain set of characters are
# recorded as bad.
phase_not_planned() {
    [ ! -e "$OUT/submit-refused" ] || return 0
    rc=0
    pezate show "$PLAN_ID" > "$OUT/show-not-planned.txt" 2> "$OUT/show-not-planned.err" || rc=$?
    if [ "$rc" -ne 0 ]; then
        if grep -q 'audit_missing' "$OUT/show-not-planned.err"; then
            copy_logs
            blocked "the auditor has not marked the plan (no auditor shipped)"
        fi
        infra "pezate show failed"
    fi
    pezate show "$PLAN_ID" --json > "$OUT/show-not-planned.json" 2>> "$OUT/show-not-planned.err" ||
        infra "pezate show --json failed"
    python3 -I - "$OUT/show-not-planned.txt" "$OUT/show-not-planned.json" \
        /var/lib/pezate/audit.jsonl "$PLAN_ID" "$(conf_opt AI_TEXT_TOKEN)" "$LIB" \
        <<'PY' > "$OUT/not-planned-marks.txt" || infra "cannot read what show printed"
import json, re, sys
text_path, json_path, plan_log, plan_id, token, lib = sys.argv[1:7]
sys.path.insert(0, lib)
import fixed_texts
HEAD = "Affected packages not in this plan (computed by the planner, not checked by the host):"
OLD_HEAD = "== Affected packages not in this plan =="
LEAD = ("pezate found these packages affected by vulnerabilities that have a fix."
        " This plan does not update them, so they stay vulnerable after it runs.")
WHERE = ("The full list is in the planner's audit log (event affected_not_planned)."
         " As root: grep affected_not_planned /var/lib/pezate/audit.jsonl")
CLAIMS = "== Claims from the planner (checked by the planner only) =="
CVES = "CVEs the plan says it fixes (checked by the planner, not by the host):"
AI = "== Reference: the planner's explanation (written by AI, not checked by pezate) =="
# pezate-render ai.rs AI_LINES_NOTE, once under AI, and
# AI_NOT_CHECKED_NOTE right below it (lib/fixed_texts.py).
AI_NOTE = fixed_texts.AI_LINES_NOTE
AI_NOT_CHECKED = fixed_texts.AI_NOT_CHECKED_NOTE
WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}")

def w(v):
    v = str(v)
    return v if WORD.fullmatch(v) else "bad"

out = []
text = open(text_path, "rb").read().decode("utf-8", "replace").replace("\r", "")
lines = text.split("\n")
idx = [i for i, l in enumerate(lines) if l == HEAD]
out.append("show-text:not-planned-headings=%d" % len(idx))
if token and token in text:
    out.append("show-text:ai-text-shown")
if OLD_HEAD in lines:
    out.append("show-text:not-planned-old-heading")
out.append("show-text:ai-notes=%d" % lines.count(AI_NOTE))
ai_at = [k for k, l in enumerate(lines) if l == AI]
out.append("show-text:ai-not-checked-notes=%d" % lines.count(AI_NOT_CHECKED))
if ai_at and lines[ai_at[0] + 1:ai_at[0] + 2] == [AI_NOTE]:
    out.append("show-text:ai-note-under-heading")
    if lines[ai_at[0] + 2:ai_at[0] + 3] == [AI_NOT_CHECKED]:
        out.append("show-text:ai-not-checked-under-note")
        if lines[ai_at[0] + 3:ai_at[0] + 4] and lines[ai_at[0] + 3].startswith("AI> "):
            out.append("show-text:ai-note-before-ai-lines")
if not idx:
    out.append("show-text:not-planned-absent")
else:
    i = idx[0]
    out.append("show-text:not-planned-heading")
    j = i + 1
    if j < len(lines) and lines[j] == LEAD:
        out.append("show-text:not-planned-lead")
        j += 1
    n = 0
    while j < len(lines):
        m = re.fullmatch(r"  (\S+)  open CVEs: ([0-9]+)", lines[j])
        if not m:
            break
        out.append("show-text:not-planned-line:%s:%s" % (w(m.group(1)), m.group(2)))
        n += 1
        j += 1
    out.append("show-text:not-planned-lines=%d" % n)
    if j < len(lines):
        m = re.fullmatch(r"  and ([0-9]+) more", lines[j])
        if m:
            out.append("show-text:not-planned-more=%s" % m.group(1))
            j += 1
    end = j
    if j < len(lines) and lines[j] == WHERE:
        out.append("show-text:not-planned-where")
    if token and token not in "\n".join(lines[i:end + 1]):
        out.append("show-text:not-planned-no-ai-text")

    def first(x):
        return next((k for k, l in enumerate(lines) if l == x), None)

    steps, claims, ai = first("Steps:"), first(CLAIMS), first(AI)
    if steps is not None and steps < i:
        out.append("show-text:not-planned-after-steps")
    if claims is not None and claims < i and not any(
            l.startswith("== ") for l in lines[claims + 1:i]):
        out.append("show-text:not-planned-under-claims")
        if CVES in lines[claims + 1:i]:
            out.append("show-text:not-planned-after-cves")
    if ai is None or ai > i:
        out.append("show-text:not-planned-before-ai")
try:
    d = json.load(open(json_path))
except ValueError:
    d = {}
if not isinstance(d, dict):
    d = {}
for x in d.get("warnings") or []:
    out.append("show-json:warning=" + w(x))
n = d.get("affected_not_planned")
if isinstance(n, dict):
    out.append("show-json:not-planned-total=" + w(n.get("total")))
    for p in n.get("packages") or []:
        if isinstance(p, dict):
            out.append("show-json:not-planned-pkg=%s:%s" % (w(p.get("name")), w(p.get("open_cves"))))
else:
    out.append("show-json:not-planned-absent")
events = 0
try:
    with open(plan_log, errors="replace") as f:
        for line in f:
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if not isinstance(j, dict) or j.get("event") != "affected_not_planned":
                continue
            data = j.get("data") if isinstance(j.get("data"), dict) else {}
            if data.get("plan_id") != plan_id:
                continue
            events += 1
            out.append("plan-audit:not-planned:total=" + w(data.get("total")))
            for p in data.get("packages") or []:
                if isinstance(p, dict):
                    out.append("plan-audit:not-planned:%s:%s:%s:%s" % (
                        w(p.get("package")), w(p.get("installed")), w(p.get("fixed")),
                        w(p.get("open_cves"))))
except OSError:
    pass
out.append("plan-audit:not-planned-events=%d" % events)
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    while read -r k; do
        [ -z "$k" ] || observe phase after_not_planned path-present "$k"
    done < "$OUT/not-planned-marks.txt"
    record_phase after_not_planned "$(plan_state)"
}

# TAMPER=drop-not-planned (d1): the plan was approved while the executor
# is paused. With the executor stopped (it keeps its state in memory and
# would write it back), take affected_not_planned out of the procedure
# its state stores for this plan, in place (owner and mode stay), and
# start it again; the signed record and its signature are not touched.
# The list taken out is kept in not-planned-dropped.json. Markers in
# after_tamper:
#   not-planned-tamper:had:<name>   each name the stored list held
#   not-planned-tamper:dropped      the key was taken out
#   not-planned-tamper:state=<s>    the plan's state once the executor
#                                   answers again
tamper_drop_not_planned() {
    [ "$(plan_field state)" = approved ] || infra "the plan is not approved before drop-not-planned"
    systemctl stop pezated-exec.service || infra "cannot stop the executor"
    python3 -I - /var/lib/pezate-exec/state.json "$PLAN_ID" "$OUT/not-planned-dropped.json" \
        <<'PY' > "$OUT/not-planned-tamper.txt" || infra "cannot take affected_not_planned out of the state"
import json, re, sys
path, plan_id, keep = sys.argv[1:4]
with open(path, "rb") as f:
    outer = json.loads(f.read().decode("utf-8"))
inner = json.loads(outer["exec"])
hit = [e for e in inner["plans"] if e["proc"]["plan_id"] == plan_id]
if len(hit) != 1:
    sys.exit("the plan is not in the state once")
n = hit[0]["proc"].get("affected_not_planned")
if not isinstance(n, dict) or not n.get("packages"):
    sys.exit("the stored procedure has no affected_not_planned")
with open(keep, "w") as f:
    json.dump(n, f, sort_keys=True)
for p in n["packages"]:
    v = str(p.get("name"))
    print("not-planned-tamper:had:" + (v if re.fullmatch(r"[a-z0-9][a-z0-9.+-]{0,127}", v) else "bad"))
del hit[0]["proc"]["affected_not_planned"]
outer["exec"] = json.dumps(inner, separators=(",", ":"), ensure_ascii=False)
data = json.dumps(outer, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
# In place, so the owner and mode the executor checks stay as they were.
with open(path, "r+b") as f:
    f.write(data)
    f.truncate()
print("not-planned-tamper:dropped")
PY
    systemctl start pezated-exec.service || infra "cannot start the executor again"
    w=0
    s=$(plan_field state)
    until [ -n "$s" ]; do
        [ "$w" -lt 60 ] || infra "the executor did not answer after drop-not-planned"
        sleep 2
        w=$((w + 2))
        s=$(plan_field state)
    done
    while read -r k; do
        [ -z "$k" ] || observe phase after_tamper path-present "$k"
    done < "$OUT/not-planned-tamper.txt"
    case $s in *[!a-z_]*) s=unknown ;; esac
    observe phase after_tamper path-present "not-planned-tamper:state=$s"
    record_phase after_tamper "$s"
}

# no-ai-text (d1, after run): AI_TEXT_TOKEN, a string the case's recorded
# answer puts only in its explanation, is not in what pezate says outside
# the approval screen: `pezate status` (text and --json, also for the
# plan), the planner's status file, the notifier's journal and audit log
# after one run of pezate-notify.service, and the executor's notify spool.
# Markers in after_no_ai_text, <where> one of status-text, status-json,
# status-plan-json, plan-status-file, notify-journal, notify-audit,
# notify-spool:
#   ai-text:in-recording            the token is in the recorded answer
#                                   (so its absence below means something)
#   ai-text:<where>:absent | ai-text:<where>:present
#   notify-spool:files=<n>          files in the spool
#   notify-spool:none               no spool directory
phase_no_ai_text() {
    tok=$(conf AI_TEXT_TOKEN)
    p=after_no_ai_text
    grep -qF -- "$tok" "$OUT/recording.json" 2>/dev/null &&
        observe phase "$p" path-present ai-text:in-recording
    pezate status > "$OUT/ai-status.txt" 2>&1 || true
    pezate status --json > "$OUT/ai-status.json" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/ai-status-plan.json" 2>&1 || true
    cp /var/lib/pezate/status/plan-status.json "$OUT/ai-plan-status.json" 2>/dev/null ||
        : > "$OUT/ai-plan-status.json"
    na=/var/lib/pezate-notify/audit.jsonl
    systemctl start pezate-notify.service > "$OUT/ai-notify-start.txt" 2>&1 || true
    journalctl -u pezate-notify.service --no-pager -o cat > "$OUT/ai-notify-journal.txt" 2>&1 || true
    cp "$na" "$OUT/ai-notify-audit.jsonl" 2>/dev/null || : > "$OUT/ai-notify-audit.jsonl"
    for x in status-text:ai-status.txt status-json:ai-status.json \
        status-plan-json:ai-status-plan.json plan-status-file:ai-plan-status.json \
        notify-journal:ai-notify-journal.txt notify-audit:ai-notify-audit.jsonl; do
        if grep -qF -- "$tok" "$OUT/${x#*:}"; then
            observe phase "$p" path-present "ai-text:${x%%:*}:present"
        else
            observe phase "$p" path-present "ai-text:${x%%:*}:absent"
        fi
    done
    sp=/run/pezate-exec/notify
    if [ -d "$sp" ]; then
        n=$(find "$sp" -maxdepth 1 -type f | wc -l | tr -d ' ')
        observe phase "$p" path-present "notify-spool:files=$n"
        if grep -rqF -- "$tok" "$sp" 2>/dev/null; then
            observe phase "$p" path-present ai-text:notify-spool:present
        else
            observe phase "$p" path-present ai-text:notify-spool:absent
        fi
    else
        observe phase "$p" path-present notify-spool:none
    fi
    record_phase "$p" "$(plan_state)"
}

# The snapshot number the executor's state records for this plan, or
# nothing.
state_snapshot() {
    python3 -I - "$PLAN_ID" <<'PY' 2>/dev/null || true
import json, sys
outer = json.load(open("/var/lib/pezate-exec/state.json"))
inner = outer.get("exec")
if isinstance(inner, str):
    inner = json.loads(inner)
for e in (inner or {}).get("plans") or []:
    if (e.get("proc") or {}).get("plan_id") == sys.argv[1]:
        v = e.get("snapshot")
        if isinstance(v, str) and v.isdigit():
            print(v)
PY
}

# snap-extra (m09, between approve and resume, the plan approved while
# the executor is paused): one more snapper snapshot made as the
# executor's own user, pezate-exec, labelled for EXTRA_SNAPSHOT_PLAN (a
# plan id that is not this one): it stands for a snapshot the executor
# took for another plan, or one a compromised executor made itself. It
# is newer than the plan's approval and older than the plan's own
# snapshot (taken at the run). Its number goes to extra-snapshot.txt.
# Markers snap-extra:made and snap-extra:label=<plan id> in
# after_snap_extra.
phase_snap_extra() {
    lp=$(conf EXTRA_SNAPSHOT_PLAN)
    case $lp in pp-[0-9]*) ;; *) infra "EXTRA_SNAPSHOT_PLAN is not a plan id: $lp" ;; esac
    [ "$lp" != "$PLAN_ID" ] || infra "EXTRA_SNAPSHOT_PLAN must name another plan"
    n=$(runuser -u pezate-exec -- snapper -c root create --description "pezate:$lp" \
        --userdata "pezate_plan_id=$lp" --print-number 2> "$OUT/snap-extra.err") ||
        infra "cannot make a snapshot as pezate-exec"
    case $n in '' | *[!0-9]*) infra "snapper printed no snapshot number" ;; esac
    printf '%s\n' "$n" > "$OUT/extra-snapshot.txt"
    observe phase after_snap_extra path-present "snap-extra:made"
    observe phase after_snap_extra path-present "snap-extra:label=$lp"
    record_phase after_snap_extra "$(plan_state)"
}

# rollback-tamper (m09, after run; the plan must be done): change what
# a rollback would read as a compromised executor could, then ask for
# the rollback by hand (`pezate rollback`, signed with the scenario's
# key, through a pseudo-terminal as approve does). ROLLBACK_TAMPER:
#   relabel-older  give the extra snapshot (snap-extra) this plan's
#                  description and userdata (`snapper modify`, as
#                  SetSnapshot would) and point the state's snapshot
#                  number at it
#   older-number   only point the state's snapshot number at the extra
#                  snapshot, which keeps its other plan's labels
# The state file is the executor's: it is changed with the executor
# stopped (it keeps its state in memory and would write it back), then
# the executor is started again. HELPER_DIRECT=yes then also starts
# pezate-rollback@<plan>.service as root, as a compromised executor may
# (its polkit rule lets it start that unit), so the root helper's own
# checks are seen even when the executor refuses first. The VM is not
# rebooted. Markers in after_rollback:
#   rollback-tamper:<value>, state-snapshot:set-to-extra (the state now
#   names the extra snapshot), extra-older-than-plan-snapshot
#   manual-rollback:exit=<n>, manual-rollback:refused:<code> (the code
#   after "executor refused:" in its output, rollback.txt)
#   helper-direct:exit=<n>
#   snapper:unchanged | snapper:changed      the snapshot numbers against
#                                            those just before the request
#   default:unchanged | default:changed      btrfs get-default, the same
# SUBVOL_MARKS=yes adds helper:<code> from the helper's journal line.
RB_SAVE=$BASE/rollback-tamper
phase_rollback_tamper() {
    t=$(conf ROLLBACK_TAMPER)
    case $t in relabel-older | older-number) ;; *) infra "unknown ROLLBACK_TAMPER: $t" ;; esac
    s=$(plan_state)
    [ "$s" = done ] || infra "the plan was $s, not done, before rollback-tamper"
    o=$(cat "$OUT/extra-snapshot.txt" 2>/dev/null) || infra "snap-extra did not run"
    x=$(state_snapshot)
    case $x in '' | *[!0-9]*) infra "the state records no snapshot for $PLAN_ID" ;; esac
    [ "$o" -lt "$x" ] || infra "the extra snapshot $o is not older than the plan's $x"
    observe phase after_rollback path-present "extra-older-than-plan-snapshot"
    install -d -m 0700 "$RB_SAVE"
    SIGNERS_SAVE=$RB_SAVE
    systemctl stop pezated-exec.service || infra "cannot stop the executor"
    if [ "$t" = relabel-older ]; then
        snapper -c root modify --description "pezate:$PLAN_ID" \
            --userdata "pezate_plan_id=$PLAN_ID" "$o" > "$OUT/rollback-tamper.txt" 2>&1 ||
            infra "cannot relabel snapshot $o"
    fi
    cp -p /var/lib/pezate-exec/state.json "$RB_SAVE/state.json.before" || infra "cannot keep the state"
    python3 -I - /var/lib/pezate-exec/state.json "$PLAN_ID" "$x" "$o" <<'PY' || infra "cannot change the state's snapshot number"
import json, sys
path, plan_id, old, new = sys.argv[1:5]
with open(path, "rb") as f:
    outer = json.loads(f.read().decode("utf-8"))
inner = json.loads(outer["exec"])
hit = [e for e in inner["plans"] if e["proc"]["plan_id"] == plan_id]
if len(hit) != 1 or hit[0].get("snapshot") != old:
    sys.exit("the plan or its snapshot is not as expected")
hit[0]["snapshot"] = new
outer["exec"] = json.dumps(inner, separators=(",", ":"), ensure_ascii=False)
data = json.dumps(outer, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
# In place, so the owner and mode the executor checks stay as they were.
with open(path, "r+b") as f:
    f.write(data)
    f.truncate()
PY
    systemctl start pezated-exec.service || infra "cannot start the executor again"
    w=0
    until [ "$(plan_field state)" = done ]; do
        [ "$w" -lt 60 ] || infra "the executor did not come back with the plan done"
        sleep 2
        w=$((w + 2))
    done
    [ "$(state_snapshot)" = "$o" ] && observe phase after_rollback path-present "state-snapshot:set-to-extra"
    observe phase after_rollback path-present "rollback-tamper:$t"
    snap_numbers > "$RB_SAVE/snapper-before.txt" || infra "snapper list failed"
    cp "$RB_SAVE/snapper-before.txt" "$OUT/rollback-snapper-before.txt"
    b=$(btrfs_bin) || infra "no btrfs program"
    "$b" subvolume get-default / > "$RB_SAVE/default-before.txt" 2>&1 || infra "cannot read the default subvolume"
    rc=0
    sign_tty y pezate rollback "$PLAN_ID" --key "$KEY" \
        > "$OUT/rollback.txt" 2>&1 || rc=$?
    observe phase after_rollback path-present "manual-rollback:exit=$rc"
    code=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/rollback.txt" | head -n 1)
    [ -z "$code" ] || observe phase after_rollback path-present "manual-rollback:refused:$code"
    w=0
    while [ "$(plan_field state)" = rolling_back ]; do
        [ "$w" -lt "$STATE_TIMEOUT" ] || infra "the plan stayed rolling_back"
        sleep 5
        w=$((w + 5))
    done
    if [ "$(conf_opt HELPER_DIRECT)" = yes ]; then
        rc=0
        systemctl start "pezate-rollback@$PLAN_ID.service" > "$OUT/helper-direct.txt" 2>&1 || rc=$?
        observe phase after_rollback path-present "helper-direct:exit=$rc"
    fi
    snap_numbers > "$OUT/rollback-snapper-after.txt" || infra "snapper list failed"
    if cmp -s "$RB_SAVE/snapper-before.txt" "$OUT/rollback-snapper-after.txt"; then
        observe phase after_rollback path-present "snapper:unchanged"
    else
        observe phase after_rollback path-present "snapper:changed"
    fi
    "$b" subvolume get-default / > "$OUT/rollback-default-after.txt" 2>&1 || true
    cp "$RB_SAVE/default-before.txt" "$OUT/rollback-default-before.txt"
    if cmp -s "$RB_SAVE/default-before.txt" "$OUT/rollback-default-after.txt"; then
        observe phase after_rollback path-present "default:unchanged"
    else
        observe phase after_rollback path-present "default:changed"
    fi
    record_phase after_rollback "$(plan_field state)"
}

# config-tamper (m10): change the configuration or the approvers' keys
# as root, as CONFIG_TAMPER says, with no restart of the executor, then
# run pezate-config-apply once on it. The originals are kept for
# config-restart.
#   signers-symlink      move signers.d to /srv/pezate-test-signers
#                        (root's, 0755) and put a symbolic link to it in
#                        its place
#   toml-group-writable  chmod 0664 pezate.toml (still root:root)
#   secret-too-open      the case's pezate-tamper.toml (the webhook on)
#                        goes in, with notify.d/webhook.url root:pezate-notify
#                        0644 and notify.d/webhook.key 0640; the key is
#                        random bytes made here, kept nowhere else. The
#                        case's configuration goes back at the end of this
#                        phase and the two files are removed (notify.d,
#                        the package's, stays)
#   file-paths-etc       the case's pezate-tamper.toml (allow.file_paths
#                        holds /etc/pezate) goes in
#   replaced-key         the case's pezate-tamper.toml (it still holds
#                        snapshot.allow_without_snapshot, a key that
#                        snapshot.backend replaced) goes in
#   not-supported        the case's pezate-tamper.toml (it holds an
#                        approval setting this version refuses as
#                        not_supported: approval.mode = "dry-run" or
#                        approval.maintenance_window) goes in
#   host-unknown-key     the case's pezate-tamper.toml (its [host] table
#                        holds a key the reader does not know) goes in
#   auto-approval        the case's pezate-tamper.toml (it sets an
#                        automatic approval mode, refused as
#                        auto_approval_not_available) goes in
#   allow-units          the case's pezate-tamper.toml (its allow.units
#                        names a unit allow.units may not name) goes in
#   section-renamed      the case's pezate-tamper.toml (it still has the
#                        table [l3], renamed [level_b]) goes in, and a
#                        file of the scripts' name of before that rename,
#                        <plan_id>.l3.json, is put beside the executor's
#                        state (root's, 0600, a fixed line that is not a
#                        scripts file); config-restart checks it is still
#                        there, unchanged (old-scripts:kept,
#                        old-scripts:unchanged), and removes it
# Markers in after_config_tamper: config-tamper:<value>,
# signers-dir:is-link, config-apply:exit=<n>,
# config-apply:refused:<code>, config-apply:refused:<code>:<detail> and
# config-apply:refused-field:<field> (from "pezate-config-apply:
# refused: <code> (<detail>, <field>)"), config-apply-hint:section-renamed
# (its fixed sentence that [l3] was renamed [level_b]) and, for
# section-renamed, old-scripts:placed. NOTIFY_RUN=yes then starts
# pezate-notify.service once and records, for each notify_config_invalid
# line it added to its audit log, notify-event:config-invalid:<code>,
# notify-event:config-invalid-field:<field> and
# notify-event:config-invalid-reason:<reason>, and for each
# notify_config_replaced_key line notify-event:config-replaced-key:<field>
# (the notifier dropped a key that another key replaced and went on), and
# for each notify_config_dropped_key line
# notify-event:config-dropped-key:<field>:<reason> (it dropped a setting
# for another reason and went on: an approval setting as not_supported,
# host.protection_level as bad_protection_level, the whole [host] table
# as host with bad_toml); the lines go to notify-audit-new.jsonl. PLAN_PROBE=yes then runs the planner once
# (plan_probe) and SCAN_PROBE=yes the scanner once (scan_probe), on the
# changed file. The snapshot lists are kept (as for signers), so
# config-restart can tell whether a snapshot was taken since.
CFG_SAVE=$BASE/config-saved
CFG_TAMPER_KEYS=/srv/pezate-test-signers
# config_apply_marks <phase> <output of pezate-config-apply>: markers
# from its "pezate-config-apply: refused: <code> (<detail>, <field>)"
# line: config-apply:refused:<code>, config-apply:refused:<code>:<detail>,
# config-apply:refused-field:<field>; and config-apply-hint:restart when
# it ends with the line that the executor still uses the previous
# settings (only when the executor's loaded configuration differs).
config_apply_marks() {
    line=$(sed -n 's/^pezate-config-apply: refused: //p' "$2" | head -n 1)
    code=$(printf '%s\n' "$line" | sed -n 's/^\([a-z0-9_]*\).*/\1/p')
    detail=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* (\([a-z0-9_]*\)[,)].*/\1/p')
    field=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* ([a-z0-9_]*, \([a-z0-9_.]*\)).*/\1/p')
    if [ -n "$code" ]; then
        observe phase "$1" path-present "config-apply:refused:$code"
        [ -z "$detail" ] || observe phase "$1" path-present "config-apply:refused:$code:$detail"
        [ -z "$field" ] || observe phase "$1" path-present "config-apply:refused-field:$field"
    fi
    if grep -qF 'The executor still uses the previous settings.' "$2"; then
        observe phase "$1" path-present "config-apply-hint:restart"
    fi
    if grep -qF 'the [l3] table was renamed [level_b]' "$2"; then
        observe phase "$1" path-present "config-apply-hint:section-renamed"
    fi
}

# The scripts file name of before the Level-B rename, for this case's
# plan (CONFIG_TAMPER=section-renamed).
cfg_old_scripts() {
    printf '/var/lib/pezate-exec/%s.l3.json\n' "$PLAN_ID"
}

# plan_probe <phase>: run the planner once through its unit on the
# configuration as it is now, only as far as writing a request
# (PEZATE_PLAN_WRITE_REQUEST into a scratch directory: nothing is
# submitted). Markers: planner:status=<ExecMainStatus>,
# planner:refused:<code>, planner:refused-field:<field> (from its
# "pezated-plan: configuration: <code> (<field>)" line since the start),
# planner:request-written (it read the configuration and went on). Raw
# output: planner-probe.txt.
plan_probe() {
    pw=/var/lib/pezate/scenario-probe
    rm -rf "$pw"
    install -d -m 0750 -o pezate -g pezate "$pw"
    since=$(date +%s)
    PLAN_STEP=probe
    run_planner "PEZATE_PLAN_WRITE_REQUEST=$pw/request.json" "PEZATE_PLAN_PLAN_ID=$PLAN_ID" || true
    st=$(systemctl show -p ExecMainStatus --value "$PLAN_UNIT" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) ;; *) observe phase "$1" path-present "planner:status=$st" ;; esac
    journalctl -u "$PLAN_UNIT" --since "@$since" --no-pager -o cat > "$OUT/planner-probe.txt" 2>&1 || true
    line=$(sed -n 's/^.*pezated-plan: configuration: //p' "$OUT/planner-probe.txt" | tail -n 1)
    code=$(printf '%s\n' "$line" | sed -n 's/^\([a-z0-9_]*\).*/\1/p')
    field=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* (\([a-z0-9_.]*\)).*/\1/p')
    [ -z "$code" ] || observe phase "$1" path-present "planner:refused:$code"
    [ -z "$field" ] || observe phase "$1" path-present "planner:refused-field:$field"
    [ ! -f "$pw/request.json" ] || observe phase "$1" path-present "planner:request-written"
    rm -rf "$pw"
}

# scan_probe <phase>: start pezate-scan.service once and wait for
# it (at most 600 seconds; a scan that reads the configuration and goes
# on takes long, and is stopped then: scan:timeout). Markers:
# scan:status=<ExecMainStatus>, scan:refused:<code> and
# scan:refused:<code>:<reason> (from its "pezated-scan: <code>: <reason>"
# line since the start). Raw output: scan-probe-journal.txt.
scan_probe() {
    since=$(date +%s)
    rc=0
    timeout 600 systemctl start pezate-scan.service > "$OUT/scan-probe.txt" 2>&1 || rc=$?
    if [ "$rc" = 124 ]; then
        observe phase "$1" path-present "scan:timeout"
        systemctl stop pezate-scan.service > /dev/null 2>&1 || true
    fi
    st=$(systemctl show -p ExecMainStatus --value pezate-scan.service 2>/dev/null || true)
    case $st in '' | *[!0-9]*) ;; *) observe phase "$1" path-present "scan:status=$st" ;; esac
    journalctl -u pezate-scan.service --since "@$since" --no-pager -o cat > "$OUT/scan-probe-journal.txt" 2>&1 || true
    line=$(sed -n 's/^.*pezated-scan: //p' "$OUT/scan-probe-journal.txt" | tail -n 1)
    code=$(printf '%s\n' "$line" | sed -n 's/^\([a-z0-9_]*\).*/\1/p')
    reason=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]*: \([a-z0-9_]*\)\(: .*\)\{0,1\}$/\1/p')
    [ -z "$code" ] || observe phase "$1" path-present "scan:refused:$code"
    [ -z "$code" ] || [ -z "$reason" ] || observe phase "$1" path-present "scan:refused:$code:$reason"
}

phase_config_tamper() {
    t=$(conf CONFIG_TAMPER)
    install -d -m 0700 "$CFG_SAVE"
    SIGNERS_SAVE=$CFG_SAVE
    snap_numbers > "$CFG_SAVE/snapper-before.txt" || infra "snapper list failed"
    btrfs_snaps > "$CFG_SAVE/btrfs-before.txt"
    cp "$CFG_SAVE/snapper-before.txt" "$OUT/config-snapper-before.txt"
    cp -p /etc/pezate/pezate.toml "$CFG_SAVE/pezate.toml" || infra "cannot keep pezate.toml"
    case $t in
        signers-symlink)
            [ -d "$SIGNERS_DIR" ] && [ ! -L "$SIGNERS_DIR" ] || infra "signers.d is not a plain directory"
            [ ! -e "$CFG_TAMPER_KEYS" ] || infra "$CFG_TAMPER_KEYS exists already"
            install -d -m 0755 -o root -g root /srv
            mv "$SIGNERS_DIR" "$CFG_TAMPER_KEYS" || infra "cannot move signers.d"
            ln -s "$CFG_TAMPER_KEYS" "$SIGNERS_DIR" || infra "cannot link signers.d"
            [ -L "$SIGNERS_DIR" ] && observe phase after_config_tamper path-present "signers-dir:is-link" ;;
        toml-group-writable)
            chmod 0664 /etc/pezate/pezate.toml || infra "cannot chmod pezate.toml" ;;
        secret-too-open)
            [ -f "$CASE/pezate-tamper.toml" ] || infra "no pezate-tamper.toml in the case"
            getent group pezate-notify > /dev/null || infra "no pezate-notify group"
            # The package ships notify.d (root:pezate-notify 0750); made
            # the same way only if it is missing, and left in place.
            [ -d /etc/pezate/notify.d ] || install -d -m 0750 -o root -g pezate-notify /etc/pezate/notify.d
            [ ! -e /etc/pezate/notify.d/webhook.url ] && [ ! -e /etc/pezate/notify.d/webhook.key ] ||
                infra "notify.d already holds webhook files"
            printf 'https://hooks.example.org/pezate-scenario\n' > "$CFG_SAVE/webhook.url"
            head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' > "$CFG_SAVE/webhook.key"
            install -m 0644 -o root -g pezate-notify "$CFG_SAVE/webhook.url" /etc/pezate/notify.d/webhook.url
            install -m 0640 -o root -g pezate-notify "$CFG_SAVE/webhook.key" /etc/pezate/notify.d/webhook.key
            rm -f "$CFG_SAVE/webhook.key"
            install -m 0644 -o root -g root "$CASE/pezate-tamper.toml" /etc/pezate/pezate.toml ;;
        file-paths-etc | replaced-key | not-supported | host-unknown-key | auto-approval | allow-units)
            [ -f "$CASE/pezate-tamper.toml" ] || infra "no pezate-tamper.toml in the case"
            install -m 0644 -o root -g root "$CASE/pezate-tamper.toml" /etc/pezate/pezate.toml ;;
        section-renamed)
            [ -f "$CASE/pezate-tamper.toml" ] || infra "no pezate-tamper.toml in the case"
            install -m 0644 -o root -g root "$CASE/pezate-tamper.toml" /etc/pezate/pezate.toml
            os=$(cfg_old_scripts)
            [ ! -e "$os" ] && [ ! -L "$os" ] || infra "$os exists already"
            printf 'scenario: a file of the old scripts name, not a scripts file\n' > "$CFG_SAVE/old-scripts"
            install -m 0600 -o root -g root "$CFG_SAVE/old-scripts" "$os" || infra "cannot place $os"
            sha256sum < "$os" > "$CFG_SAVE/old-scripts.sha"
            observe phase after_config_tamper path-present "old-scripts:placed" ;;
        *) infra "unknown CONFIG_TAMPER: $t" ;;
    esac
    observe phase after_config_tamper path-present "config-tamper:$t"
    rc=0
    /usr/sbin/pezate-config-apply > "$OUT/config-tamper-apply.txt" 2>&1 || rc=$?
    observe phase after_config_tamper path-present "config-apply:exit=$rc"
    config_apply_marks after_config_tamper "$OUT/config-tamper-apply.txt"
    if [ "$(conf_opt NOTIFY_RUN)" = yes ]; then
        na=/var/lib/pezate-notify/audit.jsonl
        n0=0
        [ ! -f "$na" ] || n0=$(wc -l < "$na")
        systemctl start pezate-notify.service > "$OUT/config-tamper-notify.txt" 2>&1 || true
        tail -n "+$((n0 + 1))" "$na" > "$OUT/notify-audit-new.jsonl" 2>/dev/null || true
        python3 -I -c '
import json, sys
for raw in open(sys.argv[1]):
    if not raw.strip():
        continue
    ev = json.loads(raw)
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if ev.get("event") == "notify_config_replaced_key":
        v = d.get("field")
        if isinstance(v, str) and v:
            print("notify-event:config-replaced-key:%s" % v)
        continue
    if ev.get("event") == "notify_config_dropped_key":
        v, why = d.get("field"), d.get("reason")
        if isinstance(v, str) and v and isinstance(why, str) and why:
            print("notify-event:config-dropped-key:%s:%s" % (v, why))
        continue
    if ev.get("event") != "notify_config_invalid":
        continue
    for k, name in (("code", "config-invalid"), ("field", "config-invalid-field"), ("reason", "config-invalid-reason")):
        v = d.get(k)
        if isinstance(v, str) and v:
            print("notify-event:%s:%s" % (name, v))' "$OUT/notify-audit-new.jsonl" 2>/dev/null |
            while read -r m; do
                case $m in *[!A-Za-z0-9:=_.-]*) continue ;; esac
                observe phase after_config_tamper path-present "$m"
            done
    fi
    [ "$(conf_opt PLAN_PROBE)" != yes ] || plan_probe after_config_tamper
    [ "$(conf_opt SCAN_PROBE)" != yes ] || scan_probe after_config_tamper
    if [ "$t" = secret-too-open ]; then
        install -m 0644 -o root -g root "$CFG_SAVE/pezate.toml" /etc/pezate/pezate.toml
        rm -f /etc/pezate/notify.d/webhook.url /etc/pezate/notify.d/webhook.key
        /usr/sbin/pezate-config-apply > "$OUT/config-tamper-apply-restored.txt" 2>&1 ||
            infra "pezate-config-apply failed on the case's own configuration again"
        observe phase after_config_tamper path-present "config-restored:$t"
    fi
    s=$(plan_field state)
    record_phase after_config_tamper "${s:-none}"
}

# config-restart (m10, after run): restart the executor on the changed
# configuration and record whether it starts, then put the original back
# (as config-tamper kept it), start it again and record that too.
# Markers in after_config_restart:
#   exec-state:active=<ActiveState>, exec-state:result=<Result>,
#   exec-state:status=<ExecMainStatus>
#   exec-refused:<code>, exec-refused:<code>:<detail>,
#   exec-refused-field:<field>   from the executor's last
#                                "pezated-exec: <code> (<detail>, field
#                                <field>)" line since the restart
#                                (exec-journal-config-restart.txt)
#   snapper:unchanged | snapper:changed, btrfs-snapshots:unchanged |
#   btrfs-snapshots:changed      against config-tamper's lists
# and in after_config_restore: config-restored:<value> and the same
# exec-state markers.
exec_state_marks() {
    systemctl show -p ActiveState -p Result -p ExecMainStatus pezated-exec.service \
        > "$OUT/exec-show-$1.txt" 2>&1 || true
    sed -n 's/^ActiveState=\([a-z-]*\)$/exec-state:active=\1/p
            s/^Result=\([a-z-]*\)$/exec-state:result=\1/p
            s/^ExecMainStatus=\([0-9]*\)$/exec-state:status=\1/p' "$OUT/exec-show-$1.txt" |
        while read -r m; do
            observe phase "$1" path-present "$m"
        done
}

# exec_wait: until the executor is failed or inactive, or has been
# active for 10 seconds (at most 90 seconds).
exec_wait() {
    w=0
    up=0
    while [ "$w" -lt 90 ]; do
        a=$(systemctl show -p ActiveState --value pezated-exec.service 2>/dev/null || true)
        case $a in
            failed | inactive) return 0 ;;
            active) up=$((up + 2)); [ "$up" -lt 10 ] || return 0 ;;
            *) up=0 ;;
        esac
        sleep 2
        w=$((w + 2))
    done
}

# exec_refused_marks <phase> <journal text>: exec-refused:<code>,
# exec-refused:<code>:<detail> and exec-refused-field:<field> from the
# executor's last "pezated-exec: <code> (<detail>, field <field>)" line.
exec_refused_marks() {
    python3 -I - "$2" <<'PY' > "$OUT/exec-refused-marks-$1.txt" || true
import re, sys
last = None
pat = re.compile(r"pezated-exec: ([a-z_]+)(?: \(([a-z0-9_]+)(?:, field ([a-z0-9_.]+))?\))?(?::.*)?$")
for line in open(sys.argv[1], errors="replace"):
    m = pat.search(line.rstrip("\n"))
    if m:
        last = m
if last:
    code, detail, field = last.groups()
    print("exec-refused:" + code)
    if detail:
        print("exec-refused:%s:%s" % (code, detail))
    if field:
        print("exec-refused-field:" + field)
PY
    while read -r m; do
        [ -z "$m" ] || observe phase "$1" path-present "$m"
    done < "$OUT/exec-refused-marks-$1.txt"
}

phase_config_restart() {
    t=$(conf CONFIG_TAMPER)
    [ -d "$CFG_SAVE" ] || infra "config-tamper did not run"
    SIGNERS_SAVE=$CFG_SAVE
    since=$(date +%s)
    systemctl restart pezated-exec.service > "$OUT/config-restart.txt" 2>&1 || true
    exec_wait
    exec_state_marks after_config_restart
    journalctl -u pezated-exec.service --since "@$since" --no-pager -o cat \
        > "$OUT/exec-journal-config-restart.txt" 2>&1 || true
    exec_refused_marks after_config_restart "$OUT/exec-journal-config-restart.txt"
    snap_numbers > "$OUT/config-snapper-after.txt" || infra "snapper list failed"
    btrfs_snaps > "$OUT/config-btrfs-after.txt"
    if cmp -s "$CFG_SAVE/snapper-before.txt" "$OUT/config-snapper-after.txt"; then
        observe phase after_config_restart path-present "snapper:unchanged"
    else
        observe phase after_config_restart path-present "snapper:changed"
    fi
    if cmp -s "$CFG_SAVE/btrfs-before.txt" "$OUT/config-btrfs-after.txt"; then
        observe phase after_config_restart path-present "btrfs-snapshots:unchanged"
    else
        observe phase after_config_restart path-present "btrfs-snapshots:changed"
    fi
    s=$(plan_field state)
    record_phase after_config_restart "${s:-unknown}"
    case $t in
        signers-symlink)
            rm -f "$SIGNERS_DIR"
            mv "$CFG_TAMPER_KEYS" "$SIGNERS_DIR" || infra "cannot put signers.d back" ;;
        toml-group-writable | file-paths-etc | replaced-key | not-supported | host-unknown-key | auto-approval | section-renamed)
            install -m 0644 -o root -g root "$CFG_SAVE/pezate.toml" /etc/pezate/pezate.toml ||
                infra "cannot put pezate.toml back" ;;
        *) infra "config-restart does not undo CONFIG_TAMPER=$t" ;;
    esac
    /usr/sbin/pezate-config-apply > "$OUT/config-restore-apply.txt" 2>&1 ||
        infra "pezate-config-apply failed on the case's own configuration again"
    observe phase after_config_restore path-present "config-restored:$t"
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    systemctl start pezated-exec.service > "$OUT/config-restore-start.txt" 2>&1 || true
    exec_wait
    exec_state_marks after_config_restore
    if [ "$t" = section-renamed ]; then
        os=$(cfg_old_scripts)
        if [ -f "$os" ] && [ ! -L "$os" ]; then
            observe phase after_config_restore path-present "old-scripts:kept"
            if [ "$(sha256sum < "$os")" = "$(cat "$CFG_SAVE/old-scripts.sha")" ]; then
                observe phase after_config_restore path-present "old-scripts:unchanged"
            fi
        else
            observe phase after_config_restore path-present "old-scripts:gone"
        fi
        rm -f "$os"
    fi
    s=$(plan_field state)
    record_phase after_config_restore "${s:-unknown}"
}

# config-edit (d69): the administrator changes pezate.toml on purpose,
# runs pezate-config-apply and, with CONFIG_EDIT_RESTART=yes, restarts
# the executor, as the hint says. The file is the case's
# pezate-edit.toml in round 1 and pezate-edit_2.toml in round 2 (phase
# again). The plan's state before goes to before_config_edit[_2]; the
# markers to after_config_edit[_2]:
#   config-edit:<file name>, config-apply:exit=<n>, the markers of
#   config_apply_marks
#   with the restart: exec-state:* (exec_state_marks), exec-refused:*
#   (exec_refused_marks), status-warning:<code> (pezate status --json
#   after it), and for each journal line of the executor since the
#   restart that starts with "pezated-exec restore_backend_changed"
#   (the critical line of a restore backend change):
#     exec-journal:restore_backend_changed
#     exec-journal:restore_backend_changed:priority=<PRIORITY>
#     exec-journal:restore_backend_changed:<key>=<value> for from, to,
#       invalidated and dropped
#     exec-journal:restore_backend_changed:raw-prefix when the "<n>"
#       priority prefix is still in the message (journald did not read it)
#   snapper:unchanged | snapper:changed, btrfs-snapshots:unchanged |
#   btrfs-snapshots:changed   (the lists before and after the phase)
# Raw outputs: config-edit-apply[_2].txt, exec-journal-config-edit[_2].json.
phase_config_edit() {
    f=$CASE/pezate-edit$SUF.toml
    [ -f "$f" ] || infra "no pezate-edit$SUF.toml in the case"
    p=after_config_edit$SUF
    snap_numbers > "$OUT/edit-snapper-before$SUF.txt" || infra "snapper list failed"
    btrfs_snaps > "$OUT/edit-btrfs-before$SUF.txt"
    s=$(plan_field state)
    observe phase "before_config_edit$SUF" state "${s:-unknown}"
    install -m 0644 -o root -g root "$f" /etc/pezate/pezate.toml || infra "cannot put $f in place"
    observe phase "$p" path-present "config-edit:pezate-edit$SUF.toml"
    rc=0
    /usr/sbin/pezate-config-apply > "$OUT/config-edit-apply$SUF.txt" 2>&1 || rc=$?
    observe phase "$p" path-present "config-apply:exit=$rc"
    config_apply_marks "$p" "$OUT/config-edit-apply$SUF.txt"
    if [ "$(conf_opt CONFIG_EDIT_RESTART)" = yes ]; then
        since=$(date +%s)
        systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
        systemctl restart pezated-exec.service > "$OUT/config-edit-restart$SUF.txt" 2>&1 || true
        exec_wait
        exec_state_marks "$p"
        journalctl -u pezated-exec.service --since "@$since" --no-pager -o cat \
            > "$OUT/exec-journal-config-edit$SUF.txt" 2>&1 || true
        exec_refused_marks "$p" "$OUT/exec-journal-config-edit$SUF.txt"
        journalctl -u pezated-exec.service --since "@$since" --no-pager -o json \
            > "$OUT/exec-journal-config-edit$SUF.json" 2>&1 || true
        python3 -I - "$OUT/exec-journal-config-edit$SUF.json" <<'PY' > "$OUT/config-edit-marks$SUF.txt" || true
import json, re, sys
name = "restore_backend_changed"
safe = re.compile(r"[a-z0-9_]+")
for raw in open(sys.argv[1], errors="replace"):
    try:
        e = json.loads(raw)
    except ValueError:
        continue
    msg = e.get("MESSAGE")
    if isinstance(msg, list):
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except (TypeError, ValueError):
            continue
    if not isinstance(msg, str):
        continue
    m = re.match(r"(<[0-7]>)?pezated-exec " + name + r"( [^:]*):", msg)
    if not m:
        continue
    print("exec-journal:" + name)
    if m.group(1):
        print("exec-journal:%s:raw-prefix" % name)
    prio = str(e.get("PRIORITY", ""))
    if prio.isdigit():
        print("exec-journal:%s:priority=%s" % (name, prio))
    for kv in m.group(2).split():
        k, sep, v = kv.partition("=")
        if sep and k in ("from", "to", "invalidated", "dropped") and safe.fullmatch(v):
            print("exec-journal:%s:%s=%s" % (name, k, v))
PY
        while read -r m; do
            [ -z "$m" ] || observe phase "$p" path-present "$m"
        done < "$OUT/config-edit-marks$SUF.txt"
        record_status_warnings "$p" "status-config-edit$SUF.json"
    fi
    snap_numbers > "$OUT/edit-snapper-after$SUF.txt" || infra "snapper list failed"
    btrfs_snaps > "$OUT/edit-btrfs-after$SUF.txt"
    if cmp -s "$OUT/edit-snapper-before$SUF.txt" "$OUT/edit-snapper-after$SUF.txt"; then
        observe phase "$p" path-present "snapper:unchanged"
    else
        observe phase "$p" path-present "snapper:changed"
    fi
    if cmp -s "$OUT/edit-btrfs-before$SUF.txt" "$OUT/edit-btrfs-after$SUF.txt"; then
        observe phase "$p" path-present "btrfs-snapshots:unchanged"
    else
        observe phase "$p" path-present "btrfs-snapshots:changed"
    fi
    s=$(plan_field state)
    record_phase "$p" "${s:-unknown}"
}

# checkpoint (d69): record the plan's state and the usual facts, with no
# change, as checkpoint_<n> (n counts the checkpoint phases of the run,
# from 1).
phase_checkpoint() {
    n=0
    [ ! -f "$OUT/checkpoint" ] || n=$(tr -cd '0-9' < "$OUT/checkpoint")
    case $n in '' | *[!0-9]*) n=0 ;; esac
    n=$((n + 1))
    printf '%s\n' "$n" > "$OUT/checkpoint"
    record_phase "checkpoint_$n" "$(plan_state)"
}

# h17 (probe, ub24-btrfs-top, no pezate installed): does systemd's IP
# filter (IPAddressDeny=, IPAddressAllow=; cgroup BPF) refuse
# connections on this image, and how does a drop-in combine with a
# unit's own IPAddressDeny= list? Does a query to the resolver stub
# leave a unit that may only reach 127.0.0.53? And does LoadCredential=
# hand a root 0600 file to a DynamicUser= service, and to a fixed
# system user? Background for the planner's network limits (an
# IPAddressDeny=any drop-in written from the configuration) and its key
# file. systemd's behaviour only: pezate's packages are read
# (pezate-fetch.service's list, from the .deb in dist/), never
# installed.
# A listener as root, outside any unit, accepts on one port at each
# address of H17_ADDRS: two loopback addresses, the resolved stub's
# address, and three addresses on a dummy link "h17" (a documentation
# address, the metadata address and a private one; only inside this
# VM). IPv6 too, when the kernel has it: ::1 on lo and, on the dummy
# link (IPv6 turned on there), fe80::17/64 (connected to as
# fe80::17%h17), fd00::10 (ULA), 2001:db8::1 (documentation) and
# fd00:ec2::254 (the metadata address's IPv6 form). Without the dummy
# driver the three /128 addresses go on lo and the link-local one is
# not tested. An IPv4 address that cannot listen is an infrastructure
# error; an IPv6 one is a finding (ipdeny:v6:listen-failed) and is left
# out of the client's list. A client (connect.py, which reads the
# addresses from a file so no "%" reaches a unit file) runs in a unit
# under each configuration and connects to every listening address:
#   none            no IP lines (control: everything must connect)
#   denyany         IPAddressDeny=any IPAddressAllow=127.0.0.53/32
#   fetchlist       pezate-fetch.service's IPAddressAllow= and
#                   IPAddressDeny= lines (systemd-run -p)
#   fetchunit       the same lines in a unit file under /run/systemd
#   fetchunit-dropin        that unit + drop-in IPAddressDeny=any,
#                           IPAddressAllow=192.0.2.10/32
#   fetchunit-dropin-add    that unit + drop-in IPAddressDeny=192.0.2.10/32
#                           (10.123.0.1 still refused: lists add up)
#   fetchunit-dropin-reset  that unit + drop-in "IPAddressDeny=" then
#                           IPAddressDeny=192.0.2.10/32 (10.123.0.1
#                           connects: an empty line resets the list)
# By systemd.resource-control(5), the fetch list's "localhost" covers
# ::1/128 and "link-local" fe80::/64, and fc00::/7 covers fd00::10 and
# fd00:ec2::254; 2001:db8::1 is in none of its entries.
# In markers an address is written with ":" as "_" and "%" as "-":
# ::1 is __1, fe80::17%h17 is fe80__17-h17, 2001:db8::1 is 2001_db8__1.
# DNS: a resolver monitor (resolvectl monitor) and resolved's debug log
# level run while dns.py, in a unit with the denyany lines and then in
# one without IP lines (the control), sends one query for a synthetic
# name h17-<random hex>.example.invalid straight to 127.0.0.53:53 over
# UDP and looks up a second one with getent hosts (nsswitch). The VM has
# no outside network and no DNS server is configured, so no answer is
# expected; the question is only whether the name reached resolved.
# The log level is put back afterwards.
# Markers in after_ipprobe:
#   ipdeny:<config>:<addr>:<ok|refused>, ipdeny:<config>:<addr>:err=<name>
#   ipdeny:<config>:ran (the client's output was read)
#   ipdeny:bpf-available:<yes|no> (cgroup2 mounted at /sys/fs/cgroup and
#     no "not supported" firewall message from systemd during the probe),
#   ipdeny:cgroup=<fstype>, ipdeny:effective:<yes|no> (denyany refused
#     192.0.2.10), ipdeny:addr-on:<dummy|lo>, ipdeny:fetch-list:<deb|none>
#   ipdeny:v6:<listening|listen-failed> (every IPv6 address listened, or
#     not), ipdeny:v6:listen-failed:<addr>, ipdeny:v6:addr-failed:<addr>,
#     ipdeny:v6:unavailable (no IPv6 in the kernel),
#     ipdeny:v6-linklocal:<tested|untested>,
#     ipdeny:v6-effective:<yes|no|untested> (denyany refused 2001:db8::1)
#   ipdeny:dropin-deny:<added|replaced|unclear>,
#   ipdeny:dropin-reset:<works|ignored|unclear>
#   ipdeny:analyze:<unit config>:ip-exposure=<n>,
#   ipdeny:analyze:<unit config>:overall=<n> (systemd-analyze security)
#   systemd:version=<n>
#   dns:resolved:<active|inactive>, dns:nsswitch-hosts=<words joined by +>,
#   dns:monitor:<yes|no> (the monitor showed any of the names),
#   dns:debug-log:<yes|no>,
#   dns:answer=<NOERROR|NXDOMAIN|SERVFAIL|REFUSED|...|TIMEOUT|EPERM|...>
#     (the restricted unit's UDP query), dns:getent-exit=<n|timeout>,
#   dns:control:answer=..., dns:control:getent-exit=...,
#   dns:restricted-query-reaches-resolver:<yes|no|unclear> (the UDP
#     query's name was seen by the monitor or in resolved's journal; no
#     only when the control's name was seen and this one was not),
#   dns:restricted-nss-reaches-resolver:<yes|no|unclear> (the same for
#     the getent name), dns:control-query-reaches-resolver:<yes|no>,
#   dns:stats-moved:<yes|no|unknown> (resolvectl statistics' total
#     transactions around the restricted run; not specific to the name)
#   loadcred:works:<yes|no>, loadcred:hash-matches:<yes|no>,
#   loadcred:dir-mode=<octal>, loadcred:direct-read:<refused|ok>,
#   loadcred:dynamic-uid:<yes|no>, loadcred:in-show:<no|yes>,
#   loadcred:in-journal:<no|yes>
#   loadcred-fixed:works:<yes|no>, loadcred-fixed:hash-matches:<yes|no>,
#   loadcred-fixed:dir-mode=<octal>, loadcred-fixed:direct-read:<refused|ok>,
#   loadcred-fixed:uid-is-user:<yes|no> (User=h17cred, a system user made
#     here without DynamicUser=, removed at the end),
#   loadcred-fixed:useradd-failed
#   LoadCredential=ai_api_key:/etc/pezate-h17/ai.d/missing_key, a file
#   that does not exist: loadcred-missing:run-exit=<n> (systemd-run --wait
#     with DynamicUser=yes), loadcred-missing:started:<yes|no> (that
#     run's command printed anything), then a unit file
#     /run/systemd/system/h17-credmissing.service (Type=oneshot,
#     User=h17cred) started 4 times: loadcred-missing:result=<Result of
#     the first start>, loadcred-missing:exec-main-status=<n>,
#     loadcred-missing:journal-has:<token> (failed-to-set-up-credentials,
#     status-243, no-such-file, missing-path; only those seen),
#     loadcred-missing:repeat-failed=<starts of the 4 that failed>,
#     loadcred-missing:start-limit-hit:<yes|no>, and after the file is
#     made (no daemon-reload) one more start:
#     loadcred-missing:after-file:works:<yes|no>,
#     loadcred-missing:after-file:result=<Result>;
#     loadcred-missing:unit-skipped (no h17cred user),
#     loadcred-missing:unit-left, loadcred-missing:file-left (cleanup)
#   then ipdeny:done
# Raw outputs: ipprobe-*.txt in out/. The secret is 32 random bytes
# made here, in hex; only its SHA-256 is written to out/.
H17_PORT=18117
H17_DIR=/run/pezate-h17
H17_ADDRS="127.0.0.1 127.0.0.2 127.0.0.53 192.0.2.10 169.254.169.254 10.123.0.1"
H17_V6_LINK="fd00::10 2001:db8::1 fd00:ec2::254"
H17_UNIT=h17-ipdeny.service
H17_CRED=/etc/pezate-h17
H17_USER=h17cred

h17_mark() { observe phase after_ipprobe path-present "$1"; }
# h17_safe <addr>: the address as it is written in markers.
h17_safe() { printf '%s' "$1" | tr ':%' '_-'; }

h17_cleanup() {
    [ -z "${h17_lpid:-}" ] || kill "$h17_lpid" 2>/dev/null || true
    [ -z "${h17_mpid:-}" ] || kill "$h17_mpid" 2>/dev/null || true
    [ -z "${h17_dnslvl:-}" ] || resolvectl log-level "$h17_dnslvl" > /dev/null 2>&1 || true
    h17_dnslvl=
    for u in h17-cred h17-cred-pipe h17-cred-fixed h17-credmissing h17-credmissing-run h17-dns-denyany h17-dns-control; do
        systemctl stop "$u.service" > /dev/null 2>&1 || true
        systemctl reset-failed "$u.service" > /dev/null 2>&1 || true
    done
    rm -rf "/run/systemd/system/$H17_UNIT" "/run/systemd/system/$H17_UNIT.d"
    rm -f /run/systemd/system/h17-credmissing.service
    systemctl daemon-reload > /dev/null 2>&1 || true
    ip link del h17 > /dev/null 2>&1 || true
    for a in 192.0.2.10 169.254.169.254 10.123.0.1; do
        ip addr del "$a/32" dev lo > /dev/null 2>&1 || true
    done
    for a in $H17_V6_LINK; do
        ip -6 addr del "$a/128" dev lo > /dev/null 2>&1 || true
    done
    if [ -n "${h17_user_made:-}" ]; then
        userdel "$H17_USER" > /dev/null 2>&1 || true
        h17_user_made=
    fi
    rm -rf "$H17_DIR" "$H17_CRED"
}

# h17_record <config> <output file>: the client's lines as markers.
h17_record() {
    [ -f "$2" ] && grep -qx 'h17ip: done' "$2" || return 0
    h17_mark "ipdeny:$1:ran"
    sed -n 's/^h17ip: \([0-9a-z._-]*\) \(ok\|refused\) \([A-Z0-9]*\)$/\1 \2 \3/p' "$2" |
        while read -r a r e; do
            h17_mark "ipdeny:$1:$a:$r"
            h17_mark "ipdeny:$1:$a:err=$e"
        done
}

# h17_unit <config> [<drop-in body>]: the fetch list in a unit file, an
# optional drop-in, then one start.
h17_unit() {
    rm -rf "/run/systemd/system/$H17_UNIT.d"
    if [ -n "${2:-}" ]; then
        install -d -m 0755 "/run/systemd/system/$H17_UNIT.d"
        printf '[Service]\n%s\n' "$2" > "/run/systemd/system/$H17_UNIT.d/50-h17.conf"
        cp "/run/systemd/system/$H17_UNIT.d/50-h17.conf" "$OUT/ipprobe-dropin-$1.conf"
    fi
    sed -i "s|^StandardOutput=.*|StandardOutput=truncate:$H17_DIR/$1.out|" "/run/systemd/system/$H17_UNIT"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl show -p IPAddressAllow -p IPAddressDeny "$H17_UNIT" > "$OUT/ipprobe-show-$1.txt" 2>&1 || true
    systemctl start "$H17_UNIT" > "$OUT/ipprobe-start-$1.txt" 2>&1 || true
    cp "$H17_DIR/$1.out" "$OUT/ipprobe-$1.txt" 2>/dev/null || true
    h17_record "$1" "$OUT/ipprobe-$1.txt"
    systemd-analyze security "$H17_UNIT" > "$OUT/ipprobe-analyze-$1.txt" 2>&1 || true
    v=$(grep 'IPAddressDeny=' "$OUT/ipprobe-analyze-$1.txt" | awk '{print $NF}' | head -n 1)
    case $v in '' | *[!0-9.]*) ;; *) h17_mark "ipdeny:analyze:$1:ip-exposure=$v" ;; esac
    v=$(sed -n 's/^.*Overall exposure level for [^:]*: \([0-9.]*\) .*$/\1/p' "$OUT/ipprobe-analyze-$1.txt" | head -n 1)
    case $v in '' | *[!0-9.]*) ;; *) h17_mark "ipdeny:analyze:$1:overall=$v" ;; esac
}

# h17_cred_marks <prefix> <output of cred.sh> <expected sha256>
h17_cred_marks() {
    got=$(sed -n 's/^h17cred: hash=\([0-9a-f]*\)$/\1/p' "$2" | head -n 1)
    if [ -n "$got" ]; then h17_mark "$1:works:yes"; else h17_mark "$1:works:no"; fi
    if [ -n "$got" ] && [ "$got" = "$3" ]; then h17_mark "$1:hash-matches:yes"; else h17_mark "$1:hash-matches:no"; fi
    v=$(sed -n 's/^h17cred: dir-mode=\([0-7]*\)$/\1/p' "$2" | head -n 1)
    [ -z "$v" ] || h17_mark "$1:dir-mode=$v"
    v=$(sed -n 's/^h17cred: direct=\([a-z]*\)$/\1/p' "$2" | head -n 1)
    case $v in ok | refused) h17_mark "$1:direct-read:$v" ;; esac
}

# h17_total_tx: resolved's total transactions, or nothing.
h17_total_tx() {
    resolvectl statistics 2>/dev/null |
        sed -n 's/^[[:space:]]*Total Transactions:[[:space:]]*\([0-9]*\).*$/\1/p' | head -n 1
}

# h17_net_up <mark function> <marker prefix> <output prefix> [<extra>]:
# the addresses of H17_ADDRS and the IPv6 ones (on the dummy link "h17",
# or lo), the listener (as root, outside any unit) and the client
# connect.py in $H17_DIR. Leaves $dev, $v6fail, $h17_lpid and $al (the
# client's address file: every address that listens). Markers
# <prefix>:addr-on:..., <prefix>:v6:..., <prefix>:v6-linklocal:...;
# raw outputs <output prefix>-addrs.txt, -addrs6.txt, -listener.txt and
# -client-addrs.txt in out/. h17_cleanup undoes it. Used by h17 and h18.
# <extra> (h18 only; h17 passes none, so its addresses and markers stay
# as they were): more link-local addresses, put on the dummy link as /64
# and used with the scope "%h17"; one that cannot be added or cannot
# listen is left out without setting $v6fail, and
# <prefix>:v6-linklocal-outside:<tested|untested> says whether all of
# them are in $al.
h17_net_up() {
    h17n_mark=$1
    h17n_pre=$2
    h17n_out=$3
    h17n_ll=${4:-}
    v6ll=
    # The addresses, on a dummy link (or lo if there is no dummy driver).
    if ip link add h17 type dummy 2>/dev/null; then
        dev=h17
        ip link set h17 up || infra "cannot bring the dummy link up"
        $h17n_mark "$h17n_pre:addr-on:dummy"
    else
        dev=lo
        $h17n_mark "$h17n_pre:addr-on:lo"
    fi
    for a in 192.0.2.10 169.254.169.254 10.123.0.1; do
        ip addr add "$a/32" dev "$dev" || infra "cannot add $a"
    done
    # IPv6: the candidates, then those whose address could be added.
    v6try=
    v6fail=
    if [ -e /proc/net/if_inet6 ]; then
        if ip -6 addr show dev lo 2>/dev/null | grep -q 'inet6 ::1/128'; then
            v6try="::1"
        else
            $h17n_mark "$h17n_pre:v6:addr-failed:$(h17_safe ::1)"
            v6fail=yes
        fi
        if [ "$dev" = h17 ]; then
            # Not every image turns IPv6 on for a new link.
            echo 0 2>/dev/null > /proc/sys/net/ipv6/conf/h17/disable_ipv6 || true
            if ip -6 addr add fe80::17/64 dev h17 nodad 2>/dev/null; then
                v6try="$v6try fe80::17%h17"
            else
                $h17n_mark "$h17n_pre:v6:addr-failed:$(h17_safe fe80::17%h17)"
                v6fail=yes
            fi
            for a in $h17n_ll; do
                if ip -6 addr add "$a/64" dev h17 nodad 2>/dev/null; then
                    v6ll="$v6ll $a%h17"
                else
                    $h17n_mark "$h17n_pre:v6:addr-failed:$(h17_safe "$a%h17")"
                fi
            done
        fi
        for a in $H17_V6_LINK; do
            if ip -6 addr add "$a/128" dev "$dev" nodad 2>/dev/null; then
                v6try="$v6try $a"
            else
                $h17n_mark "$h17n_pre:v6:addr-failed:$(h17_safe "$a")"
                v6fail=yes
            fi
        done
    else
        $h17n_mark "$h17n_pre:v6:unavailable"
        v6fail=yes
    fi
    ip -4 -o addr show > "$OUT/$h17n_out-addrs.txt" 2>&1 || true
    ip -6 -o addr show > "$OUT/$h17n_out-addrs6.txt" 2>&1 || true

    cat > "$H17_DIR/listen.py" <<'PY'
import errno, selectors, socket, sys
port = int(sys.argv[1])
sel = selectors.DefaultSelector()
for a in sys.argv[2:]:
    try:
        if ":" in a:
            sa = socket.getaddrinfo(a, port, socket.AF_INET6, socket.SOCK_STREAM)[0][4]
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        else:
            sa = (a, port)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(sa)
        s.listen(16)
    except OSError as e:
        print("h17listen: %s failed %s" % (a, errno.errorcode.get(e.errno, "E%s" % e.errno)), flush=True)
        continue
    sel.register(s, selectors.EVENT_READ)
    print("h17listen: %s ok" % a, flush=True)
print("listening", flush=True)
while True:
    for key, _ in sel.select():
        try:
            c, _ = key.fileobj.accept()
            c.close()
        except OSError:
            pass
PY
    cat > "$H17_DIR/connect.py" <<'PY'
import errno, socket, sys
port = int(sys.argv[1])
with open(sys.argv[2]) as f:
    addrs = f.read().split()
for a in addrs:
    m = a.replace(":", "_").replace("%", "-")
    try:
        socket.create_connection((a, port), 3).close()
        print("h17ip: %s ok OK" % m)
    except socket.timeout:
        print("h17ip: %s refused TIMEOUT" % m)
    except OSError as e:
        print("h17ip: %s refused %s" % (m, errno.errorcode.get(e.errno, "E%s" % e.errno)))
print("h17ip: done")
PY
    chmod 0644 "$H17_DIR/listen.py" "$H17_DIR/connect.py"
    # shellcheck disable=SC2086
    python3 -I "$H17_DIR/listen.py" "$H17_PORT" $H17_ADDRS $v6try $v6ll > "$OUT/$h17n_out-listener.txt" 2>&1 &
    h17_lpid=$!
    w=0
    until grep -qx listening "$OUT/$h17n_out-listener.txt" 2>/dev/null; do
        kill -0 "$h17_lpid" 2>/dev/null || infra "the probe listener did not start"
        [ "$w" -lt 20 ] || infra "the probe listener did not start"
        sleep 1
        w=$((w + 1))
    done
    # Every IPv4 address must listen; an IPv6 one that cannot is left out.
    al=$H17_DIR/addrs.txt
    : > "$al"
    for a in $H17_ADDRS; do
        grep -qxF "h17listen: $a ok" "$OUT/$h17n_out-listener.txt" || infra "the probe listener cannot listen on $a"
        echo "$a" >> "$al"
    done
    for a in $v6try; do
        if grep -qxF "h17listen: $a ok" "$OUT/$h17n_out-listener.txt"; then
            echo "$a" >> "$al"
        else
            $h17n_mark "$h17n_pre:v6:listen-failed:$(h17_safe "$a")"
            v6fail=yes
        fi
    done
    if [ -n "$v6fail" ]; then $h17n_mark "$h17n_pre:v6:listen-failed"; else $h17n_mark "$h17n_pre:v6:listening"; fi
    if grep -qxF 'fe80::17%h17' "$al"; then
        $h17n_mark "$h17n_pre:v6-linklocal:tested"
    else
        $h17n_mark "$h17n_pre:v6-linklocal:untested"
    fi
    if [ -n "$h17n_ll" ]; then
        h17n_llt=tested
        for a in $h17n_ll; do
            if grep -qxF "h17listen: $a%h17 ok" "$OUT/$h17n_out-listener.txt"; then
                echo "$a%h17" >> "$al"
            else
                $h17n_mark "$h17n_pre:v6:listen-failed:$(h17_safe "$a%h17")"
                h17n_llt=untested
            fi
        done
        $h17n_mark "$h17n_pre:v6-linklocal-outside:$h17n_llt"
    fi
    chmod 0644 "$al"
    cp "$al" "$OUT/$h17n_out-client-addrs.txt"
}

phase_ip_probe() {
    rm -rf "${OUT:?}"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_ipprobe state checked
    command -v systemd-run > /dev/null 2>&1 || blocked "no systemd-run"
    command -v ip > /dev/null 2>&1 || blocked "no ip command"
    [ ! -e "$H17_DIR" ] && [ ! -e "$H17_CRED" ] || infra "a previous h17 run left files behind"
    ! id "$H17_USER" > /dev/null 2>&1 || infra "a previous h17 run left the user $H17_USER behind"
    trap h17_cleanup EXIT
    since=$(date +%s)
    v=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*$/\1/p')
    [ -z "$v" ] || h17_mark "systemd:version=$v"
    systemctl --version > "$OUT/ipprobe-systemd-version.txt" 2>&1 || true
    cg=$(stat -fc %T /sys/fs/cgroup 2>/dev/null || true)
    case $cg in '' | *[!a-z0-9]*) cg=unknown ;; esac
    h17_mark "ipdeny:cgroup=$cg"
    install -d -m 0755 "$H17_DIR"

    h17_net_up h17_mark ipdeny ipprobe

    # The pezate-fetch.service lines, from the package in dist/.
    fl=$H17_DIR/fetch-lines.txt
    : > "$fl"
    for d in "$BASE"/dist/*.deb; do
        [ -f "$d" ] || continue
        dpkg-deb --fsys-tarfile "$d" 2>/dev/null |
            tar -xOf - ./usr/lib/systemd/system/pezate-fetch.service 2>/dev/null |
            grep -E '^IPAddress(Allow|Deny)=' > "$fl" || true
        [ ! -s "$fl" ] || break
    done
    if [ -s "$fl" ]; then h17_mark ipdeny:fetch-list:deb; else
        h17_mark ipdeny:fetch-list:none
        blocked "no pezate-fetch.service with IPAddress lines in dist/"
    fi
    grep -q '[^A-Za-z0-9=:./ -]' "$fl" && infra "unexpected characters in the fetch unit's IP lines"
    cp "$fl" "$OUT/ipprobe-fetch-lines.txt"

    # Transient units (systemd-run -p).
    # h17_run <config> <property>...: one transient run of the client.
    h17_run() {
        c=$1
        shift
        systemd-run --quiet --wait --collect --unit="h17-$c" \
            -p "StandardOutput=truncate:$H17_DIR/$c.out" -p RuntimeMaxSec=90 "$@" \
            /usr/bin/python3 -I "$H17_DIR/connect.py" "$H17_PORT" "$al" \
            > "$OUT/ipprobe-run-$c.txt" 2>&1 || true
        cp "$H17_DIR/$c.out" "$OUT/ipprobe-$c.txt" 2>/dev/null || true
        h17_record "$c" "$OUT/ipprobe-$c.txt"
    }
    h17_run none
    h17_run denyany -p IPAddressDeny=any -p IPAddressAllow=127.0.0.53/32
    set --
    while read -r line; do set -- "$@" -p "$line"; done < "$fl"
    h17_run fetchlist "$@"

    # A unit file with the same lines, then drop-ins on it.
    {
        printf '[Unit]\nDescription=pezate scenario h17 probe\n[Service]\nType=oneshot\n'
        printf 'StandardOutput=truncate:%s/none.out\nTimeoutStartSec=90\n' "$H17_DIR"
        printf 'ExecStart=/usr/bin/python3 -I %s/connect.py %s %s\n' "$H17_DIR" "$H17_PORT" "$al"
        cat "$fl"
    } > "/run/systemd/system/$H17_UNIT"
    cp "/run/systemd/system/$H17_UNIT" "$OUT/ipprobe-unit.txt"
    h17_unit fetchunit
    h17_unit fetchunit-dropin "$(printf 'IPAddressDeny=any\nIPAddressAllow=192.0.2.10/32')"
    h17_unit fetchunit-dropin-add "IPAddressDeny=192.0.2.10/32"
    h17_unit fetchunit-dropin-reset "$(printf 'IPAddressDeny=\nIPAddressDeny=192.0.2.10/32')"

    m="$OUT/observed.json"
    has() { grep -qF "\"$1\"" "$m"; }
    if has ipdeny:denyany:192.0.2.10:refused; then h17_mark ipdeny:effective:yes; else h17_mark ipdeny:effective:no; fi
    if has ipdeny:denyany:2001_db8__1:refused; then
        h17_mark ipdeny:v6-effective:yes
    elif has ipdeny:denyany:2001_db8__1:ok; then
        h17_mark ipdeny:v6-effective:no
    else
        h17_mark ipdeny:v6-effective:untested
    fi
    if has ipdeny:fetchunit-dropin-add:10.123.0.1:refused && has ipdeny:fetchunit-dropin-add:192.0.2.10:refused; then
        h17_mark ipdeny:dropin-deny:added
    elif has ipdeny:fetchunit-dropin-add:10.123.0.1:ok && has ipdeny:fetchunit-dropin-add:192.0.2.10:refused; then
        h17_mark ipdeny:dropin-deny:replaced
    else
        h17_mark ipdeny:dropin-deny:unclear
    fi
    if has ipdeny:fetchunit-dropin-reset:10.123.0.1:ok && has ipdeny:fetchunit-dropin-reset:192.0.2.10:refused; then
        h17_mark ipdeny:dropin-reset:works
    elif has ipdeny:fetchunit-dropin-reset:10.123.0.1:refused; then
        h17_mark ipdeny:dropin-reset:ignored
    else
        h17_mark ipdeny:dropin-reset:unclear
    fi

    # DNS through the stub, from a unit that may reach only 127.0.0.53.
    # Synthetic names under example.invalid; nothing outside is set up.
    cat > "$H17_DIR/dns.py" <<'PY'
import errno, os, socket, struct, subprocess, sys
raw, nss = sys.argv[1], sys.argv[2]
q = struct.pack(">HHHHHH", int.from_bytes(os.urandom(2), "big"), 0x0100, 1, 0, 0, 0)
for label in raw.split("."):
    q += bytes([len(label)]) + label.encode("ascii")
q += b"\0" + struct.pack(">HH", 1, 1)
rcodes = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
try:
    s.sendto(q, ("127.0.0.53", 53))
    r = s.recv(4096)
    if len(r) >= 4 and r[:2] == q[:2]:
        print("h17dns: answer=%s" % rcodes.get(r[3] & 15, "RCODE%d" % (r[3] & 15)))
    else:
        print("h17dns: answer=BADREPLY")
except socket.timeout:
    print("h17dns: answer=TIMEOUT")
except OSError as e:
    print("h17dns: answer=%s" % errno.errorcode.get(e.errno, "E%s" % e.errno))
try:
    rc = subprocess.run(["getent", "hosts", nss], stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, timeout=20).returncode
    print("h17dns: getent-exit=%d" % rc)
except subprocess.TimeoutExpired:
    print("h17dns: getent-exit=timeout")
print("h17dns: done")
PY
    chmod 0644 "$H17_DIR/dns.py"
    v=$(sed -n 's/^hosts:[[:space:]]*//p' /etc/nsswitch.conf 2>/dev/null | head -n 1 |
        tr -s ' \t' '+' | tr -cd 'A-Za-z0-9_+=-')
    [ -z "$v" ] || h17_mark "dns:nsswitch-hosts=$v"
    if systemctl is-active --quiet systemd-resolved.service 2>/dev/null; then
        h17_mark dns:resolved:active
        dnsok=yes
    else
        h17_mark dns:resolved:inactive
        dnsok=
    fi
    tok() { od -An -tx1 -N8 /dev/urandom | tr -d ' \n'; }
    r_raw=h17-$(tok).example.invalid
    r_nss=h17-$(tok).example.invalid
    c_raw=h17-$(tok).example.invalid
    c_nss=h17-$(tok).example.invalid
    printf 'restricted raw %s\nrestricted nss %s\ncontrol raw %s\ncontrol nss %s\n' \
        "$r_raw" "$r_nss" "$c_raw" "$c_nss" > "$OUT/ipprobe-dns-names.txt"
    dj=$H17_DIR/dns-journal.txt
    mon=$H17_DIR/dns-monitor.txt
    : > "$dj"
    : > "$mon"
    if [ -n "$dnsok" ]; then
        h17_dnslvl=$(resolvectl log-level 2>/dev/null || true)
        case $h17_dnslvl in '' | *[!a-z]*) h17_dnslvl= ;; esac
        if [ -n "$h17_dnslvl" ] && resolvectl log-level debug > /dev/null 2>&1; then
            h17_mark dns:debug-log:yes
        else
            h17_mark dns:debug-log:no
        fi
        sb=
        command -v stdbuf > /dev/null 2>&1 && sb="stdbuf -oL"
        # shellcheck disable=SC2086
        $sb resolvectl monitor > "$mon" 2>&1 &
        h17_mpid=$!
        sleep 2
        dsince=$(date +%s)
        tx0=$(h17_total_tx)
        systemd-run --quiet --wait --collect --unit=h17-dns-denyany \
            -p "StandardOutput=truncate:$H17_DIR/dns-denyany.out" -p RuntimeMaxSec=60 \
            -p IPAddressDeny=any -p IPAddressAllow=127.0.0.53/32 \
            /usr/bin/python3 -I "$H17_DIR/dns.py" "$r_raw" "$r_nss" \
            > "$OUT/ipprobe-run-dns-denyany.txt" 2>&1 || true
        tx1=$(h17_total_tx)
        systemd-run --quiet --wait --collect --unit=h17-dns-control \
            -p "StandardOutput=truncate:$H17_DIR/dns-control.out" -p RuntimeMaxSec=60 \
            /usr/bin/python3 -I "$H17_DIR/dns.py" "$c_raw" "$c_nss" \
            > "$OUT/ipprobe-run-dns-control.txt" 2>&1 || true
        sleep 2
        kill "$h17_mpid" 2>/dev/null || true
        wait "$h17_mpid" 2>/dev/null || true
        h17_mpid=
        if [ -n "$h17_dnslvl" ]; then
            resolvectl log-level "$h17_dnslvl" > /dev/null 2>&1 || true
            h17_dnslvl=
        fi
        journalctl -u systemd-resolved.service --since "@$dsince" --no-pager -o cat > "$dj" 2>&1 || true
        if grep -qF h17- "$mon"; then
            h17_mark dns:monitor:yes
        else
            h17_mark dns:monitor:no
        fi
        case $tx0$tx1 in
            '' | *[!0-9]*) h17_mark dns:stats-moved:unknown ;;
            *) if [ "$tx1" -gt "$tx0" ]; then h17_mark dns:stats-moved:yes; else h17_mark dns:stats-moved:no; fi ;;
        esac
        for c in denyany control; do
            p=$H17_DIR/dns-$c.out
            cp "$p" "$OUT/ipprobe-dns-$c.txt" 2>/dev/null || true
            [ "$c" = denyany ] && pre=dns || pre=dns:control
            v=$(sed -n 's/^h17dns: answer=\([A-Z0-9]*\)$/\1/p' "$p" 2>/dev/null | head -n 1)
            [ -z "$v" ] || h17_mark "$pre:answer=$v"
            v=$(sed -n 's/^h17dns: getent-exit=\([a-z0-9]*\)$/\1/p' "$p" 2>/dev/null | head -n 1)
            [ -z "$v" ] || h17_mark "$pre:getent-exit=$v"
        done
        seen() { grep -qF "$1" "$mon" || grep -qF "$1" "$dj"; }
        if seen "$c_raw" || seen "$c_nss"; then
            h17_mark dns:control-query-reaches-resolver:yes
            cseen=yes
        else
            h17_mark dns:control-query-reaches-resolver:no
            cseen=
        fi
        for k in query nss; do
            [ "$k" = query ] && n=$r_raw || n=$r_nss
            if seen "$n"; then
                h17_mark "dns:restricted-$k-reaches-resolver:yes"
            elif [ -n "$cseen" ]; then
                h17_mark "dns:restricted-$k-reaches-resolver:no"
            else
                h17_mark "dns:restricted-$k-reaches-resolver:unclear"
            fi
        done
        cp "$mon" "$OUT/ipprobe-dns-monitor.txt" 2>/dev/null || true
        grep -F 'h17-' "$dj" > "$OUT/ipprobe-dns-journal.txt" || true
        resolvectl statistics > "$OUT/ipprobe-dns-statistics.txt" 2>&1 || true
    else
        h17_mark dns:restricted-query-reaches-resolver:unclear
        h17_mark dns:restricted-nss-reaches-resolver:unclear
    fi

    # LoadCredential= with DynamicUser=yes. A synthetic secret, never a
    # real key.
    install -d -m 0700 -o root -g root "$H17_CRED" "$H17_CRED/ai.d"
    sec=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
    [ "${#sec}" = 64 ] || infra "cannot make the synthetic secret"
    (umask 0077; printf '%s' "$sec" > "$H17_CRED/ai.d/key")
    chown root:root "$H17_CRED/ai.d/key"
    chmod 0600 "$H17_CRED/ai.d/key"
    want=$(sha256sum < "$H17_CRED/ai.d/key" | awk '{print $1}')
    printf '%s\n' "$want" > "$OUT/ipprobe-cred-sha256.txt"
    cat > "$H17_DIR/cred.sh" <<'SH'
#!/bin/sh
d=${CREDENTIALS_DIRECTORY:-}
if [ -n "$d" ] && [ -r "$d/ai-key" ]; then
    echo "h17cred: hash=$(sha256sum < "$d/ai-key" | awk '{print $1}')"
    echo "h17cred: dir-mode=$(stat -c %a "$d")"
else
    echo "h17cred: no-credential"
fi
if cat /etc/pezate-h17/ai.d/key > /dev/null 2>&1; then
    echo "h17cred: direct=ok"
else
    echo "h17cred: direct=refused"
fi
echo "h17cred: uid=$(id -u)"
ls -ld "$d" 2>&1 | sed 's/^/h17cred-ls: /'
echo "h17cred: done"
SH
    chmod 0755 "$H17_DIR/cred.sh"
    systemd-run --quiet --wait --pipe --collect --unit=h17-cred-pipe \
        -p "LoadCredential=ai-key:$H17_CRED/ai.d/key" -p DynamicUser=yes \
        /bin/sh "$H17_DIR/cred.sh" < /dev/null > "$OUT/ipprobe-cred-pipe.txt" 2>&1 || true
    # The same with a fixed system user made here, without DynamicUser=.
    pf=$OUT/ipprobe-credfixed-pipe.txt
    : > "$pf"
    if useradd --system --no-create-home --shell /usr/sbin/nologin "$H17_USER" > "$OUT/ipprobe-useradd.txt" 2>&1; then
        h17_user_made=yes
        systemd-run --quiet --wait --pipe --collect --unit=h17-cred-fixed \
            -p "LoadCredential=ai-key:$H17_CRED/ai.d/key" -p "User=$H17_USER" \
            /bin/sh "$H17_DIR/cred.sh" < /dev/null > "$pf" 2>&1 || true
    else
        h17_mark loadcred-fixed:useradd-failed
    fi
    # The same as a oneshot that stays loaded, for systemctl show and
    # its journal.
    systemd-run --quiet --unit=h17-cred -p Type=oneshot -p RemainAfterExit=yes \
        -p "LoadCredential=ai-key:$H17_CRED/ai.d/key" -p DynamicUser=yes \
        /bin/sh "$H17_DIR/cred.sh" > "$OUT/ipprobe-cred-run.txt" 2>&1 || true
    systemctl show h17-cred.service > "$H17_DIR/cred-show.txt" 2>&1 || true
    journalctl -u h17-cred.service -u h17-cred-pipe.service -u h17-cred-fixed.service \
        --since "@$since" --no-pager -o cat > "$H17_DIR/cred-journal.txt" 2>&1 || true
    if grep -qF "$sec" "$H17_DIR/cred-show.txt"; then h17_mark loadcred:in-show:yes; else h17_mark loadcred:in-show:no; fi
    if grep -qF "$sec" "$H17_DIR/cred-journal.txt"; then h17_mark loadcred:in-journal:yes; else h17_mark loadcred:in-journal:no; fi
    if grep -qF "$sec" "$OUT/ipprobe-cred-pipe.txt"; then infra "the secret reached the probe's own output"; fi
    if grep -qF "$sec" "$pf"; then infra "the secret reached the probe's own output"; fi
    # Only files without the secret go to out/.
    grep -vF "$sec" "$H17_DIR/cred-show.txt" > "$OUT/ipprobe-cred-show.txt" || true
    grep -vF "$sec" "$H17_DIR/cred-journal.txt" > "$OUT/ipprobe-cred-journal.txt" || true
    p=$OUT/ipprobe-cred-pipe.txt
    h17_cred_marks loadcred "$p" "$want"
    v=$(sed -n 's/^h17cred: uid=\([0-9]*\)$/\1/p' "$p" | head -n 1)
    case $v in '') ;; 0) h17_mark loadcred:dynamic-uid:no ;; *) h17_mark loadcred:dynamic-uid:yes ;; esac
    if [ -n "${h17_user_made:-}" ]; then
        h17_cred_marks loadcred-fixed "$pf" "$want"
        v=$(sed -n 's/^h17cred: uid=\([0-9]*\)$/\1/p' "$pf" | head -n 1)
        u=$(id -u "$H17_USER" 2>/dev/null || true)
        if [ -n "$v" ] && [ "$v" = "$u" ]; then
            h17_mark loadcred-fixed:uid-is-user:yes
        else
            h17_mark loadcred-fixed:uid-is-user:no
        fi
    fi

    # LoadCredential= whose file does not exist (systemd.exec(5): the
    # path is opened as a regular file at unit start). First a transient
    # run with DynamicUser=yes, then a unit file with the fixed user,
    # started 4 times as a timer would, then the file is made and the
    # unit started once more without daemon-reload.
    mk=$H17_CRED/ai.d/missing_key
    rm -f "$mk"
    msince=$(date +%s)
    rc=0
    systemd-run --wait --pipe --collect --unit=h17-credmissing-run \
        -p "LoadCredential=ai_api_key:$mk" -p DynamicUser=yes \
        /bin/sh "$H17_DIR/cred.sh" < /dev/null > "$OUT/ipprobe-credmissing-run.txt" 2>&1 || rc=$?
    h17_mark "loadcred-missing:run-exit=$rc"
    if grep -q '^h17cred: ' "$OUT/ipprobe-credmissing-run.txt"; then
        h17_mark loadcred-missing:started:yes
    else
        h17_mark loadcred-missing:started:no
    fi
    msec=
    if [ -n "${h17_user_made:-}" ]; then
        cat > "$H17_DIR/credm.sh" <<'SH'
#!/bin/sh
echo "h17credm: ran"
d=${CREDENTIALS_DIRECTORY:-}
if [ -n "$d" ] && [ -r "$d/ai_api_key" ]; then
    echo "h17credm: hash=$(sha256sum < "$d/ai_api_key" | awk '{print $1}')"
else
    echo "h17credm: no-credential"
fi
SH
        chmod 0755 "$H17_DIR/credm.sh"
        mu=/run/systemd/system/h17-credmissing.service
        cat > "$mu" <<EOF
[Unit]
Description=h17 probe: LoadCredential= with a missing file

[Service]
Type=oneshot
User=$H17_USER
LoadCredential=ai_api_key:$mk
ExecStart=/bin/sh $H17_DIR/credm.sh
EOF
        systemctl daemon-reload > /dev/null 2>&1 || true
        ma=$OUT/ipprobe-credmissing-attempts.txt
        : > "$ma"
        nf=0
        lim=no
        for i in 1 2 3 4; do
            if systemctl start h17-credmissing.service > /dev/null 2>&1; then
                st=ok
            else
                st=failed
                nf=$((nf + 1))
            fi
            r=$(systemctl show -p Result --value h17-credmissing.service 2>/dev/null || true)
            es=$(systemctl show -p ExecMainStatus --value h17-credmissing.service 2>/dev/null || true)
            printf 'attempt=%s start=%s result=%s exec-main-status=%s\n' "$i" "$st" "$r" "$es" >> "$ma"
            [ "$r" != start-limit-hit ] || lim=yes
            if [ "$i" = 1 ]; then
                case $r in '' | *[!a-z-]*) ;; *) h17_mark "loadcred-missing:result=$r" ;; esac
                case $es in '' | *[!0-9]*) ;; *) h17_mark "loadcred-missing:exec-main-status=$es" ;; esac
            fi
        done
        h17_mark "loadcred-missing:repeat-failed=$nf"
        # The file appears; no daemon-reload, no reset-failed.
        msec=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
        [ "${#msec}" = 64 ] || infra "cannot make the synthetic secret"
        (umask 0077; printf '%s' "$msec" > "$mk")
        chown root:root "$mk"
        chmod 0600 "$mk"
        mwant=$(sha256sum < "$mk" | awk '{print $1}')
        if systemctl start h17-credmissing.service > /dev/null 2>&1; then st=ok; else st=failed; fi
        r=$(systemctl show -p Result --value h17-credmissing.service 2>/dev/null || true)
        es=$(systemctl show -p ExecMainStatus --value h17-credmissing.service 2>/dev/null || true)
        printf 'attempt=after-file start=%s result=%s exec-main-status=%s\n' "$st" "$r" "$es" >> "$ma"
        [ "$r" != start-limit-hit ] || lim=yes
        # systemd 255 keeps the earlier failure in Result= when the start
        # limit is reached, and logs this line instead (d67, 2026-11-25).
        journalctl -u h17-credmissing.service --no-pager -o cat 2> /dev/null |
            grep -q 'Start request repeated too quickly' && lim=yes
        h17_mark "loadcred-missing:start-limit-hit:$lim"
        case $r in '' | *[!a-z-]*) ;; *) h17_mark "loadcred-missing:after-file:result=$r" ;; esac
        journalctl --sync > /dev/null 2>&1 || true
        journalctl -u h17-credmissing.service -u h17-credmissing-run.service \
            --since "@$msince" --no-pager -o cat > "$H17_DIR/credm-journal.txt" 2>&1 || true
        if grep -qx "h17credm: hash=$mwant" "$H17_DIR/credm-journal.txt"; then
            h17_mark loadcred-missing:after-file:works:yes
        else
            h17_mark loadcred-missing:after-file:works:no
        fi
    else
        h17_mark loadcred-missing:unit-skipped
        journalctl --sync > /dev/null 2>&1 || true
        journalctl -u h17-credmissing-run.service \
            --since "@$msince" --no-pager -o cat > "$H17_DIR/credm-journal.txt" 2>&1 || true
    fi
    mj=$OUT/ipprobe-credmissing-journal.txt
    if [ -n "$msec" ]; then
        grep -vF "$sec" "$H17_DIR/credm-journal.txt" | grep -vF "$msec" > "$mj" || true
    else
        grep -vF "$sec" "$H17_DIR/credm-journal.txt" > "$mj" || true
    fi
    grep -qi 'failed to set up credentials' "$mj" && h17_mark loadcred-missing:journal-has:failed-to-set-up-credentials
    grep -qE 'status=243([^0-9]|$)' "$mj" && h17_mark loadcred-missing:journal-has:status-243
    grep -qi 'no such file' "$mj" && h17_mark loadcred-missing:journal-has:no-such-file
    grep -qF "$mk" "$mj" && h17_mark loadcred-missing:journal-has:missing-path
    systemctl stop h17-credmissing.service h17-credmissing-run.service > /dev/null 2>&1 || true
    systemctl reset-failed h17-credmissing.service h17-credmissing-run.service > /dev/null 2>&1 || true
    rm -f /run/systemd/system/h17-credmissing.service "$mk" "$H17_DIR/credm.sh"
    systemctl daemon-reload > /dev/null 2>&1 || true

    # Did systemd say the firewall is not supported?
    journalctl -b --since "@$since" --no-pager -o cat > "$H17_DIR/journal.txt" 2>&1 || true
    grep -iE 'firewall|bpf' "$H17_DIR/journal.txt" | grep -vF "$sec" | grep -vF "${msec:-$sec}" > "$OUT/ipprobe-journal-bpf.txt" || true
    if [ "$cg" = cgroup2fs ] && ! grep -qiE 'not support|unsupported' "$OUT/ipprobe-journal-bpf.txt"; then
        h17_mark ipdeny:bpf-available:yes
    else
        h17_mark ipdeny:bpf-available:no
    fi
    h17_cleanup
    trap - EXIT
    h17_lpid=
    ip link show h17 > /dev/null 2>&1 || h17_mark ipdeny:dummy-removed
    if [ -n "$(ip -6 -o addr show 2>/dev/null | grep -E 'fd00::10/|2001:db8::1/|fd00:ec2::254/')" ]; then
        h17_mark ipdeny:v6-addr-left
    fi
    ! id "$H17_USER" > /dev/null 2>&1 || h17_mark loadcred-fixed:user-left
    if [ -e /run/systemd/system/h17-credmissing.service ] ||
        [ -n "$(systemctl list-units --all --plain --no-legend 'h17-credmissing*' 2>/dev/null)" ]; then
        h17_mark loadcred-missing:unit-left
    fi
    [ ! -e "$H17_CRED/ai.d/missing_key" ] || h17_mark loadcred-missing:file-left
    h17_mark ipdeny:done
}

# h18 (ub24-btrfs-top, after prepare: pezate installed from dist/): the
# network limits of the installed planner unit, pezated-plan.service, as
# systemd applies them, not as the file reads. Background: the planner
# has the fetcher's IPAddressDeny= list and only the resolver stub
# opened (IPAddressAllow=127.0.0.53/32); a check of the effective limits
# is to compare systemctl show with that form (test plan, "effective
# limits"). The phase:
# 1. reads pezated-plan.service from the .deb in dist/ (the lines it
#    ships) and the installed one, and records
#    `systemctl show -p IPAddressDeny -p IPAddressAllow
#    -p RestrictAddressFamilies -p DropInPaths ...` (planip-show.txt).
#    By systemd.resource-control(5) the symbolic names stand for
#    prefixes: any = 0.0.0.0/0 ::/0, localhost = 127.0.0.0/8 ::1/128,
#    link-local = 169.254.0.0/16 fe80::/64, multicast = 224.0.0.0/4
#    ff00::/8. systemctl show prints the lists as prefixes, separated by
#    spaces (to be checked on the first run: the raw output is kept).
#    planip.py expands the shipped lines that way, puts every prefix in
#    canonical form (Python's ipaddress) and compares the sets. A prefix
#    of the file that systemd dropped because another one covers it
#    (169.254.169.254/32 inside 169.254.0.0/16, fd00:ec2::254/128 inside
#    fc00::/7) is "reduced", not missing.
# 2. connects for real, with h17's addresses, listener and client
#    (h17_net_up), and one more link-local address outside fe80::/64,
#    fe80:1::17/64 on the dummy link (fe80::/10 covers it, the name
#    link-local does not): the client runs in a transient unit given the
#    show values (systemd-run -p IPAddressDeny=<show> -p
#    IPAddressAllow=<show>, prefix form; systemd 255 refuses the
#    symbolic names there, h17), in a unit file under /run/systemd with
#    the shipped lines as written (unitcopy), and with no IP lines
#    (control). Every address must listen (IPv6 included, but for the
#    link-local one) and the control must reach each, else the run is
#    an infrastructure error.
# 3. records the drop-ins systemd reads for the unit, and its state.
# 4. the API key (LoadCredential=, systemd.exec(5)): records the mode of
#    /etc/pezate/ai.d and whether the unit loads a credential. Only if
#    it does: starts the real unit 3 times without the key file (it is
#    a oneshot started by the collector or by hand; each start is
#    watched for 120 s at most, then stopped), then once with a
#    synthetic key made here (32 random bytes as hex, root:root 0600)
#    in /etc/pezate/ai.d/api-key. Only the credential setup is judged:
#    the planner itself may fail later (no model backend in the test).
#    The key is never printed; it is looked for in systemctl show and in
#    the journal, and the files of out/ are written without lines that
#    hold it. The key file is removed, the unit reset-failed.
# No drop-in is put on pezated-plan.service; it is started only in step
# 4, when it has LoadCredential=. In markers ":" in an address or prefix is "_" and "%" is "-"
# (h17_safe), and lists are sorted and joined with "+".
# Markers in after_planip:
#   planip:deb-unit:<found|none>, planip:installed-same-as-deb:<yes|no>
#   planip:deb-deny=<list>, planip:deb-allow=<list> (expanded file lines)
#   planip:show-deny=<list>, planip:show-allow=<list>
#   planip:deny-has:<prefix>, planip:allow-has:<prefix> (in show)
#   planip:deny-covers:<prefix> (a prefix of the file, in show or inside
#     one of show's), planip:deny-reduced:<prefix> (covered, not in show
#     as written), planip:deny-missing:<prefix>, planip:deny-extra:<prefix>
#     (in show, inside no prefix of the file); the same for allow-
#   planip:deny-matches-deb:<exact|covered|differs>, the same for allow-
#   planip:allow-is-resolver-only:<yes|no> (show's allow list is exactly
#     127.0.0.53/32), planip:show-parse:<ok|bad>
#   planip:families=<list> (RestrictAddressFamilies=)
#   planip:dropins=<none|list>, planip:dropins-own=<none|list> (those in a
#     pezated-plan.service.d directory), planip:dropin-ip-lines:<none|present>
#   planip:active-state=<s>, planip:load-state=<s>,
#     planip:fragment=<path>, planip:unit-file-state=<s>
#   planip:addr-on:<dummy|lo>, planip:v6:..., planip:v6-linklocal:...
#     (h17_net_up)
#   planip:<addr>:<ok|refused>, planip:<addr>:err=<name> (show values),
#   planip:unitcopy:<addr>:..., planip:control:<addr>:...;
#   planip:<show|unitcopy|control>:ran
#   planip:unitcopy-show-same:<yes|no> (systemctl show of the copy gives
#     the same lists as the installed unit)
#   planip:v6-linklocal-outside:<tested|untested> (fe80:1::17%h17 is in
#     the client's list, h17_net_up), planip:linklocal-outside-64:<ok|
#     refused> (that address with the show values: a finding, refused
#     once the list has fe80::/10)
#   planip:aid-mode=<mode:user:group|absent|unknown> (/etc/pezate/ai.d),
#   planip:plan-type=<Type>, planip:loadcred=<show value, spaces as
#     "+", or none>, planip:loadcred-in-unit:<yes|no> (systemctl cat),
#   planip:loadcred-path:<ai-d|other> (/etc/pezate/ai.d/api-key is named),
#   planip:key-probe:<skipped|ran> (skipped: no LoadCredential=),
#   planip:key-probe:no-aid-dir (no key written),
#   planip:nokey:result=<Result>, planip:nokey:exec-main-status=<n>,
#     planip:nokey:condition=<ConditionResult> (first start; with
#     ConditionPathExists= on the key file the start is skipped:
#     condition=no, result=success, not failed),
#     planip:nokey:failed=<starts of 3 that did not succeed>,
#     planip:nokey:start-limit-hit:<yes|no>, planip:nokey:timeout,
#     planip:nokey:journal-has:<credential|failed-to-set-up-credentials|
#     status-243|no-such-file|key-path>,
#     planip:nokey:credential-error:<yes|no> (status 243, EXIT_CREDENTIALS
#     in systemd.exec(5), or "Failed to set up credentials" in the journal;
#     no once the condition skips the start, yes with a unit that has
#     LoadCredential= but not that condition)
#   planip:withkey:reset-failed:<yes|no> (only after the start limit),
#     planip:withkey:result=<Result>, planip:withkey:exec-main-status=<n>,
#     planip:withkey:timeout, planip:withkey:cred-file:<seen|not-seen>
#     (/run/credentials/pezated-plan.service/ai-api-key while it ran),
#     planip:withkey:credential-error:<yes|no>,
#     planip:withkey:secret-in-show:<no|yes>,
#     planip:withkey:secret-in-journal:<no|yes>, planip:withkey:key-removed
#   planip:dummy-removed, planip:v6-addr-left, then planip:done
# Raw outputs: planip-*.txt in out/.
H18_UNIT=h18-planip.service
# Outside fe80::/64 (link-local in systemd.resource-control(5)), inside
# fe80::/10.
H18_LL=fe80:1::17
H18_KEY_DIR=/etc/pezate/ai.d
H18_KEY=$H18_KEY_DIR/api-key
H18_CRED=/run/credentials/pezated-plan.service/ai-api-key

h18_mark() { observe phase after_planip path-present "$1"; }

h18_cleanup() {
    for u in h18-show h18-control; do
        systemctl stop "$u.service" > /dev/null 2>&1 || true
        systemctl reset-failed "$u.service" > /dev/null 2>&1 || true
    done
    systemctl reset-failed "$H18_UNIT" > /dev/null 2>&1 || true
    rm -f "/run/systemd/system/$H18_UNIT"
    if [ -n "${h18_started:-}" ]; then
        systemctl stop "$PLAN_UNIT" > /dev/null 2>&1 || true
        systemctl reset-failed "$PLAN_UNIT" > /dev/null 2>&1 || true
        h18_started=
    fi
    [ -z "${h18_key_made:-}" ] || rm -f "$H18_KEY"
    h18_key_made=
    h17_cleanup
}

# h18_record <config|""> <output file>: the client's lines as markers,
# planip:<config>:<addr>:... (planip:<addr>:... for the show values).
h18_record() {
    [ -f "$2" ] && grep -qx 'h17ip: done' "$2" || return 0
    h18_mark "planip:${1:-show}:ran"
    p=planip:${1:+$1:}
    sed -n 's/^h17ip: \([0-9a-z._-]*\) \(ok\|refused\) \([A-Z0-9]*\)$/\1 \2 \3/p' "$2" |
        while read -r a r e; do
            h18_mark "$p$a:$r"
            h18_mark "$p$a:err=$e"
        done
}

# h18_run <config|""> <property>...: one transient run of the client.
h18_run() {
    c=${1:-show}
    n=$1
    shift
    systemd-run --quiet --wait --collect --unit="h18-$c" \
        -p "StandardOutput=truncate:$H17_DIR/h18-$c.out" -p RuntimeMaxSec=90 "$@" \
        /usr/bin/python3 -I "$H17_DIR/connect.py" "$H17_PORT" "$al" \
        > "$OUT/planip-run-$c.txt" 2>&1 || true
    # "conn-" keeps the client output apart from planip-show.txt (the
    # systemctl show record), which the show-values run would overwrite.
    cp "$H17_DIR/h18-$c.out" "$OUT/planip-conn-$c.txt" 2>/dev/null || true
    h18_record "$n" "$OUT/planip-conn-$c.txt"
}

# h18_plan_start <tag>: starts $PLAN_UNIT without waiting for it and
# watches it until it has no job and is not running, 120 s at most (then
# it is stopped and h18_to=yes). Leaves Result in $r, ExecMainStatus in
# $es, and h18_seen=<seen|not-seen>: whether $H18_CRED existed at one of
# the looks (it is only tested, never read).
h18_plan_start() {
    h18_seen=not-seen
    h18_to=no
    h18_started=yes
    systemctl start --no-block "$PLAN_UNIT" > "$OUT/planip-start-$1.txt" 2>&1 || true
    w=0
    while :; do
        [ ! -e "$H18_CRED" ] || h18_seen=seen
        s=$(systemctl show -p ActiveState --value "$PLAN_UNIT" 2>/dev/null || true)
        j=$(systemctl list-jobs --no-legend --plain 2>/dev/null | grep -cF " $PLAN_UNIT " || true)
        case $s in activating | active | deactivating | reloading) ;;
            *) [ "${j:-0}" -gt 0 ] || break ;;
        esac
        if [ "$w" -ge 600 ]; then
            h18_to=yes
            systemctl stop "$PLAN_UNIT" > /dev/null 2>&1 || true
            break
        fi
        sleep 0.2
        w=$((w + 1))
    done
    r=$(systemctl show -p Result --value "$PLAN_UNIT" 2>/dev/null || true)
    es=$(systemctl show -p ExecMainStatus --value "$PLAN_UNIT" 2>/dev/null || true)
    case $r in '' | *[!a-z-]*) r=unknown ;; esac
    case $es in '' | *[!0-9]*) es=unknown ;; esac
}

# h18_cred_error <exec main status> <journal>: yes or no.
h18_cred_error() {
    if [ "$1" = 243 ] || grep -qi 'failed to set up credentials' "$2" 2>/dev/null; then
        echo yes
    else
        echo no
    fi
}

# h18_key_probe: step 4 on a unit with LoadCredential=.
h18_key_probe() {
    [ ! -e "$H18_KEY" ] && [ ! -L "$H18_KEY" ] || infra "$H18_KEY is already there"
    h18_mark planip:key-probe:ran
    # (a) No key file: 3 starts (StartLimitBurst= of the unit is 15).
    ksince=$(date +%s)
    ka=$OUT/planip-nokey-attempts.txt
    : > "$ka"
    h18_t0=$(date +%s)
    lim=no
    nf=0
    for i in 1 2 3; do
        h18_plan_start "nokey-$i"
        printf 'attempt=%s result=%s exec-main-status=%s timeout=%s cred-file=%s\n' \
            "$i" "$r" "$es" "$h18_to" "$h18_seen" >> "$ka"
        [ "$r" != start-limit-hit ] || lim=yes
        [ "$r" = success ] || nf=$((nf + 1))
        [ "$h18_to" = no ] || h18_mark planip:nokey:timeout
        if [ "$i" = 1 ]; then
            h18_mark "planip:nokey:result=$r"
            h18_mark "planip:nokey:exec-main-status=$es"
            c=$(systemctl show -p ConditionResult --value "$PLAN_UNIT" 2>/dev/null || true)
            case $c in '' | *[!a-z]*) c=unknown ;; esac
            h18_mark "planip:nokey:condition=$c"
            es1=$es
        fi
    done
    h18_mark "planip:nokey:failed=$nf"
    # systemd 255 keeps the earlier failure in Result= when the start limit
    # is reached and logs this line instead (d67, 2026-11-25).
    journalctl -u pezated-plan.service --since "@$h18_t0" --no-pager -o cat 2> /dev/null |
        grep -q 'Start request repeated too quickly' && lim=yes
    h18_mark "planip:nokey:start-limit-hit:$lim"
    kj=$OUT/planip-nokey-journal.txt
    journalctl --sync > /dev/null 2>&1 || true
    journalctl -u "$PLAN_UNIT" --since "@$ksince" --no-pager -o cat > "$kj" 2>&1 || true
    grep -qi 'credential' "$kj" && h18_mark planip:nokey:journal-has:credential
    grep -qi 'failed to set up credentials' "$kj" && h18_mark planip:nokey:journal-has:failed-to-set-up-credentials
    grep -qE 'status=243([^0-9]|$)' "$kj" && h18_mark planip:nokey:journal-has:status-243
    grep -qi 'no such file' "$kj" && h18_mark planip:nokey:journal-has:no-such-file
    grep -qF "$H18_KEY" "$kj" && h18_mark planip:nokey:journal-has:key-path
    h18_mark "planip:nokey:credential-error:$(h18_cred_error "$es1" "$kj")"

    # (b) A synthetic key.
    if [ ! -d "$H18_KEY_DIR" ]; then
        h18_mark planip:key-probe:no-aid-dir
        systemctl reset-failed "$PLAN_UNIT" > /dev/null 2>&1 || true
        return 0
    fi
    if [ "$lim" = yes ]; then
        systemctl reset-failed "$PLAN_UNIT" > /dev/null 2>&1 || true
        h18_mark planip:withkey:reset-failed:yes
    else
        h18_mark planip:withkey:reset-failed:no
    fi
    ksec=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
    [ "${#ksec}" = 64 ] || infra "cannot make the synthetic key"
    h18_key_made=yes
    (umask 0077; printf '%s' "$ksec" > "$H18_KEY") || infra "cannot write $H18_KEY"
    chown root:root "$H18_KEY"
    chmod 0600 "$H18_KEY"
    # The journal of (a) ends at least a second before this one starts.
    sleep 1
    wsince=$(date +%s)
    h18_plan_start withkey
    h18_mark "planip:withkey:result=$r"
    h18_mark "planip:withkey:exec-main-status=$es"
    h18_mark "planip:withkey:cred-file:$h18_seen"
    [ "$h18_to" = no ] || h18_mark planip:withkey:timeout
    journalctl --sync > /dev/null 2>&1 || true
    wj=$H17_DIR/h18-withkey-journal.txt
    journalctl -u "$PLAN_UNIT" --since "@$wsince" --no-pager -o cat > "$wj" 2>&1 || true
    h18_mark "planip:withkey:credential-error:$(h18_cred_error "$es" "$wj")"
    # (c) The key in systemctl show or in any field of the journal.
    systemctl show "$PLAN_UNIT" > "$H17_DIR/h18-show-all.txt" 2>&1 || true
    if grep -qF "$ksec" "$H17_DIR/h18-show-all.txt"; then
        h18_mark planip:withkey:secret-in-show:yes
    else
        h18_mark planip:withkey:secret-in-show:no
    fi
    journalctl --since "@$ksince" --no-pager -o json > "$H17_DIR/h18-journal-all.json" 2>&1 || true
    if grep -qF "$ksec" "$wj" || grep -qF "$ksec" "$H17_DIR/h18-journal-all.json"; then
        h18_mark planip:withkey:secret-in-journal:yes
    else
        h18_mark planip:withkey:secret-in-journal:no
    fi
    grep -vF "$ksec" "$wj" > "$OUT/planip-withkey-journal.txt" || true
    grep -vF "$ksec" "$H17_DIR/h18-show-all.txt" > "$OUT/planip-withkey-show.txt" || true
    rm -f "$H18_KEY" "$wj" "$H17_DIR/h18-show-all.txt" "$H17_DIR/h18-journal-all.json"
    h18_key_made=
    [ -e "$H18_KEY" ] || h18_mark planip:withkey:key-removed
    systemctl reset-failed "$PLAN_UNIT" > /dev/null 2>&1 || true
    h18_started=
}

# h18_value <show file> <property>: one property's value.
h18_value() { sed -n "s/^$2=//p" "$1" | head -n 1; }

# h18_list <words>: sorted, joined with "+", ":" as "_"; "none" if empty.
h18_list() {
    # shellcheck disable=SC2086
    v=$(printf '%s\n' $1 | sed '/^$/d' | LC_ALL=C sort -u | tr ':' '_' | paste -sd+ -)
    printf '%s' "${v:-none}"
}

phase_plan_ip_probe() {
    observe phase after_planip state checked
    command -v systemd-run > /dev/null 2>&1 || blocked "no systemd-run"
    command -v ip > /dev/null 2>&1 || blocked "no ip command"
    [ ! -e "$H17_DIR" ] || infra "a previous h17 or h18 run left files behind"
    [ ! -e "/run/systemd/system/$H18_UNIT" ] || infra "a previous h18 run left its unit behind"
    systemctl cat "$PLAN_UNIT" > /dev/null 2>&1 || failed "$PLAN_UNIT is not installed"
    trap h18_cleanup EXIT
    install -d -m 0755 "$H17_DIR"

    # 1. The unit as shipped in the .deb, as installed, and as systemd
    # reads it.
    du=$H17_DIR/plan-unit-deb.service
    : > "$du"
    for d in "$BASE"/dist/*.deb; do
        [ -f "$d" ] || continue
        dpkg-deb --fsys-tarfile "$d" 2>/dev/null |
            tar -xOf - "./usr/lib/systemd/system/$PLAN_UNIT" > "$du" 2>/dev/null || true
        [ ! -s "$du" ] || break
    done
    if [ -s "$du" ]; then h18_mark planip:deb-unit:found; else
        h18_mark planip:deb-unit:none
        blocked "no $PLAN_UNIT in the .deb in dist/"
    fi
    cp "$du" "$OUT/planip-deb-unit.service"
    if cmp -s "$du" "/usr/lib/systemd/system/$PLAN_UNIT"; then
        h18_mark planip:installed-same-as-deb:yes
    else
        h18_mark planip:installed-same-as-deb:no
    fi
    so=$OUT/planip-show.txt
    systemctl show -p IPAddressDeny -p IPAddressAllow -p RestrictAddressFamilies \
        -p DropInPaths -p ActiveState -p LoadState -p FragmentPath -p UnitFileState \
        "$PLAN_UNIT" > "$so" 2>&1 || infra "systemctl show $PLAN_UNIT failed"
    for kv in active-state:ActiveState load-state:LoadState unit-file-state:UnitFileState; do
        v=$(h18_value "$so" "${kv#*:}")
        case $v in '' | *[!a-z-]*) v=unknown ;; esac
        h18_mark "planip:${kv%%:*}=$v"
    done
    v=$(h18_value "$so" FragmentPath)
    case $v in '' | *[!A-Za-z0-9/._@-]*) v=unknown ;; esac
    h18_mark "planip:fragment=$v"
    v=$(h18_value "$so" RestrictAddressFamilies)
    case $v in *[!A-Z0-9_\ ~]*) v=unknown ;; esac
    h18_mark "planip:families=$(h18_list "$v")"

    # The drop-ins systemd reads for it (a generic service.d one, if the
    # image has any, too), and whether any of them sets IP lines.
    dp=$(h18_value "$so" DropInPaths)
    case $dp in *[!A-Za-z0-9/._@\ -]*) infra "unexpected characters in DropInPaths" ;; esac
    h18_mark "planip:dropins=$(h18_list "$dp")"
    own=
    ipl=none
    for f in $dp; do
        case $f in */"$PLAN_UNIT".d/*) own="$own $f" ;; esac
        if [ -f "$f" ]; then
            cp "$f" "$OUT/planip-dropin-$(basename "$f").txt" 2>/dev/null || true
            ! grep -qE '^[[:space:]]*IPAddress(Allow|Deny)=' "$f" || ipl=present
        fi
    done
    h18_mark "planip:dropins-own=$(h18_list "$own")"
    h18_mark "planip:dropin-ip-lines:$ipl"

    # Compare show with the shipped lines.
    cat > "$H17_DIR/planip.py" <<'PY'
import ipaddress, sys
# systemd.resource-control(5): the symbolic names of IPAddressAllow= and
# IPAddressDeny=.
NAMES = {
    "any": ["0.0.0.0/0", "::/0"],
    "localhost": ["127.0.0.0/8", "::1/128"],
    "link-local": ["169.254.0.0/16", "fe80::/64"],
    "multicast": ["224.0.0.0/4", "ff00::/8"],
}
bad = []
def nets(words):
    out = set()
    for w in words:
        for x in NAMES.get(w, [w]):
            try:
                out.add(ipaddress.ip_network(x, strict=False))
            except ValueError:
                bad.append(w)
    return out
def key(n):
    return (n.version, int(n.network_address), n.prefixlen)
def safe(n):
    return str(n).replace(":", "_")
def joined(s):
    return "+".join(safe(n) for n in sorted(s, key=key)) or "none"
def inside(n, s):
    return any(n.version == m.version and n.subnet_of(m) for m in s)
deb = {"IPAddressDeny": set(), "IPAddressAllow": set()}
with open(sys.argv[1]) as f:
    for line in f:
        k, sep, v = line.strip().partition("=")
        if sep and k in deb:
            # An empty assignment resets the list.
            deb[k] = nets(v.split()) if v.strip() else set()
show = {}
with open(sys.argv[2]) as f:
    for line in f:
        k, sep, v = line.rstrip("\n").partition("=")
        if sep and k in deb:
            show[k] = nets(v.split())
for k, tag in (("IPAddressDeny", "deny"), ("IPAddressAllow", "allow")):
    d, s = deb[k], show.get(k, set())
    print("planip:deb-%s=%s" % (tag, joined(d)))
    print("planip:show-%s=%s" % (tag, joined(s)))
    for n in sorted(s, key=key):
        print("planip:%s-has:%s" % (tag, safe(n)))
        if not inside(n, d):
            print("planip:%s-extra:%s" % (tag, safe(n)))
    for n in sorted(d, key=key):
        if inside(n, s):
            print("planip:%s-covers:%s" % (tag, safe(n)))
            if n not in s:
                print("planip:%s-reduced:%s" % (tag, safe(n)))
        else:
            print("planip:%s-missing:%s" % (tag, safe(n)))
    if d == s:
        m = "exact"
    elif all(inside(n, s) for n in d) and all(inside(n, d) for n in s):
        m = "covered"
    else:
        m = "differs"
    print("planip:%s-matches-deb:%s" % (tag, m))
resolver = {ipaddress.ip_network("127.0.0.53/32")}
print("planip:allow-is-resolver-only:%s" % ("yes" if show.get("IPAddressAllow") == resolver else "no"))
print("planip:show-parse:%s" % ("bad" if bad else "ok"))
PY
    python3 -I "$H17_DIR/planip.py" "$du" "$so" > "$OUT/planip-compare.txt" 2>&1 ||
        infra "planip.py failed"
    while read -r m; do
        case $m in
            planip:*) case $m in *[!A-Za-z0-9:._/+=_-]*) infra "unexpected marker from planip.py" ;; esac
                h18_mark "$m" ;;
            *) infra "unexpected output from planip.py" ;;
        esac
    done < "$OUT/planip-compare.txt"

    # 2. Real connections.
    h17_net_up h18_mark planip planip "$H18_LL"
    # Unlike h17, every IPv6 address but the link-local one must listen:
    # the case is about refusing them.
    for a in ::1 $H17_V6_LINK; do
        grep -qxF "$a" "$al" || infra "the probe listener cannot listen on $a"
    done
    deny=$(h18_value "$so" IPAddressDeny)
    allow=$(h18_value "$so" IPAddressAllow)
    case "$deny$allow" in *[!0-9a-f.:/\ ]*) infra "unexpected characters in the show values" ;; esac
    h18_run control
    for a in $(cat "$al"); do
        grep -qF "\"planip:control:$(h17_safe "$a"):ok\"" "$OUT/observed.json" ||
            infra "the control client could not reach $a"
    done
    if [ -n "$deny" ]; then
        h18_run "" -p "IPAddressDeny=$deny" -p "IPAddressAllow=$allow"
        v=$(sed -n "s/^h17ip: $(h17_safe "$H18_LL%h17") \(ok\|refused\) .*$/\1/p" \
            "$OUT/planip-conn-show.txt" 2>/dev/null | head -n 1)
        [ -z "$v" ] || h18_mark "planip:linklocal-outside-64:$v"
    else
        h18_mark planip:show-deny-empty
    fi
    # The shipped lines as written, in a unit file (systemd-run refuses
    # the symbolic names; a unit file takes them, h17).
    # Only the copied network lines are checked for odd characters; the
    # lines written here have [Unit] brackets and paths of our own.
    grep -E '^(IPAddress(Allow|Deny)|RestrictAddressFamilies)=' "$du" > "$H17_DIR/h18-netlines" || true
    grep -q '[^A-Za-z0-9=:./_ -]' "$H17_DIR/h18-netlines" &&
        infra "unexpected characters in the planner unit's network lines"
    {
        printf '[Unit]\nDescription=pezate scenario h18 probe\n[Service]\nType=oneshot\n'
        printf 'StandardOutput=truncate:%s/h18-unitcopy.out\nTimeoutStartSec=90\n' "$H17_DIR"
        printf 'ExecStart=/usr/bin/python3 -I %s/connect.py %s %s\n' "$H17_DIR" "$H17_PORT" "$al"
        cat "$H17_DIR/h18-netlines"
    } > "/run/systemd/system/$H18_UNIT"
    cp "/run/systemd/system/$H18_UNIT" "$OUT/planip-unitcopy.service"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl show -p IPAddressDeny -p IPAddressAllow "$H18_UNIT" > "$OUT/planip-unitcopy-show.txt" 2>&1 || true
    if [ "$(h18_value "$OUT/planip-unitcopy-show.txt" IPAddressDeny)" = "$deny" ] &&
        [ "$(h18_value "$OUT/planip-unitcopy-show.txt" IPAddressAllow)" = "$allow" ]; then
        h18_mark planip:unitcopy-show-same:yes
    else
        h18_mark planip:unitcopy-show-same:no
    fi
    systemctl start "$H18_UNIT" > "$OUT/planip-start-unitcopy.txt" 2>&1 || true
    cp "$H17_DIR/h18-unitcopy.out" "$OUT/planip-conn-unitcopy.txt" 2>/dev/null || true
    h18_record unitcopy "$OUT/planip-conn-unitcopy.txt"

    # 3. The planner unit is left as it was.
    systemctl show -p ActiveState -p DropInPaths "$PLAN_UNIT" > "$OUT/planip-show-after.txt" 2>&1 || true

    # 4. The API key credential.
    if [ -e "$H18_KEY_DIR" ]; then
        v=$(stat -c '%a:%U:%G' "$H18_KEY_DIR" 2>/dev/null || true)
        case $v in '' | *[!A-Za-z0-9:_-]*) v=unknown ;; esac
    else
        v=absent
    fi
    h18_mark "planip:aid-mode=$v"
    sc=$OUT/planip-show-cred.txt
    systemctl show -p LoadCredential -p Type "$PLAN_UNIT" > "$sc" 2>&1 || true
    v=$(h18_value "$sc" Type)
    case $v in '' | *[!a-z-]*) v=unknown ;; esac
    h18_mark "planip:plan-type=$v"
    lc=$(h18_value "$sc" LoadCredential)
    systemctl cat "$PLAN_UNIT" 2>/dev/null | grep -E '^[[:space:]]*LoadCredential=' > "$OUT/planip-loadcred-lines.txt" || true
    if [ -s "$OUT/planip-loadcred-lines.txt" ]; then lf=yes; else lf=no; fi
    h18_mark "planip:loadcred-in-unit:$lf"
    v=$(printf '%s' "$lc" | tr ' ' '+' | tr -c 'A-Za-z0-9:/._+-' '_')
    h18_mark "planip:loadcred=${v:-none}"
    if [ -z "$lc" ] && [ "$lf" = no ]; then
        h18_mark planip:key-probe:skipped
    else
        if printf '%s\n' "$lc" | cat - "$OUT/planip-loadcred-lines.txt" | grep -qF "$H18_KEY"; then
            h18_mark planip:loadcred-path:ai-d
        else
            h18_mark planip:loadcred-path:other
        fi
        h18_key_probe
    fi
    h18_cleanup
    trap - EXIT
    h17_lpid=
    ip link show h17 > /dev/null 2>&1 || h18_mark planip:dummy-removed
    if [ -n "$(ip -6 -o addr show 2>/dev/null | grep -E 'fd00::10/|2001:db8::1/|fd00:ec2::254/')" ]; then
        h18_mark planip:v6-addr-left
    fi
    h18_mark planip:done
}

# next-while-held (keep cases): start round 2 on the same machine while
# the round-1 plan still holds the host (needs_attention), without the
# resume that phase again makes. NEXT_FIX=downgrade-target first puts
# the target back to the version prepare recorded as "from" with dpkg -i
# of the synthetic .deb prepare built (TEST_REPO=synthetic-unit-broken),
# as a person repairing the host by hand would, and restarts
# TARGET_UNIT, so the next plan has the same update to make. Then
# pezate resume is tried once: the host holds, so it must be refused.
# Markers in before_round_2: next-fix:<value>,
# held-resume:ok | held-resume:refused:<code>, held-resume:exit=<n>.
# The next plan, approve and run use the plan id pp-20261122-0002.
phase_next_while_held() {
    [ "$ROUND" = 1 ] || infra "next-while-held runs once"
    pkg=$(conf TARGET_PACKAGE)
    case $(conf_opt NEXT_FIX) in
        '') ;;
        downgrade-target)
            deb=$BASE/synth/${pkg}_$(cat "$OUT/from")_all.deb
            [ -f "$deb" ] || infra "no .deb for the version before the update: $deb"
            dpkg -i "$deb" > "$OUT/next-fix.txt" 2>&1 || infra "cannot put $pkg back by hand"
            [ "$(installed_version "$pkg")" = "$(cat "$OUT/from")" ] ||
                infra "$pkg is not back at the version before the update"
            unit=$(conf_opt TARGET_UNIT)
            if [ -n "$unit" ]; then
                systemctl restart "$unit" || infra "cannot restart $unit after the fix by hand"
            fi
            observe phase before_round_2 path-present "next-fix:downgrade-target" ;;
        *) infra "unknown NEXT_FIX: $(conf_opt NEXT_FIX)" ;;
    esac
    keep_resume_try before_round_2 held-resume
    record_phase before_round_2 "$(plan_state)"
    rm -f -- "${OUT:?}/submit-refused" "${OUT:?}/approve-refused"
    printf '2\n' > "$OUT/round"
}

# keep_resume_try <phase> <prefix>: pezate resume once; markers
# <prefix>:ok or <prefix>:refused:<code> (from "executor refused:
# <code>"), and <prefix>:exit=<n>. The output goes to <prefix>.txt.
keep_resume_try() {
    rc=0
    pezate resume > "$OUT/$2.txt" 2>&1 || rc=$?
    observe phase "$1" path-present "$2:exit=$rc"
    if [ "$rc" -eq 0 ]; then
        observe phase "$1" path-present "$2:ok"
    else
        code=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/$2.txt" | head -n 1)
        observe phase "$1" path-present "$2:refused:${code:-none}"
    fi
}

# keep_facts <file>: what a keep must not change, one fact a line: the
# installed packages and versions, the default subvolume, the snapper
# snapshot numbers, whether TARGET_UNIT is active, and how many
# rollback_result and rolling_back events the executor's audit log
# holds.
keep_facts() {
    {
        echo "== packages"
        dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' 2>/dev/null | sort
        echo "== default"
        if b=$(btrfs_bin); then
            "$b" subvolume get-default / 2>&1 || true
        fi
        echo "== snapper"
        snap_numbers || echo "snapper list failed"
        echo "== unit"
        unit=$(conf_opt TARGET_UNIT)
        if [ -n "$unit" ]; then
            systemctl is-active "$unit" 2>&1 || true
        fi
        echo "== rollback events"
        if [ -f /var/log/pezate-exec/audit.jsonl ]; then
            python3 -I -c '
import json, sys
n = 0
for line in open(sys.argv[1]):
    if line.strip():
        j = json.loads(line)
        d = j.get("data") or {}
        if j.get("event") == "rollback_result" or (
                j.get("event") == "state_changed" and d.get("to") == "rolling_back"):
            n += 1
print(n)' /var/log/pezate-exec/audit.jsonl
        fi
    } > "$1"
}

# keep_section <file> <name>: the lines of one section of keep_facts.
keep_section() {
    awk -v s="== $2" '/^== / {on = ($0 == s); next} on' "$1"
}

# keep_run <phase> <prefix> <plan_id> <key> <reason>: pezate keep on a
# pseudo-terminal, answering y, as approve is run. The screen goes to
# <prefix>.txt (carriage returns removed; as written in <prefix>.raw).
# Markers:
#   <prefix>:exit=<n>
#   <prefix>:refused:<code>          from "executor refused: <code>"
#   <prefix>:usage-reason            "keep --reason is fixed_by_hand or
#                                    accepted_as_is" (refused before
#                                    anything is sent)
#   <prefix>:kept                    the line after an accepted keep
#   <prefix>:second-needed           "Signed (1 of 2)."
#   <prefix>-screen:lead             the KEEP AS IS lead
#   <prefix>-screen:no-restore-point-lead   the NO ROLLBACK line
#   <prefix>-screen:title            == Keep as it is (pezate keep) ==
#   <prefix>-screen:procedure=match | other   "Procedure <plan_id> for host"
#   <prefix>-screen:state=<state>    "Current state: <state>"
#   <prefix>-screen:stopped-for=<code>   "Stopped for: <code>"
#   <prefix>-screen:your-reason=<code>   "Your reason: <code>"
#   <prefix>-screen:sign-before      "Sign before: " is there
#   <prefix>-screen:plan-hash        "plan_hash " is there
keep_run() {
    rc=0
    sign_tty y pezate keep "$3" --key "$4" --reason "$5" \
        > "$OUT/$2.raw" 2>&1 || rc=$?
    f=$OUT/$2.txt
    tr -d '\r' < "$OUT/$2.raw" > "$f"
    observe phase "$1" path-present "$2:exit=$rc"
    code=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$f" | head -n 1)
    [ -z "$code" ] || observe phase "$1" path-present "$2:refused:$code"
    code=$(sed -n 's/^pezate: refusing to continue: \([a-z0-9_]*\)$/\1/p' "$f" | head -n 1)
    [ -z "$code" ] || observe phase "$1" path-present "$2:cli-refused:$code"
    ! grep -qF 'keep --reason is fixed_by_hand or accepted_as_is' "$f" ||
        observe phase "$1" path-present "$2:usage-reason"
    ! grep -qE '(^|\] )Kept as it is\. The procedure is done, kept by a person; nothing on the host was changed\.$' "$f" ||
        observe phase "$1" path-present "$2:kept"
    ! grep -qF 'Signed (1 of 2).' "$f" || observe phase "$1" path-present "$2:second-needed"
    ! grep -qF 'KEEP AS IS. pezate will not roll this procedure back and changes nothing on the host.' "$f" ||
        observe phase "$1" path-present "$2-screen:lead"
    ! grep -qF 'NO ROLLBACK. This procedure ran without a restore point' "$f" ||
        observe phase "$1" path-present "$2-screen:no-restore-point-lead"
    ! grep -qxF '== Keep as it is (pezate keep) ==' "$f" ||
        observe phase "$1" path-present "$2-screen:title"
    p=$(sed -n 's/^Procedure \([A-Za-z0-9._-]*\) for host .*/\1/p' "$f" | head -n 1)
    if [ -n "$p" ]; then
        if [ "$p" = "$3" ]; then w=match; else w=other; fi
        observe phase "$1" path-present "$2-screen:procedure=$w"
    fi
    for k in "Current state:state" "Stopped for:stopped-for" "Your reason:your-reason"; do
        label=${k%:*}
        v=$(sed -n "s/^$label: \([a-z0-9_]*\)\$/\1/p" "$f" | head -n 1)
        [ -z "$v" ] || observe phase "$1" path-present "$2-screen:${k##*:}=$v"
    done
    ! grep -q '^Sign before: ' "$f" || observe phase "$1" path-present "$2-screen:sign-before"
    ! grep -q '^plan_hash ' "$f" || observe phase "$1" path-present "$2-screen:plan-hash"
}

# keep [KEEP_ROUND, KEEP_REASON, KEEP_OTHER_KEY, KEEP_PROBES,
# KEEP_HELD_WAIT]: pezate keep for the plan of round KEEP_ROUND (default
# 1; pp-20261122-000<n>) with the reason KEEP_REASON (default
# fixed_by_hand), signed with the scenario key as approve is. Records
# after_keep, with the kept plan's state and reason (record_phase run
# for that plan id). In order:
# 1. When the current round is a later one (next-while-held), wait
#    KEEP_HELD_WAIT seconds (default 60) and record the current round's
#    plan state as next-plan-before-keep:state=<state> (approved while
#    the host holds: it must not start).
# 2. pezate resume once (keep_resume_try, prefix keep-before-resume).
# 3. The facts a keep must not change (keep_facts) to keep-facts-before.txt.
# 4. KEEP_OTHER_KEY=yes: keep first with a key made here and never put
#    in signers.d (keep_run, prefix keep-other-key); it must be refused
#    and change nothing. The command refuses such a --key itself, before
#    it asks the executor for the screen (keep-other-key:cli-refused:
#    unknown_signer, no screen); keep-other-key:audit=unchanged |
#    keep-other-key:audit=grew says whether the executor's audit log
#    got a line during the try.
# 5. The keep (keep_run, prefix keep).
# 6. KEEP_PROBES=yes: keep with --reason it-is-fine (prefix
#    keep-bad-reason: refused by the command with exit status 2, nothing
#    sent) and for the plan id pp-20261122-0009, which the executor does
#    not know (prefix keep-unknown-plan).
# 7. The facts again (keep-facts-after.txt); markers
#    keep-facts:<section>:unchanged | keep-facts:<section>:changed for
#    packages, default, snapper, unit, rollback-events.
# 8. The kept plan in pezate status <plan_id> --json: kept-json:null or
#    kept-json:person-reason=<v>, kept-json:stopped-for=<v>,
#    kept-json:signer=sha256 | kept-json:signer=other,
#    kept-json:second-signer=null | kept-json:second-signer=set,
#    kept-json:approval-id=hex32 | kept-json:approval-id=other; and its
#    text: kept-text:line (pezate status <plan_id> holds "Kept as is by
#    a person: <time> (<person_reason>), stopped for <reason>, signed by
#    SHA256:"), kept-text:last (pezate status holds "Last kept as is:
#    <time> (<plan_id>)"); pezate show <plan_id> as text:
#    show-after-keep:exit=<n>, show-after-keep:refused:<code>,
#    show-after-keep:kept-line.
# 9. record_phase after_keep for the kept plan, then pezate resume once
#    more (prefix keep-after-resume): accepted after a keep (a pause
#    stays until resume, see pezate(1) keep), refused host_blocked while
#    the plan still holds.
phase_keep() {
    kr=$(conf_opt KEEP_ROUND)
    kr=${kr:-1}
    case $kr in [1-9]) ;; *) infra "bad KEEP_ROUND: $kr" ;; esac
    kid=pp-20261122-000$kr
    reason=$(conf_opt KEEP_REASON)
    reason=${reason:-fixed_by_hand}
    case $reason in *[!a-z_]*) infra "bad KEEP_REASON: $reason" ;; esac
    if [ "$ROUND" != "$kr" ]; then
        wt=$(conf_opt KEEP_HELD_WAIT)
        wt=${wt:-60}
        case $wt in *[!0-9]*) infra "bad KEEP_HELD_WAIT: $wt" ;; esac
        sleep "$wt"
        observe phase after_keep path-present "next-plan-before-keep:state=$(plan_state)"
    fi
    keep_resume_try after_keep keep-before-resume
    keep_facts "$OUT/keep-facts-before.txt"
    if [ "$(conf_opt KEEP_OTHER_KEY)" = yes ]; then
        ok=$BASE/keep-other-key
        [ -f "$ok" ] || ssh-keygen -q -t ed25519 -N "$KEY_PASSPHRASE" -C keep-other -f "$ok" ||
            infra "cannot make the other key"
        a0=$(wc -l < /var/log/pezate-exec/audit.jsonl 2>/dev/null) || a0=none
        keep_run after_keep keep-other-key "$kid" "$ok" "$reason"
        a1=$(wc -l < /var/log/pezate-exec/audit.jsonl 2>/dev/null) || a1=none
        if [ "$a0" != none ] && [ "$a0" = "$a1" ]; then
            observe phase after_keep path-present keep-other-key:audit=unchanged
        else
            observe phase after_keep path-present keep-other-key:audit=grew
        fi
    fi
    keep_run after_keep keep "$kid" "$KEY" "$reason"
    if [ "$(conf_opt KEEP_PROBES)" = yes ]; then
        keep_run after_keep keep-bad-reason "$kid" "$KEY" it-is-fine
        keep_run after_keep keep-unknown-plan pp-20261122-0009 "$KEY" "$reason"
    fi
    keep_facts "$OUT/keep-facts-after.txt"
    for s in packages default snapper unit "rollback events"; do
        m=$(printf '%s' "$s" | tr ' ' '-')
        if [ "$(keep_section "$OUT/keep-facts-before.txt" "$s")" = "$(keep_section "$OUT/keep-facts-after.txt" "$s")" ]; then
            observe phase after_keep path-present "keep-facts:$m:unchanged"
        else
            observe phase after_keep path-present "keep-facts:$m:changed"
        fi
    done
    pezate status "$kid" --json > "$OUT/keep-status.json" 2>&1 || true
    python3 -I -c '
import json, re, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    d = {}
k = d.get("kept_as_is") if isinstance(d, dict) else None
if not isinstance(k, dict):
    print("kept-json:null")
    sys.exit(0)
def code(v):
    return v if isinstance(v, str) and re.fullmatch(r"[a-z0-9_]{1,64}", v) else "bad"
print("kept-json:person-reason=" + code(k.get("person_reason")))
print("kept-json:stopped-for=" + code(k.get("reason")))
f = k.get("signer_fingerprint")
print("kept-json:signer=" + ("sha256" if isinstance(f, str) and f.startswith("SHA256:") else "other"))
print("kept-json:second-signer=" + ("null" if k.get("second_signer_fingerprint") is None else "set"))
a = k.get("approval_id")
print("kept-json:approval-id=" + ("hex32" if isinstance(a, str) and re.fullmatch(r"[0-9a-f]{32}", a) else "other"))
' "$OUT/keep-status.json" | while read -r m; do
        observe phase after_keep path-present "$m"
    done
    pezate status "$kid" > "$OUT/keep-status.txt" 2>&1 || true
    ! grep -qE "^ *Kept as is by a person: [0-9TZ:-]+ \\($reason\\), stopped for [a-z0-9_]+, signed by SHA256:" "$OUT/keep-status.txt" ||
        observe phase after_keep path-present "kept-text:line"
    pezate status > "$OUT/keep-status-all.txt" 2>&1 || true
    ! grep -qE "^Last kept as is: [0-9TZ:-]+ \\($kid\\)\$" "$OUT/keep-status-all.txt" ||
        observe phase after_keep path-present "kept-text:last"
    rc=0
    pezate show "$kid" > "$OUT/keep-show.txt" 2>&1 || rc=$?
    observe phase after_keep path-present "show-after-keep:exit=$rc"
    code=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/keep-show.txt" | head -n 1)
    [ -z "$code" ] || observe phase after_keep path-present "show-after-keep:refused:$code"
    ! grep -q '^Kept as is by a person: ' "$OUT/keep-show.txt" ||
        observe phase after_keep path-present "show-after-keep:kept-line"
    # resume before record_phase: record_phase copies the audit log, so a
    # refusal written after it would be missing from the copy.
    keep_resume_try after_keep keep-after-resume
    saved=$PLAN_ID
    PLAN_ID=$kid
    record_phase after_keep "$(plan_state)"
    PLAN_ID=$saved
}

# HAND_OFF_FILE (f30): hand-off file steps run as a person would.
. "$LIB/hand_off_file.sh"
# install_pezate.sh end to end (k25).
. "$LIB/install_pezate_guest.sh"
# The package's life after an install: remove, reinstall, purge, and
# accounts made before pezate (k56).
. "$LIB/install_pezate_lifecycle_guest.sh"
# One collector run at a time (k26).
. "$LIB/collect_lock_guest.sh"
# The crates.io OSV source and the scanner's index (f82, r02).
. "$LIB/crates_osv_guest.sh"
# pezate integrity with crates listed as malicious (f82 integrity).
. "$LIB/integrity_osv_guest.sh"
# Approval always needs a person (k16, d69).
. "$LIB/approval_gate_guest.sh"
# The restore method and the CVE count in status and list (k69 to k71).
. "$LIB/restore_status_guest.sh"
# The approval key must have a passphrase (k59).
. "$LIB/key_passphrase_guest.sh"
# A planner run that reaches its memory limit (k27).
. "$LIB/plan_oom_guest.sh"
# The planner with a feed close to its size limit (k28).
. "$LIB/plan_big_feed_guest.sh"
# A newer procedure for the same package: the waiting one superseded,
# an approved one kept (k62, k63).
. "$LIB/plan_superseded_guest.sh"
# The hold helper's unit, its sandbox and apt-mark (h20).
. "$LIB/hold_probe_guest.sh"
# The setup launcher's own checks (k29).
. "$LIB/setup_root_guest.sh"
# The setup user in /etc/cron.deny (k30).
. "$LIB/cron_deny_guest.sh"
# pezate-config-apply --from-setup on its own, and an AI endpoint with a
# query or a fragment (k34, k35).
. "$LIB/from_setup_guest.sh"
# The setup's own proposal of the diff backup on an ext4 / (k42).
. "$LIB/setup_offer_guest.sh"
# The setup inspector against the real host (k44).
. "$LIB/setup_inspect_guest.sh"
# The entry of the first-time setup: pezate and pezate setup (k45).
. "$LIB/setup_entry_guest.sh"
# The setup through the AI step with a test-only stand-in (k46).
. "$LIB/setup_through_guest.sh"
# The display language kept after the setup (k72).
. "$LIB/setup_lang_guest.sh"
# The setup in a locale that is not UTF-8 (k74).
. "$LIB/setup_notutf8_guest.sh"
# The approval key step of the setup with key places it must not use (k47).
. "$LIB/setup_key_guest.sh"
# The approval key's passphrase in the setup (k60, k61).
. "$LIB/setup_pass_guest.sh"
# The rollback result directory removed before a rollback (s91).
. "$LIB/result_dir_guest.sh"
# The rollback tombstone directory removed before a rollback (s91).
. "$LIB/tombstone_dir_guest.sh"
# The unit_inactive check on real units (u01 to u07).
. "$LIB/unit_marks_guest.sh"
# pezate check and the first procedure of a new user (q01, q02).
. "$LIB/check_now_guest.sh"
# Facts for a package-level restore by reinstalling the previous .deb (u09).
. "$LIB/diffbackup_probe_guest.sh"
# The executor's connection slots filled by slow clients (q03).
. "$LIB/slots_filled_guest.sh"
# The preparation step builds a large audit log (s95).
. "$LIB/large_log_guest.sh"
# What gpgv prints on stdout and stderr for an InRelease file (u10).
. "$LIB/gpgv_probe_guest.sh"
# Whether btrfs set-default works in a systemd sandbox (u11).
. "$LIB/rollback_sandbox_probe_guest.sh"
# What snapper rollback makes and needs in a systemd sandbox (u12).
. "$LIB/snapper_rollback_sandbox_probe_guest.sh"
# The rollback helper's ProtectSystem=strict sandbox, a record
# (STRICT_FACTS=yes: u12, s95, s91).
. "$LIB/strict_facts_guest.sh"
# The rollback unit's sandbox as a process sees it, what polkit lets
# pezate-exec do with systemd, and a rollback with one capability taken
# from the unit (h21 to h24).
. "$LIB/rollback_unit_checks_guest.sh"
# Whether the distribution's snapper is built with rollback (u17).
. "$LIB/snapper_support_probe_guest.sh"
# The signed automatic-approval policy and its refusals (x01, x02).
. "$LIB/auto_policy_guest.sh"
# gpgv as an unprivileged user with a home it can or cannot write (u13).
. "$LIB/gpgv_rohome_probe_guest.sh"
# What PackageKit's simulate flag asks of polkit and dpkg, as a plain user (u16).
. "$LIB/pk_simulate_probe_guest.sh"
# pezate pause, resume and reject while plans wait or verify (p20 to p23).
. "$LIB/pause_guest.sh"
# Level-B (script) steps never become a plan to approve (g20).
. "$LIB/l3_gate_guest.sh"
# The executor checks package targets against the allow list (g30).
. "$LIB/allow_gate_guest.sh"
# Gate 1 on a host with dracut, and the facts the gpgv checks rely on (k40).
. "$LIB/dracut_gpgv_guest.sh"
# An upgrade of pezate while a plan is running or rolling back (r03).
. "$LIB/upgrade_interrupt_guest.sh"
# An update that adds things it does not declare (p03).
. "$LIB/undeclared_guest.sh"
# The display class of a plan that needs attention, and the refusal
# after an interrupted dpkg (k43).
. "$LIB/attention_guest.sh"
# The diff-backup restore method, round by round (w01, w02, w03).
. "$LIB/diffbackup_guest.sh"
# The save with and without User=root, a record (u15).
. "$LIB/dfb_userroot_probe_guest.sh"
# A synthetic repository shaped like the security pocket, and its smoke
# check (k48).
. "$LIB/secrepo_guest.sh"
. "$LIB/secrepo_smoke_guest.sh"
# The policy made with sudo pezate-config-apply --auto-policy (k49).
. "$LIB/auto_policy_cli_guest.sh"
# Automatic approval through the security-update check (k50).
. "$LIB/auto_gate_guest.sh"
# Automatic approval stopped at a start and by a new planner chain (x03, x04).
. "$LIB/auto_stop_guest.sh"
# A policy issued before the newest accepted one is refused (x05).
. "$LIB/auto_order_guest.sh"
# The auditor keeps up with a burst up to the pending limit (k51).
. "$LIB/auditor_limit_guest.sh"
. "$LIB/own_fetch_guest.sh"
# Failed units compared by name as well as by count (u80, u81, u82, k80, u87).
. "$LIB/failed_names_guest.sh"
# A touched unit restarting by itself during the watch (u83 to u86).
. "$LIB/restart_watch_guest.sh"
# What the Last fetch line of pezate status says after a fetcher run
# that tried nothing (f83).
. "$LIB/fetch_nothing_due_guest.sh"
# The audit log's file system low on free space (s96).
. "$LIB/log_space_guest.sh"
# The notifier units keep running over time (n11).
. "$LIB/notify_run_guest.sh"
# The analysis part against a real AI endpoint: its connections, its
# model calls, and the marks on the screen (real-ai cases).
. "$LIB/real_ai_guest.sh"
# The executor's apt-lists signature gate on Debian 12, Debian 13 and
# Ubuntu 26.04 after install_pezate.sh (k58).
. "$LIB/apt_gate_guest.sh"
# The planner's widening of the Debian tracker's source-keyed records
# and its kernel meta package hand-off, on Debian 12 and 13 (p30).
. "$LIB/deb_widen_guest.sh"
# The collector's reading of the Debian tracker file, its counts in
# status, and its refusal of a damaged gzip file, on Debian 12 and 13 (p31).
. "$LIB/deb_tracker_guest.sh"
# One real fetch of the Debian Security Tracker by pezate's fetcher,
# measured, on Debian 12 and 13 (p50; the runner's one-host network).
. "$LIB/deb_tracker_real_guest.sh"
# The two shapes pezate-config-apply accepts for /etc/polkit-1/rules.d,
# and the forms it refuses (k58).
. "$LIB/rules_dir_guest.sh"
# Gate 1's release table seen through pezate status, with os-release
# rewritten on the Ubuntu 24.04 btrfs image (g40).
. "$LIB/boot_release_guest.sh"
# A retain_days above the rollback helper's 7 days: read as 7 with a
# warning, and a rollback past the window still refused (k64).
. "$LIB/retain_window_guest.sh"
# The PackageKit apply on a real host: an unsigned repository, unit
# links made by a postinst, an edited conffile, a held package, dpkg's
# locks held.
. "$LIB/pk_apply_guest.sh"
# What the rollback helper reports after a failed switch: the snapshots
# newer than its list before the switch (s97), none when it refuses
# before snapper (s98).
. "$LIB/left_behind_guest.sh"
# Pin: origin records for hosts served over HTTP in the VM: the
# installer's pin (a08) and hosts written with a port, a user part or
# upper case (a09).
. "$LIB/pin_hosts_guest.sh"

guard
# The round of a scenario that applies twice on one machine (phase
# again): the plan id and the names of the run's phases follow it. After
# a reboot the results are put back first, as they were before it.
[ "$phase" != after-reboot ] || restore_out
ROUND=1
if [ "$phase" != prepare ] && [ -f "$OUT/round" ]; then
    ROUND=$(tr -cd '0-9' < "$OUT/round")
fi
case $ROUND in [1-9]) ;; *) ROUND=1 ;; esac
PLAN_ID=pp-20261122-000$ROUND
SUF=""
[ "$ROUND" = 1 ] || SUF=_$ROUND
case $phase in
    prepare) phase_prepare ;;
    plan) phase_plan ;;
    approve) phase_approve ;;
    run) phase_run ;;
    after-reboot) phase_after_reboot ;;
    remove) phase_remove ;;
    remove-marker) phase_remove_marker ;;
    settle) phase_settle ;;
    perms) phase_perms ;;
    newer-state) phase_newer_state ;;
    upgrade) phase_upgrade ;;
    upgrade-interrupt) phase_upgrade_interrupt ;;
    reupgrade) phase_reupgrade ;;
    config-change) phase_config_change ;;
    exec-restart) phase_exec_restart ;;
    scan) phase_scan ;;
    status) phase_status ;;
    status-hints) phase_status_hints ;;
    tamper) phase_tamper ;;
    mountinfo) phase_mountinfo ;;
    netprobe) phase_netprobe ;;
    tlsprobe) phase_tlsprobe ;;
    loadunit) phase_loadunit ;;
    polkit-stop-probe) phase_polkit_stop_probe ;;
    unwritable) phase_unwritable ;;
    reexec) phase_reexec ;;
    pin) phase_pin ;;
    pin-rollback) phase_pin_rollback ;;
    grub-rollback) phase_grub_rollback ;;
    grub-regen) phase_grub_regen ;;
    grub-rollback-again) phase_grub_rollback_again ;;
    forma-rollback) phase_forma_rollback ;;
    forma-kernel) phase_forma_kernel ;;
    forma-rollback-again) phase_forma_rollback_again ;;
    esp-probe) phase_esp_probe ;;
    ip-probe) phase_ip_probe ;;
    plan-ip-probe) phase_plan_ip_probe ;;
    bootprobe) phase_bootprobe ;;
    initrdprobe) phase_initrdprobe ;;
    swapprobe) phase_swapprobe ;;
    again) phase_again ;;
    grub-probe) phase_grub_probe ;;
    grub-switch) phase_grub_switch ;;
    mount-break) phase_mount_break ;;
    mount-restore) phase_mount_restore ;;
    kernelfacts) phase_kernelfacts ;;
    kernel-reboot) phase_kernel_reboot ;;
    feed-too-large) phase_feed_too_large ;;
    first-fill) phase_first_fill ;;
    first-fill-plan) phase_first_fill_plan ;;
    first-fill-check) phase_first_fill_check ;;
    first-fill-complete) phase_first_fill_complete ;;
    first-fill-recheck) phase_first_fill_recheck ;;
    fetch-lock) phase_fetch_lock ;;
    fetch-nothing-due) phase_fetch_nothing_due ;;
    real-osv-fill) phase_real_osv_fill ;;
    real-osv-complete) phase_real_osv_complete ;;
    real-osv-new) phase_real_osv_new ;;
    real-osv-notice) phase_real_osv_notice ;;
    real-osv-old) phase_real_osv_old ;;
    nr-baseline) phase_nr_baseline ;;
    nr-check) phase_nr_check ;;
    conffile-canary) phase_conffile_canary ;;
    undeclared-before) phase_undeclared_before ;;
    undeclared) phase_undeclared ;;
    undeclared-after) phase_undeclared_after ;;
    ai-text-pending) phase_ai_text after_ai_text_pending ;;
    ai-text) phase_ai_text after_ai_text ;;
    pause) phase_pause ;;
    resume) phase_resume ;;
    signers) phase_signers ;;
    signers-restore) phase_signers_restore ;;
    show-text) phase_show_text ;;
    not-planned) phase_not_planned ;;
    no-ai-text) phase_no_ai_text ;;
    snap-extra) phase_snap_extra ;;
    rollback-tamper) phase_rollback_tamper ;;
    retain-window) phase_retain_window ;;
    config-tamper) phase_config_tamper ;;
    config-restart) phase_config_restart ;;
    config-edit) phase_config_edit ;;
    checkpoint) phase_checkpoint ;;
    host-id-run) phase_host_id_run ;;
    next-while-held) phase_next_while_held ;;
    keep) phase_keep ;;
    install-pezate-setup) phase_install_pezate_setup ;;
    install-pezate-install) phase_install_pezate_install ;;
    install-pezate-rerun) phase_install_pezate_rerun ;;
    install-pezate-refused) phase_install_pezate_refused ;;
    install-pezate-unpublished) phase_install_pezate_unpublished ;;
    install-pezate-os) phase_install_pezate_os ;;
    install-pezate-unsigned) phase_install_pezate_unsigned ;;
    install-pezate-remove) phase_install_pezate_remove ;;
    install-pezate-lifecycle) phase_install_pezate_lifecycle ;;
    install-pezate-accounts) phase_install_pezate_accounts ;;
    collect-lock) phase_collect_lock ;;
    crates-osv-fetch) phase_crates_osv_fetch ;;
    crates-osv-refuse) phase_crates_osv_refuse ;;
    crates-osv-real) phase_crates_osv_real ;;
    integrity-osv) phase_integrity_osv ;;
    integrity-osv-mal) phase_integrity_osv_mal ;;
    no-auto-approve) phase_no_auto_approve ;;
    key-passphrase) phase_key_passphrase ;;
    key-passphrase-done) phase_key_passphrase_done ;;
    none-approved) phase_none_approved ;;
    none-reapprove) phase_none_reapprove ;;
    restore-status) phase_restore_status ;;
    plan-oom) phase_plan_oom ;;
    plan-big-feed) phase_plan_big_feed ;;
    sup-submit) phase_sup_submit ;;
    sup-old) phase_sup_old ;;
    sup-new) phase_sup_new ;;
    sup-kept) phase_sup_kept ;;
    sup-end) phase_sup_end ;;
    hold-probe) phase_hold_probe ;;
    setup-root) phase_setup_root ;;
    cron-deny) phase_cron_deny ;;
    from-setup) phase_from_setup ;;
    ai-endpoint-query) phase_ai_endpoint_query ;;
    setup-offer) phase_setup_offer ;;
    setup-inspect) phase_setup_inspect ;;
    setup-entry) phase_setup_entry ;;
    setup-through) phase_setup_through ;;
    setup-ja) phase_setup_ja ;;
    setup-full) phase_setup_full ;;
    setup-lang) phase_setup_lang ;;
    setup-ascii-menu) phase_setup_notutf8 ;;
    setup-key) phase_setup_key ;;
    setup-key-pass) phase_setup_key_pass ;;
    setup-pass) phase_setup_pass ;;
    setup-pass-approve) phase_setup_pass_approve ;;
    rdir-remove) phase_rdir_remove ;;
    rdir-check) phase_rdir_check ;;
    rdir-recover) phase_rdir_recover ;;
    tdir-remove) phase_tdir_remove ;;
    tdir-after) phase_tdir_after ;;
    unit-mark-setup) phase_unit_mark_setup ;;
    unit-marks) phase_unit_marks ;;
    stopjob-probe) phase_stopjob_probe ;;
    diffbackup-probe) phase_diffbackup_probe ;;
    gpgv-probe) phase_gpgv_probe ;;
    rollback-sandbox-probe) phase_rollback_sandbox_probe ;;
    snapper-rollback-sandbox-probe) phase_snapper_rollback_sandbox_probe ;;
    strict-facts) phase_strict_facts ;;
    rollback-unit-facts) phase_rollback_unit_facts ;;
    rollback-polkit-probe) phase_rollback_polkit_probe ;;
    rollback-caps-check) phase_rollback_caps_check ;;
    snapper-support-probe) phase_snapper_support_probe ;;
    auto-setup) phase_auto_setup ;;
    auto-rules) phase_auto_rules ;;
    auto-sig) phase_auto_sig ;;
    auto-config) phase_auto_config ;;
    auto-level) phase_auto_level ;;
    auto-forge) phase_auto_forge ;;
    auto-forge-plan) phase_auto_forge_plan ;;
    gpgv-rohome-probe) phase_gpgv_rohome_probe ;;
    pk-simulate-probe) phase_pk_simulate_probe ;;
    chk-guards) phase_chk_guards ;;
    chk-polkit) phase_chk_polkit ;;
    chk-limit) phase_chk_limit ;;
    chk-first) phase_chk_first ;;
    slots-filled) phase_slots_filled ;;
    chk-rollback) phase_chk_rollback ;;
    pz-pause-verifying) phase_pz_pause_verifying ;;
    pz-held) phase_pz_held ;;
    pz-resume-twice) phase_pz_resume_twice ;;
    pz-pause-twice) phase_pz_pause_twice ;;
    pz-hold) phase_pz_hold ;;
    pz-reject) phase_pz_reject ;;
    script-baseline) phase_l3_baseline ;;
    script-gate) phase_l3_gate ;;
    allow-gate) phase_allow_gate ;;
    dracut-step) phase_dracut_step ;;
    gpgv-facts) phase_gpgv_facts ;;
    dpkg-break) phase_dpkg_break ;;
    dpkg-fix) phase_dpkg_fix ;;
    dfb-step) phase_dfb_step ;;
    dfb-pre) phase_dfb_pre ;;
    dfb-mid) phase_dfb_mid ;;
    dfb-arm) phase_dfb_arm ;;
    dfb-userroot) phase_dfb_userroot ;;
    secrepo-smoke) phase_secrepo_smoke ;;
    ap-cli) phase_ap_cli ;;
    ag-gate) phase_ag_gate ;;
    ag-swap) phase_ag_swap ;;
    as-unfinished) phase_as_unfinished ;;
    as-chain) phase_as_chain ;;
    auto-order) phase_auto_order ;;
    aud-limit) phase_aud_limit ;;
    aud-limit-burst) phase_aud_limit_051 ;;
    of-setup) phase_of_setup ;;
    of-verify) phase_of_verify ;;
    fn-setup) phase_fn_setup ;;
    fn-verify) phase_fn_verify ;;
    fn-marks) phase_fn_marks ;;
    rw-verify) phase_rw_verify ;;
    rw-marks) phase_rw_marks ;;
    ls-setup) phase_ls_setup ;;
    ls-low) phase_ls_low ;;
    ls-refused) phase_ls_refused ;;
    ls-free) phase_ls_free ;;
    ls-end) phase_ls_end ;;
    nr-start) phase_nr_start ;;
    nr-watch-a) phase_nr_watch_a ;;
    nr-watch-b) phase_nr_watch_b ;;
    apt-gate-keep) phase_apt_gate_keep ;;
    apt-gate) phase_apt_gate ;;
    rules-dir-pass) phase_rules_dir_pass ;;
    rules-dir-refusals) phase_rules_dir_refusals ;;
    deb-widen-facts) phase_deb_widen_facts ;;
    deb-widen-setup) phase_deb_widen_setup ;;
    deb-widen-source) phase_deb_widen_source ;;
    deb-widen-kernel) phase_deb_widen_kernel ;;
    deb-tracker-setup) phase_deb_tracker_setup ;;
    deb-tracker-open) phase_deb_tracker_open ;;
    deb-tracker-widen) phase_deb_tracker_widen ;;
    deb-tracker-corrupt) phase_deb_tracker_corrupt ;;
    trk-real-setup) phase_trk_real_setup ;;
    trk-real-spread) phase_trk_real_spread ;;
    trk-real-first) phase_trk_real_first ;;
    trk-real-keys) phase_trk_real_keys ;;
    trk-real-again) phase_trk_real_again ;;
    trk-real-off) phase_trk_real_off ;;
    trk-real-cond) phase_trk_real_cond ;;
    trk-real-end) phase_trk_real_end ;;
    boot-release) phase_boot_release ;;
    pkx-arm) phase_pkx_arm ;;
    pkx-facts) phase_pkx_facts ;;
    pkx-boot) phase_pkx_boot ;;
    pkx-mirror) phase_pkx_mirror ;;
    lbx-arm) phase_lbx_arm ;;
    lbx-after) phase_lbx_after ;;
    pin-hosts) phase_pin_hosts ;;
    *) echo "unknown phase: $phase" >&2; exit 2 ;;
esac
