# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, run_planner, json_field, plan_audit_lines, exec_audit_lines,
# ai_key_place, record_hand_off_marks, $OUT, $LIB, $PLAN_UNIT and
# $HOST_ID_FILE). Inside a disposable test VM only.
#
# p30 on Debian 12 and 13: the planner's reading of a source-keyed feed
# (the Debian tracker, pezate-feed/1 source debian-tracker), after pezate
# is installed as k25 installs it (install-pezate-setup, -install, -os).
# No collector writes that source yet, so the feed file is placed where
# the planner reads it (/var/lib/pezate-collect/feeds/debian-tracker.json,
# pezate-collect's, 0640), as the planner's own tests place theirs. The
# feed is synthetic: fictional CVE ids (CVE-2099-*), no tracker content.
# The model's answers are recorded, made in the VM from the request as
# phase plan makes them (write the request, store the answer under its
# key, run again with the same time and plan id). lib/deb_widen.py does
# the reading and writes the markers. Phases, in order:
#
# deb-widen-facts (after_deb_widen_facts), recorded only: from dpkg's
# status (dpkg-query, deb-widen-dpkg.txt) every installed linux-image-*
# and linux-signed-* package with its Source and version, whether its
# name is in pezate's DEBIAN_META_IMAGES and its Source in
# KERNEL_SOURCES (both tables copied in lib/deb_widen.py), and uname -r
# (deb-widen-kernel-facts.tsv). Markers kfacts:uname=<r>,
# kfacts:uname-shape=abi|no-abi (<upstream>-<abi>-<flavour> or not),
# kfacts:running-image=<name>|none,
# kfacts:pkg:<name>:src=<src>:ver=<v>:meta-table=<yes|no>:kernel-source=<yes|no>,
# kfacts:meta-installed=<name>, kfacts:meta-count=<n>,
# kfacts:meta-from-kernel-source=<n>, kfacts:images-abi=<n>,
# kfacts:images-no-abi=<n>, kfacts:written.
#
# deb-widen-setup (after_deb_widen_setup): stops pezate-fetch.timer (so
# no collector run changes the feeds), picks the non-kernel source (the
# source whose 2 to 16 installed binaries all pass the widening rules,
# one version per name and one source version for all: a binary whose
# Source field names a version in parentheses is matched at that version
# whatever its own (an epoch, say), else at its own version or with a
# +b<n> suffix; a binary whose own version neither is that nor ends
# with it after a prefix (an epoch, or login's "1:4.16.0-2+really")
# keeps its source from being picked, since nothing says what its new
# version would be; a source with a binary whose version has an epoch its
# source version lacks comes first, and within each group util-linux,
# e2fsprogs, openssl, procps, shadow, then the others by name;
# deb-widen-source.txt), reads the kernel images and meta packages, and
# writes /etc/pezate/pezate.toml (PL1, [ai] model, [allow] packages = the
# chosen binaries and the installed meta packages), runs
# pezate-config-apply and restarts the executor. Markers
# setup:fetch-timer-stopped, setup:source=<s>,
# setup:source-pick=[epoch-]<preferred|first-in-name-order>,
# setup:binaries=<n>, setup:binary=<b>, setup:meta=<name>,
# setup:meta-count=<n>, setup:kernel-source=<s>, setup:kernel-fixed=<v>,
# setup:kernel-shape=abi|no-abi (the running image's release; recorded
# only: images are matched with or without an ABI part),
# setup:exec-answers, setup:done, and unit-active pezated-exec.service
# when it is active after the restart (as install-pezate-os records it).
#
# deb-widen-source (after_deb_widen_source), plan id pp-20261122-0001:
# a feed with one record for the chosen source, CVE-2099-0001, fixed at
# its version followed by +pzt1 (above every binary, +b<n> included).
# The answer upgrades every chosen binary from its installed version to
# its own new version: the fed fixed version, after the same prefix its
# version has before the source version (an epoch binary keeps its
# epoch; deb-widen-widen-steps.txt). Markers (prefix widen:):
#   request-written | request-none, request-rc=<n>
#   facts-read, facts-advisories=<n>, code=<c>
#   facts-cover-binaries   the facts' advisories are exactly the chosen
#                          binaries (facts-missing=<b>, facts-extra=<p>)
#   facts-installed-ok, facts-fixed-ok (every binary, an epoch binary
#                          too, is at the fed source fixed version)
#   epoch-binary=<b>       a chosen binary whose version has an epoch its
#                          source version lacks; epoch-binary-fixed=<b>=<v>
#                          the fixed version the facts give it (recorded)
#   binary-to=<b>=<v>      the answer's new version for a binary whose
#                          own version has a prefix (recorded)
#   fixed-is-source=<b>=<epoch|own|none>  what the facts say of each
#                          binary; fixed-is-source-ok when each is as its
#                          versions say (none: its version is the source's,
#                          or that and +b<n>; epoch: that with an epoch
#                          added; own: any other), else
#                          fixed-is-source-differ=<b>
#   fixed-unverified=<i> | none, fixed-unverified-step=<name>  the
#                          written plan's fixed_unverified list;
#                          fixed-unverified-ok when it is the indexes of
#                          the upgrade steps of the "own" binaries (none in
#                          the kernel round), else fixed-unverified-differ
#   feed-read=debian-tracker, widening:<count>=<n> and
#                          widening:<count>-nonzero (the feed_read line)
#   plan-made, plan-refused=<code>, affected-not-planned=<n>
#   plan-file=present, plan-steps-match (the written plan's package
#                          steps are the answer's: plan-step-missing=,
#                          plan-step-extra=), plan-step=<action>:<name>
#   planner=submitted | hand-off | submit-failed=<code> | none,
#   hand-off-reason=<r>, exec:<event>=<n> (plan_accepted, plan_refused,
#                          hand_off_stored, auto_approved, approval_issued,
#                          in the executor's log during the round)
#   said=<code>            a "pezated-plan: warning: <code>: " line in the
#                          round's planner journal, said=nothing-to-plan
#   submit-rc=<n>
# Which way the executor takes these upgrades on an ext4 host (gate 1
# has no restore point: restore_point_unavailable) is recorded, not
# judged: the fixed versions are not in any repository.
#
# deb-widen-kernel (after_deb_widen_kernel), plan id pp-20261122-0002:
# a feed with one record for the running image's Source, CVE-2099-0002,
# fixed at the highest installed kernel image version followed by
# +pzt1. When the planner offers the meta packages (kernel_meta), the
# answer upgrades each from its installed version to that version
# followed by +pzt1 (the meta's version is never compared with the
# kernel's). Markers (prefix kernel:) as above, and
#   running-summary=present|absent, running-summary:open=<n>,
#   running-summary:reboot_fixes=<b>,
#   running-summary:package-is-running-image,
#   running-summary:highest-fixed-is-fed
#   meta-fact=<name>, meta-fact:absent, meta-facts-match-installed |
#   meta-facts-differ (against the installed table names built from a
#   kernel source), meta-fact:kernel_fixed-is-fed,
#   meta-fact:installed-is-dpkg, meta-fact:cves-are-fed,
#   meta-is-affected-package (not expected)
#   no-meta-to-step        a request was written but no meta package is
#                          installed (nothing is submitted)
# and, when the executor stored the plan as a hand-off, the markers of
# record_hand_off_marks (hand-off:stored, hand-off:reason=<r>,
# show-refused:<code>, show-hand-off:*). The journals of each run are in
# deb-widen-<label>-<step>.txt, the requests, facts, recordings and
# feeds in deb-widen-<label>-*.

DW_W=/var/lib/pezate/scenario-deb-widen
DW_FEED=/var/lib/pezate-collect/feeds/debian-tracker.json
DW_PUBLISHED=2026-11-01
DW_SUFFIX=+pzt1
DW_CVE_SOURCE=CVE-2099-0001
DW_CVE_KERNEL=CVE-2099-0002

dw_mark() { observe phase "$DW_PHASE" path-present "$1"; }

dw_marks() {
    while read -r dwm; do
        [ -z "$dwm" ] || dw_mark "$dwm"
    done < "$1"
}

dw_py() { python3 -I "$LIB/deb_widen.py" "$@"; }

dw_inventory() {
    dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Architecture}|${Version}|${source:Package}|${source:Version}|${Source}\n' \
        > "$OUT/deb-widen-dpkg.txt" 2> "$OUT/deb-widen-dpkg.err" || infra "dpkg-query failed"
}

phase_deb_widen_facts() {
    DW_PHASE=after_deb_widen_facts
    observe phase "$DW_PHASE" state checked
    dw_inventory
    uname -r > "$OUT/deb-widen-uname.txt" || infra "uname failed"
    dw_py facts "$OUT/deb-widen-dpkg.txt" "$(cat "$OUT/deb-widen-uname.txt")" \
        "$OUT/deb-widen-kernel-facts.tsv" > "$OUT/deb-widen-facts-marks.txt" ||
        infra "cannot read the kernel package facts"
    dw_marks "$OUT/deb-widen-facts-marks.txt"
}

# dw_max_version <file>: the highest version in the second column.
dw_max_version() {
    dwx=
    while IFS="$(printf '\t')" read -r _ dwv _; do
        [ -n "$dwv" ] || continue
        if [ -z "$dwx" ] || dpkg --compare-versions "$dwv" gt "$dwx"; then dwx=$dwv; fi
    done < "$1"
    printf '%s' "$dwx"
}

phase_deb_widen_setup() {
    DW_PHASE=after_deb_widen_setup
    observe phase "$DW_PHASE" state checked
    # No collector run may change the feeds from here on.
    systemctl stop pezate-fetch.timer > /dev/null 2>&1 || true
    dww=0
    while :; do
        dwa=
        for dwu in pezate-fetch.service pezated-collect.service "$PLAN_UNIT"; do
            case $(systemctl show -p ActiveState --value "$dwu" 2> /dev/null || true) in
                activating | active | deactivating | reloading) dwa=$dwu ;;
            esac
        done
        [ -n "$dwa" ] || break
        [ "$dww" -lt 300 ] || infra "$dwa still running after 300 s"
        sleep 2
        dww=$((dww + 2))
    done
    [ "$(systemctl show -p ActiveState --value pezate-fetch.timer 2> /dev/null || true)" = active ] ||
        dw_mark setup:fetch-timer-stopped

    dw_inventory
    dw_py choose "$OUT/deb-widen-dpkg.txt" > "$OUT/deb-widen-source.txt" ||
        infra "cannot pick the source package"
    dws=$(awk -F '\t' '$1 == "source" { print $2 }' "$OUT/deb-widen-source.txt")
    [ -n "$dws" ] || infra "no installed source package has 2 to 16 binaries that widening matches"
    dw_mark "setup:source=$dws"
    dw_mark "setup:source-pick=$(awk -F '\t' '$1 == "source" { print $4 }' "$OUT/deb-widen-source.txt")"
    awk -F '\t' -v s="$DW_SUFFIX" '$1 == "source" { v = $3 } $1 == "binary" { b[n++] = $2 "\t" $3 }
        END { for (i = 0; i < n; i++) print b[i] "\t" v s }' "$OUT/deb-widen-source.txt" \
        > "$OUT/deb-widen-source-steps.txt"
    dw_mark "setup:binaries=$(wc -l < "$OUT/deb-widen-source-steps.txt" | tr -d ' ')"
    while IFS="$(printf '\t')" read -r dwb _ _; do
        dw_mark "setup:binary=$dwb"
    done < "$OUT/deb-widen-source-steps.txt"

    # The kernel: the running image's Source keys the record; its fixed
    # version is above every installed image of the kernel sources.
    dwr=$(cat "$OUT/deb-widen-uname.txt" 2> /dev/null || uname -r)
    dwi=linux-image-$dwr
    dwks=$(dpkg-query -W -f='${source:Package}' "$dwi" 2> /dev/null || true)
    [ -n "$dwks" ] || dwks=linux
    dw_py images "$OUT/deb-widen-dpkg.txt" > "$OUT/deb-widen-images.txt" ||
        infra "cannot read the kernel images"
    dwkv=$(dw_max_version "$OUT/deb-widen-images.txt")
    [ -n "$dwkv" ] || dwkv=$(dpkg-query -W -f='${Version}' "$dwi" 2> /dev/null || true)
    [ -n "$dwkv" ] || infra "no kernel image version to fix above"
    printf '%s\n' "$dwi" > "$OUT/deb-widen-running-image.txt"
    printf '%s\n' "$dwks" > "$OUT/deb-widen-kernel-source.txt"
    printf '%s\n' "$dwkv$DW_SUFFIX" > "$OUT/deb-widen-kernel-fixed.txt"
    dw_mark "setup:kernel-source=$dwks"
    dw_mark "setup:kernel-fixed=$dwkv$DW_SUFFIX"
    if awk -F '\t' -v i="$dwi" '$1 == i && $4 == "abi" { f = 1 } END { exit !f }' "$OUT/deb-widen-images.txt"; then
        dw_mark setup:kernel-shape=abi
    else
        dw_mark setup:kernel-shape=no-abi
    fi
    dw_py metas "$OUT/deb-widen-dpkg.txt" > "$OUT/deb-widen-metas.txt" ||
        infra "cannot read the kernel meta packages"
    dw_mark "setup:meta-count=$(wc -l < "$OUT/deb-widen-metas.txt" | tr -d ' ')"
    while IFS="$(printf '\t')" read -r dwm _ _; do
        dw_mark "setup:meta=$dwm"
    done < "$OUT/deb-widen-metas.txt"

    # The configuration: the planner plans only on a host declared PL0
    # or PL1, and a step is allowed only on a listed package.
    dwl=$(cut -f 1 "$OUT/deb-widen-source-steps.txt" "$OUT/deb-widen-metas.txt" |
        awk 'NF { printf "%s\"%s\"", (n++ ? ", " : ""), $1 }')
    install -d -m 0755 /etc/pezate || infra "cannot make /etc/pezate"
    {
        echo '# Synthetic configuration for scenario tests (p30).'
        echo '[allow]'
        echo "packages = [$dwl]"
        echo 'packages_all_security = false'
        echo 'units = []'
        echo
        echo '[ai]'
        echo 'model = "test-model"'
        echo
        echo '[host]'
        echo 'protection_level = "PL1"'
    } > /etc/pezate/pezate.toml.tmp && mv /etc/pezate/pezate.toml.tmp /etc/pezate/pezate.toml ||
        infra "cannot write pezate.toml"
    chmod 0644 /etc/pezate/pezate.toml
    cp /etc/pezate/pezate.toml "$OUT/deb-widen-pezate.toml"
    /usr/sbin/pezate-config-apply > "$OUT/deb-widen-config-apply.txt" 2>&1 ||
        infra "pezate-config-apply failed"
    systemctl restart pezated-exec.service || infra "cannot restart the executor"
    dww=0
    while ! { [ -s "$HOST_ID_FILE" ] && pezate status --json > /dev/null 2>&1; }; do
        [ "$dww" -lt 60 ] || infra "the executor did not answer after its restart"
        sleep 2
        dww=$((dww + 2))
    done
    dw_mark setup:exec-answers
    [ "$(systemctl show -p ActiveState --value pezated-exec.service 2> /dev/null || true)" != active ] ||
        observe phase "$DW_PHASE" unit-active pezated-exec.service
    ai_key_place
    dw_mark setup:done
    copy_logs
}

# dw_run <label> <step>: run the planner unit once with the rest of the
# arguments; its journal for this run goes to deb-widen-<label>-<step>.txt.
dw_run() {
    dwrl=$1
    dwst=$2
    shift 2
    PLAN_STEP=$dwst
    DW_RC=0
    run_planner "$@" || DW_RC=$?
    dwj=$OUT/deb-widen-$dwrl-$dwst.txt
    dwinv=$(systemctl show -p InvocationID --value "$PLAN_UNIT" 2> /dev/null | tr -cd '0-9a-f')
    if [ -n "$dwinv" ]; then
        journalctl "_SYSTEMD_INVOCATION_ID=$dwinv" --no-pager -o cat > "$dwj" 2>&1 || true
    else
        cp "$OUT/planner-$dwst.txt" "$dwj" 2> /dev/null || true
    fi
    sed -n 's/^pezated-plan: warning: \([a-z_]*\): .*/said=\1/p' "$dwj" >> "$DW_SAID"
    grep -q '^nothing to plan' "$dwj" && echo said=nothing-to-plan >> "$DW_SAID"
    return 0
}

# dw_round <label> <plan-id> <package> <fixed> <cve> <steps-file>
#   <explain> <request-mode> <request-args...>: one planner round on a
# feed of one record (see the head of this file).
dw_round() {
    dwl=$1 PLAN_ID=$2 dwp=$3 dwf=$4 dwc=$5 dwsteps=$6 dwx=$7 dwmode=$8
    shift 8
    DW_P=$dwl
    dwrel=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release | tr -d "\"'")
    case $dwrel in '' | *[!a-z0-9]*) infra "no VERSION_CODENAME" ;; esac
    dww=$DW_W/$dwl
    rm -rf "$dww"
    install -d -m 0751 -o pezate -g pezate "$DW_W" || infra "cannot make $DW_W"
    install -d -m 0750 -o pezate -g pezate "$dww" "$dww/rec" || infra "cannot make $dww"
    # DW_FEED_KEEP=yes (lib/deb_tracker_guest.sh): the collector wrote
    # the feed from the tracker file; it is read as it is.
    if [ "${DW_FEED_KEEP:-no}" != yes ]; then
        dw_py feed "$dwrel" "$dwp" "$dwf" "$dwc" "$DW_PUBLISHED" > "$OUT/deb-widen-$dwl-feed.json" ||
            infra "cannot make the feed"
        [ -d "$(dirname "$DW_FEED")" ] || infra "no feed directory"
        install -o pezate-collect -g pezate-collect -m 0640 "$OUT/deb-widen-$dwl-feed.json" "$DW_FEED.tmp" &&
            mv "$DW_FEED.tmp" "$DW_FEED" || infra "cannot place the feed"
    fi
    DW_SAID=$OUT/deb-widen-$dwl-said.txt
    : > "$DW_SAID"
    dwpa=$(plan_audit_lines)
    dwea=$(exec_audit_lines)
    req=$dww/request.json
    dw_run "$dwl" "$dwl-request" "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    dw_mark "$DW_P:request-rc=$DW_RC"
    if [ ! -f "$req" ]; then
        dw_mark "$DW_P:request-none"
        dw_round_end
        return 0
    fi
    dw_mark "$DW_P:request-written"
    cp "$req" "$OUT/deb-widen-$dwl-request.json"
    dw_py request "$dwmode" "$req" "$OUT/deb-widen-$dwl-facts.json" "$@" \
        > "$OUT/deb-widen-$dwl-request-marks.txt" || infra "cannot read the request"
    dw_marks "$OUT/deb-widen-$dwl-request-marks.txt"
    if [ ! -s "$dwsteps" ]; then
        dw_mark "$DW_P:no-meta-to-step"
        dw_round_end
        return 0
    fi
    NOW=$(json_field "$req" created_at)
    INVENTORY_HASH=$(json_field "$req" inventory_hash)
    key=$(json_field "$req" request_key)
    case $key in *[!0-9a-f]* | '') infra "bad request_key" ;; esac
    HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
    EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
    dw_py answer "$dww/rec/$key.json" "$NOW" "$EXPIRES" "$HOST_ID" "$INVENTORY_HASH" \
        "$PLAN_ID" "$dwx" "$dwc" "$dwsteps" || infra "cannot write the recorded answer"
    chown pezate:pezate "$dww/rec/$key.json"
    cp "$dww/rec/$key.json" "$OUT/deb-widen-$dwl-recording.json"
    # record_hand_off_marks reads from these lines and planner-submit.txt.
    plan_audit_n0=$(plan_audit_lines)
    exec_audit_n0=$(exec_audit_lines)
    dw_run "$dwl" submit "PEZATE_PLAN_RECORDINGS=$dww/rec" "PEZATE_PLAN_NOW=$NOW" \
        "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    dw_mark "$DW_P:submit-rc=$DW_RC"
    cp "$OUT/planner-submit.txt" "$OUT/deb-widen-$dwl-planner-submit-all.txt" 2> /dev/null || true
    dwown=/dev/null
    [ ! -f "$dwsteps.own" ] || dwown=$dwsteps.own
    dw_py plan "$DW_P" "/var/lib/pezate/plans/$PLAN_ID.json" "$dwsteps" "$dwown" \
        > "$OUT/deb-widen-$dwl-plan-marks.txt" || infra "cannot read the plan file"
    dw_marks "$OUT/deb-widen-$dwl-plan-marks.txt"
    cp "/var/lib/pezate/plans/$PLAN_ID.json" "$OUT/deb-widen-$dwl-plan.json" 2> /dev/null || true
    if tail -n "+$((plan_audit_n0 + 1))" /var/lib/pezate/audit.jsonl 2> /dev/null |
        grep -qF '"event":"plan_stored_for_hand_off"'; then
        record_hand_off_marks "$DW_PHASE"
    fi
    dw_round_end
}

dw_round_end() {
    dw_py audit "$DW_P" /var/lib/pezate/audit.jsonl "$((dwpa + 1))" \
        /var/log/pezate-exec/audit.jsonl "$((dwea + 1))" "$PLAN_ID" \
        > "$OUT/deb-widen-$DW_P-audit-marks.txt" || infra "cannot read the audit logs"
    dw_marks "$OUT/deb-widen-$DW_P-audit-marks.txt"
    sort -u "$DW_SAID" | sed "s/^/$DW_P:/" > "$DW_SAID.marks"
    dw_marks "$DW_SAID.marks"
    copy_logs
}

phase_deb_widen_source() {
    DW_PHASE=after_deb_widen_source
    observe phase "$DW_PHASE" state checked
    dws=$(awk -F '\t' '$1 == "source" { print $2 }' "$OUT/deb-widen-source.txt" 2> /dev/null || true)
    [ -n "$dws" ] || infra "deb-widen-setup did not pick a source"
    dwf=$(awk -F '\t' 'NR == 1 { print $3 }' "$OUT/deb-widen-source-steps.txt")
    dw_round widen pp-20261122-0001 "$dws" "$dwf" "$DW_CVE_SOURCE" \
        "$OUT/deb-widen-widen-steps.txt" \
        "Upgrade the installed binaries of source $dws for $DW_CVE_SOURCE." \
        widen "$OUT/deb-widen-source-steps.txt" "$OUT/deb-widen-widen-steps.txt"
}

phase_deb_widen_kernel() {
    DW_PHASE=after_deb_widen_kernel
    observe phase "$DW_PHASE" state checked
    dwks=$(cat "$OUT/deb-widen-kernel-source.txt" 2> /dev/null || true)
    dwkf=$(cat "$OUT/deb-widen-kernel-fixed.txt" 2> /dev/null || true)
    dwi=$(cat "$OUT/deb-widen-running-image.txt" 2> /dev/null || true)
    [ -n "$dwks" ] && [ -n "$dwkf" ] && [ -n "$dwi" ] || infra "deb-widen-setup did not read the kernel"
    awk -F '\t' -v s="$DW_SUFFIX" 'NF >= 2 { print $1 "\t" $2 "\t" $2 s }' \
        "$OUT/deb-widen-metas.txt" > "$OUT/deb-widen-kernel-steps.txt"
    dw_round kernel pp-20261122-0002 "$dwks" "$dwkf" "$DW_CVE_KERNEL" \
        "$OUT/deb-widen-kernel-steps.txt" \
        "Upgrade the kernel meta package to install the fixed kernel for $DW_CVE_KERNEL. running_kernel_fix_not_installed: the running kernel stays unfixed until the new kernel is installed and booted." \
        kernel "$OUT/deb-widen-metas.txt" "$dwi" "$dwkf" "$DW_CVE_KERNEL"
}
