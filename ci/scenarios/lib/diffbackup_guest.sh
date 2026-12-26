# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, conf, conf_opt, plan_field, plan_state, wait_verifying,
# exec_audit_lines, record_status_warnings, installed_version, copy_logs,
# $BASE, $OUT, $CASE, $KEY, $ROUND, $PLAN_ID).
#
# The diff-backup restore method (snapshot.backend = "diff-backup") driven
# through pezate, round by round, with synthetic packages made in this VM
# (w01, w02, w03). Written from pezate(1) (show, status, the status
# warnings, the notifications, FILES: pezate-diffbackup), the README
# (Recovery) and the pezate code that names the codes; dpkg-deb(1),
# apt-ftparchive(1), sources.list(5), gpg(1), gpgv(1) and dpkg-divert(1)
# for the test's own setup. No source of dpkg, apt or PackageKit was read.
#
# TEST_REPO=synthetic-diffbackup (dfb_repo_prepare, from prepare):
#   scenario-diff-a 1.0 and 2.0: a conffile /etc/scenario-diff-a/main.conf
#     (other bytes in 2.0) and scenario-diff-a.service, started by the
#     postinst; 1.0 runs until stopped, 2.0 exits 1 after DFB_FAIL_AFTER
#     seconds (default 20), so the check right after the plan's restart
#     passes and the second health check fails: the plan rolls back.
#   scenario-diff-b 1.0 and 1.1: plain, never in a plan (an upgrade
#     outside the copy for state-moved).
#   Both 1.0 are installed with apt-get from the repository, then it
#   offers a 2.0 and b 1.1 as well. The names do not start with "pezate-":
#   pezate's own packages are never copied (diff_core_package).
#   The repository is /srv/pezate-test/diffbackup, read with apt's copy:
#   method (sources.list(5)), so apt keeps the downloaded .deb files in
#   /var/cache/apt/archives as it does for a remote one. It is signed with
#   an RSA key made in this VM. The helper checks the lists with the fixed
#   Ubuntu archive keyring only, so the test also appends that key's
#   public half to /usr/share/keyrings/ubuntu-archive-keyring.gpg (TEST
#   ONLY, in this throwaway VM; marker keyring:test-key-appended). apt
#   itself uses the test keyring through Signed-By.
#   DFB_DRACUT=remove: the image's dracut traces are taken away
#   (dracut-install goes with apt-get remove when nothing else would go;
#   otherwise a stand-in package (scenario-dracut-standin, no files) that
#   provides it at the same version takes its place, so no dependency
#   breaks; /usr/lib/dracut is moved to $DFB_ASIDE; markers dracut:*).
#   The helper refuses a save on a host with dracut (diff_kernel_boot,
#   detail dracut) by the executor's rule, which leaves out the package
#   dracut-install and /usr/lib/dracut, so the Ubuntu 24.04 images as
#   built are saved: no case sets it now, it stays for a host with more
#   of dracut. The kind stock-dracut records the image's traces
#   (dracut:install-pkg=<status>, dracut:usr-lib=present|absent).
#   DFB_LISTS=aside: the image's Ubuntu lists, written when the image
#   was built, and the lists of the flat repository pezate was installed
#   from are copied to out/dfb-image-lists/ (the InRelease files) and
#   taken away with their sources before the repository is added (marker
#   lists:image-lists-aside), so the helper scans the lists of this test
#   only (u15 sets it).
#   DFB_LISTS=dist-aside (w01, w02, w03): only the source this test
#   installed pezate from (file:, a flat repository) and its lists are
#   taken away (marker lists:dist-aside); the image's Ubuntu lists stay.
#   apt keeps the lists of a file: source as symbolic links into the
#   repository, which the helper refuses (lists_unreadable, detail
#   link). Otherwise the InRelease files of all lists are copied to
#   out/dfb-image-lists/ all the same. Every case records the lists
#   that are symbolic links (lists:links=<n>, lists:link=<name>).
#
# DFB_ROUNDS lists the rounds by kind (colon-separated). Phases per round:
#   dfb-step  closes the round before (after_dfb_round_<N>) and prepares
#             the next one; the first one records after_dfb_base
#   plan      guest.sh
#   dfb-pre   before approval (after_dfb_pre_<N>): state, show, show
#             --json, status warnings; with DFB_WAIT_PENDING=<s> the plan
#             is looked at again after that many seconds (auto-low-risk);
#             the kind decline answers no on the approval screen
#   approve   guest.sh (answers yes)
#   dfb-arm   (w04) before approve (after_dfb_arm_<N>), as the kind says
#   dfb-mid   while it runs (after_dfb_mid_<N>), as the kind says
#   run       guest.sh (waits for an end state, after_run[_<N>])
# Kinds:
#   conf-restore   nothing changed by hand: the restore brings back 1.0 and
#                  the 1.0 conffile bytes
#   conf-edited    the conffile edited before the plan: the edited bytes
#                  are back after the restore
#   state-moved    once verifying, scenario-diff-b is upgraded with apt-get
#                  (outside the copy): the restore refuses, nothing done
#   stock-dracut   the image as it is (dracut-install installed, snapd's
#                  /usr/lib/dracut/dracut.conf.d): its traces recorded; the
#                  save is not refused for them, so the plan runs as
#                  conf-restore
#   missing-deb    the 1.0 .deb is neither in apt's cache nor in any list
#                  (the repository offers a 2.0 only); put back after
#   sha1           the repository's InRelease in apt's lists replaced by
#                  the same Release clearsigned with --digest-algo SHA1;
#                  put back after
#   diverted       dpkg-divert --local --no-rename --divert
#                  /usr/bin/gpgv.test-diverted --add /usr/bin/gpgv;
#                  --remove after, and the diversions file byte for byte
#   gpgv-gw        chmod g+w /usr/bin/gpgv; 0755 after
#   tamper-copy    once verifying, one byte of the stored previous .deb
#                  in /var/lib/pezate-diffbackup/<plan>/debs/ is changed
#                  (same size): the restore refuses, nothing done
#   decline        the approval screen read and answered no; then the plan
#                  is rejected (nothing runs)
#   fixed-by-hand  (w03, after a refused restore) the step before the
#                  plan puts scenario-diff-a 1.0 back with apt-get, as a
#                  person restoring by hand would (fix:*); the plan is
#                  approved while the refused one still holds the host,
#                  and the case's keep phase closes that one (pezate
#                  keep, lib/guest.sh); then the plan runs as
#                  conf-restore (no dfb-mid)
#   upgrade-during-save (w04)  the step before the plan adds the same
#                  pezate .deb built again with a higher version to the
#                  signed repository pezate came from (publish:*);
#                  dfb-arm gives the save unit a test-only ExecStartPre=
#                  that waits for a gate file, so the save is held before
#                  the helper starts (and takes dpkg's lock), and starts a
#                  watcher; dfb-mid then upgrades pezate
#                  with apt-get install (upgrade:*), waits 20 s
#                  (exec:later), starts the executor by hand and records
#                  the plan (after-start:*); no run phase
#   upgrade-before-save (w04)  published the same way; dfb-arm upgrades
#                  pezate while the plan waits for approval, before any
#                  save: nothing is stopped, and the plan, made before
#                  the upgrade, is refused (inventory_changed)
#   remove-during-save (w04)  as upgrade-during-save, then apt-get remove
#                  pezate: refused by the busy marker (remove-plain:*);
#                  then again with PEZATE_FORCE_REMOVE=1, while a second
#                  test watcher writes when the executor and the save
#                  ended and whether the helper's file was still there
#                  (order:*, remove:*); the last round, no dfb-step after
#                  it
#   remove-during-restore (w05)  dfb-arm gives the restore unit
#                  (pezate-diffbackup-restore@) the same test-only gate,
#                  so the restore is held before the helper starts, and
#                  starts a watcher; dfb-mid, once the restore is held:
#                  apt-get remove pezate (remove-plain:*), then again
#                  with PEZATE_FORCE_REMOVE=1 (remove-force:*), each
#                  recorded with the fixed sentence it printed; then the
#                  gate is opened and the run phase waits for the end
#                  state
#   upgrade-during-restore (w05)  the step before the plan builds the
#                  same pezate .deb again with a higher version
#                  (publish:*; kept in the test's directory, not in a
#                  repository); held the same way, dfb-mid runs apt-get
#                  install with that file (upgrade:*), records what the
#                  upgrade did to the held restore and whether apt
#                  waited for or was refused dpkg's lock, then opens the
#                  gate
# DFB_NEXT_CONFIG=<file> (w03): before the round DFB_NEXT_CONFIG_ROUND
#   (default the last) that file of the case replaces
#   /etc/pezate/pezate.toml, pezate-config-apply runs and the executor
#   restarts (config:replaced). DFB_CONFIG_BACK=yes: before the round
#   after it the case's pezate.toml is put back the same way
#   (config:back).
# DFB_BYHAND=yes (w01): after the last round, the restore by hand of its
#   plan as root with no terminal (byhand:notty:*), inside a unit
#   (byhand:unit:*), as uid 65534 (byhand:nonroot:*) and as root on a
#   pseudo-terminal (byhand:tty:*): rc=<n>, code=<code>,
#   notice-first=yes|no (the first line is the notice),
#   last=refused|incomplete|rolled-back|other (the closing line).
#
# Markers of a round (after_dfb_round_<N>; also some in pre and mid):
#   kind=<kind>, round:state=<s>, round:reason=<r>,
#   pkg:a=<v>, pkg:b=<v>, conf:a=v1|v2|edited|missing|other,
#   unit:a=active|inactive,
#   helper:save:code=<c>, helper:save:detail=<d>, helper:save:words=<w>,
#   helper:restore:code=..., helper:<save|restore>:none (no line),
#   status:notice=yes|no, status:snapshot-sentence=yes|no,
#   status:rolled-back-line=yes|no, status:restore-line=yes|no,
#   status:manual-line=yes|no, status:dpkg-stopped-line=yes|no,
#   status-json:diff-backup=yes|no, status-json:safety-lost=<c>|none,
#   status-json:restore-class=<class>|null|absent (pezate status <plan>
#   --json), status:class-line=<class>|none (its text: "Needs attention:
#   <class>: <sentence>"), status-list-json:diff-backup=yes|no,
#   status-list-json:safety-lost=<c>|none,
#   status-list-json:restore-class=<class>|null|absent (the plan's entry in
#   pezate status --json; status-list-json:plan=none without one),
#   resume:rc=<n>, resume:refused:<code> (pezate resume in the step
#   between rounds),
#   status-warning:<code> (pezate status --json without a plan id),
#   notify:<kind>:code=<c> (the executor's spool files of the plan),
#   notify-line:<kind> and notify-line:<kind>:action=yes (its journal),
#   audit:<event> and audit:state:<to>:<reason> (the executor's audit log
#   of the round), approve:notice=yes|no and the other screen sentences
#   (approve:restore-line, approve:diff-rollback, approve:edits-kept,
#   approve:at-once, approve:snapshot-sentence), store:plan-dir=yes|no,
#   cache:a-1.0=present|absent, cache:a-2.0=present|absent.

DFB_REPO=/srv/pezate-test/diffbackup
DFB_SUITE=scenario-diffbackup
DFB_W=$BASE/dfb
DFB_ASIDE=/root/pezate-dfb-aside
DFB_CONF=/etc/scenario-diff-a/main.conf
DFB_APT_KEY=/etc/apt/keyrings/pezate-scenario-diffbackup.gpg
DFB_ARCHIVE_KEYRING=/usr/share/keyrings/ubuntu-archive-keyring.gpg
DFB_HELPER=/usr/libexec/pezate/pezate-diffbackup
DFB_CACHE=/var/cache/apt/archives
DFB_STORE=/var/lib/pezate-diffbackup

DFB_NOTICE="Diff backup (experimental): pezate saves the configuration files and the previous packages that this procedure changes. Other files changed by package scripts, data and other state are not saved, so a rollback may not put the system back completely."
DFB_SNAP="A snapshot method is available on this host, but the administrator chose the diff backup in the configuration. The diff backup cannot restore everything, and it does not undo changes made by hand."
DFB_ROLLED="Rolled back to the previous versions: the updates still need to be applied again."
DFB_MANUAL="Restore: diff_manual_restore_needed. pezate will not roll back this plan by itself. To restore from the diff backup by hand, run as root on a terminal:"
DFB_STOPPED="Restore: the package manager was stopped in the middle;"
DFB_DIFF_ROLLBACK="If any step fails, pezate restores the previous packages and configuration files from the diff backup. If a check before or during the restore fails, pezate stops and a person needs to look."
DFB_EDITS_KEPT="Edits to configuration files made after the diff backup was saved are kept: a restore does not overwrite them."
DFB_AT_ONCE="A restore takes effect at once; it needs no reboot."
DFB_REFUSED_HINT="Nothing was changed. Read the Recovery section of the README for the manual steps."

dfb_mark() { observe phase "$1" path-present "$2"; }

dfb_word() {
    case $1 in
        '' | *[!A-Za-z0-9._:/+~,=@-]*) echo bad ;;
        *) printf '%s\n' "$1" | cut -c1-160 ;;
    esac
}

dfb_yes() {
    # dfb_yes <phase> <marker> <file> <fixed text>
    if grep -qF -- "$4" "$3" 2>/dev/null; then
        dfb_mark "$1" "$2=yes"
    else
        dfb_mark "$1" "$2=no"
    fi
}

dfb_kind() {
    k=$(conf DFB_ROUNDS | cut -d: -f"$1")
    case $k in
        conf-restore | conf-edited | state-moved | stock-dracut | missing-deb | sha1 | \
            diverted | gpgv-gw | tamper-copy | decline | upgrade-during-save | \
            upgrade-before-save | remove-during-save | remove-during-restore | \
            upgrade-during-restore | fixed-by-hand) printf '%s\n' "$k" ;;
        '') echo none ;;
        *) infra "dfb: unknown round kind $k" ;;
    esac
}

dfb_rounds() { conf DFB_ROUNDS | tr ':' '\n' | grep -c .; }

# dfb_deb <name> <version> <kind>: kind a1 (good service), a2 (service that
# fails), plain.
dfb_deb() {
    d=$DFB_W/build/$1-$2
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/$1"
    printf '%s\n' "$2" > "$d/usr/share/$1/version"
    case $3 in
        a1 | a2)
            install -d -m 0755 "$d/etc/scenario-diff-a" "$d/usr/lib/scenario-diff-a" \
                "$d/usr/lib/systemd/system"
            printf '# scenario-diff-a %s: synthetic configuration for pezate scenario tests\nsetting = %s\n' \
                "$2" "$3" > "$d$DFB_CONF"
            chmod 0644 "$d$DFB_CONF"
            printf '%s\n' "$DFB_CONF" > "$d/DEBIAN/conffiles"
            delay=$(conf_opt DFB_FAIL_AFTER)
            delay=${delay:-20}
            case $delay in *[!0-9]* | '') infra "dfb: DFB_FAIL_AFTER is not a number" ;; esac
            if [ "$3" = a1 ]; then
                printf '#!/bin/sh\nexec sleep infinity\n'
            else
                printf '#!/bin/sh\nsleep %s\nexit 1\n' "$delay"
            fi > "$d/usr/lib/scenario-diff-a/run"
            chmod 0755 "$d/usr/lib/scenario-diff-a/run"
            printf '[Unit]\nDescription=synthetic service for pezate scenario tests\n\n[Service]\nType=simple\nExecStart=/usr/lib/scenario-diff-a/run\n\n[Install]\nWantedBy=multi-user.target\n' \
                > "$d/usr/lib/systemd/system/scenario-diff-a.service"
            printf '#!/bin/sh\nset -e\nif [ "$1" = configure ]; then\n    systemctl daemon-reload || true\n    systemctl enable scenario-diff-a.service || true\n    systemctl start scenario-diff-a.service || true\nfi\n' \
                > "$d/DEBIAN/postinst"
            chmod 0755 "$d/DEBIAN/postinst"
            ;;
    esac
    {
        echo "Package: $1"
        echo "Version: $2"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Priority: optional"
        echo "Section: misc"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$DFB_W/$1_$2_all.deb" > /dev/null ||
        infra "dfb: cannot build $1 $2"
    if [ "$3" != plain ]; then
        sha256sum < "$d$DFB_CONF" | cut -c1-64 > "$OUT/dfb-conf-$2.sha"
    fi
}

# dfb_sign <out> [<gpg option>...]: clearsign the repository's Release.
dfb_sign() {
    o=$1
    shift
    GNUPGHOME=$DFB_W/gnupg gpg --batch --quiet --yes "$@" --clearsign -o "$o" "$DFB_REPO/dists/$DFB_SUITE/Release"
}

# dfb_publish <deb>...: exactly these packages, then apt-get update.
dfb_publish() {
    rm -rf "$DFB_REPO"
    install -d -m 0755 "$DFB_REPO/pool" "$DFB_REPO/dists/$DFB_SUITE/main/binary-amd64"
    cp "$@" "$DFB_REPO/pool/"
    (
        cd "$DFB_REPO"
        apt-ftparchive packages pool > "dists/$DFB_SUITE/main/binary-amd64/Packages"
        # Written outside dists/, so the Release does not list itself.
        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin=pezate-scenario \
            -o APT::FTPArchive::Release::Label=pezate-scenario \
            -o APT::FTPArchive::Release::Suite="$DFB_SUITE" \
            -o APT::FTPArchive::Release::Codename="$DFB_SUITE" \
            -o APT::FTPArchive::Release::Components=main \
            -o APT::FTPArchive::Release::Architectures=amd64 \
            release "dists/$DFB_SUITE" > "$DFB_W/Release.tmp"
    ) || infra "dfb: cannot index the repository"
    mv "$DFB_W/Release.tmp" "$DFB_REPO/dists/$DFB_SUITE/Release" || infra "dfb: cannot place the Release"
    dfb_sign "$DFB_REPO/dists/$DFB_SUITE/InRelease" || infra "dfb: cannot sign the repository"
    apt-get update >> "$OUT/dfb-apt-update.txt" 2>&1 || infra "dfb: apt-get update failed"
}

dfb_publish_all() {
    dfb_publish "$DFB_W/scenario-diff-a_1.0_all.deb" "$DFB_W/scenario-diff-a_2.0_all.deb" \
        "$DFB_W/scenario-diff-b_1.0_all.deb" "$DFB_W/scenario-diff-b_1.1_all.deb"
}

# The InRelease apt keeps for the repository.
dfb_list_inrelease() {
    ls -1 /var/lib/apt/lists 2>/dev/null | grep -E '^_srv_pezate-test_diffbackup.*_InRelease$' | head -n 1
}

dfb_dracut_remove() {
    p=$1
    a=$(dpkg-query -W -f='${db:Status-Abbrev}' dracut-install 2>/dev/null | tr -cd 'a-z') || a=""
    dfb_mark "$p" "dracut:pkg-before=${a:-none}"
    if [ "$a" = ii ]; then
        apt-get remove --simulate dracut-install > "$OUT/dfb-dracut-simulate.txt" 2>&1 ||
            infra "dfb: cannot simulate removing dracut-install"
        other=$(sed -n 's/^Remv \([^ ]*\) .*/\1/p' "$OUT/dfb-dracut-simulate.txt" | grep -vx dracut-install || true)
        if [ -z "$other" ]; then
            DEBIAN_FRONTEND=noninteractive apt-get remove -y dracut-install \
                > "$OUT/dfb-dracut-remove.txt" 2>&1 || infra "dfb: cannot remove dracut-install"
            dfb_mark "$p" dracut:removed-by=remove
        else
            v=$(dpkg-query -W -f='${Version}' dracut-install)
            d=$DFB_W/build/standin
            rm -rf "$d"
            install -d -m 0755 "$d/DEBIAN"
            printf 'Package: scenario-dracut-standin\nVersion: 1.0\nArchitecture: all\nMaintainer: pezate scenario tests <noreply@example.invalid>\nProvides: dracut-install (= %s)\nConflicts: dracut-install\nReplaces: dracut-install\nDescription: stand-in for dracut-install in pezate scenario tests (no files)\n' \
                "$v" > "$d/DEBIAN/control"
            dpkg-deb --root-owner-group --build "$d" "$DFB_W/scenario-dracut-standin_1.0_all.deb" > /dev/null ||
                infra "dfb: cannot build the stand-in"
            apt-get install --simulate "$DFB_W/scenario-dracut-standin_1.0_all.deb" \
                > "$OUT/dfb-dracut-simulate-standin.txt" 2>&1 || infra "dfb: cannot simulate the stand-in"
            other=$(sed -n 's/^Remv \([^ ]*\) .*/\1/p' "$OUT/dfb-dracut-simulate-standin.txt" | grep -vx dracut-install || true)
            [ -z "$other" ] || infra "dfb: the stand-in would also remove: $(echo $other)"
            DEBIAN_FRONTEND=noninteractive apt-get install -y "$DFB_W/scenario-dracut-standin_1.0_all.deb" \
                > "$OUT/dfb-dracut-standin.txt" 2>&1 || infra "dfb: cannot install the stand-in"
            dfb_mark "$p" dracut:removed-by=standin
        fi
    fi
    if [ -e /usr/lib/dracut ] || [ -L /usr/lib/dracut ]; then
        install -d -m 0700 "$DFB_ASIDE/usr/lib"
        mv /usr/lib/dracut "$DFB_ASIDE/usr/lib/dracut" || infra "dfb: cannot move /usr/lib/dracut aside"
        dfb_mark "$p" dracut:usr-lib-moved
    fi
    left=no
    for t in /usr/lib/dracut /etc/dracut.conf /etc/dracut.conf.d /usr/bin/dracut /usr/sbin/dracut; do
        [ ! -e "$t" ] && [ ! -L "$t" ] || left=yes
    done
    dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' 2>/dev/null | grep -E '^dracut(-[^ ]*)? ii' > /dev/null && left=yes
    if [ "$left" = no ]; then dfb_mark "$p" dracut:gone; else dfb_mark "$p" dracut:left; fi
}

# dfb_dracut_marks <phase>: the image's dracut traces, left as they are.
dfb_dracut_marks() {
    p=$1
    a=$(dpkg-query -W -f='${db:Status-Abbrev}' dracut-install 2>/dev/null | tr -cd 'a-z') || a=""
    dfb_mark "$p" "dracut:install-pkg=${a:-none}"
    if [ -e /usr/lib/dracut ] || [ -L /usr/lib/dracut ]; then
        dfb_mark "$p" dracut:usr-lib=present
    else
        dfb_mark "$p" dracut:usr-lib=absent
    fi
}

# dfb_dist_aside: only the source this test installed pezate from
# (file:$BASE/distrepo, a flat repository) and its lists taken away; the
# image's Ubuntu lists stay.
dfb_dist_aside() {
    install -d -m 0755 "$DFB_W/sources-aside"
    f=/etc/apt/sources.list.d/pezate-scenario-dist.sources
    [ ! -f "$f" ] || mv "$f" "$DFB_W/sources-aside/" || infra "dfb: cannot move $f aside"
    install -d -m 0700 "$DFB_W/lists-aside-dist"
    for f in /var/lib/apt/lists/_var_tmp_pezate-scenario_distrepo_*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        mv "$f" "$DFB_W/lists-aside-dist/" || infra "dfb: cannot move $f aside"
    done
    observe phase after_prepare path-present lists:dist-aside
}

# dfb_lists_aside: the image's Ubuntu lists (written when the image was
# built) copied to out/ and taken away with their sources, so the helper
# scans only the lists of this test.
dfb_lists_aside() {
    install -d -m 0755 "$OUT/dfb-image-lists" "$DFB_W/sources-aside"
    cp -p /var/lib/apt/lists/*_InRelease "$OUT/dfb-image-lists/" 2>/dev/null || true
    for f in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list \
        /etc/apt/sources.list.d/pezate-scenario-dist.sources; do
        [ -f "$f" ] || continue
        mv "$f" "$DFB_W/sources-aside/" || infra "dfb: cannot move $f aside"
    done
    apt-get update > "$OUT/dfb-apt-update-aside.txt" 2>&1 || infra "dfb: apt-get update failed"
    install -d -m 0700 "$DFB_W/lists-aside-image"
    for f in /var/lib/apt/lists/*ubuntu.com_* /var/lib/apt/lists/_var_tmp_pezate-scenario_distrepo_*; do
        [ -e "$f" ] || continue
        mv "$f" "$DFB_W/lists-aside-image/" || infra "dfb: cannot move $f aside"
    done
    observe phase after_prepare path-present lists:image-lists-aside
}

dfb_repo_prepare() {
    rm -rf "$DFB_W"
    install -d -m 0755 "$DFB_W"
    dfb_deb scenario-diff-a 1.0 a1
    dfb_deb scenario-diff-a 2.0 a2
    dfb_deb scenario-diff-b 1.0 plain
    dfb_deb scenario-diff-b 1.1 plain
    install -d -m 0700 "$DFB_W/gnupg"
    GNUPGHOME=$DFB_W/gnupg gpg --batch --quiet --passphrase '' \
        --quick-gen-key pezate-scenario-diffbackup rsa3072 sign never ||
        infra "dfb: cannot make the signing key"
    install -d -m 0755 /etc/apt/keyrings
    GNUPGHOME=$DFB_W/gnupg gpg --batch --quiet --yes --export \
        -o "$DFB_APT_KEY" pezate-scenario-diffbackup || infra "dfb: cannot export the key"
    chmod 0644 "$DFB_APT_KEY"
    # TEST ONLY: the helper verifies with the fixed archive keyring.
    [ -f "$DFB_ARCHIVE_KEYRING" ] && [ ! -L "$DFB_ARCHIVE_KEYRING" ] ||
        infra "dfb: no regular $DFB_ARCHIVE_KEYRING"
    cp -p "$DFB_ARCHIVE_KEYRING" "$DFB_W/archive-keyring.orig"
    cat "$DFB_APT_KEY" >> "$DFB_ARCHIVE_KEYRING" || infra "dfb: cannot append the test key"
    observe phase after_prepare path-present keyring:test-key-appended
    observe phase after_prepare path-present "keyring:mode=$(stat -c '%U:%G:%a' "$DFB_ARCHIVE_KEYRING")"
    # The entries of apt's lists that are symbolic links, as the image
    # and the install left them (lists:link=<name>, lists:links=<n>).
    find /var/lib/apt/lists -maxdepth 1 -type l -printf '%f -> %l\n' 2>/dev/null |
        LC_ALL=C sort > "$OUT/dfb-lists-links.txt" || true
    observe phase after_prepare path-present "lists:links=$(wc -l < "$OUT/dfb-lists-links.txt")"
    while IFS= read -r l; do
        observe phase after_prepare path-present "lists:link=$(dfb_word "${l%% -> *}")"
    done < "$OUT/dfb-lists-links.txt"
    case $(conf_opt DFB_LISTS) in
        aside) dfb_lists_aside ;;
        *)
            install -d -m 0755 "$OUT/dfb-image-lists"
            cp -p /var/lib/apt/lists/*_InRelease "$OUT/dfb-image-lists/" 2>/dev/null || true
            n=$(ls -1 /var/lib/apt/lists 2>/dev/null | grep -c '_InRelease$' || true)
            observe phase after_prepare path-present "lists:image-inrelease=${n:-0}"
            [ "$(conf_opt DFB_LISTS)" != dist-aside ] || dfb_dist_aside
            ;;
    esac
    printf 'Types: deb\nURIs: copy:%s\nSuites: %s\nComponents: main\nSigned-By: %s\n' "$DFB_REPO" "$DFB_SUITE" "$DFB_APT_KEY" \
        > /etc/apt/sources.list.d/pezate-test-diffbackup.sources
    dfb_publish "$DFB_W/scenario-diff-a_1.0_all.deb" "$DFB_W/scenario-diff-b_1.0_all.deb"
    apt-get install -y scenario-diff-a scenario-diff-b > "$OUT/dfb-install.txt" 2>&1 ||
        infra "dfb: cannot install scenario-diff-a and scenario-diff-b 1.0"
    systemctl is-active --quiet scenario-diff-a.service || infra "dfb: scenario-diff-a.service is not running"
    if [ -f "$DFB_CACHE/scenario-diff-a_1.0_all.deb" ]; then
        observe phase after_prepare path-present cache:a-1.0=kept-by-apt
    else
        install -m 0644 "$DFB_W/scenario-diff-a_1.0_all.deb" "$DFB_CACHE/" ||
            infra "dfb: cannot place the 1.0 .deb in apt's cache"
        observe phase after_prepare path-present cache:a-1.0=placed-by-test
    fi
    dfb_publish_all
    li=$(dfb_list_inrelease)
    [ -n "$li" ] || infra "dfb: apt keeps no InRelease of the repository"
    observe phase after_prepare path-present "lists:inrelease=$li"
    ls -1 /var/lib/apt/lists > "$OUT/dfb-lists.txt" 2>&1 || true
    df -k /var/lib > "$OUT/dfb-df.txt" 2>&1 || true
    if [ "$(conf_opt DFB_DRACUT)" = remove ]; then
        dfb_dracut_remove after_prepare
    fi
}

# dfb_helper_marks <phase> <save|restore>: the helper's journal line(s) of
# this round's plan.
dfb_helper_marks() {
    f=$OUT/dfb-helper-$2-$ROUND.txt
    journalctl --no-pager -o cat -u "pezate-diffbackup-$2@$PLAN_ID.service" > "$f" 2>&1 || true
    if ! grep -q 'pezate-diffbackup code=' "$f"; then
        dfb_mark "$1" "helper:$2:none"
        return 0
    fi
    # The journal reads and removes the priority prefix; one left in the
    # message means the helper did not know its stderr was the journal.
    if grep -q '<[0-9]>pezate-diffbackup' "$f"; then
        dfb_mark "$1" "helper:$2:raw-prefix=yes"
    else
        dfb_mark "$1" "helper:$2:raw-prefix=no"
    fi
    grep -o 'pezate-diffbackup code=.*' "$f" | while IFS= read -r l; do
        for kv in $l; do
            case $kv in
                code=* | detail=* | words=* | notes=*)
                    dfb_mark "$1" "helper:$2:$(dfb_word "$kv")" ;;
            esac
        done
    done
}

dfb_conf_label() {
    if [ ! -e "$DFB_CONF" ]; then echo missing; return 0; fi
    h=$(sha256sum < "$DFB_CONF" | cut -c1-64)
    if [ "$h" = "$(cat "$OUT/dfb-conf-1.0.sha")" ]; then echo v1
    elif [ "$h" = "$(cat "$OUT/dfb-conf-2.0.sha")" ]; then echo v2
    elif [ -f "$OUT/dfb-conf-edited.sha" ] && [ "$h" = "$(cat "$OUT/dfb-conf-edited.sha")" ]; then echo edited
    else echo other
    fi
}

dfb_host_marks() {
    p=$1
    dfb_mark "$p" "pkg:a=$(dfb_word "$(installed_version scenario-diff-a)")"
    dfb_mark "$p" "pkg:b=$(dfb_word "$(installed_version scenario-diff-b)")"
    dfb_mark "$p" "conf:a=$(dfb_conf_label)"
    if systemctl is-active --quiet scenario-diff-a.service; then
        dfb_mark "$p" unit:a=active
    else
        dfb_mark "$p" unit:a=inactive
    fi
    for v in 1.0 2.0; do
        if [ -f "$DFB_CACHE/scenario-diff-a_${v}_all.deb" ]; then
            dfb_mark "$p" "cache:a-$v=present"
        else
            dfb_mark "$p" "cache:a-$v=absent"
        fi
    done
}

# dfb_audit_marks <phase>: the executor's audit events since the round began.
dfb_audit_marks() {
    from=$(cat "$OUT/dfb-audit-n0" 2>/dev/null || echo 0)
    python3 -I - /var/log/pezate-exec/audit.jsonl "$((from + 1))" <<'PY' > "$OUT/dfb-audit-marks-$1.txt" || true
import json, re, sys
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
def c(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "none"
try:
    lines = open(sys.argv[1], errors="replace").read().split("\n")
except OSError:
    lines = []
seen = []
for i, line in enumerate(lines, 1):
    if i < int(sys.argv[2]) or not line.strip():
        continue
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if not isinstance(j, dict):
        continue
    e = c(j.get("event"))
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    out = ["audit:" + e]
    if e == "state_changed":
        out.append("audit:state:%s:%s" % (c(d.get("to")), c(d.get("reason"))))
    if e.startswith("auto"):
        out.append("audit:%s:code=%s" % (e, c(d.get("code"))))
    for m in out:
        if m not in seen:
            seen.append(m)
            print(m)
PY
    while IFS= read -r m; do [ -z "$m" ] || dfb_mark "$1" "$m"; done < "$OUT/dfb-audit-marks-$1.txt"
}

# dfb_notify_marks <phase>: the spool files and journal lines of the plan.
dfb_notify_marks() {
    python3 -I - /run/pezate-exec/notify "$PLAN_ID" <<'PY' > "$OUT/dfb-notify-$1.txt" 2>/dev/null || true
import json, os, re, sys
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
def c(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"
d = sys.argv[1]
try:
    names = sorted(os.listdir(d))
except OSError:
    names = []
for n in names:
    if not re.fullmatch(r"[1-9][0-9]{0,9}\.json", n):
        continue
    try:
        with open(os.path.join(d, n), "rb") as f:
            j = json.loads(f.read(65536).decode("utf-8"))
    except (OSError, ValueError):
        continue
    if not isinstance(j, dict) or j.get("plan_id") != sys.argv[2]:
        continue
    k = c(j.get("kind"))
    print("notify:%s" % k)
    for x in j.get("codes") or []:
        print("notify:%s:code=%s" % (k, c(x)))
PY
    while IFS= read -r m; do [ -z "$m" ] || dfb_mark "$1" "$m"; done < "$OUT/dfb-notify-$1.txt"
    journalctl --no-pager -o cat -u pezated-exec.service 2>/dev/null |
        grep "pezated-exec notify kind=[a-z_]* plan_id=$PLAN_ID " > "$OUT/dfb-notify-lines-$1.txt" || true
    sed -n 's/.*pezated-exec notify kind=\([a-z_]*\) .*/\1/p' "$OUT/dfb-notify-lines-$1.txt" | sort -u |
        while IFS= read -r k; do dfb_mark "$1" "notify-line:$k"; done
    grep -F "action=\"$DFB_MANUAL sudo $DFB_HELPER restore --by-hand $PLAN_ID\"" \
        "$OUT/dfb-notify-lines-$1.txt" > /dev/null 2>&1 && dfb_mark "$1" "notify-line:action=yes"
    return 0
}

# dfb_status_marks <phase>: pezate status of the plan, text and JSON.
dfb_status_marks() {
    p=$1
    f=$OUT/dfb-status-$p.txt
    pezate status "$PLAN_ID" > "$f" 2>&1 || true
    dfb_yes "$p" status:notice "$f" "$DFB_NOTICE"
    dfb_yes "$p" status:snapshot-sentence "$f" "$DFB_SNAP"
    dfb_yes "$p" status:rolled-back-line "$f" "$DFB_ROLLED"
    dfb_yes "$p" status:restore-line "$f" "Restore: diff-backup, saved at "
    dfb_yes "$p" status:manual-line "$f" "$DFB_MANUAL"
    dfb_yes "$p" status:dpkg-stopped-line "$f" "$DFB_STOPPED"
    # The display class line of a procedure in needs_attention:
    # "Needs attention: <class>: <fixed sentence>".
    c=$(sed -n 's/^Needs attention: \([a-z_]*\): .*/\1/p' "$f" | head -n 1)
    dfb_mark "$p" "status:class-line=${c:-none}"
    pezate status "$PLAN_ID" --json > "$OUT/dfb-status-$p.json" 2>&1 || true
    python3 -I - "$OUT/dfb-status-$p.json" <<'PY' > "$OUT/dfb-status-marks-$p.txt" 2>/dev/null || true
import json, re, sys
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
try:
    j = json.load(open(sys.argv[1]))
except Exception:
    j = {}
d = j.get("diff_backup") if isinstance(j, dict) else None
if isinstance(d, dict):
    print("status-json:diff-backup=yes")
    s = d.get("safety_lost")
    print("status-json:safety-lost=%s" % (s if isinstance(s, str) and CODE.fullmatch(s) else "none"))
    print("status-json:copied-at=%s" % ("set" if d.get("copied_at") else "empty"))
    print("status-json:drift=%d" % len(d.get("drift") or []))
else:
    print("status-json:diff-backup=no")
r = j.get("restore_class", "absent") if isinstance(j, dict) else "absent"
print("status-json:restore-class=%s" % (
    "null" if r is None else r if isinstance(r, str) and CODE.fullmatch(r) else "absent"))
PY
    while IFS= read -r m; do [ -z "$m" ] || dfb_mark "$p" "$m"; done < "$OUT/dfb-status-marks-$p.txt"
    record_status_warnings "$p" "dfb-status-all-$p.json"
    # The same procedure in the list form (pezate status --json).
    python3 -I - "$OUT/dfb-status-all-$p.json" "$PLAN_ID" <<'PY' > "$OUT/dfb-status-list-marks-$p.txt" 2>/dev/null || true
import json, re, sys
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
try:
    j = json.load(open(sys.argv[1]))
except Exception:
    j = {}
plans = j.get("plans") if isinstance(j, dict) else None
e = None
for x in plans if isinstance(plans, list) else []:
    if isinstance(x, dict) and x.get("plan_id") == sys.argv[2]:
        e = x
if e is None:
    print("status-list-json:plan=none")
else:
    d = e.get("diff_backup")
    print("status-list-json:diff-backup=%s" % ("yes" if isinstance(d, dict) else "no"))
    if isinstance(d, dict):
        s = d.get("safety_lost")
        print("status-list-json:safety-lost=%s" % (s if isinstance(s, str) and CODE.fullmatch(s) else "none"))
    r = e.get("restore_class", "absent")
    print("status-list-json:restore-class=%s" % (
        "null" if r is None else r if isinstance(r, str) and CODE.fullmatch(r) else "absent"))
PY
    while IFS= read -r m; do [ -z "$m" ] || dfb_mark "$p" "$m"; done < "$OUT/dfb-status-list-marks-$p.txt"
}

dfb_screen_marks() {
    # dfb_screen_marks <phase> <prefix> <file>
    dfb_yes "$1" "$2:notice" "$3" "$DFB_NOTICE"
    dfb_yes "$1" "$2:snapshot-sentence" "$3" "$DFB_SNAP"
    dfb_yes "$1" "$2:restore-line" "$3" "Restore: diff-backup (partial), 1 packages, 1 configuration files"
    dfb_yes "$1" "$2:diff-rollback" "$3" "$DFB_DIFF_ROLLBACK"
    dfb_yes "$1" "$2:edits-kept" "$3" "$DFB_EDITS_KEPT"
    dfb_yes "$1" "$2:at-once" "$3" "$DFB_AT_ONCE"
}

dfb_show_json_marks() {
    python3 -I - "$2" <<'PY' > "$OUT/dfb-showjson-marks-$1.txt" 2>/dev/null || true
import json, re, sys
W = re.compile(r"[a-z][a-z0-9_-]{0,63}")
try:
    j = json.load(open(sys.argv[1]))
except Exception:
    j = {}
rb = j.get("restore_backend")
print("show-json:restore-backend=%s" % (rb if isinstance(rb, str) and W.fullmatch(rb) else "none"))
d = j.get("diff_backup")
if isinstance(d, dict):
    s = d.get("scope")
    print("show-json:scope=%s" % (s if isinstance(s, str) and W.fullmatch(s) else "bad"))
    for k in ("packages", "conffiles"):
        v = d.get(k)
        print("show-json:%s=%s" % (k, v if isinstance(v, int) else "bad"))
    print("show-json:snapshot-available=%s" % ("yes" if d.get("snapshot_available") is True else "no"))
    n = d.get("notice")
    print("show-json:notice-chars=%d" % (len(n) if isinstance(n, str) else -1))
    h = d.get("notice_sha256")
    print("show-json:notice-sha256=%s" % ("set" if isinstance(h, str) and h.startswith("sha256:") else "bad"))
else:
    print("show-json:diff-backup=none")
PY
    while IFS= read -r m; do [ -z "$m" ] || dfb_mark "$1" "$m"; done < "$OUT/dfb-showjson-marks-$1.txt"
    # The notice in the JSON is the fixed text, with the second sentence
    # when a snapshot method is available.
    python3 -I - "$2" "$DFB_NOTICE" "$DFB_SNAP" <<'PY' 2>/dev/null | while IFS= read -r m; do dfb_mark "$1" "$m"; done || true
import json, sys
try:
    d = json.load(open(sys.argv[1])).get("diff_backup") or {}
except Exception:
    d = {}
n = d.get("notice")
if n == sys.argv[2]:
    print("show-json:notice=fixed")
elif n == sys.argv[2] + " " + sys.argv[3]:
    print("show-json:notice=fixed-with-snapshot-sentence")
elif n is not None:
    print("show-json:notice=other")
PY
}

phase_dfb_pre() {
    [ ! -e "$OUT/submit-refused" ] || return 0
    p=after_dfb_pre_$ROUND
    k=$(dfb_kind "$ROUND")
    observe phase "$p" state "$(plan_state)"
    dfb_mark "$p" "kind=$k"
    pezate show "$PLAN_ID" > "$OUT/dfb-show-$ROUND.txt" 2> "$OUT/dfb-show-$ROUND.err" || true
    dfb_screen_marks "$p" show "$OUT/dfb-show-$ROUND.txt"
    pezate show "$PLAN_ID" --json > "$OUT/dfb-show-$ROUND.json" 2>> "$OUT/dfb-show-$ROUND.err" || true
    dfb_show_json_marks "$p" "$OUT/dfb-show-$ROUND.json"
    record_status_warnings "$p" "dfb-status-pre-$ROUND.json"
    w=$(conf_opt DFB_WAIT_PENDING)
    if [ -n "$w" ]; then
        case $w in *[!0-9]*) infra "dfb: DFB_WAIT_PENDING is not a number" ;; esac
        sleep "$w"
        dfb_mark "$p" "pre:state-after-wait=$(dfb_word "$(plan_field state)")"
    fi
    dfb_audit_marks "$p"
    if [ "$k" = decline ]; then
        rc=0
        printf 'n\n' | script -qec "pezate approve $PLAN_ID --key $KEY" /dev/null \
            > "$OUT/dfb-approve-decline-$ROUND.txt" 2>&1 || rc=$?
        dfb_mark "$p" "decline:rc=$rc"
        dfb_screen_marks "$p" approve "$OUT/dfb-approve-decline-$ROUND.txt"
        dfb_mark "$p" "decline:state-after=$(dfb_word "$(plan_field state)")"
        : > "$OUT/approve-refused"
    fi
    copy_logs
}

# The byte in the middle of the first stored previous .deb, flipped.
dfb_tamper_copy() {
    p=$1
    f=$(ls -1 "$DFB_STORE/$PLAN_ID/debs" 2>/dev/null | head -n 1)
    [ -n "$f" ] || { dfb_mark "$p" tamper:copy=none; ls -laR "$DFB_STORE" > "$OUT/dfb-store-$ROUND.txt" 2>&1; return 0; }
    python3 -I - "$DFB_STORE/$PLAN_ID/debs/$f" <<'PY' || infra "dfb: cannot change the stored copy"
import os, sys
p = sys.argv[1]
n = os.path.getsize(p)
with open(p, "r+b") as f:
    f.seek(n // 2)
    b = f.read(1)
    f.seek(n // 2)
    f.write(bytes([b[0] ^ 0x01]))
PY
    dfb_mark "$p" "tamper:copy=$(dfb_word "$f")"
}

# What the helper left, for a round that did not go as written.
dfb_debug() {
    {
        echo "== journalctl -t pezate-diffbackup"
        journalctl --no-pager -o short-iso -t pezate-diffbackup 2>&1 | tail -n 40
        echo "== journalctl -u pezate-diffbackup-*"
        journalctl --no-pager -o short-iso -u 'pezate-diffbackup-*' 2>&1 | tail -n 60
        echo "== results"
        ls -la /var/lib/pezate-exec/diff /var/lib/pezate-exec/diff-input "$DFB_STORE" /run/pezate-diffbackup 2>&1
        for f in /var/lib/pezate-exec/diff/*; do
            [ -f "$f" ] || continue
            echo "== $f"
            head -c 4096 "$f"
            echo
        done
        echo "== archive keyring"
        ls -la "$DFB_ARCHIVE_KEYRING" "$DFB_W/archive-keyring.orig" 2>&1
        od -An -tx1 -N8 "$DFB_W/archive-keyring.orig" 2>&1
        g=$(mktemp -d)
        for k in "$DFB_W/archive-keyring.orig" "$DFB_ARCHIVE_KEYRING"; do
            for i in /var/lib/apt/lists/*_InRelease; do
                rc=0
                gpgv --homedir "$g" --keyring "$k" --status-fd 1 --logger-fd 3 --output /dev/null "$i" \
                    > "$g/st" 3> /dev/null || rc=$?
                echo "gpgv keyring=$(basename "$k") file=$(basename "$i") rc=$rc status=$(cut -d' ' -f2 "$g/st" | tr '\n' ' ')"
            done
        done
        rm -rf "$g"
        # Once per case, when the save unit said gpgv_failed: the same
        # save by hand outside its unit (root, no sandbox), to tell the
        # unit's sandbox from the helper's own checks.
        if [ ! -e "$OUT/dfb-diag-done" ] &&
            journalctl --no-pager -o cat -u "pezate-diffbackup-save@$PLAN_ID.service" 2>/dev/null |
            grep -q 'detail=gpgv_failed'; then
            : > "$OUT/dfb-diag-done"
            echo "== save by hand outside the unit"
            rc=0
            env -u INVOCATION_ID "$DFB_HELPER" save "$PLAN_ID" < /dev/null 2>&1 || rc=$?
            echo "rc=$rc"
            [ "$rc" != 0 ] || rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest"
            echo "== the save by hand with one list set aside at a time"
            install -d -m 0700 "$DFB_W/lists-aside"
            for ir in /var/lib/apt/lists/*_InRelease; do
                pre=$(basename "$ir" _InRelease)
                mv /var/lib/apt/lists/"$pre"_* "$DFB_W/lists-aside/"
                rc=0
                out=$(env -u INVOCATION_ID "$DFB_HELPER" save "$PLAN_ID" < /dev/null 2>&1) || rc=$?
                echo "aside=$pre rc=$rc $out"
                case $out in *code=saved*) rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest" ;; esac
                mv "$DFB_W/lists-aside/"* /var/lib/apt/lists/
            done
            for ir in /var/lib/apt/lists/_*_InRelease; do
                echo "== head and fields of $(basename "$ir")"
                head -n 4 "$ir"
                grep -E '^(Origin|Label|Suite|Codename|Date|Valid-Until|Architectures|Components|Acquire-By-Hash|MD5Sum|SHA1|SHA256|SHA512): ?' "$ir"
                grep -cE '^ [0-9a-f]{64} ' "$ir"
            done
            echo "== the save in units with the shipped settings, one left out at a time"
            props="UMask=0077 NoNewPrivileges=yes PrivateNetwork=yes RestrictAddressFamilies=AF_UNIX ProtectHome=yes PrivateTmp=yes PrivateDevices=yes ProtectKernelModules=yes ProtectKernelLogs=yes ProtectKernelTunables=yes ProtectControlGroups=yes ProtectClock=yes ProtectHostname=yes RestrictNamespaces=yes RestrictRealtime=yes RestrictSUIDSGID=yes LockPersonality=yes MemoryDenyWriteExecute=yes SystemCallArchitectures=native SystemCallFilter=@system-service SystemCallErrorNumber=EPERM ProtectSystem=strict"
            for skip in none $props; do
                set --
                for q in $props; do
                    [ "$q" = "$skip" ] || set -- "$@" -p "$q"
                done
                rc=0
                out=$(systemd-run --quiet --wait --pipe --collect "$@" \
                    -p ReadWritePaths=-/var/lib/pezate-diffbackup -p ReadWritePaths=-/var/lib/pezate-exec/diff \
                    -p ReadWritePaths=-/run/pezate-diffbackup -p ReadWritePaths=-/var/lib/dpkg/lock-frontend \
                    -p "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN CAP_SETUID CAP_SETGID CAP_FOWNER" \
                    "$DFB_HELPER" save "$PLAN_ID" < /dev/null 2>&1) || rc=$?
                echo "without=$skip rc=$rc $out"
                case $out in *code=saved*) rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest" ;; esac
            done
            echo "== the shipped unit started again"
            cur=$(journalctl --show-cursor -n 0 2>/dev/null | sed -n 's/^-- cursor: //p')
            systemctl start "pezate-diffbackup-save@$PLAN_ID.service" > /dev/null 2>&1 || true
            journalctl --no-pager -o cat --after-cursor="$cur" -t pezate-diffbackup 2>&1 || true
            cat "/var/lib/pezate-exec/diff/$PLAN_ID.save.result" 2>&1 || true
            echo
            case $(cat "/var/lib/pezate-exec/diff/$PLAN_ID.save.result" 2>/dev/null) in *'"code":"saved"'*) rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest" ;; esac
            install -d -m 0755 "$OUT/dfb-debug-lists"
            cp -p /var/lib/apt/lists/*_InRelease "$OUT/dfb-debug-lists/" 2>/dev/null || true
            echo "== the shipped unit with its environment written out"
            dd=/run/systemd/system/pezate-diffbackup-save@$PLAN_ID.service.d
            install -d -m 0755 "$dd"
            printf '[Service]\nExecStart=\nExecStart=/bin/sh -c "env > /run/pezate-diffbackup/unit-env.txt; exec /usr/libexec/pezate/pezate-diffbackup save %%i"\n' \
                > "$dd/zz-test-env.conf"
            systemctl daemon-reload
            systemctl start "pezate-diffbackup-save@$PLAN_ID.service" > /dev/null 2>&1 || true
            sed 's/=.*//' /run/pezate-diffbackup/unit-env.txt 2>&1 | sort | tr '\n' ' '
            echo
            grep -E '^(HOME|USER|LOGNAME|SHELL|PATH|LANG|GNUPGHOME|TMPDIR)=' /run/pezate-diffbackup/unit-env.txt 2>&1 || true
            rm -f /run/pezate-diffbackup/unit-env.txt
            rm -rf "$dd"
            systemctl daemon-reload
            cat "/var/lib/pezate-exec/diff/$PLAN_ID.save.result" 2>&1 || true
            echo
            case $(cat "/var/lib/pezate-exec/diff/$PLAN_ID.save.result" 2>/dev/null) in *'"code":"saved"'*) rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest" ;; esac
            echo "== the save in units with the shipped settings plus one more of the unit file"
            for extra in none User=root IPAddressDeny=any Type=oneshot AmbientCapabilities= TimeoutStartSec=10min; do
                set --
                for q in $props; do set -- "$@" -p "$q"; done
                [ "$extra" = none ] || set -- "$@" -p "$extra"
                rc=0
                out=$(systemd-run --quiet --wait --pipe --collect "$@" \
                    -p ReadWritePaths=-/var/lib/pezate-diffbackup -p ReadWritePaths=-/var/lib/pezate-exec/diff \
                    -p ReadWritePaths=-/run/pezate-diffbackup -p ReadWritePaths=-/var/lib/dpkg/lock-frontend \
                    -p "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN CAP_SETUID CAP_SETGID CAP_FOWNER" \
                    "$DFB_HELPER" save "$PLAN_ID" < /dev/null 2>&1) || rc=$?
                echo "with=$extra rc=$rc $out"
                case $out in *code=saved*) rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest" ;; esac
            done
            echo "== the same units with the output to the journal (no --pipe)"
            for extra in none User=root; do
                set --
                for q in $props; do set -- "$@" -p "$q"; done
                [ "$extra" = none ] || set -- "$@" -p "$extra"
                rm -f "/var/lib/pezate-exec/diff/$PLAN_ID.save.result"
                rc=0
                systemd-run --quiet --wait --collect "$@" \
                    -p ReadWritePaths=-/var/lib/pezate-diffbackup -p ReadWritePaths=-/var/lib/pezate-exec/diff \
                    -p ReadWritePaths=-/run/pezate-diffbackup -p ReadWritePaths=-/var/lib/dpkg/lock-frontend \
                    -p "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN CAP_SETUID CAP_SETGID CAP_FOWNER" \
                    "$DFB_HELPER" save "$PLAN_ID" < /dev/null > /dev/null 2>&1 || rc=$?
                echo "journal with=$extra rc=$rc $(cat "/var/lib/pezate-exec/diff/$PLAN_ID.save.result" 2>&1)"
                [ "$rc" != 0 ] || rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest"
            done
            echo "== by hand with the unit's environment"
            for v in "HOME=/root USER=root LOGNAME=root SHELL=/usr/bin/bash" "INVOCATION_ID=0123456789abcdef0123456789abcdef" "JOURNAL_STREAM=8:1"; do
                rc=0
                # $v is one of the fixed words above.
                # shellcheck disable=SC2086
                out=$(env -u INVOCATION_ID $v "$DFB_HELPER" save "$PLAN_ID" < /dev/null 2>&1) || rc=$?
                echo "env=$v rc=$rc $out"
                [ "$rc" != 0 ] || rm -rf "${DFB_STORE:?}/$PLAN_ID" "$DFB_STORE/latest"
            done
            echo "== systemctl cat pezate-diffbackup-save@"
            systemctl cat "pezate-diffbackup-save@$PLAN_ID.service" 2>&1 | grep -v "^#" | grep .
        fi
        echo "== cache"
        ls -la "$DFB_CACHE" 2>&1 | grep scenario-diff || true
    } > "$OUT/dfb-debug-$1.txt" 2>&1
}

phase_dfb_mid() {
    [ ! -e "$OUT/submit-refused" ] || return 0
    [ ! -e "$OUT/approve-refused" ] || return 0
    p=after_dfb_mid_$ROUND
    k=$(dfb_kind "$ROUND")
    case $k in
        conf-restore | conf-edited | state-moved | tamper-copy | stock-dracut | upgrade-before-save) ;;
        upgrade-during-save | remove-during-save)
            dfb_mid_during "$p" "$k"
            copy_logs
            return 0
            ;;
        remove-during-restore | upgrade-during-restore)
            dfb_mid_restore "$p" "$k"
            copy_logs
            return 0
            ;;
        *) return 0 ;;
    esac
    # Until verifying, or an end state (recorded, not an error: the round
    # is judged when it closes).
    w=0
    while :; do
        s=$(plan_field state)
        case $s in
            verifying) break ;;
            approved | awaiting_second | running | rolling_back | '') ;;
            *)
                observe phase "$p" state "$s"
                dfb_mark "$p" "mid:not-verifying=$(dfb_word "$s")"
                dfb_helper_marks "$p" save
                dfb_debug "$p"
                copy_logs
                return 0
                ;;
        esac
        [ "$w" -lt 300 ] || infra "dfb: the plan never became verifying"
        sleep 1
        w=$((w + 1))
    done
    observe phase "$p" state verifying
    dfb_host_marks "$p"
    if [ -d "$DFB_STORE/$PLAN_ID" ]; then dfb_mark "$p" store:plan-dir=yes; else dfb_mark "$p" store:plan-dir=no; fi
    dfb_helper_marks "$p" save
    # No restore has run while verifying.
    dfb_helper_marks "$p" restore
    case $k in
        state-moved)
            DEBIAN_FRONTEND=noninteractive apt-get install -y scenario-diff-b \
                > "$OUT/dfb-outside-$ROUND.txt" 2>&1 || infra "dfb: cannot upgrade scenario-diff-b"
            dfb_mark "$p" "tamper:outside=scenario-diff-b-$(dfb_word "$(installed_version scenario-diff-b)")"
            ;;
        tamper-copy) dfb_tamper_copy "$p" ;;
    esac
    dfb_mark "$p" "mid:state-after=$(dfb_word "$(plan_field state)")"
    copy_logs
}

# The package changes of w04 (upgrade-during-save, upgrade-before-save,
# remove-during-save). Written from the pezate(1) page (FILES, the
# diff-backup units and the package), packaging/README, Debian Policy
# 6.5 and 6.6 (the prerm runs before the files are replaced or removed),
# systemctl(1) (show, is-active, daemon-reload), systemd-run(1),
# systemd.unit(5) (drop-ins under /run/systemd/system),
# systemd.service(5) (ExecStartPre=), dpkg-deb(1) (-R, -b, -c) and
# dpkg(1) (--compare-versions).
DFB_PZ_STOPPED_TEXT="pezate: stopped the executor and the copy of the current package versions (pezate-diffbackup-save); the plan was not applied. Start the executor again with: sudo systemctl start pezated-exec.service"
DFB_PZ_REFUSED_TEXT="pezate: not going on with the"
DFB_PZ_RESTORE_REFUSED_TEXT="pezate: not removing: pezate is rolling back a plan by installing the earlier package versions again (pezate-diffbackup-restore); wait until it ends (see: pezate status) and try again"
DFB_PZ_BUSY_TEXT="pezate: not removing: the executor's marker says:"
DFB_PZ_KEPT_TEXT="pezate: kept: /var/lib/pezate-diffbackup"
DFB_RESULT_DIR=/var/lib/pezate-exec/diff

dfb_unit_state() {
    a=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
    dfb_word "${a:-none}"
}

DFB_GATE=/run/pezate-test-dfb-gate
DFB_GATE_DIR=/run/systemd/system/pezate-diffbackup-save@.service.d
DFB_GATE_DIR_RESTORE=/run/systemd/system/pezate-diffbackup-restore@.service.d

# dfb_watch_start <phase> [save|restore]: TEST ONLY, in this throwaway
# VM. A runtime drop-in (systemd.unit(5): /run/systemd/system/<unit>.d/)
# gives the save unit (or the restore unit) an ExecStartPre= that waits,
# at most 540 s, until $DFB_GATE exists: the unit is "activating" and
# the helper has not started, so it holds no lock yet. A transient unit
# polls every 50 ms for the first such unit that is activating and
# writes its name to $DFB_W/watch-stopped.
dfb_watch_start() {
    wk=${2:-save}
    case $wk in
        save) gd=$DFB_GATE_DIR ;;
        restore) gd=$DFB_GATE_DIR_RESTORE ;;
        *) infra "dfb: unknown unit to hold: $wk" ;;
    esac
    rm -f "$DFB_W/watch-stopped" "$DFB_W/watch-timeout" "$DFB_W/watch-result-at-stop" "$DFB_GATE"
    install -d -m 0755 "$gd"
    # systemd.service(5): "$$" is a literal "$" in a command line.
    printf '%s\n' '[Service]' \
        "ExecStartPre=/bin/sh -c 'i=0; while [ ! -e $DFB_GATE ] && [ \$\$i -lt 5400 ]; do sleep 0.1; i=\$\$((i + 1)); done'" \
        > "$gd/50-pezate-test-gate.conf" || infra "dfb: cannot write the test gate"
    systemctl daemon-reload || infra "dfb: daemon-reload failed"
    cat > "$DFB_W/watch.sh" <<'EOF2'
w=$1
k=$2
i=0
while [ "$i" -lt 12000 ]; do
    u=$(systemctl list-units --plain --no-legend --all "pezate-diffbackup-$k@*.service" 2>/dev/null |
        awk '$3 == "activating" || $3 == "active" { print $1; exit }')
    if [ -n "$u" ]; then
        id=${u#pezate-diffbackup-"$k"@}
        id=${id%.service}
        if [ -e "/var/lib/pezate-exec/diff/$id.$k.result" ]; then r=present; else r=absent; fi
        printf '%s\n' "$r" > "$w/watch-result-at-stop"
        printf '%s\n' "$u" > "$w/watch-stopped.tmp"
        mv "$w/watch-stopped.tmp" "$w/watch-stopped"
        exit 0
    fi
    sleep 0.05
    i=$((i + 1))
done
: > "$w/watch-timeout"
EOF2
    systemctl stop pezate-test-dfb-watch.service > /dev/null 2>&1 || true
    systemd-run --quiet --collect --unit=pezate-test-dfb-watch /bin/sh "$DFB_W/watch.sh" "$DFB_W" "$wk" ||
        infra "dfb: cannot start the save watcher"
    dfb_mark "$1" watch:armed
}

# dfb_gate_remove: the drop-ins and the gate taken away again.
dfb_gate_remove() {
    rm -f "$DFB_GATE_DIR/50-pezate-test-gate.conf" "$DFB_GATE_DIR_RESTORE/50-pezate-test-gate.conf" "$DFB_GATE"
    rmdir "$DFB_GATE_DIR" "$DFB_GATE_DIR_RESTORE" 2> /dev/null || true
    systemctl daemon-reload > /dev/null 2>&1 || true
}

# dfb_pezate_publish <phase>: the pezate .deb the case installed,
# unpacked and built again with a higher version (DEBIAN/control's
# Version only; the files are not changed), added to the signed
# repository pezate was installed from ($BASE/distrepo), which is
# indexed and signed again with its own key; then apt-get update of that
# source only (the other lists are kept). Done when the round is set up,
# before its plan, so that during the round only the install runs.
dfb_pezate_publish() {
    p=$1
    r=$BASE/distrepo
    dfb_pezate_rebuild "$p" "$r"
    nv=$(cat "$DFB_W/pz-next-version")
    (
        cd "$r"
        apt-ftparchive packages . > Packages
        apt-ftparchive release . > Release
    ) || infra "dfb: cannot index dist/ again"
    GNUPGHOME=$BASE/gnupg gpg --batch --quiet --yes --clearsign \
        -o "$r/InRelease" "$r/Release" || infra "dfb: cannot sign dist/ again"
    sp=$DFB_W/pz-sources
    rm -rf "$sp"
    install -d -m 0755 "$sp"
    cp /etc/apt/sources.list.d/pezate-scenario-dist.sources "$sp/" ||
        infra "dfb: no source for dist/"
    apt-get update -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts="$sp" \
        -o APT::Get::List-Cleanup=0 > "$OUT/dfb-publish-update-$(cat "$DFB_W/pz-n").txt" 2>&1 ||
        infra "dfb: apt-get update of dist/ failed"
    rm -rf "$sp"
    c=$(apt-cache policy pezate 2>/dev/null | sed -n 's/^ *Candidate: //p')
    if [ "$c" = "$nv" ]; then dfb_mark "$p" publish:candidate=new; else dfb_mark "$p" publish:candidate=other; fi
    # apt-get install takes the package name.
    printf '%s\n' pezate > "$DFB_W/pz-target"
}

# dfb_pezate_local <phase>: the same rebuilt .deb kept in the test's
# directory only; apt-get install takes the file (apt-get(8): a path to
# a .deb). The source pezate came from may have been taken away
# (DFB_LISTS=dist-aside).
dfb_pezate_local() {
    install -d -m 0755 "$DFB_W/pz-local"
    dfb_pezate_rebuild "$1" "$DFB_W/pz-local"
    cat "$DFB_W/pz-next-deb" > "$DFB_W/pz-target"
}

# dfb_pezate_rebuild <phase> <directory>: the pezate .deb the case
# installed, unpacked and built again with a higher version, written to
# <directory>; its version goes to $DFB_W/pz-next-version and its path
# to $DFB_W/pz-next-deb.
dfb_pezate_rebuild() {
    p=$1
    n=$(tr -cd '0-9' < "$DFB_W/pz-n" 2>/dev/null || true)
    n=$((${n:-0} + 1))
    echo "$n" > "$DFB_W/pz-n"
    src=$(cat "$DFB_W/pz-orig" 2>/dev/null || true)
    if [ -z "$src" ]; then
        src=$(ls -1 "$BASE"/distrepo/pezate_*.deb 2>/dev/null | head -n 1)
        [ -n "$src" ] || infra "dfb: no pezate .deb in the test repository"
        printf '%s\n' "$src" > "$DFB_W/pz-orig"
    fi
    d=$DFB_W/pz-rebuild
    rm -rf "$d"
    dpkg-deb -R "$src" "$d" || infra "dfb: cannot unpack the pezate .deb"
    v=$(dpkg-deb -f "$src" Version)
    nv=$v+next$n
    sed "s/^Version: .*/Version: $nv/" "$d/DEBIAN/control" > "$DFB_W/pz-control.tmp" &&
        mv "$DFB_W/pz-control.tmp" "$d/DEBIAN/control" || infra "dfb: cannot set the version"
    o=$2/pezate_${nv}_next.deb
    dpkg-deb -b "$d" "$o" > /dev/null || infra "dfb: cannot build the pezate .deb again"
    rm -rf "$d"
    # Mode, owner, size and name of each member; the dates differ.
    dpkg-deb -c "$src" | awk '{ print $1, $2, $3, $6, $7, $8 }' > "$DFB_W/pz-list-a.txt"
    dpkg-deb -c "$o" | awk '{ print $1, $2, $3, $6, $7, $8 }' > "$DFB_W/pz-list-b.txt"
    if cmp -s "$DFB_W/pz-list-a.txt" "$DFB_W/pz-list-b.txt"; then
        dfb_mark "$p" publish:same-files=yes
    else
        dfb_mark "$p" publish:same-files=no
        diff "$DFB_W/pz-list-a.txt" "$DFB_W/pz-list-b.txt" > "$OUT/dfb-upgrade-list-diff-$n.txt" 2>&1 || true
    fi
    if dpkg --compare-versions "$nv" gt "$(installed_version pezate)"; then
        dfb_mark "$p" publish:newer=yes
    else
        dfb_mark "$p" publish:newer=no
    fi
    printf '%s\n' "$nv" > "$DFB_W/pz-next-version"
    printf '%s\n' "$o" > "$DFB_W/pz-next-deb"
}

# dfb_pezate_upgrade <phase>: apt-get install pezate (the version
# dfb_pezate_publish added), or the file dfb_pezate_local wrote.
dfb_pezate_upgrade() {
    p=$1
    nv=$(cat "$DFB_W/pz-next-version" 2>/dev/null) || infra "dfb: no pezate version published"
    tg=$(cat "$DFB_W/pz-target" 2>/dev/null) || infra "dfb: no pezate to install"
    dfb_mark "$p" "exec:before=$(dfb_unit_state pezated-exec.service)"
    rc=0
    t0=$(date +%s)
    DEBIAN_FRONTEND=noninteractive timeout -k 10 600 apt-get install -y "$tg" \
        > "$OUT/dfb-upgrade-$ROUND.txt" 2>&1 < /dev/null || rc=$?
    echo "seconds=$(($(date +%s) - t0)) rc=$rc" >> "$OUT/dfb-upgrade-$ROUND.txt"
    dfb_mark "$p" "upgrade:rc=$rc"
    dfb_yes "$p" upgrade:text "$OUT/dfb-upgrade-$ROUND.txt" "$DFB_PZ_STOPPED_TEXT"
    dfb_yes "$p" upgrade:refused-text "$OUT/dfb-upgrade-$ROUND.txt" "$DFB_PZ_REFUSED_TEXT"
    dfb_yes "$p" upgrade:restore-refused-text "$OUT/dfb-upgrade-$ROUND.txt" "$DFB_PZ_RESTORE_REFUSED_TEXT"
    # apt's own words when dpkg's lock is held (fact, not judged).
    dfb_yes "$p" upgrade:lock-wait "$OUT/dfb-upgrade-$ROUND.txt" "Waiting for cache lock"
    dfb_yes "$p" upgrade:lock-refused "$OUT/dfb-upgrade-$ROUND.txt" "Could not get lock"
    if [ "$(installed_version pezate)" = "$nv" ]; then
        dfb_mark "$p" upgrade:installed=new
    else
        dfb_mark "$p" upgrade:installed=old
    fi
    dfb_mark "$p" "exec:after=$(dfb_unit_state pezated-exec.service)"
}

# dfb_order_start <save unit>: TEST ONLY. A transient unit that writes,
# polled every 20 ms, when the executor and the save unit end, and
# whether the helper's file was still there then, to $DFB_W/order.txt.
# Two units can end between two polls, so each line also carries the
# unit's InactiveEnterTimestampMonotonic (systemctl(1) show; the
# microseconds since boot at which it entered "inactive" or "failed"),
# which gives the order (order:by-time).
dfb_order_start() {
    rm -f "$DFB_W/order.txt"
    cat > "$DFB_W/order.sh" <<'EOF'
w=$1
u=$2
h=/usr/libexec/pezate/pezate-diffbackup
e=""
s=""
i=0
st() { systemctl show -p ActiveState --value "$1" 2>/dev/null; }
ts() { systemctl show -p InactiveEnterTimestampMonotonic --value "$1" 2>/dev/null; }
f() { if [ -e "$h" ]; then echo present; else echo absent; fi; }
while [ "$i" -lt 30000 ]; do
    if [ -z "$e" ]; then
        case $(st pezated-exec.service) in
            inactive | failed) e=1; echo "exec-ended files=$(f) save=$(st "$u") t=$(ts pezated-exec.service)" >> "$w/order.txt" ;;
        esac
    fi
    if [ -z "$s" ]; then
        case $(st "$u") in
            inactive | failed) s=1; echo "save-ended files=$(f) exec=$(st pezated-exec.service) t=$(ts "$u")" >> "$w/order.txt" ;;
        esac
    fi
    [ -z "$e" ] || [ -z "$s" ] || exit 0
    sleep 0.02
    i=$((i + 1))
done
EOF
    systemctl stop pezate-test-dfb-order.service > /dev/null 2>&1 || true
    date +%s > "$DFB_W/order-since"
    printf '%s\n' "$1" > "$DFB_W/order-unit"
    systemd-run --quiet --collect --unit=pezate-test-dfb-order /bin/sh "$DFB_W/order.sh" "$DFB_W" "$1" ||
        infra "dfb: cannot start the order watcher"
    sleep 1
}

dfb_order_marks() {
    p=$1
    w=0
    while [ "$(cat "$DFB_W/order.txt" 2>/dev/null | wc -l)" -lt 2 ] && [ "$w" -lt 60 ]; do
        sleep 1
        w=$((w + 1))
    done
    cp "$DFB_W/order.txt" "$OUT/dfb-order-$ROUND.txt" 2>/dev/null || true
    first=$(head -n 1 "$DFB_W/order.txt" 2>/dev/null | cut -d' ' -f1)
    case $first in
        exec-ended) dfb_mark "$p" order:first=exec ;;
        save-ended) dfb_mark "$p" order:first=save ;;
        *) dfb_mark "$p" order:first=none ;;
    esac
    for what in exec save; do
        l=$(grep "^$what-ended " "$DFB_W/order.txt" 2>/dev/null | head -n 1)
        if [ -z "$l" ]; then
            dfb_mark "$p" "order:$what=not-ended"
            continue
        fi
        for kv in $l; do
            case $kv in
                files=* | save=* | exec=*) dfb_mark "$p" "order:$what:$(dfb_word "$kv")" ;;
            esac
        done
    done
    te=$(sed -n 's/^exec-ended .* t=\([0-9]*\)$/\1/p' "$DFB_W/order.txt" 2>/dev/null | head -n 1)
    tv=$(sed -n 's/^save-ended .* t=\([0-9]*\)$/\1/p' "$DFB_W/order.txt" 2>/dev/null | head -n 1)
    if [ -z "$te" ] || [ -z "$tv" ] || [ "$te" = 0 ] || [ "$tv" = 0 ]; then
        # A unit already unloaded (its file removed and systemd reloaded)
        # shows a timestamp of 0. Then both end times come from systemd's
        # own lines in the journal (systemd.journal-fields(7): UNIT=,
        # __MONOTONIC_TIMESTAMP): the first "Deactivated successfully",
        # "Failed with result" or "Stopped" line of each unit since the
        # watcher started (order:time-from=journal).
        jt=$(journalctl -o json --no-pager --since "@$(cat "$DFB_W/order-since" 2>/dev/null || echo 0)" _PID=1 2>/dev/null |
            python3 -I -c '
import json, re, sys
want = {"pezated-exec.service": "e", sys.argv[1]: "v"}
got = {}
pat = re.compile(r"(: Deactivated successfully|: Failed with result|^Stopped )")
for line in sys.stdin:
    try:
        j = json.loads(line)
    except ValueError:
        continue
    u = j.get("UNIT")
    m = j.get("MESSAGE")
    if u in want and want[u] not in got and isinstance(m, str) and pat.search(m):
        got[want[u]] = j.get("__MONOTONIC_TIMESTAMP", "0")
print("%s %s" % (got.get("e", "0"), got.get("v", "0")))' "$(cat "$DFB_W/order-unit" 2>/dev/null)")
        te=$(printf '%s\n' "$jt" | cut -d' ' -f1 | tr -cd '0-9')
        tv=$(printf '%s\n' "$jt" | cut -d' ' -f2 | tr -cd '0-9')
        dfb_mark "$p" order:time-from=journal
        echo "journal: exec=${te:-0} save=${tv:-0}" >> "$OUT/dfb-order-$ROUND.txt"
    else
        dfb_mark "$p" order:time-from=watcher
    fi
    if [ -z "$te" ] || [ -z "$tv" ] || [ "$te" = 0 ] || [ "$tv" = 0 ]; then
        dfb_mark "$p" order:by-time=unknown
    elif [ "$te" -lt "$tv" ]; then
        dfb_mark "$p" order:by-time=exec-first
    elif [ "$te" -gt "$tv" ]; then
        dfb_mark "$p" order:by-time=save-first
    else
        dfb_mark "$p" order:by-time=same
    fi
    echo "exec-minus-save-us=$((${te:-0} - ${tv:-0}))" >> "$OUT/dfb-order-$ROUND.txt"
}

# dfb_mid_during <phase> <kind>: the save held at the gate, then
# pezate upgraded or removed with apt-get.
dfb_mid_during() {
    p=$1
    k=$2
    observe phase "$p" state checked
    w=0
    while [ ! -s "$DFB_W/watch-stopped" ]; do
        [ ! -e "$DFB_W/watch-timeout" ] || break
        case $(plan_field state) in
            approved | awaiting_second | running | '') ;;
            *) break ;;
        esac
        [ "$w" -lt 600 ] || break
        sleep 1
        w=$((w + 1))
    done
    if [ ! -s "$DFB_W/watch-stopped" ]; then
        dfb_mark "$p" watch:stopped=no
        dfb_mark "$p" "mid:state=$(dfb_word "$(plan_field state)")"
        systemctl stop pezate-test-dfb-watch.service > /dev/null 2>&1 || true
        dfb_helper_marks "$p" save
        return 0
    fi
    u=$(cat "$DFB_W/watch-stopped")
    dfb_mark "$p" watch:stopped=yes
    dfb_mark "$p" "watch:result-at-stop=$(dfb_word "$(cat "$DFB_W/watch-result-at-stop" 2>/dev/null)")"
    dfb_mark "$p" "save:state-before=$(dfb_unit_state "$u")"
    # The test the prerm makes (systemctl(1): is-active takes patterns).
    rc=0
    systemctl is-active --quiet 'pezate-diffbackup-save@*.service' || rc=$?
    dfb_mark "$p" "save:is-active-pattern-rc=$rc"
    dfb_mark "$p" "plan:state-before=$(dfb_word "$(plan_field state)")"
    dfb_mark "$p" "busy-marker=$(dfb_word "$(head -c 32 /var/lib/pezate-exec/busy 2>/dev/null | tr ' ' '-')")"
    dfb_mark "$p" "pkg:a=$(dfb_word "$(installed_version scenario-diff-a)")"
    case $k in
        upgrade-during-save)
            dfb_pezate_upgrade "$p"
            ;;
        remove-during-save)
            # First a plain remove: the executor is active and its busy
            # marker says "busy running" (the save is step 0 of a
            # running plan), so the prerm refuses before it looks at
            # the save, and nothing is stopped.
            rc=0
            DEBIAN_FRONTEND=noninteractive timeout -k 10 600 apt-get remove -y pezate \
                > "$OUT/dfb-remove-plain-$ROUND.txt" 2>&1 < /dev/null || rc=$?
            dfb_mark "$p" "remove-plain:rc=$rc"
            dfb_yes "$p" remove-plain:busy-refused "$OUT/dfb-remove-plain-$ROUND.txt" \
                "pezate: not removing: the executor's marker says: busy running."
            a=$(dpkg-query -W -f='${db:Status-Abbrev}' pezate 2>/dev/null | tr -cd 'a-z') || a=""
            dfb_mark "$p" "remove-plain:pkg=${a:-none}"
            dfb_mark "$p" "remove-plain:exec=$(dfb_unit_state pezated-exec.service)"
            dfb_mark "$p" "remove-plain:save=$(dfb_unit_state "$u")"
            # Then removed anyway (PEZATE_FORCE_REMOVE=1): the prerm
            # stops the executor and then the save before the files go.
            dfb_order_start "$u"
            rc=0
            PEZATE_FORCE_REMOVE=1 DEBIAN_FRONTEND=noninteractive timeout -k 10 600 \
                apt-get remove -y pezate > "$OUT/dfb-remove-$ROUND.txt" 2>&1 < /dev/null || rc=$?
            dfb_mark "$p" "remove:rc=$rc"
            dfb_yes "$p" remove:force-text "$OUT/dfb-remove-$ROUND.txt" \
                "pezate: PEZATE_FORCE_REMOVE=1: removing although the executor's marker says: busy running"
            dfb_yes "$p" remove:refused-text "$OUT/dfb-remove-$ROUND.txt" "$DFB_PZ_REFUSED_TEXT"
            dfb_yes "$p" remove:busy-refused "$OUT/dfb-remove-$ROUND.txt" "pezate: not removing:"
            dfb_yes "$p" remove:stopped-text "$OUT/dfb-remove-$ROUND.txt" "$DFB_PZ_STOPPED_TEXT"
            dfb_yes "$p" remove:kept-line "$OUT/dfb-remove-$ROUND.txt" "$DFB_PZ_KEPT_TEXT"
            a=$(dpkg-query -W -f='${db:Status-Abbrev}' pezate 2>/dev/null | tr -cd 'a-z') || a=""
            dfb_mark "$p" "remove:pkg=${a:-none}"
            if [ -e "$DFB_HELPER" ]; then dfb_mark "$p" remove:helper=present; else dfb_mark "$p" remove:helper=absent; fi
            if [ -d "$DFB_STORE" ]; then dfb_mark "$p" remove:store=kept; else dfb_mark "$p" remove:store=gone; fi
            dfb_order_marks "$p"
            dfb_mark "$p" "exec:after=$(dfb_unit_state pezated-exec.service)"
            ;;
    esac
    dfb_mark "$p" "save:state-after=$(dfb_unit_state "$u")"
    r=$(systemctl show -p Result --value "$u" 2>/dev/null || true)
    dfb_mark "$p" "save:result-after=$(dfb_word "${r:-none}")"
    case $(dfb_unit_state "$u") in
        activating | active | deactivating)
            # Not stopped by the package: let it go on, so the case ends.
            : > "$DFB_GATE"
            dfb_mark "$p" save:continued-by-test
            ;;
    esac
    f=$DFB_RESULT_DIR/$PLAN_ID.save.result
    if [ -e "$f" ]; then
        dfb_mark "$p" save-result:after=present
        cp "$f" "$OUT/dfb-save-result-$ROUND.txt" 2>/dev/null || true
    else
        dfb_mark "$p" save-result:after=absent
    fi
    dfb_mark "$p" "pkg:a-after=$(dfb_word "$(installed_version scenario-diff-a)")"
    [ "$k" = upgrade-during-save ] || return 0
    # The executor stays stopped after the upgrade until a person starts it.
    sleep 20
    dfb_mark "$p" "exec:later=$(dfb_unit_state pezated-exec.service)"
    rc=0
    pezate status > "$OUT/dfb-status-exec-stopped-$ROUND.txt" 2>&1 || rc=$?
    dfb_yes "$p" status:executor-not-running "$OUT/dfb-status-exec-stopped-$ROUND.txt" "Executor: not running"
    n0=$(journalctl --no-pager -o cat -u "$u" 2>/dev/null | grep -c 'pezate-diffbackup code=' || true)
    systemctl start pezated-exec.service || infra "dfb: cannot start the executor by hand"
    dfb_mark "$p" "after-start:exec=$(dfb_unit_state pezated-exec.service)"
    w=0
    until pezate status > /dev/null 2>&1; do
        [ "$w" -lt 90 ] || infra "dfb: the executor did not answer after its start"
        sleep 3
        w=$((w + 3))
    done
    # Up to 120 s for the plan to leave approved and running.
    w=0
    while :; do
        s=$(plan_field state)
        case $s in
            approved | awaiting_second | running | '') ;;
            *) break ;;
        esac
        [ "$w" -lt 120 ] || break
        sleep 2
        w=$((w + 2))
    done
    dfb_mark "$p" "after-start:state=$(dfb_word "${s:-none}")"
    r=$(plan_field reason)
    dfb_mark "$p" "after-start:reason=$(dfb_word "${r:-none}")"
    dfb_mark "$p" "after-start:pkg:a=$(dfb_word "$(installed_version scenario-diff-a)")"
    n1=$(journalctl --no-pager -o cat -u "$u" 2>/dev/null | grep -c 'pezate-diffbackup code=' || true)
    dfb_mark "$p" "after-start:save-lines-added=$((n1 - n0))"
    record_status_warnings "$p" "dfb-status-after-start-$ROUND.json"
}

# dfb_remove_try <phase> <label> [force]: apt-get remove pezate (with
# PEZATE_FORCE_REMOVE=1 when force), and what it printed and left.
dfb_remove_try() {
    p=$1
    l=$2
    f=$OUT/dfb-$l-$ROUND.txt
    rc=0
    if [ "${3:-}" = force ]; then
        PEZATE_FORCE_REMOVE=1 DEBIAN_FRONTEND=noninteractive timeout -k 10 600 \
            apt-get remove -y pezate > "$f" 2>&1 < /dev/null || rc=$?
    else
        DEBIAN_FRONTEND=noninteractive timeout -k 10 600 \
            apt-get remove -y pezate > "$f" 2>&1 < /dev/null || rc=$?
    fi
    dfb_mark "$p" "$l:rc=$rc"
    dfb_yes "$p" "$l:restore-refused" "$f" "$DFB_PZ_RESTORE_REFUSED_TEXT"
    dfb_yes "$p" "$l:busy-refused" "$f" "$DFB_PZ_BUSY_TEXT"
    dfb_yes "$p" "$l:force-text" "$f" "pezate: PEZATE_FORCE_REMOVE=1: removing although the executor's marker says:"
    dfb_yes "$p" "$l:stopped-text" "$f" "$DFB_PZ_STOPPED_TEXT"
    if grep -qF -- "$DFB_PZ_RESTORE_REFUSED_TEXT" "$f" || grep -qF -- "$DFB_PZ_BUSY_TEXT" "$f"; then
        dfb_mark "$p" "$l:refused=yes"
    else
        dfb_mark "$p" "$l:refused=no"
    fi
    # The marker's answer the prerm quoted, if any ("busy rolling_back").
    a=$(sed -n "s/^pezate: .*the executor's marker says: \([a-z_]*\( [a-z_]*\)\{0,1\}\).*/\1/p" "$f" | head -n 1 | tr ' ' '-')
    [ -z "$a" ] || dfb_mark "$p" "$l:marker-said=$(dfb_word "$a")"
    # Debian Policy 6.6: a prerm that fails on remove is followed by
    # "postinst abort-remove"; its lines are recorded (fact).
    dfb_yes "$p" "$l:review-config-text" "$f" "pezate: review /etc/pezate/pezate.toml, then run: sudo pezate-config-apply"
    b=$(head -c 32 /var/lib/pezate-exec/busy 2>/dev/null | tr ' ' '-')
    dfb_mark "$p" "$l:busy-marker-after=$(dfb_word "${b:-none}")"
    a=$(dpkg-query -W -f='${db:Status-Abbrev}' pezate 2>/dev/null | tr -cd 'a-z') || a=""
    dfb_mark "$p" "$l:pkg=${a:-none}"
    dfb_mark "$p" "$l:exec=$(dfb_unit_state pezated-exec.service)"
    dfb_mark "$p" "$l:restore=$(dfb_unit_state "$u")"
    if [ -e "$DFB_HELPER" ]; then dfb_mark "$p" "$l:helper=present"; else dfb_mark "$p" "$l:helper=absent"; fi
}

# dfb_mid_restore <phase> <kind>: the diff backup's restore held at the
# gate (the plan's second check failed), then pezate removed or upgraded
# with apt-get; then the gate is opened and the restore goes on.
dfb_mid_restore() {
    p=$1
    k=$2
    observe phase "$p" state checked
    w=0
    while [ ! -s "$DFB_W/watch-stopped" ]; do
        [ ! -e "$DFB_W/watch-timeout" ] || break
        case $(plan_field state) in
            approved | awaiting_second | running | verifying | rolling_back | '') ;;
            *) break ;;
        esac
        [ "$w" -lt 900 ] || break
        sleep 1
        w=$((w + 1))
    done
    if [ ! -s "$DFB_W/watch-stopped" ]; then
        dfb_mark "$p" watch:stopped=no
        dfb_mark "$p" "mid:state=$(dfb_word "$(plan_field state)")"
        systemctl stop pezate-test-dfb-watch.service > /dev/null 2>&1 || true
        : > "$DFB_GATE"
        dfb_helper_marks "$p" save
        dfb_helper_marks "$p" restore
        return 0
    fi
    u=$(cat "$DFB_W/watch-stopped")
    dfb_mark "$p" watch:stopped=yes
    dfb_mark "$p" "restore:state-before=$(dfb_unit_state "$u")"
    dfb_mark "$p" "plan:state-before=$(dfb_word "$(plan_field state)")"
    dfb_mark "$p" "busy-marker=$(dfb_word "$(head -c 32 /var/lib/pezate-exec/busy 2>/dev/null | tr ' ' '-')")"
    dfb_mark "$p" "pkg:a=$(dfb_word "$(installed_version scenario-diff-a)")"
    dfb_helper_marks "$p" save
    dfb_mark "$p" "exec:before=$(dfb_unit_state pezated-exec.service)"
    case $k in
        remove-during-restore)
            # A plain remove, then PEZATE_FORCE_REMOVE=1: the prerm reads
            # the executor's busy marker first, then looks for a running
            # restore.
            dfb_remove_try "$p" remove-plain
            dfb_remove_try "$p" remove-force force
            ;;
        upgrade-during-restore)
            dfb_pezate_upgrade "$p"
            dfb_mark "$p" "restore:state-after-upgrade=$(dfb_unit_state "$u")"
            r=$(systemctl show -p Result --value "$u" 2>/dev/null || true)
            dfb_mark "$p" "restore:result-after-upgrade=$(dfb_word "${r:-none}")"
            ;;
    esac
    dfb_mark "$p" "plan:state-held=$(dfb_word "$(plan_field state)")"
    dfb_mark "$p" "pkg:a-held=$(dfb_word "$(installed_version scenario-diff-a)")"
    dfb_helper_marks "$p" restore
    # The gate opened: the restore goes on (if it still runs).
    : > "$DFB_GATE"
    dfb_mark "$p" restore:released
    w=0
    while :; do
        case $(dfb_unit_state "$u") in
            activating | active | deactivating | reloading) ;;
            *) break ;;
        esac
        [ "$w" -lt 300 ] || break
        sleep 1
        w=$((w + 1))
    done
    dfb_mark "$p" "restore:state-end=$(dfb_unit_state "$u")"
    r=$(systemctl show -p Result --value "$u" 2>/dev/null || true)
    dfb_mark "$p" "restore:result-end=$(dfb_word "${r:-none}")"
    dfb_mark "$p" "restore:waited=$([ "$w" -lt 300 ] && echo ended || echo still-running)"
}

phase_dfb_arm() {
    [ ! -e "$OUT/submit-refused" ] || return 0
    p=after_dfb_arm_$ROUND
    k=$(dfb_kind "$ROUND")
    observe phase "$p" state "$(plan_state)"
    case $k in
        upgrade-during-save | remove-during-save) dfb_watch_start "$p" save ;;
        remove-during-restore | upgrade-during-restore) dfb_watch_start "$p" restore ;;
        upgrade-before-save)
            # Before the approval: no save is running, so the package
            # stops nothing; the plan was made before the upgrade.
            dfb_pezate_upgrade "$p"
            ;;
    esac
    copy_logs
}

dfb_byhand_one() {
    # dfb_byhand_one <phase> <label> <file>: marks from the output file
    p=$1
    l=$2
    f=$3
    c=$(sed -n 's/.*pezate-diffbackup code=\([a-z0-9_]*\).*/\1/p' "$f" | head -n 1)
    dfb_mark "$p" "byhand:$l:code=${c:-none}"
    d=$(sed -n 's/.*pezate-diffbackup code=[a-z0-9_]* detail=\([a-z0-9_]*\).*/\1/p' "$f" | head -n 1)
    dfb_mark "$p" "byhand:$l:detail=${d:-none}"
    # The journal priority prefix (<3>, <6>) is for the journal only.
    if grep -q '<[0-9]>pezate-diffbackup' "$f"; then
        dfb_mark "$p" "byhand:$l:prefix=journal"
    else
        dfb_mark "$p" "byhand:$l:prefix=none"
    fi
    first=$(tr -d '\r' < "$f" | grep -v '^$' | head -n 1)
    if [ "$first" = "$DFB_NOTICE" ]; then dfb_mark "$p" "byhand:$l:notice-first=yes"; else dfb_mark "$p" "byhand:$l:notice-first=no"; fi
    last=$(tr -d '\r' < "$f" | grep -v '^$' | tail -n 1)
    case $last in
        "$DFB_REFUSED_HINT") dfb_mark "$p" "byhand:$l:last=refused" ;;
        "$DFB_STOPPED"*) dfb_mark "$p" "byhand:$l:last=incomplete" ;;
        "$DFB_ROLLED") dfb_mark "$p" "byhand:$l:last=rolled-back" ;;
        *) dfb_mark "$p" "byhand:$l:last=other" ;;
    esac
}

dfb_byhand() {
    p=$1
    rc=0
    env -u INVOCATION_ID "$DFB_HELPER" restore --by-hand "$PLAN_ID" < /dev/null \
        > "$OUT/dfb-byhand-notty.txt" 2>&1 || rc=$?
    dfb_mark "$p" "byhand:notty:rc=$rc"
    dfb_byhand_one "$p" notty "$OUT/dfb-byhand-notty.txt"
    rc=0
    systemd-run --quiet --wait --pipe --collect "$DFB_HELPER" restore --by-hand "$PLAN_ID" < /dev/null \
        > "$OUT/dfb-byhand-unit.txt" 2>&1 || rc=$?
    dfb_mark "$p" "byhand:unit:rc=$rc"
    dfb_byhand_one "$p" unit "$OUT/dfb-byhand-unit.txt"
    rc=0
    setpriv --reuid=65534 --regid=65534 --clear-groups env -u INVOCATION_ID \
        "$DFB_HELPER" restore --by-hand "$PLAN_ID" < /dev/null \
        > "$OUT/dfb-byhand-nonroot.txt" 2>&1 || rc=$?
    dfb_mark "$p" "byhand:nonroot:rc=$rc"
    dfb_byhand_one "$p" nonroot "$OUT/dfb-byhand-nonroot.txt"
    rc=0
    printf '' | script -qec "env -u INVOCATION_ID $DFB_HELPER restore --by-hand $PLAN_ID" /dev/null \
        > "$OUT/dfb-byhand-tty.txt" 2>&1 || rc=$?
    dfb_mark "$p" "byhand:tty:rc=$rc"
    dfb_byhand_one "$p" tty "$OUT/dfb-byhand-tty.txt"
    dfb_mark "$p" "byhand:pkg:a-after=$(dfb_word "$(installed_version scenario-diff-a)")"
}

dfb_close() {
    p=after_dfb_round_$ROUND
    k=$(dfb_kind "$ROUND")
    observe phase "$p" state checked
    dfb_mark "$p" "kind=$k"
    if [ -e "$OUT/submit-refused" ]; then dfb_mark "$p" round:submitted=no; else dfb_mark "$p" round:submitted=yes; fi
    s=$(plan_field state)
    dfb_mark "$p" "round:state=$(dfb_word "${s:-none}")"
    r=$(plan_field reason)
    dfb_mark "$p" "round:reason=$(dfb_word "${r:-none}")"
    dfb_host_marks "$p"
    if [ -d "$DFB_STORE/$PLAN_ID" ]; then dfb_mark "$p" store:plan-dir=yes; else dfb_mark "$p" store:plan-dir=no; fi
    ls -la "$DFB_STORE" > "$OUT/dfb-store-$ROUND.txt" 2>&1 || true
    dfb_helper_marks "$p" save
    dfb_helper_marks "$p" restore
    dfb_status_marks "$p"
    dfb_notify_marks "$p"
    dfb_audit_marks "$p"
    if [ -f "$OUT/approve.txt" ] && [ ! -e "$OUT/approve-refused" ]; then
        cp "$OUT/approve.txt" "$OUT/dfb-approve-$ROUND.txt"
        dfb_screen_marks "$p" approve "$OUT/dfb-approve-$ROUND.txt"
    fi
    journalctl --no-pager -o short-iso -u 'pezate-diffbackup-*' > "$OUT/dfb-helper-journal-$ROUND.txt" 2>&1 || true
    dfb_debug "$p"
}

# Undo what the round's setup changed.
dfb_undo() {
    p=$1
    systemctl stop pezate-test-dfb-watch.service pezate-test-dfb-order.service > /dev/null 2>&1 || true
    if [ -d "$DFB_GATE_DIR" ] || [ -d "$DFB_GATE_DIR_RESTORE" ]; then dfb_gate_remove; fi
    case $2 in
        missing-deb)
            dfb_publish_all
            install -m 0644 "$DFB_W/scenario-diff-a_1.0_all.deb" "$DFB_CACHE/" ||
                infra "dfb: cannot put the 1.0 .deb back"
            dfb_mark "$p" undo:missing-deb
            ;;
        sha1)
            li=$(dfb_list_inrelease)
            cp -p "$DFB_W/inrelease.orig" "/var/lib/apt/lists/$li" || infra "dfb: cannot put the InRelease back"
            dfb_mark "$p" undo:sha1
            ;;
        diverted)
            rc=0
            dpkg-divert --local --no-rename --divert /usr/bin/gpgv.test-diverted --remove /usr/bin/gpgv \
                > "$OUT/dfb-divert-remove.txt" 2>&1 || rc=$?
            dfb_mark "$p" "divert:remove-rc=$rc"
            if cmp -s /var/lib/dpkg/diversions "$DFB_W/diversions.orig"; then
                dfb_mark "$p" divert:restored=yes
            else
                dfb_mark "$p" divert:restored=no
            fi
            ;;
        gpgv-gw)
            chmod 0755 /usr/bin/gpgv
            dfb_mark "$p" "gpgv-mode:after=$(stat -c '%a' /usr/bin/gpgv)"
            ;;
        decline)
            if [ "$(plan_field state)" = pending ]; then
                rc=0
                pezate reject "$PLAN_ID" --reason "next scenario round" > "$OUT/dfb-reject-$ROUND.txt" 2>&1 || rc=$?
                dfb_mark "$p" "reject:rc=$rc"
            fi
            ;;
    esac
}

# Prepare the round's host state.
dfb_setup() {
    p=$1
    case $2 in
        stock-dracut) dfb_dracut_marks "$p" ;;
        upgrade-during-save | upgrade-before-save) dfb_pezate_publish "$p" ;;
        upgrade-during-restore) dfb_pezate_local "$p" ;;
        fixed-by-hand)
            # A person restores by hand what the refused restore left:
            # scenario-diff-a back to 1.0 with apt-get (its conffile was
            # not edited, so dpkg puts the 1.0 bytes back without asking).
            rc=0
            DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades \
                -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
                scenario-diff-a=1.0 > "$OUT/dfb-fix-by-hand.txt" 2>&1 || rc=$?
            dfb_mark "$p" "fix:rc=$rc"
            dfb_mark "$p" "fix:a=$(dfb_word "$(installed_version scenario-diff-a)")"
            dfb_mark "$p" "fix:conf:a=$(dfb_conf_label)"
            if systemctl is-active --quiet scenario-diff-a.service; then
                dfb_mark "$p" fix:unit:a=active
            else
                dfb_mark "$p" fix:unit:a=inactive
            fi
            ;;
        conf-edited)
            printf '# edited by the administrator for a scenario test\n' >> "$DFB_CONF" ||
                infra "dfb: cannot edit the conffile"
            sha256sum < "$DFB_CONF" | cut -c1-64 > "$OUT/dfb-conf-edited.sha"
            dfb_mark "$p" setup:conf-edited
            ;;
        missing-deb)
            dfb_publish "$DFB_W/scenario-diff-a_2.0_all.deb" "$DFB_W/scenario-diff-b_1.0_all.deb" \
                "$DFB_W/scenario-diff-b_1.1_all.deb"
            rm -f "$DFB_CACHE"/scenario-diff-a_1.0_*.deb
            # apt-cache would also show the installed 1.0 from dpkg's status.
            if cat /var/lib/apt/lists/_srv_pezate-test_diffbackup_*_Packages 2>/dev/null |
                awk '/^Package: /{p=$2} /^Version: /{if (p=="scenario-diff-a" && $2=="1.0") f=1} END{exit !f}'; then
                dfb_mark "$p" setup:lists-a-1.0=present
            else
                dfb_mark "$p" setup:lists-a-1.0=absent
            fi
            ;;
        sha1)
            li=$(dfb_list_inrelease)
            [ -n "$li" ] || infra "dfb: no InRelease of the repository in the lists"
            cp -p "/var/lib/apt/lists/$li" "$DFB_W/inrelease.orig"
            dfb_sign "$DFB_W/inrelease.sha1" --digest-algo SHA1 || infra "dfb: cannot sign with SHA1"
            st=$(gpgv --status-fd 1 --keyring "$DFB_APT_KEY" "$DFB_W/inrelease.sha1" 2>/dev/null |
                sed -n 's/^\[GNUPG:\] VALIDSIG \(.*\)$/\1/p' | awk '{print $8}')
            dfb_mark "$p" "sha1:validsig-hash=$(dfb_word "${st:-none}")"
            install -m 0644 "$DFB_W/inrelease.sha1" "/var/lib/apt/lists/$li" || infra "dfb: cannot place the SHA1 InRelease"
            dfb_mark "$p" setup:sha1-placed
            ;;
        diverted)
            cp -p /var/lib/dpkg/diversions "$DFB_W/diversions.orig"
            rc=0
            dpkg-divert --local --no-rename --divert /usr/bin/gpgv.test-diverted --add /usr/bin/gpgv \
                > "$OUT/dfb-divert-add.txt" 2>&1 || rc=$?
            dfb_mark "$p" "divert:add-rc=$rc"
            [ -x /usr/bin/gpgv ] && dfb_mark "$p" divert:gpgv-kept
            ;;
        gpgv-gw)
            chmod g+w /usr/bin/gpgv
            dfb_mark "$p" "gpgv-mode:set=$(stat -c '%a' /usr/bin/gpgv)"
            ;;
    esac
}

dfb_next_config() {
    p=$1
    f=$(conf_opt DFB_NEXT_CONFIG)
    [ -n "$f" ] || return 0
    dfb_config_put "$p" "$f" config:replaced
}

dfb_config_back() {
    dfb_config_put "$1" pezate.toml config:back
}

# dfb_config_put <phase> <file of the case> <marker>: the file becomes
# /etc/pezate/pezate.toml, pezate-config-apply runs and the executor
# restarts.
dfb_config_put() {
    p=$1
    f=$2
    [ -f "$CASE/$f" ] || infra "dfb: no $f in the case"
    install -m 0644 "$CASE/$f" /etc/pezate/pezate.toml
    /usr/sbin/pezate-config-apply > "$OUT/dfb-config-apply-${3#config:}.txt" 2>&1 || infra "dfb: pezate-config-apply failed"
    systemctl restart pezated-exec.service || infra "dfb: cannot restart the executor"
    w=0
    until pezate status > /dev/null 2>&1; do
        [ "$w" -lt 90 ] || infra "dfb: the executor did not answer after the restart"
        sleep 3
        w=$((w + 3))
    done
    dfb_mark "$p" "$3"
    record_status_warnings "$p" "dfb-status-config-${3#config:}.json"
}

phase_dfb_step() {
    st=$(tr -cd '0-9' < "$OUT/dfb-step" 2>/dev/null || true)
    st=${st:-0}
    n=$(dfb_rounds)
    if [ "$st" = 0 ]; then
        p=after_dfb_base
        observe phase "$p" state checked
        dfb_host_marks "$p"
        record_status_warnings "$p" dfb-status-base.json
        pezate status > "$OUT/dfb-status-base.txt" 2>&1 || true
        dfb_yes "$p" base:status-auto-restore-partial-line "$OUT/dfb-status-base.txt" \
            'Warning: auto_restore_partial: snapshot.backend = "diff-backup" restores only the upgraded packages and their configuration files, so approval.mode = "auto-low-risk" is not used: every procedure waits for a person, as with "manual".'
        dfb_yes "$p" base:status-chosen-line "$OUT/dfb-status-base.txt" \
            "Warning: diff_backup_chosen_over_snapshot: $DFB_SNAP"
        dfb_setup "$p" "$(dfb_kind 1)"
        exec_audit_lines > "$OUT/dfb-audit-n0"
        echo 1 > "$OUT/dfb-step"
        copy_logs
        return 0
    fi
    [ "$st" = "$ROUND" ] || infra "dfb: step $st after round $ROUND"
    dfb_close
    p=after_dfb_round_$ROUND
    k=$(dfb_kind "$ROUND")
    dfb_undo "$p" "$k"
    if [ "$ROUND" = "$n" ]; then
        [ "$(conf_opt DFB_BYHAND)" != yes ] || dfb_byhand "$p"
        copy_logs
        return 0
    fi
    # DFB_NEXT_CONFIG before round DFB_NEXT_CONFIG_ROUND (default the
    # last); with DFB_CONFIG_BACK=yes the case's pezate.toml again before
    # the round after it.
    nr=$(conf_opt DFB_NEXT_CONFIG_ROUND)
    case $nr in *[!0-9]*) infra "dfb: DFB_NEXT_CONFIG_ROUND is not a number" ;; esac
    nr=${nr:-$n}
    if [ "$((ROUND + 1))" = "$nr" ]; then
        dfb_next_config "$p"
    elif [ "$((ROUND + 1))" = "$((nr + 1))" ] && [ "$(conf_opt DFB_CONFIG_BACK)" = yes ]; then
        dfb_config_back "$p"
    fi
    # pezate pauses itself after a rollback; a person looked.
    rc=0
    pezate resume > "$OUT/dfb-resume-$ROUND.txt" 2>&1 || rc=$?
    dfb_mark "$p" "resume:rc=$rc"
    if [ "$rc" -ne 0 ]; then
        code=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/dfb-resume-$ROUND.txt" | head -n 1)
        dfb_mark "$p" "resume:refused:${code:-none}"
    fi
    nk=$(dfb_kind "$((ROUND + 1))")
    dfb_setup "$p" "$nk"
    rm -f "$OUT/submit-refused" "$OUT/approve-refused" "$OUT/hand-off-stored" "$OUT/plan-skipped" \
        "$OUT/approve.txt"
    exec_audit_lines > "$OUT/dfb-audit-n0"
    printf '%s\n' "$((ROUND + 1))" > "$OUT/round"
    echo "$((ROUND + 1))" > "$OUT/dfb-step"
    copy_logs
}
