# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh after lib/install_pezate_guest.sh (POSIX sh, set -eu;
# uses its gp_mark, gp_load, gp_pezate_installed and GP_* values, and
# guest.sh's observe, infra, copy_logs, installed_version, $OUT).
#
# The package's life after install-pezate-setup (k56), from the package
# scripts as packaging/README describes them ("Install order", "Removal
# and purge"): the accounts the postinst checks after systemd-sysusers,
# the marker the postrm leaves on "remove"
# (/var/lib/pezate-package/removed), which makes a reinstall after a
# remove enable and start the units as a first install does, and the one
# line a configure on the upgrade path prints when pezated-exec.service
# is not enabled. Written from Debian Policy 6.5 and 6.6 (the arguments
# dpkg passes to the maintainer scripts), deb-postinst(5), deb-prerm(5),
# deb-postrm(5), apt-get(8), dpkg(1), systemctl(1), useradd(8) and
# getent(1).
#
# apt-get install --reinstall of the installed version is an upgrade for
# the package scripts: dpkg runs "prerm upgrade <version>" and then
# "postinst configure <version>" (Debian Policy 6.5), so the postinst
# takes its upgrade path with one .deb, and no second version is needed.
#
# Each package operation (gl_cmd <label> ...) is run as root, with no
# terminal, and its output kept in lifecycle-<label>.txt. Markers:
#   <label>:rc=<n>                 exit status
#   <label>:notice-lines=<n>       lines exactly "pezate: pezated-exec.service
#                                  is not enabled, so no plan is applied; to
#                                  enable it: sudo systemctl enable --now
#                                  pezated-exec.service (if it is masked,
#                                  first: sudo systemctl unmask
#                                  pezated-exec.service)"
#   <label>:said:review-config     the first-install line "pezate: review
#                                  /etc/pezate/pezate.toml, then run: sudo
#                                  pezate-config-apply"
#   <label>:said:not-configuring   a line starting "pezate: not configuring:"
#   <label>:said:not-configuring-full   that line exactly as the postinst
#                                  writes it (GL_NOT_CONFIGURING)
#   <label>:said:marker-not-written   the postrm could not write the marker
#   <label>:said:marker-unknown    the prerm said "marker says: unknown"
#   <label>:problem-lines=<n>      lines of the account check ("pezate: the
#                                  user ...", "pezate: the group ...",
#                                  "pezate: the account ...",
#                                  "pezate: getent ...", "pezate: could not
#                                  list ...")
#   <label>:pezate-lines=<n>       all "pezate: " lines (recorded;
#                                  lifecycle-<label>-pezate-lines.txt)
#   <label>:script-error           dpkg said a package script failed
#   <label>:stat-error             a line from stat in the output
# The units (gl_units <label> <unit>...):
#   <label>:unit-enabled:<unit>=<systemctl is-enabled>
#   <label>:unit-active:<unit>=<systemctl is-active>
# The marker (gl_marker <label>):
#   <label>:marker-dir=present | absent | symlink | other
#   <label>:marker-dir-mode=<user>:<group>:<mode>
#   <label>:marker=present | absent | symlink | other
#   <label>:marker-mode=<user>:<group>:<mode>, <label>:marker-size=<bytes>
#   <label>:marker-has-version     the marker holds the setup's version
#   <label>:marker-exact-version   the marker is exactly that version and a newline
#                                  (its first 200 bytes in
#                                  lifecycle-<label>-marker.txt; recorded:
#                                  the -r2 packaging writes the removed
#                                  version into it)
# The package (gl_status <label>):
#   <label>:dpkg-status=<the three words of ${Status} joined by "-">,
#   or not-known when dpkg-query knows no pezate

GL_UNITS="pezated-exec.service pezate-fetch.timer pezate-notify.path pezate-notify.timer pezated-audit.path pezated-audit.timer pezate-scan.timer"
GL_USERS="pezate-exec pezate pezate-collect pezate-audit pezate-notify pezate-scan pezate-gpgv pezate-setup"
GL_DIR=/var/lib/pezate-package
GL_MARK=/var/lib/pezate-package/removed
GL_NOTICE='pezate: pezated-exec.service is not enabled, so no plan is applied; to enable it: sudo systemctl enable --now pezated-exec.service (if it is masked, first: sudo systemctl unmask pezated-exec.service)'
GL_REVIEW='pezate: review /etc/pezate/pezate.toml, then run: sudo pezate-config-apply'
GL_NOT_CONFIGURING="pezate: not configuring: users or groups with pezate's names already exist and are not as /usr/lib/sysusers.d/pezate.conf makes them (existing ones are kept as they are). Correct or remove them, then run: sudo dpkg --configure pezate"
GL_SETUP_SHELL='pezate: the user pezate-setup does not have the home / and the shell /usr/sbin/nologin'

# gl_said <label> <file>: the markers of the output above.
gl_said() {
    gsl=$1
    gsf=$2
    [ -f "$gsf" ] || return 0
    gn=$(grep -c -x -F -- "$GL_NOTICE" "$gsf" || true)
    gp_mark "$gsl:notice-lines=${gn:-0}"
    grep -q -x -F -- "$GL_REVIEW" "$gsf" && gp_mark "$gsl:said:review-config"
    grep -q '^pezate: not configuring:' "$gsf" && gp_mark "$gsl:said:not-configuring"
    grep -q -x -F -- "$GL_NOT_CONFIGURING" "$gsf" && gp_mark "$gsl:said:not-configuring-full"
    grep -q '^pezate: could not write /var/lib/pezate-package/removed' "$gsf" &&
        gp_mark "$gsl:said:marker-not-written"
    grep -q "marker says: unknown" "$gsf" && gp_mark "$gsl:said:marker-unknown"
    gn=$(grep -c -E '^pezate: (the (user|group|account) |getent |could not list )' "$gsf" || true)
    gp_mark "$gsl:problem-lines=${gn:-0}"
    grep '^pezate: ' "$gsf" > "$OUT/lifecycle-$gsl-pezate-lines.txt" 2> /dev/null || true
    gp_mark "$gsl:pezate-lines=$(wc -l < "$OUT/lifecycle-$gsl-pezate-lines.txt")"
    grep -q -E 'script (subprocess )?returned error|subprocess .*(pre|post)-(removal|installation) script' "$gsf" &&
        gp_mark "$gsl:script-error"
    grep -q -E '(^|[ :])stat: ' "$gsf" && gp_mark "$gsl:stat-error"
    return 0
}

# gl_cmd <label> <plain|force> <command>...: one package operation as
# root, no terminal, noninteractive; force adds PEZATE_FORCE_REMOVE=1.
# Sets GL_RC.
gl_cmd() {
    gcl=$1
    gcf=$2
    shift 2
    gco=$OUT/lifecycle-$gcl.txt
    grc=0
    if [ "$gcf" = force ]; then
        env DEBIAN_FRONTEND=noninteractive PEZATE_FORCE_REMOVE=1 timeout -k 10 600 "$@" \
            < /dev/null > "$gco" 2>&1 || grc=$?
    else
        env DEBIAN_FRONTEND=noninteractive timeout -k 10 600 "$@" \
            < /dev/null > "$gco" 2>&1 || grc=$?
    fi
    # apt runs dpkg under a pty: the maintainer scripts' lines end in CR LF.
    tr -d '\r' < "$gco" > "$gco.lf" && mv "$gco.lf" "$gco"
    gp_mark "$gcl:rc=$grc"
    GL_RC=$grc
    gl_said "$gcl" "$gco"
}

# gl_units <label> <unit>...: is-enabled and is-active of each; the
# is-enabled words, "<unit>=<word>" separated by spaces, in GL_LAST.
gl_units() {
    gul=$1
    shift
    GL_LAST=
    for gu in "$@"; do
        ge=$(systemctl is-enabled "$gu" 2> /dev/null || true)
        case $ge in '' | *[!a-z-]*) ge=unknown ;; esac
        gp_mark "$gul:unit-enabled:$gu=$ge"
        GL_LAST="$GL_LAST $gu=$ge"
        ga=$(systemctl is-active "$gu" 2> /dev/null || true)
        case $ga in '' | *[!a-z-]*) ga=unknown ;; esac
        gp_mark "$gul:unit-active:$gu=$ga"
    done
}

# gl_marker <label>: the postrm's marker and its directory.
gl_marker() {
    if [ -L "$GL_DIR" ]; then
        gp_mark "$1:marker-dir=symlink"
    elif [ -d "$GL_DIR" ]; then
        gp_mark "$1:marker-dir=present"
        gp_mark "$1:marker-dir-mode=$(stat -c '%U:%G:%a' "$GL_DIR")"
    elif [ -e "$GL_DIR" ]; then
        gp_mark "$1:marker-dir=other"
    else
        gp_mark "$1:marker-dir=absent"
    fi
    if [ -L "$GL_MARK" ]; then
        gp_mark "$1:marker=symlink"
    elif [ -f "$GL_MARK" ]; then
        gp_mark "$1:marker=present"
        gp_mark "$1:marker-mode=$(stat -c '%U:%G:%a' "$GL_MARK")"
        gp_mark "$1:marker-size=$(stat -c '%s' "$GL_MARK")"
        head -c 200 "$GL_MARK" > "$OUT/lifecycle-$1-marker.txt" 2> /dev/null || true
        grep -q -F -- "$GP_VERSION" "$OUT/lifecycle-$1-marker.txt" && gp_mark "$1:marker-has-version"
        [ "$(cat "$OUT/lifecycle-$1-marker.txt")" = "$GP_VERSION" ] &&
            [ "$(stat -c '%s' "$GL_MARK")" = "$(( ${#GP_VERSION} + 1 ))" ] &&
            gp_mark "$1:marker-exact-version"
    elif [ -e "$GL_MARK" ]; then
        gp_mark "$1:marker=other"
    else
        gp_mark "$1:marker=absent"
    fi
}

# gl_status <label>: dpkg's status of pezate.
gl_status() {
    gs=$(dpkg-query -W -f '${Status}' pezate 2> /dev/null || true)
    gs=$(printf '%s' "$gs" | tr ' ' '-')
    case $gs in '') gs=not-known ;; *[!a-z-]*) gs=other ;; esac
    gp_mark "$1:dpkg-status=$gs"
}

# gl_version <label>: the installed version is the one of the setup.
gl_version() {
    if [ "$(installed_version pezate)" = "$GP_VERSION" ]; then
        gp_mark "$1:version-same"
    else
        gp_mark "$1:version-other"
    fi
}

# gl_wait_exec <label>: waits (at most 60 s) for pezate status to answer;
# <label>:exec-answer=yes | no (recorded). The executor writes its busy
# marker at its start, so the prerm's check has something to read.
gl_wait_exec() {
    gi=0
    while [ "$gi" -lt 30 ] && ! timeout -k 5 20 pezate status --json > /dev/null 2>&1; do
        sleep 2
        gi=$((gi + 1))
    done
    if [ "$gi" -lt 30 ]; then gp_mark "$1:exec-answer=yes"; else gp_mark "$1:exec-answer=no"; fi
}

# gl_remove <label> <remove|purge>: apt-get remove or purge; only if the
# prerm refuses (and pezate is still installed), again with
# PEZATE_FORCE_REMOVE=1 as <label>-force, and <label>:refused.
gl_remove() {
    gl_cmd "$1" plain apt-get "$2" -y pezate
    if gp_pezate_installed && grep -q '^pezate: not removing' "$OUT/lifecycle-$1.txt"; then
        gp_mark "$1:refused"
        gl_cmd "$1-force" force apt-get "$2" -y pezate
    fi
    if gp_pezate_installed; then
        gp_mark "$1:installed-after=yes"
    else
        gp_mark "$1:installed-after=no"
    fi
}

# gl_stat_facts: recorded only. stat:kind=gnu | uutils | other from the
# first line of stat --version (lifecycle-stat-version.txt), and whether
# stat -c %.9Y prints seconds, a dot and nine digits and stat -c %s a
# plain number (stat:mtime-form=ok | other, stat:size-form=ok | other),
# the forms the prerm compares.
gl_stat_facts() {
    stat --version 2>&1 | head -n 1 > "$OUT/lifecycle-stat-version.txt" || true
    case $(cat "$OUT/lifecycle-stat-version.txt") in
        *GNU\ coreutils*) gp_mark stat:kind=gnu ;;
        *uutils*) gp_mark stat:kind=uutils ;;
        *) gp_mark stat:kind=other ;;
    esac
    gv=$(stat -c %.9Y -- /var/lib/dpkg/status 2> /dev/null || true)
    printf 'mtime=%s\n' "$gv" | head -c 100 > "$OUT/lifecycle-stat-forms.txt"
    gs=${gv%.*}
    gn=${gv#*.}
    gf=other
    if [ "$gs.$gn" = "$gv" ] && [ "${#gn}" -eq 9 ]; then
        case $gs$gn in '' | *[!0-9]*) ;; *) gf=ok ;; esac
    fi
    gp_mark "stat:mtime-form=$gf"
    gv=$(stat -c %s -- /var/lib/dpkg/status 2> /dev/null || true)
    printf '\nsize=%s\n' "$gv" | head -c 100 >> "$OUT/lifecycle-stat-forms.txt"
    case $gv in '' | *[!0-9]*) gp_mark stat:size-form=other ;; *) gp_mark stat:size-form=ok ;; esac
}

# gl_system_id <id>: a plain decimal from 100 to 999, the system range
# of Debian Policy 9.2.2 and of login.defs(5) as Debian and Ubuntu ship
# it (SYS_UID_MAX 999).
gl_system_id() {
    case $1 in '' | 0* | *[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 4 ] && [ "$1" -ge 100 ] && [ "$1" -le 999 ]
}

# gl_accounts: the accounts after a configure that went through, read
# with getent, in this phase:
#   account:<user>=absent
#   account:<user>:uid-system | uid-other, account:<user>:gid-system | gid-other
#   account:<user>:own-group | other-primary-group
#   account:<user>:shell-nologin | shell-other
#   account:pezate-setup:home=<home>, account:pezate-setup:shell=<shell>
#   group:<user>:members=<members> | none | other
#   account:<user>:other-groups=none | <n>   groups other than its own
#                                  that list it (pezate in pezate-collect
#                                  is not counted)
#   group:pezate-admin:gid-system | gid-other | absent
gl_accounts() {
    getent group > "$OUT/lifecycle-groups.txt" 2> /dev/null || true
    for gu in $GL_USERS; do
        if ! gpw=$(getent passwd "$gu"); then
            gp_mark "account:$gu=absent"
            continue
        fi
        IFS=: read -r _gn _gp guid ggid _gg ghome gshell <<EOF
$gpw
EOF
        if gl_system_id "$guid"; then gp_mark "account:$gu:uid-system"; else gp_mark "account:$gu:uid-other"; fi
        if gl_system_id "$ggid"; then gp_mark "account:$gu:gid-system"; else gp_mark "account:$gu:gid-other"; fi
        case $gshell in
            /usr/sbin/nologin | /sbin/nologin) gp_mark "account:$gu:shell-nologin" ;;
            *) gp_mark "account:$gu:shell-other" ;;
        esac
        if [ "$gu" = pezate-setup ]; then
            gx=$ghome
            case $gx in '' | *[!A-Za-z0-9/._-]*) gx=other ;; esac
            gp_mark "account:$gu:home=$gx"
            gx=$gshell
            case $gx in '' | *[!A-Za-z0-9/._-]*) gx=other ;; esac
            gp_mark "account:$gu:shell=$gx"
        fi
        if ggr=$(getent group "$gu"); then
            IFS=: read -r ggn _ggp gggid gmem <<EOF
$ggr
EOF
            if [ "$ggn" = "$gu" ] && [ "$gggid" = "$ggid" ]; then
                gp_mark "account:$gu:own-group"
            else
                gp_mark "account:$gu:other-primary-group"
            fi
            case $gmem in '') gmem=none ;; *[!a-z0-9,._-]*) gmem=other ;; esac
            gp_mark "group:$gu:members=$gmem"
        else
            gp_mark "account:$gu:other-primary-group"
        fi
        gn=$(awk -F: -v u="$gu" '
            $1 != u && !($1 == "pezate-collect" && u == "pezate") {
                m = split($4, a, ",")
                for (i = 1; i <= m; i++) if (a[i] == u) { n++; break }
            }
            END { print n + 0 }' "$OUT/lifecycle-groups.txt")
        if [ "$gn" = 0 ]; then gp_mark "account:$gu:other-groups=none"; else gp_mark "account:$gu:other-groups=$gn"; fi
    done
    if ggr=$(getent group pezate-admin); then
        IFS=: read -r _ggn _ggp gggid _gmem <<EOF
$ggr
EOF
        if gl_system_id "$gggid"; then gp_mark group:pezate-admin:gid-system; else gp_mark group:pezate-admin:gid-other; fi
    else
        gp_mark group:pezate-admin:absent
    fi
}

# Phase install-pezate-lifecycle (after_install_pezate_lifecycle), after
# install-pezate-install (pezate installed by install_pezate.sh, the
# test repository in /etc/apt), in this order; markers as above:
#   1 first             the units after the first install (10 s after),
#                       the marker absent, and the accounts (gl_accounts);
#                       first:* from the script's output
#                       (install-pezate-install.txt, CR removed into
#                       lifecycle-first-install-lf.txt) is recorded only
#   2 disable:rc        systemctl disable --now pezated-exec.service
#     reinstall-disabled   apt-get install --reinstall -y pezate: the
#                       upgrade path (version-same, notice-lines, units
#                       of pezated-exec.service and pezate-fetch.timer
#                       5 s after, the marker)
#     enable:rc, enable:exec-answer   systemctl enable --now
#                       pezated-exec.service
#     reinstall-enabled    the same reinstall with the executor enabled
#     restart:rc, restart:exec-answer   systemctl restart
#                       pezated-exec.service, so that the executor writes
#                       its busy marker again after the configure removed
#                       it (else the prerm would answer unknown and refuse)
#   3 remove            apt-get remove -y pezate (gl_remove), dpkg's
#                       status, the marker, the two units (recorded)
#   3b (-r2) tamper     chmod 0755 /var/lib/pezate-package (the marker
#                       counts only in a root:root 0700 directory that is
#                       not a symlink), then reinstall-tampered (apt-get
#                       install -y pezate=<version>): the upgrade path, the
#                       seven units 10 s after, the marker; then the
#                       directory is removed by root (tamper-reset:dir-left)
#                       and remove-again (gl_remove) leaves a fresh marker;
#                       tamper:skipped when there was no marker directory
#   4 reinstall-removed  apt-get install -y pezate=<version>: version,
#                       the seven units 10 s after, and
#                       reinstall-removed:units-as-first when every
#                       is-enabled word is the one of step 1; the marker,
#                       dpkg's status
#   5 purge             apt-get purge -y pezate (gl_remove) from the
#                       installed package (dpkg runs the postrm with
#                       "remove" and then "purge", Debian Policy 6.6):
#                       the marker, dpkg's status, and recorded only what
#                       is left: purge:left:<path> | purge:gone:<path>,
#                       purge:user-left:<user>, purge:group-left:pezate-admin,
#                       purge:cron-deny-has-setup
# and gl_stat_facts first (recorded only).
phase_install_pezate_lifecycle() {
    GP_PHASE=after_install_pezate_lifecycle
    observe phase "$GP_PHASE" state checked
    gp_load
    gp_pezate_installed || infra "pezate is not installed after install-pezate-install"
    gl_stat_facts

    # 1
    sleep 10
    gl_units first $GL_UNITS
    GL_FIRST=$GL_LAST
    gl_marker first
    gl_accounts
    # apt ran dpkg under a pty there too: drop the CR of CR LF (as
    # gl_cmd does) in a copy, so that the exact-line markers can match.
    gfi=$OUT/lifecycle-first-install-lf.txt
    if [ -f "$OUT/install-pezate-install.txt" ]; then
        tr -d '\r' < "$OUT/install-pezate-install.txt" > "$gfi.tmp" && mv "$gfi.tmp" "$gfi"
    fi
    gl_said first "$gfi"

    # 2
    grc=0
    systemctl disable --now pezated-exec.service > "$OUT/lifecycle-disable.txt" 2>&1 || grc=$?
    gp_mark "disable:rc=$grc"
    gl_cmd reinstall-disabled plain apt-get install --reinstall -y pezate
    gl_version reinstall-disabled
    sleep 5
    gl_units reinstall-disabled pezated-exec.service pezate-fetch.timer
    gl_marker reinstall-disabled
    gl_status reinstall-disabled
    grc=0
    systemctl enable --now pezated-exec.service > "$OUT/lifecycle-enable.txt" 2>&1 || grc=$?
    gp_mark "enable:rc=$grc"
    gl_wait_exec enable
    gl_cmd reinstall-enabled plain apt-get install --reinstall -y pezate
    gl_version reinstall-enabled
    sleep 5
    gl_units reinstall-enabled pezated-exec.service pezate-fetch.timer
    gl_marker reinstall-enabled
    grc=0
    systemctl restart pezated-exec.service > "$OUT/lifecycle-restart.txt" 2>&1 || grc=$?
    gp_mark "restart:rc=$grc"
    gl_wait_exec restart

    # 3
    gl_remove remove remove
    gl_status remove
    gl_marker remove
    gl_units remove pezated-exec.service pezate-fetch.timer

    # 3b (-r2 packaging): the marker counts only in a directory that is
    # root:root 0700 and not a symlink. Mode 0755 here: the reinstall
    # must take the upgrade path and leave the units disabled.
    if gp_pezate_installed || [ ! -d "$GL_DIR" ] || [ -L "$GL_DIR" ]; then
        gp_mark tamper:skipped
    else
        chmod 0755 "$GL_DIR" || infra "cannot chmod $GL_DIR"
        gl_marker tamper
        gl_cmd reinstall-tampered plain apt-get install -y "pezate=$GP_VERSION"
        gl_version reinstall-tampered
        sleep 10
        gl_units reinstall-tampered $GL_UNITS
        gl_marker reinstall-tampered
        gl_status reinstall-tampered
        # Back to a plain remove for step 4: the directory as the test
        # left it is taken away by root (recorded).
        if [ -e "$GL_DIR" ] || [ -L "$GL_DIR" ]; then
            gp_mark tamper-reset:dir-left
            rm -rf -- "$GL_DIR"
        fi
        gl_remove remove-again remove
        gl_status remove-again
        gl_marker remove-again
    fi

    # 4
    if gp_pezate_installed; then
        gp_mark reinstall-removed:skipped-still-installed
    else
        gl_cmd reinstall-removed plain apt-get install -y "pezate=$GP_VERSION"
        gl_version reinstall-removed
        sleep 10
        gl_units reinstall-removed $GL_UNITS
        [ "$GL_LAST" != "$GL_FIRST" ] || gp_mark reinstall-removed:units-as-first
        gl_marker reinstall-removed
        gl_status reinstall-removed
        gl_wait_exec reinstall-removed
    fi

    # 5
    if gp_pezate_installed; then
        gl_remove purge purge
    else
        gp_mark purge:skipped-not-installed
    fi
    gl_status purge
    gl_marker purge
    for gx in /etc/pezate /etc/pezate/pezate.toml /var/log/pezate-exec /var/lib/pezate-exec \
        /var/lib/pezate /var/lib/pezate-collect /var/lib/pezate-hold /var/lib/pezate-runner \
        /var/lib/pezate-diffbackup /var/lib/pezate-audit /var/lib/pezate-scan /run/pezate-exec \
        /usr/lib/sysusers.d/pezate.conf /etc/polkit-1/rules.d/50-pezate.rules; do
        if [ -e "$gx" ] || [ -L "$gx" ]; then gp_mark "purge:left:$gx"; else gp_mark "purge:gone:$gx"; fi
    done
    for gu in $GL_USERS; do
        getent passwd "$gu" > /dev/null 2>&1 && gp_mark "purge:user-left:$gu"
    done
    getent group pezate-admin > /dev/null 2>&1 && gp_mark purge:group-left:pezate-admin
    grep -qx pezate-setup /etc/cron.deny 2> /dev/null && gp_mark purge:cron-deny-has-setup
    copy_logs
}

# Phase install-pezate-accounts (after_install_pezate_accounts), right
# after install-pezate-setup (pezate not installed, no pezate account):
# pezate-setup is made first as a system user with its own group, the
# home / and the shell /bin/bash (only the shell differs from the
# sysusers.d line), then the setup's pezate .deb is installed with
# apt-get as root. systemd-sysusers keeps the existing user, the
# postinst's check refuses it and the configure fails. Markers (with
# gl_said's under the label accounts, from lifecycle-accounts.txt):
#   accounts:precreated            useradd made the user
#   accounts:rc=<n> (apt-get's exit status), accounts:install-failed (not 0)
#   accounts:said:setup-home-shell the line GL_SETUP_SHELL, exactly
#   accounts:named:<name>          each account a problem line names;
#                                  accounts:named-other for any but
#                                  pezate-setup
#   accounts:dpkg-status=<..>, accounts:installed-ok | accounts:not-installed-ok
#   accounts:unit-enabled:<unit>=.., accounts:unit-active:<unit>=..
#   accounts:socket-present:<name> /run/pezate-exec/<name>/<name>.sock is a socket
#   accounts:run-dir=present | absent   /run/pezate-exec (recorded)
#   accounts:setup-shell-kept      pezate-setup still has /bin/bash
#   accounts:cron-deny-has-setup   /etc/cron.deny lists pezate-setup
#   accounts:marker-dir=.., accounts:marker=..
# Then the shell is corrected (usermod --shell /usr/sbin/nologin) and
# dpkg --configure pezate is run, as the refusal says: label fixed, its
# dpkg status, and the seven units 10 s after. The package was never
# configured, so the postinst gets no version and takes the first-install
# path (deb-postinst(5)). Last, for the -r2 packaging, a user whose
# primary group is a pezate group (see the end of the function).
phase_install_pezate_accounts() {
    GP_PHASE=after_install_pezate_accounts
    observe phase "$GP_PHASE" state checked
    gp_load
    ! gp_pezate_installed || infra "pezate is installed before install-pezate-accounts"
    ! getent passwd pezate-setup > /dev/null 2>&1 || infra "the user pezate-setup exists before the test made it"
    ! getent group pezate-setup > /dev/null 2>&1 || infra "the group pezate-setup exists before the test made it"
    useradd --system --user-group --no-create-home --home-dir / --shell /bin/bash \
        --comment "made before pezate by the scenario" pezate-setup > "$OUT/accounts-useradd.txt" 2>&1 ||
        infra "cannot add the user pezate-setup"
    gp_mark accounts:precreated
    getent passwd pezate-setup > "$OUT/accounts-precreated.txt" 2>&1 || true
    gdeb=
    for f in "$GP_SRV"/pezate/pool/main/*.deb; do
        [ -f "$f" ] || continue
        [ "$(dpkg-deb -f "$f" Package)" = pezate ] || continue
        [ "$(dpkg-deb -f "$f" Version)" = "$GP_VERSION" ] || continue
        gdeb=$f
    done
    [ -n "$gdeb" ] || infra "the setup's pezate .deb is not in the test repository"

    gl_cmd accounts plain apt-get install -y "$gdeb"
    [ "$GL_RC" = 0 ] || gp_mark accounts:install-failed
    grep -q -x -F -- "$GL_SETUP_SHELL" "$OUT/lifecycle-accounts.txt" && gp_mark accounts:said:setup-home-shell
    for gx in $(sed -n -E 's/^pezate: the (user|group) ([A-Za-z0-9._-]+) .*/\2/p' "$OUT/lifecycle-accounts.txt" | sort -u); do
        gp_mark "accounts:named:$gx"
        [ "$gx" = pezate-setup ] || gp_mark accounts:named-other
    done
    gl_status accounts
    if gp_pezate_installed; then gp_mark accounts:installed-ok; else gp_mark accounts:not-installed-ok; fi
    gl_units accounts $GL_UNITS
    for gx in admin plan audit; do
        [ -S "/run/pezate-exec/$gx/$gx.sock" ] && gp_mark "accounts:socket-present:$gx"
    done
    if [ -e /run/pezate-exec ]; then gp_mark accounts:run-dir=present; else gp_mark accounts:run-dir=absent; fi
    [ "$(getent passwd pezate-setup | cut -d: -f7)" = /bin/bash ] && gp_mark accounts:setup-shell-kept
    grep -qx pezate-setup /etc/cron.deny 2> /dev/null && gp_mark accounts:cron-deny-has-setup
    gl_marker accounts

    usermod --shell /usr/sbin/nologin pezate-setup > "$OUT/accounts-usermod.txt" 2>&1 ||
        infra "cannot correct the shell of pezate-setup"
    gl_cmd fixed plain dpkg --configure pezate
    gl_status fixed
    sleep 10
    gl_units fixed $GL_UNITS
    gl_marker fixed

    # (-r2 packaging) Every configure also refuses a user, other than
    # the one of that name, whose primary group (getent passwd, field 4)
    # is a pezate group. An unrelated system user with the primary group
    # pezate-notify, then the same .deb again (apt-get install
    # --reinstall: the upgrade path of the configure). Markers (with
    # gl_said's under the label primary): primary:precreated,
    # primary:install-failed, primary:intruder-named (a "pezate: " line
    # names pzt-primary), primary:dpkg-status, the seven units (recorded).
    # Then the user is deleted and dpkg --configure pezate runs again
    # (label primary-fixed, its dpkg status).
    if gp_pezate_installed && getent group pezate-notify > /dev/null 2>&1; then
        useradd --system --no-create-home --home-dir / --shell /usr/sbin/nologin --gid pezate-notify \
            --comment "unrelated user by the scenario" pzt-primary > "$OUT/primary-useradd.txt" 2>&1 ||
            infra "cannot add the user pzt-primary"
        gp_mark primary:precreated
        gl_cmd primary plain apt-get install --reinstall -y "$gdeb"
        [ "$GL_RC" = 0 ] || gp_mark primary:install-failed
        grep '^pezate: ' "$OUT/lifecycle-primary.txt" 2> /dev/null | grep -q -F pzt-primary &&
            gp_mark primary:intruder-named
        gl_status primary
        gl_units primary $GL_UNITS
        userdel pzt-primary > "$OUT/primary-userdel.txt" 2>&1 || infra "cannot delete the user pzt-primary"
        if gp_pezate_installed; then
            gp_mark primary-fixed:skipped-installed
        else
            gl_cmd primary-fixed plain dpkg --configure pezate
            gl_status primary-fixed
        fi
    else
        gp_mark primary:skipped
    fi
    copy_logs
}
