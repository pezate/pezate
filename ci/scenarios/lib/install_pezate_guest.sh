# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, copy_logs, installed_version, $OUT, $BASE and $LIB).
#
# install_pezate.sh end to end (k25), on the bare OS image with no outside
# network. The real repository and key do not exist in a test, so the
# setup phase makes stand-ins inside this disposable VM only:
#   - throw-away OpenPGP keys in an empty GNUPGHOME (primary key only,
#     as the script requires; and, to be refused, one with a subkey, an
#     expired one, a revoked one and a file with two keys);
#   - a signed apt repository in the dists/ layout (the suite
#     install_pezate.sh picks for this release: noble on Ubuntu 24.04,
#     resolute on 26.04, bookworm on Debian 12, trixie on Debian 13;
#     component main, amd64) with the pezate .deb from dist/ and two
#     synthetic packages: one with the name of an installed package of
#     the image and a higher version (epoch 99), one with a new name;
#     plus a copy signed by another key and a copy with no Release;
#   - an HTTPS server on 127.0.0.1:443 (lib/install_pezate_serve.py) for the
#     host name repo.pezate.test (/etc/hosts), with a certificate from a
#     throw-away CA added to the VM's trust store (update-ca-certificates);
#   - an ordinary user, pzt-getpz, who may run /bin/sh through sudo
#     without a password (every call logged on one line);
#   - copies of lib/install-pezate-copy.sh (the same bytes as
#     packaging/install_pezate.sh, test_install_pezate_copy.py) with the five
#     release values filled in for each run (the published targets are
#     all four, so the script goes on on each release, except in the
#     copy "unpublished", which publishes ubuntu24.04 only).
# The image's own apt sources (the unreachable archive) are moved aside
# first, because install_pezate.sh runs apt-get update --error-on=any and
# stops on an error of any source; the run other-source-error puts them
# back once to see exactly that.
#
# Each run of the script (gp_run <label> ...) is as the user, in a new
# session with no terminal (setsid), in a clean environment, and records
# in the phase:
#   <label>:exit=<n>                 the script's exit status
#   <label>:sudo-calls=<n>           sudo calls it made (COMMAND= lines)
#   <label>:etc-apt-unchanged | <label>:etc-apt-changed
#   <label>:etc-apt:added=<path>, :removed=<path>, :changed=<path>,
#   <label>:etc-apt:added-count=<n>  what changed under /etc/apt
#   <label>:files-absent | <label>:left:<path>   the three files
#   <label>:pezate-installed | <label>:pezate-not-installed
#   <label>:private-dir-removed | <label>:private-dir-left
#   <label>:root-dir-removed | <label>:root-dir-left   root's copy under
#                                    /run (/run/install-pezate-root.*)
#   <label>:said:<what>              fixed sentences of the script (below,
#                                    gp_said)
#   <label>:apt-said:<what>          lines of apt-get it passed on
#   <label>:test-lists=<n>           files of the test hosts under
#                                    /var/lib/apt/lists (recorded only)
#   <label>:https-requests=<n>, <label>:key-requests=<n>,
#   <label>:https-other-path         requests to the server during the run
# When sudo writes no log of its own (sudo:logfile-refused or
# sudo:logfile-not-written in the setup phase), <label>:sudo-calls=unknown.
# Output in install-pezate-<label>.txt, sudo's log in sudo-<label>.txt, the
# requests in https-<label>.txt, the /etc/apt changes in
# etc-apt-<label>.txt, the wall time in install-pezate-<label>-seconds.txt.

GP_HOST=repo.pezate.test
GP_SRV=/srv/pezate-get
GP_W=$BASE/install-pezate
GP_USER=pzt-getpz
GP_SUDO_LOG=$BASE/install-pezate-sudo.log
GP_ACCESS=$BASE/install-pezate-access.log
GP_ASIDE=$BASE/install-pezate-apt-aside
GP_UNIT=pezate-scenario-https
GP_KEYRING=/etc/apt/keyrings/pezate.gpg
GP_SOURCES=/etc/apt/sources.list.d/pezate.sources
GP_PREFS=/etc/apt/preferences.d/pezate
GP_FILES="$GP_KEYRING $GP_SOURCES $GP_PREFS"
# The release value "version" is the script's own version, not the
# package's (apt installs the newest pezate in the repository); a value
# other than the .deb's shows which one is installed.
GP_SCRIPT_VERSION=0.0.0~script1
# The published targets of every filled copy but "unpublished": all
# four, so that the script goes on to the repository on each release.
GP_ALL_TARGETS="deb12 deb13 ubuntu24.04 ubuntu26.04"

gp_mark() { observe phase "$GP_PHASE" path-present "$1"; }

# gp_os: the release of this system from os-release(5), read line by
# line and never sourced, and what install_pezate.sh picks for it (the
# same four as suite_for_os there and packaging/deb-target.sh): sets
# GP_OS_ID, GP_OS_VERSION, GP_SUITE and GP_TARGET (both empty on any
# other release), and GP_ARCHIVE_KEYRING, an archive keyring file of the
# image, for the unreachable extra source of the setup phase.
gp_os() {
    gof=/etc/os-release
    [ -r "$gof" ] || gof=/usr/lib/os-release
    [ -r "$gof" ] || infra "no os-release"
    GP_OS_ID=
    GP_OS_VERSION=
    while IFS= read -r gx || [ -n "$gx" ]; do
        case $gx in
            ID=*) GP_OS_ID=$(printf '%s' "${gx#ID=}" | tr -d "\"'") ;;
            VERSION_ID=*) GP_OS_VERSION=$(printf '%s' "${gx#VERSION_ID=}" | tr -d "\"'") ;;
        esac
    done < "$gof"
    case $GP_OS_ID in '' | *[!a-z0-9._-]*) GP_OS_ID=other ;; esac
    case $GP_OS_VERSION in '' | *[!a-z0-9._-]*) GP_OS_VERSION=other ;; esac
    case "$GP_OS_ID $GP_OS_VERSION" in
        "debian 12") GP_SUITE=bookworm GP_TARGET=deb12 ;;
        "debian 13") GP_SUITE=trixie GP_TARGET=deb13 ;;
        "ubuntu 24.04") GP_SUITE=noble GP_TARGET=ubuntu24.04 ;;
        "ubuntu 26.04") GP_SUITE=resolute GP_TARGET=ubuntu26.04 ;;
        *) GP_SUITE= GP_TARGET= ;;
    esac
    case $GP_OS_ID in
        debian) GP_ARCHIVE_KEYRING=/usr/share/keyrings/debian-archive-keyring.gpg ;;
        *) GP_ARCHIVE_KEYRING=/usr/share/keyrings/ubuntu-archive-keyring.gpg ;;
    esac
}

# gp_has_target <version>: the version ends in -1~<GP_TARGET>.<N>, the
# release version packaging/deb-release-version.sh gives for this
# release (a test build's version names no release).
gp_has_target() {
    [ -n "$GP_TARGET" ] || return 1
    case $1 in *-1~"$GP_TARGET".*) ;; *) return 1 ;; esac
    gn=${1##*-1~"$GP_TARGET".}
    case $gn in '' | *[!0-9]*) return 1 ;; esac
    return 0
}

# gp_os_facts: facts of the image in after_install_pezate_setup, recorded
# and not judged by any case:
#   os:id=<ID>, os:version=<VERSION_ID>, os:suite=<suite> | os:suite-none
#   boot:uptime-at-setup=<s>      whole seconds since the kernel started
#                                 when this phase began (the runner had
#                                 waited for ssh and copied the files)
#   boot:systemd-finished=<s>     the manager's FinishTimestampMonotonic
#                                 in whole seconds (start-up jobs done);
#                                 boot:systemd-unfinished when it is 0
#                                 (systemd-analyze time in boot-time.txt)
#   systemd-version:<n>           the number on the first line of
#                                 systemctl --version (systemd-version.txt)
#   sudo:path=<path>              readlink -f of the sudo on PATH
#   sudo:kind=sudo | sudo-rs | other   from the first line of
#                                 sudo --version (sudo-version.txt;
#                                 the first lines of sudo -V in
#                                 sudo-V.txt)
gp_os_facts() {
    gp_mark "os:id=$GP_OS_ID"
    gp_mark "os:version=$GP_OS_VERSION"
    if [ -n "$GP_SUITE" ]; then gp_mark "os:suite=$GP_SUITE"; else gp_mark os:suite-none; fi
    gx=$(cut -d' ' -f1 /proc/uptime 2> /dev/null || true)
    gx=${gx%%.*}
    case $gx in '' | *[!0-9]*) gx=unknown ;; esac
    gp_mark "boot:uptime-at-setup=$gx"
    gx=$(systemctl show -p FinishTimestampMonotonic --value 2> /dev/null || true)
    case $gx in
        '' | *[!0-9]*) gp_mark boot:systemd-finished=unknown ;;
        0) gp_mark boot:systemd-unfinished ;;
        *) gp_mark "boot:systemd-finished=$((gx / 1000000))" ;;
    esac
    systemd-analyze time > "$OUT/boot-time.txt" 2>&1 || true
    systemctl --version 2>&1 | head -n 1 > "$OUT/systemd-version.txt" || true
    gx=$(awk '{ print $2; exit }' "$OUT/systemd-version.txt")
    case $gx in '' | *[!0-9]*) gx=unknown ;; esac
    gp_mark "systemd-version:$gx"
    gx=$(command -v sudo 2> /dev/null || true)
    if [ -n "$gx" ]; then
        gx=$(readlink -f "$gx" 2> /dev/null || true)
        case $gx in '' | *[!A-Za-z0-9._/+-]*) gx=other ;; esac
        gp_mark "sudo:path=$gx"
        sudo --version 2>&1 | head -n 1 > "$OUT/sudo-version.txt" || true
        sudo -V 2>&1 | head -n 3 > "$OUT/sudo-V.txt" || true
        case $(cat "$OUT/sudo-version.txt") in
            "Sudo version "*) gp_mark sudo:kind=sudo ;;
            sudo-rs*) gp_mark sudo:kind=sudo-rs ;;
            *) gp_mark sudo:kind=other ;;
        esac
    else
        gp_mark sudo:path=none
    fi
    [ "$GP_OS_ID" != debian ] || gp_debian_keyring_facts
}

# gp_debian_keyring_facts (Debian only, recorded): the archive keyring
# files and package, and the keys of debian-archive-keyring.gpg, in
# debian-keyring.txt:
#   debian-keyring:gpg-file=present | absent
#   debian-keyring:security-uid    a user id of that file names Security
gp_debian_keyring_facts() {
    gk=/usr/share/keyrings/debian-archive-keyring.gpg
    gf=$OUT/debian-keyring.txt
    {
        echo '# ls -l /usr/share/keyrings/ (debian)'
        ls -l /usr/share/keyrings/ 2>&1 | grep -i debian
        echo '# dpkg -s debian-archive-keyring'
        dpkg -s debian-archive-keyring 2>&1 | grep -E '^(Version|Status)'
    } > "$gf" 2>&1 || true
    if [ -f "$gk" ]; then
        gp_mark debian-keyring:gpg-file=present
        gh=$(mktemp -d)
        {
            echo "# keys of $gk (type:keyid:created:expires:uid)"
            gpg --homedir "$gh" --no-default-keyring --keyring "$gk" --list-keys --with-colons 2> /dev/null |
                grep -E '^(pub|uid)' | cut -d: -f1,5,6,7,10
        } >> "$gf" 2>&1 || true
        rm -rf "$gh"
        grep -q -i '^uid:.*security' "$gf" && gp_mark debian-keyring:security-uid
    else
        gp_mark debian-keyring:gpg-file=absent
        { echo '# dpkg -L debian-archive-keyring'; dpkg -L debian-archive-keyring 2>&1; } >> "$gf" || true
    fi
    return 0
}

gp_gpg() { GNUPGHOME=$GP_W/gnupg gpg --batch --quiet "$@"; }

# gp_fpr <uid>: the fingerprint of the primary key with that user id.
gp_fpr() {
    gp_gpg --with-colons --list-keys "=$1" | awk -F: '$1 == "fpr" { print $10; exit }'
}

# gp_key_facts <name> <file>: what install_pezate.sh will see of a key file,
# with the same gpg command against an empty home (gpg --show-keys
# --with-colons; GnuPG DETAILS: field 2 of "pub" is the validity).
# Markers key-validity:<name>=<v> and key-records:<name>=<record types>.
gp_key_facts() {
    gk=$(mktemp -d "$GP_W/show.XXXXXX")
    chmod 0700 "$gk"
    gpg --homedir "$gk" --batch --no-autostart --show-keys --with-colons "$2" \
        > "$OUT/key-colons-$1.txt" 2> "$OUT/key-colons-$1.err" || true
    rm -rf "$gk"
    v=$(awk -F: '$1 == "pub" { print $2; exit }' "$OUT/key-colons-$1.txt")
    case $v in *[!a-z-]*) v=other ;; esac
    gp_mark "key-validity:$1=${v:-empty}"
    recs=$(awk -F: '{ print $1 }' "$OUT/key-colons-$1.txt" | tr -cd 'a-z\n' | paste -sd . -)
    gp_mark "key-records:$1=${recs:-none}"
}

# gp_deb <dir> <name> <version> <arch>: a synthetic package with one file.
gp_deb() {
    gd=$GP_W/build/$2
    rm -rf "$gd"
    install -d -m 0755 "$gd/DEBIAN" "$gd/usr/share/pezate-scenario-$2"
    printf '%s\n' "$3" > "$gd/usr/share/pezate-scenario-$2/version"
    {
        echo "Package: $2"
        echo "Version: $3"
        echo "Architecture: $4"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$gd/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$gd" "$1/$2_$(printf '%s' "$3" | tr ':' '_')_$4.deb" \
        > /dev/null || infra "cannot build synthetic package $2"
}

# gp_repo <dir> <signing fpr|none>: index <dir>/pool into the dists/
# layout and sign the Release as InRelease (none: no Release at all).
gp_repo() {
    gr=$1
    install -d -m 0755 "$gr/dists/$GP_SUITE/main/binary-amd64"
    (
        cd "$gr"
        apt-ftparchive packages pool > "dists/$GP_SUITE/main/binary-amd64/Packages"
    ) || infra "cannot index $gr"
    [ "$2" != none ] || return 0
    (
        cd "$gr"
        # Written outside dists/, so the Release does not list itself.
        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin=pezate-scenario \
            -o APT::FTPArchive::Release::Label=pezate-scenario \
            -o APT::FTPArchive::Release::Suite="$GP_SUITE" \
            -o APT::FTPArchive::Release::Codename="$GP_SUITE" \
            -o APT::FTPArchive::Release::Components=main \
            -o APT::FTPArchive::Release::Architectures=amd64 \
            release "dists/$GP_SUITE" > "$GP_W/Release.tmp"
    ) || infra "cannot write the Release of $gr"
    mv "$GP_W/Release.tmp" "$gr/dists/$GP_SUITE/Release"
    gp_gpg --yes --local-user "$2" --clearsign -o "$gr/dists/$GP_SUITE/InRelease" "$gr/dists/$GP_SUITE/Release" ||
        infra "cannot sign $gr"
}

# gp_fill <name> <fingerprint> <repository URL> <key URL> [<published
# targets>]: a copy of the script with the release values filled in, in
# the user's home. The published targets default to GP_ALL_TARGETS.
gp_fill() {
    gf=$GP_HOME/install-pezate-$1.sh
    sed -e "s|@PEZATE_VERSION@|$GP_SCRIPT_VERSION|" \
        -e "s|@PEZATE_KEY_FINGERPRINT@|$2|" \
        -e "s|@PEZATE_REPO_URL@|$3|" \
        -e "s|@PEZATE_KEY_URL@|$4|" \
        -e "s|@PEZATE_PUBLISHED_TARGETS@|${5:-$GP_ALL_TARGETS}|" \
        "$LIB/install-pezate-copy.sh" > "$gf" || infra "cannot fill install_pezate.sh"
    ! grep -q '@PEZATE_' "$gf" || infra "a release value is left in $gf"
    chown "$GP_USER:$GP_USER" "$gf"
    chmod 0644 "$gf"
}

# The state of /etc/apt: every path with its mode, owner and content
# hash (or link target), one per line.
gp_etc_apt() {
    python3 -I - "$1" <<'PY'
import hashlib, os, stat, sys
out = []
for d, dirs, files in os.walk("/etc/apt"):
    for n in dirs + files:
        p = os.path.join(d, n)
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            v = "link:" + os.readlink(p)
        elif stat.S_ISREG(st.st_mode):
            with open(p, "rb") as f:
                v = "file:" + hashlib.sha256(f.read()).hexdigest()
        elif stat.S_ISDIR(st.st_mode):
            v = "dir"
        else:
            v = "other"
        out.append("%s\t%o\t%d:%d\t%s" % (p, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, v))
with open(sys.argv[1], "w") as f:
    f.write("\n".join(sorted(out)) + "\n")
PY
}

# gp_etc_apt_diff <before> <after>: added=, removed=, changed= lines.
gp_etc_apt_diff() {
    python3 -I - "$1" "$2" <<'PY'
import sys
def load(p):
    d = {}
    with open(p) as f:
        for line in f:
            k, _, v = line.rstrip("\n").partition("\t")
            if k:
                d[k] = v
    return d
a, b = load(sys.argv[1]), load(sys.argv[2])
for k in sorted(set(b) - set(a)):
    print("added=" + k)
for k in sorted(set(a) - set(b)):
    print("removed=" + k)
for k in sorted(set(a) & set(b)):
    if a[k] != b[k]:
        print("changed=" + k)
PY
}

# gp_said <label> <output>: the script's fixed sentences, and apt's.
gp_said() {
    while IFS='|' read -r gk gs; do
        if grep -qF -- "$gs" "$2"; then gp_mark "$1:said:$gk"; fi
    done <<'EOF'
unfilled|this copy has unfilled release values
no-terminal|no terminal (/dev/tty) to ask on
wrong-fingerprint|but this script expects
key-download-failed|could not download the repository key
key-subkey|holds a 'sub' record
key-count|primary keys; expected exactly one
key-not-usable|the repository key is not usable (gpg validity
symlink|is a symbolic link; install_pezate.sh does not replace it
other-content|exists with other content than install_pezate.sh would write
changed-before-sudo|a file changed between the check and sudo
root-changed|changed between the check and sudo; nothing was placed
update-error|apt-get update reported an error
install-failed|apt-get install pezate failed
root-step-failed|sudo or the root step failed
next-steps|Next: run pezate in a terminal as your normal user.
fingerprint-confirmed|as written in this script
unpublished-ub24-only|this release is published for Ubuntu 24.04 only;
unpublished-no-package|for which this release has no package. Nothing was changed.
EOF
    n=$(grep -cF 'is already there with the same content; kept.' "$2" || true)
    gp_mark "$1:said:kept=${n:-0}"
    grep -q '^E: Failed to fetch' "$2" && gp_mark "$1:apt-said:E-failed-to-fetch"
    grep -q '^W: Failed to fetch' "$2" && gp_mark "$1:apt-said:W-failed-to-fetch"
    grep -q 'does not have a Release file' "$2" && gp_mark "$1:apt-said:no-release-file"
    grep -q 'is not signed' "$2" && gp_mark "$1:apt-said:not-signed"
    grep -q 'NO_PUBKEY' "$2" && gp_mark "$1:apt-said:no-pubkey"
    grep -q 'GPG error' "$2" && gp_mark "$1:apt-said:gpg-error"
    return 0
}

# gp_run <label> <script name> [args]: one run of a filled copy.
gp_run() {
    gl=$1
    gs=$GP_HOME/install-pezate-$2.sh
    shift 2
    [ -f "$gs" ] || infra "no filled script $gs"
    gp_etc_apt "$GP_W/etc-apt-before-$gl.txt"
    rm -f "$GP_SUDO_LOG"
    ga0=$(wc -l < "$GP_ACCESS")
    gt0=$(date +%s)
    grc=0
    timeout -k 10 900 setsid -w runuser -u "$GP_USER" -- env -i HOME="$GP_HOME" USER="$GP_USER" \
        LOGNAME="$GP_USER" SHELL=/bin/sh LANG=C.UTF-8 \
        PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        sh "$gs" "$@" < /dev/null > "$OUT/install-pezate-$gl.txt" 2>&1 || grc=$?
    gt1=$(date +%s)
    printf '%s\n' "$((gt1 - gt0))" > "$OUT/install-pezate-$gl-seconds.txt"
    gp_mark "$gl:exit=$grc"
    if [ -f "$GP_SUDO_LOG" ]; then cp "$GP_SUDO_LOG" "$OUT/sudo-$gl.txt"; else : > "$OUT/sudo-$gl.txt"; fi
    gn=$(grep -c 'COMMAND=' "$OUT/sudo-$gl.txt" || true)
    if [ "$GP_SUDO_LOGGED" = no ]; then
        gp_mark "$gl:sudo-calls=unknown"
    else
        gp_mark "$gl:sudo-calls=${gn:-0}"
    fi
    gn=$(grep -c -E 'command not allowed|password is required|a terminal is required' "$OUT/sudo-$gl.txt" || true)
    [ "${gn:-0}" -eq 0 ] || gp_mark "$gl:sudo-refused=$gn"

    gp_etc_apt "$GP_W/etc-apt-after-$gl.txt"
    gp_etc_apt_diff "$GP_W/etc-apt-before-$gl.txt" "$GP_W/etc-apt-after-$gl.txt" > "$OUT/etc-apt-$gl.txt"
    if [ -s "$OUT/etc-apt-$gl.txt" ]; then
        gp_mark "$gl:etc-apt-changed"
        while IFS= read -r gx; do gp_mark "$gl:etc-apt:$gx"; done < "$OUT/etc-apt-$gl.txt"
    else
        gp_mark "$gl:etc-apt-unchanged"
    fi
    gn=$(grep -c '^added=' "$OUT/etc-apt-$gl.txt" || true)
    gp_mark "$gl:etc-apt:added-count=${gn:-0}"

    gleft=no
    for gx in $GP_FILES; do
        if [ -e "$gx" ] || [ -L "$gx" ]; then gp_mark "$gl:left:$gx"; gleft=yes; fi
    done
    [ "$gleft" = yes ] || gp_mark "$gl:files-absent"
    if dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed'; then
        gp_mark "$gl:pezate-installed"
    else
        gp_mark "$gl:pezate-not-installed"
    fi
    if ls -d /tmp/install-pezate.* > "$OUT/install-pezate-$gl-left.txt" 2> /dev/null; then
        gp_mark "$gl:private-dir-left"
        rm -rf /tmp/install-pezate.*
    else
        gp_mark "$gl:private-dir-removed"
    fi
    if ls -d /run/install-pezate-root.* > "$OUT/install-pezate-$gl-root-left.txt" 2> /dev/null; then
        gp_mark "$gl:root-dir-left"
        rm -rf /run/install-pezate-root.*
    else
        gp_mark "$gl:root-dir-removed"
    fi
    gp_said "$gl" "$OUT/install-pezate-$gl.txt"
    gn=$(ls /var/lib/apt/lists | grep -c -e "^${GP_HOST}_" -e '^norepo\.pezate\.test_' || true)
    gp_mark "$gl:test-lists=${gn:-0}"
    ls /var/lib/apt/lists | grep -e "^${GP_HOST}_" -e '^norepo\.pezate\.test_' > "$OUT/apt-lists-$gl.txt" || true
    sed -n "$((ga0 + 1)),\$p" "$GP_ACCESS" > "$OUT/https-$gl.txt"
    gp_mark "$gl:https-requests=$(wc -l < "$OUT/https-$gl.txt")"
    gn=$(grep -c -E '^GET /(pezate-archive-key\.(asc|gpg)|keys/[a-z-]+\.asc) ' "$OUT/https-$gl.txt" || true)
    gp_mark "$gl:key-requests=${gn:-0}"
    if grep -v -E '^GET /(pezate-archive-key\.(asc|gpg)|keys/[a-z-]+\.asc|pezate(-badsig|-norelease)?/(dists|pool)/[A-Za-z0-9._+~%/-]+) [0-9]+$' \
        "$OUT/https-$gl.txt" > "$OUT/https-$gl-other.txt"; then
        gp_mark "$gl:https-other-path"
    fi
    GP_RC=$grc
}

# gp_clean_start <label>: a run of the refused phase starts with none of
# the three files and pezate not installed (else the earlier run broke
# the machine for this one).
gp_clean_start() {
    for gx in $GP_FILES; do
        if [ -e "$gx" ] || [ -L "$gx" ]; then infra "$gx is there before the run $1"; fi
    done
    ! dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed' ||
        infra "pezate is installed before the run $1"
}

# gp_load: the values the setup phase saved.
gp_load() {
    [ -f "$GP_W/values" ] || infra "the install-pezate-setup phase did not run"
    GP_VERSION=$(sed -n 's/^version=//p' "$GP_W/values")
    GP_FPR=$(sed -n 's/^fpr=//p' "$GP_W/values")
    GP_SHADOW=$(sed -n 's/^shadow=//p' "$GP_W/values")
    GP_SUDO_LOGGED=$(sed -n 's/^sudolog=//p' "$GP_W/values")
    gp_os
    GP_HOME=$(getent passwd "$GP_USER" | cut -d: -f6)
    [ -n "$GP_VERSION" ] && [ -n "$GP_FPR" ] && [ -d "$GP_HOME" ] || infra "the saved install-pezate values are incomplete"
    systemctl is-active --quiet "$GP_UNIT" || infra "the test HTTPS server is not running"
}

# Markers in after_install_pezate_setup:
#   install-pezate:ready
#   apt-version:<version>          first line of apt-get --version
#   image-sources:moved-aside=<n>  the image's own source files moved aside
#   apt-error-on:clean-rc=<n>      apt-get update --error-on=any with no
#                                  source at all (0: the option is accepted)
#   apt-error-on:broken-plain-rc=<n>   apt-get update with one extra source
#                                  whose host does not resolve
#   apt-error-on:broken-any-rc=<n>     the same with --error-on=any
#   apt-error-on:broken-any-E-line     ... and apt printed it as E:
#   key-validity:<name>=<v>, key-records:<name>=<types>   (gp_key_facts)
#   shadow:<package>               the installed package the repository
#                                  offers a synthetic epoch-99 version of
#   deb:target=<target>            DEB_TARGET in scenario.env: the .deb
#                                  taken from dist/ is the release package
#                                  for this release (gp_has_target)
#   sudo:env-marker-dropped | sudo:env-marker-kept | sudo:env-marker-unknown
#                                  whether PEZATE_TEST_MARKER=1 in the
#                                  user's environment reached the root
#                                  shell through the sudo rule (recorded)
#   sudo:logfile-refused, sudo:logfile-not-written   sudo keeps no log of
#                                  the user's calls (the runs then record
#                                  <label>:sudo-calls=unknown)
#   and the facts of gp_os_facts (recorded only)
phase_install_pezate_setup() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    GP_PHASE=after_install_pezate_setup
    observe phase "$GP_PHASE" state checked
    gp_os
    gp_os_facts
    [ -n "$GP_SUITE" ] ||
        blocked "install_pezate.sh has no suite for ID=$GP_OS_ID VERSION_ID=$GP_OS_VERSION"
    for t in curl gpg gpg-agent sudo visudo openssl update-ca-certificates apt-ftparchive dpkg-deb \
        runuser setsid timeout systemd-run python3 cmp; do
        command -v "$t" > /dev/null 2>&1 || blocked "$t is not in the image"
    done
    # DEB_TARGET (the cases on the other releases): take the release
    # package for this release from dist/, which may hold all four.
    GP_DEB_TARGET=$(conf_opt DEB_TARGET)
    if [ -n "$GP_DEB_TARGET" ] && [ "$GP_DEB_TARGET" != "$GP_TARGET" ]; then
        infra "DEB_TARGET=$GP_DEB_TARGET, but this image is ID=$GP_OS_ID VERSION_ID=$GP_OS_VERSION ($GP_TARGET)"
    fi
    gdeb=
    for f in "$BASE"/dist/*.deb; do
        [ -f "$f" ] || continue
        [ "$(dpkg-deb -f "$f" Package)" = pezate ] || continue
        if [ -n "$GP_DEB_TARGET" ] && ! gp_has_target "$(dpkg-deb -f "$f" Version)"; then continue; fi
        gdeb=$f
    done
    if [ -z "$gdeb" ] && [ -n "$GP_DEB_TARGET" ]; then
        blocked "no release .deb for $GP_DEB_TARGET in dist/ (version <upstream>-1~$GP_DEB_TARGET.<N>: packaging/build-release-deb.sh with PEZATE_DEB_TARGET=$GP_DEB_TARGET)"
    fi
    [ -n "$gdeb" ] || blocked "no pezate .deb in dist/"
    [ -z "$GP_DEB_TARGET" ] || gp_mark "deb:target=$GP_DEB_TARGET"
    GP_VERSION=$(dpkg-deb -f "$gdeb" Version)
    case $GP_VERSION in '' | *[!0-9A-Za-z.+~-]*) infra "unexpected pezate version: $GP_VERSION" ;; esac
    printf '%s\n' "$GP_VERSION" > "$OUT/deb-version.txt"
    [ "$(dpkg-deb -f "$gdeb" Architecture)" = amd64 ] || blocked "the pezate .deb is not amd64"
    ! dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed' ||
        infra "pezate is installed in the image already"
    rm -rf "$GP_W" "$GP_SRV" "$GP_ASIDE"
    install -d -m 0700 "$GP_W" "$GP_W/gnupg" "$GP_W/tls"
    install -d -m 0755 "$GP_W/build" "$GP_SRV"

    apt-get --version 2>&1 | head -n 1 > "$OUT/apt-version.txt" || true
    gv=$(awk '{ print $2; exit }' "$OUT/apt-version.txt")
    case $gv in *[!0-9A-Za-z.+~-]*) gv=other ;; esac
    gp_mark "apt-version:${gv:-unknown}"

    # The image's own sources point at the archive, which this VM cannot
    # reach: move them aside (sources.list only when it has a line in use).
    install -d -m 0700 "$GP_ASIDE"
    gn=0
    for f in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
        [ -f "$f" ] || continue
        mv "$f" "$GP_ASIDE/" || infra "cannot move $f aside"
        gn=$((gn + 1))
        echo "$f" >> "$OUT/image-sources-aside.txt"
    done
    if [ -f /etc/apt/sources.list ] && grep -qv -e '^[[:space:]]*#' -e '^[[:space:]]*$' /etc/apt/sources.list; then
        mv /etc/apt/sources.list "$GP_ASIDE/sources.list" || infra "cannot move sources.list aside"
        gn=$((gn + 1))
        echo /etc/apt/sources.list >> "$OUT/image-sources-aside.txt"
    fi
    gp_mark "image-sources:moved-aside=$gn"

    # apt-get update --error-on=any, by hand: with no source, then with
    # one extra source whose host does not resolve, without and with it.
    grc=0
    apt-get update --error-on=any > "$OUT/apt-error-on-clean.txt" 2>&1 || grc=$?
    gp_mark "apt-error-on:clean-rc=$grc"
    printf 'Types: deb\nURIs: https://unreachable.pezate.test/x\nSuites: %s\nComponents: main\nSigned-By: %s\n' \
        "$GP_SUITE" "$GP_ARCHIVE_KEYRING" > /etc/apt/sources.list.d/pezate-scenario-broken.sources
    grc=0
    apt-get update > "$OUT/apt-error-on-broken-plain.txt" 2>&1 || grc=$?
    gp_mark "apt-error-on:broken-plain-rc=$grc"
    grc=0
    apt-get update --error-on=any > "$OUT/apt-error-on-broken-any.txt" 2>&1 || grc=$?
    gp_mark "apt-error-on:broken-any-rc=$grc"
    grep -q '^E: Failed to fetch' "$OUT/apt-error-on-broken-any.txt" && gp_mark apt-error-on:broken-any-E-line
    grep -q '^W: Failed to fetch' "$OUT/apt-error-on-broken-plain.txt" && gp_mark apt-error-on:broken-plain-W-line
    rm -f /etc/apt/sources.list.d/pezate-scenario-broken.sources
    apt-get update > "$OUT/apt-update-empty.txt" 2>&1 || infra "apt-get update with no source failed"

    # TLS: a throw-away CA, trusted by this VM only, and a certificate
    # for the test host.
    gt=$GP_W/tls
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' \
        "$GP_HOST" > "$gt/leaf.ext"
    {
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 \
            -subj "/CN=pezate scenario throw-away CA" -keyout "$gt/ca.key" -out "$gt/ca.crt" \
            -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign &&
            openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
                -subj "/CN=$GP_HOST" -keyout "$gt/srv.key" -out "$gt/srv.csr" &&
            openssl x509 -req -in "$gt/srv.csr" -CA "$gt/ca.crt" -CAkey "$gt/ca.key" -CAcreateserial \
                -days 3 -extfile "$gt/leaf.ext" -out "$gt/srv.crt"
    } > "$OUT/tls-make.txt" 2>&1 || infra "cannot make the test certificates"
    install -m 0644 "$gt/ca.crt" /usr/local/share/ca-certificates/pezate-scenario-throwaway-ca.crt
    update-ca-certificates > "$OUT/update-ca-certificates.txt" 2>&1 || infra "update-ca-certificates failed"
    grep -q "[[:space:]]$GP_HOST\$" /etc/hosts || printf '127.0.0.1 %s\n' "$GP_HOST" >> /etc/hosts

    # Keys. Each is made with only a primary key (usage sign), except the
    # one given an encryption subkey on purpose.
    for gu in main other subkey expired revoked; do
        if [ "$gu" = expired ]; then
            # Made in 2020 with one day of validity: expired now.
            gp_gpg --passphrase '' --faked-system-time 20200101T000000 \
                --quick-gen-key "pezate scenario $gu key" ed25519 sign 1d ||
                infra "cannot make the $gu key"
        else
            gp_gpg --passphrase '' --quick-gen-key "pezate scenario $gu key" ed25519 sign never ||
                infra "cannot make the $gu key"
        fi
    done
    GP_FPR=$(gp_fpr "pezate scenario main key")
    gother=$(gp_fpr "pezate scenario other key")
    gsub=$(gp_fpr "pezate scenario subkey key")
    gexp=$(gp_fpr "pezate scenario expired key")
    grev=$(gp_fpr "pezate scenario revoked key")
    for gx in "$GP_FPR" "$gother" "$gsub" "$gexp" "$grev"; do
        case $gx in *[!0-9A-F]* | '') infra "a test key has no fingerprint" ;; esac
        [ ${#gx} -eq 40 ] || infra "a test key's fingerprint is not 40 hex digits"
    done
    gp_gpg --passphrase '' --quick-add-key "$gsub" cv25519 encr never || infra "cannot add the subkey"
    # gpg keeps a revocation certificate for each new key in
    # openpgp-revocs.d, its armor line behind a ":" so it is not imported
    # by accident (gpg(1)); take the ":" away and import it.
    sed 's/^:-----BEGIN/-----BEGIN/' "$GP_W/gnupg/openpgp-revocs.d/$grev.rev" > "$GP_W/revoke.asc" ||
        infra "no revocation certificate for the revoked key"
    gp_gpg --import "$GP_W/revoke.asc" > "$OUT/revoke-import.txt" 2>&1 || infra "cannot revoke the revoked key"
    install -d -m 0755 "$GP_SRV/keys"
    gp_gpg --yes --armor --export -o "$GP_SRV/pezate-archive-key.asc" "$GP_FPR"
    gp_gpg --yes --export -o "$GP_SRV/pezate-archive-key.gpg" "$GP_FPR"
    gp_gpg --yes --armor --export -o "$GP_SRV/keys/subkey.asc" "$gsub"
    gp_gpg --yes --armor --export -o "$GP_SRV/keys/expired.asc" "$gexp"
    gp_gpg --yes --armor --export -o "$GP_SRV/keys/revoked.asc" "$grev"
    gp_gpg --yes --armor --export -o "$GP_SRV/keys/two.asc" "$GP_FPR" "$gother"
    gp_gpg --yes --export -o "$GP_W/other.gpg" "$gother"
    chmod -R a+rX "$GP_SRV"
    gp_key_facts main "$GP_SRV/pezate-archive-key.asc"
    gp_key_facts subkey "$GP_SRV/keys/subkey.asc"
    gp_key_facts expired "$GP_SRV/keys/expired.asc"
    gp_key_facts revoked "$GP_SRV/keys/revoked.asc"
    gp_key_facts two "$GP_SRV/keys/two.asc"

    # The repository: pezate, a synthetic higher version of an installed
    # package (never installed: the pin must refuse it) and a synthetic
    # package with a new name.
    GP_SHADOW=
    for gx in nano less vim-tiny bash; do
        if [ -n "$(installed_version "$gx")" ]; then GP_SHADOW=$gx; break; fi
    done
    [ -n "$GP_SHADOW" ] || infra "none of the shadow candidates is installed"
    gp_mark "shadow:$GP_SHADOW"
    gr=$GP_SRV/pezate
    install -d -m 0755 "$gr/pool/main"
    cp "$gdeb" "$gr/pool/main/"
    gp_deb "$gr/pool/main" "$GP_SHADOW" "99:1.0+pezatetest1" amd64
    gp_deb "$gr/pool/main" scenario-synth-a 1.0 all
    cp -a "$gr" "$GP_SRV/pezate-badsig"
    cp -a "$gr" "$GP_SRV/pezate-norelease"
    gp_repo "$gr" "$GP_FPR"
    gp_repo "$GP_SRV/pezate-badsig" "$gother"
    gp_repo "$GP_SRV/pezate-norelease" none
    chmod -R a+rX "$GP_SRV"

    # The server, until the VM is destroyed.
    : > "$GP_ACCESS"
    systemctl stop "$GP_UNIT" > /dev/null 2>&1 || true
    systemd-run --quiet --unit="$GP_UNIT" python3 -I "$LIB/install_pezate_serve.py" \
        "$GP_SRV" "$gt/srv.crt" "$gt/srv.key" "$GP_ACCESS" || infra "cannot start the test HTTPS server"
    gi=0
    until curl --proto '=https' --tlsv1.2 -fsS -o /dev/null "https://$GP_HOST/pezate-archive-key.asc" 2> "$OUT/https-ready.txt"; do
        gi=$((gi + 1))
        [ "$gi" -lt 30 ] || infra "the test HTTPS server does not answer"
        sleep 1
    done

    # The user, and sudo for /bin/sh only, logged.
    id -u "$GP_USER" > /dev/null 2>&1 ||
        useradd --create-home --shell /bin/sh "$GP_USER" || infra "cannot add $GP_USER"
    GP_HOME=$(getent passwd "$GP_USER" | cut -d: -f6)
    gsf=/etc/sudoers.d/pezate-scenario-getpz
    printf 'Defaults:%s logfile=%s, loglinelen=0\n%s ALL=(root) NOPASSWD: /bin/sh, /usr/bin/sh\n' \
        "$GP_USER" "$GP_SUDO_LOG" "$GP_USER" > "$gsf.tmp"
    chmod 0440 "$gsf.tmp"
    GP_SUDO_LOGGED=yes
    if ! visudo -c -q -f "$gsf.tmp" > "$OUT/getpz-visudo.txt" 2>&1; then
        # A sudo that does not know the logfile setting (recorded): the
        # rule alone, and the runs do not count sudo calls.
        printf '%s ALL=(root) NOPASSWD: /bin/sh, /usr/bin/sh\n' "$GP_USER" > "$gsf.tmp"
        chmod 0440 "$gsf.tmp"
        visudo -c -q -f "$gsf.tmp" >> "$OUT/getpz-visudo.txt" 2>&1 || infra "the sudoers rule is invalid"
        GP_SUDO_LOGGED=no
        gp_mark sudo:logfile-refused
    fi
    mv "$gsf.tmp" "$gsf"
    # One call through the rule: does sudo write the log the runs count?
    rm -f "$GP_SUDO_LOG"
    grc=0
    timeout -k 5 60 runuser -u "$GP_USER" -- sudo -n /bin/sh -c : < /dev/null > "$OUT/getpz-sudo-probe.txt" 2>&1 || grc=$?
    gp_mark "sudo:probe-rc=$grc"
    if [ "$GP_SUDO_LOGGED" = yes ] && ! grep -q 'COMMAND=' "$GP_SUDO_LOG" 2> /dev/null; then
        GP_SUDO_LOGGED=no
        gp_mark sudo:logfile-not-written
    fi
    # Recorded only: does a variable of the user's environment reach a
    # /bin/sh -c run through the same rule? install_pezate.sh relies on
    # sudo resetting the environment for its root step.
    gx=$(timeout -k 5 60 runuser -u "$GP_USER" -- env PEZATE_TEST_MARKER=1 \
        sudo -n /bin/sh -c 'printf "%s\n" "${PEZATE_TEST_MARKER-unset}"' < /dev/null 2> /dev/null || true)
    case $gx in
        unset) gp_mark sudo:env-marker-dropped ;;
        1) gp_mark sudo:env-marker-kept ;;
        *) gp_mark sudo:env-marker-unknown ;;
    esac
    rm -f "$GP_SUDO_LOG"

    # The filled copies.
    gu=https://$GP_HOST
    gp_fill main "$GP_FPR" "$gu/pezate" "$gu/pezate-archive-key.asc"
    gp_fill main-binary-key "$GP_FPR" "$gu/pezate" "$gu/pezate-archive-key.gpg"
    gp_fill wrong-fpr "$gother" "$gu/pezate" "$gu/pezate-archive-key.asc"
    gp_fill key-404 "$GP_FPR" "$gu/pezate" "$gu/keys/missing.asc"
    gp_fill key-host-unreachable "$GP_FPR" "$gu/pezate" "https://nokey.pezate.test/pezate-archive-key.asc"
    gp_fill key-subkey "$gsub" "$gu/pezate" "$gu/keys/subkey.asc"
    gp_fill key-two "$GP_FPR" "$gu/pezate" "$gu/keys/two.asc"
    gp_fill key-expired "$gexp" "$gu/pezate" "$gu/keys/expired.asc"
    gp_fill key-revoked "$grev" "$gu/pezate" "$gu/keys/revoked.asc"
    gp_fill repo-host-unreachable "$GP_FPR" "https://norepo.pezate.test/pezate" "$gu/pezate-archive-key.asc"
    gp_fill repo-norelease "$GP_FPR" "$gu/pezate-norelease" "$gu/pezate-archive-key.asc"
    gp_fill repo-badsig "$GP_FPR" "$gu/pezate-badsig" "$gu/pezate-archive-key.asc"
    gp_fill unpublished "$GP_FPR" "$gu/pezate" "$gu/pezate-archive-key.asc" ubuntu24.04
    install -o "$GP_USER" -g "$GP_USER" -m 0644 "$LIB/install-pezate-copy.sh" "$GP_HOME/install-pezate-template.sh"
    sha256sum "$LIB/install-pezate-copy.sh" > "$OUT/install-pezate-copy.sha256"

    printf 'version=%s\nfpr=%s\nshadow=%s\nsudolog=%s\n' "$GP_VERSION" "$GP_FPR" "$GP_SHADOW" "$GP_SUDO_LOGGED" > "$GP_W/values"
    gp_mark install-pezate:ready
}

# gp_policy <name> <package>: apt-cache policy of the package, and for
# the version the test repository offers: its priority on the version
# line, and the source line's. Markers policy:<name>:version-priority=<n>,
# policy:<name>:source-priority=<n>, policy:<name>:candidate=none |
# candidate-is-repo | candidate-is-installed | candidate-other.
gp_policy() {
    apt-cache policy "$2" > "$OUT/apt-policy-$1.txt" 2>&1 || true
    python3 -I - "$OUT/apt-policy-$1.txt" "https://$GP_HOST/pezate" <<'PY' > "$OUT/apt-policy-$1-marks.txt"
import re, sys
path, repo = sys.argv[1], sys.argv[2]
inst = cand = None
cur = curp = None
repo_ver = None
with open(path, errors="replace") as f:
    lines = [x.rstrip("\n") for x in f]
table = False
for line in lines:
    s = line.strip()
    if s.startswith("Installed:"):
        inst = s.split(":", 1)[1].strip()
    elif s.startswith("Candidate:"):
        cand = s.split(":", 1)[1].strip()
    elif s == "Version table:":
        table = True
    elif table:
        parts = s.split()
        if parts and parts[0] == "***":
            parts = parts[1:]
        if len(parts) == 2 and re.fullmatch(r"-?[0-9]+", parts[1]) and not re.fullmatch(r"-?[0-9]+", parts[0]):
            cur, curp = parts[0], parts[1]
        elif len(parts) >= 2 and re.fullmatch(r"-?[0-9]+", parts[0]) and parts[1] == repo:
            repo_ver = cur
            print("version-priority=" + str(curp))
            print("source-priority=" + parts[0])
if cand in (None, "(none)"):
    print("candidate=none")
elif repo_ver is not None and cand == repo_ver:
    print("candidate-is-repo")
elif inst not in (None, "(none)") and cand == inst:
    print("candidate-is-installed")
else:
    print("candidate-other")
if repo_ver is None:
    print("repo-version-absent")
PY
    while IFS= read -r gx; do gp_mark "policy:$1:$gx"; done < "$OUT/apt-policy-$1-marks.txt"
}

# Markers in after_install_pezate_install, besides those of gp_run (label
# install):
#   file:<path>:<user>:<group>:<mode>  the three files
#   sources:<line>                 sources-uris, sources-suites,
#                                  sources-components, sources-architectures-amd64,
#                                  sources-signed-by, sources-no-trusted
#   keyring:binary, keyring:fpr-matches   the placed key
#   prefs:origin-host, prefs:pezate-500, prefs:others-minus-1
#   lists:inrelease-name=<file>    apt's name for the InRelease it keeps
#   lists:inrelease-as-script-expects
#   installed-version:from-repo    the version of the .deb in dist/
#   policy:pezate:*, policy:shadow:*, policy:synth-a:*   (gp_policy)
#   synth-a:simulate-rc=<n>, shadow:simulate-rc=<n>, shadow:simulate-keeps-installed
#   pezate-status:exit=<n>, pezate-status:executor-line
#   install:seconds<=<n>           wall time bucket (60, 180, 600, more)
phase_install_pezate_install() {
    GP_PHASE=after_install_pezate_install
    observe phase "$GP_PHASE" state checked
    gp_load
    gp_run install main -y
    for gx in $GP_FILES; do
        [ -f "$gx" ] && gp_mark "file:$gx:$(stat -c '%U:%G:%a' "$gx")"
    done
    if [ -f "$GP_SOURCES" ]; then
        while IFS='|' read -r gk gs; do
            grep -qxF -- "$gs" "$GP_SOURCES" && gp_mark "sources:$gk"
        done <<EOF
types-deb|Types: deb
uris|URIs: https://$GP_HOST/pezate
suites|Suites: $GP_SUITE
components|Components: main
architectures-amd64|Architectures: amd64
signed-by|Signed-By: $GP_KEYRING
EOF
        grep -qi 'trusted' "$GP_SOURCES" || gp_mark sources:no-trusted
    fi
    if [ -f "$GP_KEYRING" ]; then
        head -c 1 "$GP_KEYRING" | grep -q -- '-' || gp_mark keyring:binary
        gp_key_facts placed "$GP_KEYRING"
        gk=$(mktemp -d "$GP_W/show.XXXXXX")
        chmod 0700 "$gk"
        gx=$(gpg --homedir "$gk" --batch --no-autostart --show-keys --with-colons "$GP_KEYRING" 2> /dev/null |
            awk -F: '$1 == "fpr" { print $10; exit }')
        rm -rf "$gk"
        [ "$gx" = "$GP_FPR" ] && gp_mark keyring:fpr-matches
    fi
    if [ -f "$GP_PREFS" ]; then
        grep -qxF "Pin: origin \"$GP_HOST\"" "$GP_PREFS" && gp_mark prefs:origin-host
        awk '/^Package: pezate$/ { p = 1; next } p && /^Pin-Priority: 500$/ { print "ok"; exit } /^$/ { p = 0 }' "$GP_PREFS" |
            grep -q ok && gp_mark prefs:pezate-500
        awk '/^Package: \*$/ { p = 1; next } p && /^Pin-Priority: -1$/ { print "ok"; exit } /^$/ { p = 0 }' "$GP_PREFS" |
            grep -q ok && gp_mark prefs:others-minus-1
    fi
    ls /var/lib/apt/lists > "$OUT/apt-lists-all.txt" 2>&1 || true
    for gx in $(grep "^${GP_HOST}_.*InRelease\$" "$OUT/apt-lists-all.txt" || true); do
        gp_mark "lists:inrelease-name=$gx"
    done
    [ -f "/var/lib/apt/lists/${GP_HOST}_pezate_dists_${GP_SUITE}_InRelease" ] && gp_mark lists:inrelease-as-script-expects
    [ "$(installed_version pezate)" = "$GP_VERSION" ] && gp_mark installed-version:from-repo
    gp_policy pezate pezate
    gp_policy shadow "$GP_SHADOW"
    gp_policy synth-a scenario-synth-a
    apt-cache policy > "$OUT/apt-policy-all.txt" 2>&1 || true
    grc=0
    apt-get install -s scenario-synth-a > "$OUT/simulate-synth-a.txt" 2>&1 || grc=$?
    gp_mark "synth-a:simulate-rc=$grc"
    grc=0
    apt-get install -s "$GP_SHADOW" > "$OUT/simulate-shadow.txt" 2>&1 || grc=$?
    gp_mark "shadow:simulate-rc=$grc"
    grep -q '^Inst ' "$OUT/simulate-shadow.txt" || gp_mark shadow:simulate-keeps-installed
    gs=$(cat "$OUT/install-pezate-install-seconds.txt")
    for gx in 60 180 600; do
        if [ "$gs" -le "$gx" ]; then gp_mark "install:seconds<=$gx"; break; fi
    done
    [ "$gs" -le 600 ] || gp_mark install:seconds-more
    # The first step the next steps name that needs no configuration.
    gi=0
    while [ "$gi" -lt 30 ] && ! pezate status --json > /dev/null 2>&1; do
        sleep 2
        gi=$((gi + 1))
    done
    grc=0
    timeout -k 5 60 pezate status > "$OUT/pezate-status.txt" 2>&1 || grc=$?
    gp_mark "pezate-status:exit=$grc"
    grep -q '^Executor: ' "$OUT/pezate-status.txt" && gp_mark pezate-status:executor-line
    copy_logs
}

# The checks of the cases on the other releases, after
# install-pezate-install (in after_install_pezate_os):
#   installed-version:target=<target>   the installed pezate's version is
#                                  the release version for this release
#                                  (gp_has_target); else
#                                  installed-version:target-other
#   unit-enabled:<unit>=<systemctl is-enabled>, unit-state:<unit>=<ActiveState>,
#                                  and unit-active for an active unit: the
#                                  units the postinst enables and starts on
#                                  a first install (UNITS_FIRST in
#                                  packaging/deb/postinst)
#   socket:<name>=present | absent   /run/pezate-exec/<name>/<name>.sock is a
#                                  socket (admin, plan, audit: the executor
#                                  binds all three), and
#                                  socket-mode:<name>=<user>:<group>:<mode>
# Recorded only:
#   unit-failed:<unit>             a pezate unit in systemctl --failed
#                                  (units-failed.txt)
#   journal:private-network-lines=<n>   lines of this boot's journal that
#                                  name PrivateNetwork, a network namespace
#                                  or the exit status 226/NAMESPACE
#                                  (journal-private-network.txt)
phase_install_pezate_os() {
    GP_PHASE=after_install_pezate_os
    observe phase "$GP_PHASE" state checked
    gp_load
    # As phase_remove: the units must have stayed up for a while.
    sleep 10
    gv=$(installed_version pezate)
    printf '%s\n' "$gv" > "$OUT/installed-version.txt"
    if gp_has_target "$gv"; then
        gp_mark "installed-version:target=$GP_TARGET"
    else
        gp_mark installed-version:target-other
    fi
    for gu in pezated-exec.service pezate-fetch.timer pezate-notify.path pezate-notify.timer \
        pezated-audit.path pezated-audit.timer pezate-scan.timer; do
        ge=$(systemctl is-enabled "$gu" 2> /dev/null || true)
        case $ge in '' | *[!a-z-]*) ge=unknown ;; esac
        gp_mark "unit-enabled:$gu=$ge"
        gst=$(systemctl show -p ActiveState --value "$gu" 2> /dev/null || true)
        case $gst in '' | *[!a-z-]*) gst=unknown ;; esac
        gp_mark "unit-state:$gu=$gst"
        [ "$gst" != active ] || observe phase "$GP_PHASE" unit-active "$gu"
    done
    for gx in admin plan audit; do
        gs=/run/pezate-exec/$gx/$gx.sock
        if [ -S "$gs" ]; then
            gp_mark "socket:$gx=present"
            gp_mark "socket-mode:$gx=$(stat -c '%U:%G:%a' "$gs")"
        else
            gp_mark "socket:$gx=absent"
        fi
    done
    systemctl list-units --failed --no-legend --plain --no-pager > "$OUT/units-failed.txt" 2>&1 || true
    for gu in $(awk '{ print $1 }' "$OUT/units-failed.txt" | grep '^pezate' || true); do
        case $gu in *[!A-Za-z0-9@._-]*) continue ;; esac
        gp_mark "unit-failed:$gu"
    done
    journalctl -b --no-pager -o short-monotonic 2> /dev/null |
        grep -i -E 'PrivateNetwork|network namespac|226/NAMESPACE' > "$OUT/journal-private-network.txt" || true
    gp_mark "journal:private-network-lines=$(wc -l < "$OUT/journal-private-network.txt")"
    copy_logs
}

# Recorded only, never judged by a case (in after_install_pezate_remove),
# run last: remove pezate as an administrator would, install the same
# version again, and look at the units.
#   stat:kind=gnu | uutils | other   first line of stat --version
#                                  (stat-version.txt; the prerm compares
#                                  mtimes with stat)
#   (package-depends.txt: the Depends line of pezate and dpkg -l libssl3*)
#   remove:skipped-not-installed   pezate was not installed: nothing done
#   sudo:cmdline-env-passed | sudo:cmdline-env-dropped |
#   sudo:cmdline-env-refused | sudo:cmdline-env-unknown
#                                  sudo VAR=value <command> through a rule
#                                  that allows any command (as the
#                                  documented sudo PEZATE_FORCE_REMOVE=1
#                                  apt remove pezate), with a harmless
#                                  variable (sudo-cmdline-env.txt)
#   remove:plain-rc=<n>, remove:plain-refused   sudo apt-get remove -y
#                                  pezate as the user (remove-plain.txt)
#   remove:force-rc=<n>, remove:force-said   only after a refusal: the same
#                                  with PEZATE_FORCE_REMOVE=1 after sudo
#                                  (remove-force.txt)
#   remove:<plain|force>:script-lines=<n>   lines of the package scripts
#                                  ("pezate: ..." and dpkg's lines about
#                                  the pre-removal or post-removal script)
#                                  in remove-<run>-script-lines.txt
#   remove:<plain|force>:script-error   dpkg said a removal script failed
#   remove:<plain|force>:stat-error     a line from stat in the output
#   remove:installed-after=yes | no
#   after-remove:unit-enabled:<unit>=<is-enabled>
#   reinstall:rc=<n>               apt-get install -y pezate=<version>, as
#                                  root (reinstall.txt)
#   reinstall:version-same | reinstall:version-other
#   reinstall:unit-enabled:<unit>=<is-enabled>,
#   reinstall:unit-active:<unit>=<is-active>   pezated-exec.service and
#                                  pezate-fetch.timer, 10 s after
# A sudoers rule letting the user run any command is added for this
# phase only and removed at its end.
gp_remove_lines() {
    grep -E '^pezate: |pre-removal script|post-removal script|prerm|postrm' "$OUT/remove-$1.txt" \
        > "$OUT/remove-$1-script-lines.txt" 2> /dev/null || true
    gp_mark "remove:$1:script-lines=$(wc -l < "$OUT/remove-$1-script-lines.txt")"
    grep -q -E 'script (subprocess )?returned error|subprocess .*(pre|post)-removal script' "$OUT/remove-$1.txt" &&
        gp_mark "remove:$1:script-error"
    grep -q -E '(^|[ :])stat: ' "$OUT/remove-$1.txt" && gp_mark "remove:$1:stat-error"
    return 0
}

# Removed (not purged) leaves the version in dpkg's database: look at
# the status, not the version.
gp_pezate_installed() {
    dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed'
}

gp_as_user() {
    timeout -k 10 600 setsid -w runuser -u "$GP_USER" -- env -i HOME="$GP_HOME" USER="$GP_USER" \
        LOGNAME="$GP_USER" SHELL=/bin/sh LANG=C.UTF-8 \
        PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$@" < /dev/null
}

phase_install_pezate_remove() {
    GP_PHASE=after_install_pezate_remove
    observe phase "$GP_PHASE" state checked
    gp_load
    stat --version 2>&1 | head -n 1 > "$OUT/stat-version.txt" || true
    case $(cat "$OUT/stat-version.txt") in
        *GNU\ coreutils*) gp_mark stat:kind=gnu ;;
        *uutils*) gp_mark stat:kind=uutils ;;
        *) gp_mark stat:kind=other ;;
    esac
    # Which libssl satisfied the package's Depends (recorded only).
    {
        echo '# dpkg -s pezate (Version, Depends)'
        dpkg -s pezate 2>&1 | grep -E '^(Version|Depends):'
        echo '# dpkg -l libssl3*'
        dpkg -l 'libssl3*' 2>&1 | grep -E '^[a-z][a-z] '
    } > "$OUT/package-depends.txt" 2>&1 || true
    if ! gp_pezate_installed; then
        gp_mark remove:skipped-not-installed
        copy_logs
        return 0
    fi
    gaf=/etc/sudoers.d/pezate-scenario-getpz-admin
    printf '%s ALL=(root) NOPASSWD: ALL\n' "$GP_USER" > "$gaf.tmp"
    chmod 0440 "$gaf.tmp"
    if visudo -c -q -f "$gaf.tmp" > "$OUT/remove-visudo.txt" 2>&1; then
        mv "$gaf.tmp" "$gaf"
    else
        rm -f "$gaf.tmp"
        gp_mark remove:admin-rule-refused
    fi

    gx=$(gp_as_user sudo -n PEZATE_TEST_MARKER=1 /bin/sh -c 'printf "%s\n" "${PEZATE_TEST_MARKER-unset}"' \
        2> "$OUT/sudo-cmdline-env.txt" || true)
    printf 'stdout=%s\n' "$gx" | head -c 200 >> "$OUT/sudo-cmdline-env.txt"
    case $gx in
        1) gp_mark sudo:cmdline-env-passed ;;
        unset) gp_mark sudo:cmdline-env-dropped ;;
        '') if grep -q -i 'not allowed' "$OUT/sudo-cmdline-env.txt"; then
                gp_mark sudo:cmdline-env-refused
            else
                gp_mark sudo:cmdline-env-unknown
            fi ;;
        *) gp_mark sudo:cmdline-env-unknown ;;
    esac

    grc=0
    gp_as_user sudo -n apt-get remove -y pezate > "$OUT/remove-plain.txt" 2>&1 || grc=$?
    gp_mark "remove:plain-rc=$grc"
    gp_remove_lines plain
    if gp_pezate_installed &&
        grep -q '^pezate: not removing' "$OUT/remove-plain.txt"; then
        gp_mark remove:plain-refused
        grc=0
        gp_as_user sudo -n PEZATE_FORCE_REMOVE=1 apt-get remove -y pezate > "$OUT/remove-force.txt" 2>&1 || grc=$?
        gp_mark "remove:force-rc=$grc"
        grep -q 'PEZATE_FORCE_REMOVE=1: removing' "$OUT/remove-force.txt" && gp_mark remove:force-said
        gp_remove_lines force
    fi
    rm -f "$gaf"
    if gp_pezate_installed; then
        gp_mark remove:installed-after=yes
    else
        gp_mark remove:installed-after=no
    fi
    for gu in pezated-exec.service pezate-fetch.timer; do
        ge=$(systemctl is-enabled "$gu" 2> /dev/null || true)
        case $ge in '' | *[!a-z-]*) ge=unknown ;; esac
        gp_mark "after-remove:unit-enabled:$gu=$ge"
    done

    if ! gp_pezate_installed; then
        grc=0
        DEBIAN_FRONTEND=noninteractive timeout -k 10 600 apt-get install -y "pezate=$GP_VERSION" \
            < /dev/null > "$OUT/reinstall.txt" 2>&1 || grc=$?
        gp_mark "reinstall:rc=$grc"
        if [ "$(installed_version pezate)" = "$GP_VERSION" ]; then
            gp_mark reinstall:version-same
        else
            gp_mark reinstall:version-other
        fi
        sleep 10
        for gu in pezated-exec.service pezate-fetch.timer; do
            ge=$(systemctl is-enabled "$gu" 2> /dev/null || true)
            case $ge in '' | *[!a-z-]*) ge=unknown ;; esac
            gp_mark "reinstall:unit-enabled:$gu=$ge"
            ge=$(systemctl is-active "$gu" 2> /dev/null || true)
            case $ge in '' | *[!a-z-]*) ge=unknown ;; esac
            gp_mark "reinstall:unit-active:$gu=$ge"
        done
    fi
    copy_logs
}

# Runs of the script again after install (in after_install_pezate_rerun),
# each with the gp_run markers: rerun-same (the same copy again),
# rerun-binary-key (the key served as a binary keyring), and three with
# one of the files changed by hand first, each put back afterwards:
# rerun-sources-edited (a line added to the source), rerun-prefs-symlink
# (the pin replaced by a symbolic link to a file of the same content)
# and rerun-other-key (the keyring replaced by another key).
phase_install_pezate_rerun() {
    GP_PHASE=after_install_pezate_rerun
    observe phase "$GP_PHASE" state checked
    gp_load
    for gx in $GP_FILES; do [ -f "$gx" ] || infra "$gx is missing before the rerun"; done
    gp_run rerun-same main -y
    gp_run rerun-binary-key main-binary-key -y

    cp -p "$GP_SOURCES" "$GP_W/sources.saved"
    printf '# edited by hand\n' >> "$GP_SOURCES"
    gp_run rerun-sources-edited main -y
    grep -qx '# edited by hand' "$GP_SOURCES" && gp_mark rerun-sources-edited:edit-kept
    cp -p "$GP_W/sources.saved" "$GP_SOURCES"

    cp -p "$GP_PREFS" "$GP_W/prefs.saved"
    cp -p "$GP_PREFS" "$GP_W/prefs.target"
    rm -f "$GP_PREFS"
    ln -s "$GP_W/prefs.target" "$GP_PREFS"
    gp_run rerun-prefs-symlink main -y
    [ -L "$GP_PREFS" ] && gp_mark rerun-prefs-symlink:link-kept
    rm -f "$GP_PREFS"
    cp -p "$GP_W/prefs.saved" "$GP_PREFS"

    cp -p "$GP_KEYRING" "$GP_W/keyring.saved"
    install -m 0644 "$GP_W/other.gpg" "$GP_KEYRING"
    gp_run rerun-other-key main -y
    cmp -s "$GP_W/other.gpg" "$GP_KEYRING" && gp_mark rerun-other-key:key-kept
    cp -p "$GP_W/keyring.saved" "$GP_KEYRING"
    copy_logs
}

# Runs that must stop and leave nothing (in after_install_pezate_refused),
# each with the gp_run markers, in this order (the last one fetches the
# test repository, so its lists come last): template (the unfilled
# template), no-tty (no -y and no terminal), wrong-fpr, key-404,
# key-host-unreachable, key-subkey, key-two, key-expired, key-revoked
# (all before sudo), repo-host-unreachable, repo-norelease, repo-badsig
# (apt-get update fails for the pezate repository) and
# other-source-error (the pezate repository is fine, the image's own
# unreachable sources are back for this run: marker
# other-source-error:image-sources-back=<n>).
phase_install_pezate_refused() {
    GP_PHASE=after_install_pezate_refused
    observe phase "$GP_PHASE" state checked
    gp_load
    gp_clean_start template
    gp_run template template -y
    gp_clean_start no-tty
    gp_run no-tty main
    for gl in wrong-fpr key-404 key-host-unreachable key-subkey key-two key-expired key-revoked \
        repo-host-unreachable repo-norelease repo-badsig; do
        gp_clean_start "$gl"
        gp_run "$gl" "$gl" -y
    done
    gp_clean_start other-source-error
    gn=0
    for f in "$GP_ASIDE"/*.sources "$GP_ASIDE"/*.list; do
        [ -f "$f" ] || continue
        cp -p "$f" /etc/apt/sources.list.d/ || infra "cannot put $f back"
        gn=$((gn + 1))
    done
    gp_mark "other-source-error:image-sources-back=$gn"
    gp_run other-source-error main -y
    for f in "$GP_ASIDE"/*.sources "$GP_ASIDE"/*.list; do
        [ -f "$f" ] || continue
        rm -f "/etc/apt/sources.list.d/$(basename "$f")"
    done
    copy_logs
}

# A release that pezate supports but whose package this pezate release
# does not publish (in after_install_pezate_unpublished), right after
# install-pezate-setup: the copy "unpublished", filled as the release
# workflow fills it while PEZATE_PUBLISHED_TARGETS is "ubuntu24.04", run
# with -y on Debian 12, Debian 13 or Ubuntu 26.04 must stop before it
# downloads the key or calls sudo. The gp_run markers of the run
# "unpublished", and unpublished:os-target=<target> (GP_TARGET of
# gp_os, recorded). The repository stays unregistered: none of the
# three files, /etc/apt unchanged, no request to the test server.
phase_install_pezate_unpublished() {
    GP_PHASE=after_install_pezate_unpublished
    observe phase "$GP_PHASE" state checked
    gp_load
    gp_mark "unpublished:os-target=${GP_TARGET:-none}"
    gp_clean_start unpublished
    gp_run unpublished unpublished -y
    copy_logs
}

# The signature check of apt for the repository as the setup phase
# serves it (in after_install_pezate_unsigned), after install-pezate-install.
# gp_repo publishes dists/<suite>/InRelease (clearsigned) and the Release
# it was made from, unsigned, and no detached Release.gpg. apt must take
# the repository through InRelease, and must refuse it when only the
# unsigned Release is left. Three apt-get update runs as root, each with
# its output in unsigned-<run>.txt and the lines that name the test host
# in unsigned-<run>-lines.txt, the server's answers in
# https-unsigned-<run>.txt:
#   signed     the tree as served
#   unsigned   InRelease moved out of the served tree (to $GP_W, inside
#              this VM), Release left as it is
#   restored   InRelease put back
# Markers:
#   served:inrelease=present|absent, served:release=present|absent,
#   served:release-gpg=present|absent    the files of dists/<suite>/
#   served:inrelease-clearsigned         InRelease begins with the
#                                        clearsigned armor line
#   served:release-unsigned              Release holds no armor line
#   <run>:update-rc=<n>                  apt-get update's exit status
#   <run>:apt-lines=<n>                  E:, W:, Error: or Warning: lines
#                                        naming the test host
#   <run>:E-names-repo, <run>:W-names-repo   such a line of either kind
#   <run>:get:<file>=<status>            the server's last answer for
#                                        InRelease, Release, Release.gpg
#   signed:clean, restored:clean         update-rc=0 and apt-lines=0
#   unsigned:inrelease-aside             InRelease is not served
#   unsigned:rc-nonzero
#   unsigned:said-not-signed, unsigned:said-no-longer-signed,
#   unsigned:said-not-secure             apt's sentences ("is not signed",
#                                        "is no longer signed", "can't be
#                                        done securely")
#   unsigned:refused                     rc != 0, or an E:/W: line names
#                                        the test host
#   unsigned:lists-inrelease=kept|gone   apt's copy of the earlier InRelease
#   unsigned:installed-same              apt-cache policy: Installed is the
#                                        version install-pezate-install put in
#   unsigned:no-new-candidate | unsigned:new-candidate   Candidate is the
#                                        installed version (or none)
#   policy:unsigned:*                    (gp_policy, after the refused update)
#   restored:inrelease-back
gp_unsigned_update() {
    gl=$1
    ga0=$(wc -l < "$GP_ACCESS")
    grc=0
    LC_ALL=C timeout -k 10 300 apt-get update < /dev/null > "$OUT/unsigned-$gl.txt" 2>&1 || grc=$?
    gp_mark "$gl:update-rc=$grc"
    sed -n "$((ga0 + 1)),\$p" "$GP_ACCESS" > "$OUT/https-unsigned-$gl.txt"
    grep -F "$GP_HOST" "$OUT/unsigned-$gl.txt" > "$OUT/unsigned-$gl-lines.txt" || true
    gn=$(grep -c -E '^(E|W|Error|Warning): ' "$OUT/unsigned-$gl-lines.txt" || true)
    gp_mark "$gl:apt-lines=${gn:-0}"
    grep -q -E '^(E|Error): ' "$OUT/unsigned-$gl-lines.txt" && gp_mark "$gl:E-names-repo"
    grep -q -E '^(W|Warning): ' "$OUT/unsigned-$gl-lines.txt" && gp_mark "$gl:W-names-repo"
    [ "$grc" -eq 0 ] && [ "${gn:-0}" -eq 0 ] && gp_mark "$gl:clean"
    for gx in InRelease Release Release.gpg; do
        gs=$(grep -F "GET /pezate/dists/$GP_SUITE/$gx " "$OUT/https-unsigned-$gl.txt" | tail -n 1 | awk '{ print $3 }')
        case $gs in '' | *[!0-9]*) gs=none ;; esac
        gp_mark "$gl:get:$gx=$gs"
    done
    GP_RC=$grc
    GP_LINES=${gn:-0}
}

phase_install_pezate_unsigned() {
    GP_PHASE=after_install_pezate_unsigned
    observe phase "$GP_PHASE" state checked
    gp_load
    gd=$GP_SRV/pezate/dists/$GP_SUITE
    [ -d "$gd" ] || infra "no served dists/$GP_SUITE"
    gp_pezate_installed || infra "pezate is not installed before install-pezate-unsigned"
    ls -l "$gd" > "$OUT/unsigned-served.txt" 2>&1 || true
    for gx in InRelease:inrelease Release:release Release.gpg:release-gpg; do
        if [ -e "$gd/${gx%%:*}" ]; then gp_mark "served:${gx#*:}=present"; else gp_mark "served:${gx#*:}=absent"; fi
    done
    [ "$(head -n 1 "$gd/InRelease" 2> /dev/null)" = '-----BEGIN PGP SIGNED MESSAGE-----' ] &&
        gp_mark served:inrelease-clearsigned
    [ -f "$gd/Release" ] && ! grep -q -- '-----BEGIN PGP' "$gd/Release" && gp_mark served:release-unsigned
    apt-get --version 2>&1 | head -n 1 > "$OUT/apt-version.txt" || true

    # a) as served.
    gp_unsigned_update signed

    # b) only the unsigned Release left. Nothing here stops the phase
    # before InRelease is back.
    ga=$GP_W/unsigned-aside
    rm -rf "$ga"
    install -d -m 0700 "$ga"
    mv "$gd/InRelease" "$ga/InRelease" || infra "cannot move InRelease aside"
    [ -e "$gd/InRelease" ] || gp_mark unsigned:inrelease-aside
    gp_unsigned_update unsigned
    [ "$GP_RC" -eq 0 ] || gp_mark unsigned:rc-nonzero
    if [ "$GP_RC" -ne 0 ] || [ "$GP_LINES" -gt 0 ]; then gp_mark unsigned:refused; fi
    grep -q 'is not signed' "$OUT/unsigned-unsigned.txt" && gp_mark unsigned:said-not-signed
    grep -q 'is no longer signed' "$OUT/unsigned-unsigned.txt" && gp_mark unsigned:said-no-longer-signed
    grep -q "can't be done securely" "$OUT/unsigned-unsigned.txt" && gp_mark unsigned:said-not-secure
    if [ -f "/var/lib/apt/lists/${GP_HOST}_pezate_dists_${GP_SUITE}_InRelease" ]; then
        gp_mark unsigned:lists-inrelease=kept
    else
        gp_mark unsigned:lists-inrelease=gone
    fi
    ls /var/lib/apt/lists > "$OUT/unsigned-apt-lists.txt" 2>&1 || true
    gp_policy unsigned pezate
    gi=$(awk '$1 == "Installed:" { print $2; exit }' "$OUT/apt-policy-unsigned.txt")
    gc=$(awk '$1 == "Candidate:" { print $2; exit }' "$OUT/apt-policy-unsigned.txt")
    [ -n "$gi" ] && [ "$gi" = "$GP_VERSION" ] && gp_mark unsigned:installed-same
    if [ -n "$gc" ] && { [ "$gc" = "$gi" ] || [ "$gc" = '(none)' ]; }; then
        gp_mark unsigned:no-new-candidate
    else
        gp_mark unsigned:new-candidate
    fi

    # c) InRelease back.
    mv "$ga/InRelease" "$gd/InRelease" || infra "cannot put InRelease back"
    rmdir "$ga" 2> /dev/null || true
    [ -f "$gd/InRelease" ] && gp_mark restored:inrelease-back
    gp_unsigned_update restored
    copy_logs
}
