#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Installs the newest pezate preview in pezate's signed apt repository,
# so that later fixes arrive with apt upgrade and apt checks the
# signature of the repository at every update. The version written
# below is the version of this script (the release it came with), not a
# pin: apt installs the newest pezate the repository offers. Run it as
# your normal user:
#
#   curl --proto '=https' --tlsv1.2 -fsSL <release URL>/install_pezate.sh | bash
#
# or, to read it first (recommended):
#
#   curl --proto '=https' --tlsv1.2 -fsSLO <release URL>/install_pezate.sh
#   less install_pezate.sh
#   bash install_pezate.sh
#
# It is written in POSIX sh, so it runs the same under bash or sh
# (dash): the pipe above may end in | bash or in | sh.
#
# What it does, in order (see "Install with install_pezate.sh" in
# packaging/README):
#   1. refuses to run when the release values below are not filled in,
#      when run as root, and on anything but Debian 12, Debian 13,
#      Ubuntu 24.04 or Ubuntu 26.04, amd64, with systemd; the release
#      picks the suite of the repository (bookworm, trixie, noble or
#      resolute); it also refuses, before it downloads or changes
#      anything, a release this pezate release publishes no package for
#      (the published targets below);
#   2. downloads the repository key over HTTPS into a private directory
#      from mktemp -d and checks, with gpg --show-keys --with-colons, that
#      it holds exactly one primary key, no subkey, and that its
#      fingerprint is the one written in this script;
#   3. prepares the three files it adds and stops if any of them already
#      exists with other content (it never replaces a key or a source);
#   4. prints what it will add and asks "Continue? [Y/n]" on /dev/tty:
#      Enter alone or y goes on, any other answer or no answer stops
#      (-y skips this);
#   5. runs, once, as root (sudo /bin/sh -c with a fixed script): copies
#      the three files into a directory of root's own and checks them
#      again there (the key with gpg, the source and the pin against
#      what root writes itself), places them, runs apt-get update,
#      removes the files it placed again and stops if that update
#      reports an error, and otherwise runs apt-get install pezate,
#      which installs the newest pezate in the repository;
#   6. prints the next steps (in the language of the locale, through
#      the pezate just installed; English if that fails) and removes
#      the private directory.
#
# It never configures pezate, never starts or enables a service, and
# sends nothing anywhere: the only download of its own is the key, and
# apt-get fetches the repository.
#
# Usage: bash install_pezate.sh [-y]    (through a pipe: ... | bash -s -- -y)
#   -y, --yes   do not ask before adding the repository (apt-get install
#               then runs with -y as well)
#
# The whole script is made of functions; the last line is the only call.
# If the download stops part way, the last line is missing and nothing
# runs. POSIX sh: there is no pipefail, and no pipeline whose failure
# matters is used; each value read from a command is checked for its
# form.
#
# Written from the documentation only: sources.list(5),
# apt_preferences(5), apt-get(8), gpg(1) and the GnuPG DETAILS file
# (--with-colons records), curl(1), sudo(8), mktemp(1), install(1),
# cmp(1), os-release(5), sd_booted(3) and the POSIX shell command
# language.

# The release values. The release workflow replaces each placeholder
# (a name between two at signs) with the value of the release; a script
# that still has an at sign in any of them refuses to run. version is
# the version of this script; the package installed is the newest one
# in the repository. published is the list of targets, separated by
# single spaces, whose package this release publishes (deb12, deb13,
# ubuntu24.04, ubuntu26.04; the release workflow's
# PEZATE_PUBLISHED_TARGETS).
release_values() {
    version='@PEZATE_VERSION@'
    key_fpr='@PEZATE_KEY_FINGERPRINT@'
    repo_url='@PEZATE_REPO_URL@'
    key_url='@PEZATE_KEY_URL@'
    published='@PEZATE_PUBLISHED_TARGETS@'
}

# The fixed paths it adds (also in the root script below and in the
# Removal section of packaging/README). The suite comes from the
# release of the system (suite_for_os, in check_system).
fixed_paths() {
    keyring=/etc/apt/keyrings/pezate.gpg
    sources=/etc/apt/sources.list.d/pezate.sources
    prefs=/etc/apt/preferences.d/pezate
}

say() { printf '%s\n' "$*"; }
die() {
    printf 'install_pezate.sh: %s\n' "$*" >&2
    exit 1
}

# 1a. The release values are filled in and have the expected form.
check_release_values() {
    for v in "$version" "$key_fpr" "$repo_url" "$key_url" "$published"; do
        case "$v" in
            *@*) die "this copy has unfilled release values. Use install_pezate.sh from a pezate release (github.com/pezate/pezate/releases), not the template in the source tree." ;;
        esac
    done
    case "$version" in
        '' | *[!0-9A-Za-z.+~-]*) die "unexpected version in this script: $version" ;;
    esac
    case "$key_fpr" in
        *[!0-9A-F]*) die "unexpected key fingerprint in this script: $key_fpr" ;;
    esac
    [ ${#key_fpr} -eq 40 ] || die "the key fingerprint in this script is not 40 hex digits: $key_fpr"
    for u in "$repo_url" "$key_url"; do
        case "$u" in
            https://?*) ;;
            *) die "not an https URL in this script: $u" ;;
        esac
        # Host and path only: no port, user, query, space or quote.
        case "${u#https://}" in
            *[!0-9A-Za-z./_-]* | */ | /*) die "unexpected URL in this script: $u" ;;
        esac
    done
    # One or more of the four targets, each once, separated by single
    # spaces.
    case "$published" in
        '' | ' '* | *' ' | *'  '* | *[!a-z0-9.\ ]*) die "unexpected published targets in this script: '$published'" ;;
    esac
    seen=' '
    for t in $published; do
        case "$t" in
            deb12 | deb13 | ubuntu24.04 | ubuntu26.04) ;;
            *) die "unexpected published target in this script: $t" ;;
        esac
        case "$seen" in
            *" $t "*) die "a published target is listed twice in this script: $t" ;;
        esac
        seen="$seen$t "
    done
    repo_host=${repo_url#https://}
    repo_host=${repo_host%%/*}
    # The name apt gives the repository's index files under
    # /var/lib/apt/lists: the URI without the scheme, "/" replaced by
    # "_", then _dists_<suite>_InRelease. This naming is not in the
    # manual pages; it is what apt 2.8 shows on Ubuntu 24.04 for the
    # archive (archive.ubuntu.com_ubuntu_dists_noble_InRelease).
    # Verify on a test VM, on each release. The root script derives the
    # same name from repo_url and the suite; deriving the part before
    # the suite here stops a URL it cannot use before sudo.
    list_prefix=/var/lib/apt/lists/$(printf '%s' "${repo_url#https://}" | tr / _)_dists_
    case "$list_prefix" in
        /var/lib/apt/lists/?*_dists_) ;;
        *) die "cannot derive the apt list name from $repo_url" ;;
    esac
}

# 1b. Never as root: the download and the key check run as the user.
refuse_root() {
    if [ "$(id -u)" -eq 0 ]; then
        die "do not run this as root or with sudo (no '| sudo sh'). Run it as your normal user; it asks for sudo once."
    fi
}

parse_args() {
    assume_yes=no
    while [ $# -gt 0 ]; do
        case "$1" in
            -y | --yes) assume_yes=yes ;;
            -h | --help)
                say "Usage: bash install_pezate.sh [-y]   (through a pipe: ... | bash -s -- -y)"
                say "Adds pezate's signed apt repository and installs the newest package pezate in it."
                say "  -y, --yes   do not ask before adding the repository"
                exit 0
                ;;
            *) die "unknown argument: $1 (see --help)" ;;
        esac
        shift
    done
}

# Removes the quotes around an os-release(5) value.
unquote() {
    case "$1" in
        \"*\") v=${1#\"}; printf '%s' "${v%\"}" ;;
        \'*\') v=${1#\'}; printf '%s' "${v%\'}" ;;
        *) printf '%s' "$1" ;;
    esac
}

# The target and the suite of the repository for the release ID ($1)
# and VERSION_ID ($2) of os-release(5), in target and suite; both empty
# for any other system. The same four targets and suites as
# packaging/build-apt-repo.py and packaging/deb-target.sh.
suite_for_os() {
    case "$1 $2" in
        "debian 12") target=deb12 suite=bookworm ;;
        "debian 13") target=deb13 suite=trixie ;;
        "ubuntu 24.04") target=ubuntu24.04 suite=noble ;;
        "ubuntu 26.04") target=ubuntu26.04 suite=resolute ;;
        *) target= suite= ;;
    esac
}

# The name of the target $1 in messages.
target_name() {
    case "$1" in
        deb12) printf 'Debian 12' ;;
        deb13) printf 'Debian 13' ;;
        ubuntu24.04) printf 'Ubuntu 24.04' ;;
        ubuntu26.04) printf 'Ubuntu 26.04' ;;
        *) printf '%s' "$1" ;;
    esac
}

# 1d. The target of this system is one this release publishes a package
# for. The other supported releases have no package of this release in
# the repository, so stop before anything is downloaded or changed.
check_published() {
    case " $published " in
        *" $target "*) return 0 ;;
    esac
    n=0
    for t in $published; do n=$((n + 1)); done
    names=
    i=0
    for t in $published; do
        i=$((i + 1))
        if [ "$i" -eq 1 ]; then
            names=$(target_name "$t")
        elif [ "$i" -eq "$n" ]; then
            names="$names and $(target_name "$t")"
        else
            names="$names, $(target_name "$t")"
        fi
    done
    die "this release is published for $names only; this system is $(target_name "$target") (ID=$os_id VERSION_ID=$os_version), for which this release has no package. Nothing was changed."
}

# 1c. Debian 12 or 13, Ubuntu 24.04 or 26.04 (and one this release
# publishes, 1d), amd64, systemd. os-release is read line by line,
# never sourced, so nothing in it runs.
check_system() {
    osfile=/etc/os-release
    [ -r "$osfile" ] || osfile=/usr/lib/os-release
    [ -r "$osfile" ] || die "no /etc/os-release: only Debian 12, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 are supported"
    os_id=
    os_version=
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            ID=*) os_id=$(unquote "${line#ID=}") ;;
            VERSION_ID=*) os_version=$(unquote "${line#VERSION_ID=}") ;;
        esac
    done < "$osfile"
    suite_for_os "$os_id" "$os_version"
    [ -n "$suite" ] ||
        die "this preview supports Debian 12, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 only; this system is ID=$os_id VERSION_ID=$os_version"
    check_published
    command -v dpkg >/dev/null || die "dpkg not found"
    arch=$(dpkg --print-architecture)
    [ "$arch" = amd64 ] || die "this preview supports amd64 only; this system is $arch"
    # sd_booted(3): the system runs systemd when /run/systemd/system/
    # is a directory.
    [ -d /run/systemd/system ] || die "pezate needs systemd as the init system; /run/systemd/system is missing"
    missing=
    for t in curl gpg sudo cmp tr; do
        command -v "$t" >/dev/null || missing="${missing:+$missing }$t"
    done
    [ -z "$missing" ] || die "missing commands: $missing (to add them: sudo apt-get install curl gpg sudo diffutils coreutils)"
}

# 2a. The private directory (0700), removed on exit. Its parent is
# TMPDIR, or /tmp (mktemp(1)); a parent that others can write without
# the sticky bit, or that belongs to another user, would let someone
# replace files in it before root reads them, so stop then.
make_work_dir() {
    tmp_parent=${TMPDIR:-/tmp}
    case "$tmp_parent" in /*) ;; *) die "TMPDIR is not an absolute path: $tmp_parent" ;; esac
    [ -d "$tmp_parent" ] || die "TMPDIR is not a directory: $tmp_parent"
    tmp_mode=$(stat -L -c %a "$tmp_parent")
    tmp_owner=$(stat -L -c %u "$tmp_parent")
    case "$tmp_mode" in '' | *[!0-7]*) die "cannot read the mode of $tmp_parent" ;; esac
    if [ $((0$tmp_mode & 022)) -ne 0 ] && [ $((0$tmp_mode & 01000)) -eq 0 ]; then
        die "$tmp_parent is writable by other users and has no sticky bit; set TMPDIR to a directory of your own"
    fi
    if [ "$tmp_owner" != 0 ] && [ "$tmp_owner" != "$(id -u)" ]; then
        die "$tmp_parent belongs to another user (uid $tmp_owner); set TMPDIR to a directory of your own"
    fi
    work=$(mktemp -d "$tmp_parent/install-pezate.XXXXXXXXXX")
    case "$work" in /*) ;; *) die "the private directory is not absolute: $work" ;; esac
    trap cleanup EXIT
    trap 'exit 130' HUP INT TERM
    chmod 0700 "$work"
    gnupg_home=$work/gnupg
    mkdir -m 0700 "$gnupg_home"
}

cleanup() {
    rm -rf "$work"
}

# 2b. The key, over HTTPS only (also after redirects), TLS 1.2 or later,
# failing on an HTTP error instead of saving an error page (curl(1)).
download_key() {
    say "== Checking the repository key =="
    say ""
    say "Downloading the repository key from"
    say "    $key_url"
    curl --proto '=https' --tlsv1.2 -fsSL --max-filesize 1048576 -o "$work/key.download" "$key_url" ||
        die "could not download the repository key from $key_url; nothing was changed"
    [ -s "$work/key.download" ] || die "the downloaded key file is empty; nothing was changed"
}

# Prints the fingerprint of the one primary key in the keyring file $1,
# or stops. gpg --show-keys only reads the file; --homedir points gpg at
# the empty private directory so that the user's own keyring is neither
# read nor changed, and --no-autostart starts no agent. In the
# --with-colons output (GnuPG DETAILS) each key starts with a "pub"
# record (field 2: validity) and the next record is its "fpr" (field 10:
# fingerprint). A "sub" record is a subkey; "sec"/"ssb" are secret keys.
key_fingerprint() {
    gpg --homedir "$gnupg_home" --batch --no-autostart --show-keys --with-colons "$1" \
        >"$work/colons" 2>"$work/gpg.err" ||
        die "gpg cannot read the repository key file; nothing was changed"
    n_pub=0
    pub_fpr=
    pub_validity=
    prev=
    while IFS=: read -r f1 f2 _f3 _f4 _f5 _f6 _f7 _f8 _f9 f10 _rest || [ -n "$f1" ]; do
        case "$f1" in
            pub)
                n_pub=$((n_pub + 1))
                pub_validity=$f2
                ;;
            fpr)
                [ "$prev" != pub ] || pub_fpr=$f10
                ;;
            sub | sec | ssb | crt | crs)
                die "the repository key file holds a '$f1' record (a subkey, a secret key or a certificate); expected one primary key only. Nothing was changed."
                ;;
        esac
        prev=$f1
    done <"$work/colons"
    [ "$n_pub" -eq 1 ] ||
        die "the repository key file holds $n_pub primary keys; expected exactly one. Nothing was changed."
    # Validity of a key new to this empty keyring: "-", "o" or "q";
    # "r" revoked, "e" expired, "i" invalid, "d" disabled, "n" not
    # valid. Verify on a test VM with a revoked and an expired key.
    case "$pub_validity" in
        - | o | q | '') ;;
        *) die "the repository key is not usable (gpg validity '$pub_validity': revoked, expired or invalid). Nothing was changed." ;;
    esac
    case "$pub_fpr" in
        '' | *[!0-9A-F]*) die "gpg printed no fingerprint for the repository key. Nothing was changed." ;;
    esac
    printf '%s\n' "$pub_fpr"
}

# 2c. The key is the one this script names, and nothing else. apt reads
# a Signed-By keyring named *.gpg as a binary OpenPGP keyring
# (sources.list(5) asks for keyring files; an ASCII-armored one would
# need the .asc name), so an armored download is unpacked with
# gpg --dearmor and the result is checked again.
check_key() {
    got=$(key_fingerprint "$work/key.download")
    [ "$got" = "$key_fpr" ] ||
        die "the repository key has fingerprint $got, but this script expects $key_fpr (compare it with the release notes and SECURITY.md). Stopped before sudo; nothing was changed."
    first=
    IFS= read -r first <"$work/key.download" || true
    case "$first" in
        -----BEGIN\ PGP\ PUBLIC\ KEY\ BLOCK-----*)
            gpg --homedir "$gnupg_home" --batch --no-autostart --dearmor \
                --output "$work/pezate.gpg" "$work/key.download" ||
                die "gpg --dearmor failed on the repository key; nothing was changed"
            ;;
        *) cp "$work/key.download" "$work/pezate.gpg" ;;
    esac
    got=$(key_fingerprint "$work/pezate.gpg")
    [ "$got" = "$key_fpr" ] ||
        die "the unpacked repository key has fingerprint $got, expected $key_fpr. Stopped before sudo; nothing was changed."
    say ""
    say "The key's fingerprint is $key_fpr,"
    say "as written in this script (compare it with the release notes and"
    say "SECURITY.md)."
}

# 3a. The deb822 source (sources.list(5)): only this key may sign the
# repository (Signed-By), and only amd64 indexes are fetched, so the pin
# below (which matches native-architecture packages) covers all of them.
write_sources() {
    {
        say "# Added by install_pezate.sh: the pezate preview repository."
        say "# Remove this file, $keyring and $prefs to remove it."
        say "Types: deb"
        say "URIs: $repo_url"
        say "Suites: $suite"
        say "Components: main"
        say "Architectures: amd64"
        say "Signed-By: $keyring"
    } >"$1"
}

# 3b. The pin (apt_preferences(5)). Both records pin by "origin", the
# host name of the repository in the source above, which this script
# controls; a pin on the Release file's own fields (release o=...) could
# be changed by whoever can change that file. The first record is the
# specific form (a named package): the package pezate from this host
# keeps the default priority 500. The second is the general form: every
# other package from this host gets -1, which "prevents the version from
# being installed", so this repository cannot replace openssl or any
# other package of the system. apt_preferences(5): the first matching
# specific-form record decides, and only when none matches do the
# general-form records decide. Verify on a test VM with
# `apt-cache policy pezate` and `apt-cache policy <another package the
# repository offers>`.
write_prefs() {
    {
        say "Explanation: Added by install_pezate.sh. From the pezate repository only the"
        say "Explanation: package pezate may be installed; any other package from it is refused."
        say "Package: pezate"
        say "Pin: origin \"$repo_host\""
        say "Pin-Priority: 500"
        say ""
        say "Explanation: Every other package from the pezate repository."
        say "Package: *"
        say "Pin: origin \"$repo_host\""
        say "Pin-Priority: -1"
    } >"$1"
}

# 3c. A re-run: a file that exists already must have exactly the content
# this run would write, or the script stops and leaves it to the user.
# It never replaces a key or a source line silently.
check_existing() {
    staged=$1
    dest=$2
    if [ -L "$dest" ]; then
        die "$dest is a symbolic link; install_pezate.sh does not replace it. Look at it, remove it if it is not wanted, and run install_pezate.sh again."
    fi
    [ -e "$dest" ] || return 0
    [ -r "$dest" ] || die "$dest exists and cannot be read; nothing was changed"
    if ! cmp -s "$staged" "$dest"; then
        die "$dest exists with other content than install_pezate.sh would write; it does not replace a key or a source. Look at it, remove it if it is not wanted (see \"Install with install_pezate.sh\" in packaging/README), and run install_pezate.sh again."
    fi
    say ""
    say "  $dest"
    say "    is already there with the same content; kept."
}

stage_files() {
    write_sources "$work/pezate.sources"
    write_prefs "$work/pezate.prefs"
    check_existing "$work/pezate.gpg" "$keyring"
    check_existing "$work/pezate.sources" "$sources"
    check_existing "$work/pezate.prefs" "$prefs"
}

# True when /dev/tty can be opened (under curl | bash, standard input is
# the script itself, so questions are asked on the terminal).
have_tty() {
    (: </dev/tty) 2>/dev/null
}

# 4. What will be added, then the question: Enter alone or y goes on;
# any other answer, and a read that fails, stops.
confirm() {
    say ""
    say "== What runs as root =="
    say ""
    say "install_pezate.sh (script version $version)"
    say "will run, once, as root (sudo):"
    say ""
    say "  0. copy the files below into a directory of root's own and check"
    say "     them again"
    say "  1. add the repository key"
    say "     $keyring (0644 root:root)"
    say "  2. add the apt source"
    say "     $sources"
    say "     (deb $repo_url $suite main, amd64,"
    say "     Signed-By the key above)"
    say "  3. add the pin"
    say "     $prefs"
    say "     (from $repo_host only the package pezate;"
    say "     every other package -1)"
    say "  4. apt-get update --error-on=any; on an error it removes the files it"
    say "     added in 1-3 and stops without installing"
    say "  5. apt-get install pezate (the newest pezate in the repository)"
    say ""
    say "It configures nothing and starts no service itself; the package starts"
    say "its services as described in \"Install order\" in packaging/README."
    if [ "$assume_yes" = yes ]; then
        return 0
    fi
    say ""
    have_tty || die "no terminal (/dev/tty) to ask on; pass -y to skip the question (... | bash -s -- -y)"
    printf 'Continue? [Y/n] ' >/dev/tty
    answer=
    # A read that fails (the end of input, Ctrl-D, a terminal that went
    # away) is not an answer: it stops, and is never taken as Enter.
    IFS= read -r answer </dev/tty || die "stopped (no answer was read); nothing was changed"
    case "$answer" in
        '' | y | Y | yes | YES | Yes) ;;
        *) die "stopped; nothing was changed" ;;
    esac
}

# Just before root reads them: the staged files are still regular files
# of this user in the private directory.
guard_staged() {
    if [ ! -d "$work" ] || [ -L "$work" ] || [ ! -O "$work" ] ||
        [ "$(stat -c %a "$work")" != 700 ]; then
        die "the private directory $work changed; stopped before sudo"
    fi
    for f in "$work/pezate.gpg" "$work/pezate.sources" "$work/pezate.prefs"; do
        if [ ! -f "$f" ] || [ -L "$f" ] || [ ! -O "$f" ]; then
            die "$f is no longer a file of yours; stopped before sudo"
        fi
    done
}

# 5. The fixed script run as root by /bin/sh -c. Its arguments are the
# three staged files ($1-$3), the expected key fingerprint ($4), the
# repository URL ($5), yes|no ($6) and the suite ($7); it checks the
# form of $4-$6 as check_release_values does, and $7 against the four
# suites of suite_for_os, and exits 2 on anything else. Every
# program is called by its absolute path and every destination is
# written out here.
#
# The staged files sit in a directory of the user, and another process
# of the same user could replace them between guard_staged and sudo. So
# root first copies them into a directory of its own (mktemp -d under
# /run, which only root can write; mode 0700 from mktemp(1); removed on
# exit) and uses only those copies: the keyring is checked again with
# gpg --show-keys --with-colons against an empty gpg home there, with
# the rules of key_fingerprint (exactly one pub, its fpr is $4, no
# sub/sec/ssb/crt/crs record, validity -, o, q or empty); the source and
# the pin are written again by root from $5 and must equal the staged
# copies byte for byte. A mismatch exits 3 before anything is placed.
# It then checks each destination again (a file may have appeared since
# the check above), places with install(1) mode 0644 root:root, and
# removes again only what it placed.
#
# How an update error is found: apt-get(8) exits with 100 on error, and
# --error-on=any makes it fail on any error, even a transient fetch
# error (without it a failed download of an index is only a warning).
# A repository whose signature does not verify against the Signed-By
# key is an error. Then the InRelease (or Release) file of the
# repository must be under /var/lib/apt/lists (the name is derived from
# $5 and $7 as in check_release_values), so that a source apt skipped is not
# taken for a success. An error for any other source of the system also
# stops here: the files are removed and the user can run install_pezate.sh
# again when apt-get update is clean. Exit 4 is only the root part's
# own code: run_as_root turns it into a message and the script exits
# with status 1, as for every other stop. Verify on a test VM: a wrong
# key, a missing repository and an unreachable host each end in the
# root part's exit 4 (the user sees exit status 1 and the update
# message) with the three files removed.
root_script() {
    root_sh='set -eu
    umask 022
    fpr=$4
    url=$5
    yes=$6
    suite=$7
    case "$fpr" in "" | *[!0-9A-F]*) exit 2 ;; esac
    [ ${#fpr} -eq 40 ] || exit 2
    case "$url" in https://?*) ;; *) exit 2 ;; esac
    case "${url#https://}" in *[!0-9A-Za-z./_-]* | */ | /*) exit 2 ;; esac
    case "$yes" in yes | no) ;; *) exit 2 ;; esac
    case "$suite" in bookworm | trixie | noble | resolute) ;; *) exit 2 ;; esac
    host=${url#https://}
    host=${host%%/*}
    lists=/var/lib/apt/lists/$(printf "%s" "${url#https://}" | /usr/bin/tr / _)_dists_$suite
    rtmp=$(/usr/bin/mktemp -d /run/install-pezate-root.XXXXXXXXXX)
    case "$rtmp" in /run/install-pezate-root.?*) ;; *) exit 2 ;; esac
    finish() { /usr/bin/rm -rf "$rtmp"; }
    trap finish EXIT
    trap "exit 130" HUP INT TERM
    changed() {
        echo "install_pezate.sh: $1 changed between the check and sudo; nothing was placed" >&2
        exit 3
    }
    for f in "$1" "$2" "$3"; do
        if [ ! -f "$f" ] || [ -L "$f" ]; then changed "$f"; fi
    done
    /usr/bin/cp "$1" "$rtmp/pezate.gpg"
    /usr/bin/cp "$2" "$rtmp/staged.sources"
    /usr/bin/cp "$3" "$rtmp/staged.prefs"
    /usr/bin/mkdir -m 0700 "$rtmp/gnupg"
    /usr/bin/gpg --batch --no-autostart --homedir "$rtmp/gnupg" --show-keys --with-colons "$rtmp/pezate.gpg" >"$rtmp/colons" 2>/dev/null || changed "the repository key"
    n=0
    got=
    validity=
    prev=
    while IFS=: read -r f1 f2 _f3 _f4 _f5 _f6 _f7 _f8 _f9 f10 _rest || [ -n "$f1" ]; do
        case "$f1" in
            pub) n=$((n + 1)); validity=$f2 ;;
            fpr) if [ "$prev" = pub ]; then got=$f10; fi ;;
            sub | sec | ssb | crt | crs) changed "the repository key" ;;
        esac
        prev=$f1
    done <"$rtmp/colons"
    [ "$n" -eq 1 ] || changed "the repository key"
    case "$validity" in - | o | q | "") ;; *) changed "the repository key" ;; esac
    [ "$got" = "$fpr" ] || changed "the repository key"
    printf "%s\n" "# Added by install_pezate.sh: the pezate preview repository." \
        "# Remove this file, /etc/apt/keyrings/pezate.gpg and /etc/apt/preferences.d/pezate to remove it." \
        "Types: deb" "URIs: $url" "Suites: $suite" "Components: main" \
        "Architectures: amd64" "Signed-By: /etc/apt/keyrings/pezate.gpg" >"$rtmp/pezate.sources"
    printf "%s\n" "Explanation: Added by install_pezate.sh. From the pezate repository only the" \
        "Explanation: package pezate may be installed; any other package from it is refused." \
        "Package: pezate" "Pin: origin \"$host\"" "Pin-Priority: 500" "" \
        "Explanation: Every other package from the pezate repository." \
        "Package: *" "Pin: origin \"$host\"" "Pin-Priority: -1" >"$rtmp/pezate.prefs"
    /usr/bin/cmp -s "$rtmp/staged.sources" "$rtmp/pezate.sources" || changed "the apt source"
    /usr/bin/cmp -s "$rtmp/staged.prefs" "$rtmp/pezate.prefs" || changed "the pin"
    added=
    undo() {
        for f in $added; do /usr/bin/rm -f "$f"; done
    }
    place() {
        if [ -L "$2" ]; then
            echo "install_pezate.sh: $2 is a symbolic link; not replaced" >&2
            undo; exit 3
        fi
        if [ -e "$2" ]; then
            if /usr/bin/cmp -s "$1" "$2"; then return 0; fi
            echo "install_pezate.sh: $2 appeared with other content; not replaced" >&2
            undo; exit 3
        fi
        /usr/bin/install -m 0644 -o root -g root "$1" "$2"
        added="$added $2"
    }
    [ -d /etc/apt/keyrings ] || /usr/bin/install -d -m 0755 -o root -g root /etc/apt/keyrings
    place "$rtmp/pezate.gpg" /etc/apt/keyrings/pezate.gpg
    place "$rtmp/pezate.sources" /etc/apt/sources.list.d/pezate.sources
    place "$rtmp/pezate.prefs" /etc/apt/preferences.d/pezate
    if /usr/bin/apt-get update --error-on=any &&
        { [ -f "${lists}_InRelease" ] || [ -f "${lists}_Release" ]; }; then
        :
    else
        undo
        exit 4
    fi
    if [ "$yes" = yes ]; then
        /usr/bin/apt-get install -y pezate || exit 5
    else
        /usr/bin/apt-get install pezate || exit 5
    fi'
}

# The one sudo call. No -E and no variables: sudo passes none of this
# script's environment (sudoers(5) env_reset), and the commands it runs
# are absolute paths. apt-get asks its own questions on the terminal.
# What sudo and apt-get print follows the heading directly: the next
# heading brings the one empty line after it, also when they print
# nothing.
run_as_root() {
    say ""
    say "== Installing =="
    root_script
    in=/dev/null
    if have_tty; then in=/dev/tty; fi
    rc=0
    sudo /bin/sh -c "$root_sh" install-pezate-root "$work/pezate.gpg" "$work/pezate.sources" "$work/pezate.prefs" "$key_fpr" "$repo_url" "$assume_yes" "$suite" <"$in" || rc=$?
    case "$rc" in
        0) ;;
        3) die "a file changed between the check and sudo; nothing was installed" ;;
        4) die "apt-get update reported an error (for the pezate repository or another source), or the pezate repository was not fetched. The files install_pezate.sh added were removed again and nothing was installed. Fix apt-get update and run install_pezate.sh again." ;;
        5) die "apt-get install pezate failed. The repository stays configured; retry with: sudo apt-get install pezate" ;;
        *) die "sudo or the root step failed (exit $rc); check $keyring, $sources and $prefs" ;;
    esac
}

# The language of the next steps: the first non-empty of LC_ALL,
# LC_MESSAGES and LANG (the order of the POSIX locale variables), only
# with the codeset UTF-8; anything else is en. The codeset is what
# follows the first dot of the part before any @ (locale(7)); it is
# UTF-8 when it is utf8 or utf-8 in any case.
message_lang() {
    loc=${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}
    base=${loc%%@*}
    case $base in
        *.*) codeset=${base#*.} ;;
        *) say en; return 0 ;;
    esac
    case $codeset in
        [Uu][Tt][Ff]8 | [Uu][Tt][Ff]-8) ;;
        *) say en; return 0 ;;
    esac
    case $loc in
        zh*) say zh ;;
        fr*) say fr ;;
        de*) say de ;;
        es*) say es ;;
        ja*) say ja ;;
        ko*) say ko ;;
        *) say en ;;
    esac
}

# 6. The next steps: run pezate; the rest is in pezate help. In a language
# other than English, the pezate just installed prints them (pezate
# install-message); if that fails, the English lines below are printed.
# Both are three paragraphs wrapped at 72 columns (pezate install-message
# wraps its own; the English lines are wrapped here as it would wrap them).
# When dpkg-query gives no version, the first line has none.
next_steps() {
    now=$(dpkg-query -W -f='${Version}' pezate 2>/dev/null || true)
    say ""
    say "== Next steps =="
    say ""
    lang=$(message_lang)
    if [ "$lang" != en ]; then
        if msg=$(/usr/bin/pezate install-message "$lang" 2>/dev/null) && [ -n "$msg" ]; then
            printf '%s\n' "$msg"
            return 0
        fi
    fi
    if [ -n "$now" ]; then
        say "pezate $now is installed."
    else
        say "pezate is installed."
    fi
    say ""
    say "Next: run pezate in a terminal as your normal user. It sets pezate up"
    say "and tells you if anything is left for you to do."
    say ""
    say "Details (configure by hand, upgrades, removal): pezate help"
}

main() {
    set -eu
    umask 022
    release_values
    fixed_paths
    check_release_values
    refuse_root
    parse_args "$@"
    check_system
    make_work_dir
    download_key
    check_key
    stage_files
    confirm
    guard_staged
    run_as_root
    next_steps
}

main "$@"
