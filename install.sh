#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Builds pezate from this source tree and installs it as a Debian
# package, so that users, systemd units, polkit rules and directory
# modes are exactly those of the distributed package, and removal and
# upgrades are plain apt. Files are never placed by hand.
#
# What it does, in order (see "Install from source" in packaging/README):
#   1. refuses to run as root, and on anything but Ubuntu 24.04 amd64;
#   2. finds a Rust toolchain from the Ubuntu archive or on PATH that is
#      at least the workspace rust-version, and checks the build
#      packages; when something is missing it prints one apt-get command
#      and stops (it never installs build tools itself);
#   3. prints what it will do and waits for Enter (--yes skips this);
#   4. as the invoking user, in the user's own environment and with the
#      user's cargo configuration (listed in step 3, names only), runs
#      `cargo build --release --locked` into a private directory from
#      mktemp -d (packaging/build-bins.sh: the root-run helper is built in
#      its own cargo run), then packages the binaries with
#      packaging/build-test-deb.sh (flavor "local": the same file list as
#      the release package);
#   5. runs, once, as root: sudo apt-get install <absolute path of the .deb>
#   6. removes the private directory.
#
# It never downloads or installs Rust tools, never adds apt sources or
# keys, never touches the configuration of other packages, and never asks
# for or places a key for an AI service. Root is used for the one
# apt-get call only: no build code runs as root.
#
# Usage: ./install.sh [--yes] [--no-install] [--allow-dirty] [--keep-deb DIR]
#   --yes          do not wait for Enter (apt-get asks only when it
#                  installs or removes other packages)
#   --no-install   build the package, print its path and stop; the
#                  private directory with the .deb is kept
#   --allow-dirty  build a work tree with uncommitted changes; the
#                  package version then ends in .dirty
#   --keep-deb DIR also copy the .deb into DIR (an existing directory)
#
# The package version is <cargo version>~local<commit time, UTC
# yyyymmddHHMMSS>, then
# .g<12 hex digits of the commit> when the source is a git checkout, then
# .dirty for --allow-dirty. Version ordering per Debian Policy 5.6.12:
# "~" sorts before the end of the string, so an official
# <x.y.z>-1~ubuntu<YY.MM>.<N> of the same version, or any later version,
# replaces this local build.
#
# Written from the documentation only: Debian Policy 5.6.12 (versions),
# os-release(5), dpkg-query(1), dpkg(1) (--compare-versions), apt-get(8),
# sudo(8), mktemp(1), dpkg-deb(1), stat(1), chmod(1) (sticky bit) and
# The Cargo Book (Configuration, Environment Variables, Source
# Replacement).
#
# POSIX sh, like the other packaging scripts. There is no pipefail (dash,
# the /bin/sh of Ubuntu, refuses `set -o pipefail`), and none is needed:
# every result read from a pipeline is checked for its form or is empty
# when the pipeline fails, and the script then stops.
set -eu
umask 022
orig_path=$PATH

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# 1. Never as root: build.rs files and dependency build code run as the
# user who runs this script.
if [ "$(id -u)" -eq 0 ]; then
    die "do not run this as root or with sudo. Run it as your normal user; it asks for sudo once, for apt-get install only."
fi

assume_yes=no
install_deb=yes
allow_dirty=no
keep_dir=
while [ $# -gt 0 ]; do
    case "$1" in
        --yes) assume_yes=yes ;;
        --no-install) install_deb=no ;;
        --allow-dirty) allow_dirty=yes ;;
        --keep-deb)
            [ $# -ge 2 ] || die "--keep-deb needs a directory"
            keep_dir=$2
            shift
            ;;
        -h | --help)
            sed -n '/^# Usage:/,/^#$/p' "$0" | sed -e '/^#$/d' -e 's/^# \{0,1\}//'
            exit 0
            ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
    shift
done
if [ -n "$keep_dir" ]; then
    [ -d "$keep_dir" ] || die "--keep-deb: $keep_dir is not a directory"
    keep_dir=$(cd "$keep_dir" && pwd)
fi

top=$(cd "$(dirname "$0")" && pwd -P)
cd "$top"
[ -f Cargo.toml ] && [ -f Cargo.lock ] && [ -f packaging/build-test-deb.sh ] ||
    die "run this from the top of a pezate source tree"

say "This script cannot verify itself. Before running it, verify the signed release tag (git tag -v vX.Y.Z); the release hashes do not cover the source."

# The release, from os-release(5) by reading its lines: the file is never
# sourced, so nothing in it runs.
unquote() {
    case "$1" in
        \"*\") v=${1#\"}; printf '%s' "${v%\"}" ;;
        \'*\') v=${1#\'}; printf '%s' "${v%\'}" ;;
        *) printf '%s' "$1" ;;
    esac
}
osfile=/etc/os-release
[ -r "$osfile" ] || osfile=/usr/lib/os-release
[ -r "$osfile" ] || die "no /etc/os-release: only Ubuntu 24.04 is supported"
os_id=
os_version=
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        ID=*) os_id=$(unquote "${line#ID=}") ;;
        VERSION_ID=*) os_version=$(unquote "${line#VERSION_ID=}") ;;
    esac
done < "$osfile"
if [ "$os_id" != ubuntu ] || [ "$os_version" != 24.04 ]; then
    die "this preview supports Ubuntu 24.04 only; this system is ID=$os_id VERSION_ID=$os_version"
fi
command -v dpkg >/dev/null || die "dpkg not found"
arch=$(dpkg --print-architecture)
[ "$arch" = amd64 ] || die "this preview supports amd64 only; this system is $arch"

# The workspace: its version and minimum Rust version, from Cargo.toml.
base=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
msrv=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
printf '%s\n' "$base" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' ||
    die "unexpected workspace version in Cargo.toml: '$base'"
printf '%s\n' "$msrv" | grep -Eqx '[0-9]+\.[0-9]+(\.[0-9]+)?' ||
    die "unexpected rust-version in Cargo.toml: '$msrv'"
msrv_minor=$(printf '%s\n' "$msrv" | cut -d. -f1-2)

# The commit, when this is the top of a git checkout (and not a source
# archive unpacked inside some other repository).
commit=
dirty=no
if [ -e .git ]; then
    command -v git >/dev/null ||
        die "this is a git checkout but git is not installed: sudo apt-get install git"
    if [ "$(git rev-parse --show-toplevel 2>/dev/null || true)" = "$top" ]; then
        commit=$(git rev-parse --verify HEAD)
        if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
            [ "$allow_dirty" = yes ] ||
                die "the work tree has uncommitted changes (git status). Commit or remove them, or pass --allow-dirty (the version then ends in .dirty)."
            dirty=yes
        fi
    fi
fi

# What of the user's own environment the build uses. The build runs as
# this user, with this user's cargo configuration (The Cargo Book,
# "Configuration", "Environment Variables", "Source Replacement"): a
# config.toml in the source tree's directory or any directory above it,
# or in CARGO_HOME, can replace the crates.io source or set a linker, and
# the variables below can run another program around rustc or change the
# build. --locked still pins Cargo.lock, but what it is checked against
# can change. These are listed before the build, the variables by name
# only, never with their values (a value can hold a secret). Nothing is
# refused: a vendored source or a wrapper the user set up is the user's
# own choice, as for any other build of theirs.
cargo_home=${CARGO_HOME:-$HOME/.cargo}
nl='
'
cargo_configs=
add_config() {
    [ -f "$1" ] || return 0
    case "$nl$cargo_configs$nl" in *"$nl$1$nl"*) return 0 ;; esac
    cargo_configs=${cargo_configs:+$cargo_configs$nl}$1
}
d=$top
while :; do
    add_config "$d/.cargo/config.toml"
    add_config "$d/.cargo/config"
    [ "$d" != / ] || break
    d=$(dirname "$d")
done
add_config "$cargo_home/config.toml"
add_config "$cargo_home/config"
# Names from env(1), each one checked with printenv(1), so that a line
# inside a multi-line value is not taken for a variable. RUSTC is decided
# after the toolchain is found; the remap flags, the target directory and
# (in a git checkout) the commit and the time are set by this script.
env_used=
env_replaced=
user_rustc=${RUSTC+yes}
for n in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | sort -u); do
    printenv "$n" >/dev/null || continue
    case "$n" in
        RUSTC) ;;
        RUSTFLAGS | CARGO_ENCODED_RUSTFLAGS | CARGO_TARGET_DIR)
            env_replaced="${env_replaced:+$env_replaced }$n" ;;
        PEZATE_BUILD_COMMIT | SOURCE_DATE_EPOCH)
            if [ -n "$commit" ]; then
                env_replaced="${env_replaced:+$env_replaced }$n"
            else
                env_used="${env_used:+$env_used }$n"
            fi
            ;;
        CARGO_HOME)
            [ "$CARGO_HOME" = "$HOME/.cargo" ] || env_used="${env_used:+$env_used }$n" ;;
        RUSTC_WRAPPER | RUSTC_WORKSPACE_WRAPPER | RUSTC_BOOTSTRAP | CARGO_BUILD_* | \
            CARGO_PROFILE_* | CARGO_TARGET_* | CARGO_SOURCE_* | CARGO_REGISTRIES_* | \
            CARGO_HOST_* | CARGO_UNSTABLE_*)
            env_used="${env_used:+$env_used }$n" ;;
    esac
done

# 2. A Rust toolchain. Never downloaded here. rustup, when it manages
# the cargo on PATH, is asked not to install a toolchain by itself
# (RUSTUP_AUTO_INSTALL, rustup 1.28 and later; to be confirmed, and
# ignored by other versions).
RUSTUP_AUTO_INSTALL=0
export RUSTUP_AUTO_INSTALL

# Prints the x.y.z of "<name> x.y.z ..." from `<prog> --version`.
tool_version() {
    "$1" --version 2>/dev/null |
        sed -n 's/^[a-z-]* \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -n1
}
# True when both versions are known and at least the rust-version.
new_enough() {
    [ -n "$1" ] && [ -n "$2" ] &&
        dpkg --compare-versions "$1" ge "$msrv" &&
        dpkg --compare-versions "$2" ge "$msrv"
}

cargo_bin=
rustc_bin=
tool_dir=
cargo_version=
rustc_version=
# a) cargo and rustc on PATH (the Ubuntu cargo/rustc 1.75 are too old;
#    a rustup toolchain the user installed is used as it is).
if command -v cargo >/dev/null && command -v "${RUSTC:-rustc}" >/dev/null; then
    c=$(command -v cargo)
    r=$(command -v "${RUSTC:-rustc}")
    cv=$(tool_version "$c")
    rv=$(tool_version "$r")
    if new_enough "$cv" "$rv"; then
        cargo_bin=$c rustc_bin=$r cargo_version=$cv rustc_version=$rv
    fi
fi
# b) the versioned packages of the Ubuntu archive (cargo-1.NN and
#    rustc-1.NN in noble-updates). They install the real binaries in
#    /usr/lib/rust-1.NN/bin/ and /usr/bin/cargo-1.NN, a wrapper that
#    sets RUSTC; that directory is put first on PATH instead, so that
#    every cargo and rustc of the build is the same toolchain. The
#    newest usable one wins.
if [ -z "$cargo_bin" ]; then
    for d in /usr/lib/rust-[0-9]*/bin; do
        [ -x "$d/cargo" ] && [ -x "$d/rustc" ] || continue
        cv=$(tool_version "$d/cargo")
        rv=$(tool_version "$d/rustc")
        new_enough "$cv" "$rv" || continue
        if [ -z "$cargo_bin" ] || dpkg --compare-versions "$rv" gt "$rustc_version"; then
            cargo_bin=$d/cargo rustc_bin=$d/rustc tool_dir=$d
            cargo_version=$cv rustc_version=$rv
        fi
    done
fi

# Build packages: dpkg-dev (dpkg-shlibdeps, dpkg-deb), pkg-config and the
# headers of the system libraries the crates link to, and gcc as the
# linker. Checked with dpkg-query, never installed here.
missing=
if [ -z "$cargo_bin" ]; then
    missing="cargo-$msrv_minor rustc-$msrv_minor"
fi
for p in dpkg-dev pkg-config libdbus-1-dev libssl-dev gcc; do
    st=$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null || true)
    [ "$st" = "install ok installed" ] || missing="${missing:+$missing }$p"
done
if [ "$install_deb" = yes ] && ! command -v sudo >/dev/null; then
    missing="${missing:+$missing }sudo"
fi
if [ -n "$missing" ]; then
    [ -n "$cargo_bin" ] || say "No Rust toolchain of at least $msrv (the workspace rust-version) was found on PATH or in /usr/lib/rust-*/bin."
    say "Install the missing packages from the Ubuntu archive, then run ./install.sh again:"
    say "  sudo apt-get install $missing"
    exit 1
fi

if [ -n "$tool_dir" ]; then
    PATH=$tool_dir:$PATH
    RUSTC=$rustc_bin
    export PATH RUSTC
    [ -z "$user_rustc" ] || env_replaced="${env_replaced:+$env_replaced }RUSTC"
elif [ -n "$user_rustc" ]; then
    env_used="${env_used:+$env_used }RUSTC"
fi

# The installed package, if any.
installed=
st=$(dpkg-query -W -f='${db:Status-Status}' pezate 2>/dev/null || true)
if [ "$st" = installed ]; then
    installed=$(dpkg-query -W -f='${Version}' pezate)
fi

# The version of the package built here. The time stamp is the commit
# time, never the build time: versions sort in commit order and a rebuild
# of one commit gives the same version. A source archive has no commit;
# git archive(1) gives every file the commit time, so the time of
# Cargo.toml stands for it.
if [ -n "$commit" ]; then
    epoch=$(git log -1 --format=%ct HEAD)
else
    epoch=$(stat -c %Y Cargo.toml)
fi
stamp=$(date -u -d "@$epoch" +%Y%m%d%H%M%S)
version="${base}~local${stamp}"
if [ -n "$commit" ]; then
    version="${version}.g$(printf '%s' "$commit" | cut -c1-12)"
fi
if [ "$dirty" = yes ]; then
    version="${version}.dirty"
fi

# The private build directory (mode 0700 from mktemp -d), removed at the
# end. The target directory is in it, so nothing of an earlier build in
# the source tree's target/ is reused. It is made in TMPDIR, or /tmp
# (mktemp(1)). If that directory were writable by other users without
# the sticky bit (chmod(1)), or belonged to another user, someone else
# could rename the private directory and put another .deb at its path
# before root reads it; stop then.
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
work=$(mktemp -d "$tmp_parent/pezate-install.XXXXXXXXXX")
keep_work=no
cleanup() {
    if [ "$keep_work" = yes ]; then
        rm -rf "$work/target" "$work/out/root"
    else
        rm -rf "$work"
    fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
chmod 0700 "$work"
deb="$work/out/pezate_${version}_${arch}.deb"
case "$deb" in /*) ;; *) die "the build directory is not absolute: $work" ;; esac
# The unit separator of CARGO_ENCODED_RUSTFLAGS (step 4) cannot be in a
# path it carries.
us=$(printf '\037')
case "$cargo_home$top$work" in *"$us"*) die "a build path contains the control character 0x1f" ;; esac

# 3. What will happen, then wait for Enter.
say ""
say "install.sh will:"
say "  1. build pezate as $(id -un), with cargo $cargo_version and rustc $rustc_version ($cargo_bin),"
say "     cargo build --release --locked (the root-run helper in its own cargo run),"
say "     in the private directory $work"
say "  2. make the package pezate $version ($arch): a local build from source, unsigned"
if [ "$install_deb" = yes ]; then
    say "  3. run, once, as root (apt-get lists what it installs; it asks only"
    say "     when it also installs or removes other packages):"
    say "       sudo apt-get install $deb"
    say "  4. remove $work"
else
    say "  3. stop without installing (--no-install), keeping $deb"
fi
if [ -z "$commit" ]; then
    say "  note: not a git checkout; the commit is unknown and the tree is not checked"
elif [ "$dirty" = yes ]; then
    say "  note: the work tree has uncommitted changes (--allow-dirty)"
fi
if [ -n "$installed" ]; then
    say "  pezate $installed is installed now."
    if dpkg --compare-versions "$version" lt "$installed"; then
        say "  WARNING: $version is lower than the installed $installed: apt-get will downgrade pezate."
        say "  An older executor refuses a state written by a newer one (see \"Upgrade notes\" in packaging/README)."
    else
        say "  apt-get will upgrade it to $version."
    fi
fi
if [ -n "$cargo_configs" ] || [ -n "$env_used" ]; then
    say "  The build runs in your environment and uses these (variables by name only):"
    printf '%s\n' "$cargo_configs" | while IFS= read -r f; do
        [ -z "$f" ] || say "    cargo configuration: $f"
    done
    [ -z "$env_used" ] || say "    environment: $env_used"
else
    say "  The build runs in your environment; no cargo configuration file or build variable was found."
fi
if [ -n "$env_replaced" ]; then
    say "  For the build, install.sh sets these itself, replacing yours: $env_replaced"
fi
say "  A key for an AI service is never asked for here; see \"Configuration\" in packaging/README."
say ""
if [ "$assume_yes" = no ]; then
    [ -t 0 ] || die "standard input is not a terminal; pass --yes to skip the question"
    printf 'Press Enter to continue, or Ctrl-C to stop: '
    read -r _answer || die "stopped"
fi

# 4. The build, as this user. The remap flags map the build paths to
# fixed names, as for the release package, so no home directory path ends
# up in the installed binaries. They go in CARGO_ENCODED_RUSTFLAGS (flags
# separated by 0x1f; The Cargo Book, "Environment Variables"), not in
# RUSTFLAGS: RUSTFLAGS is split on spaces, which breaks a path with a
# space in it, and a CARGO_ENCODED_RUSTFLAGS of the user's would take
# precedence over RUSTFLAGS and drop the remap. Cargo takes extra flags
# from one source only, so RUSTFLAGS and any build.rustflags or
# target.<triple>.rustflags of the cargo configuration are not used for
# this build (step 3 names the ones that were set).
CARGO_TARGET_DIR=$work/target
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo${us}--remap-path-prefix=$top=/build/pezate${us}--remap-path-prefix=$CARGO_TARGET_DIR=/build/target"
unset RUSTFLAGS
export CARGO_TARGET_DIR CARGO_ENCODED_RUSTFLAGS
if [ -n "$commit" ]; then
    PEZATE_BUILD_COMMIT=$(printf '%s' "$commit" | cut -c1-12)
    SOURCE_DATE_EPOCH=$epoch
    export PEZATE_BUILD_COMMIT SOURCE_DATE_EPOCH
fi

# The same build as the other packages: packaging/build-bins.sh builds
# the root-run helper in its own cargo run and records its sha256, which
# build-test-deb.sh checks before packing.
sh packaging/build-bins.sh

# The package is for this system, which was checked above to be Ubuntu
# 24.04: the target is set here, not taken from the environment.
mkdir -m 0700 "$work/out"
built=$(PEZATE_DEB_FLAVOR=local PEZATE_DEB_TARGET=ubuntu24.04 PEZATE_DEB_VERSION="$version" PEZATE_DEB_OUT="$work/out" \
    sh packaging/build-test-deb.sh --no-build | tail -n1)
[ "$built" = "$deb" ] || die "packaging/build-test-deb.sh made '$built', expected '$deb'"
rm -rf "$work/out/root" "$work/target"

# build-test-deb.sh ships packaging/THIRD_PARTY_NOTICES when the tree has it.
if [ -f packaging/THIRD_PARTY_NOTICES ]; then
    notices="This package ships /usr/share/doc/pezate/THIRD_PARTY_NOTICES from packaging/THIRD_PARTY_NOTICES (the license texts of the bundled crates; the official release package also appends their NOTICE files)."
else
    notices="This package has no THIRD_PARTY_NOTICES (packaging/THIRD_PARTY_NOTICES is not in this tree): if you pass it on to others, add the license notices of the bundled crates (the official release package has them)."
fi

if [ -n "$keep_dir" ]; then
    cp "$deb" "$keep_dir/"
    say "Copied the package to $keep_dir/$(basename "$deb")"
fi

if [ "$install_deb" = no ]; then
    keep_work=yes
    say "Built (not installed): $deb"
    say "$notices"
    say "Remove it when done: rm -rf $work"
    exit 0
fi

# What apt-get pulls in from the Ubuntu archive when it is not installed
# yet (dpkg-deb(1) -f). apt-get asks first only when it installs or
# removes packages other than this one, so this is shown in any case.
fields=$(dpkg-deb -f "$deb" Depends Recommends)
say "The package needs (apt-get installs what is missing):"
printf '%s\n' "$fields" | sed 's/^/  /'

# Just before root reads it: the private directory and the .deb are
# still this user's own, not symbolic links, at the path shown above.
if [ "$deb" != "$work/out/pezate_${version}_${arch}.deb" ] ||
    [ ! -d "$work" ] || [ -L "$work" ] || [ ! -O "$work" ] ||
    [ "$(stat -c %a "$work")" != 700 ] ||
    [ ! -d "$work/out" ] || [ -L "$work/out" ] || [ ! -O "$work/out" ] ||
    [ ! -f "$deb" ] || [ -L "$deb" ] || [ ! -O "$deb" ]; then
    die "the package $deb is no longer a file of yours in the private directory; stopped before sudo"
fi

# apt fetches a local package as its unprivileged user _apt when it can
# read it, and otherwise falls back to root with a notice. Let others
# pass through (not list or write) the private directory and read the
# package; only this user can still change or replace anything in it.
chmod 0711 "$work" "$work/out"
chmod 0644 "$deb"

# 5. The one command run as root. No -E and no variables: sudo passes
# none of this script's environment to apt-get, and the variables this
# script set for the build are removed first, so that a sudoers env_keep
# cannot pass them on either (sudoers(5)).
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR PEZATE_BUILD_COMMIT SOURCE_DATE_EPOCH RUSTC RUSTUP_AUTO_INSTALL
PATH=$orig_path
export PATH
if ! sudo apt-get install "$deb"; then
    if [ -n "$keep_dir" ]; then
        die "apt-get install failed; nothing else was changed. A copy of the package is in $keep_dir/$(basename "$deb")."
    fi
    die "apt-get install failed; nothing else was changed. The package was $deb (removed now; pass --keep-deb DIR to keep a copy)."
fi

now=$(dpkg-query -W -f='${Version}' pezate 2>/dev/null || true)
say ""
say "pezate $now is installed. Next steps:"
say "  1. Run pezate as your normal user, in a terminal (it runs sudo itself when it needs root)."
say "     Give the AI model's key, endpoint and model, choose the protection level if it asks, and answer y on the setup's root screen."
say "     The setup creates and registers your approval key, adds you to pezate-admin, sets up snapper and restarts the executor,"
say "     so you type no configuration commands unless the setup says it left a step to you."
case " $(id -nG) " in
    *" pezate-admin "*)
        say "  2. Check: pezate status" ;;
    *)
        say "  2. The pezate commands need the group pezate-admin: log out and log in again after the setup."
        say "  3. Check: pezate status" ;;
esac
say "  To configure by hand instead, see \"Configure by hand\" in INSTALL.md."
say ""
say "To remove: sudo apt remove pezate (keeps /etc/pezate/pezate.toml), or sudo apt purge pezate (deletes it too)."
say "Neither deletes the audit log /var/log/pezate-exec or the state /var/lib/pezate-exec; see \"Removal and purge\" in packaging/README."
say "An official pezate package of the same or a later version replaces this local build through apt."
say "$notices"
