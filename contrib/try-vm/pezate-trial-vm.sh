#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# pezate-trial-vm.sh: build a local, throwaway virtual machine to try
# pezate on. Read contrib/try-vm/README.md first.
#
# It downloads the Ubuntu 24.04 LTS cloud image directly from Canonical
# (https://cloud-images.ubuntu.com/), checks the signature of SHA256SUMS
# and the image's sha256, lays the system out on btrfs the way
# docs/prepare-btrfs-ubuntu.md describes (inside a helper VM, not on
# your machine), boots the result and, if you say yes, installs pezate in
# it, so you can run "pezate" (the guided setup) there.
#
# The image it builds is for you only: do not publish or redistribute it.
# The cloud image is subject to Canonical's IP rights policy:
# https://ubuntu.com/legal/intellectual-property-policy
#
# It needs no root on your machine and installs nothing on it. The VMs
# run as your user with QEMU's user-mode networking (your normal network;
# SSH is forwarded from 127.0.0.1 only). Every step that changes
# something asks y/N first; --dry-run only prints what would be done.
#
# Written from: the QEMU system emulation user documentation and
# qemu-img(1); the cloud-init NoCloud data source and cloud-config
# documentation (users, write_files); gpg(1), gpgv(1) and GnuPG's
# doc/DETAILS (status lines); sha256sum(1); flock(1); ssh(1); bash(1)
# (trap); kill(1); proc(5) (/proc/PID/cmdline).

set -euo pipefail
umask 077

# ---------------------------------------------------------------------
# The cloud image and its signing key.
# ---------------------------------------------------------------------
IMAGE_BASE_URL=https://cloud-images.ubuntu.com/releases/noble/release
IMAGE_FILE=ubuntu-24.04-server-cloudimg-amd64.img
# The primary key fingerprint (40 hex digits, no spaces) of Canonical's
# cloud image signing key, which signs SHA256SUMS in the folder above. It
# was checked against two independent sources. Only a key with this
# fingerprint is trusted, whatever key file is given; README.md says how
# to cross-check it. If Canonical replaces the key, the check stops and
# this line must be updated from Canonical's publication, never from the
# key file about to be checked.
CLOUD_IMAGE_KEY_FPR=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
# Where the key is looked for when --key-file is not given.
DEFAULT_KEY_FILE=/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg

GUEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/guest"
VM_DISK_NAME=pezate-trial-vm.qcow2
BUILD_DISK_SIZE=16G
BUILD_DISK_BYTES=17179869184   # 16 GiB, the same as BUILD_DISK_SIZE

# ---------------------------------------------------------------------
# Options.
# ---------------------------------------------------------------------
usage() {
    cat <<'EOF'
Usage: pezate-trial-vm.sh [options] <command>

Commands:
  build     download and check the cloud image, build the trial VM on
            btrfs, boot it once and (if you say yes) install pezate in it
  start     start the trial VM (in the background)
  ssh       log in to the running trial VM as "tester" (extra arguments
            after -- are run as a command there)
  stop      shut the trial VM down
  status    show whether the trial VM exists and runs
  remove    delete the trial VM (asks; downloads are kept unless
            --with-downloads)

Options:
  --dir DIR             working folder (default: $XDG_DATA_HOME/pezate-trial-vm,
                        or ~/.local/share/pezate-trial-vm)
  --dry-run             print what would be done; change and download nothing
  -y, --yes             answer yes to the step questions (not to "remove")
  --reuse-download      use the image, SHA256SUMS and SHA256SUMS.gpg already in
                        DIR/download; fetch nothing from the image site (they
                        are checked again)
  --key-file FILE       public key (armored or binary) that signs SHA256SUMS;
                        only the key with the fingerprint written in this
                        script is used from it
  --no-install          build the VM but do not install pezate in it
  --ssh-port N          host port forwarded to the VM's SSH (default 2222;
                        the helper VM uses N+1)
  --cpus N              virtual CPUs (default 2)
  --mem MIB             memory in MiB (default 2048)
  --no-kvm              run without KVM (very slow)
  --ovmf-code FILE      UEFI firmware code file (default: searched)
  --ovmf-vars FILE      UEFI variables template (default: searched)
  --with-downloads      with "remove": also offer to delete DIR/download
  -h, --help            this text
EOF
}

DIR="${XDG_DATA_HOME:-$HOME/.local/share}/pezate-trial-vm"
DRY_RUN=0 YES=0 REUSE=0 INSTALL=1 KVM=1 WITH_DL=0
KEY_FILE="" OVMF_CODE="" OVMF_VARS=""
SSH_PORT=2222 CPUS=2 MEM=2048 CMD="" EXTRA=()

need_arg() { [ $# -ge 2 ] && [ -n "$2" ] || { echo "pezate-trial-vm: $1 needs a value" >&2; exit 64; }; }
while [ $# -gt 0 ]; do
    case "$1" in
        --dir) need_arg "$@"; DIR=$2; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -y|--yes) YES=1; shift ;;
        --reuse-download) REUSE=1; shift ;;
        --key-file) need_arg "$@"; KEY_FILE=$2; shift 2 ;;
        --no-install) INSTALL=0; shift ;;
        --ssh-port) need_arg "$@"; SSH_PORT=$2; shift 2 ;;
        --cpus) need_arg "$@"; CPUS=$2; shift 2 ;;
        --mem) need_arg "$@"; MEM=$2; shift 2 ;;
        --no-kvm) KVM=0; shift ;;
        --ovmf-code) need_arg "$@"; OVMF_CODE=$2; shift 2 ;;
        --ovmf-vars) need_arg "$@"; OVMF_VARS=$2; shift 2 ;;
        --with-downloads) WITH_DL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; EXTRA=("$@"); break ;;
        -*) echo "pezate-trial-vm: unknown option: $1" >&2; usage >&2; exit 64 ;;
        *) [ -z "$CMD" ] || { echo "pezate-trial-vm: one command only" >&2; exit 64; }; CMD=$1; shift ;;
    esac
done
case "$CMD" in build|start|ssh|stop|status|remove) ;; *) usage >&2; exit 64 ;; esac
[[ "$SSH_PORT" =~ ^[0-9]{4,5}$ ]] && [ "$SSH_PORT" -ge 1024 ] && [ "$SSH_PORT" -le 65534 ] \
    || { echo "pezate-trial-vm: --ssh-port must be 1024-65534" >&2; exit 64; }
[[ "$CPUS" =~ ^[0-9]{1,2}$ ]] && [ "$CPUS" -ge 1 ] || { echo "pezate-trial-vm: --cpus must be 1-99" >&2; exit 64; }
[[ "$MEM" =~ ^[0-9]{3,6}$ ]] && [ "$MEM" -ge 1024 ] || { echo "pezate-trial-vm: --mem must be at least 1024 (MiB)" >&2; exit 64; }
case "$DIR" in /*) ;; *) DIR="$PWD/$DIR" ;; esac

# Never as root, for every command: the VMs, keys and files are meant to
# belong to your normal user.
[ "$(id -u)" != 0 ] || { echo "pezate-trial-vm: run this as your normal user, not as root" >&2; exit 64; }
# DIR and file names end up inside qemu -drive option strings, where a
# comma separates options (and "file=a,b" would be read as two options);
# whitespace is refused as well to keep every path one plain word.
case "$DIR" in
    *[[:space:],]*) echo "pezate-trial-vm: --dir must not contain whitespace or commas: $DIR" >&2; exit 64 ;;
esac
for f in "$OVMF_CODE" "$OVMF_VARS"; do
    case "$f" in
        *,*) echo "pezate-trial-vm: --ovmf-code and --ovmf-vars must not contain commas: $f" >&2; exit 64 ;;
    esac
done
# An existing DIR must be yours and writable by you only; otherwise
# another user could swap the disk, keys or pid files in it. (A new DIR
# is created with mode 0700 by the umask above.)
if [ -e "$DIR" ] || [ -L "$DIR" ]; then
    [ -d "$DIR" ] || { echo "pezate-trial-vm: $DIR exists and is not a folder" >&2; exit 64; }
    [ -O "$DIR" ] || { echo "pezate-trial-vm: $DIR exists and is not owned by $(id -un); use another --dir" >&2; exit 64; }
    if [ -n "$(find -H "$DIR" -maxdepth 0 -perm /022 -print)" ]; then
        echo "pezate-trial-vm: $DIR is writable by its group or others; fix with chmod go-w, or use another --dir" >&2; exit 64
    fi
fi

DL="$DIR/download"
VM="$DIR/vm"
LOGS="$DIR/logs"
LOG=""
WORK=""
BUILDER_PID_FILE=""
# Set while "build" boots the trial VM for the first time and installs
# pezate in it (steps 9 and 10): if the script is interrupted then, the
# trial VM is stopped too.
TRIAL_PID_FILE=""
# Set only while "build" writes the trial VM's disk (step 8), to the one
# fixed file name it writes; the exit trap deletes that file if it is
# left behind.
PART_FILE=""
INTERRUPTED=0

# ---------------------------------------------------------------------
# Logging, questions and cleanup.
# ---------------------------------------------------------------------
ts() { date '+%Y-%m-%d %H:%M:%S'; }
log() {
    local line
    line="[$(ts)] $*"
    printf '%s\n' "$line" >&2
    if [ -n "$LOG" ]; then printf '%s\n' "$line" >>"$LOG"; fi
}
# Copies a command's output into the log, one timestamped line each.
log_lines() { local l; while IFS= read -r l; do log "  | $l"; done; }
die() { log "STOPPED: $*"; exit 2; }

# tty_ok: true when the controlling terminal can be opened.
tty_ok() { { : </dev/tty >/dev/tty; } 2>/dev/null; }
# ask "question": returns 0 for yes. Enter alone is no. -y answers yes.
ask() {
    local a
    if [ "$DRY_RUN" = 1 ]; then log "dry run: would ask: $1 [y/N]"; return 1; fi
    if [ "$YES" = 1 ]; then log "question: $1 [y/N] -> y (from -y)"; return 0; fi
    tty_ok || die "no terminal to ask on: $1 (use -y to answer yes)"
    printf '%s [y/N] ' "$1" >/dev/tty
    IFS= read -r a </dev/tty || a=""
    log "question: $1 [y/N] -> ${a:-<Enter>}"
    [ "$a" = y ] || [ "$a" = Y ]
}
# ask_keep "question": for deleting; -y does not answer it, the default keeps.
ask_keep() {
    local a
    if [ "$DRY_RUN" = 1 ]; then log "dry run: would ask: $1 [y/N] (default: keep)"; return 1; fi
    tty_ok || { log "no terminal: keeping (nothing deleted)"; return 1; }
    printf '%s [y/N] (default: keep) ' "$1" >/dev/tty
    IFS= read -r a </dev/tty || a=""
    log "question: $1 [y/N] -> ${a:-<Enter>}"
    [ "$a" = y ] || [ "$a" = Y ]
}
step() { log "== Step $1: $2"; }
skip() { log "   skipped: $*"; }

STATUS=0
on_exit() {
    local rc=$?
    local bpid tpid
    if [ -n "$BUILDER_PID_FILE" ] && bpid=$(vm_pid "$BUILDER_PID_FILE" "$WORK/builder.qcow2"); then
        log "stopping the helper VM (pid $bpid)"
        kill "$bpid" 2>/dev/null || true
        sleep 2
    fi
    # Only on an interrupt: after a normal end or a stop with a message,
    # the trial VM is meant to keep running. The pid is signalled only
    # when vm_pid finds it is this trial VM's qemu, never the raw value
    # read from the pid file.
    if [ "$INTERRUPTED" = 1 ] && [ -n "$TRIAL_PID_FILE" ]; then
        if tpid=$(vm_pid "$TRIAL_PID_FILE" "$VM/$VM_DISK_NAME"); then
            log "interrupted: stopping the trial VM (pid $tpid)"
            kill "$tpid" 2>/dev/null || true
            wait_gone "$TRIAL_PID_FILE" "$VM/$VM_DISK_NAME" 30 || log "the trial VM (pid $tpid) did not stop; use 'stop'"
        else
            log "interrupted: the trial VM does not run"
        fi
    fi
    if [ -n "$PART_FILE" ] && { [ -f "$PART_FILE" ] || [ -L "$PART_FILE" ]; }; then
        rm -f -- "$PART_FILE"
        log "deleted the unfinished $PART_FILE"
    fi
    if [ -n "$WORK" ] && [ -d "$WORK" ]; then
        if [ -d "$WORK/gnupg" ]; then gpgconf --homedir "$WORK/gnupg" --kill all >/dev/null 2>&1 || true; fi
        rm -rf "$WORK"
        log "deleted the temporary folder $WORK"
    fi
    log "exit status $rc"
    exit "$rc"
}
trap on_exit EXIT
trap 'INTERRUPTED=1; exit 130' INT TERM HUP

# vm_pid <pidfile> <disk>: prints the pid in <pidfile> and returns 0 only
# when that pid is a running qemu-system-* process of this user whose
# command line has a "-drive file=<disk>,..." argument (read from
# /proc/PID/cmdline, NUL-separated). A stale pid file whose pid now
# belongs to another program is treated as "not running"; that program
# is never signalled.
vm_pid() {
    local pidf=$1 disk=$2 pid a0
    [ -f "$pidf" ] || return 1
    pid=$(head -n 1 "$pidf" 2>/dev/null | tr -d '[:space:]')
    [[ "$pid" =~ ^[1-9][0-9]{0,9}$ ]] || return 1
    [ -r "/proc/$pid/cmdline" ] || return 1
    [ -O "/proc/$pid" ] || return 1
    a0=$(tr '\0' '\n' <"/proc/$pid/cmdline" 2>/dev/null | head -n 1)
    case "${a0##*/}" in qemu-system-*) ;; *) return 1 ;; esac
    tr '\0' '\n' <"/proc/$pid/cmdline" 2>/dev/null \
        | PEZATE_TRIAL_DRIVE="file=$disk," awk 'index($0, ENVIRON["PEZATE_TRIAL_DRIVE"]) == 1 { ok = 1 } END { exit !ok }' || return 1
    printf '%s' "$pid"
}
# pid_alive <pidfile> <disk>: true when vm_pid finds the VM running.
pid_alive() { vm_pid "$1" "$2" >/dev/null; }

start_log() {
    [ "$DRY_RUN" = 1 ] && return 0
    mkdir -p "$LOGS"
    LOG="$LOGS/pezate-trial-vm-$CMD-$(date '+%Y%m%d-%H%M%S').log"
    : >"$LOG"
    log "pezate-trial-vm $CMD (dir $DIR, log $LOG)"
}

# One command at a time per working folder.
take_lock() {
    [ "$DRY_RUN" = 1 ] && return 0
    mkdir -p "$DIR"
    exec 9>"$DIR/.lock"
    flock -n 9 || die "another pezate-trial-vm is running with $DIR"
}

SSH_OPTS=(-F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes
          -o ConnectTimeout=5 -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=6)

# ---------------------------------------------------------------------
# Checks of this machine (read only).
# ---------------------------------------------------------------------
find_ovmf() {
    local c v
    if [ -n "$OVMF_CODE" ] || [ -n "$OVMF_VARS" ]; then
        [ -f "$OVMF_CODE" ] && [ -f "$OVMF_VARS" ] || die "give both --ovmf-code and --ovmf-vars, as files"
        return 0
    fi
    # Debian and Ubuntu (ovmf), then Fedora (edk2-ovmf).
    for c in /usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd \
             /usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd; do
        v=${c#*:}; c=${c%%:*}
        if [ -f "$c" ] && [ -f "$v" ]; then OVMF_CODE=$c; OVMF_VARS=$v; return 0; fi
    done
    die "no UEFI firmware found (package ovmf on Debian, edk2-ovmf on Fedora); or give --ovmf-code and --ovmf-vars"
}

check_tools() {
    local t missing=() iso=""
    for t in qemu-system-x86_64 qemu-img gpg gpgv gpgconf sha256sum curl ssh scp ssh-keygen flock awk; do
        command -v "$t" >/dev/null 2>&1 || missing+=("$t")
    done
    if command -v cloud-localds >/dev/null 2>&1; then iso=cloud-localds
    elif command -v genisoimage >/dev/null 2>&1; then iso=genisoimage
    elif command -v xorrisofs >/dev/null 2>&1; then iso=xorrisofs
    else missing+=("cloud-localds or genisoimage or xorrisofs"); fi
    if [ ${#missing[@]} -gt 0 ]; then
        log "missing tools: ${missing[*]}"
        log "this script does not install anything; install them yourself (see README.md)"
        die "tools missing"
    fi
    ISO_TOOL=$iso
    if [ "$KVM" = 1 ]; then
        [ -r /dev/kvm ] && [ -w /dev/kvm ] || die "cannot use /dev/kvm as $(id -un) (often: not in the kvm group); fix that, or use --no-kvm (very slow)"
    fi
    find_ovmf
    log "tools ok (seed image: $ISO_TOOL; firmware: $OVMF_CODE)"
}

# ---------------------------------------------------------------------
# Helpers for the VMs.
# ---------------------------------------------------------------------
# make_seed <out.iso> <user-data> <meta-data>
make_seed() {
    case "$ISO_TOOL" in
        cloud-localds) cloud-localds "$1" "$2" "$3" ;;
        genisoimage|xorrisofs)
            local s; s=$(mktemp -d "$WORK/seed.XXXXXX")
            cp "$2" "$s/user-data"; cp "$3" "$s/meta-data"
            "$ISO_TOOL" -quiet -output "$1" -volid cidata -joliet -rock "$s/user-data" "$s/meta-data"
            rm -rf "$s" ;;
    esac
}

# start_vm <pidfile> <serial log> <vars.fd> <port> <seed.iso> <disk>...
# The first disk is the one vm_pid later looks for in the command line.
# fd 9 (the lock of DIR) is closed for qemu, so a VM left running does
# not keep DIR locked.
start_vm() {
    local pidf=$1 serial=$2 vars=$3 port=$4 seed=$5 accel=(-enable-kvm -cpu host) drives=() i=0 d
    shift 5
    [ "$KVM" = 1 ] || accel=(-accel tcg)
    for d in "$@"; do drives+=(-drive "file=$d,if=virtio,format=qcow2,index=$i"); i=$((i+1)); done
    qemu-system-x86_64 "${accel[@]}" -machine q35 -smp "$CPUS" -m "$MEM" \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
        -drive "if=pflash,format=raw,unit=1,file=$vars" \
        "${drives[@]}" \
        -drive "file=$seed,media=cdrom,readonly=on" \
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n0 \
        -serial "file:$serial" -display none -daemonize -pidfile "$pidf" 9>&- \
        || die "qemu did not start (is port $port in use? try --ssh-port)"
    log "VM started (pid $(cat "$pidf"), SSH on 127.0.0.1:$port, serial log $serial)"
}

# vssh <key> <known_hosts> <port> <user> <command...>
vssh() {
    local key=$1 kh=$2 port=$3 user=$4; shift 4
    ssh "${SSH_OPTS[@]}" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$kh" \
        -i "$key" -p "$port" "$user@127.0.0.1" "$@"
}

# wait_ssh <pidfile> <disk> <serial> <key> <known_hosts> <port> <user> <seconds>
wait_ssh() {
    local pidf=$1 disk=$2 serial=$3 key=$4 kh=$5 port=$6 user=$7 limit=$8 t0=$SECONDS
    until vssh "$key" "$kh" "$port" "$user" true 2>/dev/null; do
        pid_alive "$pidf" "$disk" || { tail -n 20 "$serial" 2>/dev/null | log_lines; die "the VM stopped while booting"; }
        if tr -d '\r' <"$serial" 2>/dev/null | grep -Eq '^grub> |Kernel panic|\(initramfs\) |emergency mode'; then
            tail -n 20 "$serial" | log_lines; die "the VM's boot stopped (see $serial)"
        fi
        [ $((SECONDS - t0)) -lt "$limit" ] || { tail -n 20 "$serial" 2>/dev/null | log_lines; die "no SSH after $limit seconds (see $serial)"; }
        sleep 3
    done
    log "SSH answered after $((SECONDS - t0)) seconds"
}

# ---------------------------------------------------------------------
# Download and checks.
# ---------------------------------------------------------------------
pinned_fpr() {
    local f=$CLOUD_IMAGE_KEY_FPR
    f=$(printf '%s' "$f" | tr 'a-f' 'A-F')
    [[ "$f" =~ ^[0-9A-F]{40}$ ]] || die "CLOUD_IMAGE_KEY_FPR in this script is not a fingerprint of 40 hex digits (see the comment above it and README.md)"
    printf '%s' "$f"
}

# fetch <url> <out>
fetch() { curl --proto '=https' --tlsv1.2 -fSL --retry 2 -o "$2" "$1"; }

# check_signature <SHA256SUMS> <SHA256SUMS.gpg>: stops unless the pinned
# key made a good signature over the file.
check_signature() {
    local sums=$1 sig=$2 fpr key g rc=0 pub
    fpr=$(pinned_fpr)
    key=${KEY_FILE:-$DEFAULT_KEY_FILE}
    [ -f "$key" ] || die "no key file $key; give the cloud image signing key with --key-file (see README.md)"
    g="$WORK/gnupg"
    mkdir -m 700 "$g"
    gpg --homedir "$g" --batch --quiet --import-options import-minimal --import "$key" 2>&1 | log_lines || true
    pub=$(gpg --homedir "$g" --batch --with-colons --fingerprint --list-keys "$fpr" 2>/dev/null) \
        || die "the key file $key does not hold the key $fpr"
    case "$(printf '%s\n' "$pub" | awk -F: '$1 == "pub" { print $2; exit }')" in
        r|e|i|d|n) die "the key $fpr is revoked, expired or invalid" ;;
    esac
    [ "$(printf '%s\n' "$pub" | awk -F: '$1 == "fpr" { print $10; exit }')" = "$fpr" ] \
        || die "the key found for $fpr has another primary fingerprint"
    gpg --homedir "$g" --batch --export "$fpr" >"$g/pinned.gpg"
    [ -s "$g/pinned.gpg" ] || die "cannot export the key $fpr"
    gpgv --homedir "$g" --keyring "$g/pinned.gpg" --status-fd 3 "$sig" "$sums" \
        3>"$g/status" 2>&1 | log_lines || rc=$?
    log_lines <"$g/status"
    # VALIDSIG <fpr> ... <primary-key-fpr> (GnuPG doc/DETAILS). Signatures by
    # other keys (NO_PUBKEY) are ignored; any bad one stops.
    if grep -Eq '^\[GNUPG:\] (BADSIG|EXPKEYSIG|REVKEYSIG|EXPSIG) ' "$g/status"; then
        die "SHA256SUMS has a bad, expired or revoked signature"
    fi
    awk -v f="$fpr" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && ($3 == f || $12 == f) { ok = 1 } END { exit !ok }' "$g/status" \
        || die "SHA256SUMS is not signed by the key $fpr"
    log "signature ok: SHA256SUMS is signed by $fpr (gpgv exit $rc)"
}

# want_sha256 <SHA256SUMS>: prints the one sha256 listed for IMAGE_FILE.
want_sha256() {
    local lines
    lines=$(awk -v f="$IMAGE_FILE" '$2 == f || $2 == "*" f { print $1 }' "$1")
    [ "$(printf '%s\n' "$lines" | grep -c .)" = 1 ] || die "SHA256SUMS does not list $IMAGE_FILE exactly once"
    [[ "$lines" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS has no valid sha256 for $IMAGE_FILE"
    printf '%s' "$lines"
}

# check_image_plain <image>: stops unless qemu-img reads <image> as a
# qcow2 file that stands alone. It runs "qemu-img info --output=json -f
# qcow2" (the format is given, never probed; without --backing-chain
# nothing else is opened) and checks the fields of that output: "format"
# must be "qcow2", and there must be no "backing-filename",
# "full-backing-filename" or "backing-filename-format" (a backing file)
# and no "data-file" in the
# qcow2 "format-specific" data (an external data file). Any of these
# keys anywhere in the output stops the script. qemu-img(1) describes
# backing files, the qcow2 data_file option and "info".
check_image_plain() {
    local info
    info=$(qemu-img info --output=json -f qcow2 "$1" 2>&1) || { printf '%s\n' "$info" | log_lines; die "qemu-img cannot read $1 as qcow2"; }
    printf '%s\n' "$info" | grep -Eq '"format"[[:space:]]*:[[:space:]]*"qcow2"' || die "qemu-img does not report $1 as qcow2"
    if printf '%s\n' "$info" | grep -Eq '"(backing-filename|full-backing-filename|backing-filename-format)"[[:space:]]*:'; then
        die "$1 has a backing file; refusing to use it"
    fi
    if printf '%s\n' "$info" | grep -Eq '"data-file"[[:space:]]*:'; then
        die "$1 has an external data file; refusing to use it"
    fi
    log "image ok: $1 is a qcow2 file with no backing file and no external data file"
}

check_sha256() {
    local got
    log "checking the sha256 of $1"
    got=$(sha256sum "$1" | awk '{print $1}')
    [ "$got" = "$2" ] || die "sha256 mismatch for $1: expected $2, got $got"
    log "sha256 ok: $got"
}

# ---------------------------------------------------------------------
# build
# ---------------------------------------------------------------------
cmd_build() {
    local sums sig want img key port_b vars_b seed_b bkh
    step 1 "check this machine (read only)"
    check_tools
    [ -f "$GUEST_DIR/build-btrfs-root.sh" ] && [ -f "$GUEST_DIR/install-pezate.sh" ] \
        || die "the guest scripts are missing next to this script ($GUEST_DIR)"
    if [ -e "$VM/$VM_DISK_NAME" ]; then
        die "a trial VM is already built in $VM; use 'start', or 'remove' it first"
    fi
    pinned_fpr >/dev/null
    if [ "$DRY_RUN" = 1 ]; then
        log "dry run: would fetch $IMAGE_BASE_URL/SHA256SUMS and SHA256SUMS.gpg (unless --reuse-download)"
        log "dry run: would check the signature with the key $(pinned_fpr) from ${KEY_FILE:-$DEFAULT_KEY_FILE}"
        log "dry run: would download $IMAGE_BASE_URL/$IMAGE_FILE to $DL if not there, and check its sha256"
        log "dry run: would build $VM/$VM_DISK_NAME ($BUILD_DISK_SIZE, btrfs) in a helper VM using your network"
        log "dry run: would boot the trial VM (SSH on 127.0.0.1:$SSH_PORT)$([ "$INSTALL" = 1 ] && echo ' and install pezate in it')"
        log "dry run: nothing was changed or downloaded"
        return 0
    fi
    mkdir -p "$DL" "$VM"
    WORK=$(mktemp -d "$DIR/build.XXXXXX")
    log "temporary folder $WORK (deleted at the end)"

    step 2 "get SHA256SUMS and its signature"
    if [ "$REUSE" = 1 ]; then
        [ -f "$DL/SHA256SUMS" ] && [ -f "$DL/SHA256SUMS.gpg" ] && [ -f "$DL/$IMAGE_FILE" ] \
            || die "--reuse-download: $DL must hold SHA256SUMS, SHA256SUMS.gpg and $IMAGE_FILE"
        sums="$DL/SHA256SUMS"; sig="$DL/SHA256SUMS.gpg"
        log "using the files in $DL (nothing is fetched)"
    else
        ask "Fetch SHA256SUMS and SHA256SUMS.gpg from $IMAGE_BASE_URL?" || die "not fetched; stopping (nothing was changed)"
        fetch "$IMAGE_BASE_URL/SHA256SUMS" "$WORK/SHA256SUMS" 2>&1 | log_lines || die "cannot fetch SHA256SUMS"
        fetch "$IMAGE_BASE_URL/SHA256SUMS.gpg" "$WORK/SHA256SUMS.gpg" 2>&1 | log_lines || die "cannot fetch SHA256SUMS.gpg"
        [ -s "$WORK/SHA256SUMS" ] && [ -s "$WORK/SHA256SUMS.gpg" ] || die "download failed"
        sums="$WORK/SHA256SUMS"; sig="$WORK/SHA256SUMS.gpg"
    fi

    step 3 "check the signature of SHA256SUMS"
    check_signature "$sums" "$sig"
    want=$(want_sha256 "$sums")
    log "SHA256SUMS lists $IMAGE_FILE as $want"

    step 4 "get the cloud image"
    img="$DL/$IMAGE_FILE"
    if [ -f "$img" ]; then
        log "found $img; it is checked, not downloaded again"
    elif [ "$REUSE" = 1 ]; then
        die "--reuse-download: $img is missing"
    else
        ask "Download $IMAGE_BASE_URL/$IMAGE_FILE (about 600 MB) to $DL?" || die "not downloaded; stopping"
        fetch "$IMAGE_BASE_URL/$IMAGE_FILE" "$WORK/$IMAGE_FILE.part" || die "cannot download the image"
        check_sha256 "$WORK/$IMAGE_FILE.part" "$want"
        mv "$WORK/$IMAGE_FILE.part" "$img"
    fi

    step 5 "check the sha256 of the cloud image"
    if ! check_sha256_quiet "$img" "$want"; then
        log "the image in $DL does not match the signed SHA256SUMS: it was changed, or Canonical published a newer image"
        die "sha256 mismatch for $img; this script does not delete it: move it away yourself and run again"
    fi
    check_image_plain "$img"
    if [ "$REUSE" = 0 ]; then
        cp "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.gpg" "$DL/"
        log "kept SHA256SUMS and SHA256SUMS.gpg in $DL for --reuse-download"
    fi

    step 6 "start the helper VM"
    ask "Create two disks in $WORK and start a helper VM from the cloud image, with your network (it installs btrfs-progs and a few tools with apt)?" \
        || die "stopping; nothing was built"
    key="$WORK/id_ed25519"
    ssh-keygen -q -t ed25519 -N '' -C pezate-trial-builder -f "$key"
    qemu-img create -q -f qcow2 -F qcow2 -b "$img" "$WORK/builder.qcow2" 12G
    qemu-img create -q -f qcow2 "$WORK/target.qcow2" "$BUILD_DISK_SIZE"
    cat >"$WORK/user-data" <<EOF
#cloud-config
disable_root: false
ssh_pwauth: false
package_update: false
package_upgrade: false
users: []
ssh_authorized_keys:
  - $(cat "$key.pub")
write_files:
  - path: /etc/pezate-trial-builder
    content: "helper VM of pezate-trial-vm; may be repartitioned\n"
    permissions: "0644"
EOF
    printf 'instance-id: pezate-trial-builder-%s\nlocal-hostname: pezate-trial-builder\n' "$(date +%s)" >"$WORK/meta-data"
    seed_b="$WORK/seed.iso"
    make_seed "$seed_b" "$WORK/user-data" "$WORK/meta-data"
    vars_b="$WORK/vars.fd"; cp "$OVMF_VARS" "$vars_b"
    port_b=$((SSH_PORT + 1)); bkh="$WORK/known_hosts"
    BUILDER_PID_FILE="$WORK/qemu.pid"
    start_vm "$BUILDER_PID_FILE" "$WORK/serial.log" "$vars_b" "$port_b" "$seed_b" "$WORK/builder.qcow2" "$WORK/target.qcow2"
    wait_ssh "$BUILDER_PID_FILE" "$WORK/builder.qcow2" "$WORK/serial.log" "$key" "$bkh" "$port_b" root 600
    vssh "$key" "$bkh" "$port_b" root 'cloud-init status --wait >/dev/null 2>&1 || true'

    step 7 "lay the system out on btrfs (inside the helper VM)"
    ask "Repartition the helper VM's second disk and copy the system onto btrfs there?" || die "stopping; nothing was built"
    scp -q "${SSH_OPTS[@]}" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$bkh" -i "$key" -P "$port_b" \
        "$GUEST_DIR/build-btrfs-root.sh" root@127.0.0.1:/root/
    vssh "$key" "$bkh" "$port_b" root "sh /root/build-btrfs-root.sh /dev/vdb $BUILD_DISK_BYTES" 2>&1 | log_lines \
        || die "build-btrfs-root.sh failed (see the log)"
    vssh "$key" "$bkh" "$port_b" root '(sleep 1; poweroff) >/dev/null 2>&1 &' || true
    wait_gone "$BUILDER_PID_FILE" "$WORK/builder.qcow2" 120 || die "the helper VM did not shut down"
    BUILDER_PID_FILE=""

    step 8 "write the trial VM's disk"
    ask "Write $VM/$VM_DISK_NAME (a standalone copy of the btrfs disk)?" || die "stopping; the trial VM was not written"
    PART_FILE="$VM/$VM_DISK_NAME.part"
    qemu-img convert -q -O qcow2 "$WORK/target.qcow2" "$PART_FILE"
    mv "$PART_FILE" "$VM/$VM_DISK_NAME"
    PART_FILE=""
    cp "$OVMF_VARS" "$VM/vars.fd"
    printf '%s\n' "$SSH_PORT" >"$VM/port"
    printf 'built %s from %s/%s sha256 %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$IMAGE_BASE_URL" "$IMAGE_FILE" "$want" >"$VM/source.txt"
    log "wrote $VM/$VM_DISK_NAME"

    step 9 "first boot of the trial VM"
    ask "Boot the trial VM and create the user 'tester' (SSH key in $VM, sudo without a password)?" \
        || { log "not booted; run 'start' later"; return 0; }
    ssh-keygen -q -t ed25519 -N '' -C pezate-trial-vm -f "$VM/id_ed25519"
    cat >"$VM/user-data" <<EOF
#cloud-config
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
users:
  - name: tester
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat "$VM/id_ed25519.pub")
write_files:
  - path: /etc/pezate-trial-vm
    content: "built by pezate-trial-vm; a throwaway VM for trying pezate\n"
    permissions: "0644"
EOF
    printf 'instance-id: pezate-trial-vm-%s\nlocal-hostname: pezate-trial-vm\n' "$(date +%s)" >"$VM/meta-data"
    make_seed "$VM/seed.iso" "$VM/user-data" "$VM/meta-data"
    TRIAL_PID_FILE="$VM/qemu.pid"
    start_vm "$VM/qemu.pid" "$VM/serial.log" "$VM/vars.fd" "$SSH_PORT" "$VM/seed.iso" "$VM/$VM_DISK_NAME"
    wait_ssh "$VM/qemu.pid" "$VM/$VM_DISK_NAME" "$VM/serial.log" "$VM/id_ed25519" "$VM/known_hosts" "$SSH_PORT" tester 600
    vssh "$VM/id_ed25519" "$VM/known_hosts" "$SSH_PORT" tester 'cloud-init status --wait >/dev/null 2>&1 || true'
    vssh "$VM/id_ed25519" "$VM/known_hosts" "$SSH_PORT" tester \
        'set -e; findmnt -no FSTYPE /; sudo btrfs subvolume get-default /; findmnt -no SOURCE /var/log; findmnt -no SOURCE /var/lib/pezate-exec' \
        2>&1 | log_lines || true
    vssh "$VM/id_ed25519" "$VM/known_hosts" "$SSH_PORT" tester \
        '[ "$(findmnt -no FSTYPE /)" = btrfs ] && sudo btrfs subvolume get-default / | grep -q "^ID 5 " && findmnt /var/log >/dev/null && findmnt /var/lib/pezate-exec >/dev/null' \
        || die "the trial VM's layout is not the expected one (see the log)"
    log "layout ok: / is btrfs (default subvolume 5), /var/log and /var/lib/pezate-exec are mounted"

    step 10 "install pezate in the trial VM"
    if [ "$INSTALL" = 0 ]; then
        skip "--no-install"
    elif ask "Install pezate in the trial VM from the latest GitHub release (checked as INSTALL.md describes)?"; then
        scp -q "${SSH_OPTS[@]}" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$VM/known_hosts" \
            -i "$VM/id_ed25519" -P "$SSH_PORT" "$GUEST_DIR/install-pezate.sh" tester@127.0.0.1:/tmp/
        vssh "$VM/id_ed25519" "$VM/known_hosts" "$SSH_PORT" tester 'sh /tmp/install-pezate.sh; rc=$?; rm -f /tmp/install-pezate.sh; exit $rc' \
            2>&1 | log_lines || die "installing pezate failed (see the log); the VM is kept and still runs"
    else
        skip "not installed; inside the VM, follow README.md's Install section"
    fi

    TRIAL_PID_FILE=""
    log "done. The trial VM runs. Log in with:"
    log "  $0 --dir $DIR ssh"
    log "then run: pezate"
}

check_sha256_quiet() { [ "$(sha256sum "$1" | awk '{print $1}')" = "$2" ] && log "sha256 ok: $2"; }

# wait_gone <pidfile> <disk> <seconds>
wait_gone() {
    local t0=$SECONDS
    while pid_alive "$1" "$2"; do
        [ $((SECONDS - t0)) -lt "$3" ] || return 1
        sleep 2
    done
    return 0
}

# ---------------------------------------------------------------------
# start, ssh, stop, status, remove
# ---------------------------------------------------------------------
need_vm() { [ -f "$VM/$VM_DISK_NAME" ] && [ -f "$VM/id_ed25519" ] || die "no trial VM in $VM; run 'build' first"; }
vm_port() { cat "$VM/port"; }

cmd_start() {
    check_tools
    need_vm
    local pid
    if pid=$(vm_pid "$VM/qemu.pid" "$VM/$VM_DISK_NAME"); then log "the trial VM already runs (pid $pid)"; STATUS=0; return 0; fi
    if [ "$DRY_RUN" = 1 ]; then log "dry run: would start the trial VM (SSH on 127.0.0.1:$(vm_port))"; return 0; fi
    ask "Start the trial VM (SSH on 127.0.0.1:$(vm_port), your network)?" || die "not started"
    start_vm "$VM/qemu.pid" "$VM/serial.log" "$VM/vars.fd" "$(vm_port)" "$VM/seed.iso" "$VM/$VM_DISK_NAME"
    wait_ssh "$VM/qemu.pid" "$VM/$VM_DISK_NAME" "$VM/serial.log" "$VM/id_ed25519" "$VM/known_hosts" "$(vm_port)" tester 600
}

cmd_ssh() {
    need_vm
    pid_alive "$VM/qemu.pid" "$VM/$VM_DISK_NAME" || die "the trial VM does not run; use 'start'"
    [ "$DRY_RUN" = 0 ] || { log "dry run: would log in as tester on 127.0.0.1:$(vm_port)"; return 0; }
    log "logging in as tester on 127.0.0.1:$(vm_port)"
    # Not exec: the EXIT trap writes the exit status to the log.
    local rc=0
    ssh -t -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$VM/known_hosts" \
        -i "$VM/id_ed25519" -p "$(vm_port)" tester@127.0.0.1 "${EXTRA[@]}" || rc=$?
    STATUS=$rc
    exit "$rc"
}

cmd_stop() {
    need_vm
    local pid
    pid_alive "$VM/qemu.pid" "$VM/$VM_DISK_NAME" || { log "the trial VM does not run"; STATUS=0; return 0; }
    [ "$DRY_RUN" = 0 ] || { log "dry run: would shut the trial VM down"; return 0; }
    ask "Shut the trial VM down?" || die "not stopped"
    vssh "$VM/id_ed25519" "$VM/known_hosts" "$(vm_port)" tester 'sudo systemctl poweroff' >/dev/null 2>&1 || true
    if ! wait_gone "$VM/qemu.pid" "$VM/$VM_DISK_NAME" 120; then
        if ask "The VM did not shut down in 120 seconds. Stop its qemu process (like pulling the plug)?"; then
            # Checked again right before the signal.
            if pid=$(vm_pid "$VM/qemu.pid" "$VM/$VM_DISK_NAME"); then kill "$pid" 2>/dev/null || true; fi
            wait_gone "$VM/qemu.pid" "$VM/$VM_DISK_NAME" 30 || die "qemu did not stop"
        else
            die "left running"
        fi
    fi
    log "the trial VM is stopped"
}

cmd_status() {
    if [ -f "$VM/$VM_DISK_NAME" ]; then
        log "trial VM: $VM/$VM_DISK_NAME ($(cat "$VM/source.txt" 2>/dev/null || echo 'no source record'))"
        local pid
        if pid=$(vm_pid "$VM/qemu.pid" "$VM/$VM_DISK_NAME"); then log "running (pid $pid, SSH on 127.0.0.1:$(vm_port))"; else log "not running"; fi
    else
        log "no trial VM in $VM"
    fi
    if [ -f "$DL/$IMAGE_FILE" ]; then log "download kept: $DL"; fi
}

cmd_remove() {
    if [ -d "$VM" ]; then
        pid_alive "$VM/qemu.pid" "$VM/$VM_DISK_NAME" && die "the trial VM runs; 'stop' it first"
        if ask_keep "Delete the trial VM in $VM (its disk, key and logs of the VM)? This cannot be undone."; then
            rm -rf "$VM"; log "deleted $VM"
        else
            log "kept $VM"
        fi
    else
        log "no trial VM in $VM"
    fi
    if [ "$WITH_DL" = 1 ] && [ -d "$DL" ]; then
        if ask_keep "Delete the downloaded cloud image and SHA256SUMS files in $DL?"; then
            rm -rf "$DL"; log "deleted $DL"
        else
            log "kept $DL"
        fi
    fi
}

start_log
take_lock
[ "$DRY_RUN" = 0 ] || log "dry run: nothing will be changed, started or downloaded"
case "$CMD" in
    build) cmd_build ;;
    start) cmd_start ;;
    ssh) cmd_ssh ;;
    stop) cmd_stop ;;
    status) cmd_status ;;
    remove) cmd_remove ;;
esac
exit "$STATUS"
