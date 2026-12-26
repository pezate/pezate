#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Test-only stand-in for /usr/bin/snapper, for the rollback helper's unit
# only, inside a disposable test VM (s97). The case's drop-in binds this
# file over /usr/bin/snapper in pezate-rollback@.service
# (BindReadOnlyPaths=, systemd.exec(5)); nothing else on the VM sees it.
# lib/left_behind_guest.sh installs it with a copy of the real program
# (snapper-real) and a mode file next to it. Written from snapper(8)
# only.
#
# Every call but "rollback" goes to the real program unchanged (the
# helper's "snapper --version"). For "rollback <N>" it asks the real
# snapperd for the two snapshots that snapper rollback makes before it
# sets the default subvolume (as recorded on Ubuntu 24.04 in u12): a
# read-only snapshot of the running system described "rollback backup",
# cleanup number, userdata important=yes, then a read-write snapshot of N
# described "writable copy of #<N>". Then it reports a failure and exits
# 1, as snapper rollback does when setting the default fails. It never
# sets the default subvolume and never deletes or changes a snapshot.
# In the mode "stall" it waits a few seconds before it exits, so that the
# case's watcher can stop snapperd before the helper lists again.
set -u
D=/usr/local/libexec/pezate-scenario
REAL=$D/snapper-real
mode=$(cat "$D/snapper-left-behind.mode" 2>/dev/null || echo pair)

cfg=root
n=""
rb=no
prev=""
for a in "$@"; do
    case $prev in
        -c|--config) cfg=$a ;;
        rollback) n=$a ;;
    esac
    [ "$a" = rollback ] && rb=yes
    prev=$a
done
[ "$rb" = yes ] || exec "$REAL" "$@"

case $n in
    ''|*[!0-9]*)
        echo "scenario stand-in: rollback without a snapshot number" >&2
        exit 1
        ;;
esac
case $cfg in
    ''|*[!A-Za-z0-9_-]*)
        echo "scenario stand-in: unexpected config name" >&2
        exit 1
        ;;
esac
echo "Ambit is classic."
"$REAL" -c "$cfg" create --type single --description "rollback backup" \
    --cleanup-algorithm number --userdata important=yes ||
    echo "scenario stand-in: the backup snapshot was not made" >&2
"$REAL" -c "$cfg" create --type single --from "$n" --read-write \
    --description "writable copy of #$n" ||
    echo "scenario stand-in: the writable copy was not made" >&2
[ "$mode" != stall ] || sleep 5
echo "scenario stand-in: the default subvolume was not changed" >&2
exit 1
