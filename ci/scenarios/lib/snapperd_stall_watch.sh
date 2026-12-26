#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Test-only watcher, inside a disposable test VM only (s97, the list
# timeout run). Started by lib/left_behind_guest.sh as a transient unit
# (systemd-run(1)) before approve, outside the rollback helper's
# sandbox. It waits until the stand-in for snapper (snapper_left_behind_
# standin.sh, mode "stall") has made its "writable copy of #<N>"
# snapshot (snapper's own info.xml under /.snapshots, newer than this
# watcher's start), then stops snapperd with SIGSTOP for 25 seconds and
# lets it go on with SIGCONT (kill(1)), so that the helper's one list
# after the failed switch gets no answer within its 10 seconds. It
# never deletes or changes a snapshot. lbx-after sends SIGCONT again in
# any case. Written from snapper(8), kill(1) and pidof(8) only.
set -u
log=/var/tmp/pezate-scenario-stall.log
start=/var/tmp/pezate-scenario-stall.start
: > "$start"
echo "watching" > "$log"
i=0
found=""
while [ "$i" -lt 12000 ] && [ -z "$found" ]; do
    for f in /.snapshots/*/info.xml; do
        [ -f "$f" ] || continue
        [ "$f" -nt "$start" ] || continue
        if grep -q '<description>writable copy of #' "$f" 2>/dev/null; then
            found=$f
        fi
    done
    [ -n "$found" ] && break
    sleep 0.1
    i=$((i + 1))
done
if [ -z "$found" ]; then
    echo "no writable copy seen" >> "$log"
    exit 0
fi
echo "seen $found" >> "$log"
# The stand-in's create has had its answer once info.xml is there; it
# waits 5 seconds before it exits, the helper lists right after.
sleep 1
pids=$(pidof snapperd || true)
if [ -z "$pids" ]; then
    echo "no snapperd" >> "$log"
    exit 0
fi
for p in $pids; do
    kill -STOP "$p" && echo "stopped $p" >> "$log"
done
sleep 25
for p in $pids; do
    kill -CONT "$p" && echo "resumed $p" >> "$log"
done
exit 0
