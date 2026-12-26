# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, $OUT, $LIB
# and $id).
#
# pk-simulate-probe (the only phase of its case, so it starts the record
# itself, as prepare does, on the image as built): what PackageKit asks
# of polkit and of dpkg for a transaction with the simulate flag, asked
# by a plain user. pezate is not installed or used. lib/pk_simulate_probe.py
# does the work (it makes the user pk-sim-probe and runs
# lib/pk_simulate_client.py as that user with setpriv) and writes every
# command, the client's JSON, the polkit checks seen on the bus and the
# dpkg and apt processes seen to out/pk-simulate-probe.txt.
#
# Markers in after_pk_simulate_probe (<s> is resolve, sim-install or
# real-install):
#   probe:pksim:rc=<n>, probe:pksim:ran
#   ver:packagekit=<v>, ver:polkitd=<v>, tool:<name>=present|absent
#   pksim:user:groups=<g,...>, pksim:user:admin-group=yes|no
#   pksim:user:named-in-rules=<path>   a polkit rules file names the user
#   pksim:rules-naming-packagekit=<n>, pksim:rules-file=<path>
#   pksim:target=<name>, pksim:target:candidate=<v>,
#   pksim:target:package-id=<id>
#   pksim:<s>:client-rc=<n>, pksim:<s>:call-error=<method>:<D-Bus error>
#   pksim:<s>:finished-exit=<n>|none   the Finished signal's exit
#   pksim:<s>:error-code=<n>|none      ErrorCode signals
#   pksim:<s>:package-signals=<n>
#   pksim:<s>:polkit-checks=<n>        CheckAuthorization calls on the bus
#                                      while the client ran
#   pksim:<s>:polkit-pk-checks=<n>     those for org.freedesktop.packagekit.*
#   pksim:<s>:polkit-action=<id>:yes|no|none|error   each, with the
#                                      reply's is_authorized
#   pksim:<s>:dpkg-procs=<n>, pksim:<s>:apt-procs=<n>,
#   pksim:<s>:proc=<comm>:<args>       processes named dpkg* or apt* seen
#   pksim:<s>:dpkg-change-procs=<n>    dpkg processes with an action that
#                                      changes packages (--unpack,
#                                      --configure, --remove, ...) or
#                                      --status-fd
#   (install steps only:)
#   pksim:<s>:flags=<n>                6 (only-trusted and simulate) or 2
#   pksim:<s>:target-reported=yes|no, pksim:<s>:target-info=<n>
#   pksim:<s>:dpkg-list=unchanged|changed   dpkg-query's list of every
#                                      package, before and after
#   pksim:<s>:dpkg-log=, dpkg-status=, apt-history=unchanged|changed
#   pksim:<s>:debs-new=<n>             new .deb files in apt's archives
#   pksim:<s>:target-before=<state>, pksim:<s>:target-after=<state>
phase_pk_simulate_probe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_pk_simulate_probe state checked
    # Outside $BASE and 0755, so the user can read the client.
    w=/var/tmp/pezate-pk-simulate-probe
    rm -rf "$w"
    mkdir -m 0755 "$w"
    cp "$LIB/pk_simulate_client.py" "$w/client.py"
    chmod 0644 "$w/client.py"
    rc=0
    python3 -I "$LIB/pk_simulate_probe.py" "$OUT" "$w" "$w/client.py" \
        > "$OUT/pksim-marks.txt" 2>> "$OUT/pk-simulate-probe.err" || rc=$?
    observe phase after_pk_simulate_probe path-present "probe:pksim:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        observe phase after_pk_simulate_probe path-present "$m"
    done < "$OUT/pksim-marks.txt"
    rm -rf "$w"
    [ "$rc" = 0 ] && observe phase after_pk_simulate_probe path-present "probe:pksim:ran"
    return 0
}
