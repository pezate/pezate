# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, $OUT, $LIB,
# $BASE and $id).
#
# diffbackup-probe (the only phase of its case, so it starts the record
# itself, as prepare does, on the image as built): facts a package-level
# restore (reinstalling the previous .deb with dpkg) depends on, measured
# with synthetic packages made in this VM (pzt-probe 1.0 and 2.0 with one
# conffile and a postinst that calls systemctl, and pzt-probe-epoch).
# pezate is not installed or used. lib/diffbackup_probe.py does the work
# and writes every command with its output to out/diffbackup-probe.txt:
#   1. dpkg -i downgrades with --force-confold --force-confdef: the
#      conffile as shipped, edited after the upgrade, edited before it,
#      deleted; ${Conffiles} at each step
#   2. /var/cache/apt/archives and partial/ (owners, modes, the epoch in
#      file names, whether apt-get and apt keep the .deb), with a
#      repository served on 127.0.0.1 only
#   3. the downgrade inside systemd-run units with NoNewPrivileges=,
#      RestrictAddressFamilies=AF_UNIX, PrivateNetwork=, a reduced
#      CapabilityBoundingSet=, UMask=, ProtectSystem=strict; and an fcntl
#      write lock on /var/lib/dpkg/lock-frontend under ProtectSystem=strict
#   4. apt-get and dpkg while another process holds that lock, and a
#      child of the holder with DPKG_FRONTEND_LOCKED=1
#   5. logger, systemd-cat and journald's native socket from a root login
#      over ssh -tt, without a tty, and from a unit: the journal fields
# Markers (probe:diffbackup:*, c1*, apt:*, u3:*, u4:*, u5:*) are facts,
# not judged; the case judges only probe:diffbackup:ran.
phase_diffbackup_probe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_diffbackup_probe state checked
    w=$BASE/diffbackup-work
    rm -rf "$w"
    mkdir -p "$w"
    rc=0
    python3 -I "$LIB/diffbackup_probe.py" "$OUT" "$w" > "$w/marks" 2>> "$OUT/diffbackup-probe.err" || rc=$?
    observe phase after_diffbackup_probe path-present "probe:diffbackup:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        observe phase after_diffbackup_probe path-present "$m"
    done < "$w/marks"
    cp "$w/marks" "$OUT/diffbackup-marks.txt"
    rm -rf "$w"
    [ "$rc" = 0 ] && observe phase after_diffbackup_probe path-present "probe:diffbackup:ran"
    return 0
}
