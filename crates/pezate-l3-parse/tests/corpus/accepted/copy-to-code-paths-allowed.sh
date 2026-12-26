# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: copies, moves and links that do not land on a refused
# or flagged path, and links that point nowhere listed, are accepted: a
# backup of sudoers read from /etc, a copy into /etc under a harmless
# name, links with absolute targets, and a
# source of unknown name copied into a directory far from listed paths.
set -euo pipefail
cp -p -- /etc/sudoers /var/backups/sudoers
cp -- /srv/app/app.conf /etc
mv -- /etc/app/pam-app.bak /var/backups/pam-app
ln -s -- /etc/app/app.conf /srv/app/app.conf
ln -sfT -- /srv/app/releases/2.1 /srv/app/current
f() {
  cp -- "$1" /srv/app/incoming
}
f /srv/app/new.conf
cp -a -- /srv/app /var/lib
