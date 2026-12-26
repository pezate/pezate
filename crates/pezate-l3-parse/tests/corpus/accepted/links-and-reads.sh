# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: links and the paths read, with literal, resolved and dynamic values.
set -euo pipefail
conf=/etc/app/app.conf
ln -sfT /opt/app/releases/2.1 /opt/app/current
ln -s /opt/app/shared/app.conf /opt/app/current.conf
ln -s -- "$conf" /tmp/app-link
target="$(readlink -f -- /opt/app/current)"
cat -- "$conf"
head -n 5 /var/log/app.log
tail -n +2 -- /var/log/app.log
grep -q -- listen "$conf"
grep -c -e error /var/log/app.log /var/log/app.old
cmp -s /etc/app/a /etc/app/b
sha256sum -- /usr/bin/app
stat -c '%s' -- /usr/bin/app
ls -l /etc/app
realpath -- ./relative
wc -l < /etc/app/hosts
cp -a /etc/app /var/backups/app
mv /etc/app/old.conf /etc/app/old.conf.bak
cat - < /dev/null
cat -- "$target"
