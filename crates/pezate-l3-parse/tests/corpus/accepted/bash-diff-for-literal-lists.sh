# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: for loops over literal lists, nested, with quoted items,
# items with blanks, and an empty list.
for f in /etc/app/a.conf '/etc/app/b c.conf' "/etc/app/d.conf"; do
  cp -p -- "$f" /var/backups/app
done
for n in 1 2 3; do
  for u in app.service 'worker.service'; do
    systemctl restart "$u"
  done
  cat -- "$n"
done
for u in; do
  systemctl restart "$u"
done
