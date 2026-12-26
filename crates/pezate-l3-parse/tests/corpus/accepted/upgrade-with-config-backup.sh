# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a pinned package version, with the configuration copied
# first and put back if the reload fails.
set -euo pipefail
conf=/etc/nginx/nginx.conf
backup=/var/backups/app/nginx.conf.orig
mkdir -p -m 0700 /var/backups/app
cp -p -T -- "$conf" "$backup"
apt-get install -y --no-install-recommends nginx=1.24.0-2+deb12u1
if ! systemctl reload nginx.service; then
  cp -p -T -- "$backup" "$conf"
  systemctl restart nginx.service
  exit 1
fi
sha256sum -- "$conf" > /var/lib/app/nginx.sum 2>&1
