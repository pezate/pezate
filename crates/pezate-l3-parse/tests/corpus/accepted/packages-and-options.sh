# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: exports, package tools, options as words, values after
# "--" and exit.
export DEBIAN_FRONTEND=noninteractive
export LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC
apt-get update
apt-get install -y --no-install-recommends app=1.2.3-1
dpkg -l app 2>> /tmp/dpkg.log
rm -f -- /srv/app/-odd-name /srv/app/--
mkdir -p -m 0755 /srv/app
chown -R 'app:app' /srv/app
systemctl restart app.service
exit 0
