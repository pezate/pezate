# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: "--" before the operands of apt-get, dpkg, rm and cp,
# with literal and variable operands.
set -euo pipefail
pkg=app
apt-get install -y -- "$pkg"
apt-get install -y -- app-worker
dpkg -s -- "$pkg"
dpkg --compare-versions -- 1.0 lt 2.0
target=/srv/app/old
rm -f -- "$target"
rm -rf -- /srv/app/cache
cp -p -- /etc/app/app.conf "$target"
cp -- "$target" /srv/app/new
