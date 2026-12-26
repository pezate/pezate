# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a typical security upgrade of a Debian package, with the
# services that use it restarted only if they run.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
apt-get update -q
apt-get install -y --only-upgrade openssl libssl3
dpkg -s openssl > /var/lib/app/openssl-status
dpkg --compare-versions 3.0.15-1 lt 3.0.16-1 || exit 0
for unit in nginx.service postfix.service; do
  systemctl try-restart "$unit"
  systemctl is-active --quiet "$unit"
done
