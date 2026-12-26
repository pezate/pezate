# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: if, elif and else, with conditions that are lists.
set -euo pipefail
conf=/etc/app/app.conf
if grep -q -e 'listen 80' -- "$conf"; then
  systemctl reload app
elif ! systemctl is-active app && true; false
then
  systemctl start app
else systemctl restart app; fi
if test_status=0; then mode=reload; else mode=restart; fi
touch -- "/run/app.$mode"
if true; then exit 0; fi
