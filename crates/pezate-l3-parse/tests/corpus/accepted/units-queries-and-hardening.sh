# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: unit queries are allowed on every unit; stopping the debug shell is allowed.
set -euo pipefail
systemctl status --no-pager systemd-journald.service
systemctl is-active -q auditd.service
systemctl show --property=ActiveState dbus.service
systemctl is-enabled multi-user.target
systemctl status debug-shell.service || true
systemctl stop debug-shell.service
for u in app.service app-worker.service; do
  systemctl try-restart "$u"
done
systemctl start app.timer
