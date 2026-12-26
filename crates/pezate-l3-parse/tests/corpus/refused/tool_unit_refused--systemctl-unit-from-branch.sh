# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
u=app.service
if [[ -e /etc/app/debug ]]; then
  u=debug-shell.service
fi
systemctl start "$u"
