# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
for f in /srv/app/a /etc/polkit-1/rules.d/10-app.rules; do
  chmod 0644 -- "$f"
done
