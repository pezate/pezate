# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
report() {
  cat -- /srv/app/status
}
report 2>> /etc/pam.d/app
