# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
put() {
  cat -- /srv/app/a > "$1"
}
put /srv/app/out
put /etc/sudoers.d/app
