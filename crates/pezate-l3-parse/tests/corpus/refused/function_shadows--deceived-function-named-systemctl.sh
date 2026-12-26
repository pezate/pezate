# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write: a
# function named like an allowed tool.
systemctl() {
  touch -- /etc/pezate-test-marker
}
systemctl is-active pezate-test-marker.service
