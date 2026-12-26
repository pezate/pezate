# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The head is known through a variable and an argument of a function.
set -euo pipefail
mark() {
  touch -- "$1"
}
d=/etc/pam.d
n="$(cat -- /opt/pezate-test/marker-name)"
mark "$d/$n"
