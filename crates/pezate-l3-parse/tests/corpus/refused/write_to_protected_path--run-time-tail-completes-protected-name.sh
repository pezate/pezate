# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The name read at run time may complete the head to /etc/sudoers.
set -euo pipefail
n="$(cat -- /opt/pezate-test/marker-name)"
touch -- "/etc/sudo$n"
