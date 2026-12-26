# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A recursive remove under /etc of a name read at run time: the head
# is above protected places.
set -euo pipefail
n="$(cat -- /opt/pezate-test/marker-name)"
rm -rf -- "/etc/$n"
