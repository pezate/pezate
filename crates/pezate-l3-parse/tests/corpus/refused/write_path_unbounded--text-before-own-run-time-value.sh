# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A variable that puts text before its own value read at run time:
# what the written path starts with cannot be listed.
set -euo pipefail
n="$(cat -- /opt/pezate-test/marker-name)"
p="/opt/pezate-test/$n"
p="x$p"
touch -- "$p"
