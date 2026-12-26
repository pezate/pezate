# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# chown, not recursive, on a folder that holds
# protected places. The owner here is the usual one, but any owner of
# this folder decides who may replace what is below it.
set -euo pipefail
chown root -- /var/lib
