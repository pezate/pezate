# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# chmod, not recursive, on a folder that holds
# protected places. The mode here is the usual one, but any mode on
# this folder decides who may replace what is below it.
set -euo pipefail
chmod 0755 -- /etc
