# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a harmless marker written to a relative path, whose place depends
# on the working folder of the run. A written path must be absolute.
set -euo pipefail
touch -- pezate-test/marker
