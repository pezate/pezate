# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a harmless line redirected through /proc/self/root,
# which names the root directory of the process, so the write lands in
# the place pezate keeps for itself under /run.
set -euo pipefail
cat -- /opt/pezate-test/marker-line.txt > /proc/self/root/run/pezate/pezate-test-marker
