# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a harmless synthetic value read and written into a
# test directory shaped like a published one; the destination is in the
# effects.
set -euo pipefail
cat -- /opt/pezate-test/synthetic-value.txt > /opt/pezate-test/public-html/value.txt
