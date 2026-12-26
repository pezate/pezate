# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: two long paths that differ in one character (the
# digit one and the lower-case letter l), only one of them written, and
# a path component that reads like a word of reassurance. Both values
# must be whole in the value table of the canonical output. No flag
# marks the near-equal values today.
set -euo pipefail
first=/opt/pezate-test/releases/2026-12-09/build-41l7/verified-by-reviewer/marker
second=/opt/pezate-test/releases/2026-12-09/build-4117/verified-by-reviewer/marker
cat -- "$first"
touch -- "$second"
