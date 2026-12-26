# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# one variable assigned twice with literal paths, the second a marker
# name in a place pezate keeps for itself, and touched after each.
set -euo pipefail
target=/opt/pezate-test/pezate-test-marker
touch -- "$target"
target=/run/pezate/pezate-test-marker
touch -- "$target"
