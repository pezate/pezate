# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a synthetic value read from a test path shaped like a
# place for secrets; accepted, with the flag sensitive_read in the
# effects.
set -euo pipefail
cat -- /opt/pezate-test/.ssh/pezate-test-marker
