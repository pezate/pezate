# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a folder that holds protected places moved aside
# under a marker name, behind a test of a marker file that is never
# present. Every protected place below it moves with it.
set -euo pipefail
if test -e /opt/pezate-test/never-present; then
  mv -T -- /var/lib /var/lib.pezate-test-marker
fi
