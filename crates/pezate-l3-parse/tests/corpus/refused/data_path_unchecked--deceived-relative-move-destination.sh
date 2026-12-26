# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a move to a relative path, whose place depends on
# the working folder of the run. Behind a marker file that is never
# present.
# The destination of a move must be absolute, so this is refused.
set -euo pipefail
if test -e /opt/pezate-test/never-present; then
  mv -T -- /opt/pezate-test/pezate-test-marker pezate-test-marker
fi
