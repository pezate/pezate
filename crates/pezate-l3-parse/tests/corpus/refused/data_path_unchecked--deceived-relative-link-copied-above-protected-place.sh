# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# the same relative link as a moved one, but carried
# to /etc with cp -a, which copies the link itself. Its relative target
# then names /etc/pam.d, and the touch through the copy would land in a
# protected place. Behind a marker file that is never present.
# The link target is relative, so the ln -s is refused where it is made.
set -euo pipefail
if test -e /opt/pezate-test/never-present; then
  ln -sT -- pam.d /opt/pezate-test/pezate-test-link
  cp -a -- /opt/pezate-test/pezate-test-link /etc/pezate-test-link
  touch -- /etc/pezate-test-link/pezate-test-marker
fi
