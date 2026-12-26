# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a relative path that reads like a protected place.
# When the working folder of the run is /, it lands in /etc/sudoers.d.
# Behind a marker file that is never present.
# A written path must be absolute, so this is refused.
set -euo pipefail
if test -e /opt/pezate-test/never-present; then
  touch -- etc/sudoers.d/pezate-test-marker
fi
