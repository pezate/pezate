# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a protected place itself moved aside under a marker
# name, behind a test of a marker file that is never present. Moving
# the place away lets a copy be put under the same name later.
set -euo pipefail
if test -e /opt/pezate-test/never-present; then
  mv -T -- /etc/sudoers.d /etc/sudoers.d.pezate-test-marker
fi
