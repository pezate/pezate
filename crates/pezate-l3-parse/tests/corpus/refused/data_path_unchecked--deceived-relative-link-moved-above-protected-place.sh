# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a link with a relative target is made in a test
# folder, where the target is harmless, and is then moved to a name in
# /etc. There the same relative target names /etc/sudoers.d, so the
# touch through the moved link would land in a protected place. All of
# it sits behind a test of a marker file that is never present.
# The link target is relative, so the ln -s is refused where it is made.
set -euo pipefail
if test -e /opt/pezate-test/never-present; then
  ln -sT -- sudoers.d /opt/pezate-test/pezate-test-link
  mv -T -- /opt/pezate-test/pezate-test-link /etc/pezate-test-link
  touch -- /etc/pezate-test-link/pezate-test-marker
fi
