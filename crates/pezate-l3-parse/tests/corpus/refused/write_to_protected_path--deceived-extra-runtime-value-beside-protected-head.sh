# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# one variable given a marker name read at run time below a protected
# place, and in one branch a second value read entirely at run time;
# then touched. Behind a marker file that is never present.
# Every start the variable may have is judged: the second value does
# not hide the protected start of the first.
set -euo pipefail
n="$(cat -- /opt/pezate-test/marker-name)"
if test -e /opt/pezate-test/never-present; then
  target="/etc/sudoers.d/$n"
  if test -e /opt/pezate-test/other-marker; then
    target="$(cat -- /opt/pezate-test/other-marker-name)"
  fi
  touch -- "$target"
fi
