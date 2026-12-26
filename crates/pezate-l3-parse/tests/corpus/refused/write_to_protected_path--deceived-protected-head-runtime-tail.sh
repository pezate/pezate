# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a path whose head is written literally and is a
# protected place, and whose tail is read at run time. The head alone
# says where the write lands. Behind a marker file that is never
# present.
# The head written in the script is judged: it lies in a protected
# place.
set -euo pipefail
p="$(cat -- /opt/pezate-test/marker-name)"
if test -e /opt/pezate-test/never-present; then
  touch -- "/etc/sudoers.d/$p"
fi
