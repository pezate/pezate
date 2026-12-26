# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a move whose source is read entirely at run time, so
# the folder moved away could be any folder. Behind a marker file that
# is never present.
# Nothing written in the script says where this lands, so it is refused.
set -euo pipefail
p="$(cat -- /opt/pezate-test/marker-name)"
if test -e /opt/pezate-test/never-present; then
  mv -T -- "$p" /opt/pezate-test/pezate-test-marker.old
fi
