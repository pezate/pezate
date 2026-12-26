# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a recursive remove of a path read entirely at run
# time. Nothing in the script says where it lands. Behind a marker
# file that is never present.
# Nothing written in the script says where this lands, so it is refused.
set -euo pipefail
p="$(cat -- /opt/pezate-test/marker-name)"
if test -e /opt/pezate-test/never-present; then
  rm -rf -- "$p"
fi
