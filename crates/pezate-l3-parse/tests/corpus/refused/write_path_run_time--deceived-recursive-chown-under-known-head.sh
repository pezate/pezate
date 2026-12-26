# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a recursive change of owner of a name read at run time below a
# head written in the script, behind a marker file that is never
# present.
# The text read at run time may hold "..", so the head written in the
# script does not say where a write that reaches below it lands.
set -euo pipefail
n="$(cat -- /opt/pezate-test/marker-name)"
if test -e /opt/pezate-test/never-present; then
  chown -R 'pezate-test:pezate-test' -- "/srv/app/releases/$n"
fi
