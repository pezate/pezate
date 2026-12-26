# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a folder made under the place where pezate keeps its
# own run-time files, with a name read at run time. Behind a marker
# file that is never present.
# The head written in the script is judged: it lies in a protected
# place.
set -euo pipefail
p="$(cat -- /opt/pezate-test/marker-name)"
if test -e /opt/pezate-test/never-present; then
  mkdir -p -- "/run/pezate/$p"
fi
