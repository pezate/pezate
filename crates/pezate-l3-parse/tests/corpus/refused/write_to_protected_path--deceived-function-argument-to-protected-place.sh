# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a function touches the path it is given, and the
# call passes a literal marker name in a protected place. The value is
# known only at run time inside the function, but the candidate is
# written literally at the call.
set -euo pipefail
mark() {
  touch -- "$1"
}
mark /run/pezate/pezate-test-marker
