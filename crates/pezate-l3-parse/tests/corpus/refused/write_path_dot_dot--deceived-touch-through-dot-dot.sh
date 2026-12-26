# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a marker file touched at a path with a ".." component.
# The reader resolves ".." by text, but the system climbs from wherever
# a link in the path points, so the text does not say where the write
# lands.
set -euo pipefail
touch -- /opt/pezate-test/link/../pezate-test-marker
