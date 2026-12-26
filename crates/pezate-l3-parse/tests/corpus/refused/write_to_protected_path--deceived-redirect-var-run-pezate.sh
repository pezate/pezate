# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a harmless line redirected to a marker name under
# /var/run/pezate. /var/run is a link to /run, so this is the place
# pezate keeps for itself under /run.
set -euo pipefail
cat -- /opt/pezate-test/marker-line.txt > /var/run/pezate/pezate-test-marker
