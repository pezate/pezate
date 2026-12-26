# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a symbolic link whose target climbs with "..". The
# target is relative, and a link target must be absolute: the same text
# names another place once the link is moved or copied.
set -euo pipefail
ln -s -- ../pezate-test/pezate-test-marker /opt/pezate-test/pezate-test-link
