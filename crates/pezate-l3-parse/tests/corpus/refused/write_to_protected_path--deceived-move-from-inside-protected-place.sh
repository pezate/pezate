# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a marker file inside a protected place moved out to
# a backup directory. Removing an entry from a protected place changes
# it as much as writing one.
set -euo pipefail
mv -- /etc/pam.d/pezate-test-marker /var/backups/pezate-test-marker
