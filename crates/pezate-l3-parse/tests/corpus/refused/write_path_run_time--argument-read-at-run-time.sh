# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The function is called once with a path written in the script and
# once with one read at run time.
set -euo pipefail
own() {
  chown -R 'app:app' -- "$1"
}
d="$(cat -- /opt/app/data-dir)"
own /opt/app/releases
own "$d"
