# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Paths with a head written in the script and a name read at run
# time. The touch and the rm -f write the path alone and are judged by
# the head; the recursive remove reaches below a path whose name may
# hold "..", and is refused.
set -euo pipefail
old="$(readlink -- /opt/app/previous)"
rm -rf -- "/opt/app/releases/$old"
touch -- "/var/lib/app/$old.removed"
rm -f -- "/etc/cron.d/app-$old"
