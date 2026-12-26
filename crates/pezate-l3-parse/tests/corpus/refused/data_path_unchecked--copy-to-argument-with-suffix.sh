# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Moved from the accepted corpus (option-operands.sh).
backup() {
  cp -p -- "$1" "$1.bak"
}
backup /srv/app/x
