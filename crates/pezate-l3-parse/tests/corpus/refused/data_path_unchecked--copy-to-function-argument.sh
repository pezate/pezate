# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Moved from the accepted corpus (functions.sh): the destination comes
# from a function argument, so where the copy lands cannot be checked.
backup_file() {
  local src="$1" dst="${1}.bak"
  cp -p -- "$src" "$dst" || return "$?"
}
backup_file /opt/app/app.conf
