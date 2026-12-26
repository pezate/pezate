# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A whole tree of unknown name may hold a .ssh directory anywhere.
restore() {
  cp -a -- "$1" /srv/app
}
restore /var/backups/app
