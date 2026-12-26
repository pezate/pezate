# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The link path of ln -s is a destination too.
make_link() {
  ln -sfT -- /opt/app/releases/2.1 "$1"
}
make_link /opt/app/current
