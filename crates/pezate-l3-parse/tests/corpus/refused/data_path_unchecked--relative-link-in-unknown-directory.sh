# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
link_conf() {
  ln -sT -- ../shared/app.conf "$1"
}
link_conf /opt/app/current.conf
