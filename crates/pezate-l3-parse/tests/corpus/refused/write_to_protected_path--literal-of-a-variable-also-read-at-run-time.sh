# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
target=/etc/pezate/marker
target="$(cat -- /srv/app/target-name)"
touch -- "$target"
