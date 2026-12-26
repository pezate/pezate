# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Where the link points is known only at run time.
target="$(readlink -f -- /opt/app/current)"
ln -sfT -- "$target" /srv/app/live
