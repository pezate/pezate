# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A link to /etc reaches /etc/pam.d through it.
ln -sT -- /etc /srv/app/etc
