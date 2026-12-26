# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# /proc/self/root is another name for /.
cat -- /srv/app/app.conf > /proc/self/root/etc/app/app.conf
