# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
for f in /srv/app/a.stamp /srv/app/../b.stamp; do
  touch -- "$f"
done
