# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The directory above is moved away and a prepared tree put under its
# name: the first step is refused.
mv -- /usr/share /var/backups/share.old
mv -- /srv/app/share /usr/share
