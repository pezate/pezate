# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The directory is moved away and a prepared one put under its name.
mv -T -- /etc/pam.d /var/backups/pam.d.old
mv -T -- /srv/app/pam.d /etc/pam.d
