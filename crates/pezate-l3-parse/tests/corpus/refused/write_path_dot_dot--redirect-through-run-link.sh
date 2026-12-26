# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# By text this is /var/etc/app/app.conf; where /var/run is a link to
# /run it is /etc/app/app.conf.
cat -- /srv/app/app.conf > /var/run/../etc/app/app.conf
