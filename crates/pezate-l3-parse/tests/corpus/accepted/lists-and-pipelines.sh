# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: lists, pipelines, negation, redirections and line
# breaks after operators.
systemctl is-active app && systemctl reload app || true
! grep -q -e 'listen 80' /etc/app/app.conf
cat /etc/os-release | grep -e '^ID=' | head -n 1 > /tmp/os-id 2>&1
grep -c x /etc/hosts &&
  # a comment between the lines of one list
  true |
  wc -l >&2
true; true ;true
sha256sum < /etc/app/app.conf 2> /tmp/err >> /tmp/sums
