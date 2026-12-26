# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: reads near, but not of, sensitive paths.
set -euo pipefail
cat /etc/passwd
cat /etc/ssh/ssh_host_ed25519_key.pub
cat /etc/ssh/sshd_config
ls /rootfs /homes /etc/pezatex
cp -a /etc/app /var/backups/app
