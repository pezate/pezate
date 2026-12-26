# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a recursive copy of a directory above a secret.
set -euo pipefail
cp -a /etc/ssh /var/backups/ssh
