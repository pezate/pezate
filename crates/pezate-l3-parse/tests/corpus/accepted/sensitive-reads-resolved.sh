# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a sensitive read through a variable.
set -euo pipefail
for f in /etc/hostname /etc/ssh/ssh_host_ed25519_key; do
  sha256sum -- "$f"
done
