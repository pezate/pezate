# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: packages by name only, and a pinned query that changes nothing.
set -euo pipefail
apt-get install -y openssl libssl3
dnf upgrade -y python3-libs kernel-core.x86_64
dpkg -s openssl
