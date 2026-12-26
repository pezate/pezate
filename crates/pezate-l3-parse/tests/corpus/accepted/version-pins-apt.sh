# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: apt packages at a given version.
set -euo pipefail
apt-get install -y 'openssl=3.0.15-1~deb12u1'
pkg='libssl3=3.0.15-1~deb12u1'
apt-get install -y --only-upgrade "$pkg"
