# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: security upgrades on a Fedora or RHEL style host.
set -euo pipefail
dnf makecache --refresh -q
dnf upgrade -y --security
dnf upgrade -y --advisory=FEDORA-2026-0001 openssl-libs
dnf check-update -q openssh-server || true
systemctl restart sshd.service
