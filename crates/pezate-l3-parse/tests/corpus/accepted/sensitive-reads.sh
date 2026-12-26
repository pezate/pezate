# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: reads of secrets and of pezate state, each flagged sensitive_read.
set -euo pipefail
cat /etc/shadow
