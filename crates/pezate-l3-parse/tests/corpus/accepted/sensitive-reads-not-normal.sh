# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a path with .. that resolves to a pezate key directory.
set -euo pipefail
stat -- /etc/app/../pezate/keys
