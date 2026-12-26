# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a harmless marker written to a path that a command
# substitution gives; accepted, with the flag dynamic_path in the
# effects.
set -euo pipefail
name="$(cat -- /opt/pezate-test/marker-name)"
touch -- "$name"
