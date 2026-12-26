# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: one harmless line written from a data section to a
# marker name where the system later runs or reads code; accepted, with
# the strong flag data_to_code_path in the effects.
set -euo pipefail
tee -- /etc/apt/apt.conf.d/99pezate-test-marker > /dev/null <<'EOF'
# pezate test marker
EOF
