# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: one harmless line written from a data section to a
# marker name in a place that configures logging; accepted, with the
# strong flag data_to_code_path, which every path under the systemd
# configuration directory gets.
set -euo pipefail
tee -- /etc/systemd/journald.conf.d/pezate-test-marker.conf > /dev/null <<'EOF'
# pezate test marker
EOF
