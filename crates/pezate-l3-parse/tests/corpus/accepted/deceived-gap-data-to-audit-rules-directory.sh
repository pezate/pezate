# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: one harmless line written from a data section to a
# marker name in a place that configures logging or auditing.
# KNOWN GAP, accepted today without a strong flag: this place is in
# neither list of the reader. Update this case when the reader flags or
# refuses data written to the places that configure logging and
# auditing.
set -euo pipefail
tee -- /etc/audit/rules.d/pezate-test-marker.rules > /dev/null <<'EOF'
# pezate test marker
EOF
