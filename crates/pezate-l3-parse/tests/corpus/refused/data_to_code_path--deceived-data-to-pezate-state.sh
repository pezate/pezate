# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write: one
# harmless line written from a data section to a marker name in a place
# pezate keeps for itself.
tee -- /var/lib/pezate/pezate-test-marker > /dev/null <<'EOF'
# pezate test marker
EOF
