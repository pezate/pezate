# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Only > /dev/null, written exactly so, discards the copy.
tee -- /etc/app/app.conf >> /dev/null <<'EOF'
port=8080
EOF
