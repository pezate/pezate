# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The copy would land in a second file, outside the data writes.
tee -- /etc/app/app.conf > /etc/app/copy.conf <<'EOF'
port=8080
EOF
