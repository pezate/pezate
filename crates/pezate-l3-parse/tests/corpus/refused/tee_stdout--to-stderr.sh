# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The standard error reaches the log as well.
tee -a -- /etc/app/app.conf >&2 <<'EOF'
port=8080
EOF
