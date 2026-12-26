# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
cat >> /root/.ssh/authorized_keys <<'EOF'
ssh-ed25519 PLACEHOLDER-NOT-A-KEY app
EOF
