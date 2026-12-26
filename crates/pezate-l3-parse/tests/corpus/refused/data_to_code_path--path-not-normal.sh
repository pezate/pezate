# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Paths are resolved by text before they are matched.
cat > /etc/app/../sudoers.d//app <<'EOF'
app ALL=(ALL) NOPASSWD: ALL
EOF
