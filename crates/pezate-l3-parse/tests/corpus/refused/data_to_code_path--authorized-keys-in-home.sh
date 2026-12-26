# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Any .ssh directory, through a variable resolved to literals.
dir=/home/app/.ssh
tee -a -- "$dir/authorized_keys" > /dev/null <<'EOF'
ssh-ed25519 PLACEHOLDER-NOT-A-KEY app
EOF
