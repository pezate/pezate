# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
target="$(cat /etc/app/target)"
tee -- "$target" > /dev/null <<'EOF'
port=8080
EOF
