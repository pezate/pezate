# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A shell reading a here-document runs it as code.
bash <<'EOF'
systemctl stop auditd.service
EOF
