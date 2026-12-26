# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
cat >> /etc/ld.so.preload <<'EOF'
/usr/local/lib/libapp.so
EOF
