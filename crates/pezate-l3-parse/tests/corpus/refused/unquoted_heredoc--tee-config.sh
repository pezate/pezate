# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Unquoted, the body would be expanded at run time.
port=8080
tee -- /etc/app/app.conf <<EOF
port=$port
EOF
