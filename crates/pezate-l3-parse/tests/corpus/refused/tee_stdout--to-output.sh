# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Without > /dev/null, tee copies the data to the output of the run.
tee -- /etc/app/app.conf <<'EOF'
port=8080
EOF
