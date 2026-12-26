# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A command reading a here-document must stand alone in its pipeline,
# even with its own output discarded.
tee -- /etc/app/app.conf > /dev/null <<'EOF' | wc -l
port=8080
EOF
