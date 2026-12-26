# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Where the data lands is known only at run time.
write_conf() {
  cat > "$1" <<'EOF'
port=8080
EOF
}
write_conf /etc/app/app.conf
