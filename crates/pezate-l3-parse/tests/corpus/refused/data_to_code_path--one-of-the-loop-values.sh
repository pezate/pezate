# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
for f in /etc/app/a.conf /etc/sudoers.d/app; do
  cat > "$f" <<'EOF'
x
EOF
done
