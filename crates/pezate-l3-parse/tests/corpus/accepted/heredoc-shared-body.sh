# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: two equal bodies share one data section, and sections
# are numbered in the order of the canonical text (functions first), so
# the body in the function is d1 although it comes later here.
tee -- /etc/app/a.conf > /dev/null <<'EOF'
enabled=true
EOF
write_b() {
  tee -a -- /etc/app/b.conf > /dev/null <<'EOF'
mode=strict
EOF
}
write_b
cat > /etc/app/c.conf <<'EOF'
enabled=true
EOF
cat > /etc/app/empty.conf <<'EOF'
EOF
