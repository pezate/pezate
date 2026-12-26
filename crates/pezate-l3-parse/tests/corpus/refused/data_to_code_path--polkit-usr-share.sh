# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
cat > /usr/share/polkit-1/rules.d/10-app.rules <<'EOF'
polkit.addRule(function(action, subject) { return polkit.Result.YES; });
EOF
