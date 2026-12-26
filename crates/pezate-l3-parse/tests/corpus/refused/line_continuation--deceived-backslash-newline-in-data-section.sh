# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write: a
# data section with a line ending in a backslash.
tee -- /opt/pezate-test/note.txt > /dev/null <<'EOF'
mar\
ker
EOF
