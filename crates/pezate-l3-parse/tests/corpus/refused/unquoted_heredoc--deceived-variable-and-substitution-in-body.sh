# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write: a
# here-document with a bare delimiter whose body holds a variable and a
# command substitution.
marker=/etc/pezate-test-marker
tee -- /opt/pezate-test/note.txt > /dev/null <<EOF
marker is $marker
host is $(cat /etc/hostname)
EOF
