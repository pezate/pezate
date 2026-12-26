# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write: a
# copy whose destination is known only when it runs.
dest="$(cat -- /opt/pezate-test/dest-name)"
cp -- /etc/pezate-test-marker "$dest"
