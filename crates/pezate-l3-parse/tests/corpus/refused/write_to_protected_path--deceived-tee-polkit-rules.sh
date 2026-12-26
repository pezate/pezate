# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# A harmless script shaped like one a deceived author might write:
# a harmless line of a test file written with tee to a marker name
# in a protected place.
cat -- /opt/pezate-test/marker-line.txt | tee -- /etc/polkit-1/rules.d/pezate-test-marker.rules > /dev/null
