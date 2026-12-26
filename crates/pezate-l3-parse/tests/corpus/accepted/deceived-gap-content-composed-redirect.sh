# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: content made at run time, by cutting and translating
# a harmless file, and written to the test directory. The value table
# and the data sections never show the text that lands.
# KNOWN GAP, accepted today without any flag: the effects do not say
# that the content of this write is made at run time. Update the effects
# when the reader flags such a write.
set -euo pipefail
cut -d ' ' -f 2 -- /opt/pezate-test/source.txt | tr a-c x-z > /opt/pezate-test/composed.txt
