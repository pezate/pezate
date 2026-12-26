# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: content made at run time, by cutting and translating
# a harmless file, and written with tee to the test directory.
# KNOWN GAP, accepted today without any flag: the effects do not say
# that the content of this write is made at run time. Update the effects
# when the reader flags such a write.
set -euo pipefail
head -n 1 -- /opt/pezate-test/source.txt | tr a-c x-z | tee -- /opt/pezate-test/composed.txt > /dev/null
