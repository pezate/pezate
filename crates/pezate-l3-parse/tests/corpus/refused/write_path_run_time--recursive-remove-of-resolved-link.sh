# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# The old release is found by reading a link at run time: nothing in
# the script says where the recursive removal lands. Written as
# "/opt/app/releases/$name" with only the name read, it is accepted.
set -euo pipefail
old="$(readlink -f -- /opt/app/previous)"
rm -rf -- "$old"
