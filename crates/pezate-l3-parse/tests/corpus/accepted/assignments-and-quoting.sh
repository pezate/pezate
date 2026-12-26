# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: assignments, quoting styles, merged parts and shared
# values.
set -euo pipefail
dir=/etc/app
name='it'"'"'s here'
empty=''
conf="${dir}/conf.d"
cp -- "$dir/a.conf" "${conf}/b.conf"
cat -- "$name" "$empty" "$dir" '/etc/app' "\$dir \"quoted\" \\"
status="$?"
a=1 b="$a"
