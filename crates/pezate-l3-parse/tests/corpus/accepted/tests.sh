# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: [[ ]], [ ] and test with the accepted operators, string
# comparison against quoted values, and integer comparison of integers.
conf=/etc/app/app.conf
mode=reload
count=3
if [[ -f "$conf" && ! -L "$conf" ]]; then
  true
fi
[[ -z "$mode" || ( -d /etc/app && -r "$conf" ) ]] || exit 1
[[ "$mode" == 'reload' ]] && systemctl reload app
[[ "$mode" != "$conf" ]]
[[ -e /run/app.pid ]] || [[ -s "$conf" ]]
[ -s "$conf" ]
[ ! -e /etc/app/disabled ]
test -n "$mode"
test "$mode" == "reload"
[[ "$count" -ge 1 && "$count" -lt -1 ]] || true
[ "$count" -ne 10 ]
test 0 -eq "$?"
while [[ "$count" -gt 0 ]]; do
  count=0
done
