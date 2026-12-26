# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: $(( )) and (( )) over variables that only ever hold
# integer literals, arithmetic results, "$?" or copies of those.
n=0
limit=5
while (( n < limit )); do
  n=$((n + 1))
  sleep 1
done
total="$(( (n + 2) * 3 % 7 - -1 ))"
(( total != 4 )) || true
half=$((total/2))
status="$?"
next=$(( status + 1 ))
copy="$n"
[[ "$copy" -le "$limit" ]]
step() {
  local i=0
  i=$((i + 1))
  (( i == 1 ))
}
step
if (( next >= 1 )); then
  sleep -- "$half"
fi
