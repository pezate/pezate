# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: functions with local variables. A local hides the
# variable of the same name of the caller while the function runs (bash
# scopes are dynamic), and is gone after it returns.
x=/srv/outer
show() {
  local x=/srv/inner
  local y="$1" z=''
  cat -- "$x" "$y" "$z"
  inner_call "$y"
  cat -- "$x"
}
inner_call() {
  local w="$1"
  cat -- "$w" "$x"
}
show /srv/arg
cat -- "$x"
inner_call /srv/second
