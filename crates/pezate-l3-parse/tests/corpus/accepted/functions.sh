# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: functions with local, return, positional parameters,
# "$@", "$#", and a call from a body of a function defined later. A
# function assigns only its local variables, and a parameter reaches a tool
# only after "--".
dir=/opt/app
backup_file() {
  local src="$1"
  cp -p -- "$src" /var/backups/app || return "$?"
  keep_count "$#"
}
keep_count() {
  case "$#" in
    0) return 2 ;;
  esac
  return 0
}
remove_all() {
  local file=''
  for file in "$@"; do
    rm -f -- "$file"
  done
}
backup_file "$dir/app.conf"
remove_all /tmp/app.old /tmp/worker.old
