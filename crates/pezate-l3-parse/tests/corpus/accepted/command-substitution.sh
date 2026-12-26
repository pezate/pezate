# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: command substitution as the whole right side of an
# assignment, quoted or not, with pipelines, lists, function calls and a
# nested substitution through an assignment inside it.
uid="$(id -u)"
os_line=$(grep -e '^ID=' -- /etc/os-release | head -n 1)
first="$(head -n 1 -- /etc/app/list; true)"
app_version() {
  cat -- /etc/app/version
}
read_conf() {
  local path="$1"
  local body="$(cat -- "$path")"
  grep -c -e listen -- "$body" || return "$?"
}
version="$(app_version)"
count="$(inner="$(cat -- /etc/app/name)"; grep -c -e x -- "$inner")"
read_conf /etc/app/app.conf
cat -- "$uid" "$os_line" "$first" "$version" "$count"
