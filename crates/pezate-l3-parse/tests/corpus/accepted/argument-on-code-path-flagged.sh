# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a function writes the path it is given. The path is
# known only at run time (dynamic_path), and every argument of every
# call is still judged: one of them is a code path, so the strong flag
# write_to_code_path is set.
set -euo pipefail
put() {
  cat -- /srv/app/app.conf > "$1"
  chmod 0644 -- "$1"
}
put /srv/app/out/app.conf
put /etc/cron.d/app
