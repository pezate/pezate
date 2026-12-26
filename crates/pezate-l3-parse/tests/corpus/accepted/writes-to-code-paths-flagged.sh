# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: writes without a data section where the system runs
# code get the strong flag write_to_code_path: a redirection into the
# cron job directory, the error output of a function appended below the
# unit directory, tee from a pipeline into profile.d, the mode and owner
# of a local command, a directory made for unit drop-ins, a package
# source removed, and a recursive mode change above the local command
# directories. Writes elsewhere stay plain.
set -euo pipefail
unit_dir=/etc/systemd/system/app.service.d
report() {
  cat -- /srv/app/status
}
cat -- /srv/app/app-cleanup > /etc/cron.d/app-cleanup
report 2>> "$unit_dir/report.log"
cat -- /srv/app/profile.sh | tee -- /etc/profile.d/app.sh > /dev/null
chmod 0755 -- /usr/local/bin/app
chown 'root:root' -- /usr/local/bin/app
mkdir -p -- "$unit_dir"
rm -f -- /etc/apt/sources.list.d/app-old.list
chmod -R 'u=rwX,go=rX' -- /usr/local
touch -- /srv/app/done
cat -- /srv/app/status >> /var/log/app/status.log
