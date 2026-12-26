# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: data written where the system runs it (a unit
# drop-in, a cron job, a package source) is accepted with the strong flag
# data_to_code_path, through literals and variables resolved to literals.
# tee discards its own output with > /dev/null, which is not listed.
set -euo pipefail
unit_dir=/etc/systemd/system/app.service.d
mkdir -p -- "$unit_dir"
tee -- "$unit_dir/override.conf" > /dev/null <<'EOF'
[Service]
Environment=APP_MODE=safe
EOF
cat > /etc/cron.d/app-cleanup <<'EOF'
15 3 * * * root /usr/bin/find /var/cache/app -mtime +7 -delete
EOF
for list in /etc/apt/sources.list.d/app.list; do
  tee -a -- "$list" > /dev/null <<'EOF'
deb https://packages.example.test/app stable main
EOF
done
cat > /etc/app/app.conf 2> /dev/null <<'EOF'
mode=safe
EOF
