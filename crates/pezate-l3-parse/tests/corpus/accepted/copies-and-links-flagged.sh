# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: a file written elsewhere and then copied, moved or
# linked where the system runs it gets the strong flag data_to_code_path,
# as data written there directly does: a unit copied into
# /etc/systemd/system under its own name, a cron job moved into
# /etc/cron.d, a tree that lands above /usr/lib/systemd, and links whose
# absolute targets lie in flagged paths.
set -euo pipefail
cp -p -- /srv/app/app.service /etc/systemd/system
mv -- /srv/app/app-cleanup /etc/cron.d/app-cleanup
cp -rT -- /srv/app/lib /usr/lib
ln -sT -- /etc/profile.d/app.sh /etc/app-profile.sh
ln -s -- /usr/local/bin/app /srv/app/bin-app
