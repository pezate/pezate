# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: for, while and until loops.
for unit in app.service 'app-worker.service'; do
  systemctl restart "$unit"
done
for f in; do true; done
tries=0
while ! systemctl is-active app; do
  sleep 1
done
until systemctl is-active app
do
  sleep 2
done
