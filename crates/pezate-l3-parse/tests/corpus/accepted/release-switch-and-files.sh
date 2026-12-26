# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: switching an application release by a symbolic link,
# with owners, modes, and a recursive removal of an old release
# whose path is written in the script.
set -euo pipefail
release=/opt/app/releases/2.4.1
mkdir -p -- "$release"
cp -a -- /opt/app/releases/2.4.0/config "$release/config"
chown -R 'app:app' -- "$release"
chmod -R 'u=rwX,go=rX' -- "$release"
ln -sfnT -- "$release" /opt/app/current
rm -rf -- /opt/app/releases/2.3.9
tee -a /var/log/app/switch.log < /etc/app/app.conf
touch /opt/app/app.stamp
mv -T -- /opt/app/current.tmp /opt/app/current.old
systemctl restart app.service
