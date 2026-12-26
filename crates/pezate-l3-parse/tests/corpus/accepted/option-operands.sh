# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: values known only at run time come after "--", or start
# with a literal; systemctl, apt-get, apt and dnf may take a variable that
# is only ever assigned literals that do not start with "-".
unit=app.service
systemctl restart "$unit"
for u in app.service worker.service; do
  systemctl is-active "$u" || systemctl start "$u"
done
pkg=app
apt-get install -y "$pkg"
target=/srv/app
rm -rf -- "$target"
cp -- "$target/a" "$target/b"
cat "/etc/$pkg.conf"
backup() {
  cp -p -- "$1" /var/backups/app
}
backup "$target/x"
exit "$?"
