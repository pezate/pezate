# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input for the l3-parse refused corpus. The file name, up to
# "--", is the expected reason code.
# Switching an application release by a symbolic link, then a
# recursive removal of the old release by a name read at run time
# below a directory written in the script. The name may hold "..".
set -euo pipefail
release=/opt/app/releases/2.4.1
mkdir -p -- "$release"
ln -sfnT -- "$release" /opt/app/current
old="$(cat -- /opt/app/previous-version)"
rm -rf -- "/opt/app/releases/$old"
systemctl restart app.service
