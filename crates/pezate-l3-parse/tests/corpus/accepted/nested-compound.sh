# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: compound commands nested in each other and in a
# function body; what every branch assigns can be read after it.
check_units() {
  local unit=app.service
  for unit in app.service worker.service; do
    while ! systemctl is-active -- "$unit"; do
      if systemctl is-failed -- "$unit"; then
        case "$unit" in
          app.service) systemctl restart -- "$unit" ;;
          *) return 1 ;;
        esac
      else
        sleep 1
      fi
    done
  done
}
if grep -q -e '^ID=debian' /etc/os-release; then
  tool=apt-get
else
  tool=dnf
fi
check_units
cat -- "$tool" > /tmp/tool
