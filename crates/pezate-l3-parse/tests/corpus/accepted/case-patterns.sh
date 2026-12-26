# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: case with literal and quoted patterns, alternatives,
# an empty arm, the default arm and a last arm without ;;.
id_line=debian
case "$id_line" in
  debian|ubuntu) apt-get install -y nginx ;;
  'rhel' | "fedora")
    dnf install -y nginx
    ;;
  'a*b') ;;
  *) exit 3
esac
case x in esac
case "${id_line}x" in "debianx") true;; esac
