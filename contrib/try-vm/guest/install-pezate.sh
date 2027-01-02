#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Runs as the user "tester" INSIDE the trial VM that pezate-trial-vm.sh
# built. It installs pezate the way INSTALL.md ("Verify it, read it, then
# run it") describes: it fetches install_pezate.sh, SHA256SUMS and
# SHA256SUMS.asc from the latest GitHub release and the repository key,
# checks the key's fingerprint, the signature and the script's sha256,
# and only then runs the install script (which asks sudo for root).
#
# Usage: install-pezate.sh
set -eu

# The repository key fingerprint, as published in INSTALL.md and
# SECURITY.md. Compare it with SECURITY.md if you change it.
FPR=9AFB01870A1386AD32A69A8C2ABA31D12F40F71B
B=https://github.com/pezate/pezate/releases/latest/download
KEY_URL=https://pezate.github.io/packages/pezate-archive-key.asc

fail() { echo "install-pezate: $*" >&2; exit 2; }

[ -f /etc/pezate-trial-vm ] || fail "/etc/pezate-trial-vm is missing: this is not the trial VM; stopping"
[ "$(id -u)" != 0 ] || fail "run as the normal user, not as root"

W=$(mktemp -d "${TMPDIR:-/tmp}/pezate-install.XXXXXX")
G="$W/gnupg"
trap 'rm -rf "$W"' EXIT
mkdir -m 700 "$G"
cd "$W"

get() { curl --proto '=https' --tlsv1.2 -fsSL -o "$1" "$2"; }
get install_pezate.sh "$B/install_pezate.sh"
get SHA256SUMS "$B/SHA256SUMS"
get SHA256SUMS.asc "$B/SHA256SUMS.asc"
get pezate-archive-key.asc "$KEY_URL"

keys=$(gpg --homedir "$G" --batch --no-autostart --show-keys --with-colons pezate-archive-key.asc)
[ "$(printf '%s\n' "$keys" | grep -c '^pub:')" = 1 ] || fail "the key file does not hold exactly one key"
case "$(printf '%s\n' "$keys" | awk -F: '$1 == "pub" { print $2 }')" in
    -|o|q|'') ;;
    *) fail "the key is revoked, expired or invalid" ;;
esac
got=$(printf '%s\n' "$keys" | awk -F: '$1 == "fpr" { print $10 }')
[ "$got" = "$FPR" ] || fail "the key fingerprint is not $FPR (got: $got)"
gpg --homedir "$G" --batch --no-autostart --dearmor <pezate-archive-key.asc >pezate.gpg
gpgv --homedir "$G" --keyring ./pezate.gpg SHA256SUMS.asc SHA256SUMS || fail "bad signature on SHA256SUMS"
grep ' install_pezate.sh$' SHA256SUMS | sha256sum --strict --check - || fail "install_pezate.sh does not match SHA256SUMS"
grep -q "$FPR" install_pezate.sh || fail "install_pezate.sh does not name the fingerprint $FPR"

echo "install-pezate: checks passed; running install_pezate.sh -y"
bash ./install_pezate.sh -y
