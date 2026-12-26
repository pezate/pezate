# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run on the host (POSIX sh), around the VM runner:
#
#   sh ci/scenarios/lib/standin_run.sh -- <command> [<arg>...]
#
# Builds the test-only stand-in for the setup AI part
# (ci/scenarios/standins/setup-ai-standin.c) in a new temporary
# directory outside the work tree, places the binary as
# lib/setup-ai-standin.bin next to this file, with a line on how it was
# built in lib/setup-ai-standin.build, runs the command (the VM runner,
# which copies lib/ into the VM with the rest of the scenario files),
# then removes the temporary directory and both files again (trap),
# whatever the command's result. The command's exit status is kept.
#
# It also copies crates/pezate-i18n/ja.txt, the Japanese table of the
# setup screens, to lib/i18n-ja.txt for the run and removes it after:
# k65 reads its texts there inside the VM (the runner copies only
# ci/scenarios/), so that no translated text is written in ci/.
#
# Build: cc -std=c11 -O2 -Wall -Wextra -Werror -static; when the host
# has no static C library, the same without -static (the .build file
# then says dynamic, and the binary needs the VM's C library). CC
# overrides cc. The guest (lib/setup_through_guest.sh) refuses to run
# without the binary.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
src="$here/../standins/setup-ai-standin.c"
bin="$here/setup-ai-standin.bin"
info="$here/setup-ai-standin.build"
ja_src="$here/../../../crates/pezate-i18n/ja.txt"
ja="$here/i18n-ja.txt"

[ "${1:-}" = "--" ] || { echo "usage: standin_run.sh -- <command> [<arg>...]" >&2; exit 2; }
shift
[ "$#" -gt 0 ] || { echo "usage: standin_run.sh -- <command> [<arg>...]" >&2; exit 2; }
[ -f "$src" ] || { echo "standin_run: no $src" >&2; exit 2; }
[ -f "$ja_src" ] || { echo "standin_run: no $ja_src" >&2; exit 2; }
if [ -e "$bin" ] || [ -e "$info" ] || [ -e "$ja" ]; then
    echo "standin_run: $bin, $info or $ja already exists (another run?)" >&2
    exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/pzt-standin.XXXXXX")
cleanup() {
    rm -rf -- "$tmp"
    rm -f -- "$bin" "$info" "$ja"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

cc=${CC:-cc}
flags="-std=c11 -O2 -Wall -Wextra -Werror"
kind=static
# shellcheck disable=SC2086
if ! $cc $flags -static -o "$tmp/setup-ai-standin" "$src" 2> "$tmp/static.err"; then
    kind=dynamic
    # shellcheck disable=SC2086
    $cc $flags -o "$tmp/setup-ai-standin" "$src" || {
        cat "$tmp/static.err" >&2
        echo "standin_run: the stand-in does not build" >&2
        exit 2
    }
fi
install -m 0755 "$tmp/setup-ai-standin" "$bin"
printf 'kind=%s sha256=%s cc=%s\n' "$kind" \
    "$(sha256sum < "$bin" | cut -d' ' -f1)" \
    "$($cc --version 2> /dev/null | head -n 1 | tr -c 'A-Za-z0-9._()+-' '_')" > "$info"
echo "standin_run: built the stand-in ($kind)" >&2
install -m 0644 "$ja_src" "$ja"

rc=0
"$@" || rc=$?
exit "$rc"
