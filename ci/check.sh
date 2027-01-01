#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Runs the same checks locally, in CI and in test VMs. Needs no root.
# Stops at the first failing step; the exit code is the result
# (0 = all selected steps passed, non-zero = a step failed).
#
# Usage: sh ci/check.sh [--offline] [--stable-only | --msrv-only | --lint-only]
#                       [--skip-msrv]
#
# With no arguments it runs every step:
#   lint:   SPDX headers, ASCII-only text files except *.md, no
#           invisible or bidi control characters in *.md, and no
#           license or copyright text of other projects
#   stable: cargo fetch, cargo fmt --check, cargo clippy -D warnings,
#           cargo test, the terminal tests on a pseudo-terminal (ci/tui)
#   msrv:   cargo +1.85 fetch and test, only when the 1.85 toolchain is installed
#           (skipped with a note otherwise)
#
# Options:
#   --offline      pass --offline to cargo (local runs without network)
#   --stable-only  run only the stable steps
#   --msrv-only    run only the MSRV step; a missing 1.85 toolchain is an error
#   --lint-only    run only the SPDX and ASCII checks
#   --skip-msrv    do not run the MSRV step
#
# Environment:
#   PEZATE_CHECK_SKIP_MSRV=1  same as --skip-msrv
#   PEZATE_STABLE             toolchain for the stable steps, e.g. 1.97.1
#                             (default: unset, uses the rustup default)
#   PEZATE_MSRV               MSRV toolchain name (default 1.85)
#   PEZATE_MSRV_TARGET_DIR    target dir for the MSRV build (default
#                             target/msrv, so it does not evict stable builds)

set -eu

msrv="${PEZATE_MSRV:-1.85}"
stable_tc=""
if [ -n "${PEZATE_STABLE:-}" ]; then
    stable_tc="+$PEZATE_STABLE"
fi
offline=""
mode="all"
skip_msrv="${PEZATE_CHECK_SKIP_MSRV:-}"

usage() {
    sed -n '9,10p' "$0" | sed 's/^# //' >&2
}

for arg in "$@"; do
    case "$arg" in
        --offline) offline="--offline" ;;
        --stable-only) mode="stable" ;;
        --msrv-only) mode="msrv" ;;
        --lint-only) mode="lint" ;;
        --skip-msrv) skip_msrv=1 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "check.sh: unknown argument: $arg" >&2; usage; exit 2 ;;
    esac
done

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

step() {
    printf '\n==> %s\n' "$*"
}

run() {
    step "$*"
    "$@"
}

# As run, but with no descriptor above 2 open: one the caller left open
# without close-on-exec reaches every test process and the processes
# they start. The ELF parser child of pezated-scan refuses to start with
# such a descriptor open (it has no safe way to close it), so the scan
# tests would see elf_child_failed. A CI runner may leave some open.
# Each one found is named (number and kind, never a path) and closed
# before the command is executed.
run_tests() {
    step "$*"
    python3 -I -c '
import os, sys
found = []
for name in os.listdir("/proc/self/fd"):
    fd = int(name)
    if fd <= 2:
        continue
    try:
        if not os.get_inheritable(fd):
            continue
        target = os.readlink("/proc/self/fd/%d" % fd)
    except OSError:
        continue
    kind = "file" if target.startswith("/") else target.split(":", 1)[0]
    found.append((fd, kind))
found.sort()
if found:
    names = ", ".join("%d (%s)" % f for f in found)
    print("check.sh: closing descriptors inherited from the caller: " + names,
          flush=True)
    for fd, _ in found:
        os.close(fd)
os.execvp(sys.argv[1], sys.argv[1:])
' "$@"
}

check_spdx() {
    step "SPDX headers in *.rs and *.sh"
    bad=$(find . \( -path ./target -o -path "./target-*" -o -path ./.git \) -prune -o \
        -type f \( -name '*.rs' -o -name '*.sh' \) -print |
        LC_ALL=C sort |
        while IFS= read -r f; do
            if ! head -n 3 "$f" | grep -q 'SPDX-License-Identifier: Apache-2.0'; then
                printf '%s\n' "$f"
            fi
        done)
    if [ -n "$bad" ]; then
        echo "missing 'SPDX-License-Identifier: Apache-2.0' in the first 3 lines:" >&2
        printf '%s\n' "$bad" | sed 's/^/  /' >&2
        return 1
    fi
    echo "ok"
}

# Lists files NUL-separated: tracked files inside a git work tree, else
# every file outside target/, target-*/ and .git/. $1 is "md" for *.md files only,
# "other" for everything except *.md.
# The cargo-about output (see packaging/README): third-party license
# texts and copyright lines, kept verbatim as their notice conditions
# require, so it is left out of the ASCII and license-text checks only.
# It is still checked for invisible and bidi control characters. The CI
# job third-party-notices keeps it equal to what Cargo.lock generates.
# Keep in step with GENERATED_NOTICES_PATHS in the pre-push check.
generated_notices='packaging/THIRD_PARTY_NOTICES'
# The built-in translation tables of the setup screens (crates/pezate-i18n),
# the only other files that may hold non-ASCII text. Exactly these six
# paths, matched in full; never a directory or a pattern, so any other
# file added next to them is still checked. They are still checked for
# invisible and bidi control characters, and by check_i18n_tables.
# Keep in step with I18N_TABLE_PATHS in the pre-push check.
i18n_tables='crates/pezate-i18n/zh.txt crates/pezate-i18n/fr.txt crates/pezate-i18n/de.txt crates/pezate-i18n/es.txt crates/pezate-i18n/ja.txt crates/pezate-i18n/ko.txt'
# The same paths, one per line, for grep -F -x.
i18n_table_lines=$(printf '%s\n' $i18n_tables)

list_files() {
    if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        if [ "$1" = md ]; then
            git ls-files -z -- '*.md'
        else
            git ls-files -z -- ':(exclude)*.md'
        fi
    else
        if [ "$1" = md ]; then
            find . \( -path ./target -o -path "./target-*" -o -path ./.git \) -prune -o \
                -type f -name '*.md' -print0
        else
            find . \( -path ./target -o -path "./target-*" -o -path ./.git \) -prune -o \
                -type f ! -name '*.md' -print0
        fi
    fi
}

check_ascii() {
    step "ASCII-only text files (except *.md, $generated_notices and the translation tables)"
    # -I skips binary files; the pattern matches any byte above 0x7f.
    high=$(printf '[\200-\377]')
    bad=$(list_files other |
        LC_ALL=C grep -z -v -x -F -e "$generated_notices" -e "$i18n_table_lines" |
        LC_ALL=C xargs -0 grep -I -l -e "$high" -- 2>/dev/null || true)
    if [ -n "$bad" ]; then
        echo "non-ASCII bytes in:" >&2
        printf '%s\n' "$bad" | sed 's/^/  /' >&2
        return 1
    fi
    echo "ok"
}

# Markdown may use any UTF-8, but not invisible or direction-changing
# characters (the Trojan Source class). Matched as UTF-8 byte sequences
# with LC_ALL=C grep -E, so no grep -P or other tools are needed:
#   U+200B-U+200F  E2 80 8B-8F  zero-width space/joiners, LRM, RLM
#   U+202A-U+202E  E2 80 AA-AE  bidi embeddings and overrides
#   U+2060         E2 81 A0     word joiner
#   U+2066-U+2069  E2 81 A6-A9  bidi isolates
#   U+FEFF         EF BB BF     zero-width no-break space / BOM
#   U+00AD         C2 AD        soft hyphen
invisible_re=$(printf '\342\200[\213-\217\252-\256]|\342\201[\240\246-\251]|\357\273\277|\302\255')

has_invisible() {
    LC_ALL=C grep -E -q -e "$invisible_re" -- "$1"
}

invisible_self_test() {
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/pezate-check.XXXXXX")
    # U+202E (right-to-left override) must be caught.
    printf 'a \342\200\256b\n' >"$tmp/bad.md"
    # An em dash and a box-drawing character must pass.
    printf 'a \342\200\224 b \342\224\200\n' >"$tmp/good.md"
    rc=0
    has_invisible "$tmp/bad.md" || { echo "self-test: U+202E not detected" >&2; rc=1; }
    if has_invisible "$tmp/good.md"; then
        echo "self-test: false positive on an em dash" >&2
        rc=1
    fi
    rm -rf "$tmp"
    return "$rc"
}

check_invisible() {
    step "no invisible or bidi control characters in *.md, $generated_notices and the translation tables"
    invisible_self_test
    bad=$(list_files md | LC_ALL=C xargs -0 grep -E -l -e "$invisible_re" -- 2>/dev/null || true)
    for f in "$generated_notices" $i18n_tables; do
        if [ -f "$f" ] && has_invisible "$f"; then
            bad="${bad:+$bad
}$f"
        fi
    done
    if [ -n "$bad" ]; then
        echo "invisible or bidi control characters in:" >&2
        printf '%s\n' "$bad" | sed 's/^/  /' >&2
        return 1
    fi
    echo "ok"
}

# The translation tables, on top of check_invisible: all six are there;
# no control character but LF (TAB, CR and ESC included), no C1 control
# (U+0080-U+009F), no U+2028 or U+2029, and none of the characters of
# ambiguous East Asian Width that a translation is likely to use; every
# line is empty, a "#" comment or "key = text"; no key twice. The
# pezate-i18n unit tests check the same and more (placeholders), for
# builds that do not run this script. The ambiguous list is
# AMBIGUOUS_WIDTH in crates/pezate-i18n/src/lib.rs; keep the two in step:
#   U+00A7 U+00B0 U+00B7     C2 A7, C2 B0, C2 B7
#   U+00D7 U+00F7            C3 97, C3 B7
#   U+0391-U+03A9            CE 91-A9      Greek capital letters
#   U+03B1-U+03C9            CE B1-BF, CF 80-89
#   U+2013 U+2014 U+2018 U+2019 U+201C U+201D U+2020 U+2021 U+2026 U+203B
#                            E2 80 93 94 98 99 9C 9D A0 A1 A6 BB
#   U+2190-U+2199            E2 86 90-99   arrows
#   U+25A0 U+25A1 U+25CB U+25CF  E2 96 A0-A1, E2 97 8B, E2 97 8F
#   U+2605 U+2606            E2 98 85-86
i18n_c1_re=$(printf '\302[\200-\237]|\342\200[\250\251]')
i18n_ambiguous_re=$(printf '\302[\247\260\267]|\303[\227\267]|\316[\221-\251\261-\277]|\317[\200-\211]|\342\200[\223\224\230\231\234\235\240\241\246\273]|\342\206[\220-\231]|\342\226[\240\241]|\342\227[\213\217]|\342\230[\205\206]')
i18n_line_re='^([a-z][a-z0-9_.]{0,63} = .+|#.*|)$'

check_i18n_tables() {
    step "translation tables (crates/pezate-i18n)"
    rc=0
    for f in $i18n_tables; do
        if [ ! -f "$f" ]; then
            echo "missing translation table: $f" >&2
            rc=1
            continue
        fi
        # Delete every control byte but LF; the size must not change.
        all=$(wc -c <"$f" | tr -d " ")
        kept=$(LC_ALL=C tr -d '\000-\011\013-\037\177' <"$f" | wc -c | tr -d ' ')
        if [ "$all" -ne "$kept" ]; then
            echo "$f: control characters (only LF is allowed)" >&2
            rc=1
        fi
        if LC_ALL=C grep -a -n -E -e "$i18n_c1_re" -- "$f" >&2; then
            echo "$f: C1 control, U+2028 or U+2029 on the lines above" >&2
            rc=1
        fi
        if LC_ALL=C grep -a -n -E -e "$i18n_ambiguous_re" -- "$f" >&2; then
            echo "$f: characters of ambiguous width on the lines above; use ASCII (... for an ellipsis)" >&2
            rc=1
        fi
        if LC_ALL=C grep -a -n -v -E -e "$i18n_line_re" -- "$f" >&2; then
            echo "$f: lines above are not empty, a # comment or \"key = text\"" >&2
            rc=1
        fi
        dup=$(LC_ALL=C sed -n 's/^\([a-z][a-z0-9_.]*\) = .*/\1/p' "$f" | LC_ALL=C sort | uniq -d)
        if [ -n "$dup" ]; then
            echo "$f: keys given twice:" >&2
            printf '%s\n' "$dup" | sed 's/^/  /' >&2
            rc=1
        fi
    done
    [ "$rc" -eq 0 ] || return 1
    echo "ok"
}

# No license or copyright text of other projects. pezate is Apache-2.0;
# code that matches the behaviour of other tools is written from their
# specifications, not from their sources. Case-insensitive; ordinary
# words that contain "gpl" are not matched, only SPDX-style names at a
# word boundary. The phrases are bracketed so that this file does not
# match itself.
foreign_re='GNU (Lesser |Library )?General Public Licens[e]|GNU Affer[o]'
foreign_re="$foreign_re"'|(^|[^A-Za-z0-9])(GPL-[23][.]0|LGP[L]-|AGP[L]-)'
foreign_re="$foreign_re"'|Free Software Foundatio[n]|51 Frankli[n] St|59 Templ[e] Place'
foreign_re="$foreign_re"'|This program is free software; you can redistribut[e] it'
foreign_re="$foreign_re"'|WITHOUT ANY WARRANTY; without even the implied warrant[y] of MERCHANTABILITY'
foreign_re="$foreign_re"'|Mozilla Public Licens[e]|(^|[^A-Za-z0-9])(MP[L]-2[.]0|EP[L]-|CDD[L]([^A-Za-z0-9]|$))'
foreign_re="$foreign_re"'|Creative Commons Attribution-ShareAlik[e]|(^|[^A-Za-z0-9])CC-BY-(SA|NC)([^A-Za-z0-9]|$)'
# The word Copyright followed by "(C)" or the copyright sign; the sign
# is built with printf to keep this file ASCII.
copyright_sign=$(printf '\302\251')
copyright_re="Copyright *([(]c[)]|$copyright_sign)"
own_copyright_re="$copyright_re *([0-9]{4}([-, ]+[0-9]{4})* +)?The pezate Authors"
spdx_tag='SPDX-License-Identifie[r]:'
# Values allowed after the SPDX tag (lower case; AND, OR and WITH join
# them). Keep in step with the license policy and deny.toml.
spdx_allowed='apache-2.0 llvm-exception mit bsd-2-clause bsd-3-clause isc zlib
0bsd bsl-1.0 unicode-3.0 unicode-dfs-2016 cc0-1.0 unlicense bzip2-1.0.6'
# Files that carry license names by design: the Apache text, NOTICE and
# dependency license lists.
license_skip_re='(^|/)(LICENSE|NOTICE|Cargo[.]lock|deny[.]toml|about[.]toml)$|[.](spdx|spdx[.]json|cdx[.]json)$'
# Third-party files reviewed for their license, each with a README and a
# REUSE-style <name>.license next to it. A new .license file fails until
# it is reviewed and listed here.
license_reviewed='crates/pezate-exec-host/tests/fixtures/ub24-cloud-btrfs-top/default-grub.license
crates/pezate-exec-host/tests/fixtures/ub24-cloud-btrfs-top/grub.cfg.txt.license
crates/pezate-exec-host/tests/fixtures/ub24-cloud-btrfs-top/README.txt
crates/pezate-exec-host/tests/fixtures/ub24-installer/README.txt
crates/pezate-exec-host/tests/fixtures/ub24-installer/desktop/default-grub.license
crates/pezate-exec-host/tests/fixtures/ub24-installer/desktop/grub.cfg.license
crates/pezate-exec-host/tests/fixtures/ub24-installer/server/default-grub.license
crates/pezate-exec-host/tests/fixtures/ub24-installer/server/grub.cfg.license'

# Prints "bad" if the SPDX expression on stdin uses a name that is not
# in $spdx_allowed.
spdx_value_bad() {
    sed -n "s/.*$spdx_tag *//p" |
        sed -E 's/^([() ]*[A-Za-z0-9.+-]+([() ]+(AND|OR|WITH)[() ]+[A-Za-z0-9.+-]+)*).*/\1/' |
        tr '() ' '\n\n\n' | grep -v -x -E 'AND|OR|WITH|' |
        tr 'A-Z' 'a-z' | while IFS= read -r id; do
            case " $(printf '%s' "$spdx_allowed" | tr '\n' ' ') " in
                *" $id "*) ;;
                *) echo bad ;;
            esac
        done
}

# Reads "path:line:text" lines from grep -n -H on stdin and prints the
# ones that are third-party license or copyright text.
license_hits() {
    while IFS= read -r hit; do
        text=${hit#*:}
        text=${text#*:}
        if printf '%s\n' "$text" | grep -q -i -E "$spdx_tag"; then
            # An SPDX line passes as a whole when its value is allowed.
            if [ -n "$(printf '%s\n' "$text" | spdx_value_bad)" ] ||
                [ -z "$(printf '%s\n' "$text" | sed -n "s/.*$spdx_tag *//p" | tr -d ' ')" ]; then
                printf '%s\n' "$hit"
            fi
            continue
        fi
        if printf '%s\n' "$text" | grep -q -i -E "$foreign_re"; then
            printf '%s\n' "$hit"
            continue
        fi
        if printf '%s\n' "$text" | grep -q -i -E "$copyright_re" &&
            ! printf '%s\n' "$text" | grep -q -i -E "$own_copyright_re"; then
            printf '%s\n' "$hit"
        fi
    done
}

license_self_test() {
    rc=0
    # Joined at run time, so the source line itself does not match.
    for bad in "x.c:1: * SPDX-License-""Identifier: GPL-""2.0-or-later" \
        "x.c:1: * Copyright (""C) 1999 Free Software Foun""dation" \
        "x.c:1: * Copyright (""C) 1999 Someone" \
        "x.md:1:under the GNU General Public Lic""ense"; do
        if [ -z "$(printf '%s\n' "$bad" | license_hits)" ]; then
            echo "self-test: not detected: $bad" >&2
            rc=1
        fi
    done
    for good in "x.rs:1:// SPDX-License-""Identifier: Apache-2.0" \
        "x.rs:1:// SPDX-License-""Identifier: MIT OR Apache-2.0" \
        "x.rs:1:pub struct PendingPlan {" \
        "x.md:1:GPL-licensed tools are not copied" \
        "NOTICE:1:Copyright (""c) 2026 The pezate Authors"; do
        if [ -n "$(printf '%s\n' "$good" | license_hits)" ]; then
            echo "self-test: false positive: $good" >&2
            rc=1
        fi
    done
    return "$rc"
}

check_license_text() {
    step "no license or copyright text of other projects"
    license_self_test
    if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        files=$(git ls-files)
    else
        files=$(find . \( -path ./target -o -path "./target-*" -o -path ./.git \) -prune -o \
            -type f -print | sed 's|^\./||')
    fi
    reviewed=$(printf '%s\n' "$license_reviewed")
    # A <name>.license with an SPDX tag in it covers <name>.
    covered=$(printf '%s\n' "$files" | grep '[.]license$' |
        while IFS= read -r f; do
            if [ -f "$f" ] && grep -q -E "$spdx_tag" -- "$f"; then
                printf '%s\n' "${f%.license}"
            fi
        done)
    new_sidecars=$(printf '%s\n' "$files" | grep '[.]license$' |
        grep -v -x -F -e "$reviewed" || true)
    scan=$(printf '%s\n' "$files" | grep -v -E "$license_skip_re" |
        grep -v -x -F -e "$generated_notices" |
        grep -v '[.]license$' | grep -v -x -F -e "$reviewed" |
        { if [ -n "$covered" ]; then grep -v -x -F -e "$covered"; else cat; fi; } || true)
    hits=$(printf '%s\n' "$scan" | grep -v '^$' | tr '\n' '\0' |
        LC_ALL=C xargs -0 grep -I -n -H -i -E \
            -e "$foreign_re" -e "$copyright_re" -e "$spdx_tag" -- 2>/dev/null |
        license_hits || true)
    rc=0
    if [ -n "$new_sidecars" ]; then
        echo "new .license files (third-party license); have them reviewed, then list them in license_reviewed:" >&2
        printf '%s\n' "$new_sidecars" | sed 's/^/  /' >&2
        rc=1
    fi
    if [ -n "$hits" ]; then
        echo "license or copyright text of another project. Write the code from the specification, or add the file as third-party data with a README and a <name>.license, and have it reviewed:" >&2
        printf '%s\n' "$hits" | cut -c1-200 | sed 's/^/  /' >&2
        rc=1
    fi
    [ "$rc" -eq 0 ] || return 1
    echo "ok"
}

check_scenarios() {
    step "scenario test tools (ci/scenarios/lib)"
    # Host-side only: the verdict and its unit tests. Nothing here runs
    # the in-VM guest script.
    python3 -I -m unittest discover -q -s ci/scenarios/lib
    echo "ok"
}

# The terminal tests of pezate-term (ci/tui). In lint mode only the
# strict screen reader's own tests run; after the cargo tests the
# test-only program term_probe (an example, never packaged) is built and
# driven on a pseudo-terminal, and so is `pezate dashboard` against a
# fake executor (test_dashboard_fake.py). Standard library python3
# only, no root.
check_tui_tools() {
    step "terminal test tools (ci/tui)"
    python3 -I -m unittest discover -q -s ci/tui
    echo "ok"
}

check_tui() {
    run cargo $stable_tc build $offline --locked -p pezate-term --example term_probe
    run cargo $stable_tc build $offline --locked -p pezate-cli --bin pezate
    probe="${CARGO_TARGET_DIR:-$root/target}/debug/examples/term_probe"
    pezate="${CARGO_TARGET_DIR:-$root/target}/debug/pezate"
    step "terminal tests on a pseudo-terminal (ci/tui, $probe, $pezate against a fake executor)"
    PEZATE_TERM_PROBE="$probe" PEZATE_TERM_PROBE_REQUIRED=1 PEZATE_FAKE_PEZATE="$pezate" \
        python3 -I -m unittest discover -q -s ci/tui
    echo "ok"
}

# Every package in Cargo.lock, for every platform. A build downloads
# only what this host compiles, but `cargo metadata --offline` (the
# linked-crates tests) reads every package's manifest, so a fresh
# CARGO_HOME, as on a CI runner, needs the full set. With --offline this
# only checks that the set is already there.
fetch_locked() {
    # $1 is empty or a single word (the toolchain).
    run cargo $1 fetch $offline --locked
}

run_stable() {
    # $stable_tc and $offline are each empty or a single word.
    fetch_locked "$stable_tc"
    run cargo $stable_tc fmt --all -- --check
    run cargo $stable_tc clippy $offline --workspace --all-targets --locked -- -D warnings
    run_tests cargo $stable_tc test $offline --workspace --locked
    check_tui
    check_tls_release_test_hooks
    check_ai_crates_not_linked
    check_term_not_linked
    check_tls_not_linked
}

# The L3 parser reads text the AI wrote, and pezate-model and
# pezate-ai-client talk to the AI. None may be linked into a program that
# runs with privilege or takes part in applying a plan; only the planner
# and auditor side may use them. A crate-level check on top of the code review: any of these
# depending on one of them, in any build, fails.
check_ai_crates_not_linked() {
    for ai in pezate-l3-parse pezate-model pezate-ai-client; do
        check_not_linked_by_executor_side "$ai" || return 1
    done
}

check_not_linked_by_executor_side() {
    ai=$1
    step "$ai is not linked by the executor side"
    tree=$(cargo $stable_tc tree $offline --locked -e normal,build \
        --all-features --target all --workspace -i "$ai" \
        --prefix none --format '{p}') || return 1
    tree=$(printf '%s\n' "$tree" | sed 's/ .*//' | sort -u)
    for c in pezated-exec pezate-exec pezate-exec-host pezate-rollback \
        pezate-rollback-core pezate-rollback-host pezate-runner \
        pezate-approval pezate-ipc pezate-healthcheck \
        pezate-healthcheck-launcher pezate-notify pezated-collect \
        pezate-config-apply pezate-lvm-core; do
        if printf '%s\n' "$tree" | grep -qx "$c"; then
            echo "check.sh: $c links $ai" >&2
            return 1
        fi
    done
    # The search must see the crate itself, or it proves nothing.
    printf '%s\n' "$tree" | grep -qx "$ai" || {
        echo "check.sh: cargo tree did not list $ai" >&2
        return 1
    }
    echo "ok"
}

# The terminal layer of the full-screen views is linked only into the
# programs that talk to a person as an ordinary user (the CLI and the
# unprivileged setup parts): never into the executor side, a root-run
# part, the approval and signing parts, or a part that talks to the AI
# (TUI specification section 4.6).
check_term_not_linked() {
    step "pezate-term is not linked by the executor, root, approval or AI side"
    tree=$(cargo $stable_tc tree $offline --locked -e normal,build \
        --all-features --target all --workspace -i pezate-term \
        --prefix none --format '{p}') || return 1
    tree=$(printf '%s\n' "$tree" | sed 's/ .*//' | sort -u)
    for c in pezated-exec pezate-exec pezate-exec-host pezate-rollback \
        pezate-rollback-core pezate-rollback-host pezate-runner \
        pezate-approval pezate-ipc pezate-healthcheck \
        pezate-healthcheck-launcher pezate-notify pezated-collect \
        pezate-config-apply pezate-lvm-core pezate-setup-root \
        pezate-setup-ai pezate-ai-client pezate-model pezate-l3-parse \
        pezated-plan pezated-audit pezated-scan pezate-fetch pezate-hold \
        pezate-diffbackup; do
        if printf '%s\n' "$tree" | grep -qx "$c"; then
            echo "check.sh: $c links pezate-term" >&2
            return 1
        fi
    done
    # The search must see the crate itself, or it proves nothing.
    printf '%s\n' "$tree" | grep -qx pezate-term || {
        echo "check.sh: cargo tree did not list pezate-term" >&2
        return 1
    }
    echo "ok"
}

# Privileged code must not carry a TLS or HTTP stack: the executor side
# and the root config tool make no network calls, and a TLS stack is a
# large parser of remote input. Health checks that need the network live
# in the unprivileged launcher (pezate-healthcheck-launcher); the
# notifier and the fetcher may use the system openssl. Neither is listed.
# A listed crate that is not in the workspace (yet) is never in the
# inverse tree, so it passes; that is intended.
check_tls_not_linked() {
    for tls in openssl openssl-sys rustls ring aws-lc-rs aws-lc-sys \
        native-tls hyper ureq reqwest; do
        check_tls_crate_not_linked "$tls" || return 1
    done
}

check_tls_crate_not_linked() {
    tls=$1
    step "$tls is not linked by privileged crates"
    errf=$(mktemp)
    if tree=$(cargo $stable_tc tree $offline --locked -e normal,build \
        --all-features --target all --workspace -i "$tls" \
        --prefix none --format '{p}' 2>"$errf"); then
        rm -f "$errf"
    else
        # Absent from the whole graph: nothing can link it. Any other
        # cargo failure is a failure of the check.
        if grep -q "package ID specification \`$tls\` did not match any packages" "$errf"; then
            rm -f "$errf"
            echo "ok (not in the dependency graph)"
            return 0
        fi
        cat "$errf" >&2
        rm -f "$errf"
        return 1
    fi
    tree=$(printf '%s\n' "$tree" | sed 's/ .*//' | sort -u)
    for c in pezated-exec pezate-exec pezate-exec-host pezate-rollback \
        pezate-rollback-core pezate-rollback-host pezate-runner \
        pezate-approval pezate-ipc pezate-healthcheck pezate-config-apply \
        pezated-collect pezate-hold pezate-setup-root pezate-diffbackup \
        pezate-plan-input pezate-lvm-core; do
        if printf '%s\n' "$tree" | grep -qx "$c"; then
            echo "check.sh: $c links $tls" >&2
            return 1
        fi
    done
    # The search must see the crate itself, or it proves nothing.
    printf '%s\n' "$tree" | grep -qx "$tls" || {
        echo "check.sh: cargo tree did not list $tls" >&2
        return 1
    }
    echo "ok"
}

# The HTTPS clients' test-only paths (a client that trusts an extra CA
# and fixed addresses) are #[cfg(test)]. Check that every release
# binary of a crate that may link OpenSSL, as shipped, has none of them.
# The crates are the ALLOWED list of the OpenSSL allow-list test, so a
# crate added there is checked here too; a crate with no binary is
# skipped and named. The binaries are not stripped, so their symbol
# names are there; the mangled symbol of the binary's own main function
# (its crate is the binary's name with "_" for "-") proves the search
# can see them.
check_tls_release_test_hooks() {
    allow="$root/crates/pezated-plan/tests/openssl_allow_list.rs"
    # The array, from "const ALLOWED" to the first "];", whatever its
    # layout, without its // comments, its head and its end.
    block=$(awk '/^const ALLOWED: &\[&str\] = &\[/ { on = 1 }
        on { print } on && /\];/ { exit }' "$allow" |
        sed -e 's://.*$::' -e 's/^const ALLOWED: &\[&str\] = &\[//' \
            -e 's/\];[[:space:]]*$//')
    crates=$(printf '%s\n' "$block" | grep -o '"[^"]*"' | tr -d '"')
    # Nothing but quoted names, commas and white space may be left.
    rest=$(printf '%s\n' "$block" | sed 's/"[^"]*"//g' | tr -d ', \t\n')
    if [ -z "$crates" ] || [ -n "$rest" ]; then
        echo "check.sh: cannot read the ALLOWED list of $allow" >&2
        return 1
    fi
    for c in $crates; do
        case "$c" in
            *[!a-z0-9_-]*)
                echo "check.sh: unexpected name in ALLOWED of $allow: $c" >&2
                return 1 ;;
        esac
    done
    for c in $crates; do
        # The binary targets of the crate, from cargo metadata.
        bins=$(cargo $stable_tc metadata $offline --locked --no-deps \
            --format-version 1 | python3 -I -c '
import json, sys
name = sys.argv[1]
pkgs = [p for p in json.load(sys.stdin)["packages"] if p["name"] == name]
if len(pkgs) != 1:
    sys.exit("no workspace crate " + name)
for t in pkgs[0]["targets"]:
    if "bin" in t["kind"]:
        print(t["name"])
' "$c") || return 1
        if [ -z "$bins" ]; then
            step "$c has no binary: skipped"
            continue
        fi
        for b in $bins; do
            # The mangled symbol of the binary's main function: v0
            # (_RNvC[s<hash>_]<len><crate>4main) or legacy
            # (_ZN<len><crate>4main17h<hash>).
            sym=$(printf '%s' "$b" | tr '-' '_')
            main_sym="_RNvC(s[0-9A-Za-z]*_)?${#sym}${sym}4main|_ZN${#sym}${sym}4main17h"
            run cargo $stable_tc build $offline --release --locked -p "$c" --bin "$b"
            bin="${CARGO_TARGET_DIR:-$root/target}/release/$b"
            step "$b release binary has no test-only code"
            if ! LC_ALL=C grep -aqE "$main_sym" "$bin"; then
                echo "check.sh: cannot see symbol names in $bin" >&2
                return 1
            fi
            for name in for_test test_addrs; do
                if LC_ALL=C grep -aq "$name" "$bin"; then
                    echo "check.sh: $bin contains $name" >&2
                    return 1
                fi
            done
            echo "ok"
        done
    done
}

have_msrv() {
    command -v rustup >/dev/null 2>&1 &&
        rustup run "$msrv" cargo --version >/dev/null 2>&1
}

run_msrv() {
    if ! have_msrv; then
        if [ "$mode" = "msrv" ]; then
            echo "check.sh: toolchain $msrv is not installed" >&2
            return 1
        fi
        step "MSRV $msrv: toolchain not installed, skipped"
        return 0
    fi
    CARGO_TARGET_DIR="${PEZATE_MSRV_TARGET_DIR:-$root/target/msrv}"
    export CARGO_TARGET_DIR
    fetch_locked "+$msrv"
    run_tests cargo "+$msrv" test $offline --workspace --locked
}

case "$mode" in
    lint) check_spdx; check_ascii; check_invisible; check_i18n_tables; check_license_text; check_scenarios; check_tui_tools ;;
    stable) run_stable ;;
    msrv) run_msrv ;;
    all)
        check_spdx
        check_ascii
        check_invisible
        check_i18n_tables
        check_license_text
        check_scenarios
        check_tui_tools
        run_stable
        if [ -z "$skip_msrv" ]; then
            run_msrv
        else
            step "MSRV $msrv: skipped (--skip-msrv)"
        fi
        ;;
esac

printf '\ncheck.sh: all selected checks passed\n'
