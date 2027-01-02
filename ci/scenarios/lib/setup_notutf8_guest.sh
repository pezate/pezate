# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, $OUT and $LIB, the st_* functions of
# lib/setup_through_guest.sh, the sl_* functions of
# lib/setup_lang_guest.sh, lib/setup_entry_drive.py and
# lib/setup_notutf8_marks.py).
#
# setup-ascii-menu (k74, after prepare with CONFIG_APPLY=skip): the
# first-time setup in a locale that is not UTF-8 (crate pezate-cli,
# language.rs Locale::not_utf8: the first set, non-empty value of
# LC_ALL, LC_MESSAGES and LANG is neither C nor POSIX and its codeset is
# not utf8 or utf-8 in any case). The language menu then shows the
# ASCII names of fixed_texts.LANG_NAMES_ASCII, in the same order and
# numbers; the chosen language is saved; what pezate writes before
# sudo's question is ASCII only.
#
#   nu-A        round A of k65 (pzt-through runs plain pezate on a
#               pseudo-terminal, chooses 6, Japanese, the setup is
#               finished with the stand-in for the AI part) with
#               LANG=en_US.ISO-8859-1 added to the driver's environment.
#               The root side (after sudo) is not asked for here: its
#               nu-A:lang-line=* markers are recorded only
#   again-*     pezate setup again as pzt-through (the done mark is
#               there; TERM=dumb: the line menu), 6 chosen, under one
#               set of locale variables each: the menu's kind, the
#               already-done line's language, the file
#   page-*      the same on an 80x24 xterm (the language page): Down 5
#               times, then Enter
#
# Markers in after_setup_notutf8, besides those of st_round (nu-A:*),
# st_check_a (A:*), the key look (key-canary:*), sl_drive and sl_file:
# those of lib/setup_notutf8_marks.py for each run (<run>:menu=...,
# <run>:menu-lines=<k>/8, <run>:sudo-prompt=..., <run>:nonascii-*=<n>,
# <run>:locale-line=...), setup-notutf8:done.
# Raw outputs: setup-entry-<run>.out.

SN_ISO=en_US.ISO-8859-1

# sn_marks <run>: the markers of lib/setup_notutf8_marks.py.
sn_marks() {
    python3 -I "$LIB/setup_notutf8_marks.py" "$OUT/setup-entry-$1.out" "$1" > "$OUT/setup-notutf8-$1.marks" ||
        infra "setup_notutf8_marks.py failed on $1"
    while read -r k; do
        [ -z "$k" ] || st_mark "$k"
    done < "$OUT/setup-notutf8-$1.marks"
}

# sn_again <run> <name=value>...: pezate setup again as the person in
# line form, 6 chosen, with those locale variables.
sn_again() {
    sna_r=$1
    shift
    set -- "$@" x
    sna_e=""
    while [ "$1" != x ]; do
        sna_e="$sna_e --env $1"
        shift
    done
    # shellcheck disable=SC2086
    sl_drive "$sna_r" "$ST_USER" --env TERM=dumb $sna_e --answer 6 -- "$SE_PEZATE" setup
    sl_file "$sna_r"
    sn_marks "$sna_r"
}

# sn_page <run> <name=value>...: the same on the language page.
sn_page() {
    snp_r=$1
    shift
    set -- "$@" x
    snp_e=""
    while [ "$1" != x ]; do
        snp_e="$snp_e --env $1"
        shift
    done
    d=$(printf '\033[B')
    # Down 5 times, then, once Japanese is the one chosen, Enter: sent as
    # two presses (the page took only the Down keys of one write).
    # shellcheck disable=SC2086
    sl_drive "$snp_r" "$ST_USER" --env TERM=xterm $snp_e --winsize 80x24 \
        --press "Choose a language:=$d$d$d$d$d" --press "> (*) Japanese (=$(printf '\r')" \
        -- "$SE_PEZATE" setup
    sl_file "$snp_r"
    sn_marks "$snp_r"
}

phase_setup_notutf8() {
    [ -f "$LIB/i18n-ja.txt" ] ||
        infra "no lib/i18n-ja.txt: run the VM runner through lib/standin_run.sh"
    ST_PHASE=after_setup_notutf8
    SL_JA_DONE=$(sl_table entry.already_done)
    [ -n "$SL_JA_DONE" ] || infra "no entry.already_done in the table"
    SL_JA_LF=/run/pzt-sn-ja
    SL_EN_LF=/run/pzt-sn-en
    printf 'ja\n' > "$SL_JA_LF"
    printf 'en\n' > "$SL_EN_LF"
    st_begin
    st_user_make
    sl_file before-setup

    # Round A of k65 in a locale that is not UTF-8.
    printf '%s' "$ST_PROPOSAL" > "$ST_JA_PROPOSAL" || infra "cannot write $ST_JA_PROPOSAL"
    printf '%s' "$ST_PROPOSAL" | st_reply PROP
    st_new_pass
    ST_ANSWER=6
    st_round nu-A "$ST_USER" --env LANG="$SN_ISO" --lang-table "$LIB/i18n-ja.txt" \
        --ai-text-file "$ST_JA_PROPOSAL" \
        --select y --select y --select y --select y \
        --root-mark y --root-mark y --root-mark y --root-mark y --root-mark y \
        --root-restart y --root-whole y
    ST_ANSWER=""
    ST_PASS=""
    rm -f -- "$ST_JA_PROPOSAL"
    st_check_a
    sl_file after-setup
    sn_marks nu-A

    # Not UTF-8: the ASCII menu, the English line, ja saved.
    sn_again again-iso LANG="$SN_ISO"
    sn_again again-eucjp LANG=ja_JP.eucJP
    sn_again again-no-codeset LANG=ja_JP
    sn_again again-lc-messages LANG=ja_JP.UTF-8 LC_MESSAGES="$SN_ISO"
    sn_again again-lc-all LANG=ja_JP.UTF-8 LC_ALL=en_US.ISO-8859-15
    sn_again again-lc-all-empty LC_ALL= LANG="$SN_ISO"
    # UTF-8 in any case, with or without the hyphen: as before.
    sn_again again-utf8-upper LANG=ja_JP.UTF-8
    sn_again again-utf8-lower LANG=en_US.utf8
    sn_again again-utf8-nohyphen LC_ALL=de_DE.UTF8
    sn_again again-utf8-lowhyphen LANG=fr_FR.utf-8
    sn_again again-utf8-modifier LANG=de_DE.UTF-8@euro
    sn_again again-lc-all-utf8 LC_ALL=en_US.UTF-8 LANG="$SN_ISO"
    # No value, empty, C and POSIX: as before.
    sn_again again-none
    sn_again again-empty LANG=
    sn_again again-c LANG=C
    sn_again again-lc-all-c LC_ALL=C LANG="$SN_ISO"
    sn_again again-lc-all-posix LC_ALL=POSIX LANG="$SN_ISO"
    # Recorded only: an underscore for the hyphen.
    sn_again again-utf-underscore LANG=en_US.UTF_8
    # The language page.
    sn_page page-iso LANG="$SN_ISO"
    sn_page page-utf8 LANG=ja_JP.UTF-8

    rm -f -- "$SL_JA_LF" "$SL_EN_LF"
    st_end setup-notutf8:done
}
