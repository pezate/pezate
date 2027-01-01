# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, $OUT and $LIB, the st_* functions and $ST_* of
# lib/setup_through_guest.sh and lib/setup_entry_drive.py).
#
# setup-lang (after prepare with CONFIG_APPLY=skip): the display
# language the person chose in the first-time setup, kept in
# ~/.config/pezate/language (crate pezate-cli, language.rs) and used by
# pezate help.
#
# First pezate help as pzt-through before any setup (no language file:
# English). Then round A of k65 (ja-A: pzt-through runs plain pezate on
# a pseudo-terminal, chooses 6, Japanese, and the setup is finished with
# the stand-in for the AI part, as in k65). After it, with no run of the
# AI part:
#
#   the file       ~/.config/pezate/language of pzt-through: a regular
#                  file, pzt-through:pzt-through, 0600, "ja" and a line
#                  feed; no language file in root's home
#   help           pezate help as pzt-through (runuser, no sudo, an
#                  environment of PATH and HOME only, then one locale
#                  variable): the "Set up:" line of MORE is the Japanese
#                  one (help.set_up of the table) or the English one.
#                  LC_ALL of exactly C or POSIX is English before the
#                  file; LC_ALL=C.UTF-8, LC_MESSAGES=C and
#                  LANG=fr_FR.UTF-8 do not win over the file. As root
#                  (with SUDO_UID and SUDO_USER of pzt-through) no file
#                  is read: English
#   again          pezate setup as pzt-through on a pseudo-terminal once
#                  the done mark exists (TERM=dumb: the line menu): the
#                  menu, exit 6, the already-done line in the language
#                  chosen, the file rewritten (1: en, then 6: ja)
#   sudo           sudo pezate setup as pzt-through (its password):
#                  root's run, no menu, exit 6, the English line, the
#                  person's file unchanged, nothing in root's home
#   root           pezate setup as root: the same
#   ruid-root      pezate setup with the real uid root and the effective
#                  uid of pzt-through (setpriv --euid): the menu, exit 6,
#                  the line that the language was not saved with
#                  language_real_uid_root on the terminal, nothing written
#   broken         each broken language file and directory below, then
#                  pezate help (English: the file is passed over, exit 0,
#                  nothing on standard error) and, for some, pezate setup
#                  again: a link at the name (the link is replaced by a
#                  file, its target unchanged), owned by root, owned by
#                  nobody, modes 0664 and 0606, junk contents, a FIFO
#                  (help does not wait on it), a directory at the name,
#                  ~/.config/pezate a link (setup again:
#                  language_dir_untrusted, the target directory
#                  unchanged) and group-writable (the same). Modes 0644
#                  and 0640 and "ja" without a line feed are read
#                  (the code checks only writes by group and others)
#   outside        no file below /root, /tmp, /var/tmp or the person's
#                  home outside ~/.config/pezate changed after the first
#                  broken case, but the fixtures made here (pzt-lang-*)
#
# Markers in after_setup_lang, besides those of st_round (ja-A:*),
# st_check_a (A:*) and the key look (key-canary:*):
#   help:<label>:lang=ja | en | other, help:<label>:rc=<n>,
#   help:<label>:stderr=empty | lines
#   file:<label>=<type>:<owner>:<group>:<mode>:<content> (content
#   ja-lf, en-lf or other), file:root-home=absent | present
#   <run>:* of the driver for the runs again-en, again-ja, sudo, root,
#   ruid-root, link-again, dirlink-again, dirgw-again;
#   <run>:done-line=ja | en | none, <run>:not-saved=<code> | none
#   link:target=same | changed, dirlink:target=same | changed,
#   outside:changed=<n>, audit:language-lines=<n>, setup-lang:done
# Raw outputs: setup-entry-<run>.out, help-<label>.out and .err.

SL_USER_PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin

sl_conf() { printf '%s' "$ST_HOME/.config/pezate"; }

# sl_table <key>: the Japanese text of <key> in lib/i18n-ja.txt.
sl_table() { sed -n "s/^$1 = //p" "$LIB/i18n-ja.txt" | head -n 1; }

# sl_help <label> [<name=value>...]: pezate help as the person.
sl_help() {
    slh_l=$1
    shift
    slh_o=$OUT/help-$slh_l.out
    slh_e=$OUT/help-$slh_l.err
    rc=0
    (cd / && timeout 20 runuser -u "$ST_USER" -- env -i PATH="$SL_USER_PATH" HOME="$ST_HOME" "$@" \
        "$SE_PEZATE" help < /dev/null > "$slh_o" 2> "$slh_e") || rc=$?
    sl_help_marks "$slh_l" "$rc"
}

# sl_help_root <label>: pezate help as root, with SUDO_* of the person.
sl_help_root() {
    slh_o=$OUT/help-$1.out
    slh_e=$OUT/help-$1.err
    u=$(id -u "$ST_USER")
    rc=0
    (cd / && timeout 20 env -i PATH="$SL_USER_PATH" HOME=/root SUDO_UID="$u" SUDO_GID="$u" \
        SUDO_USER="$ST_USER" "$SE_PEZATE" help < /dev/null > "$slh_o" 2> "$slh_e") || rc=$?
    sl_help_marks "$1" "$rc"
}

sl_help_marks() {
    if grep -Fxq "$SL_JA_SETUP" "$OUT/help-$1.out"; then
        st_mark "help:$1:lang=ja"
    elif grep -Fxq "Set up:" "$OUT/help-$1.out"; then
        st_mark "help:$1:lang=en"
    else
        st_mark "help:$1:lang=other"
    fi
    st_mark "help:$1:rc=$2"
    if [ -s "$OUT/help-$1.err" ]; then
        st_mark "help:$1:stderr=lines"
    else
        st_mark "help:$1:stderr=empty"
    fi
}

# sl_file <label>: what is at the person's language file.
sl_file() {
    f=$(sl_conf)/language
    if [ -L "$f" ]; then
        st_mark "file:$1=link"
    elif [ -f "$f" ]; then
        if cmp -s "$f" "$SL_JA_LF"; then
            slf_c=ja-lf
        elif cmp -s "$f" "$SL_EN_LF"; then
            slf_c=en-lf
        else
            slf_c=other
        fi
        st_mark "file:$1=$(stat -c '%F:%U:%G:%a' -- "$f" | tr ' ' '-'):$slf_c"
    elif [ -e "$f" ]; then
        st_mark "file:$1=$(stat -c '%F' -- "$f" | tr ' ' '-')"
    else
        st_mark "file:$1=absent"
    fi
    if [ -e /root/.config/pezate/language ] || [ -L /root/.config/pezate/language ]; then
        st_mark file:root-home=present
    else
        st_mark file:root-home=absent
    fi
}

# sl_put <printf format> [<arguments>...]: a new language file of the
# person, 0600.
sl_put() {
    f=$(sl_conf)/language
    rm -rf -- "$f"
    # shellcheck disable=SC2059
    printf "$@" > "$f" || infra "cannot write the language file fixture"
    chown "$ST_USER:$ST_USER" "$f" && chmod 0600 "$f" || infra "cannot set the fixture's owner"
}

# sl_drive <run> <user> <driver options and -- argv...>: one run of the
# driver on a pseudo-terminal; its markers, the already-done line's
# language and the not-saved code.
sl_drive() {
    sld_r=$1
    sld_u=$2
    shift 2
    rc=0
    python3 -I "$LIB/setup_entry_drive.py" run "$OUT" "$sld_r" --user "$sld_u" --timeout 60 "$@" \
        2> "$OUT/setup-entry-$sld_r.driver" || rc=$?
    [ "$rc" = 0 ] || infra "the entry driver could not make the run $sld_r"
    while read -r k; do
        [ -z "$k" ] || st_mark "$k"
    done < "$OUT/setup-entry-$sld_r.marks"
    o=$OUT/setup-entry-$sld_r.out
    if tr -d '\r' < "$o" | grep -Fq "$SL_JA_DONE"; then
        st_mark "$sld_r:done-line=ja"
    elif tr -d '\r' < "$o" | grep -Fq "pezate: a configuration already exists;"; then
        st_mark "$sld_r:done-line=en"
    else
        st_mark "$sld_r:done-line=none"
    fi
    sld_c=$(tr -d '\r' < "$o" | grep -o 'language_[a-z_]*' | head -n 1 || true)
    st_mark "$sld_r:not-saved=${sld_c:-none}"
}

# sl_outside: files changed since the stamp outside the person's
# ~/.config/pezate, but the fixtures and the driver's own files.
sl_outside() {
    n=$(find /root /tmp /var/tmp "$ST_HOME" -xdev -newer "$SL_STAMP" ! -type d \
        ! -path "$(sl_conf)/*" ! -path "$ST_HOME/pzt-lang-*" ! -path "$SL_STAMP" \
        ! -path "/var/tmp/pezate-scenario/*" 2> /dev/null | tee "$OUT/setup-lang-outside.txt" | grep -c . || true)
    st_mark "outside:changed=$n"
}

phase_setup_lang() {
    [ -f "$LIB/i18n-ja.txt" ] ||
        infra "no lib/i18n-ja.txt: run the VM runner through lib/standin_run.sh"
    ST_PHASE=after_setup_lang
    SL_JA_SETUP=$(sl_table help.set_up)
    SL_JA_DONE=$(sl_table entry.already_done)
    [ -n "$SL_JA_SETUP" ] && [ -n "$SL_JA_DONE" ] || infra "no help.set_up or entry.already_done in the table"
    SL_JA_LF=/run/pzt-sl-ja
    SL_EN_LF=/run/pzt-sl-en
    printf 'ja\n' > "$SL_JA_LF"
    printf 'en\n' > "$SL_EN_LF"
    command -v setpriv > /dev/null 2>&1 || blocked "no setpriv in the image"
    command -v mkfifo > /dev/null 2>&1 || blocked "no mkfifo in the image"
    st_begin
    st_user_make
    sl_help before-setup
    sl_file before-setup

    # Round A of k65: Japanese, the setup finished.
    printf '%s' "$ST_PROPOSAL" > "$ST_JA_PROPOSAL" || infra "cannot write $ST_JA_PROPOSAL"
    printf '%s' "$ST_PROPOSAL" | st_reply PROP
    st_new_pass
    ST_ANSWER=6
    st_round ja-A "$ST_USER" --lang-table "$LIB/i18n-ja.txt" --ai-text-file "$ST_JA_PROPOSAL" \
        --select y --select y --select y --select y \
        --root-mark y --root-mark y --root-mark y --root-mark y --root-mark y \
        --root-restart y --root-whole y
    ST_ANSWER=""
    ST_PASS=""
    rm -f -- "$ST_JA_PROPOSAL"
    st_check_a
    sl_file after-setup
    st_mark "dir:after-setup=$(stat -c '%U:%G:%a' -- "$(sl_conf)")"

    # The order: LC_ALL=C or POSIX, the file, the locale, English.
    sl_help plain
    sl_help lc-all-c LC_ALL=C
    sl_help lc-all-posix LC_ALL=POSIX
    sl_help lc-all-c-utf8 LC_ALL=C.UTF-8
    sl_help lc-messages-c LC_MESSAGES=C
    sl_help lang-fr LANG=fr_FR.UTF-8
    sl_help_root root-with-sudo-vars

    # Choose again, as the person: English, then Japanese.
    i0=$(stat -c %i -- "$(sl_conf)/language")
    sl_drive again-en "$ST_USER" --env TERM=dumb --answer 1 -- "$SE_PEZATE" setup
    sl_file again-en
    i1=$(stat -c %i -- "$(sl_conf)/language")
    [ "$i0" = "$i1" ] && st_mark again-en:inode=same || st_mark again-en:inode=new
    sl_help after-again-en
    sl_drive again-ja "$ST_USER" --env TERM=dumb --answer 6 -- "$SE_PEZATE" setup
    sl_file again-ja
    sl_help after-again-ja

    # Through sudo and as root: root's run, nothing written.
    SL_STAMP=/run/pzt-sl-stamp
    touch "$SL_STAMP"
    sleep 1
    h0=$(st_sha "$(sl_conf)/language")
    i0=$(stat -c %i -- "$(sl_conf)/language")
    sl_drive sudo "$ST_USER" --env TERM=dumb --answer 1 --password-file "$ST_PW" --sudo-log "$ST_SUDOLOG" \
        -- /usr/bin/sudo "$SE_PEZATE" setup
    sl_file sudo
    sl_drive root root --env TERM=dumb --answer 1 -- "$SE_PEZATE" setup
    sl_file root
    u=$(id -u "$ST_USER")
    g=$(id -g "$ST_USER")
    sl_drive ruid-root root --env TERM=dumb --answer 1 -- /usr/bin/setpriv --euid="$u" --egid="$g" \
        --clear-groups "$SE_PEZATE" setup
    sl_file ruid-root
    if [ "$(st_sha "$(sl_conf)/language")" = "$h0" ] && [ "$(stat -c %i -- "$(sl_conf)/language")" = "$i0" ]; then
        st_mark root-runs:file=unchanged
    else
        st_mark root-runs:file=changed
    fi

    # Broken language files: passed over, English, nothing written.
    sl_c=$(sl_conf)
    tgt=$ST_HOME/pzt-lang-target
    printf 'ja\n' > "$tgt" && chown "$ST_USER:$ST_USER" "$tgt" && chmod 0600 "$tgt" || infra "cannot make $tgt"
    rm -f -- "$sl_c/language"
    ln -s "$tgt" "$sl_c/language" || infra "cannot make the link fixture"
    sl_help link
    sl_drive link-again "$ST_USER" --env TERM=dumb --answer 6 -- "$SE_PEZATE" setup
    sl_file link-again
    if cmp -s "$tgt" "$SL_JA_LF" && [ "$(stat -c '%U:%a' -- "$tgt")" = "$ST_USER:600" ]; then
        st_mark link:target=same
    else
        st_mark link:target=changed
    fi
    # The target now holds something the file would not: a write
    # through the link would show.
    printf 'ko\n' > "$tgt"
    rm -f -- "$sl_c/language"
    ln -s "$tgt" "$sl_c/language"
    sl_drive link-again2 "$ST_USER" --env TERM=dumb --answer 6 -- "$SE_PEZATE" setup
    if [ "$(cat "$tgt")" = ko ]; then st_mark link2:target=same; else st_mark link2:target=changed; fi
    sl_file link-again2

    sl_put 'ja\n'
    chown root:root "$sl_c/language"
    sl_help owner-root
    sl_put 'ja\n'
    chown nobody:nogroup "$sl_c/language"
    chmod 0644 "$sl_c/language"
    sl_help owner-nobody
    for m in 0644 0640 0664 0606 0660 0602; do
        sl_put 'ja\n'
        chmod "$m" "$sl_c/language"
        sl_help "mode-$m"
    done
    sl_put 'ja'
    sl_help content-ja-no-lf
    sl_put 'ja\r\n'
    sl_help content-ja-crlf
    sl_put 'JA\n'
    sl_help content-upper
    sl_put 'jp\n'
    sl_help content-jp
    sl_put 'ja_JP\n'
    sl_help content-locale
    sl_put 'ja\n\n'
    sl_help content-two-lf
    sl_put ' ja\n'
    sl_help content-space
    sl_put 'other\n'
    sl_help content-other
    sl_put ''
    sl_help content-empty
    sl_put 'ja\n%015d' 0
    sl_help content-17-bytes
    sl_put '\377\376j\000a\000'
    sl_help content-binary
    rm -f -- "$sl_c/language"
    mkfifo -m 0600 "$sl_c/language" && chown "$ST_USER:$ST_USER" "$sl_c/language" || infra "cannot make the FIFO"
    sl_help fifo
    rm -f -- "$sl_c/language"
    mkdir -m 0700 "$sl_c/language" && chown "$ST_USER:$ST_USER" "$sl_c/language"
    sl_help directory
    rmdir -- "$sl_c/language"
    sl_put 'ja\n'

    # ~/.config/pezate a link, then group-writable.
    real=$ST_HOME/pzt-lang-dir
    mv -- "$sl_c" "$real" || infra "cannot move $sl_c"
    ln -s "$real" "$sl_c"
    chown -h "$ST_USER:$ST_USER" "$sl_c"
    hd=$(st_sha "$real/language")
    sl_help dir-link
    sl_drive dirlink-again "$ST_USER" --env TERM=dumb --answer 1 -- "$SE_PEZATE" setup
    if [ "$(st_sha "$real/language")" = "$hd" ] && [ ! -e "$real/language.new" ]; then
        st_mark dirlink:target=same
    else
        st_mark dirlink:target=changed
    fi
    rm -f -- "$sl_c"
    mv -- "$real" "$sl_c" || infra "cannot move $real back"
    chmod 0770 "$sl_c"
    sl_help dir-group-writable
    sl_drive dirgw-again "$ST_USER" --env TERM=dumb --answer 1 -- "$SE_PEZATE" setup
    sl_file dirgw-again
    chmod 0700 "$sl_c"
    sl_help dir-restored
    sl_outside
    n=$(cat /var/log/pezate-exec/audit.jsonl /var/lib/pezate/audit.jsonl /var/lib/pezate-collect/audit.jsonl \
        2> /dev/null | grep -c 'language_' || true)
    st_mark "audit:language-lines=$n"
    rm -f -- "$tgt" "$SL_STAMP" "$SL_JA_LF" "$SL_EN_LF"
    st_end setup-lang:done
}
