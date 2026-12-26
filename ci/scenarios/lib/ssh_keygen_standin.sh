#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# TEST ONLY, never shipped. A stand-in for /usr/bin/ssh-keygen inside a
# disposable test VM (k60): lib/setup_pass_guest.sh installs it as
# /var/lib/pzt-k60-standin/ssh-keygen (root:root 0755) and places it with
# mount --bind over /usr/bin/ssh-keygen for one round only; the packaged
# file is never written. pezate-setup-root then runs it, through
# pezate-setup-lower keypass, as the person, where it would ask
# ssh-keygen -y -P '' whether the approval key opens with the empty
# passphrase.
#
# It writes what it was given and what it runs as (its argument list,
# the Uid, Gid, Groups, NoNewPrivs, CapEff and CapPrm lines of its own
# /proc/<pid>/status, and whether /dev/tty can be opened) to
# /var/lib/pzt-k60-standin/seen/keypass-<pid> (a directory of the
# person's), then, by the word in /var/lib/pzt-k60-standin/mode:
#   kill    ends itself with SIGKILL
#   other   waits 30 seconds (longer than the setup waits for it)
# It never reads a key and prints nothing.

d=/var/lib/pzt-k60-standin
o=$d/seen/keypass-$$
{
    printf 'argc=%s\n' "$#"
    for x in "$@"; do
        printf 'arg=[%s]\n' "$x"
    done
    while IFS= read -r l; do
        case $l in
            Uid:* | Gid:* | Groups:* | NoNewPrivs:* | CapEff:* | CapPrm:*) printf '%s\n' "$l" ;;
        esac
    done < "/proc/$$/status"
    if (: < /dev/tty) 2> /dev/null; then
        echo tty=yes
    else
        echo tty=no
    fi
    echo end
} > "$o" 2> /dev/null
m=sleep
read -r m < "$d/mode" 2> /dev/null || m=sleep
case $m in
    kill) kill -KILL $$ ;;
    *) exec /bin/sleep 30 ;;
esac
