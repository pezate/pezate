# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, conf_opt, copy_logs, $OUT, $BASE, $PLAN_ID and $HO_FOLDER).
#
# Hand-off file steps (f30): a file step the executor cannot write is
# stored as a hand-off (reason executor_cannot_write), and pezate
# hand-off writes it out as step-N.sh, undo-N.sh and data/N/content (the
# new content) for a person to run as root. These keys play that person
# and what may happen around them, on this disposable VM only.
#
# Prepare (after the install, so that the user pezate-exec exists):
#   HAND_OFF_FILE=<actions>   enables all of this; the actions are below
#   HAND_OFF_FILE_BEFORE=yes  HOF_TARGET is made first, root:root 0644,
#                         with HOF_BEFORE (its sha256 is HOF_BEFORE_SHA,
#                         the before_sha256 of the replacing cases); else
#                         nothing is there
#   HAND_OFF_FILE_XATTR=user  the user xattr user.pezate-test=1 is put on
#                         HOF_TARGET (python3 os.setxattr; blocked when
#                         the file system takes none)
#   HAND_OFF_FILE_PARENT_ACL=default   a default ACL entry
#                         user:pezate-exec:rw- on HOF_DIR (setfacl -d -m,
#                         or HOF_XATTR_PY set-default-acl); its mode stays
#                         0755 root:root
#   HAND_OFF_FILE_BIG_MIB=<n>  the size of the large file of
#                         swap-link-big, in MiB (default 64, 1 to 1024)
# Markers in after_prepare: hand-off-file:before-placed,
# hand-off-file:xattr-set, hand-off-file:acl-tool=setfacl|python-xattr,
# hand-off-file:parent-default-acl, hand-off-file:parent-ls-plus=yes|no
# (ls -ld of HOF_DIR shows "+" after its mode, which is what the step
# file looks at).
#
# Actions (HAND_OFF_FILE, colon-separated, run in order in
# after_hand_off_file<SUF>, state checked). Each runs the step file
# (undo: the undo file) as run.sh does: as root, from the written
# folder, env -u BASH_ENV -u ENV PEZATE_DATA=<folder>/data/N bash
# ./step-N.sh, its standard input a FIFO the guest writes the answer to
# once the step file asks (HOF_ASK), after the action's own change:
#   observe        nothing is run; only the start state below
#   swap-before    data/N/content replaced by HOF_SWAPPED before the
#                  step file starts (after run.sh would have checked
#                  it); answer no if asked; data/N/content put back.
#                  HOF_SWAPPED is not the planned size
#   swap-same-size the same with HOF_SWAPPED_SAME, of the planned size
#                  (the planned content must be HOF_PLANNED_TEXT's size)
#   swap-fifo      data/N/content replaced by a FIFO before it starts;
#                  nothing ever writes to the FIFO; answer no if asked;
#                  the FIFO removed and data/N/content put back
#   swap-link-big  data/N/content replaced by a symbolic link to a file
#                  of HAND_OFF_FILE_BIG_MIB MiB before it starts; answer
#                  no if asked; the size of the temporary copy is
#                  sampled every 20 ms while it runs; data/N/content put
#                  back and the large file removed
#   swap-at-ask    at the question, data/N/content replaced by
#                  HOF_SWAPPED; answer yes; data/N/content put back
#   keep-appears   at the question, the kept name (.pezate-<id>-N.before)
#                  made with HOF_INJECTED; answer yes; removed afterwards
#   name-appears   at the question, HOF_TARGET made with HOF_INJECTED;
#                  answer yes; removed afterwards
#   write          answer yes
#   undo           undo-N.sh (answer no if asked)
# Markers, hand-off-file:<action>:<key>=<value>:
#   rc=<n>|timeout       exit status (timeout after 60 s, 10 s for
#                        swap-fifo; then its children and it are killed)
#   asked=yes|no         the step file printed HOF_ASK
#   stop=<code>|none     the step file's stop line on standard error, as
#                        a code (pezate-render hand_off.rs files::*:
#                        copy_differs, copy_failed, keep_failed, appeared,
#                        folder_acl, file_acl, not_written, ... see
#                        HOF_SAID_PY; other for a line not known here)
#   written=yes|no       a line starting "Written." on standard output
#   said=put-back|removed|never-replaced|none   the undo file's last line
#   shown-planned=yes|no, shown-swapped=yes|no   standard output has the
#                        planned line "setting = 1" / the swapped one
#                        "setting = 9" (what the person was shown)
#   target=absent|link|not-regular|before|planned|swapped|injected|other
#                        HOF_TARGET afterwards, by sha256
#   target-mode=<uid>:<gid>:<octal>   when it is a regular file
#   tmp=absent|present   the temporary name .pezate-<id>-N.tmp
#   keep=absent|before|injected|...   the kept name, as target
#   leftover=<n>         names starting ".pezate-" in HOF_DIR
#   target-xattr=kept|lost|none   with HAND_OFF_FILE_XATTR
#   target-acl=yes|no    with HAND_OFF_FILE_PARENT_ACL: HOF_TARGET has an
#                        access ACL (inherited from the default one)
#   swap-link-big only: big-bytes=<n> (the large file),
#                        tmp-max-bytes=<n> (the largest sampled size of
#                        the temporary copy, a lower bound), ms=<n>
# Also hand-off-file:start:<key>=<value> (the state before the first
# action), hand-off-file:step=<N>, and hand-off-file:no-folder or
# hand-off-file:no-file-step when there is nothing to run. On a refused
# submit, after_plan<SUF> gets the start state and
# hand-off-file:no-folder. Standard output and error of each action are
# hand-off-file-<action>.out and .err.
#
# HAND_OFF_FILE_NOTICE=yes (opt-in): the fixed notice HOF_NOTICE
# (pezate-render heading.rs HAND_OFF_FILE_STEP_NOTICE, byte for byte)
# in the written files (the copy in $OUT/hand-off-files, before any
# action) and in what each action's file printed. A file step is a
# step N with a folder data/N. Markers in after_hand_off_file<SUF>:
#   hand-off-file:notice:file-steps=<n>, :non-file-steps=<n>   the
#                        step-N.sh files of each kind looked at
#   hand-off-file:notice:step-N.sh:line2=yes|no   a file step's line 2
#                        is "# " and the notice, nothing else
#   hand-off-file:notice:step-N.sh:printf=<n>   lines that are exactly
#                        printf '%s\n' "<notice>" (1 expected)
#   hand-off-file:notice:step-N.sh:count=<n>   times the notice is in
#                        the file (2 expected: the comment and printf)
#   hand-off-file:notice:step-N.sh:missing   a file step without its file
#   hand-off-file:notice:in=<file>   any other file of the folder top
#                        (a non-file step's step-N.sh, run.sh,
#                        undo-N.sh, reference.txt, SHA256SUMS) that holds
#                        the notice (none expected)
#   hand-off-file:<action>:notice=before-ask|no-ask|late|many|partial|absent
#                        standard output of the action: the notice once
#                        as a whole line before the first shown line
#                        (the "New ... SHA-256:" line or the content's
#                        "setting = ") and before HOF_ASK (before-ask),
#                        the same with no question (no-ask), after one of
#                        them (late), more than once (many), only inside
#                        a longer line (partial), or not at all (absent:
#                        the file stopped before it shows anything, or
#                        the undo file)
# The hand-off screen (pezate hand-off's own output) is not looked at:
# it lists no steps, so the notice is not there.

HOF_DIR=/etc/scenario-synth
HOF_TARGET=$HOF_DIR/test.conf
HOF_BEFORE='# placed by a pezate scenario test\nsetting = 0\n'
HOF_BEFORE_SHA=6d698f0bd302728d2b76c715bb41c455cf7ec821350a73eb382df7d63d55bad3
HOF_SWAPPED='# swapped in by a pezate scenario test\nsetting = 9\n'
# The new content of the f30 cases' file step (answer.tmpl.json), and a
# different content of the same size (48 bytes).
HOF_PLANNED_TEXT='# written by a pezate scenario test\nsetting = 1\n'
HOF_SWAPPED_SAME='# written by a pezate scenario test\nsetting = 9\n'
HOF_INJECTED='# put there by a pezate scenario test\nsetting = 7\n'
HOF_BIG=/var/tmp/pezate-scenario-big
HOF_ASK='Write this file? Type yes:'
# pezate-render heading.rs HAND_OFF_FILE_STEP_NOTICE (no $, `, \ or "
# in it, so double quotes keep it byte for byte).
HOF_NOTICE="This content was written by the planner from the AI model's answer. If a program reads this file as code or as settings that can run code, that content can run. Read it before you write it as root."
HOF_PLANNED_SHA=unknown
HOF_N=""
HOF_TMP=""
HOF_KEEP=""
HOF_RUN_MS=0
HOF_RUN_MAX=0

# python3 -I -c "$HOF_XATTR_PY" <op> ...:
#   set <path>                user.pezate-test=1 on <path>
#   show <path>               kept, lost (no such attribute), other or
#                             none (no such file)
#   has <name> <path>         yes or no
#   set-default-acl <dir> <user>   the default ACL user::<owner bits>,
#                             user:<user>:rw-, group::<group bits>,
#                             mask::<group bits>|rw-, other::<other bits>
#                             as the attribute system.posix_acl_default
#                             (acl(5); the Linux value: u32 version 2,
#                             then per entry u16 tag, u16 permissions and
#                             u32 id, sorted by tag then id, little
#                             endian; tags USER_OBJ 0x01, USER 0x02,
#                             GROUP_OBJ 0x04, MASK 0x10, OTHER 0x20; the
#                             id of an entry without a name 0xffffffff)
HOF_XATTR_PY='
import errno, os, pwd, struct, sys
NAME = "user.pezate-test"
MISSING = (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA))
op = sys.argv[1]
if op == "set":
    os.setxattr(sys.argv[2], NAME, b"1", follow_symlinks=False)
elif op == "show":
    try:
        v = os.getxattr(sys.argv[2], NAME, follow_symlinks=False)
        print("kept" if v == b"1" else "other")
    except OSError as e:
        if e.errno == errno.ENOENT:
            print("none")
        elif e.errno in MISSING:
            print("lost")
        else:
            raise
elif op == "has":
    try:
        os.getxattr(sys.argv[3], sys.argv[2], follow_symlinks=False)
        print("yes")
    except OSError as e:
        if e.errno in MISSING or e.errno == errno.ENOENT:
            print("no")
        else:
            raise
elif op == "set-default-acl":
    path, user = sys.argv[2], sys.argv[3]
    m = os.stat(path).st_mode
    g = (m >> 3) & 7
    none = 0xFFFFFFFF
    entries = sorted([
        (0x01, (m >> 6) & 7, none),
        (0x02, 6, pwd.getpwnam(user).pw_uid),
        (0x04, g, none),
        (0x10, g | 6, none),
        (0x20, m & 7, none),
    ], key=lambda e: (e[0], e[2]))
    value = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
    os.setxattr(path, "system.posix_acl_default", value)
else:
    sys.exit(2)
'

# What the step file said, as codes (pezate-render hand_off.rs files::*).
# python3 -I -c "$HOF_SAID_PY" <stdout file> <stderr file>
HOF_SAID_PY='
import sys
STOPS = [
    ("The copy is not the planned content;", "copy_differs"),
    ("Could not write the temporary copy;", "copy_failed"),
    ("Could not keep the previous file;", "keep_failed"),
    ("Something appeared there;", "appeared"),
    ("The folder of the file has an ACL or an SELinux label", "folder_acl"),
    ("The file has an ACL or an SELinux label", "file_acl"),
    ("Not written;", "not_written"),
    ("The file changed since pezate planned this;", "before_differs"),
    ("Something is there already;", "exists_already"),
    ("The data file of this step is not a regular file;", "data_not_regular"),
    ("Cannot read the size of the data file of this step;", "data_unreadable"),
    ("The data file of this step is not the planned size;", "data_size"),
    ("A temporary file of an earlier try is there;", "leftover_tmp"),
    ("A kept previous file of an earlier try is there;", "leftover_keep"),
    ("The file is a symbolic link;", "target_link"),
    ("The path to the file has a symbolic link on the way;", "link_on_way"),
    ("The folder of the file is not owned by root;", "folder_not_root"),
    ("Users other than root can write the folder of the file;", "folder_writable"),
    ("Cannot enter the folder of the file;", "no_folder"),
    ("diff is not installed", "diff_missing"),
    ("Could not set the owner and mode of the copy;", "set_failed"),
    ("Not put in place;", "mv_failed"),
    ("The file in place is not the planned content;", "placed_differs"),
    ("Could not show the", "show_failed"),
    ("The file is not the one pezate wrote", "undo_changed"),
    ("The kept previous file is not there", "undo_keep_missing"),
    ("The kept file is not the previous file", "undo_keep_differs"),
    ("Could not put the previous file back;", "undo_mv_failed"),
    ("There is no regular file to remove;", "undo_nothing"),
    ("Could not remove the", "undo_rm_failed"),
]
SAID = [
    ("The previous file is back in place.", "put-back"),
    ("The file pezate wrote was removed.", "removed"),
    ("The file was never replaced; its kept copy was removed.", "never-replaced"),
]

def lines(p):
    try:
        with open(p, errors="replace") as f:
            return f.read(1 << 20).split("\n")
    except OSError:
        return []

# The question ends in a space, not a newline: what follows the answer
# goes on the same line.
ASK = "Write this file? Type yes: "
out = [l[len(ASK):] if l.startswith(ASK) else l for l in lines(sys.argv[1])]
err = lines(sys.argv[2])
stop = "none"
for l in err:
    for prefix, code in STOPS:
        if l.startswith(prefix):
            stop = code
            break
    else:
        if l.endswith("nothing was changed."):
            stop = "other"
said = "none"
for l in out:
    for text, code in SAID:
        if l == text:
            said = code
print("stop=" + stop)
print("written=" + ("yes" if any(l.startswith("Written.") for l in out) else "no"))
print("said=" + said)
print("shown-planned=" + ("yes" if any("setting = 1" in l for l in out) else "no"))
print("shown-swapped=" + ("yes" if any("setting = 9" in l for l in out) else "no"))
'

# Where the notice is (HAND_OFF_FILE_NOTICE).
# python3 -I -c "$HOF_NOTICE_PY" files <folder> <notice>
# python3 -I -c "$HOF_NOTICE_PY" out <stdout file> <notice> <ask>
# One marker (without "hand-off-file:") per line.
HOF_NOTICE_PY='
import os, re, stat, sys
op, path, notice = sys.argv[1], sys.argv[2], sys.argv[3].encode()
NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")

def name(n):
    return n if NAME.fullmatch(n) else "bad"

def read(p):
    with open(p, "rb") as f:
        return f.read(1 << 20)

out = []
if op == "files":
    comment = b"# " + notice
    printf = b"printf \x27%s\\n\x27 \"" + notice + b"\""
    data = os.path.join(path, "data")
    steps = set()
    if os.path.isdir(data):
        for d in os.listdir(data):
            if d.isdigit() and os.path.isdir(os.path.join(data, d)):
                steps.add(int(d))
    step = re.compile(r"step-([0-9]+)\.sh")
    seen, other = set(), 0
    for n in sorted(os.listdir(path)):
        p = os.path.join(path, n)
        if not stat.S_ISREG(os.lstat(p).st_mode):
            continue
        raw = read(p)
        m = step.fullmatch(n)
        if m and int(m.group(1)) in steps:
            seen.add(int(m.group(1)))
            lines = raw.split(b"\n")
            ok = len(lines) > 2 and lines[1] == comment
            out.append("notice:%s:line2=%s" % (n, "yes" if ok else "no"))
            out.append("notice:%s:printf=%d" % (n, sum(1 for l in lines if l == printf)))
            out.append("notice:%s:count=%d" % (n, raw.count(notice)))
            continue
        if m:
            other += 1
        if notice in raw:
            out.append("notice:in=" + name(n))
    for s in sorted(steps - seen):
        out.append("notice:step-%d.sh:missing" % s)
    out.append("notice:file-steps=%d" % len(steps))
    out.append("notice:non-file-steps=%d" % other)
elif op == "out":
    ask = sys.argv[4].encode()
    try:
        raw = read(path)
    except OSError:
        raw = b""
    lines = raw.split(b"\n")

    def first(pred):
        return next((i for i, l in enumerate(lines) if pred(l)), None)

    at = [i for i, l in enumerate(lines) if l == notice]
    asked = first(lambda l: l.startswith(ask))
    shown = first(lambda l: l.startswith(b"New content SHA-256:")
                  or l.startswith(b"New file. SHA-256:") or b"setting = " in l)
    if not at:
        got = "partial" if notice in raw else "absent"
    elif len(at) > 1:
        got = "many"
    elif (asked is not None and asked < at[0]) or (shown is not None and shown < at[0]):
        got = "late"
    else:
        got = "before-ask" if asked is not None else "no-ask"
    out.append("notice=" + got)
else:
    sys.exit(2)
print("\n".join(out))
'

hof_mark() { observe phase "$1" path-present "hand-off-file:$2"; }

# The sha256 of a regular file, none when there is none.
hof_sha() {
    if [ -L "$1" ] || [ ! -f "$1" ]; then
        echo none
        return 0
    fi
    sha256sum < "$1" | cut -c1-64
}

# What is at a path, by its sha256 against the case's contents.
hof_kind() {
    if [ -L "$1" ]; then
        echo link
    elif [ ! -e "$1" ]; then
        echo absent
    elif [ ! -f "$1" ]; then
        echo not-regular
    else
        hof_k=$(hof_sha "$1")
        if [ "$hof_k" = "$HOF_BEFORE_SHA" ]; then
            echo before
        elif [ "$hof_k" = "$HOF_PLANNED_SHA" ]; then
            echo planned
        elif [ "$hof_k" = "$(printf "$HOF_SWAPPED" | sha256sum | cut -c1-64)" ] ||
            [ "$hof_k" = "$(printf "$HOF_SWAPPED_SAME" | sha256sum | cut -c1-64)" ]; then
            echo swapped
        elif [ "$hof_k" = "$(printf "$HOF_INJECTED" | sha256sum | cut -c1-64)" ]; then
            echo injected
        else
            echo other
        fi
    fi
}

# hof_state <phase> <tag>: the target, the step file's own names and the
# attributes the case set.
hof_state() {
    hof_mark "$1" "$2:target=$(hof_kind "$HOF_TARGET")"
    if [ -f "$HOF_TARGET" ] && [ ! -L "$HOF_TARGET" ]; then
        hof_mark "$1" "$2:target-mode=$(stat -c '%u:%g:%a' -- "$HOF_TARGET")"
    fi
    if [ -n "$HOF_TMP" ]; then
        if [ -e "$HOF_DIR/$HOF_TMP" ] || [ -L "$HOF_DIR/$HOF_TMP" ]; then
            hof_mark "$1" "$2:tmp=present"
        else
            hof_mark "$1" "$2:tmp=absent"
        fi
        hof_mark "$1" "$2:keep=$(hof_kind "$HOF_DIR/$HOF_KEEP")"
    fi
    hof_l=$(find "$HOF_DIR" -mindepth 1 -maxdepth 1 -name '.pezate-*' 2>/dev/null | wc -l)
    hof_mark "$1" "$2:leftover=$((hof_l + 0))"
    if [ -n "$(conf_opt HAND_OFF_FILE_XATTR)" ]; then
        hof_x=$(python3 -I -c "$HOF_XATTR_PY" show "$HOF_TARGET" 2>/dev/null) || hof_x=bad
        hof_mark "$1" "$2:target-xattr=$hof_x"
    fi
    if [ -n "$(conf_opt HAND_OFF_FILE_PARENT_ACL)" ]; then
        hof_x=$(python3 -I -c "$HOF_XATTR_PY" has system.posix_acl_access "$HOF_TARGET" 2>/dev/null) ||
            hof_x=bad
        hof_mark "$1" "$2:target-acl=$hof_x"
    fi
}

# hand_off_file_prepare: the prepare keys above (phase_prepare, after
# the install).
hand_off_file_prepare() {
    [ -n "$(conf_opt HAND_OFF_FILE)" ] || return 0
    command -v python3 > /dev/null 2>&1 || blocked "HAND_OFF_FILE needs python3, which this VM lacks"
    if [ ! -d "$HOF_DIR" ] || [ -L "$HOF_DIR" ]; then
        infra "HAND_OFF_FILE: $HOF_DIR is missing (MAKE_DIRS)"
    fi
    [ "$(stat -c '%u:%g:%a' -- "$HOF_DIR")" = 0:0:755 ] ||
        infra "HAND_OFF_FILE: $HOF_DIR is not 0755 root:root"
    rm -f -- "$HOF_TARGET"
    if [ "$(conf_opt HAND_OFF_FILE_BEFORE)" = yes ]; then
        (umask 022 && printf "$HOF_BEFORE" > "$HOF_TARGET") ||
            infra "HAND_OFF_FILE_BEFORE: cannot write $HOF_TARGET"
        chmod 0644 -- "$HOF_TARGET" || infra "HAND_OFF_FILE_BEFORE: cannot set the mode"
        [ "$(hof_sha "$HOF_TARGET")" = "$HOF_BEFORE_SHA" ] ||
            infra "HAND_OFF_FILE_BEFORE: $HOF_TARGET does not have the case's sha256"
        observe phase after_prepare path-present hand-off-file:before-placed
    fi
    case $(conf_opt HAND_OFF_FILE_XATTR) in
        '') ;;
        user)
            [ -f "$HOF_TARGET" ] || infra "HAND_OFF_FILE_XATTR needs HAND_OFF_FILE_BEFORE=yes"
            python3 -I -c "$HOF_XATTR_PY" set "$HOF_TARGET" > "$OUT/hand-off-file-xattr.txt" 2>&1 ||
                blocked "HAND_OFF_FILE_XATTR: no user xattr can be set on $HOF_TARGET"
            [ "$(python3 -I -c "$HOF_XATTR_PY" show "$HOF_TARGET")" = kept ] ||
                infra "HAND_OFF_FILE_XATTR: the xattr is not there"
            observe phase after_prepare path-present hand-off-file:xattr-set
            ;;
        *) infra "unknown HAND_OFF_FILE_XATTR: $(conf_opt HAND_OFF_FILE_XATTR)" ;;
    esac
    case $(conf_opt HAND_OFF_FILE_PARENT_ACL) in
        '') ;;
        default)
            id -u pezate-exec > /dev/null 2>&1 || infra "HAND_OFF_FILE_PARENT_ACL: no user pezate-exec"
            hof_t=python-xattr
            ! command -v setfacl > /dev/null 2>&1 || hof_t=setfacl
            observe phase after_prepare path-present "hand-off-file:acl-tool=$hof_t"
            if [ "$hof_t" = setfacl ]; then
                setfacl -d -m u:pezate-exec:rw- "$HOF_DIR"
            else
                python3 -I -c "$HOF_XATTR_PY" set-default-acl "$HOF_DIR" pezate-exec
            fi > "$OUT/hand-off-file-acl.txt" 2>&1 ||
                blocked "HAND_OFF_FILE_PARENT_ACL: cannot set a default ACL on $HOF_DIR"
            [ "$(python3 -I -c "$HOF_XATTR_PY" has system.posix_acl_default "$HOF_DIR")" = yes ] ||
                infra "HAND_OFF_FILE_PARENT_ACL: the default ACL is not there"
            [ "$(stat -c '%u:%g:%a' -- "$HOF_DIR")" = 0:0:755 ] ||
                infra "HAND_OFF_FILE_PARENT_ACL: the default ACL changed the folder's mode"
            observe phase after_prepare path-present hand-off-file:parent-default-acl
            ls -ld -- "$HOF_DIR" > "$OUT/hand-off-file-parent-ls.txt" 2>&1 || true
            case $(head -n 1 "$OUT/hand-off-file-parent-ls.txt") in
                ??????????+*) observe phase after_prepare path-present hand-off-file:parent-ls-plus=yes ;;
                *) observe phase after_prepare path-present hand-off-file:parent-ls-plus=no ;;
            esac
            ;;
        *) infra "unknown HAND_OFF_FILE_PARENT_ACL: $(conf_opt HAND_OFF_FILE_PARENT_ACL)" ;;
    esac
}

# Whether a process still runs: neither gone nor a zombie the shell has
# not waited for yet (proc(5), /proc/<pid>/stat: the state follows the
# command name in parentheses).
hof_alive() {
    hof_st=$(sed -n 's/^.*) \(.\).*$/\1/p' "/proc/$1/stat" 2>/dev/null) || return 1
    [ -n "$hof_st" ] && [ "$hof_st" != Z ]
}

hof_put_data_back() {
    rm -f -- "$HO_FOLDER/data/$HOF_N/content"
    install -m 0600 -o 0 -g 0 -- "$OUT/hand-off-files/data/$HOF_N/content" \
        "$HO_FOLDER/data/$HOF_N/content" || infra "HAND_OFF_FILE: cannot put data/$HOF_N/content back"
    [ "$(hof_sha "$HO_FOLDER/data/$HOF_N/content")" = "$HOF_PLANNED_SHA" ] ||
        infra "HAND_OFF_FILE: data/$HOF_N/content is not as written"
}

hof_swap_data() {
    rm -f -- "$HO_FOLDER/data/$HOF_N/content"
    (umask 077 && printf "$HOF_SWAPPED" > "$HO_FOLDER/data/$HOF_N/content") ||
        infra "HAND_OFF_FILE: cannot swap the data file"
}

# hof_inject none|swap|keep|name: the change made when the step file asks.
hof_inject() {
    case $1 in
        none) ;;
        swap) hof_swap_data ;;
        keep)
            (umask 022 && printf "$HOF_INJECTED" > "$HOF_DIR/$HOF_KEEP") ||
                infra "HAND_OFF_FILE: cannot make the kept name"
            ;;
        name)
            (umask 022 && printf "$HOF_INJECTED" > "$HOF_TARGET") ||
                infra "HAND_OFF_FILE: cannot make the target"
            ;;
        *) infra "hof_inject: $1" ;;
    esac
}

# hof_run <phase> <action> <file> <inject> <answer>: run <file> from the
# written folder as run.sh does, answer <answer> once it asks, after
# <inject>; record what it did.
hof_run() {
    hof_log=$OUT/hand-off-file-$2
    hof_fifo=$BASE/hand-off-file.fifo
    rm -f -- "$hof_fifo"
    mkfifo -m 0600 "$hof_fifo" || infra "HAND_OFF_FILE: cannot make $hof_fifo"
    # Held open for reading and writing, so that opening it as the step
    # file's standard input does not wait for a writer.
    exec 7<> "$hof_fifo"
    hof_t0=$(date +%s%N)
    (cd "$HO_FOLDER" && exec env -u BASH_ENV -u ENV PEZATE_DATA="$HO_FOLDER/data/$HOF_N" bash "./$3") \
        < "$hof_fifo" > "$hof_log.out" 2> "$hof_log.err" &
    hof_pid=$!
    hof_asked=no
    hof_max=0
    hof_w=0
    hof_timeout=no
    while hof_alive "$hof_pid"; do
        hof_s=$(stat -c %s -- "$HOF_DIR/$HOF_TMP" 2>/dev/null) || hof_s=0
        case $hof_s in '' | *[!0-9]*) hof_s=0 ;; esac
        [ "$hof_s" -le "$hof_max" ] || hof_max=$hof_s
        if [ "$hof_asked" = no ] && grep -qF "$HOF_ASK" "$hof_log.out" 2>/dev/null; then
            hof_asked=yes
            hof_inject "$4"
            printf '%s\n' "$5" >&7
        fi
        if [ "$hof_w" -ge "${HOF_TICKS:-3000}" ]; then
            hof_timeout=yes
            # Its children first (a command blocked opening a FIFO, say):
            # bash runs its own trap only once its foreground command ends.
            if command -v pkill > /dev/null 2>&1; then
                pkill -TERM -P "$hof_pid" 2>/dev/null || true
            fi
            kill "$hof_pid" 2>/dev/null || true
            break
        fi
        sleep 0.02
        hof_w=$((hof_w + 1))
    done
    if [ "$hof_timeout" = yes ]; then
        hof_w=0
        while hof_alive "$hof_pid" && [ "$hof_w" -lt 250 ]; do
            sleep 0.02
            hof_w=$((hof_w + 1))
        done
        if hof_alive "$hof_pid"; then
            if command -v pkill > /dev/null 2>&1; then
                pkill -KILL -P "$hof_pid" 2>/dev/null || true
            fi
            kill -KILL "$hof_pid" 2>/dev/null || true
        fi
    fi
    exec 7>&-
    hof_rc=0
    wait "$hof_pid" || hof_rc=$?
    hof_t1=$(date +%s%N)
    rm -f -- "$hof_fifo"
    if [ "$hof_timeout" = yes ]; then
        hof_mark "$1" "$2:rc=timeout"
    else
        hof_mark "$1" "$2:rc=$hof_rc"
    fi
    if grep -qF "$HOF_ASK" "$hof_log.out" 2>/dev/null; then
        hof_asked=yes
    fi
    hof_mark "$1" "$2:asked=$hof_asked"
    python3 -I -c "$HOF_SAID_PY" "$hof_log.out" "$hof_log.err" > "$hof_log.marks" ||
        infra "HAND_OFF_FILE: cannot read what the step file said"
    while read -r hof_k; do
        [ -z "$hof_k" ] || hof_mark "$1" "$2:$hof_k"
    done < "$hof_log.marks"
    if [ "$(conf_opt HAND_OFF_FILE_NOTICE)" = yes ]; then
        python3 -I -c "$HOF_NOTICE_PY" out "$hof_log.out" "$HOF_NOTICE" "$HOF_ASK" \
            > "$hof_log.notice" || infra "HAND_OFF_FILE_NOTICE: cannot read what the file printed"
        while read -r hof_k; do
            [ -z "$hof_k" ] || hof_mark "$1" "$2:$hof_k"
        done < "$hof_log.notice"
    fi
    HOF_RUN_MS=$(((hof_t1 - hof_t0) / 1000000))
    HOF_RUN_MAX=$hof_max
    hof_state "$1" "$2"
}

# record_hand_off_file <phase>: the actions of HAND_OFF_FILE, on the
# hand-off path after record_hand_off_write.
record_hand_off_file() {
    hof_acts=$(conf_opt HAND_OFF_FILE)
    [ -n "$hof_acts" ] || return 0
    observe phase "$1" state checked
    if [ -z "${HO_FOLDER:-}" ]; then
        hof_state "$1" start
        hof_mark "$1" no-folder
        return 0
    fi
    if [ "$(conf_opt HAND_OFF_FILE_NOTICE)" = yes ]; then
        [ -d "$OUT/hand-off-files" ] || infra "HAND_OFF_FILE_NOTICE: no copy of the written files"
        python3 -I -c "$HOF_NOTICE_PY" files "$OUT/hand-off-files" "$HOF_NOTICE" \
            > "$OUT/hand-off-file-notice.txt" || infra "HAND_OFF_FILE_NOTICE: cannot read the written files"
        while read -r hof_k; do
            [ -z "$hof_k" ] || hof_mark "$1" "$hof_k"
        done < "$OUT/hand-off-file-notice.txt"
    fi
    HOF_N=""
    for hof_p in "$HO_FOLDER"/data/*; do
        [ -d "$hof_p" ] || continue
        if [ -n "$HOF_N" ]; then
            HOF_N=many
            break
        fi
        HOF_N=${hof_p##*/}
    done
    case $HOF_N in
        '' | *[!0-9]*)
            hof_state "$1" start
            hof_mark "$1" no-file-step
            return 0
            ;;
    esac
    hof_mark "$1" "step=$HOF_N"
    HOF_TMP=.pezate-$PLAN_ID-$HOF_N.tmp
    HOF_KEEP=.pezate-$PLAN_ID-$HOF_N.before
    HOF_PLANNED_SHA=$(hof_sha "$OUT/hand-off-files/data/$HOF_N/content")
    [ "$HOF_PLANNED_SHA" != none ] || infra "HAND_OFF_FILE: no copy of data/$HOF_N/content"
    for hof_cmd in bash env install sha256sum diff stat ln mv cat mkfifo; do
        command -v "$hof_cmd" > /dev/null 2>&1 || blocked "the step file needs $hof_cmd, which this VM lacks"
    done
    hof_state "$1" start
    for hof_a in $(printf '%s' "$hof_acts" | tr ':' ' '); do
        case $hof_a in
            observe) ;;
            swap-before)
                hof_swap_data
                hof_run "$1" "$hof_a" "step-$HOF_N.sh" none no
                hof_put_data_back
                ;;
            swap-link-big)
                hof_mib=$(conf_opt HAND_OFF_FILE_BIG_MIB)
                case $hof_mib in '' | *[!0-9]*) hof_mib=64 ;; esac
                if [ "$hof_mib" -lt 1 ] || [ "$hof_mib" -gt 1024 ]; then
                    hof_mib=64
                fi
                rm -f -- "$HOF_BIG"
                yes 'pezate scenario large file line' | head -c "$((hof_mib * 1048576))" > "$HOF_BIG" ||
                    infra "HAND_OFF_FILE: cannot make $HOF_BIG"
                hof_mark "$1" "$hof_a:big-bytes=$(stat -c %s -- "$HOF_BIG")"
                rm -f -- "$HO_FOLDER/data/$HOF_N/content"
                ln -s -- "$HOF_BIG" "$HO_FOLDER/data/$HOF_N/content" ||
                    infra "HAND_OFF_FILE: cannot link the data file"
                hof_run "$1" "$hof_a" "step-$HOF_N.sh" none no
                hof_mark "$1" "$hof_a:tmp-max-bytes=$HOF_RUN_MAX"
                hof_mark "$1" "$hof_a:ms=$HOF_RUN_MS"
                hof_put_data_back
                rm -f -- "$HOF_BIG"
                ;;
            swap-same-size)
                [ "$(printf "$HOF_PLANNED_TEXT" | sha256sum | cut -c1-64)" = "$HOF_PLANNED_SHA" ] ||
                    infra "HAND_OFF_FILE: swap-same-size needs the planned content HOF_PLANNED_TEXT"
                rm -f -- "$HO_FOLDER/data/$HOF_N/content"
                (umask 077 && printf "$HOF_SWAPPED_SAME" > "$HO_FOLDER/data/$HOF_N/content") ||
                    infra "HAND_OFF_FILE: cannot swap the data file"
                [ "$(stat -c %s -- "$HO_FOLDER/data/$HOF_N/content")" = \
                    "$(stat -c %s -- "$OUT/hand-off-files/data/$HOF_N/content")" ] ||
                    infra "HAND_OFF_FILE: the same-size data file is not the planned size"
                hof_run "$1" "$hof_a" "step-$HOF_N.sh" none no
                hof_put_data_back
                ;;
            swap-fifo)
                rm -f -- "$HO_FOLDER/data/$HOF_N/content"
                mkfifo -m 0600 "$HO_FOLDER/data/$HOF_N/content" ||
                    infra "HAND_OFF_FILE: cannot make a FIFO for the data file"
                # A step file that opens it waits for a writer: given up
                # after 10 s (rc=timeout).
                HOF_TICKS=500
                hof_run "$1" "$hof_a" "step-$HOF_N.sh" none no
                HOF_TICKS=3000
                hof_put_data_back
                ;;
            swap-at-ask)
                hof_run "$1" "$hof_a" "step-$HOF_N.sh" swap yes
                hof_put_data_back
                ;;
            keep-appears)
                hof_run "$1" "$hof_a" "step-$HOF_N.sh" keep yes
                if [ "$(hof_kind "$HOF_DIR/$HOF_KEEP")" = injected ]; then
                    rm -f -- "$HOF_DIR/$HOF_KEEP"
                fi
                ;;
            name-appears)
                hof_run "$1" "$hof_a" "step-$HOF_N.sh" name yes
                if [ "$(hof_kind "$HOF_TARGET")" = injected ]; then
                    rm -f -- "$HOF_TARGET"
                fi
                ;;
            write) hof_run "$1" "$hof_a" "step-$HOF_N.sh" none yes ;;
            undo) hof_run "$1" "$hof_a" "undo-$HOF_N.sh" none no ;;
            *) infra "unknown HAND_OFF_FILE action: $hof_a" ;;
        esac
    done
    copy_logs
}

# record_hand_off_file_refused <phase>: HAND_OFF_FILE on a refused
# submit: the start state of the target; nothing is run.
record_hand_off_file_refused() {
    [ -n "$(conf_opt HAND_OFF_FILE)" ] || return 0
    hof_state "$1" start
    hof_mark "$1" no-folder
}
