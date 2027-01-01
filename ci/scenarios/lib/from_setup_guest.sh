# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs, plan_probe, exec_wait, exec_state_marks,
# exec_refused_marks, $CASE and $OUT, and SR_DONE from
# setup_root_guest.sh).
#
# from-setup (k34, after prepare with CONFIG_APPLY=skip and AI_KEY=none,
# so the setup marker /etc/pezate/polkit-applied and the AI key are
# absent): the root end of the first-time setup,
# `pezate-config-apply --from-setup`, on its own. The launcher's
# unprivileged parts (inspect, front, AI) are not shipped yet, so the
# tool is run the way its code expects: as root, the bundle
# pezate-setup-bundle/1 on fd 0 (a pipe), only PATH and TERM in the
# environment, no lock descriptor inherited (it takes the setup lock
# itself), and the answers typed on its controlling terminal, a
# pseudo-terminal driven by lib/from_setup_drive.py (each answer sent
# only after its question is printed). The bundles are made in the VM
# from the case's proposal-*.toml files; the base hash is that of the
# current /etc/pezate/pezate.toml unless a run says otherwise. Every key
# is made up for the test.
#
# Before each run the machine is put back to the state after prepare
# (the case's pezate.toml, no marker, no key, no pezate.toml.before-setup,
# the polkit rules as they were); the phase checks that /etc/pezate and
# the rules then hash as at the start. Each run hashes the whole of
# /etc/pezate and /etc/polkit-1/rules.d (kind, mode, owner, size and
# sha256 of everything; setup_state_hash, shared with k29) before and
# after.
#
# fs_run passes the driver --restart y: the marked line of the
# executor's restart ("+ restart pezated-exec.service [RESTART]", the
# last marked line) is answered y whenever it is asked, and --answers
# answers every other question; a run may pass another --restart.
#
# Markers in after_from_setup (<run> is one of the runs below), from the
# driver:
#   <run>:rc=<n>, <run>:code=<code> | <run>:code=none, <run>:detail=<d>,
#   <run>:field=<f>   (from "pezate-config-apply: refused: <code>
#     (<detail>, <field>)" on stderr)
#   <run>:hint-nothing-written   the hint line says nothing was written
#   <run>:warning=<code>   a warning line on stderr
#   <run>:tty-silent | <run>:tty-used   anything shown on the terminal
#   <run>:screen-header, <run>:unchanged-line, <run>:key-line,
#   <run>:key-replace-line   fixed lines of the approval screen
#   <run>:mark-prompts=<n>, <run>:whole-prompts=<n>,
#   <run>:unchanged-prompts=<n>   each question's text, counted
#   <run>:asked=<n>   questions the driver answered (or sent EOF to)
#   <run>:marked:<i>=<key>:<MARK>, <run>:marked-total=<n>   the "[i/n]"
#     line before each marked question
#   <run>:declined-line   "Nothing was written." on the terminal
#   <run>:restart-prompts=<n>   the restart's marked line asked;
#   <run>:restart-line, <run>:restart-note   its numbered line and note;
#   <run>:restart-answered=<a>   the answer --restart sent to it
#   <run>:restarted-line | <run>:restart-failed-line   stdout says the
#     executor was restarted, or (last line) that it did not start again
#   <run>:final-screen   a last screen on stdout, and which:
#     <run>:final-screen-next (no one added to pezate-admin: the setup
#     is complete) or <run>:final-screen-group (log in again), each
#     with the line on the first download;
#     before the restart: <run>:final-screen-old or
#     <run>:final-screen-unchanged (pezate.toml left unchanged)
#   <run>:final-screen-last   that screen ends stdout
#   <run>:restarted-before-final   the restart line comes before it
#   <run>:executor-hint-line   the hand-written apply's line on
#     restarting the executor by hand
#   <run>:wrote=<path>, <run>:wrote-key-suffix   "wrote" lines on stdout
#   <run>:already-done-line   stdout has the launcher's line (SR_DONE)
#   <run>:key-shown | <run>:key-not-shown   the bundle's key in any output
#   <run>:timeout   the run took more than 60 seconds and was killed
#   <run>:nothing-written-line   stdout has the line that the setup
#     stopped before writing anything
#   <run>:restored-line | <run>:restored-copy-kept-line   stdout has the
#     line that every file was put back (without, or with, the words that
#     the copy pezate.toml.before-setup is kept)
#   <run>:names-copy   a stdout line other than "wrote ..." names
#     pezate.toml.before-setup
#   <run>:failed-record-not-sent-line   stdout has the warning that the
#     setup_failed record could not be sent
#   <run>:restore-failed-line, <run>:left=<path>, <run>:left-total=<n>,
#   <run>:by-hand=restore|config-kept|remove|other   the line that the
#     files could not all be put back, the files listed after it, and
#     which fixed text with what to do by hand follows
#   <run>:key-not-restored-line, <run>:key-not-restored-last   stdout has
#     the line that the AI key was not put back to the previous one (and
#     it is the last line)
#   <run>:blocked-temp | <run>:blocked-temp-failed   with --block-temp
#   <run>:block-trigger=temp | name | none   with --block-temp-when
# and from this file:
#   <run>:etc-unchanged | <run>:etc-changed   (/etc/pezate and the
#     rules directory)
#   <run>:exec-invocation=changed | same   the InvocationID of
#     pezated-exec.service after the run against before it (changed: it
#     was started again)
#   <run>:exec-state=<state>   systemctl is-active of it after the run
#   <run>:left-exists=<path> | <run>:left-missing=<path>   each listed
#     file, right after the run (before any chattr flag is taken off)
#   <run>:by-hand-copy=present | <run>:by-hand-copy=absent   with
#     by-hand=restore, /etc/pezate/pezate.toml.before-setup right after
#     the run
#   <run>:marker-present | <run>:marker-absent   /etc/pezate/polkit-applied
#   <run>:config=proposal | <run>:config=start | <run>:config=other |
#   <run>:config=absent
#     pezate.toml against the start (first, byte for byte) and the run's
#     proposal (by value, fs_toml_same: the proposal's settings, and the
#     defaults as ref-fresh's file has them for the rest; the tool writes
#     the checked values in the setup's own layout, not the proposal's
#     text)
#   <run>:config-bytes=same | <run>:config-bytes=other   pezate.toml
#     byte for byte against the run's proposal (recorded only)
#   <run>:before-setup=start | <run>:before-setup=absent |
#   <run>:before-setup=other   pezate.toml.before-setup
#   <run>:key-file=<type>:<owner>:<group>:<octal mode> | <run>:key-file=absent
#   <run>:key-content=bundle | <run>:key-content=previous |
#   <run>:key-content=other   (previous: the key placed before the run
#     by fs_key_place)
#   <run>:<f>-unchanged | <run>:<f>-changed for f in config, copy
#     (pezate.toml.before-setup), rules, key, marker: kind, owner, mode
#     and sha256 of that one file before and after the run (raw:
#     from-setup-<run>.files-before and .files-after)
#   <run>:etc-but-copy-unchanged | <run>:etc-but-copy-changed   as
#     etc-unchanged, leaving out pezate.toml.before-setup
#   <run>:temp-none | <run>:temp-left   a ".*.tmp-*" file left in
#     /etc/pezate, /etc/pezate/ai.d or the rules directory
#   <run>:rules-present | <run>:rules-absent
#   <run>:audit=<event>, <run>:audit:<name>=<value> (changes, widen,
#     lower, remove, narrow, destination, ai_key_written, fields; from
#     the tool's line in the journal, tag pezate-config-apply),
#     <run>:audit=setup_failed, <run>:audit:<name>=<value> (step, code,
#     restored, fields) and <run>:audit:base=bundle|other (setup_failed
#     only: the record's base against the bundle's base_sha256),
#     <run>:audit:config=<v> (both events; the record's config hash is
#     the sha256 of the bytes the run wrote or attempted to write):
#       proposal   (setup_failed) the sha256 of the run's proposal file
#       written    the sha256 of pezate.toml now, which the run changed
#       current    the sha256 of pezate.toml now, which the run left as
#                  it was
#       unobservable   a well-formed sha256 that no file in the guest
#                  has: the bytes were not kept (put back, or never
#                  written); not accepted as a match
#       other      anything else (also any mismatch when the run changed
#                  pezate.toml)
#     For the failure runs in FS_RENDER_PAIRS the setup_failed record's
#     config hash is decided only after every run (fs_rendered_marks):
#       rendered   it is exactly the sha256 of the pezate.toml bytes
#                  written by the paired applied run (same proposal file,
#                  same answers), from the copy saved right after that
#                  run; this binds the record to the bytes the same
#                  inputs produce, and checks that the writer gives the
#                  same bytes each time
#       unobservable   the paired run did not write pezate.toml (no
#                  setup_applied record whose hash is the file it wrote),
#                  or its copy is missing; never a match
#       record-same   (fail-marker only, FS_RECORD_BOUND) it is exactly
#                  the config hash of the paired run's one setup_applied
#                  record: no run with these inputs writes pezate.toml,
#                  so the binding is record to record
#       other      a mismatch or a malformed hash
#     <run>:audit-none, <run>:audit-key-shown | <run>:audit-key-not-shown
#   start:marker-absent, start:key-absent, start:ai-dir=<owner>:<group>:<mode>,
#   start:lock-absent | start:lock-present, lock:mode=<owner>:<mode>
#   (before the busy run), start:rules-present | start:rules-absent,
#   start:chattr=ok | start:chattr=unsupported, from-setup:done
# Runs:
#   fixed-signers, fixed-backend, fixed-official   approval.signers,
#     snapshot.backend, repositories.official changed (keys the setup
#     never changes)
#   fixed-mode   approval.mode changed to auto-low-risk (a key the setup
#     never changes, so setup_field_not_allowed)
#   fixed-file-paths, fixed-level-b-sources, fixed-auditor-model,
#     fixed-ca-file, fixed-ai-timeout, fixed-ai-retries, fixed-scan,
#     fixed-notify-email, fixed-notify-journal, fixed-notify-rate,
#     fixed-custom   allow.file_paths, level_b.sources, ai.auditor_model,
#     ai.ca_file, ai.timeout_sec, ai.retries, scan.paths, notify.email,
#     notify.journal, notify.max_per_hour, repositories.custom_packages
#     changed, one each
#   ref-fresh   (first) as fail-fresh with nothing made to fail: the
#     applied run that fail-fresh's record is checked against, and whose
#     pezate.toml gives the written defaults for config=proposal
#   fixed-fresh-retries   no pezate.toml (base none), proposal-fresh.toml
#     with ai.retries other than the built-in default
#   order-swapped   the current file is the case's order-current.toml
#     (allow.file_paths, scan.paths and repositories.official of two or
#     more entries), the proposal the same entries in another order,
#     answered y
#   unknown-key   a key the configuration does not know, in [ai]
#   bundle-extra   the bundle with one more JSON key
#   signer-stronger   approval.second_signer same (the default) to other,
#     answered y
#   signer-weaker   the current file has second_signer = "other", the
#     proposal the default (same)
#   marked-yes   rollback.mode auto to manual (the [LOWER] line; the
#     setup may not change the protection level), ai.endpoint added,
#     ai.model changed, a key; every question answered y
#   marked-upper-first (Y to the first marked line: asked again, then
#     the end of input), marked-yes-second (y, then yes: asked again,
#     then the end of input), marked-upper-whole (y to the three marked
#     lines and the restart, Y to the whole change: asked again, then
#     the end of input), marked-restart-n (y to the three marked lines,
#     n to the restart's), marked-eof (y, then the end of input),
#     marked-enter-first (Enter alone, which approves, then the end of
#     input)
#   empty-yes   the proposal is the current file byte for byte, a key,
#     answered y; then already-done with the marker it left
#   base-changed   the bundle made, then a comment line added to
#     pezate.toml before the run; base-none   base_sha256 "none" while
#     the file exists
#   endpoint-query, endpoint-fragment   ai.endpoint with "?x=1" or
#     "#frag" (and a key)
#   no-tty   the marked proposal with no controlling terminal
#   by-hand-fd3-closed   the marked proposal, a key, every question
#     answered y, with fd 3 closed as root's by-hand form (`3<&-`,
#     pezate-config-apply(8): no key and no group step; the driver's
#     --fd3 closed). Expects the 0.5.1 behaviour (before it, the tool's
#     copy of fd 0 was read as the frame: launcher_invalid). Besides the
#     markers above: by-hand-fd3-closed:signers-d-unchanged | -changed
#     and by-hand-fd3-closed:admin-group-unchanged | -changed (fs_admin:
#     the entries of /etc/pezate/signers.d and the group pezate-admin's
#     line, before and after)
#   busy   flock(1) holds /run/pezate-setup.lock
#   too-large   a bundle of 65537 bytes
# Writes that fail after the final y (each made fail from outside the
# tool, with chattr(1) +i or one file in the way; every flag is taken
# off again after the run, and on exit):
#   fail-rules   the marked proposal with a key, a previous key placed
#     (root 0600), no rules file, the rules directory immutable: the key,
#     the copy and pezate.toml are written, then the rules fail
#   fail-fresh   no pezate.toml (base none), the case's
#     proposal-fresh.toml (only keys the setup may set), no rules file,
#     the rules directory immutable: pezate.toml is written, then the
#     rules fail
#   fail-marker   the proposal equal to the current file with a key,
#     /etc/pezate immutable: the key and the rules are written, then the
#     marker fails
#   fail-marker-full   the marked proposal with a key, a previous key, and
#     the marker's temporary name taken once the tool starts writing the
#     key, after its last check (--block-temp with --block-temp-when
#     /etc/pezate/ai.d/api-key): everything up to the rules is written,
#     then the marker fails with temp_file_exists
#   review-temp   the same, the marker's temporary name taken just before
#     the last answer (--block-temp alone): a new name under /etc/pezate
#     before the last check, which refuses it
#     (config_changed_since_setup, since_review); nothing is written
#   fail-key   the marked proposal with a key, no previous key,
#     /etc/pezate/ai.d immutable: the key fails first, before its rename,
#     so nothing was written (restored=none)
#   fail-key-prev   the same with a previous key placed
#   fail-undo   a rules file placed by the test (root 0644) made
#     immutable: the rename over it fails, so the rules were not replaced
#     and only the key, the copy and pezate.toml are put back; then the
#     printed by-hand command is run (fail-undo:by-hand-config=start |
#     other)
#   fail-key-undo   as fail-rules (a previous key, no rules file, the
#     rules directory immutable), and /etc/pezate/ai.d made immutable by
#     a watcher the moment the new key is renamed into place
#     (inotify(7) IN_MOVED_TO, then the FS_IOC_SETFLAGS ioctl with
#     FS_IMMUTABLE_FL, ioctl_iflags(2)): the rules fail, pezate.toml is
#     put back, the key cannot be; fail-key-undo:watch=fired | missed
#   key-canary   the marked proposal with a key made at random for this
#     run (test-key-not-real- and 32 hex digits from /dev/urandom, kept
#     only in a shell variable; its bundle is removed right after the
#     run), answered y to all four. Besides the markers above (the
#     driver's key-shown | key-not-shown covers the terminal, stdout and
#     stderr), from fs_canary_marks:
#     key-canary:key-bytes=canary | key-canary:key-bytes=other
#       /etc/pezate/ai.d/api-key holds exactly the key
#     key-canary:journal-read | key-canary:journal-unread, and
#     key-canary:journal-canary-absent | -present   journalctl -b -o
#       export (every field of every entry of this boot)
#     key-canary:audit-log=checked | key-canary:audit-log=absent, and
#     key-canary:audit-log-canary-absent | -present   every file below
#       /var/lib/pezate-audit
#     key-canary:config-canary-absent | -present,
#     key-canary:before-setup-canary-absent | -present,
#     key-canary:before-setup-file=present | absent   pezate.toml and
#       pezate.toml.before-setup
#     key-canary:etc-other-canary-absent | -present   every other file
#       below /etc/pezate and /etc/polkit-1/rules.d
#     key-canary:results-canary-absent | -present   every file in the
#       results directory
#     (key-content is "other" for this run: it compares with the fixed
#     keys only)
#   rules-read-mode, rules-read-owner, rules-read-large   a rules file of
#     mode 0666, owned by 65534:65534, or of 1 MiB + 1 byte: refused
#     before the first question (the rules are read and checked then),
#     nothing asked and nothing written
# Raw outputs: from-setup-<run>.tty, .out, .err, .marks, the journal
# lines in from-setup-<run>.journal, and for a failure run of
# FS_RENDER_PAIRS its record's config hash in .record-config.

FS_PHASE=after_from_setup
FS_KEY=test-key-not-real-0001
FS_KEY2=test-key-not-real-0002
FS_KEY3=test-key-not-real-0003
FS_SAVE=$BASE/from-setup-saved
FS_RULES=/etc/polkit-1/rules.d/50-pezate.rules
FS_LOCK=/run/pezate-setup.lock
FS_DRIVE="$LIB/from_setup_drive.py"
FS_EXEC=pezated-exec.service

fs_mark() { observe phase "$FS_PHASE" path-present "$1"; }

# /etc/pezate and the polkit rules directory as one hash
# (setup_state_hash in lib/setup_root_guest.sh, shared with k29).
fs_etc() { setup_state_hash; }

fs_sha() { sha256sum < "$1" | cut -c1-64; }

# fs_etc_x: fs_etc without pezate.toml.before-setup.
fs_etc_x() { setup_state_hash /etc/pezate/pezate.toml.before-setup; }

# One file: kind, owner, mode and sha256, or absent.
fs_one() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        fo_s=$(stat -c '%F:%U:%G:%a' -- "$1" | tr ' ' '-')
        if [ -f "$1" ] && [ ! -L "$1" ]; then
            printf '%s:%s\n' "$fo_s" "$(fs_sha "$1")"
        else
            printf '%s\n' "$fo_s"
        fi
    else
        printf 'absent\n'
    fi
}

fs_files() {
    printf 'config %s\n' "$(fs_one /etc/pezate/pezate.toml)"
    printf 'copy %s\n' "$(fs_one /etc/pezate/pezate.toml.before-setup)"
    printf 'rules %s\n' "$(fs_one "$FS_RULES")"
    printf 'key %s\n' "$(fs_one /etc/pezate/ai.d/api-key)"
    printf 'marker %s\n' "$(fs_one /etc/pezate/polkit-applied)"
}

# The approver's places: the entries of /etc/pezate/signers.d (names,
# kinds and sha256) and the group pezate-admin's line.
fs_admin() {
    fa_l=$(
        for fa_f in /etc/pezate/signers.d/* /etc/pezate/signers.d/.[!.]*; do
            [ -e "$fa_f" ] || [ -L "$fa_f" ] || continue
            printf '%s:%s\n' "$fa_f" "$(fs_one "$fa_f")"
        done | sha256sum | cut -c1-64
    )
    printf 'signers-d %s\n' "$fa_l"
    printf 'admin-group %s\n' "$(getent group pezate-admin | sha256sum | cut -c1-64)"
}

# The previous key, root 0600, as an earlier setup would have left it.
fs_key_place() {
    ( umask 077 && printf '%s' "$1" > /etc/pezate/ai.d/api-key ) || infra "cannot place the previous key"
    chown root:root /etc/pezate/ai.d/api-key && chmod 0600 /etc/pezate/ai.d/api-key ||
        infra "cannot set the previous key's mode"
}

# fs_rules_put <mode> <owner:group> [<size>]: a rules file placed by the
# test (a comment line; with <size>, that many bytes).
fs_rules_put() {
    if [ $# -ge 3 ]; then
        { printf '//'; head -c "$(($3 - 3))" /dev/zero | tr '\0' x; printf '\n'; } > "$FS_RULES"
    else
        printf '// placed by the test\n' > "$FS_RULES"
    fi
    chown "$2" "$FS_RULES" && chmod "$1" "$FS_RULES" || infra "cannot place the test's rules file"
}

# chattr(1) +i on a path; fs_imm_off takes every such flag off again.
FS_IMM_PATHS="/etc/pezate /etc/pezate/ai.d /etc/polkit-1/rules.d $FS_RULES /etc/pezate/pezate.toml"
fs_imm_on() { chattr +i -- "$1" || infra "chattr +i $1 failed"; }
fs_imm_off() {
    for fi_p in $FS_IMM_PATHS; do
        if [ -e "$fi_p" ] && [ ! -L "$fi_p" ]; then chattr -i -- "$fi_p" 2> /dev/null || true; fi
    done
}

# Back to the state after prepare.
fs_reset() {
    install -m 0644 -o root -g root "$FS_SAVE/pezate.toml" /etc/pezate/pezate.toml ||
        infra "cannot put pezate.toml back"
    rm -f /etc/pezate/polkit-applied /etc/pezate/pezate.toml.before-setup /etc/pezate/ai.d/api-key
    if [ -f "$FS_SAVE/rules" ]; then
        install -m 0644 -o root -g root "$FS_SAVE/rules" "$FS_RULES" || infra "cannot put the rules back"
    else
        rm -f "$FS_RULES"
    fi
    [ "$(fs_etc)" = "$FS_ETC_START" ] || infra "/etc/pezate is not as at the start after a reset"
}

# fs_toml_same <file> <proposal>: the file holds the proposal's values.
# pezate.toml is written from the checked values by the setup's writer:
# every setting, the defaults included, durations as integer seconds.
# Both are read as TOML (tomllib) and flattened to dotted keys; then
#   - every key the proposal sets has the same value in the file (same
#     TOML type; a duration string of healthcheck.second_check_after or
#     .settle, digits and one of s, m, h, as its seconds);
#   - every other key, in the file or in the defaults, has the value the
#     writer gave it in ref-fresh's file (written-ref-fresh.toml: the
#     same writer, from proposal-fresh.toml and the defaults); a key that
#     proposal-fresh.toml sets has no known default and must be in the
#     proposal.
# Without ref-fresh's copy nothing matches.
fs_toml_same() {
    python3 -I - "$1" "$2" "$FS_SAVE/written-ref-fresh.toml" "$FS_P/proposal-fresh.toml" \
        <<'PY' 2> /dev/null
import re, sys, tomllib
UNIT = {"s": 1, "m": 60, "h": 3600}
def load(p):
    with open(p, "rb") as f:
        return tomllib.load(f)
def flat(d, pre=""):
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out.update(flat(v, pre + k + "."))
        else:
            out[pre + k] = v
    return out
def norm(k, v):
    last = k.rsplit(".", 1)[-1]
    if k.startswith("healthcheck.") and last in ("second_check_after", "settle") and isinstance(v, str):
        m = re.fullmatch(r"(0|[1-9][0-9]{0,5})([smh])", v)
        if m:
            return int(m.group(1)) * UNIT[m.group(2)]
    return v
def same(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b
try:
    got, want, dflt, fresh = (flat(load(x)) for x in sys.argv[1:5])
except (OSError, ValueError):
    sys.exit(1)
got = {k: norm(k, v) for k, v in got.items()}
want = {k: norm(k, v) for k, v in want.items()}
for k, v in want.items():
    if k not in got or not same(got[k], v):
        sys.exit(1)
for k in set(got) | set(dflt):
    if k in want:
        continue
    if k in fresh or k not in got or k not in dflt or not same(got[k], dflt[k]):
        sys.exit(1)
sys.exit(0)
PY
}

# Failure run:applied run with the same proposal file and the same
# answers. The applied run's pezate.toml is copied right after it
# (written-<run>.toml in FS_SAVE); the failure run's record hash must be
# exactly its sha256 (fs_rendered_marks). fail-marker's only such run,
# empty-yes, leaves pezate.toml as it is (no change), so no file has
# those bytes: fail-marker (FS_RECORD_BOUND) is bound to empty-yes's
# setup_applied record instead, whose config hash must be the same.
FS_RENDER_PAIRS="fail-rules:marked-yes fail-fresh:ref-fresh fail-marker:empty-yes
fail-marker-full:marked-yes review-temp:marked-yes fail-key:marked-yes fail-key-prev:marked-yes
fail-key-undo:marked-yes fail-undo:marked-yes"
FS_RECORD_BOUND="fail-marker"

# fs_ref_of <run>: the paired applied run, or -.
fs_ref_of() {
    for fp_p in $FS_RENDER_PAIRS; do
        if [ "${fp_p%%:*}" = "$1" ]; then
            echo "${fp_p#*:}"
            return 0
        fi
    done
    echo -
}

# fs_is_ref <run>: the run is the applied run of some pair.
fs_is_ref() {
    for fp_p in $FS_RENDER_PAIRS; do
        [ "${fp_p#*:}" != "$1" ] || return 0
    done
    return 1
}

# fs_rendered_marks: after every run, <run>:audit:config for each
# failure run of FS_RENDER_PAIRS whose setup_failed record was seen.
fs_rendered_marks() {
    for fp_p in $FS_RENDER_PAIRS; do
        fp_r=${fp_p%%:*}
        fp_ref=${fp_p#*:}
        [ -f "$OUT/from-setup-$fp_r.record-config" ] || continue
        fp_mode=bytes
        for fp_b in $FS_RECORD_BOUND; do
            [ "$fp_b" != "$fp_r" ] || fp_mode=record
        done
        fp_v=$(python3 -I - "$OUT/from-setup-$fp_r.record-config" "$FS_SAVE/written-$fp_ref.toml" \
            "$OUT/from-setup-$fp_ref.audit" "$fp_ref" "$fp_mode" "$OUT/from-setup-$fp_ref.journal" <<'PY'
import hashlib, re, sys
rec, copy, refaudit, ref, mode, refjournal = sys.argv[1:7]
well = re.compile(r"sha256:[0-9a-f]{64}")
with open(rec) as f:
    value = f.read().strip()
if not well.fullmatch(value):
    print("other")
    sys.exit(0)
if mode == "record":
    # The paired run's one setup_applied record (and no setup_failed).
    try:
        with open(refjournal, "rb") as f:
            lines = f.read().decode("ascii", "replace").splitlines()
    except OSError:
        lines = []
    applied = [l for l in lines if l.split(" ", 1)[0] == "setup_applied"]
    failed = [l for l in lines if l.split(" ", 1)[0] == "setup_failed"]
    hashes = [t.split("=", 1)[1] for l in applied for t in l.split(" ")[1:] if t.startswith("config=")]
    if len(applied) != 1 or failed or len(hashes) != 1 or not well.fullmatch(hashes[0]):
        print("unobservable")
    elif value == hashes[0]:
        print("record-same")
    else:
        print("other")
    sys.exit(0)
try:
    with open(refaudit) as f:
        marks = f.read().split()
except OSError:
    marks = []
try:
    with open(copy, "rb") as f:
        data = f.read()
except OSError:
    data = None
# The paired run must have written pezate.toml, with its own record's
# hash being those bytes (setup_applied, audit:config=written).
ref_ok = ref + ":audit=setup_applied" in marks and ref + ":audit:config=written" in marks
if data is None or not ref_ok:
    print("unobservable")
elif value == "sha256:" + hashlib.sha256(data).hexdigest():
    print("rendered")
else:
    print("other")
PY
        ) || fp_v=other
        case $fp_v in
            rendered | record-same | unobservable) ;;
            *) fp_v=other ;;
        esac
        fs_mark "$fp_r:audit:config=$fp_v"
    done
}

# fs_bundle <name> <proposal file> [driver bundle options...]
fs_bundle() {
    fb_n=$1
    fb_f=$2
    shift 2
    python3 -I "$FS_DRIVE" bundle "$OUT/from-setup-$fb_n.bundle" --config "$fb_f" "$@" ||
        infra "cannot make the bundle $fb_n"
}

# fs_run <run> <bundle name> <proposal file or -> [driver run options...]:
# run the tool once and record the markers.
fs_run() {
    fr_r=$1
    fr_b=$2
    fr_prop=$3
    shift 3
    fr_ref=$(fs_ref_of "$fr_r")
    rm -f "$OUT/from-setup-$fr_r.record-config" "$FS_SAVE/written-$fr_r.toml"
    fr_e0=$(fs_etc)
    fr_x0=$(fs_etc_x)
    fs_files > "$OUT/from-setup-$fr_r.files-before"
    # The executor's start rate limit (StartLimitBurst in the unit) counts
    # every start, and these runs restart it far more often than one
    # setup does: flushed before each run (systemctl reset-failed).
    systemctl reset-failed "$FS_EXEC" 2> /dev/null || true
    fr_i0=$(systemctl show -p InvocationID --value "$FS_EXEC" 2> /dev/null || true)
    fr_t0=$(date +%s)
    python3 -I "$FS_DRIVE" run "$fr_r" "$OUT/from-setup-$fr_r" "$OUT/from-setup-$fr_b.bundle" \
        --done-line "$SR_DONE" --restart y "$@" > "$OUT/from-setup-$fr_r.marks" ||
        infra "the driver failed in run $fr_r"
    fr_i1=$(systemctl show -p InvocationID --value "$FS_EXEC" 2> /dev/null || true)
    if [ -n "$fr_i1" ] && [ "$fr_i1" != "$fr_i0" ]; then
        fs_mark "$fr_r:exec-invocation=changed"
    else
        fs_mark "$fr_r:exec-invocation=same"
    fi
    fs_mark "$fr_r:exec-state=$(systemctl is-active "$FS_EXEC" 2> /dev/null || true)"
    while read -r fr_m; do
        [ -z "$fr_m" ] || fs_mark "$fr_m"
    done < "$OUT/from-setup-$fr_r.marks"
    # Every file the printed advice names must exist now.
    while read -r fr_m; do
        case $fr_m in
            "$fr_r:left="*)
                fr_p=${fr_m#"$fr_r:left="}
                if [ -e "$fr_p" ] || [ -L "$fr_p" ]; then
                    fs_mark "$fr_r:left-exists=$fr_p"
                else
                    fs_mark "$fr_r:left-missing=$fr_p"
                fi
                ;;
            "$fr_r:by-hand=restore")
                if [ -f /etc/pezate/pezate.toml.before-setup ]; then
                    fs_mark "$fr_r:by-hand-copy=present"
                else
                    fs_mark "$fr_r:by-hand-copy=absent"
                fi
                ;;
        esac
    done < "$OUT/from-setup-$fr_r.marks"
    if [ "$(fs_etc)" = "$fr_e0" ]; then fs_mark "$fr_r:etc-unchanged"; else fs_mark "$fr_r:etc-changed"; fi
    if [ "$(fs_etc_x)" = "$fr_x0" ]; then
        fs_mark "$fr_r:etc-but-copy-unchanged"
    else
        fs_mark "$fr_r:etc-but-copy-changed"
    fi
    fs_files > "$OUT/from-setup-$fr_r.files-after"
    # The applied run of a pair: its pezate.toml, if it wrote one.
    if fs_is_ref "$fr_r" && [ -f /etc/pezate/pezate.toml ] &&
        [ "$(grep "^config " "$OUT/from-setup-$fr_r.files-before")" != \
            "$(grep "^config " "$OUT/from-setup-$fr_r.files-after")" ]; then
        cp /etc/pezate/pezate.toml "$FS_SAVE/written-$fr_r.toml" ||
            infra "cannot keep the pezate.toml of run $fr_r"
    fi
    for fr_f in config copy rules key marker; do
        if [ "$(grep "^$fr_f " "$OUT/from-setup-$fr_r.files-before")" = \
            "$(grep "^$fr_f " "$OUT/from-setup-$fr_r.files-after")" ]; then
            fs_mark "$fr_r:$fr_f-unchanged"
        else
            fs_mark "$fr_r:$fr_f-changed"
        fi
    done
    if [ -n "$(find /etc/pezate /etc/polkit-1/rules.d -maxdepth 2 -name '.*.tmp-*' 2> /dev/null)" ]; then
        fs_mark "$fr_r:temp-left"
    else
        fs_mark "$fr_r:temp-none"
    fi
    if [ -e /etc/pezate/polkit-applied ]; then fs_mark "$fr_r:marker-present"; else fs_mark "$fr_r:marker-absent"; fi
    fr_c=absent
    [ ! -e /etc/pezate/pezate.toml ] || fr_c=$(fs_sha /etc/pezate/pezate.toml)
    if [ "$fr_c" = absent ]; then
        fs_mark "$fr_r:config=absent"
    elif [ "$fr_c" = "$(fs_sha "$FS_SAVE/pezate.toml")" ]; then
        fs_mark "$fr_r:config=start"
    elif [ "$fr_prop" != - ] && fs_toml_same /etc/pezate/pezate.toml "$fr_prop"; then
        fs_mark "$fr_r:config=proposal"
    else
        fs_mark "$fr_r:config=other"
    fi
    if [ "$fr_c" != absent ] && [ "$fr_prop" != - ]; then
        if [ "$fr_c" = "$(fs_sha "$fr_prop")" ]; then
            fs_mark "$fr_r:config-bytes=same"
        else
            fs_mark "$fr_r:config-bytes=other"
        fi
    fi
    fr_bs=/etc/pezate/pezate.toml.before-setup
    if [ ! -e "$fr_bs" ]; then
        fs_mark "$fr_r:before-setup=absent"
    elif [ "$(fs_sha "$fr_bs")" = "$(fs_sha "$FS_SAVE/pezate.toml")" ]; then
        fs_mark "$fr_r:before-setup=start"
    else
        fs_mark "$fr_r:before-setup=other"
    fi
    fr_k=/etc/pezate/ai.d/api-key
    if [ -e "$fr_k" ] || [ -L "$fr_k" ]; then
        fs_mark "$fr_r:key-file=$(stat -c '%F:%U:%G:%a' -- "$fr_k" | tr ' ' '-')"
        if [ -f "$fr_k" ] && [ "$(fs_sha "$fr_k")" = "$(printf '%s' "$FS_KEY3" | fs_sha /dev/stdin)" ]; then
            fs_mark "$fr_r:key-content=previous"
        elif [ -f "$fr_k" ] && { [ "$(fs_sha "$fr_k")" = "$(printf '%s' "$FS_KEY" | fs_sha /dev/stdin)" ] ||
            [ "$(fs_sha "$fr_k")" = "$(printf '%s' "$FS_KEY2" | fs_sha /dev/stdin)" ]; }; then
            fs_mark "$fr_r:key-content=bundle"
        else
            fs_mark "$fr_r:key-content=other"
        fi
    else
        fs_mark "$fr_r:key-file=absent"
    fi
    if [ -e "$FS_RULES" ]; then fs_mark "$fr_r:rules-present"; else fs_mark "$fr_r:rules-absent"; fi
    # The record line; the journal may take a moment.
    sleep 1
    journalctl -t pezate-config-apply --since "@$fr_t0" --no-pager -o cat \
        > "$OUT/from-setup-$fr_r.journal" 2>&1 || true
    python3 -I - "$OUT/from-setup-$fr_r.journal" "$fr_r" "$FS_KEY" "$FS_KEY2" "$FS_KEY3" \
        "$OUT/from-setup-$fr_b.bundle" "$fr_prop" /etc/pezate/pezate.toml \
        "$OUT/from-setup-$fr_r.files-before" "$OUT/from-setup-$fr_r.files-after" \
        "$fr_ref" "$OUT/from-setup-$fr_r.record-config" \
        <<'PY' > "$OUT/from-setup-$fr_r.audit" || true
import hashlib, json, re, sys
path, run, k1, k2, k3, bundle, prop, cur, fbefore, fafter, ref, recfile = sys.argv[1:13]
raw = open(path, "rb").read()
text = raw.decode("ascii", "replace")
try:
    base = json.loads(open(bundle, "rb").read().decode()).get("base_sha256")
except (OSError, ValueError, AttributeError):
    base = None
def sha(p):
    try:
        with open(p, "rb") as f:
            return "sha256:" + hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None
def config_line(p):
    try:
        with open(p) as f:
            return [l for l in f if l.startswith("config ")]
    except OSError:
        return None
new = sha(prop) if prop != "-" else None
# pezate.toml now (the file this run wrote, or the one left in place).
now = sha(cur)
changed = config_line(fbefore) != config_line(fafter)
well = re.compile(r"sha256:[0-9a-f]{64}\Z")
def config_mark(event, value):
    # The record's hash names the exact bytes of the pezate.toml the run
    # wrote (or attempted to write): rendered by the setup's writer, so
    # only a file with those bytes can match.
    if event == "setup_failed" and new is not None and value == new:
        return "proposal"
    if now is not None and value == now:
        return "written" if changed else "current"
    if changed:
        return "other"
    return "unobservable" if well.match(value) else "other"
found = False
for line in text.splitlines():
    event = line.split(" ", 1)[0]
    if event not in ("setup_applied", "setup_failed"):
        continue
    found = True
    print(run + ":audit=" + event)
    for tok in line.split(" ")[1:]:
        if "=" not in tok:
            continue
        name, value = tok.split("=", 1)
        if name == "base":
            if event == "setup_failed":
                print(run + ":audit:base=" + ("bundle" if value == base else "other"))
            continue
        if name == "config":
            if event == "setup_failed" and ref != "-":
                # Decided after every run, against the paired run.
                with open(recfile, "w") as f:
                    f.write(value + "\n")
            else:
                print(run + ":audit:config=" + config_mark(event, value))
            continue
        print(run + ":audit:" + name + "=" + re.sub(r"[^A-Za-z0-9._,:-]", "_", value))
if not found:
    print(run + ":audit-none")
shown = k1.encode() in raw or k2.encode() in raw or k3.encode() in raw
print(run + (":audit-key-shown" if shown else ":audit-key-not-shown"))
PY
    while read -r fr_m; do
        [ -z "$fr_m" ] || fs_mark "$fr_m"
    done < "$OUT/from-setup-$fr_r.audit"
}

# fs_watch_key_start: a watcher that makes /etc/pezate/ai.d immutable
# the moment a file named api-key is renamed into it (fail-key-undo);
# fs_watch_key_end <run> records whether it did and stops it.
fs_watch_key_start() {
    rm -f "$FS_SAVE/watch.ready" "$FS_SAVE/watch.fired"
    python3 -I - /etc/pezate/ai.d "$FS_SAVE/watch.ready" "$FS_SAVE/watch.fired" <<'PY' &
import ctypes, fcntl, os, select, struct, sys, time
d, ready, fired = sys.argv[1:4]
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(os.O_CLOEXEC)
IN_MOVED_TO = 0x80
if fd < 0 or libc.inotify_add_watch(fd, d.encode(), IN_MOVED_TO) < 0:
    sys.exit(2)
dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
open(ready, "w").close()
FS_IOC_GETFLAGS, FS_IOC_SETFLAGS, FS_IMMUTABLE_FL = 0x80086601, 0x40086602, 0x10
end = time.monotonic() + 120
while time.monotonic() < end:
    if not select.select([fd], [], [], 1)[0]:
        continue
    data = os.read(fd, 65536)
    i = 0
    while i + 16 <= len(data):
        _, mask, _, n = struct.unpack_from("iIII", data, i)
        name = data[i + 16:i + 16 + n].split(b"\0", 1)[0]
        i += 16 + n
        if mask & IN_MOVED_TO and name == b"api-key":
            b = bytearray(4)
            fcntl.ioctl(dfd, FS_IOC_GETFLAGS, b)
            flags = struct.unpack("i", bytes(b))[0] | FS_IMMUTABLE_FL
            fcntl.ioctl(dfd, FS_IOC_SETFLAGS, struct.pack("i", flags))
            open(fired, "w").close()
            sys.exit(0)
sys.exit(1)
PY
    FS_WATCH=$!
    fw_i=0
    while [ ! -e "$FS_SAVE/watch.ready" ]; do
        [ "$fw_i" -lt 50 ] || infra "the key watcher did not start"
        sleep 0.2
        fw_i=$((fw_i + 1))
    done
}

fs_watch_key_end() {
    if [ -e "$FS_SAVE/watch.fired" ]; then fs_mark "$1:watch=fired"; else fs_mark "$1:watch=missed"; fi
    kill "$FS_WATCH" 2> /dev/null || true
    wait "$FS_WATCH" 2> /dev/null || true
    rm -f "$FS_SAVE/watch.ready" "$FS_SAVE/watch.fired"
}

# fs_canary_marks <run> <key>: where the key may be found after the run.
# The key is passed in the environment and never written to a file or a
# marker.
fs_canary_marks() {
    FS_CANARY_KEY=$2 python3 -I - "$1" "$OUT" <<'PY' || infra "cannot look for the key canary"
import os, subprocess, sys
run, out = sys.argv[1], sys.argv[2]
key = os.environ.pop("FS_CANARY_KEY", "").encode()
if not key.startswith(b"test-key-not-real-") or len(key) != 50:
    sys.exit(1)
KEY = "/etc/pezate/ai.d/api-key"
CONFIG = "/etc/pezate/pezate.toml"
COPY = "/etc/pezate/pezate.toml.before-setup"
AUDIT = "/var/lib/pezate-audit"

def has(path):
    try:
        with open(path, "rb") as f:
            return key in f.read()
    except OSError:
        return False

def files(top):
    for d, _, names in os.walk(top):
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p) and not os.path.islink(p):
                yield p

def mark(name, found):
    print(run + ":" + name + ("-canary-present" if found else "-canary-absent"))

try:
    with open(KEY, "rb") as f:
        print(run + ":key-bytes=" + ("canary" if f.read() == key else "other"))
except OSError:
    print(run + ":key-bytes=other")
p = subprocess.run(["journalctl", "-b", "-o", "export", "--no-pager"],
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
print(run + (":journal-read" if p.returncode == 0 and p.stdout else ":journal-unread"))
mark("journal", key in p.stdout)
if os.path.isdir(AUDIT):
    print(run + ":audit-log=checked")
    mark("audit-log", any(has(f) for f in files(AUDIT)))
else:
    print(run + ":audit-log=absent")
mark("config", has(CONFIG))
print(run + ":before-setup-file=" + ("present" if os.path.exists(COPY) else "absent"))
mark("before-setup", has(COPY))
other = [f for t in ("/etc/pezate", "/etc/polkit-1/rules.d") for f in files(t)
         if f not in (KEY, CONFIG, COPY)]
mark("etc-other", any(has(f) for f in other))
mark("results", any(has(f) for f in files(out)))
PY
}

# key-canary (see the top): a key made at random for this run.
fs_canary_run() {
    fc_k=test-key-not-real-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    case $fc_k in
        test-key-not-real-[0-9a-f]*) ;;
        *) infra "cannot make the key canary" ;;
    esac
    [ "${#fc_k}" -eq 50 ] || infra "the key canary is not 32 hex digits"
    fs_bundle key-canary "$FS_P/proposal-marked.toml" --key "$fc_k"
    fs_run key-canary key-canary "$FS_P/proposal-marked.toml" --answers y,y,y,y --key "$fc_k"
    rm -f "$OUT/from-setup-key-canary.bundle"
    fs_canary_marks key-canary "$fc_k" > "$FS_SAVE/canary.marks"
    fc_k=""
    while read -r fc_m; do
        [ -z "$fc_m" ] || fs_mark "$fc_m"
    done < "$FS_SAVE/canary.marks"
    rm -f "$FS_SAVE/canary.marks"
    fs_reset
}

# The writes after the final y made to fail (see "Writes that fail" at
# the top). Each starts and ends in the state after prepare.
fs_fail_runs() {
    FS_M=$FS_P/proposal-marked.toml
    fs_attr=$(mktemp /etc/pezate/.k34-attr.XXXXXX) || infra "mktemp in /etc/pezate failed"
    if chattr +i -- "$fs_attr" 2> /dev/null && lsattr -d -- "$fs_attr" 2> /dev/null | cut -d' ' -f1 | grep -q i; then
        chattr -i -- "$fs_attr"
        rm -f "$fs_attr"
        fs_mark start:chattr=ok
    else
        chattr -i -- "$fs_attr" 2> /dev/null || true
        rm -f "$fs_attr"
        fs_mark start:chattr=unsupported
        return 0
    fi

    fs_key_place "$FS_KEY3"
    rm -f "$FS_RULES"
    fs_bundle fail-rules "$FS_M" --key "$FS_KEY"
    fs_imm_on /etc/polkit-1/rules.d
    fs_run fail-rules fail-rules "$FS_M" --answers y,y,y,y --key "$FS_KEY"
    fs_imm_off
    fs_reset

    rm -f /etc/pezate/pezate.toml "$FS_RULES"
    fs_bundle fail-fresh "$FS_P/proposal-fresh.toml" --base none
    fs_imm_on /etc/polkit-1/rules.d
    fs_run fail-fresh fail-fresh "$FS_P/proposal-fresh.toml" \
        --answers y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y
    fs_imm_off
    fs_reset

    fs_bundle fail-marker "$FS_SAVE/pezate.toml" --key "$FS_KEY"
    fs_imm_on /etc/pezate
    fs_run fail-marker fail-marker "$FS_SAVE/pezate.toml" --answers y --key "$FS_KEY"
    fs_imm_off
    fs_reset

    fs_key_place "$FS_KEY3"
    fs_bundle fail-marker-full "$FS_M" --key "$FS_KEY"
    fs_run fail-marker-full fail-marker-full "$FS_M" --answers y,y,y,y --key "$FS_KEY" \
        --block-temp /etc/pezate/polkit-applied --block-temp-when /etc/pezate/ai.d/api-key
    fs_reset

    fs_key_place "$FS_KEY3"
    fs_bundle review-temp "$FS_M" --key "$FS_KEY"
    fs_run review-temp review-temp "$FS_M" --answers y,y,y,y --key "$FS_KEY" \
        --block-temp /etc/pezate/polkit-applied
    fs_reset

    fs_bundle fail-key "$FS_M" --key "$FS_KEY"
    fs_imm_on /etc/pezate/ai.d
    fs_run fail-key fail-key "$FS_M" --answers y,y,y,y --key "$FS_KEY"
    fs_imm_off
    fs_reset

    fs_key_place "$FS_KEY3"
    fs_bundle fail-key-prev "$FS_M" --key "$FS_KEY"
    fs_imm_on /etc/pezate/ai.d
    fs_run fail-key-prev fail-key-prev "$FS_M" --answers y,y,y,y --key "$FS_KEY"
    fs_imm_off
    fs_reset

    fs_key_place "$FS_KEY3"
    rm -f "$FS_RULES"
    fs_bundle fail-key-undo "$FS_M" --key "$FS_KEY"
    fs_imm_on /etc/polkit-1/rules.d
    fs_watch_key_start
    fs_run fail-key-undo fail-key-undo "$FS_M" --answers y,y,y,y --key "$FS_KEY"
    fs_watch_key_end fail-key-undo
    fs_imm_off
    fs_reset

    fs_rules_put 0644 root:root
    fs_bundle fail-undo "$FS_M" --key "$FS_KEY"
    fs_imm_on "$FS_RULES"
    fs_run fail-undo fail-undo "$FS_M" --answers y,y,y,y --key "$FS_KEY"
    fs_imm_off
    if cp /etc/pezate/pezate.toml.before-setup /etc/pezate/pezate.toml &&
        [ "$(fs_sha /etc/pezate/pezate.toml)" = "$(fs_sha "$FS_SAVE/pezate.toml")" ]; then
        fs_mark fail-undo:by-hand-config=start
    else
        fs_mark fail-undo:by-hand-config=other
    fi
    fs_reset

    for fs_n in mode owner large; do
        case $fs_n in
            mode) fs_rules_put 0666 root:root ;;
            owner) fs_rules_put 0644 65534:65534 ;;
            large) fs_rules_put 0644 root:root 1048577 ;;
        esac
        fs_bundle "rules-read-$fs_n" "$FS_M" --key "$FS_KEY"
        fs_run "rules-read-$fs_n" "rules-read-$fs_n" "$FS_M" --answers y,y,y,y --key "$FS_KEY"
        fs_reset
    done
}

phase_from_setup() {
    observe phase "$FS_PHASE" state checked
    [ -x /usr/sbin/pezate-config-apply ] || failed "pezate-config-apply is not installed"
    command -v flock > /dev/null 2>&1 || blocked "no flock(1) in the image"
    FS_FL=""
    trap 'fs_imm_off; [ -z "$FS_FL" ] || kill "$FS_FL" 2> /dev/null || true' EXIT
    rm -rf "$FS_SAVE"
    install -d -m 0700 "$FS_SAVE"
    cp -p /etc/pezate/pezate.toml "$FS_SAVE/pezate.toml" || infra "cannot keep pezate.toml"
    [ ! -e "$FS_RULES" ] || cp -p "$FS_RULES" "$FS_SAVE/rules"
    if [ -e /etc/pezate/polkit-applied ]; then fs_mark start:marker-present; else fs_mark start:marker-absent; fi
    if [ -e /etc/pezate/ai.d/api-key ]; then fs_mark start:key-present; else fs_mark start:key-absent; fi
    fs_mark "start:ai-dir=$(stat -c '%U:%G:%a' /etc/pezate/ai.d 2> /dev/null || echo missing)"
    if [ -e "$FS_LOCK" ]; then fs_mark start:lock-present; else fs_mark start:lock-absent; fi
    if [ -e "$FS_RULES" ]; then fs_mark start:rules-present; else fs_mark start:rules-absent; fi
    FS_ETC_START=$(fs_etc)
    FS_P=$CASE

    # First: fail-fresh's applied pair (the same inputs, nothing made to
    # fail). Its pezate.toml also gives the defaults as the writer writes
    # them, for the value check of every later run (fs_toml_same).
    rm -f /etc/pezate/pezate.toml "$FS_RULES"
    fs_bundle ref-fresh "$FS_P/proposal-fresh.toml" --base none
    fs_run ref-fresh ref-fresh "$FS_P/proposal-fresh.toml" \
        --answers y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y
    fs_reset

    # Keys the setup never changes, and a key nobody knows.
    for fs_n in signers backend official mode file-paths level-b-sources auditor-model ca-file \
        ai-timeout ai-retries scan notify-email notify-journal notify-rate custom; do
        fs_bundle "fixed-$fs_n" "$FS_P/proposal-fixed-$fs_n.toml"
        fs_run "fixed-$fs_n" "fixed-$fs_n" "$FS_P/proposal-fixed-$fs_n.toml" --answers y,y,y
        fs_reset
    done
    # With no current file, against the built-in defaults.
    rm -f /etc/pezate/pezate.toml
    fs_bundle fixed-fresh-retries "$FS_P/proposal-fixed-fresh-retries.toml" --base none
    fs_run fixed-fresh-retries fixed-fresh-retries "$FS_P/proposal-fixed-fresh-retries.toml" \
        --answers y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y,y
    fs_reset
    # Lists of fixed keys with the same entries in another order: not a
    # change (lists are sets), so the run goes on to the questions.
    install -m 0644 -o root -g root "$FS_P/order-current.toml" /etc/pezate/pezate.toml ||
        infra "cannot put order-current.toml in place"
    fs_bundle order-swapped "$FS_P/proposal-order-swapped.toml"
    fs_run order-swapped order-swapped "$FS_P/proposal-order-swapped.toml" --answers y
    fs_reset
    fs_bundle unknown-key "$FS_P/proposal-unknown-key.toml"
    fs_run unknown-key unknown-key "$FS_P/proposal-unknown-key.toml" --answers y
    fs_reset
    fs_bundle bundle-extra "$FS_P/proposal-signer-stronger.toml" --extra-field
    fs_run bundle-extra bundle-extra "$FS_P/proposal-signer-stronger.toml" --answers y
    fs_reset

    # approval.second_signer: only towards other.
    fs_bundle signer-stronger "$FS_P/proposal-signer-stronger.toml"
    fs_run signer-stronger signer-stronger "$FS_P/proposal-signer-stronger.toml" --answers y
    fs_reset
    install -m 0644 -o root -g root "$FS_P/proposal-signer-stronger.toml" /etc/pezate/pezate.toml
    fs_bundle signer-weaker "$FS_SAVE/pezate.toml"
    fs_run signer-weaker signer-weaker "$FS_SAVE/pezate.toml" --answers y,y
    fs_reset

    # Every marked line asked one at a time; Enter alone and y approve,
    # n, N and no stop, anything else asks again.
    FS_M=$FS_P/proposal-marked.toml
    fs_bundle marked "$FS_M" --key "$FS_KEY"
    fs_run marked-yes marked "$FS_M" --answers y,y,y,y --key "$FS_KEY"
    fs_reset
    fs_run marked-upper-first marked "$FS_M" --answers Y,EOF --key "$FS_KEY"
    fs_reset
    fs_run marked-yes-second marked "$FS_M" --answers y,yes,EOF --key "$FS_KEY"
    fs_reset
    fs_run marked-upper-whole marked "$FS_M" --answers y,y,y,Y,EOF --key "$FS_KEY"
    fs_reset
    fs_run marked-restart-n marked "$FS_M" --answers y,y,y,y --key "$FS_KEY" --restart n
    fs_reset
    fs_run marked-eof marked "$FS_M" --answers y,EOF --key "$FS_KEY"
    fs_reset
    fs_run marked-enter-first marked "$FS_M" --answers ,EOF --key "$FS_KEY"
    fs_reset
    fs_run no-tty marked "$FS_M" --no-tty --key "$FS_KEY"
    fs_reset

    # The by-hand form (pezate-config-apply(8)): fd 3 closed, so no key
    # and no group step. Expects the 0.5.1 behaviour.
    fs_admin > "$FS_SAVE/admin-before"
    fs_run by-hand-fd3-closed marked "$FS_M" --answers y,y,y,y --key "$FS_KEY" --fd3 closed
    fs_admin > "$FS_SAVE/admin-after"
    for fs_n in signers-d admin-group; do
        if [ "$(grep "^$fs_n " "$FS_SAVE/admin-before")" = "$(grep "^$fs_n " "$FS_SAVE/admin-after")" ]; then
            fs_mark "by-hand-fd3-closed:$fs_n-unchanged"
        else
            fs_mark "by-hand-fd3-closed:$fs_n-changed"
        fi
    done
    rm -f "$FS_SAVE/admin-before" "$FS_SAVE/admin-after"
    fs_reset

    # The lock held by another process.
    fs_mark "lock:mode=$(stat -c '%U:%a' "$FS_LOCK" 2> /dev/null || echo absent)"
    flock "$FS_LOCK" sleep 120 &
    FS_FL=$!
    fs_i=0
    while [ "$fs_i" -lt 50 ] && flock -n "$FS_LOCK" true 2> /dev/null; do
        sleep 0.1
        fs_i=$((fs_i + 1))
    done
    fs_run busy marked "$FS_M" --answers y,y,y,y --key "$FS_KEY"
    pkill -P "$FS_FL" 2> /dev/null || true
    kill "$FS_FL" 2> /dev/null || true
    wait "$FS_FL" 2> /dev/null || true
    FS_FL=""
    fs_reset

    # Over the size limit.
    fs_bundle too-large "$FS_SAVE/pezate.toml" --pad 65537
    fs_run too-large too-large - --answers y
    fs_reset

    # The base hash.
    fs_bundle base-changed "$FS_P/proposal-signer-stronger.toml"
    printf '# changed after the bundle was made\n' >> /etc/pezate/pezate.toml
    fs_run base-changed base-changed "$FS_P/proposal-signer-stronger.toml" --answers y
    fs_reset
    fs_bundle base-none "$FS_P/proposal-signer-stronger.toml" --base none
    fs_run base-none base-none "$FS_P/proposal-signer-stronger.toml" --answers y
    fs_reset

    # An endpoint with a query or a fragment.
    for fs_n in query fragment; do
        fs_bundle "endpoint-$fs_n" "$FS_P/proposal-endpoint-$fs_n.toml" --key "$FS_KEY"
        fs_run "endpoint-$fs_n" "endpoint-$fs_n" "$FS_P/proposal-endpoint-$fs_n.toml" --answers y,y,y --key "$FS_KEY"
        fs_reset
    done

    # No change: still asked once, then the key and the marker; then the
    # marker stops the next run.
    fs_bundle empty "$FS_SAVE/pezate.toml" --key "$FS_KEY2"
    fs_run empty-yes empty "$FS_SAVE/pezate.toml" --answers y --key "$FS_KEY2"
    fs_run already-done empty "$FS_SAVE/pezate.toml" --answers y --key "$FS_KEY2"
    fs_reset

    fs_canary_run

    fs_fail_runs
    fs_rendered_marks

    rm -f "$OUT"/from-setup-*.bundle
    rm -rf "$FS_SAVE"
    trap - EXIT
    fs_mark from-setup:done
    copy_logs
}

# ai-endpoint-query (k35, after prepare; it places the synthetic AI key
# as prepare does, if it is not there): an ai.endpoint with a query
# or a fragment written into /etc/pezate/pezate.toml by hand. For each of
# the case's endpoint-query.toml and endpoint-fragment.toml, in
# after_endpoint_<query|fragment>:
#   dry:rc=<n>, dry:code=<code>, dry:detail=<d>, dry:field=<f>
#     pezate-config-apply --dry-run (from its "refused:" line)
#   apply:rc=<n>, apply:code=..., apply:detail=..., apply:field=...
#     pezate-config-apply
#   apply:etc-unchanged | apply:etc-changed   /etc/pezate and the rules
#     around both runs
#   the markers of plan_probe (planner:status=<n>, planner:refused:<code>,
#     planner:refused-field:<field>, planner:request-written)
#   the markers of exec_state_marks and exec_refused_marks after a
#     restart of pezated-exec
# Then the case's pezate.toml goes back, pezate-config-apply runs and
# the executor is started again: after_endpoint_restore gets
# restore:apply-rc=<n> and the exec-state markers. Raw outputs:
# endpoint-<v>-dry.txt, endpoint-<v>-apply.txt, planner-probe-<v>.txt,
# exec-journal-endpoint-<v>.txt.
fe_refused() {
    fe_line=$(sed -n 's/^pezate-config-apply: refused: //p' "$3" | head -n 1)
    fe_code=$(printf '%s\n' "$fe_line" | sed -n 's/^\([a-z0-9_]*\).*/\1/p')
    fe_detail=$(printf '%s\n' "$fe_line" | sed -n 's/^[a-z0-9_]* (\([a-z0-9_]*\)[,)].*/\1/p')
    fe_field=$(printf '%s\n' "$fe_line" | sed -n 's/^[a-z0-9_]* ([a-z0-9_]*, \([a-z0-9_.]*\)).*/\1/p')
    observe phase "$1" path-present "$2:code=${fe_code:-none}"
    [ -z "$fe_detail" ] || observe phase "$1" path-present "$2:detail=$fe_detail"
    [ -z "$fe_field" ] || observe phase "$1" path-present "$2:field=$fe_field"
}

phase_ai_endpoint_query() {
    [ -x /usr/sbin/pezate-config-apply ] || failed "pezate-config-apply is not installed"
    # TEST_REPO=none leaves out the collector run that places the
    # synthetic AI key; without it the planner unit's condition skips
    # the start, so place it here the same way.
    [ -e /etc/pezate/ai.d/api-key ] || ai_key_place
    FE_SAVE=$BASE/endpoint-saved.toml
    cp -p /etc/pezate/pezate.toml "$FE_SAVE" || infra "cannot keep pezate.toml"
    for FE_V in query fragment; do
        FE_P=after_endpoint_$FE_V
        observe phase "$FE_P" state checked
        install -m 0644 -o root -g root "$CASE/endpoint-$FE_V.toml" /etc/pezate/pezate.toml ||
            infra "cannot put endpoint-$FE_V.toml in place"
        FE_E0=$(fs_etc)
        FE_RC=0
        /usr/sbin/pezate-config-apply --dry-run > "$OUT/endpoint-$FE_V-dry.txt" 2>&1 || FE_RC=$?
        observe phase "$FE_P" path-present "dry:rc=$FE_RC"
        fe_refused "$FE_P" dry "$OUT/endpoint-$FE_V-dry.txt"
        FE_RC=0
        /usr/sbin/pezate-config-apply > "$OUT/endpoint-$FE_V-apply.txt" 2>&1 || FE_RC=$?
        observe phase "$FE_P" path-present "apply:rc=$FE_RC"
        fe_refused "$FE_P" apply "$OUT/endpoint-$FE_V-apply.txt"
        if [ "$(fs_etc)" = "$FE_E0" ]; then
            observe phase "$FE_P" path-present apply:etc-unchanged
        else
            observe phase "$FE_P" path-present apply:etc-changed
        fi
        plan_probe "$FE_P"
        cp "$OUT/planner-probe.txt" "$OUT/planner-probe-$FE_V.txt" 2> /dev/null || true
        FE_SINCE=$(date +%s)
        systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
        systemctl restart pezated-exec.service > "$OUT/endpoint-$FE_V-restart.txt" 2>&1 || true
        exec_wait
        exec_state_marks "$FE_P"
        journalctl -u pezated-exec.service --since "@$FE_SINCE" --no-pager -o cat \
            > "$OUT/exec-journal-endpoint-$FE_V.txt" 2>&1 || true
        exec_refused_marks "$FE_P" "$OUT/exec-journal-endpoint-$FE_V.txt"
    done
    FE_P=after_endpoint_restore
    observe phase "$FE_P" state checked
    install -m 0644 -o root -g root "$FE_SAVE" /etc/pezate/pezate.toml || infra "cannot put pezate.toml back"
    FE_RC=0
    /usr/sbin/pezate-config-apply > "$OUT/endpoint-restore-apply.txt" 2>&1 || FE_RC=$?
    observe phase "$FE_P" path-present "restore:apply-rc=$FE_RC"
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    systemctl start pezated-exec.service > "$OUT/endpoint-restore-start.txt" 2>&1 || true
    exec_wait
    exec_state_marks "$FE_P"
    rm -f "$FE_SAVE"
    copy_logs
}
