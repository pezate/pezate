# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, plan_state, plan_field, record_phase, $OUT, $CASE, sign_tty, $KEY and
# $PLAN_ID).
#
# Phases about approval always needing a person.
#
# no-auto-approve (k16, after plan, the plan pending): nothing in the
# installed package approves a procedure without a person; auto-kev is
# refused, and auto-low-risk is accepted but, on this PL1 host with no
# signed policy, not in force, so the pending plan stays pending.
# Markers in after_no_auto_approve:
#   The package's files (dpkg-query -L pezate):
#   noauto:unit:<name>             every systemd unit file it ships
#   noauto:unit-exec:<unit>:<bin>  the program of each Exec*= line
#   noauto:unit-runs-approver:<unit>  an Exec*= line runs the command
#                                  line tool (/usr/bin/pezate), the
#                                  signing tool (ssh-keygen) or says
#                                  "approve"
#   noauto:unit-triggers:<unit>:<unit started>  each timer and path unit
#   noauto:bin:<name>              every program in /usr/bin, /usr/sbin
#                                  and /usr/libexec/pezate
#   noauto:bin-string:<name>:<s>   the program holds an option-like
#                                  string "--auto..." or "auto-approve..."
#                                  (also with _ or no separator)
#   noauto:bin-event-word:<name>:auto_approved  the match is the audit
#                                  event and notification kind
#                                  auto_approved, not an option
#   noauto:bin-auto-policy:pezate-config-apply  the match is the
#                                  documented --auto-policy option of
#                                  pezate-config-apply (a person signs
#                                  the policy on a terminal,
#                                  pezate-config-apply(8)), with any
#                                  text the string runs on into
#   noauto:bin-auto-policy-chunk:pezate-config-apply  the match is
#                                  "--auto-p" and one capital: the first
#                                  8 bytes of that option as an
#                                  immediate operand, run on into the
#                                  next instruction byte
#   noauto:bin-auto-policy-text:<name>  pezate, pezate-setup-front or
#                                  pezate-setup-root holds exactly
#                                  "--auto-policy": the translated
#                                  messages compiled into them name
#                                  "sudo pezate-config-apply
#                                  --auto-policy" (that program's option,
#                                  not theirs); any longer or other
#                                  string stays a bin-string
#   noauto:shipped-signer:<name>   a file below /etc/pezate/signers.d
#   noauto:signers-shipped:none    no such file
#   The command line tool, with the pending plan:
#   noauto:cli-help:exit=<n>, noauto:cli-approve-lines=<n> (usage lines
#     of "pezate approve"), noauto:cli-approve-without-key (one of them
#     has no --key)
#   noauto:cli-<try>:exit=<n> and noauto:cli-<try>:said:<what> for
#     yes        pezate approve <plan> --key <key> --yes   (unknown-option)
#     no-key     pezate approve <plan>, and the caller has no default
#                approval key (~/.config/pezate)           (key-missing)
#     pipe       "y" piped into pezate approve <plan> --key <key>, no
#                terminal                                  (needs-terminal)
#     pipe-dangerous  the same with --dangerous   (second-stage-needs-terminal)
#   noauto:state-after-cli=<state>  the plan's state after these
#   pezate-config-apply --dry-run (changes nothing) on the case's
#   pezate.toml with an [approval] mode added, for each <try>:
#     manual, auto, auto-kev, auto-low-risk, auto-kev-none (auto-kev
#     with snapshot.backend = "none"), auto-low-risk-none (the same with
#     auto-low-risk) and auto-low-risk-rollback-manual (auto-low-risk
#     with [rollback] mode = "manual"):
#   noauto:mode:<try>:exit=<n>, noauto:mode:<try>:refused:<code>,
#   noauto:mode:<try>:refused:<code>:<detail>,
#   noauto:mode:<try>:field:<field>
#   The auto-low-risk file applied for real (pezate-config-apply, then a
#   restart of the executor):
#   noauto:live:apply:exit=<n>
#   noauto:live:status:not-in-force:<code>  pezate status says
#     "Approval: manual (automatic approval not in force: <code>)"
#   noauto:live:status:in-force | :no-approval-line | :other
#   noauto:live:status:data-package-notice  its fixed second line
#   noauto:live:state=<state>       the plan's state then
#   noauto:config-restored          the case's file back and applied
#   noauto:restored:status-approval-line  pezate status still has an
#     Approval line after the executor restarted on the case's file
#   pezate-config-apply --help: noauto:apply-help:exit=<n>,
#   noauto:apply-help-option:<option> for each option it lists, but
#   noauto:apply-help-auto-policy for the documented --auto-policy
# Raw outputs: noauto-*.txt.
#
# none-approved (d69, after approve, snapshot.backend = "none"): what
# the approval did on a host with no restore point. Markers in
# after_none_approved:
#   none:approve-said:approved        "Approved." (one stage)
#   none:approve-said:second-stage    the second stage was asked for
#   none:approve-said:stage-2         "Approved (stage 2)." (APPROVE_SECOND)
#   none:second-stage-steps=<n>       step lines under "Needs second-stage
#                                     approval" on the screen
#   none:second-stage-mentions-restore  one of them names the restore
#                                     point or snapshot.backend
#   none:screen-says-rollback         the screen still promises a rollback
#                                     to a snapshot (recorded only)
#   none:status-hint:exact            pezate status has the fixed line
#     "Warning: backend_none_not_ready: <hint>" as the manual page says
#   none:status-hint:other            a backend_none_not_ready line, not
#                                     the fixed one
# none-reapprove (d69, after run, the plan invalid): a plain approval
# again through a pseudo-terminal. Markers in after_none_reapprove:
#   none:reapprove:exit=<n>, none:reapprove:refused:<code>
#   (from "pezate: executor refused: <code> (...)")

NA_PHASE=after_no_auto_approve
# The fixed status line (crates/pezate-render/src/heading.rs
# BACKEND_NONE_NOT_READY_HINT, and the manual page pezate(1)).
NONE_HINT_LINE='Warning: backend_none_not_ready: snapshot.backend = "none" (no restore point) is configured but not accepted yet by this version: procedures can be approved, and each one is refused before it changes anything.'

# The fixed second approval line of pezate status while approval.mode is
# auto-low-risk (crates/pezate-exec/src/auto.rs DATA_PACKAGE_NOTICE, and
# the manual page pezate(1)).
NA_DATA_NOTICE="Approval: Automatic approval may apply an update to a package that holds data if it is not on pezate's fixed list. Use it only on a host you can rebuild (Protect-0)."

na_mark() { observe phase "$NA_PHASE" path-present "$1"; }

# na_safe <text>: the text if it is a plain marker word, else nothing.
na_safe() {
    case $1 in '' | *[!A-Za-z0-9@._:=+-]*) ;; *) printf '%s\n' "$1" ;; esac
}

na_units() {
    dpkg-query -L pezate > "$OUT/noauto-files.txt" 2>/dev/null || infra "dpkg-query -L pezate failed"
    grep -E '/systemd/system/[^/]+\.(service|timer|path|socket)$' "$OUT/noauto-files.txt" |
        sort -u > "$OUT/noauto-units.txt" || true
    [ -s "$OUT/noauto-units.txt" ] || infra "the package lists no unit files"
    : > "$OUT/noauto-unit-exec.txt"
    while read -r f; do
        u=${f##*/}
        [ -n "$(na_safe "$u")" ] || continue
        na_mark "noauto:unit:$u"
        [ -f "$f" ] || continue
        grep -E '^[[:space:]]*Exec[A-Za-z]*=' "$f" | sed "s|^|$u: |" >> "$OUT/noauto-unit-exec.txt" || true
        grep -E '^[[:space:]]*Exec[A-Za-z]*=' "$f" | while read -r line; do
            cmd=${line#*=}
            # The prefixes systemd.service(5) lists before the path.
            cmd=$(printf '%s\n' "$cmd" | sed 's/^[-@:+!]*//')
            prog=${cmd%% *}
            b=$(na_safe "${prog##*/}")
            [ -z "$b" ] || na_mark "noauto:unit-exec:$u:$b"
            case $prog in
                /usr/bin/pezate | pezate | */ssh-keygen | ssh-keygen) na_mark "noauto:unit-runs-approver:$u" ;;
            esac
            case $cmd in *approve*) na_mark "noauto:unit-runs-approver:$u" ;; esac
        done
        case $u in
            *.timer | *.path)
                t=$(sed -n 's/^[[:space:]]*Unit=\([^[:space:]]*\).*/\1/p' "$f" | tail -n 1)
                [ -n "$t" ] || t="${u%.*}.service"
                t=$(na_safe "$t")
                [ -z "$t" ] || na_mark "noauto:unit-triggers:$u:$t" ;;
        esac
    done < "$OUT/noauto-units.txt"
}

na_bins() {
    grep -E '^/usr/(bin|sbin|libexec/pezate)/[^/]+$' "$OUT/noauto-files.txt" |
        sort -u > "$OUT/noauto-bins.txt" || true
    [ -s "$OUT/noauto-bins.txt" ] || infra "the package lists no programs"
    : > "$OUT/noauto-bin-strings.txt"
    while read -r f; do
        [ -f "$f" ] && [ -x "$f" ] && [ ! -L "$f" ] || continue
        n=$(na_safe "${f##*/}")
        [ -n "$n" ] || continue
        na_mark "noauto:bin:$n"
        grep -a -o -E -- '--auto[A-Za-z_-]*|[Aa]uto[-_]?[Aa]pprove[A-Za-z_-]*' "$f" 2>/dev/null |
            sort -u | while read -r s; do
                printf '%s: %s\n' "$n" "$s" >> "$OUT/noauto-bin-strings.txt"
                # auto_approved is the audit event and notification kind
                # of pezate(1) AUTOMATIC APPROVAL, a data word and not an
                # option; strings in a program run on, so it is the
                # match's start. Every other form (--auto..., with - or no
                # separator, capitals, auto_approve not followed by d)
                # stays a bin-string.
                case $s in
                    auto_approved*) na_mark "noauto:bin-event-word:$n:auto_approved"; continue ;;
                esac
                # pezate-config-apply --auto-policy (pezate-config-apply(8))
                # only places a policy a person signs on a terminal; it
                # approves no plan. Only that program and that option.
                case $n:$s in
                    pezate-config-apply:--auto-policy*)
                        na_mark "noauto:bin-auto-policy:$n"; continue ;;
                    pezate-config-apply:--auto-p[A-Z])
                        na_mark "noauto:bin-auto-policy-chunk:$n"; continue ;;
                    pezate:--auto-policy | pezate-setup-front:--auto-policy | pezate-setup-root:--auto-policy)
                        na_mark "noauto:bin-auto-policy-text:$n"; continue ;;
                esac
                s=$(na_safe "$s")
                [ -z "$s" ] || na_mark "noauto:bin-string:$n:$s"
            done
    done < "$OUT/noauto-bins.txt"
    shipped=$(grep -E '^/etc/pezate/signers\.d/.+' "$OUT/noauto-files.txt" || true)
    if [ -z "$shipped" ]; then
        na_mark "noauto:signers-shipped:none"
    else
        printf '%s\n' "$shipped" | while read -r f; do
            n=$(na_safe "${f##*/}")
            na_mark "noauto:shipped-signer:${n:-unprintable}"
        done
    fi
}

# na_cli <try> <expected line> <command...>: run one approval try, stdin
# from a pipe (no terminal), and record its exit status and whether its
# standard error has the expected line.
na_cli() {
    t=$1
    want=$2
    what=$3
    shift 3
    rc=0
    printf 'y\n' | "$@" > "$OUT/noauto-cli-$t.txt" 2>&1 || rc=$?
    na_mark "noauto:cli-$t:exit=$rc"
    ! grep -q -x -F -- "$want" "$OUT/noauto-cli-$t.txt" || na_mark "noauto:cli-$t:said:$what"
}

na_cli_checks() {
    rc=0
    pezate --help > "$OUT/noauto-cli-help.txt" 2>&1 || rc=$?
    na_mark "noauto:cli-help:exit=$rc"
    n=$(grep -c '^  pezate approve' "$OUT/noauto-cli-help.txt" || true)
    na_mark "noauto:cli-approve-lines=${n:-0}"
    if grep '^  pezate approve' "$OUT/noauto-cli-help.txt" | grep -q -v -- '--key'; then
        na_mark "noauto:cli-approve-without-key"
    fi
    na_cli yes 'pezate: unknown option' unknown-option \
        pezate approve "$PLAN_ID" --key "$KEY" --yes
    na_cli no-key 'pezate: refusing to continue: approval_key_missing' key-missing \
        pezate approve "$PLAN_ID"
    na_cli pipe 'pezate: approval needs a terminal' needs-terminal \
        pezate approve "$PLAN_ID" --key "$KEY"
    na_cli pipe-dangerous 'pezate: the second stage needs a terminal' second-stage-needs-terminal \
        pezate approve --dangerous "$PLAN_ID" --key "$KEY"
    s=$(plan_state)
    na_mark "noauto:state-after-cli=${s:-unknown}"
}

# na_mode <try> <file>: pezate-config-apply --dry-run with <file> as the
# configuration; markers from its refusal line.
na_mode() {
    install -m 0644 -o root -g root "$2" /etc/pezate/pezate.toml || infra "cannot put the $1 file in place"
    rc=0
    /usr/sbin/pezate-config-apply --dry-run > "$OUT/noauto-mode-$1.txt" 2>&1 || rc=$?
    na_mark "noauto:mode:$1:exit=$rc"
    line=$(sed -n 's/^pezate-config-apply: refused: //p' "$OUT/noauto-mode-$1.txt" | head -n 1)
    code=$(printf '%s\n' "$line" | sed -n 's/^\([a-z0-9_]*\).*/\1/p')
    detail=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* (\([a-z0-9_]*\)[,)].*/\1/p')
    field=$(printf '%s\n' "$line" | sed -n 's/^[a-z0-9_]* ([a-z0-9_]*, \([a-z0-9_.]*\)).*/\1/p')
    [ -z "$code" ] || na_mark "noauto:mode:$1:refused:$code"
    [ -z "$code" ] || [ -z "$detail" ] || na_mark "noauto:mode:$1:refused:$code:$detail"
    [ -z "$field" ] || na_mark "noauto:mode:$1:field:$field"
}

# na_exec_restart <tag>: restart the executor and wait until it answers.
na_exec_restart() {
    systemctl restart pezated-exec.service > "$OUT/noauto-restart-$1.txt" 2>&1 ||
        infra "cannot restart the executor ($1)"
    w2=0
    until pezate status --json > /dev/null 2>&1; do
        [ "$w2" -lt 90 ] || infra "the executor did not answer after its restart ($1)"
        sleep 1
        w2=$((w2 + 1))
    done
}

# na_auto_live <file>: approval.mode = "auto-low-risk" applied for real
# (pezate-config-apply, then a restart of the executor) on this host,
# which is PL1 and has no policy: pezate status says why automatic
# approval is not in force, and the pending plan stays pending.
na_auto_live() {
    install -m 0644 -o root -g root "$1" /etc/pezate/pezate.toml || infra "cannot put the live file in place"
    rc=0
    /usr/sbin/pezate-config-apply > "$OUT/noauto-live-apply.txt" 2>&1 || rc=$?
    na_mark "noauto:live:apply:exit=$rc"
    [ "$rc" -eq 0 ] || return 0
    na_exec_restart live
    # The executor reads the policy in its loop after the start; wait
    # for the line to leave "not read yet".
    w2=0
    while :; do
        pezate status > "$OUT/noauto-status-live.txt" 2>&1 || true
        grep -q '^[[:space:]]*Approval:.*not read yet' "$OUT/noauto-status-live.txt" || break
        [ "$w2" -lt 60 ] || break
        sleep 1
        w2=$((w2 + 1))
    done
    line=$(grep '^[[:space:]]*Approval:' "$OUT/noauto-status-live.txt" | head -n 1 | sed 's/^[[:space:]]*//')
    ! grep -q -F -- "$NA_DATA_NOTICE" "$OUT/noauto-status-live.txt" ||
        na_mark "noauto:live:status:data-package-notice"
    case $line in
        '') na_mark "noauto:live:status:no-approval-line" ;;
        'Approval: manual (automatic approval not in force: '*')')
            c=${line#'Approval: manual (automatic approval not in force: '}
            c=$(na_safe "${c%)}")
            na_mark "noauto:live:status:not-in-force:${c:-unprintable}" ;;
        'Approval: automatic'*) na_mark "noauto:live:status:in-force" ;;
        *) na_mark "noauto:live:status:other" ;;
    esac
    s=$(plan_state)
    na_mark "noauto:live:state=${s:-unknown}"
}

na_modes() {
    w=$(mktemp -d /var/tmp/pezate-noauto.XXXXXX)
    orig=$w/pezate.toml
    cp -p /etc/pezate/pezate.toml "$orig" || infra "cannot keep pezate.toml"
    if grep -q -E '^[[:space:]]*\[(approval|snapshot|rollback)\]' "$orig"; then
        rm -rf "$w"
        infra "the case's pezate.toml already has [approval], [snapshot] or [rollback]"
    fi
    for t in manual auto auto-kev auto-low-risk auto-kev-none auto-low-risk-none \
        auto-low-risk-rollback-manual; do
        case $t in
            auto-kev-none) m=auto-kev ;;
            auto-low-risk-*) m=auto-low-risk ;;
            *) m=$t ;;
        esac
        { cat "$orig"; printf '\n[approval]\nmode = "%s"\n' "$m"; } > "$w/$t.toml"
        case $t in
            *-none) printf '\n[snapshot]\nbackend = "none"\n' >> "$w/$t.toml" ;;
            *-rollback-manual) printf '\n[rollback]\nmode = "manual"\n' >> "$w/$t.toml" ;;
        esac
        na_mode "$t" "$w/$t.toml"
    done
    na_auto_live "$w/auto-low-risk.toml"
    install -m 0644 -o root -g root "$orig" /etc/pezate/pezate.toml || infra "cannot put pezate.toml back"
    rm -rf "$w"
    /usr/sbin/pezate-config-apply > "$OUT/noauto-config-restored.txt" 2>&1 ||
        infra "pezate-config-apply failed on the case's own configuration again"
    na_mark "noauto:config-restored"
    # The executor loads the case's file again: no approval line.
    na_exec_restart restored
    pezate status > "$OUT/noauto-status-restored.txt" 2>&1 || true
    ! grep -q '^[[:space:]]*Approval:' "$OUT/noauto-status-restored.txt" ||
        na_mark "noauto:restored:status-approval-line"
    rc=0
    /usr/sbin/pezate-config-apply --help > "$OUT/noauto-apply-help.txt" 2>&1 || rc=$?
    na_mark "noauto:apply-help:exit=$rc"
    grep -o -E -- '--[a-z][a-z-]*' "$OUT/noauto-apply-help.txt" | sort -u | while read -r o; do
        o=$(na_safe "$o")
        case $o in
            --auto-policy) na_mark "noauto:apply-help-auto-policy"; continue ;;
        esac
        [ -z "$o" ] || na_mark "noauto:apply-help-option:$o"
    done
}

phase_no_auto_approve() {
    na_units
    na_bins
    na_cli_checks
    na_modes
    record_phase "$NA_PHASE" "$(plan_state)"
}

phase_none_approved() {
    p=after_none_approved
    [ -f "$OUT/approve.txt" ] || infra "approve did not run"
    # The answer follows the prompt on the same line, and the
    # pseudo-terminal ends lines with CR.
    ! grep -q -E '(^|\] )Approved\.' "$OUT/approve.txt" || observe phase "$p" path-present "none:approve-said:approved"
    ! grep -q 'The second stage is needed' "$OUT/approve.txt" ||
        observe phase "$p" path-present "none:approve-said:second-stage"
    ! grep -q 'Approved (stage 2)\.' "$OUT/approve.txt" ||
        observe phase "$p" path-present "none:approve-said:stage-2"
    sed -n '/^Needs second-stage approval/,/^$/p' "$OUT/approve.txt" |
        grep '^  step ' > "$OUT/none-second-stage.txt" || true
    n=$(wc -l < "$OUT/none-second-stage.txt" | tr -d ' ')
    observe phase "$p" path-present "none:second-stage-steps=${n:-0}"
    ! grep -q -i 'restore point\|snapshot\.backend\|backend' "$OUT/none-second-stage.txt" ||
        observe phase "$p" path-present "none:second-stage-mentions-restore"
    ! grep -q 'rollback to the snapshot\|snapshot to roll back to' "$OUT/approve.txt" ||
        observe phase "$p" path-present "none:screen-says-rollback"
    pezate status > "$OUT/none-status.txt" 2>&1 || true
    if grep -q -x -F -- "$NONE_HINT_LINE" "$OUT/none-status.txt"; then
        observe phase "$p" path-present "none:status-hint:exact"
    elif grep -q 'backend_none_not_ready' "$OUT/none-status.txt"; then
        observe phase "$p" path-present "none:status-hint:other"
    fi
    record_phase "$p" "$(plan_state)"
}

phase_none_reapprove() {
    p=after_none_reapprove
    rc=0
    sign_tty y pezate approve "$PLAN_ID" --key "$KEY" \
        > "$OUT/none-reapprove.txt" 2>&1 || rc=$?
    observe phase "$p" path-present "none:reapprove:exit=$rc"
    code=$(sed -n 's/.*pezate: executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/none-reapprove.txt" | head -n 1)
    [ -z "$code" ] || observe phase "$p" path-present "none:reapprove:refused:$code"
    record_phase "$p" "$(plan_state)"
}
