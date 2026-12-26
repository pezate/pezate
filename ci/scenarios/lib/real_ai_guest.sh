# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf_opt, mark_clean, $OUT and $CASE).
#
# Cases that run the analysis part against a real AI endpoint
# (AI_KEY=real; "Real AI endpoint cases (real-ai)" in README.md). The
# host runner starts the VM on a network whose only way out is one TCP
# forward to port 443 of the endpoint's host, points that name at the
# forward's address in /etc/hosts, and places the key file before the
# phases. Nothing here reads the key file or any request body that
# carries the key: the key is only in the planner's credential, and the
# planner's audit log records the prompt and the answer, never the key.
#
# put_config (prepare) calls ra_endpoint_place: the runner's host in
# place of the placeholder host of [ai] endpoint (below).
# phase_plan calls, around its one planner run with the endpoint:
#   ra_net_start                 before the run
#   ra_net_end <phase>           after it: the connection record
#   ra_usage <phase> <n0>        the model calls of the planner audit
#                                lines after line <n0>
# phase_approve calls record_mark_counts after a successful approval.
#
# The connection record (ra_net_*): an nftables table in the VM counts,
# for the sockets of the pezate user (the planner unit's User=; no other
# process runs as pezate while it runs), every packet sent, the packets
# to the endpoint's address on TCP port 443, the packets to the local
# resolver stub 127.0.0.53 port 53, and keeps in a dynamic set each
# (destination address, protocol, port) of its TCP and UDP packets. The
# counters and the set are read after the run. Markers in <phase>:
#   ai-conn:net-watch=nft | none   none: nft is missing or refused the
#                                  table (then the run cannot show where
#                                  the analysis part connected)
#   ai-conn:endpoint-host=<name>   the host of [ai] endpoint in
#                                  /etc/pezate/pezate.toml (none if it
#                                  has none)
#   ai-conn:hosts-line=yes | no    /etc/hosts maps that name to an IPv4
#                                  address (the runner's line)
#   ai-conn:endpoint-addr=<a>      that address
#   ai-conn:packets=<n>            all packets of the pezate user
#   ai-conn:packets-ai=<n>         to <a>, TCP port 443
#   ai-conn:packets-stub=<n>       to 127.0.0.53, TCP or UDP port 53
#   ai-conn:packets-other=<n>      the rest (packets - ai - stub)
#   ai-conn:dest=<addr>/<proto>/<port>   each destination seen
#   ai-conn:dest-ai=yes | no       <a>/tcp/443 among them
#   ai-conn:dest-other=<n>         destinations that are neither <a>/tcp/443
#                                  nor 127.0.0.53 port 53
#   ai-conn:dest6=<n>              IPv6 destinations (the ai-one network
#                                  has no IPv6)
# Raw: ai-conn.txt (the destinations and counters), ai-conn.nft.json.
#
# ra_usage: what the planner audit log says of its model calls, numbers
# and codes only (the prompt and the answer text stay in
# plan-audit.jsonl). Markers in <phase>:
#   real-ai:backend=<name>, real-ai:endpoint-host=<host>,
#   real-ai:model=<model>          from model_backend
#   real-ai:requests=<n>, real-ai:responses=<n>
#   real-ai:max-tokens-sent=<n>    the max_tokens of the first request
#   real-ai:input-tokens=<n>, real-ai:output-tokens=<n>   the sums over
#                                  the model_response events
#   real-ai:finish=<reason>, real-ai:http=<status>   each response (and
#                                  each model_error's status)
#   real-ai:usage-missing          a response without usage
#   real-ai:model-error=<code>, real-ai:model-setup-failed=<code>,
#   real-ai:budget-exceeded=<scope>, real-ai:transport-retry=<code>,
#   real-ai:plan-retry=<code>, real-ai:plan-refused=<code>
#   real-ai:plan-made, real-ai:plan-submitted, real-ai:hand-off-stored
# Raw: real-ai-usage.json (per call: attempt, tokens, finish reason, HTTP
# status, tries; the totals), so the cost of the run can be computed.
#
# record_mark_counts (MARK_COUNTS=yes): on the approval screen (approve.txt,
# which holds what pezate shows before the question), the fact marks of
# a build or files of its own and the facts pezate could not measure,
# from the fixed sentences of pezate-cli screen.rs and
# pezate_render::heading. Markers in after_approve:
#   marks:custom=<n>             "replaces a build found only in a
#                                repository that is not official" (an
#                                installed build found only in a list
#                                that is not official, or not measured;
#                                one found in the dpkg status only is
#                                not marked)
#   marks:files-changed=<n>      "package files were changed on disk"
#   marks:unknown=<n>            "installed version found in: not
#                                measured" and "package files: not
#                                measured" lines
#   marks:target-not-found=<n>   "target version from: not found in a
#                                verified list"
#   marks:not-official=<n>       "installed version found in:" lines
#                                ending "(not official)"
#   marks:found-in-lines=<n>     "installed version found in:" lines (0:
#                                nothing was measured to count)
#   marks:second-stage-asked=yes | no   the screen asks for the second stage
#   marks:second-stage=<n>       steps in second_stage of show --json

RA_NFT=pzt_realai
RA_NET=none
RA_ADDR=""
RA_HOST=""

# The host of [ai] endpoint in pezate.toml, lower case; empty when there
# is none or it is not a plain DNS name.
ra_endpoint_host() {
    python3 -I - /etc/pezate/pezate.toml <<'PY' 2>/dev/null || true
import sys, tomllib, urllib.parse
try:
    with open(sys.argv[1], "rb") as f:
        e = tomllib.load(f).get("ai", {}).get("endpoint", "")
    h = (urllib.parse.urlsplit(e).hostname or "") if isinstance(e, str) else ""
except Exception:
    h = ""
h = h.lower()
ok = 0 < len(h) <= 253 and all(c in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in h)
print(h if ok else "")
PY
}

# The case's pezate.toml names a placeholder host under .invalid, so no
# file in the repository points at a real host (configuration used by the
# tests names only hosts under .invalid). put_config calls
# ra_endpoint_place right after it installs the file, before the package
# and the executor start, as an administrator writes the file once: it
# puts in the one host the runner's --ai-one gave the VM in place of the
# placeholder host, keeping the scheme and the path. The host comes only
# from the runner's line in /etc/hosts (the runner names the endpoint's
# host at its public IPv4 forward address there; nothing in the case
# files names it). Exactly one name on lines with a global IPv4 address,
# matching ^[a-z0-9.-]+$, is accepted; none or more than one fails the
# case.
RA_PLACEHOLDER_RE='ai-endpoint\.invalid'

# The names /etc/hosts gives a global IPv4 address, one per line, sorted.
ra_runner_hosts() {
    python3 -I - /etc/hosts <<'PY' 2>/dev/null || true
import ipaddress, sys
names = set()
try:
    with open(sys.argv[1], encoding="ascii", errors="replace") as f:
        lines = f.read().splitlines()
except OSError:
    lines = []
for line in lines:
    fields = line.split("#", 1)[0].split()
    if len(fields) < 2:
        continue
    try:
        a = ipaddress.ip_address(fields[0])
    except ValueError:
        continue
    if a.version == 4 and a.is_global:
        names.update(fields[1:])
print("\n".join(sorted(names)))
PY
}

ra_endpoint_place() {
    ra_t=/etc/pezate/pezate.toml
    ra_h=$(ra_runner_hosts)
    ra_n=$(printf '%s\n' "$ra_h" | grep -c . || true)
    [ "$ra_n" = 1 ] ||
        failed "AI_KEY=real: /etc/hosts names $ra_n hosts at a global IPv4 address (the runner's --ai-one line); exactly one is needed"
    case $ra_h in
        '' | *[!a-z0-9.-]*) failed "AI_KEY=real: the runner's host in /etc/hosts is not ^[a-z0-9.-]+\$" ;;
    esac
    ra_c=$(grep -c "^endpoint = \"https://$RA_PLACEHOLDER_RE/" "$ra_t" || true)
    [ "$ra_c" = 1 ] ||
        failed "AI_KEY=real: $ra_t has $ra_c [ai] endpoint lines with the placeholder host; exactly one is needed"
    sed "s|^endpoint = \"https://$RA_PLACEHOLDER_RE/|endpoint = \"https://$ra_h/|" "$ra_t" > "$ra_t.ra-new" ||
        infra "cannot write $ra_t.ra-new"
    chown root:root "$ra_t.ra-new" && chmod 0644 "$ra_t.ra-new" && mv "$ra_t.ra-new" "$ra_t" ||
        infra "cannot put the endpoint host in $ra_t"
    [ "$(ra_endpoint_host)" = "$ra_h" ] ||
        failed "AI_KEY=real: [ai] endpoint in $ra_t does not name the runner's host after the change"
}

# The IPv4 address /etc/hosts gives <name> (the last such line), or empty.
ra_hosts_addr() {
    a=$(awk -v n="$1" '$1 !~ /^#/ { for (i = 2; i <= NF; i++) if ($i == n) a = $1 } END { print a }' /etc/hosts 2>/dev/null || true)
    case $a in
        *[!0-9.]* | '') echo "" ;;
        *.*.*.*) echo "$a" ;;
        *) echo "" ;;
    esac
}

ra_net_stop() {
    if command -v nft > /dev/null 2>&1; then
        nft delete table inet "$RA_NFT" 2> /dev/null || true
    fi
}

ra_net_start() {
    ra_net_stop
    RA_NET=none
    RA_HOST=$(ra_endpoint_host)
    RA_ADDR=""
    [ -z "$RA_HOST" ] || RA_ADDR=$(ra_hosts_addr "$RA_HOST")
    u=$(id -u pezate 2> /dev/null || true)
    case $u in '' | *[!0-9]*) return 0 ;; esac
    command -v nft > /dev/null 2>&1 || return 0
    # Without an address the endpoint's counter matches nothing
    # (255.255.255.255 is never a destination here).
    a=${RA_ADDR:-255.255.255.255}
    if printf '%s\n' \
        "table inet $RA_NFT {" \
        "  set dst4 { type ipv4_addr . inet_proto . inet_service; flags dynamic; size 1024; }" \
        "  set dst6 { type ipv6_addr . inet_proto . inet_service; flags dynamic; size 1024; }" \
        "  chain out {" \
        "    type filter hook output priority 0; policy accept;" \
        "    meta skuid $u counter" \
        "    meta skuid $u ip daddr $a tcp dport 443 counter" \
        "    meta skuid $u ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 counter" \
        "    meta skuid $u meta nfproto ipv4 meta l4proto { tcp, udp } add @dst4 { ip daddr . meta l4proto . th dport }" \
        "    meta skuid $u meta nfproto ipv6 meta l4proto { tcp, udp } add @dst6 { ip6 daddr . meta l4proto . th dport }" \
        "  }" \
        "}" | nft -f - 2> "$OUT/ai-conn-nft.err"; then
        RA_NET=nft
    fi
}

ra_net_end() {
    p=$1
    observe phase "$p" path-present "ai-conn:net-watch=$RA_NET"
    observe phase "$p" path-present "ai-conn:endpoint-host=${RA_HOST:-none}"
    if [ -n "$RA_ADDR" ]; then
        observe phase "$p" path-present ai-conn:hosts-line=yes
        observe phase "$p" path-present "ai-conn:endpoint-addr=$RA_ADDR"
    else
        observe phase "$p" path-present ai-conn:hosts-line=no
    fi
    if [ "$RA_NET" = nft ]; then
        nft -j list table inet "$RA_NFT" > "$OUT/ai-conn.nft.json" 2>> "$OUT/ai-conn-nft.err" || true
        python3 -I - "$OUT/ai-conn.nft.json" "${RA_ADDR:-255.255.255.255}" > "$OUT/ai-conn-marks.txt" 2>> "$OUT/ai-conn-nft.err" <<'PY' || true
import ipaddress, json, sys

PROTO = {6: "tcp", 17: "udp", "tcp": "tcp", "udp": "udp"}
PORT = {"https": 443, "domain": 53}

def norm(v):
    if isinstance(v, dict) and "elem" in v:
        v = v["elem"]
    if isinstance(v, dict) and "val" in v:
        v = v["val"]
    if isinstance(v, dict) and "concat" in v:
        v = v["concat"]
    if not isinstance(v, list) or len(v) != 3:
        return None
    addr, proto, port = v
    try:
        addr = str(ipaddress.ip_address(str(addr)))
    except ValueError:
        return None
    proto = PROTO.get(proto, "other")
    port = PORT.get(port, port)
    if not isinstance(port, int):
        try:
            port = int(str(port))
        except ValueError:
            return None
    return addr, proto, port

try:
    doc = json.load(open(sys.argv[1]))["nftables"]
except Exception:
    print("ai-conn:listing-unread")
    sys.exit(0)
ai = sys.argv[2]
counters = []
dests = {"dst4": [], "dst6": []}
for item in doc:
    if "rule" in item:
        for e in item["rule"].get("expr", []):
            if isinstance(e, dict) and "counter" in e:
                counters.append(int(e["counter"].get("packets", 0)))
    elif "set" in item and item["set"].get("name") in dests:
        for el in item["set"].get("elem", []) or []:
            d = norm(el)
            if d is not None:
                dests[item["set"]["name"]].append(d)
if len(counters) != 3:
    print("ai-conn:counters-unread")
else:
    total, to_ai, to_stub = counters
    print("ai-conn:packets=%d" % total)
    print("ai-conn:packets-ai=%d" % to_ai)
    print("ai-conn:packets-stub=%d" % to_stub)
    print("ai-conn:packets-other=%d" % max(total - to_ai - to_stub, 0))
seen = sorted(set(dests["dst4"]) | set(dests["dst6"]))
other = 0
for addr, proto, port in seen:
    print("ai-conn:dest=%s/%s/%d" % (addr, proto, port))
    if (addr, proto, port) == (ai, "tcp", 443):
        continue
    if addr == "127.0.0.53" and port == 53:
        continue
    other += 1
print("ai-conn:dest-ai=%s" % ("yes" if (ai, "tcp", 443) in seen else "no"))
print("ai-conn:dest-other=%d" % other)
print("ai-conn:dest6=%d" % len(set(dests["dst6"])))
PY
        cp "$OUT/ai-conn-marks.txt" "$OUT/ai-conn.txt" 2> /dev/null || true
        while IFS= read -r m; do
            case $m in
                ai-conn:*) observe phase "$p" path-present "$(mark_clean "$m")" ;;
            esac
        done < "$OUT/ai-conn-marks.txt"
        rm -f "$OUT/ai-conn-marks.txt"
    fi
    ra_net_stop
    RA_NET=none
}

ra_usage() {
    p=$1
    n0=$2
    case $n0 in '' | *[!0-9]*) n0=0 ;; esac
    [ -f /var/lib/pezate/audit.jsonl ] || {
        observe phase "$p" path-present real-ai:no-audit-log
        return 0
    }
    # The audit lines go through a file: the here-document below is the
    # script on python's stdin, so a pipe into python would be replaced.
    tail -n "+$((n0 + 1))" /var/lib/pezate/audit.jsonl > "$OUT/real-ai-audit-new.jsonl" 2>/dev/null || :
    python3 -I - "$OUT/real-ai-usage.json" "$OUT/real-ai-audit-new.jsonl" > "$OUT/real-ai-marks.txt" 2> "$OUT/real-ai-usage.err" <<'PY' || true
import json, re, sys

def code(v):
    v = str(v)
    return v if re.fullmatch(r"[a-z0-9_]{1,64}", v) else "bad"

def num(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None

out = []
calls = []
usage = {"schema": "pezate-scenario-real-ai-usage/1"}
requests = 0
max_tokens = None
for raw in open(sys.argv[2], encoding="utf-8", errors="replace"):
    raw = raw.strip()
    if not raw:
        continue
    try:
        line = json.loads(raw)
    except ValueError:
        out.append("real-ai:audit-line-unread")
        continue
    ev = line.get("event")
    d = line.get("data") if isinstance(line.get("data"), dict) else {}
    if ev == "model_backend":
        b, h, m = d.get("backend"), d.get("endpoint_host"), d.get("model")
        out.append("real-ai:backend=%s" % code(b))
        if isinstance(h, str) and re.fullmatch(r"[a-z0-9.-]{1,253}", h):
            out.append("real-ai:endpoint-host=%s" % h)
            usage["endpoint_host"] = h
        if isinstance(m, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", m):
            out.append("real-ai:model=%s" % m)
            usage["model"] = m
    elif ev == "model_request":
        requests += 1
        sent = d.get("sent") if isinstance(d.get("sent"), dict) else {}
        if max_tokens is None and num(sent.get("max_tokens")) is not None:
            max_tokens = sent["max_tokens"]
    elif ev == "model_response":
        c = {k: num(d.get(k)) for k in ("attempt", "input_tokens", "output_tokens",
                                       "http_status", "tries", "body_bytes")}
        fr = d.get("finish_reason")
        c["finish_reason"] = code(fr) if fr is not None else None
        c["usage_missing"] = d.get("usage_missing") is True
        calls.append(c)
        if c["finish_reason"]:
            out.append("real-ai:finish=%s" % c["finish_reason"])
        if c["http_status"] is not None:
            out.append("real-ai:http=%d" % c["http_status"])
        if c["usage_missing"]:
            out.append("real-ai:usage-missing")
    elif ev == "model_error":
        out.append("real-ai:model-error=%s" % code(d.get("code")))
        if num(d.get("http_status")) is not None:
            out.append("real-ai:http=%d" % d["http_status"])
        usage.setdefault("errors", []).append(
            {"code": code(d.get("code")), "http_status": num(d.get("http_status")),
             "run_input_tokens": num(d.get("run_input_tokens")),
             "run_output_tokens": num(d.get("run_output_tokens"))})
    elif ev == "model_setup_failed":
        out.append("real-ai:model-setup-failed=%s" % code(d.get("code")))
    elif ev == "model_budget_exceeded":
        out.append("real-ai:budget-exceeded=%s" % code(d.get("scope")))
    elif ev == "model_transport_retry":
        out.append("real-ai:transport-retry=%s" % code(d.get("code")))
    elif ev == "plan_retry":
        out.append("real-ai:plan-retry=%s" % code(d.get("code")))
    elif ev == "plan_refused":
        out.append("real-ai:plan-refused=%s" % code(d.get("code")))
    elif ev == "plan_made":
        out.append("real-ai:plan-made")
    elif ev == "plan_submitted":
        out.append("real-ai:plan-submitted")
    elif ev == "plan_stored_for_hand_off":
        out.append("real-ai:hand-off-stored")
tin = sum(c["input_tokens"] or 0 for c in calls)
tout = sum(c["output_tokens"] or 0 for c in calls)
out.append("real-ai:requests=%d" % requests)
out.append("real-ai:responses=%d" % len(calls))
if max_tokens is not None:
    out.append("real-ai:max-tokens-sent=%d" % max_tokens)
out.append("real-ai:input-tokens=%d" % tin)
out.append("real-ai:output-tokens=%d" % tout)
usage.update({"requests": requests, "max_tokens_sent": max_tokens, "calls": calls,
              "input_tokens_total": tin, "output_tokens_total": tout})
with open(sys.argv[1], "w") as f:
    json.dump(usage, f, indent=1, sort_keys=True)
    f.write("\n")
seen = set()
for m in out:
    if m not in seen:
        seen.add(m)
        print(m)
PY
    while IFS= read -r m; do
        case $m in
            real-ai:*) observe phase "$p" path-present "$(mark_clean "$m")" ;;
        esac
    done < "$OUT/real-ai-marks.txt"
    rm -f "$OUT/real-ai-marks.txt" "$OUT/real-ai-audit-new.jsonl"
}

record_mark_counts() {
    [ "$(conf_opt MARK_COUNTS)" = yes ] || return 0
    [ -f "$OUT/approve.txt" ] || return 0
    s=$OUT/mark-counts-screen.txt
    tr -d '\r' < "$OUT/approve.txt" | sed 's/^[[:space:]]*//' > "$s"
    n=$(grep -c -F 'replaces a build found only in a repository that is not official' "$s" || true)
    observe phase after_approve path-present "marks:custom=${n:-0}"
    n=$(grep -c -F 'package files were changed on disk' "$s" || true)
    observe phase after_approve path-present "marks:files-changed=${n:-0}"
    n=$(grep -c -E '^(installed version found in|package files): not measured' "$s" || true)
    observe phase after_approve path-present "marks:unknown=${n:-0}"
    n=$(grep -c -F 'target version from: not found in a verified list' "$s" || true)
    observe phase after_approve path-present "marks:target-not-found=${n:-0}"
    n=$(grep -c -E '^installed version found in: .*\(not official\)$' "$s" || true)
    observe phase after_approve path-present "marks:not-official=${n:-0}"
    n=$(grep -c -E '^installed version found in: ' "$s" || true)
    observe phase after_approve path-present "marks:found-in-lines=${n:-0}"
    if grep -q -F 'The second stage is needed' "$s"; then
        observe phase after_approve path-present marks:second-stage-asked=yes
    else
        observe phase after_approve path-present marks:second-stage-asked=no
    fi
    n=$(python3 -I -c '
import json, sys
try:
    v = json.load(open(sys.argv[1])).get("second_stage")
except Exception:
    v = None
print(len(v) if isinstance(v, list) else "unread")' "$OUT/plan.json" 2> /dev/null || echo unread)
    observe phase after_approve path-present "marks:second-stage=$n"
    rm -f "$s"
}
