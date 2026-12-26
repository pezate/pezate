# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, blocked, copy_logs, f81_wait_idle, $OUT, $LIB, $BASE, $CASE).
#
# The fetcher's crates.io OSV source (crates-io-osv) and the scanner's
# index the collector writes from it (lang-osv.idx).
#
# The VM has no outside network, so the fetcher talks to a stand-in of
# the OSV data bucket inside the VM (lib/osv_fake_serve.py): the
# bucket's host name is put in /etc/hosts with a public-looking address
# (CO_ADDR) on a dummy link (the fetcher refuses loopback and private
# addresses, and the unit's IP filter does too), and a certificate for
# that name, from a throw-away CA added to the VM's trust store, is made
# here. The CA, the address and the hosts line never leave the VM and
# are removed at the end of the phase. The fetcher is the shipped unit,
# with a runtime drop-in for no start delay and no restart after a fill
# run (exit 3), so each start is one run. Before each run the guest
# removes the fetcher's state file, so every source is due (the stand-in
# answers 404 for the Ubuntu index, so ubuntu-osv fails each run; that
# is recorded, not judged). Each run starts the collector
# (OnSuccess=/OnFailure=); the phase waits for both.
#
# crates-osv-fetch (after prepare, f82):
#   checks the packaging's directories, then runs the collector once with
#   no crates.io input (base), then the fetcher four times:
#   escape-dot     the index has a line with the ID "../x" (outside the
#                  index grammar): the index is refused, nothing else is
#                  asked for, nothing is written, no name escapes
#   escape-slash   the same with "RUSTSEC-2024-0001/../../y"
#   escape-mal     the same with "MAL-2024-1/../x"
#   good           three kept records (RUSTSEC-2099-0001,
#                  RUSTSEC-2099-0002, GHSA-2345-6789-cfgh), two synthetic
#                  records of the OpenSSF Malicious Packages form
#                  (MAL-2099-1, MAL-2099-1234567: fetched and indexed by
#                  their versions), one such record withdrawn (MAL-2099-2:
#                  fetched, kept out of the index), one record of
#                  4 MiB and one byte (RUSTSEC-2099-0010) and twenty-one
#                  IDs of other forms the grammar accepts, nine of them
#                  near misses of the MAL- form (never asked for)
#   and judges the index the collector wrote after good.
# crates-osv-refuse (after crates-osv-fetch): the collector alone, six
#   times: rewrite (input as fetched: the index written again, same
#   bytes, generated_at still the fetcher's last success), then five
#   refusals, each put back afterwards: incomplete (manifest complete
#   false), unvouched (manifest written another way, so the fetcher's
#   record names another SHA-256), unlisted (a record file the manifest
#   does not list), changed (a listed file one byte longer), no-success
#   (the fetcher's state has no last success for the source); then final
#   (written again).
# crates-osv-real (after prepare, r02): a saved copy of the real
#   crates.io tree (REAL_OSV, copied in by the VM runner) is recounted
#   and served by the stand-in, and the fetcher runs once (one fill run,
#   "real"); pezate status is read as a member of pezate-admin before it
#   (status-before) and after it (status-fill). Then the fill goes on,
#   one fetcher run after the other (real-2, real-3, ...), until the
#   manifest is complete: before each, the source's last attempt in the
#   fetcher's state is moved CO_FILL_BACK seconds earlier, so that the
#   run does not wait the fetcher's 5 minutes between two fill runs
#   (only that time changes; the fetcher still keeps its pace of 0.2 s
#   within a run). The collector run started by the last fetcher run
#   writes the index, and pezate status is read again (status-full).
#
# Markers (<tag> is a fetcher run or a collector run named above):
#   in after_crates_osv_fetch:
#     fetch:stopped, input-dir-mode=<mode>:<owner>:<group> (crates-io-osv/),
#     scan-index-dir-mode=<mode>:<owner>:<group>,
#     endpoint:addr-on:<dummy|lo>, endpoint:resolves-local,
#     endpoint:control-tls-ok (root, outside any unit, the system store),
#     staged:<kind>..., then for each fetcher run from crates_osv_check.py
#     fetch: <tag>:fetch-exit-status=<n>, <tag>:crates-failed:<code|none>,
#     <tag>:other-source-failed:<source>:<code>, <tag>:files=<n>,
#     <tag>:index-ids=<n>, <tag>:other-ids=<n>, <tag>:remaining=<n>,
#     <tag>:oversized=<n>, <tag>:complete=<yes|no>,
#     <tag>:oversized-event:<id>, <tag>:requested-index=<n>,
#     <tag>:requested-records=<n>, <tag>:requested-odd=<n>,
#     <tag>:requested:exactly-kept, <tag>:requested:no-other-form,
#     <tag>:requested:no-near-mal, <tag>:requested:mal-all,
#     <tag>:requested:no-records, <tag>:dir-files=<n>,
#     <tag>:dir:names-allowed, <tag>:dir:files-0600-collect,
#     <tag>:dir:no-oversized-file, <tag>:manifest:<present|absent>,
#     <tag>:manifest:files-are-kept, <tag>:manifest:oversized-is-big,
#     <tag>:escape:none-made | <tag>:escape:made=<n>;
#     and for each collector run (co_collect): <tag>:collector-ran,
#     <tag>:collect-exit-status=<n>, <tag>:said-written,
#     <tag>:said-not-written=<code>, and from crates_osv_check.py index:
#     <tag>:written-events=<n>, <tag>:refused-events=<n>,
#     <tag>:refused-code=<code>, <tag>:refused-detail=<code|null>,
#     <tag>:index:<absent|mode=...>, <tag>:index:sha256=<hex>,
#     <tag>:index:lines=<n>, <tag>:index:ids-are-kept,
#     <tag>:index:mal-lines=<n>, <tag>:index:mal-lines-are-versions,
#     <tag>:index:withdrawn-absent | <tag>:index:withdrawn-present,
#     <tag>:index:has-record-text,
#     <tag>:index:generated-at-is-last-success | ...-differs,
#     <tag>:index:generated-at-before-run;
#     index:scan-group-reads | index:scan-group-cannot-read,
#     index:scan-group-cannot-write | index:scan-group-writes,
#     index:scan-group-cannot-add | index:scan-group-adds,
#     index:others-cannot-read | index:others-read
#   in after_crates_osv_refuse: the collector markers above for each run,
#     and <tag>:exit-same-as-rewrite | <tag>:exit-differs,
#     <tag>:index-unchanged | <tag>:index-changed,
#     <tag>:restored | <tag>:not-restored,
#     rewrite:index-same-bytes | rewrite:index-other-bytes
#   in after_crates_osv_real: real-crates:* from crates_osv_check.py
#     recount, real:* from fetch "real", real:fetch-secs=<n> (from the
#     unit's start and exit times), real:served-record-bytes=<n>; the
#     same markers for each later fill run (real-<n>:*); admin:in-admin-group
#     (the user of the status runs); for each status run (<s> is
#     status-before, status-fill or status-full) <s>:status-rc=<n>,
#     <s>:status-json-rc=<n> and from crates_osv_check.py status:
#     <s>:line-count=<n>, <s>:no-line, <s>:json:absent,
#     <s>:json:last-result=<code>, <s>:json:attempt-is-last-run,
#     <s>:json:never-written, <s>:json:records=<n>,
#     <s>:json:written-at-attempt, <s>:no-stale-hint |
#     <s>:warning:lang_osv_index_stale, <s>:line:written,
#     <s>:line:records=<n>, <s>:line:written-age=<age>,
#     <s>:line:data-age=<age>, <s>:line:not-written=<code>,
#     <s>:line:not-written-with-last=<code>, <s>:line:other,
#     <s>:line-matches-json, <s>:line-matches-index,
#     <s>:index:newlines-are-header-and-lines, <s>:index:absent;
#     and for the whole fill: fill:runs=<n>, fill:runs-expected=<n>
#     (the recount's kept IDs, 500 a run), fill:runs-as-expected |
#     fill:runs-differ, fill:complete | fill:incomplete,
#     fill:wall-secs=<n> (first fetcher start to the last collector run's
#     end), fill:fetch-secs-total=<n> (the units' own times, summed),
#     fill:collector-said-written, fill:index-bytes=<n>,
#     fill:index-lines=<n> (the header's count),
#     fill:index-file-lines=<n> (newlines, header included),
#     fill:index-lines-match-file, fill:index-mal-ids=<n> (distinct
#     IDs of the MAL- form in the index), fill:stopped-on-failure (a run had
#     a failure of the source, so the fill would not go on).
CO_IN=/var/lib/pezate-collect/input
CO_DIR=$CO_IN/crates-io-osv
CO_MANIFEST=$CO_IN/crates-io-osv.manifest.json
CO_FETCH=/var/lib/pezate-collect/fetch
CO_STATE=$CO_FETCH/fetch-state.json
CO_IDXDIR=/var/lib/pezate-collect/scan-index
CO_IDX=$CO_IDXDIR/lang-osv.idx
CO_CAUDIT=/var/lib/pezate-collect/audit.jsonl
CO_FAUDIT=$CO_FETCH/audit.jsonl
# Not loopback, private, link-local, documentation or benchmarking
# (the fetcher refuses those); only ever on a dummy link in this VM,
# which has no outside network.
CO_ADDR=198.20.0.10
CO_HOST=storage.googleapis.com
CO_WORK=$BASE/crates-osv
CO_SRVLOG=$CO_WORK/served.txt
CO_DROPIN=/run/systemd/system/pezate-fetch.service.d/50-scenario-crates-osv.conf
CO_CA=/usr/local/share/ca-certificates/pezate-scenario-osv-ca.crt
CO_CHECK=$LIB/crates_osv_check.py
# r02: a member of pezate-admin made here for pezate status; the most
# fill runs before the phase gives up; how far back the last attempt is
# moved (more than the fetcher's 300 s between two fill runs).
CO_ADMIN=pzt-crates-admin
CO_FILL_MAX=14
CO_FILL_BACK=330

co_mark() { observe phase "$CO_PHASE" path-present "$1"; }
co_marks() { while read -r m; do [ -z "$m" ] || co_mark "$m"; done; }
co_lines() { if [ -f "$1" ]; then wc -l < "$1" | tr -cd 0-9; else echo 0; fi; }
co_sum() { if [ -f "$1" ]; then sha256sum < "$1" | cut -c1-64; else echo absent; fi; }
co_mode() { stat -c '%a:%U:%G' "$1" 2>/dev/null || echo missing; }

co_stop_fetch() {
    systemctl stop pezate-fetch.timer || infra "crates-osv: cannot stop pezate-fetch.timer"
    systemctl stop pezate-fetch.service || infra "crates-osv: cannot stop pezate-fetch.service"
    f81_wait_idle
    co_mark fetch:stopped
}

# co_endpoint_up <tree>: the stand-in serving <tree>, its name and its
# certificate, and the fetcher's drop-in.
co_endpoint_up() {
    command -v openssl > /dev/null 2>&1 || blocked "no openssl program in the image"
    command -v update-ca-certificates > /dev/null 2>&1 || blocked "no update-ca-certificates in the image"
    command -v ip > /dev/null 2>&1 || blocked "no ip program in the image"
    t=$CO_WORK/tls
    rm -rf "$t"
    install -d -m 0700 "$t"
    printf '[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = v3_ca\n[dn]\nCN = pezate scenario OSV test CA\n[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n' \
        > "$t/ca.cnf"
    printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = %s\n' "$CO_HOST" > "$t/srv.cnf"
    printf '[v3_srv]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:%s\n' \
        "$CO_HOST" > "$t/srv-ext.cnf"
    {
        openssl req -x509 -new -config "$t/ca.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -nodes -keyout "$t/ca.key" -out "$t/ca.pem" -days 2 &&
            openssl req -new -config "$t/srv.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -nodes -keyout "$t/srv.key" -out "$t/srv.csr" &&
            openssl x509 -req -in "$t/srv.csr" -CA "$t/ca.pem" -CAkey "$t/ca.key" -CAcreateserial \
                -days 2 -extfile "$t/srv-ext.cnf" -extensions v3_srv -out "$t/srv.pem"
    } > "$OUT/crates-osv-openssl.txt" 2>&1 || infra "crates-osv: cannot make the test certificates"
    install -m 0644 -o root -g root "$t/ca.pem" "$CO_CA"
    update-ca-certificates > "$OUT/crates-osv-update-ca.txt" 2>&1 || infra "crates-osv: update-ca-certificates failed"
    [ -f "$CO_WORK/hosts.orig" ] || cp -p /etc/hosts "$CO_WORK/hosts.orig"
    printf '%s %s\n' "$CO_ADDR" "$CO_HOST" >> /etc/hosts
    if ip link add pzosv0 type dummy 2>/dev/null; then
        ip addr add "$CO_ADDR/32" dev pzosv0 || infra "crates-osv: cannot address the dummy link"
        ip link set pzosv0 up || infra "crates-osv: cannot bring the dummy link up"
        co_mark endpoint:addr-on:dummy
    else
        ip addr add "$CO_ADDR/32" dev lo || infra "crates-osv: cannot add the address"
        co_mark endpoint:addr-on:lo
    fi
    : > "$CO_SRVLOG"
    python3 -I "$LIB/osv_fake_serve.py" "$CO_ADDR" "$t/srv.pem" "$t/srv.key" "$1" "$CO_SRVLOG" \
        > "$OUT/crates-osv-server.txt" 2>&1 &
    CO_SPID=$!
    w=0
    until python3 -I -c 'import socket, sys; socket.create_connection((sys.argv[1], 443), 1).close()' "$CO_ADDR" 2>/dev/null; do
        [ "$w" -lt 20 ] || infra "crates-osv: the stand-in did not start"
        sleep 1
        w=$((w + 1))
    done
    got=$(getent ahostsv4 "$CO_HOST" 2>/dev/null | awk 'NR == 1 {print $1}')
    [ "$got" = "$CO_ADDR" ] || infra "crates-osv: $CO_HOST does not resolve to the stand-in"
    co_mark endpoint:resolves-local
    # The control: as root, outside any unit, with the system store and
    # the name check. Any status will do; the handshake is the point.
    python3 -I - "$CO_HOST" > "$OUT/crates-osv-control.txt" 2>&1 <<'PY' || infra "crates-osv: no TLS to the stand-in outside the fetcher"
import http.client, ssl, sys
c = http.client.HTTPSConnection(sys.argv[1], 443, timeout=10, context=ssl.create_default_context())
c.request("GET", "/osv-vulnerabilities/crates.io/control")
print("control status", c.getresponse().status)
PY
    co_mark endpoint:control-tls-ok
    install -d -m 0755 "$(dirname "$CO_DROPIN")"
    printf '[Service]\nEnvironment=PEZATE_FETCH_JITTER_MAX_SECS=0\nRestartForceExitStatus=\n' > "$CO_DROPIN" ||
        infra "crates-osv: cannot write the fetcher drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
}

co_endpoint_down() {
    [ -z "${CO_SPID:-}" ] || kill "$CO_SPID" 2>/dev/null || true
    ip link del pzosv0 2>/dev/null || ip addr del "$CO_ADDR/32" dev lo 2>/dev/null || true
    [ ! -f "$CO_WORK/hosts.orig" ] || cp -p "$CO_WORK/hosts.orig" /etc/hosts
    rm -f "$CO_WORK/hosts.orig" "$CO_CA" "$CO_DROPIN"
    update-ca-certificates --fresh > /dev/null 2>&1 || true
    systemctl daemon-reload || true
    rm -rf "$CO_WORK/tls"
}

# co_fetch <tag> <want> [keep]: one run of the shipped fetcher unit and
# the collector run it starts. The fetcher's state file is removed
# first, so every source is due, unless "keep" is given (a fill goes
# on). CO_LAST_FSECS is the run's time from the unit, or empty.
co_fetch() {
    tag=$1
    u=pezate-fetch.service
    f81_wait_idle
    [ "${3:-}" = keep ] || rm -f "$CO_STATE"
    CO_LAST_FSECS=
    fa0=$(co_lines "$CO_FAUDIT")
    ca0=$(co_lines "$CO_CAUDIT")
    s0=$(co_lines "$CO_SRVLOG")
    cinv0=$(systemctl show -p InvocationID --value pezated-collect.service 2>/dev/null | tr -cd '0-9a-f')
    systemctl reset-failed "$u" pezated-collect.service 2>/dev/null || true
    t0=$(date +%s)
    systemctl start "$u" > "$OUT/crates-fetch-$tag-start.txt" 2>&1 || true
    f81_wait_idle
    st=$(systemctl show -p ExecMainStatus --value "$u" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    co_mark "$tag:fetch-exit-status=$st"
    a=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$u" 2>/dev/null | tr -cd 0-9)
    b=$(systemctl show -p ExecMainExitTimestampMonotonic --value "$u" 2>/dev/null | tr -cd 0-9)
    if [ -n "$a" ] && [ -n "$b" ] && [ "$b" -ge "$a" ]; then
        CO_LAST_FSECS=$(((b - a) / 1000000))
        co_mark "$tag:fetch-secs=$CO_LAST_FSECS"
    fi
    inv=$(systemctl show -p InvocationID --value "$u" 2>/dev/null | tr -cd '0-9a-f')
    [ -z "$inv" ] || journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/crates-fetch-$tag.txt" 2>&1 || true
    tail -n "+$((fa0 + 1))" "$CO_FAUDIT" > "$OUT/crates-fetch-$tag-audit.jsonl" 2>/dev/null || true
    tail -n "+$((s0 + 1))" "$CO_SRVLOG" > "$OUT/crates-fetch-$tag-served.txt" 2>/dev/null || true
    python3 -I "$CO_CHECK" fetch "$tag" "$2" "$OUT/crates-fetch-$tag-audit.jsonl" \
        "$OUT/crates-fetch-$tag-served.txt" "$CO_IN" > "$OUT/crates-fetch-$tag-marks.txt" 2>&1 ||
        infra "crates-osv: cannot judge the fetch run $tag"
    co_marks < "$OUT/crates-fetch-$tag-marks.txt"
    cinv=$(systemctl show -p InvocationID --value pezated-collect.service 2>/dev/null | tr -cd '0-9a-f')
    if [ -n "$cinv" ] && [ "$cinv" != "$cinv0" ]; then
        co_after_collect "$tag" "$ca0" "$t0"
    else
        co_mark "$tag:collector-not-ran"
    fi
}

# co_collect <tag>: one run of the shipped collector unit.
co_collect() {
    f81_wait_idle
    ca0=$(co_lines "$CO_CAUDIT")
    systemctl reset-failed pezated-collect.service 2>/dev/null || true
    t0=$(date +%s)
    systemctl start pezated-collect.service > "$OUT/crates-collect-$1-start.txt" 2>&1 || true
    co_after_collect "$1" "$ca0" "$t0"
}

# co_after_collect <tag> <audit lines before> <start epoch>
co_after_collect() {
    u=pezated-collect.service
    co_mark "$1:collector-ran"
    st=$(systemctl show -p ExecMainStatus --value "$u" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    co_mark "$1:collect-exit-status=$st"
    CO_LAST_RC=$st
    inv=$(systemctl show -p InvocationID --value "$u" 2>/dev/null | tr -cd '0-9a-f')
    : > "$OUT/crates-collect-$1.txt"
    [ -z "$inv" ] || journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" > "$OUT/crates-collect-$1.txt" 2>&1 || true
    CO_LAST_SAID=
    if grep -qE '^lang-osv index: [0-9]+ records written \(sha256:[0-9a-f]{64}\)$' "$OUT/crates-collect-$1.txt"; then
        co_mark "$1:said-written"
        CO_LAST_SAID=written
    fi
    c=$(sed -n 's/^pezated-collect: lang-osv index: not written: \([a-z0-9_]*\)$/\1/p' "$OUT/crates-collect-$1.txt" | head -n 1)
    [ -z "$c" ] || co_mark "$1:said-not-written=$c"
    tail -n "+$(($2 + 1))" "$CO_CAUDIT" > "$OUT/crates-collect-$1-audit.jsonl" 2>/dev/null || true
    python3 -I "$CO_CHECK" index "$1" "$CO_IDX" "$CO_STATE" "$OUT/crates-collect-$1-audit.jsonl" "$3" \
        > "$OUT/crates-collect-$1-marks.txt" 2>&1 || infra "crates-osv: cannot judge the collector run $1"
    co_marks < "$OUT/crates-collect-$1-marks.txt"
}

# co_stage <kind>: the stand-in's tree for the next fetcher run.
co_stage() {
    python3 -I "$CO_CHECK" stage "$CO_WORK/tree" "$1" > "$OUT/crates-stage-$1.txt" 2>&1 ||
        infra "crates-osv: cannot stage the tree ($1)"
    co_marks < "$OUT/crates-stage-$1.txt"
}

# co_as_scan <command...>: the command as the scanner's user and group.
co_as_scan() { setpriv --reuid=pezate-scan --regid=pezate-scan --init-groups "$@"; }

phase_crates_osv_fetch() {
    CO_PHASE=after_crates_osv_fetch
    [ -d "$CO_DIR" ] || failed "the package did not make $CO_DIR"
    [ -d "$CO_IDXDIR" ] || failed "the package did not make $CO_IDXDIR"
    co_mark "input-dir-mode=$(co_mode "$CO_DIR")"
    co_mark "scan-index-dir-mode=$(co_mode "$CO_IDXDIR")"
    co_stop_fetch
    rm -rf "$CO_WORK"
    install -d -m 0755 "$CO_WORK" "$CO_WORK/tree"

    co_collect base
    co_stage escape-dot
    co_endpoint_up "$CO_WORK/tree"
    co_fetch escape-dot none
    co_stage escape-slash
    co_fetch escape-slash none
    co_stage escape-mal
    co_fetch escape-mal none
    co_stage good
    co_fetch good good
    co_endpoint_down

    if [ -f "$CO_IDX" ]; then
        if co_as_scan head -c 1 "$CO_IDX" > /dev/null 2>&1; then
            co_mark index:scan-group-reads
        else
            co_mark index:scan-group-cannot-read
        fi
        if co_as_scan sh -c ': >> "$1"' sh "$CO_IDX" 2>/dev/null; then
            co_mark index:scan-group-writes
        else
            co_mark index:scan-group-cannot-write
        fi
        if co_as_scan sh -c ': > "$1/scenario-probe"' sh "$CO_IDXDIR" 2>/dev/null; then
            co_mark index:scan-group-adds
            rm -f "$CO_IDXDIR/scenario-probe"
        else
            co_mark index:scan-group-cannot-add
        fi
        if setpriv --reuid=nobody --regid=nogroup --clear-groups head -c 1 "$CO_IDX" > /dev/null 2>&1; then
            co_mark index:others-read
        else
            co_mark index:others-cannot-read
        fi
        cp "$CO_IDX" "$OUT/lang-osv.idx" 2>/dev/null || true
    fi
    cp "$CO_FAUDIT" "$OUT/fetch-audit.jsonl" 2>/dev/null || true
    cp "$CO_MANIFEST" "$OUT/crates-io-osv.manifest.json" 2>/dev/null || true
    copy_logs
    observe phase "$CO_PHASE" state checked
}

# co_refuse <tag> <what>: one refusal, then put the files back.
co_refuse() {
    i0=$(co_sum "$CO_IDX")
    python3 -I "$CO_CHECK" mutate "$2" "$CO_IN" "$CO_STATE" > "$OUT/crates-mutate-$1.txt" 2>&1 ||
        infra "crates-osv: cannot change the input ($2)"
    co_marks < "$OUT/crates-mutate-$1.txt"
    co_collect "$1"
    if [ "$CO_LAST_RC" = "$CO_REF_RC" ]; then
        co_mark "$1:exit-same-as-rewrite"
    else
        co_mark "$1:exit-differs"
    fi
    if [ "$(co_sum "$CO_IDX")" = "$i0" ]; then
        co_mark "$1:index-unchanged"
    else
        co_mark "$1:index-changed"
    fi
    rm -rf "$CO_DIR"/* "$CO_DIR"/.[!.]* 2>/dev/null || true
    cp -p "$CO_WORK/save/crates-io-osv/"* "$CO_DIR/" || infra "crates-osv: cannot put the records back"
    cp -p "$CO_WORK/save/crates-io-osv.manifest.json" "$CO_MANIFEST" || infra "crates-osv: cannot put the manifest back"
    cp -p "$CO_WORK/save/fetch-state.json" "$CO_STATE" || infra "crates-osv: cannot put the fetch state back"
    if [ "$(cd "$CO_DIR" && ls -A | sort | tr '\n' ' ')$(co_sum "$CO_MANIFEST")$(co_sum "$CO_STATE")" = "$CO_SAVED" ]; then
        co_mark "$1:restored"
    else
        co_mark "$1:not-restored"
    fi
}

phase_crates_osv_refuse() {
    CO_PHASE=after_crates_osv_refuse
    co_stop_fetch
    [ -f "$CO_MANIFEST" ] || infra "crates-osv: no crates.io manifest from crates-osv-fetch"
    [ -f "$CO_IDX" ] || infra "crates-osv: no index from crates-osv-fetch"
    rm -rf "$CO_WORK/save"
    install -d -m 0700 "$CO_WORK/save" "$CO_WORK/save/crates-io-osv"
    cp -p "$CO_DIR/"* "$CO_WORK/save/crates-io-osv/" || infra "crates-osv: cannot save the records"
    cp -p "$CO_MANIFEST" "$CO_STATE" "$CO_WORK/save/" || infra "crates-osv: cannot save the manifest"
    CO_SAVED="$(cd "$CO_DIR" && ls -A | sort | tr '\n' ' ')$(co_sum "$CO_MANIFEST")$(co_sum "$CO_STATE")"
    i0=$(co_sum "$CO_IDX")
    # At least a few seconds after the fetch, so the collector's clock
    # and the fetcher's last success differ.
    sleep 3
    co_collect rewrite
    CO_REF_RC=$CO_LAST_RC
    if [ "$(co_sum "$CO_IDX")" = "$i0" ]; then
        co_mark rewrite:index-same-bytes
    else
        co_mark rewrite:index-other-bytes
    fi
    co_refuse incomplete incomplete
    co_refuse unvouched unvouched
    co_refuse unlisted unlisted
    co_refuse changed changed
    co_refuse no-success no-success
    co_collect final
    copy_logs
    observe phase "$CO_PHASE" state checked
}

# co_admin_user: the member of pezate-admin that reads pezate status.
co_admin_user() {
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    getent group pezate-admin > /dev/null 2>&1 || failed "the package did not make the group pezate-admin"
    if ! id "$CO_ADMIN" > /dev/null 2>&1; then
        useradd --create-home --shell /bin/sh "$CO_ADMIN" || infra "crates-osv: cannot add $CO_ADMIN"
    fi
    usermod -aG pezate-admin "$CO_ADMIN" || infra "crates-osv: cannot add $CO_ADMIN to pezate-admin"
    g=$(runuser -l "$CO_ADMIN" -c 'id -nG') || infra "crates-osv: cannot log in as $CO_ADMIN"
    case " $g " in
        *" pezate-admin "*) co_mark admin:in-admin-group ;;
        *) co_mark admin:not-in-admin-group ;;
    esac
}

# co_status <tag>: pezate status and pezate status --json as that user,
# in a new login, and their crates.io index line and entry.
co_status() {
    rc=0
    timeout -k 5 60 runuser -l "$CO_ADMIN" -c 'LANG=C.UTF-8 pezate status' \
        > "$OUT/crates-$1.txt" 2>&1 || rc=$?
    co_mark "$1:status-rc=$rc"
    rc=0
    timeout -k 5 60 runuser -l "$CO_ADMIN" -c 'LANG=C.UTF-8 pezate status --json' \
        > "$OUT/crates-$1.json" 2> "$OUT/crates-$1.err" || rc=$?
    co_mark "$1:status-json-rc=$rc"
    python3 -I "$CO_CHECK" status "$1" "$OUT/crates-$1.txt" "$OUT/crates-$1.json" "$CO_IDX" \
        > "$OUT/crates-$1-marks.txt" 2>&1 || infra "crates-osv: cannot judge pezate status ($1)"
    co_marks < "$OUT/crates-$1-marks.txt"
}

# crates-osv-real (r02): the saved copy, recounted, then served; one
# fetcher run, then the rest of the fill, with pezate status before,
# during and after.
phase_crates_osv_real() {
    CO_PHASE=after_crates_osv_real
    name=$(conf REAL_OSV)
    copy=$BASE/realdata/$name
    [ -d "$copy" ] || blocked "no saved crates.io copy at $copy (REAL_OSV)"
    co_mark real-crates:present
    if grep -qi 'osv' "$copy/ATTRIBUTION.txt" 2>/dev/null && grep -qi 'RustSec' "$copy/ATTRIBUTION.txt"; then
        co_mark real-crates:attribution
    fi
    if grep -q 'modified_id.csv' "$copy/FETCH.txt" 2>/dev/null; then
        co_mark real-crates:fetch-note
    fi
    [ -d "$copy/records" ] || blocked "the saved copy has no records/"
    [ -d "$CO_DIR" ] || failed "the package did not make $CO_DIR"
    co_stop_fetch
    rm -rf "$CO_WORK"
    install -d -m 0755 "$CO_WORK"
    python3 -I "$CO_CHECK" recount "$copy" "$CO_WORK/recount.json" > "$OUT/crates-real-recount.txt" 2>&1 ||
        infra "crates-osv: cannot recount the saved copy"
    co_marks < "$OUT/crates-real-recount.txt"
    rm -rf "$CO_DIR"/* "$CO_MANIFEST" 2>/dev/null || true
    co_admin_user
    co_status status-before
    co_endpoint_up "$copy"
    CO_RECOUNT=$CO_WORK/recount.json
    export CO_RECOUNT
    tf0=$(date +%s)
    co_fetch real real
    fsum=${CO_LAST_FSECS:-0}
    co_status status-fill
    n=1
    tag=real
    while ! grep -qx "$tag:complete=yes" "$OUT/crates-fetch-$tag-marks.txt"; do
        [ "$n" -lt "$CO_FILL_MAX" ] || break
        if ! grep -qx "$tag:crates-failed:none" "$OUT/crates-fetch-$tag-marks.txt"; then
            co_mark fill:stopped-on-failure
            break
        fi
        n=$((n + 1))
        tag=real-$n
        python3 -I "$CO_CHECK" backdate "$CO_STATE" "$CO_FILL_BACK" > "$OUT/crates-backdate-$tag.txt" 2>&1 ||
            infra "crates-osv: cannot move the last attempt back ($tag)"
        grep -qx backdate:done "$OUT/crates-backdate-$tag.txt" || co_mark "$tag:not-backdated"
        co_fetch "$tag" real keep
        fsum=$((fsum + ${CO_LAST_FSECS:-0}))
    done
    co_mark "fill:wall-secs=$(($(date +%s) - tf0))"
    co_mark "fill:fetch-secs-total=$fsum"
    co_mark "fill:runs=$n"
    if grep -qx "$tag:complete=yes" "$OUT/crates-fetch-$tag-marks.txt"; then
        co_mark fill:complete
    else
        co_mark fill:incomplete
    fi
    k=$(python3 -I -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["kept"]))' "$CO_RECOUNT" 2>/dev/null || echo 0)
    want=$(((k + 499) / 500))
    co_mark "fill:runs-expected=$want"
    if [ "$want" = "$n" ]; then
        co_mark fill:runs-as-expected
    else
        co_mark fill:runs-differ
    fi
    [ "${CO_LAST_SAID:-}" != written ] || co_mark fill:collector-said-written
    if [ -f "$CO_IDX" ]; then
        co_mark "fill:index-bytes=$(stat -c %s "$CO_IDX")"
        hl=$(head -n 1 "$CO_IDX" | cut -f 3 | tr -cd 0-9)
        fl=$(co_lines "$CO_IDX")
        co_mark "fill:index-lines=${hl:-bad}"
        co_mark "fill:index-file-lines=$fl"
        [ "$fl" != "$((${hl:-0} + 1))" ] || co_mark fill:index-lines-match-file
        # Records of the OpenSSF Malicious Packages form in the index:
        # distinct IDs (a count only).
        co_mark "fill:index-mal-ids=$(tail -n +2 "$CO_IDX" | cut -f 4 | grep -E '^MAL-[0-9]{4}-[1-9][0-9]{0,6}$' | sort -u | wc -l | tr -cd 0-9)"
        cp "$CO_IDX" "$OUT/lang-osv.idx" 2>/dev/null || true
    fi
    co_status status-full
    co_endpoint_down
    cp "$CO_FAUDIT" "$OUT/fetch-audit.jsonl" 2>/dev/null || true
    cp "$CO_MANIFEST" "$OUT/crates-io-osv.manifest.json" 2>/dev/null || true
    copy_logs
    observe phase "$CO_PHASE" state checked
}
