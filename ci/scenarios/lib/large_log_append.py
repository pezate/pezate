# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Append well-formed lines to the executor's audit log (guest only).

Run as root inside the test VM by lib/large_log_guest.sh while the
executor is stopped. The preparation step builds a large audit log.

    large_log_append.py <log file> <target bytes>

Each line continues the chain as pezate writes it (pezate-auditlog
lib.rs, "Line format"): the canonical JSON of one object, keys sorted,
no whitespace, then one newline; `seq` is the previous line's plus 1,
`prev` the previous line's `hash`, `ts` UTC as YYYY-MM-DDTHH:MM:SSZ,
and `hash` is "sha256:" and the lowercase hex SHA-256 of the canonical
JSON of the same object without `hash`. Every line is a `resumed`
event (a resume while not paused, `was_paused` false) with dummy data;
the field `pad` lets the guest leave these lines out of its copy.

Prints `lines=<n>` and `size=<bytes>`. Exit status 0 when the target
was reached, 1 when the log could not be read or extended.
"""

import hashlib
import json
import os
import sys
import time

EVENT = "resumed"
PAD = "scenario-filler-" + "x" * 880
# Lines are written in batches; one batch is far below the target.
BATCH = 1024


def canonical(obj):
    # Only ASCII strings and integers are written here, for which this is
    # the same text as pezate's canonical form.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def last_line(path):
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        end = f.tell()
        if end == 0:
            raise ValueError("empty log")
        back = min(end, 256 * 1024)
        f.seek(end - back)
        tail = f.read(back)
    if not tail.endswith(b"\n"):
        raise ValueError("log does not end with a newline")
    lines = tail[:-1].split(b"\n")
    if len(lines) < 2 and back < end:
        raise ValueError("last line not found")
    return json.loads(lines[-1])


def line(seq, prev, ts):
    body = {
        "data": {"op": "resume", "pad": PAD, "uid": 0, "was_paused": False},
        "event": EVENT,
        "prev": prev,
        "seq": seq,
        "ts": ts,
    }
    body["hash"] = "sha256:" + hashlib.sha256(canonical(body)).hexdigest()
    return canonical(body) + b"\n"


def main(argv):
    if len(argv) != 3:
        print("usage: large_log_append.py <log file> <target bytes>", file=sys.stderr)
        return 1
    path, target = argv[1], int(argv[2])
    try:
        last = last_line(path)
        seq, prev = last["seq"], last["hash"]
        if not isinstance(seq, int) or not isinstance(prev, str) or not prev.startswith("sha256:"):
            raise ValueError("last line has no seq or hash")
    except (OSError, ValueError) as e:
        print("cannot read the log: %s" % e, file=sys.stderr)
        return 1
    n = 0
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    try:
        size = os.fstat(fd).st_size
        while size < target:
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            chunk = []
            for _ in range(BATCH):
                seq += 1
                b = line(seq, prev, ts)
                prev = json.loads(b)["hash"]
                chunk.append(b)
                size += len(b)
                n += 1
                if size >= target:
                    break
            data = b"".join(chunk)
            while data:
                w = os.write(fd, data)
                data = data[w:]
        os.fsync(fd)
        size = os.fstat(fd).st_size
    finally:
        os.close(fd)
    print("lines=%d" % n)
    print("size=%d" % size)
    return 0 if size >= target else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
