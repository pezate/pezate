# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Write the guest's observations to out/observed.json. Judges nothing.

Usage (always run as `python3 -I observe.py <out-dir> <command> ...`):
  init <scenario-id>
  blocked <reason>            a prerequisite is missing
  infra <reason>              setup broke; the product was not judged
  version <from|to> <pkg> <version>
  phase <name> state <state>
  phase <name> reason <code>
  phase <name> default-subvolume <id>
  phase <name> package <pkg> <version>
  phase <name> unit-active <unit>
  phase <name> path-present <path>
  phase <name> readable-by <user> <path>

Standard library only. The file is rewritten whole on every call; the
guest runs one step at a time, so there is no concurrent writer.
"""

import json
import os
import sys

SCHEMA = "pezate-scenario-observed/1"


def load(path):
    if not os.path.exists(path):
        return {"schema": SCHEMA, "versions": {}, "phases": {}}
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8"))


def save(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        json.dump(doc, f, indent=1, sort_keys=True, ensure_ascii=True)
        f.write("\n")
    os.replace(tmp, path)


def apply(doc, args):
    cmd, rest = args[0], args[1:]
    if cmd == "init" and len(rest) == 1:
        return {"schema": SCHEMA, "scenario": rest[0], "versions": {}, "phases": {}}
    if cmd == "blocked" and len(rest) == 1:
        doc.setdefault("blocked", rest[0])
        return doc
    if cmd == "failed" and len(rest) == 1:
        doc.setdefault("product_error", rest[0])
        return doc
    if cmd == "infra" and len(rest) == 1:
        doc.setdefault("infra_error", rest[0])
        return doc
    if cmd == "version" and len(rest) == 3 and rest[0] in ("from", "to"):
        doc["versions"].setdefault(rest[0], {})[rest[1]] = rest[2]
        return doc
    if cmd == "phase" and len(rest) >= 3:
        ph = doc["phases"].setdefault(rest[0], {})
        what = rest[1]
        if what == "state" and len(rest) == 3:
            ph["state"] = rest[2]
            return doc
        if what in ("reason", "default-subvolume") and len(rest) == 3:
            ph[what.replace("-", "_")] = rest[2]
            return doc
        if what == "package" and len(rest) == 4:
            ph.setdefault("packages", {})[rest[2]] = rest[3]
            return doc
        if what == "path-present" and len(rest) == 3:
            paths = ph.setdefault("paths_present", [])
            if rest[2] not in paths:
                paths.append(rest[2])
            return doc
        if what == "readable-by" and len(rest) == 4:
            paths = ph.setdefault("readable_by", {}).setdefault(rest[2], [])
            if rest[3] not in paths:
                paths.append(rest[3])
            return doc
        if what == "mode" and len(rest) == 4:
            ph.setdefault("modes", {})[rest[2]] = rest[3]
            return doc
        if what == "unit-active" and len(rest) == 3:
            units = ph.setdefault("units_active", [])
            if rest[2] not in units:
                units.append(rest[2])
            return doc
    raise SystemExit("observe.py: bad arguments: %r" % (args,))


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    path = os.path.join(argv[1], "observed.json")
    save(path, apply(load(path), argv[2:]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
