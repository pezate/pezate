# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Write the SPDX 2.3 JSON SBOM of the release .deb.

Usage:
    SOURCE_DATE_EPOCH=<seconds> python3 -I packaging/sbom.py \\
        --metadata <cargo metadata JSON> --lock <Cargo.lock> \\
        --deb-name pezate_<x.y.z>-1.ubuntu<YY.MM>.<N>_amd64.deb \\
        --deb-version <x.y.z>-1~ubuntu<YY.MM>.<N> --deb-sha256 <hex> \\
        --version <x.y.z> --about packaging/about.toml --output <file>

--deb-name is the release asset's file name and --deb-version the
Debian version inside the package. The file name is the one GitHub
release assets use: the Debian version with each "~" written as "."
(GitHub renames asset names with special characters), and nothing but
A-Z a-z 0-9 . _ - in it. The SBOM records that file name as
packageFileName and the Debian version, with its "~", as versionInfo.

The metadata file is the output of
`cargo metadata --format-version 1 --locked --offline` (without
--filter-platform and without --no-deps); this script never runs cargo.

What is listed: the .deb, and every crate reachable from the workspace
members that have a binary target (the ones packaging/build-bins.sh
builds with `cargo build --workspace --bins` and the separate root-run
builds) through normal dependencies, that is, edges of the cargo
metadata `resolve` graph with a dep_kinds entry whose kind is null and
whose target is null or holds on x86_64-unknown-linux-gnu. Dev and
build-only dependencies are not followed. Proc-macro crates reached
through normal edges are listed too: they are not linked into a binary,
but the code they generate is, and listing too much is safer than
listing too little.

Target conditions: a target that is a plain triple matches only
x86_64-unknown-linux-gnu. A cfg(...) expression is evaluated with the
built-in cfg values of that target (below). Anything this evaluator does
not know (a cfg name or key that is not built in, such as a crate's own
custom cfg, or syntax it cannot read) counts as "unknown", and an
unknown condition keeps the edge: such crates are listed, with a package
comment saying that a target condition could not be evaluated.

Licenses: each crate's licenseDeclared is the SPDX expression it
declares (an old-style "MIT/Apache-2.0" is read as "MIT OR
Apache-2.0"), or NOASSERTION when it declares none; such crates are
named on stderr, one line each, so the release log shows them. The
.deb's licenseDeclared is the AND of the expressions of the workspace
members it ships, split into their top-level AND terms, deduplicated
and sorted (a term holding OR is put in parentheses). Each expression
must be satisfiable by the `accepted` list of packaging/about.toml
(--about), the licenses that may satisfy a crate's license expression,
and by ALLOWED_EXCEPTIONS for an exception after WITH: an OR needs at
least one alternative that is (a user may take any one of them), an AND
needs every term, and a WITH needs both its license and its exception.
licenseDeclared keeps the full declared expression, not the alternative
that satisfied it. An expression that cannot be satisfied, or that is
not SPDX license expression syntax, fails the run with no output.

The output depends only on the inputs and SOURCE_DATE_EPOCH (required):
no clock, no host paths (path crates are named, never located), keys
sorted, lists sorted, two-space indentation, a trailing newline.

Written from the SPDX 2.3 specification (document creation, package and
relationship sections, JSON serialization), the package URL (purl)
specification for the cargo type, the SPDX 2.3 license expression
syntax (Annex D), and the cargo metadata documentation
(The Cargo Book, cargo-metadata(1)). Python 3.11 or later (tomllib),
standard library only.
"""

import argparse
import datetime
import json
import os
import re
import sys

TARGET = "x86_64-unknown-linux-gnu"

# The built-in cfg values of x86_64-unknown-linux-gnu, from the Rust
# Reference ("Conditional compilation", set configuration options) and
# the x86_64 baseline (fxsr, sse, sse2). Keys map to the set of values
# that hold; names in CFG_NAMES hold. Every other name or key is unknown.
CFG_VALUES = {
    "target_arch": {"x86_64"},
    "target_os": {"linux"},
    "target_family": {"unix"},
    "target_env": {"gnu"},
    "target_abi": {""},
    "target_vendor": {"unknown"},
    "target_endian": {"little"},
    "target_pointer_width": {"64"},
    "target_has_atomic": {"8", "16", "32", "64", "ptr"},
    "target_feature": {"fxsr", "sse", "sse2"},
    "panic": {"unwind"},
}
CFG_NAMES_TRUE = {"unix"}
# Names that are known not to be set for this target or a release build.
CFG_NAMES_FALSE = {"windows", "test", "debug_assertions", "miri"}

# Registries whose crates are on crates.io.
CRATES_IO_SOURCES = {
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
}

TRUE, FALSE, UNKNOWN = "true", "false", "unknown"

# License exceptions that may follow WITH. packaging/about.toml lists
# licenses only, not exceptions (see the comment above its `accepted`
# list), so the exceptions allowed are kept here.
ALLOWED_EXCEPTIONS = {"LLVM-exception"}

# SPDX 2.3 Annex D: identifiers are letters, digits, "." and "-", with
# an optional "+" ("or later"); the operators are AND, OR and WITH.
LICENSE_ID = re.compile(r"[A-Za-z0-9.+-]+")
OPERATORS = ("AND", "OR", "WITH")


class Fail(Exception):
    """An input error: printed, exit 2."""


def _tokens(text):
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c.isspace():
            i += 1
        elif c in "(),=":
            out.append(c)
            i += 1
        elif c == '"':
            j = text.find('"', i + 1)
            if j < 0:
                raise ValueError("unterminated string")
            out.append(("str", text[i + 1:j]))
            i = j + 1
        else:
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
            if not m:
                raise ValueError("unexpected character")
            out.append(("id", m.group(0)))
            i += len(m.group(0))
    return out


def _eval(tokens, pos):
    """Evaluates one cfg predicate at tokens[pos]; returns (value, pos)."""
    tok = tokens[pos]
    if not (isinstance(tok, tuple) and tok[0] == "id"):
        raise ValueError("expected a name")
    name = tok[1]
    pos += 1
    nxt = tokens[pos] if pos < len(tokens) else None
    if name in ("all", "any", "not") and nxt == "(":
        pos += 1
        args = []
        while tokens[pos] != ")":
            v, pos = _eval(tokens, pos)
            args.append(v)
            if tokens[pos] == ",":
                pos += 1
            elif tokens[pos] != ")":
                raise ValueError("expected , or )")
        pos += 1
        if name == "not":
            if len(args) != 1:
                raise ValueError("not() takes one predicate")
            return {TRUE: FALSE, FALSE: TRUE}.get(args[0], UNKNOWN), pos
        if name == "all":
            if FALSE in args:
                return FALSE, pos
            return (UNKNOWN if UNKNOWN in args else TRUE), pos
        if TRUE in args:
            return TRUE, pos
        return (UNKNOWN if UNKNOWN in args else FALSE), pos
    if nxt == "=":
        val = tokens[pos + 1]
        if not (isinstance(val, tuple) and val[0] == "str"):
            raise ValueError("expected a string")
        pos += 2
        if name not in CFG_VALUES:
            return UNKNOWN, pos
        return (TRUE if val[1] in CFG_VALUES[name] else FALSE), pos
    if name in CFG_NAMES_TRUE:
        return TRUE, pos
    if name in CFG_NAMES_FALSE:
        return FALSE, pos
    return UNKNOWN, pos


def target_holds(target):
    """TRUE, FALSE or UNKNOWN: whether a dep_kinds target applies."""
    if target is None:
        return TRUE
    t = target.strip()
    if t.startswith("cfg(") and t.endswith(")"):
        try:
            tokens = _tokens(t[4:-1])
            value, pos = _eval(tokens, 0)
            if pos != len(tokens):
                return UNKNOWN
            return value
        except (ValueError, IndexError):
            return UNKNOWN
    if re.fullmatch(r"[A-Za-z0-9_.-]+", t):
        return TRUE if t == TARGET else FALSE
    return UNKNOWN


def edge_kind(dep):
    """TRUE when a resolve dep is a normal dependency on the target,
    UNKNOWN when only an unevaluated condition keeps it, else FALSE."""
    if "dep_kinds" not in dep:
        # Cargo before 1.41 wrote no dep_kinds: keep the edge.
        return UNKNOWN
    best = FALSE
    for k in dep["dep_kinds"]:
        if k.get("kind") is not None:
            continue
        v = target_holds(k.get("target"))
        if v == TRUE:
            return TRUE
        if v == UNKNOWN:
            best = UNKNOWN
    return best


def closure(roots, edges, allowed):
    seen = set(roots)
    todo = sorted(roots)
    while todo:
        n = todo.pop()
        for dep, kind in edges.get(n, []):
            if kind in allowed and dep not in seen:
                seen.add(dep)
                todo.append(dep)
    return seen


def spdx_id(name, version):
    return "SPDXRef-crate-" + re.sub(r"[^A-Za-z0-9.-]", "-", f"{name}-{version}")


def purl_escape(s):
    out = []
    for b in s.encode("utf-8"):
        c = chr(b)
        if c.isascii() and (c.isalnum() or c in ".-_~"):
            out.append(c)
        else:
            out.append("%%%02X" % b)
    return "".join(out)


def license_expr(lic):
    if not lic or not lic.strip():
        return "NOASSERTION"
    lic = lic.strip()
    if "/" in lic:
        lic = " OR ".join(p.strip() for p in lic.split("/") if p.strip())
    return lic


def parse_license(expr):
    """Parses an SPDX license expression (SPDX 2.3, Annex D) into a tree:
    ("id", name), ("with", name, exception), ("and", [nodes]) or
    ("or", [nodes]). WITH binds tighter than AND, AND tighter than OR.
    Raises ValueError when the text is not such an expression."""
    tokens = re.findall(r"\(|\)|[^\s()]+", expr)
    for t in tokens:
        if t not in ("(", ")") and t not in OPERATORS and not LICENSE_ID.fullmatch(t):
            raise ValueError(f"unexpected token {t!r}")
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        t = peek()
        if t is None:
            raise ValueError("unexpected end")
        pos += 1
        return t

    def ident():
        t = take()
        if t in ("(", ")") or t in OPERATORS:
            raise ValueError(f"expected an identifier, got {t!r}")
        return t

    def primary():
        if peek() == "(":
            take()
            node = any_of()
            if take() != ")":
                raise ValueError("expected )")
            return node
        name = ident()
        if peek() == "WITH":
            take()
            return ("with", name, ident())
        return ("id", name)

    def joined(op, kind, sub):
        nodes = [sub()]
        while peek() == op:
            take()
            nodes.append(sub())
        return nodes[0] if len(nodes) == 1 else (kind, nodes)

    def all_of():
        return joined("AND", "and", primary)

    def any_of():
        return joined("OR", "or", all_of)

    node = any_of()
    if pos != len(tokens):
        raise ValueError(f"unexpected token {tokens[pos]!r}")
    return node


def satisfiable(node, ok, allowed):
    """Whether a parsed tree can be satisfied using only the licenses in
    `ok` and the exceptions in `allowed` (both lower case): an identifier
    must be in `ok`; a WITH needs both its license and its exception; an
    AND needs every term; an OR needs at least one alternative, since a
    user may take the crate under any one of them."""
    kind = node[0]
    if kind == "id":
        return node[1].lower() in ok
    if kind == "with":
        return node[1].lower() in ok and node[2].lower() in allowed
    if kind == "and":
        return all(satisfiable(n, ok, allowed) for n in node[1])
    return any(satisfiable(n, ok, allowed) for n in node[1])


def render_license(node):
    if node[0] == "id":
        return node[1]
    if node[0] == "with":
        return f"{node[1]} WITH {node[2]}"
    if node[0] == "or":
        return " OR ".join(render_license(n) for n in node[1])
    return " AND ".join(
        f"({render_license(n)})" if n[0] == "or" else render_license(n)
        for n in node[1]
    )


def and_terms(node):
    """The top-level AND terms of a parsed tree, as text; a term that
    holds OR is in parentheses."""
    nodes = node[1] if node[0] == "and" else [node]
    return [f"({render_license(n)})" if n[0] == "or" else render_license(n) for n in nodes]


def check_license(name, version, expr, accepted):
    """Parses a crate's licenseDeclared and checks that it can be
    satisfied by `accepted` and ALLOWED_EXCEPTIONS (identifiers compared
    case-insensitively, as SPDX matches them): at least one alternative
    of an OR, and every term of an AND. Returns the tree."""
    try:
        node = parse_license(expr)
    except ValueError as e:
        raise Fail(f"{name} {version}: license {expr!r} is not an SPDX expression: {e}")
    ok = {a.lower() for a in accepted}
    allowed = {e.lower() for e in ALLOWED_EXCEPTIONS}
    if not satisfiable(node, ok, allowed):
        raise Fail(
            f"{name} {version}: license {expr!r}: no alternative is fully in "
            "the accepted list of packaging/about.toml (exceptions after WITH: "
            "ALLOWED_EXCEPTIONS of packaging/sbom.py)"
        )
    return node


def read_accepted(about):
    acc = about.get("accepted")
    if not isinstance(acc, list) or not acc or not all(isinstance(a, str) for a in acc):
        raise Fail("the about.toml file has no `accepted` list of license identifiers")
    return acc


def created_time():
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None or not re.fullmatch(r"[0-9]+", raw):
        raise Fail("SOURCE_DATE_EPOCH must be set to a whole number of seconds")
    t = datetime.datetime.fromtimestamp(int(raw), tz=datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def lock_checksums(lock):
    out = {}
    for p in lock.get("package", []):
        if "checksum" in p and "source" in p:
            out[(p["name"], p["version"], p["source"])] = p["checksum"]
    return out


def build(meta, lock, deb_name, deb_version, deb_sha256, version, created, accepted):
    """Returns (document, notes); notes are lines for stderr."""
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise Fail(f"version must be X.Y.Z, got {version!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", deb_sha256):
        raise Fail("the .deb sha256 must be 64 lower-case hex digits")
    if not re.fullmatch(r"[0-9A-Za-z.+~-]+", deb_version):
        raise Fail(f"unexpected Debian version {deb_version!r}")
    m = re.fullmatch(r"pezate_([0-9A-Za-z.-]+)_([a-z0-9]+)\.deb", deb_name)
    if not m:
        raise Fail(f"unexpected .deb file name {deb_name!r}")
    if m.group(1) != deb_version.replace("~", "."):
        raise Fail(
            f".deb file name {deb_name!r} does not match the Debian version "
            f"{deb_version!r} with each '~' written as '.'"
        )
    if meta.get("resolve") is None:
        raise Fail("the cargo metadata has no resolve graph (made with --no-deps?)")

    packages = {p["id"]: p for p in meta["packages"]}
    members = set(meta["workspace_members"])
    edges = {}
    for node in meta["resolve"]["nodes"]:
        edges[node["id"]] = [(d["pkg"], edge_kind(d)) for d in node.get("deps", [])]

    roots = {
        i for i in members
        if any("bin" in t.get("kind", []) for t in packages[i].get("targets", []))
    }
    if not roots:
        raise Fail("no workspace member has a binary target")
    certain = closure(roots, edges, {TRUE})
    listed = closure(roots, edges, {TRUE, UNKNOWN})

    checksums = lock_checksums(lock)
    ids = {}
    out_packages = []
    notes = []
    deb_terms = set()
    for pid in sorted(listed):
        p = packages[pid]
        sid = spdx_id(p["name"], p["version"])
        if sid in ids.values():
            raise Fail(f"two crates named {p['name']} {p['version']}")
        ids[pid] = sid
        source = p.get("source")
        pkg = {
            "SPDXID": sid,
            "name": p["name"],
            "versionInfo": p["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": license_expr(p.get("license")),
            "copyrightText": "NOASSERTION",
            "supplier": "NOASSERTION",
            "primaryPackagePurpose": "APPLICATION" if pid in roots else "LIBRARY",
        }
        if source in CRATES_IO_SOURCES:
            pkg["downloadLocation"] = (
                f"https://crates.io/api/v1/crates/{p['name']}/{p['version']}/download"
            )
            pkg["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator":
                    f"pkg:cargo/{purl_escape(p['name'])}@{purl_escape(p['version'])}",
            }]
            sum_ = checksums.get((p["name"], p["version"], source))
            if sum_ is None:
                raise Fail(f"Cargo.lock has no checksum for {p['name']} {p['version']}")
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": sum_}]
        if pid not in certain:
            pkg["comment"] = (
                "Listed because a target condition on the way to it could "
                f"not be evaluated for {TARGET}; it may not be built."
            )
        lic = pkg["licenseDeclared"]
        if lic == "NOASSERTION":
            if pid in members:
                raise Fail(f"workspace member {p['name']} declares no license")
            notes.append(
                f"no license declared: {p['name']} {p['version']}; see THIRD_PARTY_NOTICES"
            )
        else:
            node = check_license(p["name"], p["version"], lic, accepted)
            if pid in members:
                deb_terms.update(and_terms(node))
        out_packages.append(pkg)

    deb_id = "SPDXRef-Package-deb"
    out_packages.append({
        "SPDXID": deb_id,
        "name": "pezate",
        "versionInfo": deb_version,
        "packageFileName": deb_name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "checksums": [{"algorithm": "SHA256", "checksumValue": deb_sha256}],
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": " AND ".join(sorted(deb_terms)),
        "copyrightText": "NOASSERTION",
        "supplier": "NOASSERTION",
        "originator": "NOASSERTION",
        "primaryPackagePurpose": "INSTALL",
    })
    out_packages.sort(key=lambda x: x["SPDXID"])

    rels = {("SPDXRef-DOCUMENT", "DESCRIBES", deb_id)}
    for pid in roots:
        rels.add((deb_id, "CONTAINS", ids[pid]))
    for pid in listed:
        for dep, kind in edges.get(pid, []):
            if kind != FALSE and dep in listed:
                rels.add((ids[pid], "DEPENDS_ON", ids[dep]))
    relationships = [
        {"spdxElementId": a, "relationshipType": r, "relatedSpdxElement": b}
        for a, r, b in sorted(rels)
    ]

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"pezate-{version}",
        "documentNamespace":
            f"https://github.com/pezate/pezate/spdx/{version}-{deb_sha256}",
        "creationInfo": {"created": created, "creators": ["Tool: pezate-sbom"]},
        "packages": out_packages,
        "relationships": relationships,
    }
    return doc, sorted(notes)


def main(argv):
    ap = argparse.ArgumentParser(description="Write the SPDX 2.3 JSON SBOM of the .deb.")
    ap.add_argument("--metadata", required=True)
    ap.add_argument("--lock", required=True)
    ap.add_argument("--deb-name", required=True)
    ap.add_argument("--deb-version", required=True)
    ap.add_argument("--deb-sha256", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--about", required=True, help="packaging/about.toml")
    ap.add_argument("--output", required=True)
    a = ap.parse_args(argv)
    if sys.version_info < (3, 11):
        print("sbom.py needs Python 3.11 or later (tomllib)", file=sys.stderr)
        return 2
    import tomllib

    try:
        created = created_time()
        with open(a.metadata, "rb") as f:
            meta = json.load(f)
        with open(a.lock, "rb") as f:
            lock = tomllib.load(f)
        with open(a.about, "rb") as f:
            accepted = read_accepted(tomllib.load(f))
        doc, notes = build(
            meta, lock, a.deb_name, a.deb_version, a.deb_sha256, a.version, created,
            accepted,
        )
    except Fail as e:
        print(f"sbom.py: {e}", file=sys.stderr)
        return 2
    for line in notes:
        print(f"sbom.py: {line}", file=sys.stderr)
    tmp = a.output + ".tmp"
    with open(tmp, "w", encoding="ascii", newline="\n") as f:
        json.dump(doc, f, sort_keys=True, indent=2, ensure_ascii=True)
        f.write("\n")
    os.replace(tmp, a.output)
    n = sum(1 for p in doc["packages"] if p["SPDXID"].startswith("SPDXRef-crate-"))
    print(f"sbom.py: {a.output}: {n} crates", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
