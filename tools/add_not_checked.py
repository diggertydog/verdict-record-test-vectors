"""Carry the test records of this repository from -05 to -06 (18 Dec 2026).

-06 Section 2.2 makes not_checked a required member. A record written to -05 has no such member, so a -06 checker
refuses it at Section 2.2. This tool adds "not_checked": [] to each test record that Sencor built, and nothing else.
The empty list states, for a test record, that its issuer names nothing that it left unchecked.

What it changes, and only this:
  * a record in canonical form (it parses and re-serializes to the same bytes) that is a JSON object: the case's
    own record, and each evidence item that has the member v. It adds the member and writes the record canonically.
  * every digest that named a changed record, wherever it appears in the case file as a 64-digit hex string: an
    evidence entry, supersedes, body.claim.ref, record_sha256, a test container's record_sha256, and the text of
    other items. A changed item changes its own digest, so the tool repeats until no digest changes.
What it leaves alone:
  * a record that is not in canonical form. Such a record breaks Section 2.1, which a checker applies first, so its
    answer does not change.
  * a record that already has not_checked.
  * the expected answers and their commitments. The answers name no digest, so a record carried this way keeps its
    answer. tools/compare_answers.py shows that it does, case by case, for every set the seal tool reads, the blind
    cases included.
  * files written by another party (contributions/). See --out for a derived copy.

Usage: python3 tools/add_not_checked.py <file or glob> ...     rewrite in place
       python3 tools/add_not_checked.py --out <dir> <files>      write rewritten copies to <dir>
"""
import base64
import glob
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vrcheck  # noqa: E402

HEX64 = re.compile(rb"[0-9a-f]{64}")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def migrate_bytes(b, is_main):
    """The record with not_checked added, or None where the rule above leaves it alone."""
    try:
        o = vrcheck.parse_record(b)
    except Exception:  # noqa: BLE001 - any refusal under Section 2.1 leaves the bytes as they are
        return None
    if not isinstance(o, dict) or "not_checked" in o:
        return None
    if not is_main and "v" not in o:
        return None
    o["not_checked"] = []
    return vrcheck.canonical(o)


def replace_digests(b, dmap):
    return HEX64.sub(lambda m: dmap.get(m.group(0).decode(), m.group(0).decode()).encode(), b)


def blobs(case):
    yield ("main", case["record_b64"])
    for it in case.get("evidence_items", []):
        yield ("item", it["b64"])


def carry(cases):
    """cases: {path: dict}. Returns ({path: new dict}, digest map old->new)."""
    dmap = {}
    while True:
        new_map = {}
        for v in cases.values():
            for role, b64 in blobs(v):
                b = base64.b64decode(b64)
                nb = replace_digests(b, dmap)
                m = migrate_bytes(nb, role == "main")
                nb = m if m is not None else nb
                if nb != b:
                    new_map[sha(b)] = sha(nb)
        if new_map == dmap:
            break
        dmap = new_map
    out = {}
    for p, v in cases.items():
        w = json.loads(json.dumps(v))
        b = base64.b64decode(w["record_b64"])
        nb = replace_digests(b, dmap)
        m = migrate_bytes(nb, True)
        w["record_b64"] = base64.b64encode(m if m is not None else nb).decode()
        for it in w.get("evidence_items", []):
            ib = replace_digests(base64.b64decode(it["b64"]), dmap)
            im = migrate_bytes(ib, False)
            it["b64"] = base64.b64encode(im if im is not None else ib).decode()

        def sub(x, key=None):
            if isinstance(x, dict):
                return {k: (x[k] if k in ("record_b64", "b64", "answer_commitment") else sub(x[k], k)) for k in x}
            if isinstance(x, list):
                return [sub(y) for y in x]
            if isinstance(x, str):
                return re.sub(r"[0-9a-f]{64}", lambda mm: dmap.get(mm.group(0), mm.group(0)), x)
            return x
        w = sub(w)
        if "record_sha256" in w:
            w["record_sha256"] = sha(base64.b64decode(w["record_b64"]))
        out[p] = w
    return out, dmap


def layout(raw, v):
    """The JSON layout of a case file, so that a rewritten file differs only where its values do."""
    for indent in (2, 1, 4, None):
        for ea in (False, True):
            for nl in ("\n", ""):
                if (json.dumps(v, ensure_ascii=ea, indent=indent) + nl).encode("utf-8") == raw:
                    return indent, ea, nl
    raise SystemExit("layout of a case file not recognised; nothing written")


def main(argv):
    out_dir = None
    if argv and argv[0] == "--out":
        out_dir, argv = argv[1], argv[2:]
    paths = []
    for a in argv:
        paths += sorted(glob.glob(a)) or [a]
    cases = {}
    for p in paths:
        v = json.load(open(p, encoding="utf-8"))
        if isinstance(v, dict) and "record_b64" in v:
            cases[p] = v
    new, dmap = carry(cases)
    changed = 0
    for p, w in new.items():
        if w == cases[p]:
            continue
        changed += 1
        dst = os.path.join(out_dir, os.path.basename(p)) if out_dir else p
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        raw = open(p, "rb").read()
        indent, ea, nl = layout(raw, cases[p])
        with open(dst, "w", encoding="utf-8") as f:
            f.write(json.dumps(w, ensure_ascii=ea, indent=indent) + nl)
    print("cases read %d, cases changed %d, digests carried %d" % (len(cases), changed, len(dmap)))


if __name__ == "__main__":
    main(sys.argv[1:])
