"""Carry the test records of this repository to the value "verdict-record/2" (18 Dec 2026).

-06 Section 2.2 defines the value "verdict-record/2" for the member v. A record written to -05 or earlier has
"verdict-record/1", so a -06 checker refuses it at Section 2.2. The format name of a verdict record cited as evidence
is the same string. This tool is the sibling of tools/add_not_checked.py and works the same way.

What it changes, and only this:
  * a record in canonical form that is a JSON object (the case's own record, and each evidence item that has the
    member v): v "verdict-record/1" becomes "verdict-record/2", and each evidence entry whose format is
    "verdict-record/1" names "verdict-record/2". The record is written canonically.
  * every digest that named a changed record, wherever it appears in the case file, as add_not_checked.py does.
  * the string "verdict-record/1" in the other values of a case file (the policy's formats, the description,
    decided_by), and policy_sha256, which is the digest of the policy's canonical form.
What it leaves alone:
  * a record that is not in canonical form: Section 2.1 refuses it first, so its answer does not change.
  * a record whose v has another value, such as g26's.
  * the expected answers and their commitments. tools/compare_answers.py shows, case by case, that no answer changes.
  * files written by another party. Run it on the same files as add_not_checked.py.

Usage: python3 tools/carry_v2.py <file or glob> ...
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vrcheck  # noqa: E402
import tools.add_not_checked as anc  # noqa: E402

OLD, NEW = "verdict-record/1", "verdict-record/2"


def migrate_bytes(b, is_main):
    try:
        o = vrcheck.parse_record(b)
    except Exception:  # noqa: BLE001 - a record Section 2.1 refuses is left as it is
        return None
    if not isinstance(o, dict):
        return None
    if not is_main and "v" not in o:
        return None
    changed = False
    if o.get("v") == OLD:
        o["v"] = NEW
        changed = True
    ev = o.get("evidence")
    for e in (ev if isinstance(ev, list) else []):
        if isinstance(e, dict) and e.get("format") == OLD:
            e["format"] = NEW
            changed = True
    return vrcheck.canonical(o) if changed else None


def main(argv):
    anc.migrate_bytes = migrate_bytes          # the carrying machinery of add_not_checked.py, with this transform
    paths = []
    for a in argv:
        paths += sorted(glob.glob(a)) or [a]
    cases = {}
    for p in paths:
        v = json.load(open(p, encoding="utf-8"))
        if isinstance(v, dict) and "record_b64" in v:
            cases[p] = v
    new, dmap = anc.carry(cases)
    changed = 0
    for p, w in new.items():

        def sub(x, key=None):
            if isinstance(x, dict):
                return {k: (x[k] if k in ("record_b64", "b64", "answer_commitment") else sub(x[k], k)) for k in x}
            if isinstance(x, list):
                return [sub(y) for y in x]
            if isinstance(x, str):
                return x.replace(OLD, NEW)
            return x
        w = sub(w)
        if w.get("policy") != cases[p].get("policy") and "policy_sha256" in w:
            w["policy_sha256"] = vrcheck.sha256hex(vrcheck.canonical(w["policy"]))
        if w == cases[p]:
            continue
        changed += 1
        raw = open(p, "rb").read()
        indent, ea, nl = anc.layout(raw, cases[p])
        with open(p, "w", encoding="utf-8") as f:
            f.write(json.dumps(w, ensure_ascii=ea, indent=indent) + nl)
    print("cases read %d, cases changed %d, digests carried %d" % (len(cases), changed, len(dmap)))


if __name__ == "__main__":
    main(sys.argv[1:])
