"""Run the reference checker on the six cases of Laurent Lemonnier and compare with his expected.json.

    python3 tools/run_late_response.py            # exit 0 when all six agree and his files are as he sent them
    python3 tools/run_late_response.py --write    # also write contributions/lemonnier-late-response-05/reference-run.json

His records state "verdict-record/1", the value of v in -05, and his target is -05. So the checker runs with that
earlier revision held (-06 Section 4.5). The rule is held/response_closes_attempt.py: Sencor's own module, written
after we read his. The section "The rule" of his README states the same rule. His own module and his generator are kept as he sent them. This script does not run
them. The comparison takes the three fields that his expected.json lists: state, named and steps.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import run_all  # noqa: E402
import vrcheck  # noqa: E402

DIR = os.path.join(ROOT, "contributions", "lemonnier-late-response-05")
HELD = ["verdict-record/1"]
RULE = os.path.join(ROOT, "held", "response_closes_attempt.py")


def compare(as_06=False):
    """One row for each case. as_06: hold no earlier revision, so each record is refused before any step."""
    want = json.load(open(os.path.join(DIR, "expected.json"), encoding="utf-8"))
    rows = {}
    for name, e in sorted(want["answers"].items()):
        v = json.load(open(os.path.join(DIR, "vectors", name + ".json"), encoding="utf-8"))
        v["revisions_held"] = [] if as_06 else HELD
        got = vrcheck.run_vector(v, [RULE])
        mine = {"state": got["state"], "named": run_all.got_named(got), "steps": got.get("steps")}
        rows[name] = {"matches_expected_json": all(mine[k] == e[k] for k in want["fields"]), "reference_checker": mine}
    return rows


def changed_files():
    """The files of his package that differ from his own list of SHA-256 values."""
    bad = []
    for line in open(os.path.join(DIR, "SHA256SUMS"), encoding="utf-8"):
        want, name = line.split()
        if hashlib.sha256(open(os.path.join(DIR, name), "rb").read()).hexdigest() != want:
            bad.append(name)
    return bad


if __name__ == "__main__":
    rows, bad = compare(), changed_files()
    n = sum(r["matches_expected_json"] for r in rows.values())
    print("late-response cases %d, agreeing with his expected.json %d; files that differ from his SHA256SUMS %d"
          % (len(rows), n, len(bad)))
    if "--write" in sys.argv:
        with open(os.path.join(DIR, "reference-run.json"), "w", encoding="utf-8") as f:
            json.dump({"cases": rows, "fields": ["state", "named", "steps"], "revisions_held": HELD,
                       "rule_module": "held/response_closes_attempt.py"}, f, indent=1, sort_keys=True)
            f.write("\n")
    sys.exit(0 if n == len(rows) == 6 and not bad else 1)
