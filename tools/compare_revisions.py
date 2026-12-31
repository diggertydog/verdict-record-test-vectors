"""Does -07 keep every result that -06 fixes? Runs both reference checkers over every case.

  python3 tools/compare_revisions.py

revisions/vrcheck_06.py is the reference checker of -06, unchanged (its SHA-256 is below). Each case that this repository
held before -07 is checked by both. A difference in the state, in a step, in the named step, in the number of entries not
relied on, or in the retractions is a changed result, and the exit status is then 1. Section 7.1 of -07 changes some results on purpose, and BY_7_1 names those cases. The cases added for -07 (h32 on, the j cases, the blind cases w, x and y, and the examples of agent-authority-02)
test places where the text of -06 allowed two results, or rules added for -07. The tool lists the ones where the checker
of -06 took the other result. CORRECTED names a case whose published answer did not follow the text of -06: the text gives one
result under both revisions, and the checker of -06 gives another.
"""
import hashlib
import importlib.util
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import answer_seal as S  # noqa: E402
import vrcheck as NEW  # noqa: E402

SHA = "8abe0ae07688b700b3bd7847eb64958815aece8028b061ea1aa19d87e8710661"
CORRECTED = {"r14-walk-stops-at-container"}            # README.md, "A corrected answer"
# Section 7.1 of -07 says when a checker relies on a retraction. Only these two members of the report on retractions can be compared,
# because -07 has no walk. For the cases below, a record that -06 releases is held, or the report on retractions differs.
BY_7_1 = {"r11", "r19", "r20", "r26", "r28", "r29", "r31", "r39", "r51", "r55", "r60", "r64", "r67"}
FIELDS = ("state", "steps", "named", "not_relied_on", "retractions", "differs_without_retraction")


def old_checker():
    p = os.path.join(ROOT, "revisions", "vrcheck_06.py")
    if hashlib.sha256(open(p, "rb").read()).hexdigest() != SHA:
        raise SystemExit("revisions/vrcheck_06.py is not the checker of -06")
    spec = importlib.util.spec_from_file_location("vrcheck_06", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.HERE, m.TEST_SUITE = ROOT, NEW.TEST_SUITE          # it stands one folder lower than it did
    return m


def answer(m, v):
    try:
        a = S.answer_of(m.run_vector(v), FIELDS)
        if a["retractions"]:
            a["retractions"] = sorted((x["state"], x["relied_on"]) for x in a["retractions"])
        return a
    except Exception as x:  # noqa: BLE001
        return "stops with " + type(x).__name__


def main():
    old, same, changed, new, other, fixed, changed_by_section_7_1 = old_checker(), 0, [], 0, [], [], []
    for set_name, p, member, moved in S.cases():
        v, why = S.with_fetched(json.load(open(p, encoding="utf-8")))
        if v is None:
            print("not run:", os.path.relpath(p, ROOT), why)
            continue
        added = re.match(r"h(3[2-9]|[4-9][0-9])-|j[0-9][0-9]-|[wxy][0-9]{3}$", v["name"]) is not None or "agent-authority-02" in p
        a, b = ("has no policy_b64" if "policy_b64" in v else answer(old, v)), answer(NEW, v)
        if added:
            new += 1
            if a != b:
                other.append((v["name"], a if isinstance(a, str) else {k: a[k] for k in a if a[k] != b[k]}))
        elif v["name"] in CORRECTED and a != b:
            fixed.append((v["name"], a, b))
        elif v["name"][:3] in BY_7_1 and a != b and (a["state"], b["state"]) in (("released", "held"), ("held", "held"), ("released", "released")):
            changed_by_section_7_1.append((v["name"], a["state"], b["state"]))
        elif a == b:
            same += 1
        else:
            changed.append((v["name"], a, b))
    for x in changed:
        print("CHANGED", *x)
    for x in fixed:
        print("CORRECTED", *x)
    for x in changed_by_section_7_1:
        print("BY SECTION 7.1 OF -07", *x)
    print("cases held before -07: %d, same result %d, changed by Section 7.1: %d (state %d), other changes %d, corrected by the text of -06 %d"
          % (same + len(changed) + len(fixed) + len(changed_by_section_7_1), same, len(changed_by_section_7_1), sum(x[1] != x[2] for x in changed_by_section_7_1), len(changed), len(fixed)))
    print("cases added for -07: %d, where the checker of -06 gives another result: %d" % (new, len(other)))
    for x in other:
        print("  ", *x)
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main())
