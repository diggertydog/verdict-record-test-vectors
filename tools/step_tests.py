"""step-tests.json is the one source of the ordered tests of Section 4.3. This tool checks what rests on it.

  python3 tools/step_tests.py check [--draft <xml>]   each test and sentence names a case that exists and names it
        back (or says why no case can run); each result word agrees with the text; the checker has one function for each
        test; with a draft, each sentence stands in it, and the tests of a list stand in the order of the file
  python3 tools/step_tests.py break                          change the lists on purpose, one change at a time, and run
        the cases. Each change must make at least one case give another answer. Changes nothing on disk.

The changes: flip the result of a test; remove a test; swap a test with its neighbour. A swap of two tests with one
result changes the reason and never the result, so the tool counts it apart and asks no case for it.
Exit status 0 when every check holds.
"""
import argparse
import copy
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import vrcheck as V  # noqa: E402


def words(path):
    import run_all
    return run_all.draft_text(path)


def cases():
    out = {}
    for p in glob.glob(os.path.join(ROOT, "[a-hjr][0-9][0-9]-*.json")):
        v = json.load(open(p, encoding="utf-8"))
        out[v["name"]] = v
    return out


def check(draft):
    src, have, bad, no_case = V.STEP_TESTS, cases(), [], 0
    text = words(draft) if draft else None
    fn = {"entry": V.ENTRY_TESTS, "input": V.INPUT_TESTS}
    for lst in src["lists"]:
        at = text.find(lst["lead"]) if text else 0
        if at < 0:
            bad.append("not in the draft: " + lst["lead"])
        if lst["id"] in fn and set(fn[lst["id"]]) != {t["id"] for t in lst["tests"]}:
            bad.append("the checker and the list %s hold different tests" % lst["id"])
        for t in lst["tests"]:
            if not t["text"].endswith(": %s." % t["result"]):
                bad.append("the text and the result differ: " + t["text"])
            if text and at >= 0:
                n = text.find(t["text"], at)
                if n < 0:
                    bad.append("not in the draft in this order: " + t["text"])
                else:
                    at = n
    for x in [t for lst in src["lists"] for t in lst["tests"]] + src["sentences"]:
        if text and x["text"] not in text:
            bad.append("not in the draft: " + x["text"])
        if x.get("no_case"):
            no_case += 1
            continue
        if x.get("tested_by"):            # a case that this sentence decides, and that names another sentence of the draft
            bad += ["no such case: " + c for c in x["tested_by"] if c not in have]
            continue
        if not x.get("cases"):
            bad.append("no case and no reason: " + x["text"])
        for c in x.get("cases", ()):
            if c not in have:
                bad.append("no such case: " + c)
        if not any(have.get(c, {}).get("decided_by") == x["text"] for c in x.get("cases", ())):
            bad.append("no case names this sentence in decided_by: " + x["text"])
    n = sum(len(x["tests"]) for x in src["lists"])
    print("ordered tests %d, sentences %d, with no case %d, faults %d" % (n, len(src["sentences"]), no_case, len(bad)))
    for b in bad:
        print("  " + b)
    return not bad


def answer(v):
    o = V.run_vector(v)
    return json.dumps([o["state"], o["steps"], o.get("named"), len(o.get("not_relied_on") or ()), o.get("retractions")],
                      sort_keys=True)


def brk():
    good = copy.deepcopy(V.STEP_TESTS)
    run = {n: v for n, v in cases().items() if "e" != n[0]}
    before = {n: answer(v) for n, v in run.items()}
    asked = seen = same = never = 0
    missed = []
    for li, lst in enumerate(good["lists"]):
        if lst["id"] not in ("entry", "input"):
            continue
        k = len(lst["tests"])
        edits = [("flip", i) for i in range(k)] + [("remove", i) for i in range(k)] + [("swap", i) for i in range(k - 1)]
        for what, i in edits:
            src = copy.deepcopy(good)
            ts = src["lists"][li]["tests"]
            label = "%s %s" % (what, ts[i]["id"])
            if what == "flip":
                ts[i]["result"] = "FAIL" if ts[i]["result"] == "NOT RUN" else "NOT RUN"
            elif what == "remove":
                del ts[i]
            else:
                label += " / " + ts[i + 1]["id"]
                if ts[i]["result"] == ts[i + 1]["result"]:
                    same += 1
                    continue
                if any({a, b} == {ts[i]["id"], ts[i + 1]["id"]} for a, b, _ in lst.get("never_both", ())):
                    never += 1
                    continue
                ts[i], ts[i + 1] = ts[i + 1], ts[i]
            V.STEP_TESTS = src
            asked += 1
            hit = []
            for n, v in run.items():
                try:
                    a = answer(v)
                except Exception as x:  # noqa: BLE001  a broken list can break the checker; that is a visible failure
                    a = type(x).__name__
                if a != before[n]:
                    hit.append(n)
            seen += bool(hit)
            print("%-60s %3d case(s) fail%s" % (label, len(hit), ", such as " + sorted(hit)[-1] if hit else "  MISSED"))
            if not hit:
                missed.append(label)
    V.STEP_TESTS = good
    print("changes made %d, seen by a case %d, missed %d; swaps of two tests with one result %d, of two tests "
          "that no input meets together %d" % (asked, seen, len(missed), same, never))
    return not missed


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["check", "break"])
    ap.add_argument("--draft")
    a = ap.parse_args()
    sys.exit(0 if (check(a.draft) if a.what == "check" else brk()) else 1)
