"""Runs the proposal cases through the reference checker and compares each with expected_under_03.

Run from the repository root:  python3 proposals/run.py [--draft <draft xml>]  (-03 as posted: drafts/draft-wright-verdict-record-03.xml)
A disagreement is printed as DIFFERS and is itself a finding, not something to fix by editing the expected value.
With --draft, each case's expected_under_03.decided_by sentence must occur in the draft's text, as in run_all.py.
(Until 26 Nov 2026 this compared with expected_under_02, which each case still carries as history.)
From 30 Nov 2026 each case publishes its answer only as a commitment (README, "Answers as commitments"):
expected_under_03 and expected_under_02 are in the reveal file Sencor publishes after a run. Give it with
--reveal <file> to compare as before; --draft needs it, because decided_by is part of the sealed answer. Without it
this prints the reference checker's result and compares nothing. The reports are written to --out <file> only:
results-reference-checker.json no longer holds them, because they are the answers.
"""
import base64, glob, hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vrcheck

here = os.path.dirname(os.path.abspath(__file__))
draft = None
reveal = None
if "--reveal" in sys.argv:
    reveal = json.load(open(sys.argv[sys.argv.index("--reveal") + 1], encoding="utf-8"))["cases"]
if "--draft" in sys.argv and reveal is None:
    sys.exit("--draft needs --reveal: decided_by is part of the sealed answer")
if "--draft" in sys.argv:
    import run_all
    draft = run_all.draft_text(sys.argv[sys.argv.index("--draft") + 1])
out = {}
for path in sorted(glob.glob(os.path.join(here, "p[0-9][0-9]-*.json"))):
    v = json.load(open(path, encoding="utf-8"))
    if "evidence_fetch" in v:
        # The items are too large to embed: fetch each from its URL into P08_EVIDENCE (default proposals/p08-evidence)
        # and they are handed over by digest. Without them the case is not run.
        d = os.environ.get("P08_EVIDENCE", os.path.join(here, "p08-evidence"))
        held_items = []
        for f in v["evidence_fetch"]:
            p = os.path.join(d, f["url"].rsplit("/", 1)[1])
            if os.path.exists(p):
                b = open(p, "rb").read()
                if hashlib.sha256(b).hexdigest() == f["sha256"]:
                    held_items.append({"b64": base64.b64encode(b).decode()})
        if len(held_items) != len(v["evidence_fetch"]):
            out[v["name"]] = {"reference_checker": "NOT RUN: evidence_fetch items not present in " + d}
            print("NOT RUN", v["name"], "(fetch evidence_fetch items into %s)" % d)
            continue
        v = dict(v, evidence_items=v.get("evidence_items", []) + held_items)
    got = vrcheck.run_vector(v)
    exp = None if reveal is None else reveal[v["name"]]["plain"]["expected_under_03"]
    same = None if exp is None else (got["state"] == exp["state"] and got["steps"] == exp["steps"])
    if draft is not None and exp["decided_by"] not in draft:
        print("NOT IN DRAFT", v["name"], repr(exp["decided_by"]))
        same = False
    got.pop("held", None)
    out[v["name"]] = {"reference_checker": got, "agrees_with_expected_under_03": same}
    print({None: "RAN    ", True: "AGREES ", False: "DIFFERS"}[same], v["name"], got["state"], got["steps"], got["reasons"])
if "--out" in sys.argv:
    with open(sys.argv[sys.argv.index("--out") + 1], "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
        f.write("\n")
