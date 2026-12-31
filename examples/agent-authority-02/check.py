"""Runs the reference checker (vrcheck.py) on every case of the agent-authority-02 example, with the held module
held/agent_authority_02.py, and prints one line per case: the state, what the check names, the re-run result, and the
reason the report gives for any step that did not PASS.

    python3 check.py [--blind] [--reveal <reveal file>] [--text <draft-wright-agent-authority-record-02.txt>]

With --blind, it runs the cases of blind/ in place of the cases of cases/.
With --text, each case's decided_by sentence must occur in that text (white space collapsed), and the text's SHA-256
must equal the one the cases were built for (held/source.json).

With --reveal (the file Sencor publishes after a run; README, "Answers as commitments"), each case's answer is
compared with the revealed plain answer. Without it, a case that still carries a plain `expected` is compared with
that. A case whose answer differs is printed as DIFFERS. That is a finding about the rule or the case, not something
to fix by editing either. Needs Python 3 and the `cryptography` package.
"""
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import vrcheck as V  # noqa: E402

REVEAL = (json.load(open(sys.argv[sys.argv.index("--reveal") + 1], encoding="utf-8"))["cases"]
          if "--reveal" in sys.argv else None)


TEXT = None
if "--text" in sys.argv:
    import hashlib
    _b = open(sys.argv[sys.argv.index("--text") + 1], "rb").read()
    _src = json.load(open(os.path.join(HERE, "held", "source.json"), encoding="utf-8"))
    if hashlib.sha256(_b).hexdigest() != _src["text_sha256"]:
        sys.exit("the text is not the one the cases were built for (held/source.json)")
    _t = re.sub(r"\n+Wright +Expires[^\n]*\n\f?\n*Internet-Draft[^\n]*\n", "\n", _b.decode("utf-8"))      # without the lines between two pages
    TEXT = " ".join(_t.split())


def named(rep):
    n = rep.get("named_step")
    return "PASS" if n is None else "%s at step %s" % (rep["steps"][n], n)


def main():
    rows, differ = [], []
    for p in sorted(glob.glob(os.path.join(HERE, "blind" if "--blind" in sys.argv else "cases", "*.json"))):
        v = json.load(open(p, encoding="utf-8"))
        rep = V.run_vector(v)
        # The sealed answer covers state and named; the reveal's plain answer adds the rule's result, compared too.
        exp = ((REVEAL[v["name"]].get("plain", {}).get("expected") or REVEAL[v["name"]]["answer"])
               if REVEAL and v["name"] in REVEAL else v.get("expected"))
        exp = None if exp is None else {k: x for k, x in exp.items() if k != "role"}
        if TEXT is not None and "decided_by" in v and " ".join(v["decided_by"].split()) not in TEXT:
            differ.append(v["name"] + " (decided_by not in the text)")
        got = {"state": rep["state"], "named": named(rep), "result": rep.get("re_run_result")}
        same = None if exp is None else all(got[k] == exp[k] for k in exp)
        if same is False:
            differ.append(v["name"])
        why = "; ".join("step %s: %s" % (k, r) for k, r in sorted(rep.get("reasons", {}).items()))
        rows.append((v["name"], got["state"], got["named"], rep.get("re_run_result"),
                     "sealed" if exp is None else ("matches" if same else "DIFFERS"), why))
    print("cases %d, matching %d, differing %d, not compared %d" % (
        len(rows), sum(r[4] == "matches" for r in rows), len(differ), sum(r[4] == "sealed" for r in rows)))
    for r in rows:
        print("%-42s %-8s %-18s re-run %-18s %s%s" % (r[0], r[1], r[2], json.dumps(r[3]), r[4],
                                                       ("  | " + r[5]) if r[5] else ""))
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
