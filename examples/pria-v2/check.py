"""Checks the PRIA V2 example two ways and compares them, case by case.

1. Our reference checker (vrcheck.py, draft-wright-verdict-record-03) over each case in cases/.
2. Laurent Lemonnier's own replay (his code, his fixture), if given:  --laurent <path to adapters/pria_reference.py
   in a checkout of Laurent-Lemonnier/agent-evidence-matrix at 45fe4b1e2> and --statement <statement.cose>.
   His replay needs the cbor2 package. Sencor did not write it.

    python3 check.py [--laurent ../agent-evidence-matrix/adapters/pria_reference.py --statement statement.cose]

A disagreement is printed first and is itself a result.
"""
import base64, glob, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import vrcheck as V  # noqa: E402
# From 30 Nov 2026 a case publishes its answer only as a commitment (README, "Answers as commitments"). The plain
# answer is in the reveal file Sencor publishes after a run: give it with --reveal <file>. Without it, "expected" reads
# "sealed" and no case is compared.
REVEAL = (json.load(open(sys.argv[sys.argv.index("--reveal") + 1], encoding="utf-8"))["cases"]
          if "--reveal" in sys.argv else None)


def EXPECTED(v):
    return "sealed" if REVEAL is None else REVEAL[v["name"]]["plain"]["expected"]["state"]



ours = {}
for p in sorted(glob.glob(os.path.join(HERE, "cases", "*.json"))):
    v = json.load(open(p))
    rep = V.run_vector(v)
    rec = json.loads(base64.b64decode(v["record_b64"]))
    ours[v["name"]] = (v["material"], EXPECTED(v), rep["state"], rep.get("steps"), rec["check"]["result"])
theirs = {}
if "--laurent" in sys.argv:
    a = sys.argv[sys.argv.index("--laurent") + 1]
    s = sys.argv[sys.argv.index("--statement") + 1]
    p = subprocess.run([sys.executable, a, s], capture_output=True, text=True)
    for line in p.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            theirs[parts[0]] = parts[2]
rows, dis = [], []
for name, (mat, exp, got, steps, stated) in ours.items():
    t = theirs.get(name)
    agree = None if mat == "built" or t is None else (t == stated and got == "released")
    rows.append((name, mat, exp, got, steps, stated, t, agree))
    if agree is False or (mat == "real" and exp != "sealed" and got != exp):
        dis.append(name)
print("DISAGREEMENTS:", dis or "none")
for r in rows:
    print("%-30s %-5s expected %-8s ours %-8s steps %s stated %-13s laurent %-13s %s" % (
        r[0], r[1], r[2], r[3], r[4], r[5], r[6] or "-", "" if r[7] is None else ("agree" if r[7] else "DISAGREE")))
