"""Checks the effective-authority example two ways and compares them, case by case. No network.

1. Our reference checker (vrcheck.py) over each case in cases/, with held/effective_authority.py.
2. second_reading.py, which reads Sankarshan Mukhopadhyay's two cases as the README states them and shares no code
   with either.

Each case publishes its expected state and steps only as a commitment (README, "Answers as commitments"). Give the
reveal with --reveal <file> (reveals/reveal-06-examples.json) to compare our checker with it as well.

    python3 check.py [--reveal ../../reveals/reveal-06-examples.json]

A disagreement is printed first and is itself a result.
"""
import glob, json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import vrcheck as V  # noqa: E402
REVEAL = (json.load(open(sys.argv[sys.argv.index("--reveal") + 1], encoding="utf-8"))["cases"]
          if "--reveal" in sys.argv else None)

second = json.loads(subprocess.run([sys.executable, os.path.join(HERE, "second_reading.py")], capture_output=True,
                                   text=True, check=True).stdout)
rows, dis = [], []
for p in sorted(glob.glob(os.path.join(HERE, "cases", "*.json"))):
    v = json.load(open(p, encoding="utf-8"))
    rep = V.run_vector(v)
    s = second[v["name"]]
    exp = "sealed" if REVEAL is None else REVEAL[v["name"]]["plain"]["expected"]["state"]
    agree = rep["state"] == s["checker_should"]
    if not agree or (exp != "sealed" and rep["state"] != exp) or not s["a2_hops_pass"]:
        dis.append(v["name"])
    rows.append((v["name"], v["material"], s["record_states"], exp, rep["state"], rep.get("steps"),
                 s["effective_authority"], s["checker_should"], s["a2_hops_pass"], agree))
print("DISAGREEMENTS:", dis or "none")
for r in rows:
    print("%-42s %-11s states %-13s expected %-8s ours %-8s steps %s | second: hops pass A.2 %s, effective authority "
          "%-13s, record should be %-8s %s" % (r[0], r[1], r[2], r[3], r[4], r[5], r[8], r[6], r[7],
                                               "agree" if r[9] else "DISAGREE"))
sys.exit(1 if dis else 0)
