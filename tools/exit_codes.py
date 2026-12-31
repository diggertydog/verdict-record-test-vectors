#!/usr/bin/env python3
"""Tests what vrcheck.py tells a program and a person: the exit code of each state, and the headline.

    python3 -B tools/exit_codes.py

It starts vrcheck.py as another program would, and it reads only the exit code. Exit 0 when each test holds, else 1."""
import base64
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import vrcheck  # noqa: E402

CODES = {"released": 0, "held": 3, "refused": 4, "no verdict": 5}


def run(*args):
    p = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "vrcheck.py")] + list(args), capture_output=True, text=True)
    return p.returncode, p.stdout


def main():
    first, bad = {}, []
    for f in sorted(os.listdir(ROOT)):
        if f.endswith(".json") and f[0] in "abcghjr" and f[1:3].isdigit() and len(first) < 4:
            with open(os.path.join(ROOT, f), encoding="utf-8") as h:
                v = json.load(h)
            first.setdefault(vrcheck.run_vector(v)["state"], os.path.join(ROOT, f))
    with tempfile.TemporaryDirectory() as d:
        broken = os.path.join(d, "broken.json")
        with open(broken, "w", encoding="utf-8") as h:
            h.write("{")
        files = [first[s] for s in CODES]
        tests = [("one file, " + s, [first[s]], c) for s, c in CODES.items()]
        tests += [("released, then refused", [files[0], files[2]], 4), ("refused, then released", [files[2], files[0]], 4),
                  ("held, no verdict and refused", [files[1], files[3], files[2]], 5), ("two released", [files[0]] * 2, 0),
                  ("no file", [], 2), ("a file that is not JSON", [broken], 1), ("released, then not JSON", [files[0], broken], 1),
                  ("a file that is not there", [os.path.join(d, "none.json")], 1), ("--hold with no module", ["--hold"], None)]
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            for (name, args, want), (code, out) in zip(tests, ex.map(lambda t: run(*t[1]), tests)):
                if (code == 0) if want is None else (code != want):
                    bad.append("%s: exit %s, wanted %s" % (name, code, "not 0" if want is None else want))
                print("%-32s exit %d" % (name, code))
    with open(files[0], encoding="utf-8") as h:
        v = json.load(h)
    rec = json.loads(base64.b64decode(v["record_b64"]))
    for n, words in ((0, "released"), (1, "released, 1 item not checked"), (2, "released, 2 items not checked")):
        rep = {"state": "released", "not_checked": ["x"] * n, "steps": dict.fromkeys("123", "PASS"), "container": "shown"}
        if vrcheck.headline(rep) != words or not vrcheck.summary_line(rep).startswith("state " + words + ";"):
            bad.append("the headline for %d entries: %s" % (n, vrcheck.headline(rep)))
        print(vrcheck.headline(rep))
    got = vrcheck.run_vector(v)
    if got["state"] != "released" or got["headline"].split(",")[0] != "released" or len(rec["not_checked"]) != len(got["not_checked"]):
        bad.append("the report of %s" % files[0])
    print("exit codes and headline: %s" % ("; ".join(bad) or "each test holds"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
