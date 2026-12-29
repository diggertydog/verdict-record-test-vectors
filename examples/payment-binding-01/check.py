"""Does a verdict record name the challenge that it would settle? draft-wright-payment-verdict-intent-01, Sections 3.7
and 3.8, item 5. Python standard library only.

    python3 check.py                      print the answer of each case
    python3 check.py --reveal <file>      also recompute each commitment from the answer and the revealed salt
    python3 check.py --text <draft.txt>   also find each sentence of decided_by in the text of the draft

STOPGAP, labelled: this file tests item 5 of Section 3.8 only. The other items have no public checker. It retires when a
checker of the payment rules is public.
"""
import base64
import glob
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools")]
import answer_seal  # noqa: E402
import vrcheck  # noqa: E402


def binding_object(challenge):
    """Section 3.7: the object that payment_challenge must equal, from the challenge alone. None where the request is not
    base64url without padding, or its bytes are not in the form that the base scheme requires."""
    q = challenge["request"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", q):
        return None
    b = base64.urlsafe_b64decode(q + "=" * (-len(q) % 4))
    try:
        if vrcheck.canonical(json.loads(b)) != b:       # enough for these cases: their requests hold no numbers
            return None
    except ValueError:
        return None
    return {"id": challenge["id"], "realm": challenge["realm"], "request_sha256": hashlib.sha256(b).hexdigest()}


def item_5(record, challenge):
    want, body = binding_object(challenge), record.get("body")
    return want is not None and isinstance(body, dict) and body.get("payment_challenge") == want\
        and record.get("v") == "verdict-record/2"


def main(a):
    reveal = json.load(open(a[a.index("--reveal") + 1]))["cases"] if "--reveal" in a else None
    text = None
    if "--text" in a:
        t = open(a[a.index("--text") + 1], encoding="utf-8").read()
        t = re.sub(r"\n+Wright +Expires[^\n]*\n\f?\n*Internet-Draft[^\n]*\n+", "\n", t)
        text = re.sub(r"\s+", " ", t)
    bad = n = 0
    for p in sorted(glob.glob(os.path.join(HERE, "cases", "*.json"))):
        v, n = json.load(open(p, encoding="utf-8")), n + 1
        rep = vrcheck.run_vector(v)
        record = json.loads(base64.b64decode(v["record_b64"]))
        got = {"state": rep["state"], "item_5_holds": item_5(record, v["challenge"])}
        say = "%s: record %s, item 5 %s" % (v["name"], got["state"], "holds" if got["item_5_holds"] else "does not hold")
        if reveal is not None:
            c = v["answer_commitment"]
            ok = answer_seal.commitment(v["name"], c["fields"], got, reveal[v["name"]]["salt"]) == c["sha256"]
            bad, say = bad + (not ok), say + ("; as expected" if ok else "; DIFFERS")
        if text is not None and v["decided_by"] not in text:
            bad, say = bad + 1, say + "; NOT IN THE TEXT: " + v["decided_by"]
        print(say)
    print("%d cases, %d faults" % (n, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
