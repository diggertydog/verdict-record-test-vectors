"""Vector for draft-wright-verdict-record-06 (18 Dec 2026). Run after tools/carry_v2.py, then
seal: python3 tools/answer_seal.py seal <reveal outside this repository>.

-06 Section 2.2 defines the value "verdict-record/2" for v. A record written to -05 or earlier has
"verdict-record/1", so it breaks Section 2.2. The expected answer is written here by hand from the -06 sentence in
decided_by, before the reference checker runs the case.

g98  the record of g91 (a -06 record in every other member: not_checked is the empty array) with v
     "verdict-record/1": refused by Section 2.2 before any step. g91 is the same record with "verdict-record/2":
     released.
g99  the record of g91, unchanged: v is "verdict-record/2", so Section 2.2 admits it, and steps 1 to 3 PASS.
     It is the case where the -06 value admits (rule VR-27), as g98 is the case where it bites.

A vector file that exists is not written again: once sealed, its plain answer is gone, and writing it again would
put a plain answer back.
"""
import base64
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def C(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def H(b): return hashlib.sha256(b).hexdigest()
def B(b): return base64.b64encode(b).decode()


g91 = json.load(open(os.path.join(HERE, "g91-not-checked-empty.json"), encoding="utf-8"))
rec = json.loads(base64.b64decode(g91["record_b64"]))
assert rec["v"] == "verdict-record/2" and rec["not_checked"] == []
rec["v"] = "verdict-record/1"
top = C(rec)
v = {"name": "g98-v-written-to-05",
     "section": "draft-wright-verdict-record-06 Section 2.2",
     "description": "The record of g91 with v \"verdict-record/1\", the value of -05 and earlier. Every other member "
                    "is as -06 requires. Refused by Section 2.2 before any step. g91, with \"verdict-record/2\", is "
                    "released.",
     "record_b64": B(top), "record_sha256": H(top),
     "evidence_items": g91["evidence_items"], "upper_time_bound": g91["upper_time_bound"], "policy": g91["policy"],
     "policy_sha256": H(C(g91["policy"])),
     "expected": {"state": "refused", "named": "Section 2.2", "role": "bites", "no_step_runs": True, "steps": None},
     "decided_by": "A record written to -05 or earlier has the value \"verdict-record/1\", so it breaks this section."}
assert v["policy_sha256"] == g91["policy_sha256"]
w = {"name": "g99-v-is-2",
     "section": "draft-wright-verdict-record-06 Section 2.2",
     "description": "The record of g91, unchanged: v is \"verdict-record/2\" and not_checked is the empty array. "
                    "Section 2.2 admits it, and steps 1 to 3 PASS: released. g98 is the same record with "
                    "\"verdict-record/1\".",
     "record_b64": g91["record_b64"], "record_sha256": g91["record_sha256"],
     "evidence_items": g91["evidence_items"], "upper_time_bound": g91["upper_time_bound"], "policy": g91["policy"],
     "policy_sha256": g91["policy_sha256"],
     "expected": {"state": "released", "named": "PASS", "role": "admits",
                  "steps": {"1": "PASS", "2": "PASS", "3": "PASS"}},
     "decided_by": "This document defines the value \"verdict-record/2\"."}
n = 0
for x in (v, w):
    p = os.path.join(HERE, x["name"] + ".json")
    if os.path.exists(p):
        continue
    with open(p, "w", encoding="utf-8") as f:
        json.dump(x, f, indent=2, ensure_ascii=False)
        f.write("\n")
    n += 1
    print("new vector:", x["name"])
print(n, "new vectors")
