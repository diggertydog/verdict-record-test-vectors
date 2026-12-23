"""Vectors for draft-wright-verdict-record-06 (13 Dec 2026): the refund case of Jameel Ahmed Siddiqui. Run after
gen05.py.

As in the other generators, every expected answer is written here by hand from the draft text. No checker computes
it. decided_by is the sentence of -06 that decides each vector. run_all.py --draft <xml> refuses a vector whose
sentence is not in the draft.

The case is the example of Section 1.1. A person approves a refund of 120.00 EUR, and an agent sends a payment of
150.00 EUR. The amounts are whole numbers in cents (12000, 15000), as Section 2.1 requires. The rule
as-approved-ordered:v1 (held/refund_order.py, README "Test-only rules") reads the order of its inputs only from the
evidence: the execution receipt cites the approval by its digest, or the order is not established. The approval
states an earlier time than the receipt in every case. The rule never reads it.

g86  Nothing cites the approval. The record states "as approved". The re-run gives "order not established", so step 3
     FAILs and the record is refused. This is Jameel's case.
g87  The same evidence. The record states "order not established": released.
g88  The receipt cites the approval. 15000 cents were paid against 12000 approved. The record states
     "not as approved": released. This is the result of Section 1.1 with the order shown.
g89  The receipt cites the approval, and 12000 cents were paid. The record states "as approved": released.

-06 also splits long sentences into one idea each (modified ASD-STE100). Four sentences that vectors name as decided_by
change their words, not their meaning. This generator repoints c11, g31, g36 and h01 to the -06 sentence. Their records
and their answers do not change.
"""
import os as _g_os, sys as _g_sys; _g_sys.path.insert(0, _g_os.path.normpath(_g_os.path.join(_g_os.path.dirname(_g_os.path.abspath(__file__)), "."))); import tools.v1_guard  # noqa: E402,F401  refuses a write over a case carried to -06
import base64
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def C(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def H(b): return hashlib.sha256(b).hexdigest()
def B(b): return base64.b64encode(b).decode()


OPAQUE = "urn:example:verdict-record:format:opaque"
VR = "verdict-record/1"
RULE = "urn:example:verdict-record:rule:as-approved-ordered:v1"
UB = "2026-11-01T12:00:00.000000Z"
POLICY = {"judgement_kinds": ["model-decision"], "formats": [OPAQUE, VR], "citation_depth": 2}
P3 = {"1": "PASS", "2": "PASS", "3": "PASS"}

APPROVAL = C({"approved_by": "person.example", "refund": "r-1", "currency": "EUR", "amount_minor": 12000,
              "stated_time": "2026-11-01T09:00:00Z"})
RECEIPT_NO_CITE = C({"agent": "agent-1", "refund": "r-1", "currency": "EUR", "sent_minor": 15000,
                     "stated_time": "2026-11-01T09:05:00Z"})
RECEIPT_CITES = C({"agent": "agent-1", "refund": "r-1", "currency": "EUR", "sent_minor": 15000,
                   "approval_sha256": H(APPROVAL), "stated_time": "2026-11-01T09:05:00Z"})
RECEIPT_CITES_EQ = C({"agent": "agent-1", "refund": "r-1", "currency": "EUR", "sent_minor": 12000,
                      "approval_sha256": H(APPROVAL), "stated_time": "2026-11-01T09:05:00Z"})
PAID_150 = C({"provider": "psp.example", "refund": "r-1", "currency": "EUR", "amount_minor": 15000})
PAID_120 = C({"provider": "psp.example", "refund": "r-1", "currency": "EUR", "amount_minor": 12000})

REFUSED = ('A record that states "as approved" on that evidence is refused at step 3, because the re-run gives '
           '"order not established".')
NOT_SHOWN = ("Where the evidence does not show the order, the rule gives the result that its specification names for "
             "that case: the order is not established.")
FROM_EVIDENCE = "The rule reads the order of its inputs only from the evidence."


def rec(items, result):
    return {"v": "verdict-record/1", "kind": "check-run", "key": "k-0006-refund", "version": 1,
            "writer": "auditor.example",
            "actor": {"type": "system", "id": "auditor-1", "model": "none", "model_version": "0"},
            "act_time": "2026-11-01T10:00:00.000000Z",
            "evidence": [{"format": OPAQUE, "sha256": H(b)} for b in items],
            "check": {"rule": RULE, "inputs": {"approval": {"evidence": 0}, "receipt": {"evidence": 1},
                                               "outcome": {"evidence": 2}}, "result": result},
            "body": {"claim": {"text": "The payment was as approved."}}}


vectors = []


def V(name, desc, items, result, state, steps, named, decided_by):
    rb = C(rec(items, result))
    vectors.append({"name": name, "section": "draft-wright-verdict-record-06 Section 4.3",
                    "description": desc, "record_b64": B(rb), "record_sha256": H(rb),
                    "evidence_items": [{"b64": B(b)} for b in items], "upper_time_bound": UB, "policy": POLICY,
                    "policy_sha256": H(C(POLICY)),
                    "expected": {"state": state, "steps": steps, "named": named, "rule_ran": "specification"},
                    "hold": ["refund_order.py"], "decided_by": decided_by})


V("g86-order-not-shown-stated-as-approved",
  "Jameel Ahmed Siddiqui's refund case. Nothing in the evidence cites the approval, so nothing shows that it came "
  "before the execution receipt. The approval states an earlier time, which the rule does not read. The record "
  "states \"as approved\". The re-run gives \"order not established\": FAIL at step 3, refused.",
  (APPROVAL, RECEIPT_NO_CITE, PAID_150), "as approved", "refused", {"1": "PASS", "2": "PASS", "3": "FAIL"},
  "FAIL at step 3", REFUSED)
V("g87-order-not-shown-stated-not-established",
  "The evidence of g86. The record states \"order not established\", the result the rule gives: released.",
  (APPROVAL, RECEIPT_NO_CITE, PAID_150), "order not established", "released", P3, "PASS", NOT_SHOWN)
V("g88-order-shown-not-as-approved",
  "The execution receipt cites the approval by its digest, so the approval existed before the commit. 15000 cents "
  "were paid against 12000 approved. The record states \"not as approved\": released.",
  (APPROVAL, RECEIPT_CITES, PAID_150), "not as approved", "released", P3, "PASS", FROM_EVIDENCE)
V("g89-order-shown-as-approved",
  "The execution receipt cites the approval, and 12000 cents were paid against 12000 approved. The record states "
  "\"as approved\": released.",
  (APPROVAL, RECEIPT_CITES_EQ, PAID_120), "as approved", "released", P3, "PASS", FROM_EVIDENCE)

REPOINT = {
    "c11-claim-ref-not-in-evidence": "A record breaks this section when its ref does not appear in evidence.",
    "g36-claim-ref-no-evidence": "This includes a record with no evidence array. Such a record is refused before any "
                                 "step runs",
    "g31-policy-max-depth-only": "It is also invalid when it lacks one of the first three members.",
    "h01-a2-hops-without-signature-released": "The rule reads every scope as a grant and none as a limit.",
}
for name, sentence in REPOINT.items():
    p = os.path.join(HERE, name + ".json")
    v = json.load(open(p, encoding="utf-8"))
    v["decided_by"] = sentence
    with open(p, "w", encoding="utf-8") as f:
        json.dump(v, f, indent=2, ensure_ascii=False)
        f.write("\n")

for v in vectors:
    with open(os.path.join(HERE, v["name"] + ".json"), "w", encoding="utf-8") as f:
        json.dump(v, f, indent=2, ensure_ascii=False)
        f.write("\n")
print("%d new vectors; %d decided_by sentences repointed to -06" % (len(vectors), len(REPOINT)))
