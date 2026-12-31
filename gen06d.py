"""Vectors for draft-wright-verdict-record-06 (22 Dec 2026): cases that other readers gave. Run, then
seal: python3 tools/answer_seal.py seal <reveal outside this repository>.

h25      Raghuvar Karthik Durga (pull request 2, f04): the child hop of Appendix A.2 names another parent.
h26-h28  Songbo Bu, passed on by Raghuvar Karthik Durga (19 Nov 2026): three pointers that RFC 6901 does not allow.
h29-h31  Takao Sato (audit list, 2 Nov 2026): a required receipt is first missing, and later present but late.

Every expected answer is written here by hand from the -06 sentence in decided_by. A file that exists is not written
again: once sealed, its plain answer is gone.
"""
import base64
import json
import os

from gen06c import B, C, H, HERE, PASS3

F3 = {"1": "PASS", "2": "PASS", "3": "FAIL"}
h01 = json.load(open(os.path.join(HERE, "h01-a2-hops-without-signature-released.json"), encoding="utf-8"))
REL = {"state": "released", "named": "PASS", "role": "admits", "steps": PASS3}
REF = {"state": "refused", "named": "FAIL at step 3", "role": "bites", "steps": F3}


def out(name, section, what, by, expected, r, items, policy, hold):
    b = C(r)
    return {"name": name, "section": "draft-wright-verdict-record-06 " + section, "description": what,
            "record_b64": B(b), "record_sha256": H(b), "evidence_items": [{"b64": B(i)} for i in items],
            "upper_time_bound": h01["upper_time_bound"], "policy": policy, "policy_sha256": H(C(policy)),
            "expected": expected, "hold": hold, "decided_by": by}


def a2(name, what, by, child=None, pointer=None):
    r = json.loads(base64.b64decode(h01["record_b64"]))
    items = [base64.b64decode(i["b64"]) for i in h01["evidence_items"]]
    if child:
        items[1] = C(dict(json.loads(items[1]), **child))
        r["evidence"][1]["sha256"] = H(items[1])
    if pointer:
        r["check"]["inputs"]["child_scopes"]["pointer"] = pointer
    return out(name, "Appendix A.2", what, by, REF, r, items, h01["policy"], h01["hold"])


POINTER = "The member or the pointer does not resolve, or the item is not JSON: FAIL."
FMT = "urn:example:verdict-record:format:opaque"
POL = {"judgement_kinds": [], "formats": [FMT], "citation_depth": 0}
DUTY = C({"owes": "outcome receipt r-7", "deliver_by": "2026-10-31T12:00:00Z"})
LOG1 = C({"receiver": "inbox.example", "cutoff": "2026-10-31T13:00:00Z", "received": {"r-7": None}})
LOG2 = C({"receiver": "inbox.example", "cutoff": "2026-10-31T16:00:00Z", "received": {"r-7": "2026-10-31T14:30:00Z"}})


def late(name, what, by, expected, log, version, prev, result):
    r = {"v": "verdict-record/2", "kind": "check-run", "key": "k-0025-outcome-receipt", "version": version,
         "supersedes": prev, "writer": "assessor.example",
         "actor": {"type": "system", "id": "assessor-1", "model": "deadline-check", "model_version": "1.0"},
         "act_time": "2026-10-31T17:00:00.000000Z", "evidence": [{"format": FMT, "sha256": H(b)} for b in (DUTY, log)],
         "check": {"rule": "urn:example:verdict-record:rule:delivered-in-time:v1", "result": result,
                   "inputs": {"deadline": {"evidence": 0, "pointer": "/deliver_by"},
                              "received_at": {"evidence": 1, "pointer": "/received/r-7"}}},
         "body": {"claim": {"text": "The outcome receipt r-7 came by its delivery deadline."}}, "not_checked": []}
    if version > 1:                     # the result differs from version 1's, so Section 7.4 asks for retracts
        r["body"]["retracts"] = True
    return out(name, "Section 6", what, by, expected, r, [DUTY, log], POL, ["delivery_deadline.py"])


FIRST = late("h29-receipt-missing", "The receiver's log holds null for the receipt at its cutoff. The record states "
             "\"missing\": released.", "released: steps 1 to 3 PASS", REL, LOG1, 1, None, "missing")
NEW = "released: steps 1 to 3 PASS"
CASES = [
    a2("h25-a2-parent-hash-broken", "The child hop names a parent that is not the cited one. The record states "
       "\"attenuated_and_linked\": the re-run differs, so step 3 FAILs.",
       "Its result is \"attenuated_and_linked\" when parent_hash equals parent_digest",
       child={"parent_record_hash": "0" * 64}),
    a2("h26-pointer-tilde-at-end", "The pointer of an input ends in \"~\", which RFC 6901 does not allow. The input is not "
       "read as absent: step 3 FAILs.", POINTER, pointer="/granted_scopes~"),
    a2("h27-pointer-tilde-two", "The pointer of an input has \"~2\", which RFC 6901 does not allow: step 3 FAILs.", POINTER,
       pointer="/granted_scopes~2"),
    a2("h28-pointer-arabic-digit", "The pointer of an input has the Arabic-Indic digit zero as an array index. RFC 6901 "
       "allows only ASCII digits: step 3 FAILs.", POINTER, pointer="/granted_scopes/\u0660"),
    FIRST,
    late("h30-receipt-present-but-late", "Version 2 of the record of h29. A later log shows the receipt, received after "
         "the deadline. The record states \"present but late\", and it retracts version 1: released.", NEW, REL, LOG2, 2,
         FIRST["record_sha256"], "present but late"),
    late("h31-late-receipt-stated-in-time", "The evidence of h30. The record states \"present in time\": the re-run differs, "
         "so step 3 FAILs.", "refused: a step FAILs.", REF, LOG2, 2, FIRST["record_sha256"], "present in time"),
]
if __name__ == "__main__":
    for v in CASES:
        p = os.path.join(HERE, v["name"] + ".json")
        if not os.path.exists(p):
            json.dump(v, open(p, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
            print("wrote", v["name"])
