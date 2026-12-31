"""Vectors for draft-wright-verdict-record-07, fourth part: places that the second pair of blind readers named (30 December
2026). Both readers and the reference checker gave one answer on each. The readers said that the text allowed another. The text
has a sentence for each place now. Run after gen07c.py, then seal. step-tests.json holds each sentence and names its cases.
Every expected answer is written here by hand from that sentence. j32 has the records of the blind case w103.
"""
import base64
import json
import os

import gen07 as G
from gen07 import C, F, H, N, NOTE, NOVERDICT, P, before, case, entry, item, policy, record, released, steps

OUT = G.OUT = []
R0 = record([entry(NOTE)])
NOTE_ITEM = [item(NOTE)]

case("j25-claim-text-is-a-number", "The member text of body.claim is a number: refused before any step, by Section 2.3.",
     before("2.3"), record([entry(NOTE)], body={"claim": {"text": 4}}), NOTE_ITEM)
case("j26-person-with-a-model", "The actor is a person, and the actor object has the member model: refused before any step.",
     before("2.2"), record([entry(NOTE)], actor={"type": "person", "id": "assessor-1", "model": "none"}), NOTE_ITEM)
case("j27-supersedes-with-short-hex", "A record of version 2 names its previous version by eight hex digits: refused before any "
     "step, by Section 2.2.", before("2.2"), record([entry(NOTE)], version=2, supersedes="abcdabcd"), NOTE_ITEM)
BAD = {"sha256": "ab", "format": entry(NOTE)["format"]}
case("j28-ref-equal-to-a-malformed-entry", "The claim names an entry whose digest has two hex digits. The same value is in "
     "evidence. The ref breaks Section 2.3, so no step runs.", before("2.3"),
     record([BAD, entry(NOTE)], body={"claim": {"ref": BAD}}), NOTE_ITEM)
case("j29-two-bounds-and-one-names-no-instant", "The checker holds the item twice. One bound is earlier than the bound of the "
     "record, and the other names no instant: step 2 FAILs.", steps(P, F, P, not_relied_on=1), R0,
     [item(NOTE, G.EARLY), item(NOTE, "2026-02-30T09:00:00Z")])
case("j30-item-of-another-format-with-no-bound", "The verification of the item gives no upper time bound. The item is not cited "
     "as a verdict record, so the eighth test does not apply for the missing bound: released.", released(), R0, NOTE_ITEM)
case("j31-citation-depth-with-a-fraction", "The policy writes its citation_depth as 2.0: no verdict.", NOVERDICT, R0, NOTE_ITEM,
     C(policy(depth=2)).replace(b'"citation_depth":2', b'"citation_depth":2.0'))
with open(os.path.join(G.HERE, "blind-07", "w103.json"), encoding="utf-8") as f:
    w = json.load(f)
case("j32-retraction-that-a-record-also-cites", "A chain of retractions, and a policy that follows three citations. The checker "
     "reaches one retraction at a small depth, and a record also cites it, deeper than the policy follows. The citation keeps "
     "its own depth, so step 2 is NOT RUN. The records are those of the blind case w103.", steps(P, N, P), None,
     w["evidence_items"], w["policy"], w["upper_time_bound"], raw=base64.b64decode(w["record_b64"]),
     **{k: w[k] for k in ("trust_anchors", "container", "hold") if k in w})

R33 = record([entry(NOTE)], rule="judgement", result="reviewed")
R33.update(kind="model-decision")
R33["check"] = {"rule": "judgement", "inputs": None, "result": "reviewed"}
case("j33-judgement-with-inputs-null", "The rule is judgement, and check.inputs is null. Step 3 reads no input: released.", released(),
     R33, NOTE_ITEM)

case("j34-digest-of-an-item-not-held-for-an-integer", "The rule takes integers. One input is the digest of an item that the checker "
     "does not hold. The checker has not read that input, so its type does not count: steps 2 and 3 are NOT RUN.",
     steps(P, N, N, not_relied_on=1), record([entry(NOTE)], {"value": {"evidence": 0}, "min": "min"}), [])
OLD = record([entry(NOTE)], body={"value": 7, "zero": 987654321}, v="verdict-record/1")
case("j35-old-record-that-is-not-canonical", "The value of v is that of -05, and a number in body is written -0. The policy accepts "
     "records of -06 only: refused by Section 2.1.", before("2.1"), None, NOTE_ITEM, policy(earliest_revision="verdict-record/2"),
     raw=C(OLD).replace(b"987654321", b"-0"))

if __name__ == "__main__":
    G.write(OUT)
