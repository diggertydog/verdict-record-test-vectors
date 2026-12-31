"""Vectors for draft-wright-verdict-record-07, third part: the places where two blind readers of an earlier build of the text had
to choose, or where their programs and the reference checker differed on random sets (30 December 2026). Run after
gen07b.py, then seal. step-tests.json holds each sentence and names its cases. Every expected answer is written here by hand
from that sentence.

j23 and j24 test how an item is read and where a walk stops. Their sentences were in the text before.
"""
import json

import gen07 as G
from gen07 import A1, B8, C, CITES, F, H, KEYED, N, NOTE, NOVERDICT, P, VR, a2, before, case, entry, item, kept, policy, record
from gen07 import released, steps

OUT = G.OUT = []
R0 = record([entry(NOTE)])
NOTE_ITEM = [item(NOTE)]


def report(*entries):
    """The member retractions of an answer: the state, relied on or not, the bound, and where and why the walk stopped."""
    return {"retractions": [{"state": s, "relied_on": rel, "upper_time_bound": ub, "walk_stopped_at": at, "walk_why": why,
                             "in_cycle": False} for s, rel, ub, at, why in entries], "differs_without_retraction": 0}


def other(b):
    """The item with a container that names a key of another party."""
    x = kept(b, B8)
    x["container"] = dict(x["container"], key_ref="key-unknown")
    return x


# ------------------------------------------------------------------------------------------------ Sections 2.1 and 2.2
case("j01-minus-zero", "A number in body is written -0: refused before any step.", before("2.1"), None, NOTE_ITEM,
     raw=C(record([entry(NOTE)], body={"value": 7, "zero": 987654321})).replace(b"987654321", b"-0"))
case("j02-digest-of-63-characters", "The digest of an evidence entry has 63 characters. That is not two characters per byte: "
     "refused before any step. A digest of 62 characters FAILs step 2.", before("2.1"),
     record([dict(entry(NOTE), sha256=H(NOTE)[:63])]), NOTE_ITEM)
case("j03-no-actor-and-no-act-time", "The record has neither of the two optional members: released.", released(),
     {k: v for k, v in R0.items() if k not in ("actor", "act_time")}, NOTE_ITEM)
case("j04-version-1-supersedes-not-hex", "A record of version 1 has a member supersedes that is a string and not hex: Section "
     "2.2 refuses it.", before("2.2"), dict(R0, supersedes="none"), NOTE_ITEM)
case("j22-record-is-an-array", "The bytes are a JSON array, and not an object: refused before any step.", before("2.1"), None,
     raw=b"[]")

# ------------------------------------------------------------------------------------------------ Section 4.3, steps 1 and 3
JUDGE = dict(R0, kind="model-decision")
case("j05-judgement-with-no-result", "The rule is judgement, and the check gives no result. Step 1 FAILs, and step 3 is NOT RUN.",
     steps(F, P, N), dict(JUDGE, check={"rule": "judgement"}), NOTE_ITEM)
case("j06-empty-rule-name-and-a-bad-input", "The name of the rule is an empty string, and an input names no member of body. "
     "Step 3 reads no input: it is NOT RUN, and not a FAIL.", steps(F, P, N),
     dict(R0, check={"rule": "", "inputs": {"value": "absent"}, "result": "pass"}), NOTE_ITEM)
case("j07-judgement-with-inputs-not-an-object", "The rule is judgement, and check.inputs is a number. Step 3 reads no input: "
     "released.", released(), dict(JUDGE, check={"rule": "judgement", "inputs": 5, "result": "approved"}), NOTE_ITEM)
case("j08-judgement-for-another-kind", "The rule is judgement, and the policy allows it for another kind only: step 1 FAILs.",
     steps(F, P, P), dict(R0, check={"rule": "judgement", "result": "approved"}), NOTE_ITEM)
case("j09-wrong-set-beside-an-input-not-run", "The rule takes the inputs value and min. The record gives value only, and it comes "
     "from an item that the checker does not hold. The set is wrong, so step 3 FAILs.", steps(P, N, F, not_relied_on=1),
     record([entry(C({"note": "not held"}))], {"value": {"evidence": 0, "pointer": "/n"}}), [])

# ------------------------------------------------------------------------------------------------ Section 4.3, bounds
LEAP, NIGHT = "2016-12-31T23:59:60.5Z", "2017-01-01T00:00:00.000000Z"
case("j11-leap-second-before-midnight", "The bound of the item is in a leap second. The bound of the record is the midnight "
     "after it: released.", released(), R0, [item(NOTE, LEAP)], ub=NIGHT)
case("j12-leap-second-after-the-bound", "The bound of the item is the midnight, and the bound of the record is in the leap second "
     "before it. The bound of the item is later: step 2 is NOT RUN.", steps(P, N, P, not_relied_on=1), R0, [item(NOTE, NIGHT)],
     ub=LEAP)
case("j13-own-bound-with-small-letters", "The checker's own bound is written with t and z: released.", released(), R0, NOTE_ITEM,
     ub="2026-11-01t12:00:00z")
case("j14-own-bound-with-a-space", "The checker's own bound has a space in place of T, so it names no instant: no verdict.",
     NOVERDICT, R0, NOTE_ITEM, ub="2026-11-01 12:00:00Z")
case("j15-own-bound-that-passes-into-year-10000", "The checker's own bound is written in the year 9999. Its offset puts the "
     "instant in the next year: released.", released(), R0, NOTE_ITEM, ub="9999-12-31T23:30:00-01:00")
case("j16-one-item-with-two-bounds", "The checker holds the item twice. One bound is later than the bound of the record, and one "
     "is earlier. The earliest applies: released.", released(), R0, [item(NOTE, G.EARLY), item(NOTE, "2026-11-02T09:00:00Z")])

# ------------------------------------------------------------------------------------------------ Section 4.5, the policy
case("j17-very-large-citation-depth", "The policy has a citation_depth above 2^53: released.", released(), R0, NOTE_ITEM,
     C(policy(depth=2 ** 53 + 5)))
DEEP = "[" * 32 + "]" * 32
case("j18-policy-nested-too-deep", "The policy has 33 levels: no verdict.", NOVERDICT, R0, NOTE_ITEM,
     (json.dumps(policy())[:-1] + ', "x": ' + DEEP + "}").encode())

# ------------------------------------------------------------------------------------------------ containers and retractions
case("j10-cited-record-with-the-key-of-another", "The container of the cited record names a key that the trust anchors do not "
     "list for its writer. That record is held, so it does not verify: step 2 is NOT RUN.",
     steps(P, N, P, not_relied_on=1, **report()), CITES, [item(NOTE), other(A1)], **KEYED)
ONE = json.loads(A1)
SECOND = C(dict(ONE, body=dict(ONE["body"], note="another record with the same version")))
A2N = C(dict(json.loads(a2()), supersedes=H(b"a version that no case gives the checker")))
case("j19-supersedes-names-neither-version", "The checker holds two records with version 1. A2 retracts, and its member supersedes "
     "names a third digest, which the checker does not hold. The walk stops there and touches neither: released.",
     released(not_relied_on=0, **report()), CITES, [item(NOTE), kept(A1, B8), kept(SECOND, B8), kept(A2N, B8)], **KEYED)
case("j20-two-versions-one-with-another-key", "As j19, but supersedes names A1. The container of the second record names another "
     "key. The walk stops before the two all the same: step 2 is NOT RUN.",
     steps(P, N, P, not_relied_on=1, **report(("released", True, B8, 2, "two versions"))), CITES,
     [item(NOTE), kept(A1, B8), other(SECOND), kept(a2(), B8)], **KEYED)
case("j21-cites-a-retraction-with-a-bad-bound", "The record cites A2, a retraction. The bound of A2 names no instant, so the checker "
     "does not rely on A2 as a retraction. Its entry is decided by the tests of step 2: the seventh applies, and step 2 FAILs.",
     steps(P, F, P, not_relied_on=1, **report()), record([entry(a2(), VR), entry(NOTE)], key="k-0714", writer="citer.example"),
     [item(NOTE), kept(A1, B8), kept(a2(), "2026-02-30T09:00:00Z")], **KEYED)
A2S = json.loads(a2())
A3 = C(dict(A2S, version=3, supersedes=H(a2())))
case("j24-walk-stops-before-a-version-with-another-key", "A3 retracts, and its walk goes to A2 and then to A1. The container of A2 "
     "names another key, so the walk stops before A2 and does not reach A1. The record cites A1. A2 retracts A1 too, and it is held for its "
     "container, so the checker does not rely on it: released.",
     released(not_relied_on=0, **report(("held", False, None, 1, "version 1"))), CITES, [item(NOTE), kept(A1, B8), other(a2()), kept(A3, B8)],
     by=("7.1", "It steps only to a held version whose container shows that the key that bound it belongs to the writer"), **KEYED)

LONE = b'{"m":5,"n":7,"note":"\\ud800"}'
case("j23-item-with-a-lone-surrogate", "The rule reads the item as strict JSON. The item holds an escape that forms a lone "
     "surrogate, so it is not comparable, and the record states that: released.", released(),
     record([entry(LONE)], {"item": {"evidence": 0}}, rule="at-least-from-bytes:v2", result="not-comparable"), [item(LONE)],
     by=("4.3", "That result is compared with check.result like any other result."), hold=["rules_07.py"])

if __name__ == "__main__":
    G.write(OUT)
