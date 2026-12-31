"""Vectors for draft-wright-verdict-record-07, seventh part: nobody but its writer can stop a retraction (31 December 2026).
Run after gen07f.py, then seal. Every expected answer is written here by hand from the text of Section 7.1:

  "A checker relies on a retraction when its container shows the writer that it names. Nothing else decides this: not its
  evidence, its time bound, a version between, or another retraction."

This file holds the answers of the new cases j46 to j52. It also holds, in CHANGED, what this text gives for the cases that an
earlier build, or -06, answered in another way. gen06b.py, gen07.py, gen07c.py and gen07e.py keep the words and the answers of
the text that they were written for. In those files a retraction had a walk, and two retractions could stop each other.
"""
import gen07 as G
from gen07 import A1, B8, B9, C, CITES, D1, H, KEYED, N, NOTE, OLD, P, VR, W, a2, case, d2, entry, item, kept, policy
from gen07 import record, released, steps

OUT = G.OUT = []
T8, T9 = "2026-11-01T08:00:00.000000Z", "2026-11-01T09:00:00.000000Z"
REL = "A checker relies on a retraction when its container shows the writer that it names."
NOT = "Nothing else decides this: not its evidence, its time bound, a version between, or another retraction."
PAY = "draft-wright-payment-verdict-intent-02 Section 3.9"


def listed(*entries):
    """The member retractions of an answer: the state of each one, whether the checker relied on it, and its time bound."""
    e = [{"state": s, "relied_on": rel, "upper_time_bound": ub} for s, rel, ub in entries]
    return {"retractions": sorted(e, key=lambda x: G.json.dumps(x, sort_keys=True)), "differs_without_retraction": 0}


HELD = steps(P, N, P, not_relied_on=1, **listed(("released", True, B9)))
BROKEN_COPY = item(a2(), B9, container={"kind": "test-writer-key", "record_sha256": H(a2()), "writer": W, "key_ref": "key-nobody"})
case("j46-second-copy-with-a-broken-container", "The checker holds A2, a retraction of A1, with a container that shows its writer. "
     "Somebody hands over a second copy of A2 with a container that names another key. One container that shows the writer is enough: "
     "step 2 is NOT RUN.", HELD, CITES, [item(NOTE), kept(A1, B8), kept(a2(), B9), BROKEN_COPY],
     by=("3", "Where a checker holds more than one container for a record, one that shows the record is enough."), **KEYED)
case("j47-only-the-broken-container", "As j46, and the checker holds only the copy with the other key. Nothing shows the writer of A2: "
     "released.", released(not_relied_on=0, **listed(("held", False, None))), CITES, [item(NOTE), kept(A1, B8), BROKEN_COPY],
     by=("7.1", REL), **KEYED)
WRONG = C(record([entry(NOTE)], key="k-0710", writer=W, version=2, supersedes=H(A1), act_time=OLD, result="pass",
                 body={"retracts": True, "value": 4}))
case("j48-retraction-whose-own-rule-fails", "A2 retracts A1. A2 states the result pass, and its rule gives fail, so A2 itself is "
     "refused. The writer of A1 has withdrawn it all the same: step 2 is NOT RUN.",
     steps(P, N, P, not_relied_on=1, **listed(("refused", True, B9))), CITES, [item(NOTE), kept(A1, B8), kept(WRONG, B9)],
     by=("7.1", NOT), **KEYED)

# A withdrawal in the payment draft. S1 settled the payment. S2 withdraws it and cites D1, a record of the payee. D2 retracts D1.
PC = {"payment_challenge": {"id": "c-1", "realm": "shop.example", "request_sha256": H(b"request")}}
S1 = C(record([entry(NOTE), entry(D1, VR)], key="k-0800", writer=W, act_time=OLD, kind="payment-settlement", body=PC))
S2 = record([entry(NOTE), entry(D1, VR)], key="k-0800", writer=W, version=2, supersedes=H(S1), act_time=OLD, result="fail",
            kind="payment-settlement", body=dict(PC, retracts=True, value=4))
ITEMS = [item(NOTE), kept(S1, B8), kept(D1, OLD)]
BOX = dict(KEYED, container=kept(C(S2))["container"])
OWN = "For this state alone, the method's checker applies no retraction of another record."


def payment(name, what, expected, items, **more):
    case(name, what, expected, S2, items, by=("3.9", OWN), **dict(BOX, **more))
    OUT[-1]["section"] = PAY


payment("j49-withdrawal-whose-evidence-the-payee-retracts", "The payment draft. The verifier withdraws the record that settled the "
        "payment. The withdrawal cites a record of the payee, and the payee retracts that record. The checker of the payment method "
        "applies no retraction of another record: released, so the withdrawal counts.",
        released(not_relied_on=0, **listed(("released", False, None))), ITEMS + [kept(d2(), B9)], checked_as="withdrawal")
payment("j50-the-same-withdrawal-checked-as-any-record", "The items of j49, in a check that is not the one of Section 3.9, item 4. The "
        "checker relies on the payee's retraction: step 2 is NOT RUN.", HELD, ITEMS + [kept(d2(), B9)])
payment("j51-withdrawal-before-the-payee-acts", "As j49, before the payee retracts its record: released.",
        released(not_relied_on=0, **listed()), ITEMS, checked_as="withdrawal")
# A record that cites a retraction of itself: a version 2 can name any digest in supersedes, so this is possible.
EARLIER = C(record([entry(NOTE)], key="k-0820", writer=W, act_time=OLD))
T = C(record([entry(NOTE)], key="k-0820", writer=W, version=2, supersedes=H(EARLIER), act_time=OLD, result="fail",
             body={"retracts": True, "value": 4}))
case("j52-cited-retraction-beyond-the-depth", "The record cites T, and the policy follows no citation. T is a later version of the "
     "record itself, and it retracts. So the checker reaches T at depth 0 as a retraction, and it reports the state of T as released. "
     "The citation of T is at depth 1, beyond the policy: step 2 is NOT RUN.",
     steps(P, N, P, not_relied_on=1, **listed(("released", True, B9))),
     record([entry(T, VR), entry(NOTE)], key="k-0820", writer=W), [item(NOTE), kept(T, B9)], policy(depth=0),
     by=("7.1", "A citation of the retraction is followed at the depth of that citation."), **KEYED)


# ---- what this text gives for the cases that an earlier text answered in another way
EACH = "A retraction retracts each version that the checker holds with the same writer, kind and key, and a lower version."
PS = {'1':'PASS','2':'NOT RUN','3':'PASS'}
def R(*x): return listed(*x)["retractions"]
def held(l,n=1): return {"state":"held","named":"NOT RUN at step 2","steps":PS,"not_relied_on":n,"retractions":R(*l),"role":"bites"}
HB = ("held", True, T9)
CHANGED = {  # case: (description, the sentence that decides it or None to keep the old one, the members of the answer that change)
'h66':("A2 retracts A1 and cites D1. D2 retracts D1 and cites A1. The policy follows one citation. Each container shows its writer, so the checker relies on A2, whatever D2 does: step 2 is NOT RUN. The state of A2 in the report is held, for the depth.",NOT,held([HB])),
'h68':("The checker holds a retraction of the cited record, and the retraction comes with no upper time bound. The report gives its state as held. The checker relies on it all the same: step 2 is NOT RUN.",None,held([("held",True,None)])),
'h69':("As h68, but the bound of the retraction names no instant: step 2 is NOT RUN.",None,held([("held",True,"2026-02-30T09:00:00Z")])),
'j19':("The checker holds two records with version 1. A2 retracts, and its member supersedes names a third digest, which the checker does not hold. A2 has the same writer, kind and key, and a higher version, so it retracts both: step 2 is NOT RUN.",EACH,held([("released",True,T8)])),
'j24':("A3 retracts. A2 stands between it and A1, and the container of A2 names another key. The record cites A1. A3 retracts A1, whatever stands between: step 2 is NOT RUN. A2 retracts A1 too, and its container does not show its writer, so the checker does not rely on A2.",NOT,held([("held",False,None),("released",True,T8)])),
'j37':("As j36, but the writer of D1 signed D2. So D2 retracts D1, which A2 cites. That does not stop A2: step 2 is NOT RUN. In the draft -06, each of the two stopped the other, and the record was released.",NOT,held([HB])),
'j38':("The items of j36, and a third retraction. S2 retracts S1 and cites A1. The record cites S1, and the policy follows three citations. A2 retracts A1, so the state of S2 in the report is held. The checker relies on S2 all the same: step 2 is NOT RUN.",NOT,held([HB])),
'r11':("A version 2 by other.example with the same kind and key supersedes A1 and retracts. The writers differ, so it retracts nothing of A1, and the report does not list it: released.",None,{"retractions":[]}),
'r19':("A2 cites an item that the checker does not hold, so the report gives its state as held. The checker relies on it all the same: step 2 is NOT RUN. In -06 the record was released, so somebody who left out that item could stop the retraction.",NOT,held([HB])),
'r20':("A2 retracts A1 and cites D1. The checker holds D2, a retraction of D1 by the writer of D1. The checker relies on A2 all the same: step 2 is NOT RUN. In -06 the record was released, so the writer of D1 could stop the retraction A2.",NOT,held([HB])),
'r26':("A2 retracts A1 and cites A1 as \"verdict-record/2\". So A2 itself is not released. The checker relies on it all the same: step 2 is NOT RUN.","The checker relies on it all the same.",held([HB])),
'r28':("A2 retracts A1 and cites D1. D2 retracts D1 and cites A1. Neither stops the other: step 2 is NOT RUN. The record cites A1 only, so the report lists A2 only.",NOT,held([HB])),
'r29':("The records of r20. The checker needs no order between A2 and D2: it relies on each one whose container shows its writer. Step 2 is NOT RUN.",REL,held([HB])),
'r31':("C cites B, which cites A1. A1 is reached at depth 2, so A2 is checked as if at depth 2. A2 cites E1, at depth 3, beyond citation_depth 2, and the report gives its state as held. The checker relies on it all the same, so B is held: step 2 is NOT RUN.","That depth decides only the state that the report gives.",held([HB])),
'r39':("C cites A1 and F1. A2 retracts A1 and is released. F2 retracts F1 and is held. The report lists both, with their states. The checker relies on both: held.",None,{"not_relied_on":2,"retractions":R(HB,("released",True,T9))}),
'r51':("A3 retracts, and it supersedes A2, which supersedes A1. A2 is not presented. A3 retracts A1 all the same: step 2 is NOT RUN. In -06 the record was released, so somebody who left out A2 could stop the retraction.",NOT,held([("released",True,"2026-11-01T10:00:00.000000Z")])),
'r55':("S2 has retracts true but another key. It does not retract S1, so it is no withdrawal signal: released.","It retracts the settling record",{"retractions":[]}),
'r60':("An authority record with the settling record's kind and key supersedes S1 and has retracts true. Its writer is not the verifier, so it does not retract S1: released.",None,{"retractions":[]}),
'r64':("The grantor, not the issuer, writes a record with AR1's kind and key that supersedes AR1 and has retracts true. The writers differ, so it retracts nothing: released. A revocation does not retract the authority record.",None,{"retractions":[]}),
'r67':("Two held versions 1 of one record, A1a and A1b. A2 retracts, supersedes A1a and cites A1b as \"verdict-record/2\". A2 retracts both, so A2 itself is held. The checker relies on it all the same. C cites A1b: step 2 is NOT RUN.","is not released. The checker relies on it all the same.",held([HB])),
}
WORDS = {  # the answer stays, and the description or the sentence no longer names a walk, a dependence or a cycle
'h24':("A1 is written to -05. The checker also implements -05, and holds A2, a retraction of -07 whose supersedes names A1. A1 is a record of an earlier revision, so A2 does not retract it: released by the rules of -05.","so no retraction retracts it."),
'h67':("The record cites A1, and it cites B, which cites A1 too. A2 retracts A1 and cites G. The policy follows two citations. The checker reaches A2 at depth 1 and at depth 2. At depth 1 it can check G, so the report gives the state of A2 as released. The checker relies on neither A1 nor B, and step 2 is NOT RUN.",None),
'j20':("As j19, but supersedes names A1. The container of the second record names another key. A2 retracts both all the same: step 2 is NOT RUN.","the container and the state of the lower version do not matter."),
'j21':("The record cites A2, a retraction. The bound of A2 names no instant. Its entry is decided by the tests of step 2: the seventh applies, and step 2 FAILs.",None),
'j36':("A2 is a real retraction of A1. Somebody made D2 to stop it, and the container of D2 does not show the writer that D2 names. The checker relies on A2: step 2 is NOT RUN.",REL),
'r10':("A3 retracts and supersedes A2, which supersedes A1. A1 has a lower version, so A3 retracts A1: held.",EACH),
'r12':("A2 states \"fail\" where its rule gives \"pass\", so its own state is refused. A3 retracts A2 and A1: held. A2 differs from A1 and does not retract.",NOT),
'r14':("A1's container names a key that the trust anchors do not list for writer.example. So A1 is held, and it does not verify: step 2 is NOT RUN.",None),
'r15':("As r14, but A1's container names the writer's own key. A2 retracts A1: held.",EACH),
'r16':("The checker holds A1 and another version 1 of the same writer, kind and key. A2 retracts both. Step 2 is NOT RUN for C's citation of A1: held.",EACH),
'r17':("A3 retracts. The checker holds two versions 2. C cites A1, a version below them. A3 retracts all three: held.",EACH),
'r18':("The checker holds two versions 1, and no retraction. Two versions with one number do not change a check: released.","Step 2 PASSes over a cited verdict record when the checker relies on no retraction of it."),
'r21':("As r20, without D2. A2 is released, and the checker relies on it: held.",REL),
'r22':("A2 comes with no container, so nothing shows its writer. The checker does not rely on it: released.",REL),
'r24':("A3 retracts the retraction A2. Each retracts A1: held, with both listed.","A retraction of a retraction retracts the versions before both."),
'r27':("A2 retracts A1 and cites A1's bytes under the opaque format. A2 is released, and it retracts A1: held.",None),
'r30':("As r29, but A2 cites D1's bytes under the opaque format. The report gives the state of A2 as released. The checker relies on it: held.",REL),
'r68':("Two held versions 1 of one record, A1a and A1b. A2 retracts both. C cites A1b's bytes under the opaque format, not as \"verdict-record/2\": released. r16 has a \"verdict-record/2\" citation: held.","A citation of that version under another format is not affected."),
}


if __name__ == "__main__":
    G.write(OUT)
