"""Vectors for draft-wright-verdict-record-07, fifth part: who can stop a retraction (30 December 2026). Run after gen07d.py, then
seal. step-tests.json holds the sentence of j36 and j38. Every expected answer is written here by hand from the text.

A2 retracts A1 and cites D1. D2 retracts D1 and cites A1. So each one rests on a record that the other retracts. In j36 and j38
nobody signed D2: its container names a key that the trust anchors do not list for its writer. In j37 the writer of D1 signed it.
"""
import gen07 as G
from gen07 import A1, A2D, B8, B9, CITES, D1, D2A, KEYED, N, NOTE, P, VR, case, chain, entry, item, kept, listed, record, released
from gen07 import policy, steps
from gen07c import other

OUT = G.OUT = []
FORGED = dict(other(D2A), upper_time_bound=B9)

case("j36-forged-retraction-against-a-real-one", "A2 is a real retraction of A1. Somebody made D2 to stop it, and the container "
     "of D2 does not show the writer that D2 names. A2 does not depend on D2, so there is no cycle. The checker relies on A2: step 2 is "
     "NOT RUN.", steps(P, N, P, not_relied_on=1, **listed(("released", True, B9, False))), CITES,
     [item(NOTE), kept(A1, B8), kept(A2D, B9), kept(D1, B8), FORGED], **KEYED)
case("j37-two-real-retractions-in-a-cycle", "As j36, but the writer of D1 signed D2. Each of the two retractions depends on the "
     "other. The checker relies on neither: released. So the writer of a record that a retraction cites can stop that retraction "
     "(Section 7.3).", released(not_relied_on=0, **listed(("released", False, None, True), ("released", False, None, True))), CITES,
     [item(NOTE), kept(A1, B8), kept(A2D, B9), kept(D1, B8), kept(D2A, B9)],
     by=("7.1", "If R depends on itself, directly or through other retractions, the checker relies on no retraction in that cycle."),
     **KEYED)
S1, s2 = chain("k-0716", "supplier.example")
KEYED3 = dict(KEYED, trust_anchors={"writers": dict(KEYED["trust_anchors"]["writers"], **{"supplier.example": ["key-supplier-1"]})})


def kept3(b, ub):
    return item(b, ub, container={"kind": "test-writer-key", "record_sha256": G.H(b), "writer": "supplier.example",
                                  "key_ref": "key-supplier-1"})


case("j38-real-retraction-and-a-third-one", "The items of j36, and a third retraction. S2 retracts S1 and cites A1. The record cites "
     "S1, and the policy follows three citations. The checker relies on A2, so it does not rely on A1, and S2 is held. It does not rely on S2: released. Where the forged "
     "D2 stopped A2, S2 was released, and the record was held.",
     released(not_relied_on=0, **listed(("held", False, None, False))),
     record([entry(S1, VR), entry(NOTE)], key="k-0717", writer="citer.example"),
     [item(NOTE), kept(A1, B8), kept(A2D, B9), kept(D1, B8), FORGED, kept3(S1, B8), kept3(s2(A1), B9)], policy(depth=3), **KEYED3)

if __name__ == "__main__":
    G.write(OUT)
