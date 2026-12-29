"""Vectors for retraction (draft-wright-verdict-record-06 Section 7, and the retraction rules of
draft-wright-payment-verdict-intent-01 Section 3.9 and 3.12 and draft-wright-agent-authority-record-01 Section 4.1).
Added 13 Dec 2026 (drafts-06b). Run after gen06.py, then seal: python3 tools/answer_seal.py seal <reveal outside>.

As in the other generators, every expected answer is written here by hand from the draft text, before the reference
checker implements Section 7. No checker computes it. decided_by is the sentence that decides each vector.
run_all.py --draft <xml> (once per draft) refuses a vector whose sentence is not in the draft that its "section" names.

Each rule has at least one case where its condition holds ("bites") and one that differs from such a case only in
that the condition does not hold ("admits"). The role of each case is in the reveal, with the answer, not in the case.

The cases share one setting (README, "Retraction cases"):
  A1   writer.example, kind check-run, version 1. Rule at-least on body value 5, min 3, result "pass". Cites X.
  A2   the same writer, kind and key, version 2, supersedes A1, body.retracts true, min 7, result "fail". Cites X.
  C    citer.example, version 1. Cites A1 as "verdict-record/1" and X. Rule at-least on body 2 >= 1, result "pass".
  X    an item of the opaque test format.
Each held version carries a test container (held/test_writer_key.py) under the key that the trust anchors list for
its writer, unless the case says otherwise. The upper time bounds are A1 08:00, A2 09:00, A3 10:00, C 12:00 on
1 Nov 2026, so every cited bound is earlier than the citing record's.

Two report members are added for Section 7 (README, "Retraction cases"): "retractions", the retractions the report
lists, and "differs_without_retraction", the number of adjacent held version pairs whose results differ where the
later one does not retract (Section 7.4). Both are absent when no step ran.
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
AT_LEAST = "urn:example:verdict-record:rule:at-least"
W, CIT, OTH, OTH2 = "writer.example", "citer.example", "other.example", "third.example"
KEYS = {W: "key-w", CIT: "key-c", OTH: "key-o", OTH2: "key-t", "verifier.example": "key-v",
        "payer.example": "key-p", "authority.example": "key-a", "issuer.example": "key-i", "agent.example": "key-g",
        "grantor.example": "key-r"}
ANCHORS = {"writers": {w: [k] for w, k in sorted(KEYS.items())}}
UB_TOP = "2026-11-01T12:00:00.000000Z"
UB1, UB2, UB3 = "2026-11-01T08:00:00.000000Z", "2026-11-01T09:00:00.000000Z", "2026-11-01T10:00:00.000000Z"
UB_LATE = "2026-11-02T09:00:00.000000Z"
POLICY = {"judgement_kinds": ["model-decision"], "formats": [OPAQUE, VR], "citation_depth": 2}
X = C({"item": "x", "note": "an opaque test item"})
Y_NOT_HELD = C({"item": "y", "note": "an item no case gives the checker"})
P3 = {"1": "PASS", "2": "PASS", "3": "PASS"}
HELD2 = {"1": "PASS", "2": "NOT RUN", "3": "PASS"}


def rec(writer, version, value, mn, result, cites=((OPAQUE, X),), key="k-a", kind="check-run", supersedes=None,
        retracts=None, inputs=None, rule=AT_LEAST, claim="The value is at least the minimum."):
    body = {"claim": {"text": claim}}
    if rule == AT_LEAST and value is not None:
        body.update(value=value, min=mn)
    if retracts is not None:
        body["retracts"] = retracts
    r = {"v": "verdict-record/1", "kind": kind, "key": key, "version": version, "writer": writer,
         "actor": {"type": "system", "id": "checker-1", "model": "none", "model_version": "0"},
         "act_time": "2026-11-01T07:00:00.000000Z",
         "evidence": [{"format": f, "sha256": H(b)} for f, b in cites],
         "check": {"rule": rule, "inputs": inputs if inputs is not None else
                   ({"value": "value", "min": "min"} if rule == AT_LEAST else {}), "result": result},
         "body": body}
    if supersedes is not None:
        r["supersedes"] = H(supersedes)
    return C(r)


def cont(b, writer, key_ref=None):
    return {"kind": "test-writer-key", "record_sha256": H(b), "writer": writer, "key_ref": key_ref or KEYS[writer]}


def held(b, ub=None, container=True):
    """An item the checker holds: a verdict record with its bound and a container under its writer's key."""
    it = {"b64": B(b)}
    if ub is not None:
        it["upper_time_bound"] = ub
    if container is True:
        it["container"] = cont(b, json.loads(b)["writer"])
    elif container:
        it["container"] = container
    return it


def E(state, relied, ub, stopped, why, cycle=False):
    """One entry of the report's retractions list (README, "Retraction cases")."""
    return {"state": state, "relied_on": relied, "upper_time_bound": ub if relied else None,
            "walk_stopped_at": stopped, "walk_why": why, "in_cycle": cycle}


def srt(es):
    return sorted(es, key=lambda e: json.dumps(e, sort_keys=True))


vectors = []
SECTION = {"VR": "draft-wright-verdict-record-06 Section %s", "PAY": "draft-wright-payment-verdict-intent-01 Section %s",
           "AUTH": "draft-wright-agent-authority-record-01 Section %s"}


def V(n, slug, draft, sec, role, desc, top, items, state, steps, named, not_relied, retr, differs, decided_by,
      policy=POLICY, top_container=None, ub_top=UB_TOP):
    exp = {"state": state, "named": named, "not_relied_on": not_relied, "role": role}
    if steps is None:
        exp["no_step_runs"] = True
        exp["steps"] = None
    else:
        exp["steps"] = steps
        exp["retractions"] = srt(retr)
        exp["differs_without_retraction"] = differs
    v = {"name": "r%02d-%s" % (n, slug), "section": SECTION[draft] % sec, "description": desc,
         "record_b64": B(top), "record_sha256": H(top),
         "evidence_items": [{"b64": B(X)}] + list(items), "upper_time_bound": ub_top,
         "policy": policy, "policy_sha256": H(C(policy)), "expected": exp, "hold": ["test_writer_key.py"],
         "trust_anchors": ANCHORS}
    if top_container is not None:
        v["container"] = top_container
    v["decided_by"] = decided_by
    vectors.append(v)


# ---------------------------------------------------------------- the shared records
A1 = rec(W, 1, 5, 3, "pass")
A2 = rec(W, 2, 5, 7, "fail", supersedes=A1, retracts=True)
Cbase = rec(CIT, 1, 2, 1, "pass", cites=((VR, A1), (OPAQUE, X)), key="k-c")
A2_RELIED = E("released", True, UB2, 1, "version 1")

# ---------------------------------------------------------------- VR-01: retracts is true or false; not true in v1
V(1, "retracts-true-in-version-1", "VR", "2.2", "bites",
  "A version 1 record whose body has retracts true. Section 2.2 refuses it before any step.",
  rec(W, 1, 5, 3, "pass", retracts=True), [], "refused", None, "Section 2.2", 0, None, None,
  "Any other value, or the value true in a record whose version is 1, breaks this section.")
V(2, "retracts-not-boolean", "VR", "2.2", "bites",
  "A version 1 record whose body has retracts \"yes\". Section 2.2 refuses it before any step.",
  rec(W, 1, 5, 3, "pass", retracts="yes"), [], "refused", None, "Section 2.2", 0, None, None,
  "Its value is true or false.")
V(3, "retracts-false-in-version-1", "VR", "2.2", "admits",
  "A version 1 record whose body has retracts false: released.",
  rec(W, 1, 5, 3, "pass", retracts=False), [], "released", P3, "PASS", 0, [], 0,
  "Its value is true or false.")

# ---------------------------------------------------------------- VR-02: a relied-on retraction holds what rests on it
V(4, "cites-retracted-record", "VR", "7.3", "bites",
  "C cites A1. The checker holds A2, a released retraction of A1, and relies on it. Step 2 is NOT RUN, naming A1 and "
  "A2: held.",
  Cbase, [held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "So a record that cites a retracted record is held, unless a step FAILs.")
C_BOUND = rec(CIT, 1, None, None, "pass", cites=((VR, A1), (OPAQUE, X)), key="k-c",
              inputs={"value": {"evidence": 0, "pointer": "/body/value"}, "min": {"evidence": 0, "pointer": "/body/min"}})
V(5, "input-bound-to-retracted-record", "VR", "7.3", "bites",
  "C binds both inputs of step 3 to A1, which A2 retracts. Step 2 is NOT RUN for A1, and step 3 is NOT RUN for each "
  "input bound to it: held.",
  C_BOUND, [held(A1, UB1), held(A2, UB2)], "held", {"1": "PASS", "2": "NOT RUN", "3": "NOT RUN"},
  "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "It makes step 2 NOT RUN for the retracted item, and step 3 NOT RUN for each input bound to that item")
B1 = rec(OTH, 1, 4, 1, "pass", cites=((VR, A1), (OPAQUE, X)), key="k-b")
V(6, "rests-through-another-record", "VR", "7.3", "bites",
  "C cites B, and B cites A1, which A2 retracts. B is held, so C does not rely on B: held.",
  rec(CIT, 1, 2, 1, "pass", cites=((VR, B1), (OPAQUE, X)), key="k-c"),
  [held(B1, UB3), held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "A record that rests on a retracted record through other records is held in the same way.")
V(7, "cites-record-no-retraction-held", "VR", "7.3", "admits",
  "C cites A1. The checker holds no retraction of A1: released.",
  Cbase, [held(A1, UB1)], "released", P3, "PASS", 0, [], 0,
  "So a record that cites a retracted record is held, unless a step FAILs.")

# ---------------------------------------------------------------- VR-03: only retracts makes a retraction
A2_SAME_RETRACTS = rec(W, 2, 5, 3, "pass", supersedes=A1, retracts=True)
V(8, "retraction-with-same-result", "VR", "7.1", "bites",
  "A2 retracts A1 with the same result as A1. It is still a retraction: held.",
  Cbase, [held(A1, UB1), held(A2_SAME_RETRACTS, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "Only that member makes a version a retraction, whatever its result.")
A2_SAME = rec(W, 2, 5, 3, "pass", supersedes=A1)
V(9, "later-version-not-retraction", "VR", "7.1", "admits",
  "A2 is a later version of A1 with the same result, and does not retract. C's citation of A1 does not change: "
  "released.",
  Cbase, [held(A1, UB1), held(A2_SAME, UB2)], "released", P3, "PASS", 0, [], 0,
  "A later version that is not a retraction does not change a citation of the earlier version.")

# ---------------------------------------------------------------- VR-04: the walk
A3_R = rec(W, 3, 5, 7, "fail", supersedes=A2_SAME, retracts=True)
V(10, "walk-reaches-two-versions-back", "VR", "7.1", "bites",
  "A3 retracts and supersedes A2, which supersedes A1. The walk of A3 reaches A2 and A1, so A3 retracts A1: held.",
  Cbase, [held(A1, UB1), held(A2_SAME, UB2), held(A3_R, UB3)], "held", HELD2, "NOT RUN at step 2", 1,
  [E("released", True, UB3, 1, "version 1")], 0,
  "A retraction retracts each earlier version that its walk reaches.")
A2_OTHER_WRITER = rec(OTH, 2, 5, 7, "fail", supersedes=A1, retracts=True)
V(11, "walk-stops-at-other-writer", "VR", "7.1", "admits",
  "A version 2 by other.example with the same kind and key supersedes A1 and retracts. The walk takes no step, "
  "because the writers differ: released.",
  Cbase, [held(A1, UB1), held(A2_OTHER_WRITER, UB2)], "released", P3, "PASS", 0,
  [E("released", True, UB2, 2, "not adjacent")], 0,
  "So only the writer of a record can retract it.")
A2_REFUSED = rec(W, 2, 5, 3, "fail", supersedes=A1)
A3_OVER_REFUSED = rec(W, 3, 5, 7, "fail", supersedes=A2_REFUSED, retracts=True)
V(12, "walk-through-refused-version", "VR", "7.1", "bites",
  "A2 states \"fail\" where its rule gives \"pass\", so its own state is refused. A3 retracts A2. The walk passes "
  "through A2 to A1, because the state of a version on the walk does not matter: held. A2 differs from A1 and does "
  "not retract.",
  Cbase, [held(A1, UB1), held(A2_REFUSED, UB2), held(A3_OVER_REFUSED, UB3)], "held", HELD2, "NOT RUN at step 2", 1,
  [E("released", True, UB3, 1, "version 1")], 1,
  "The state of a version on the walk does not matter.")
V(13, "retraction-does-not-retract-itself", "VR", "7.1", "admits",
  "C cites A2, the retraction itself. A2 does not retract itself: released.",
  rec(CIT, 1, 2, 1, "pass", cites=((VR, A2), (OPAQUE, X)), key="k-c"),
  [held(A1, UB1), held(A2, UB2)], "released", P3, "PASS", 0, [], 0,
  "It does not retract itself.")

# ---------------------------------------------------------------- VR-05: the container condition
V(14, "walk-stops-at-container", "VR", "7.1", "bites",
  "A1's container names a key that the trust anchors do not list for writer.example. The walk of A2 does not step "
  "to A1: released.",
  Cbase, [held(A1, UB1, cont(A1, W, "key-unknown")), held(A2, UB2)], "released", P3, "PASS", 0,
  [E("released", True, UB2, 2, "container")], 0,
  "It steps only to a held version whose container shows that the key that bound it belongs to the writer")
V(15, "walk-steps-container-shows", "VR", "7.1", "admits",
  "As r14, but A1's container names the writer's own key. The walk steps to A1: held.",
  Cbase, [held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "It steps only to a held version whose container shows that the key that bound it belongs to the writer")

# ---------------------------------------------------------------- VR-06: two versions with the same number
A1_CONFLICT = rec(W, 1, 6, 3, "pass")
V(16, "conflicting-version-1", "VR", "7.1", "bites",
  "The checker holds A1 and another version 1 of the same writer, kind and key. The walk of A2 steps to neither. "
  "Step 2 is NOT RUN for C's citation of A1, naming both: held.",
  Cbase, [held(A1, UB1), held(A1_CONFLICT, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1,
  [E("released", True, UB2, 2, "two versions")], 0,
  "So presenting a conflicting version cannot let a step PASS.")
A2_CONFLICT = rec(W, 2, 6, 3, "pass", supersedes=A1)
V(17, "conflict-above-cited-version", "VR", "7.1", "bites",
  "A3 retracts A2. The checker holds two versions 2. The walk of A3 steps to neither. C cites A1, a version below "
  "them: step 2 is NOT RUN, naming both: held.",
  Cbase, [held(A1, UB1), held(A2_SAME, UB2), held(A2_CONFLICT, UB2), held(A3_R, UB3)], "held", HELD2,
  "NOT RUN at step 2", 1, [E("released", True, UB3, 3, "two versions")], 0,
  "Step 2 is then NOT RUN for each citation of either of them, or of a version below them, naming both.")
V(18, "conflict-without-retraction", "VR", "7.1", "admits",
  "The checker holds two versions 1, and no retraction. No walk is taken: released.",
  Cbase, [held(A1, UB1), held(A1_CONFLICT, UB1)], "released", P3, "PASS", 0, [], 0,
  "Where the checker holds two different records with the same writer, kind, key and version, the walk steps to "
  "neither.")

# ---------------------------------------------------------------- VR-07: reliance only on a released retraction
A2_MISSING_ITEM = rec(W, 2, 5, 7, "fail", cites=((OPAQUE, Y_NOT_HELD),), supersedes=A1, retracts=True)
V(19, "retraction-held-not-relied-on", "VR", "7.3", "bites",
  "A2 cites an item that the checker does not hold, so A2 is held. The checker does not rely on it: released.",
  Cbase, [held(A1, UB1), held(A2_MISSING_ITEM, UB2)], "released", P3, "PASS", 0,
  [E("held", False, None, 1, "version 1")], 0,
  "A checker relies on a retraction only when its state for the retraction is released.")
D1 = rec(OTH, 1, 4, 1, "pass", key="k-d")
D2 = rec(OTH, 2, 4, 9, "fail", supersedes=D1, retracts=True, key="k-d")
A2_CITES_D1 = rec(W, 2, 5, 7, "fail", cites=((VR, D1), (OPAQUE, X)), supersedes=A1, retracts=True)
V(20, "retraction-held-by-retraction", "VR", "7.3", "bites",
  "A2 retracts A1 and cites D1. The checker holds D2, a retraction of D1, and relies on it. So A2 is held, the checker "
  "does not rely on A2, and C's citation of A1 PASSes: released.",
  Cbase, [held(A1, UB1), held(A2_CITES_D1, UB2), held(D1, UB1), held(D2, UB2)], "released", P3, "PASS", 0,
  [E("held", False, None, 1, "version 1")], 0,
  "A retraction that makes another retraction held also brings it about.")
V(21, "retraction-released-relied-on", "VR", "7.3", "admits",
  "As r20, without D2. A2 is released, and the checker relies on it: held.",
  Cbase, [held(A1, UB1), held(A2_CITES_D1, UB2), held(D1, UB1)], "held", HELD2, "NOT RUN at step 2", 1,
  [A2_RELIED], 0,
  "A checker relies on a retraction only when its state for the retraction is released.")
V(22, "retraction-without-container", "VR", "7.3", "bites",
  "A2 comes with no container. Section 3 makes its state held, so the checker does not rely on it: released.",
  Cbase, [held(A1, UB1), held(A2, UB2, container=None)], "released", P3, "PASS", 0,
  [E("held", False, None, 1, "version 1")], 0,
  "The state of a retraction that the checker holds is an input that the checker computes from bytes it holds")

# ---------------------------------------------------------------- VR-08: no undoing; retraction of a retraction
A3_UNDO = rec(W, 3, 5, 3, "pass", supersedes=A2)
V(23, "later-version-does-not-undo", "VR", "7.1", "bites",
  "A3 supersedes the retraction A2, gives \"pass\" again, and does not retract. A2 still retracts A1: held. A3 differs "
  "from A2 and does not retract.",
  Cbase, [held(A1, UB1), held(A2, UB2), held(A3_UNDO, UB3)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 1,
  "A later version does not undo a retraction.")
A3_RR = rec(W, 3, 5, 3, "pass", supersedes=A2, retracts=True)
V(24, "retraction-of-retraction", "VR", "7.1", "bites",
  "A3 retracts the retraction A2. Each retracts A1: held, with both listed.",
  Cbase, [held(A1, UB1), held(A2, UB2), held(A3_RR, UB3)], "held", HELD2, "NOT RUN at step 2", 1,
  [A2_RELIED, E("released", True, UB3, 1, "version 1")], 0,
  "A retraction of a retraction retracts the versions before both, where the walk reaches them.")
V(25, "cites-latest-version", "VR", "7.1", "admits",
  "As r24, but C cites A3, the latest version, which no retraction retracts: released.",
  rec(CIT, 1, 2, 1, "pass", cites=((VR, A3_RR), (OPAQUE, X)), key="k-c"),
  [held(A1, UB1), held(A2, UB2), held(A3_RR, UB3)], "released", P3, "PASS", 0, [], 0,
  "A later version does not undo a retraction.")

# ---------------------------------------------------------------- VR-09: dependence and cycles
A2_SELF = rec(W, 2, 5, 7, "fail", cites=((VR, A1), (OPAQUE, X)), supersedes=A1, retracts=True)
V(26, "retraction-depends-on-itself", "VR", "7.1", "bites",
  "A2 retracts A1 and cites A1 as \"verdict-record/1\". It depends on itself, so the checker relies on no retraction "
  "in that cycle: released, with A2 named.",
  Cbase, [held(A1, UB1), held(A2_SELF, UB2)], "released", P3, "PASS", 0,
  [E("released", False, None, 1, "version 1", True)], 0,
  "If R depends on itself, directly or through other retractions, the checker relies on no retraction in that cycle.")
A2_CITES_OPAQUE = rec(W, 2, 5, 7, "fail", cites=((OPAQUE, A1), (OPAQUE, X)), supersedes=A1, retracts=True)
V(27, "retraction-cites-bytes-other-format", "VR", "7.1", "admits",
  "A2 retracts A1 and cites A1's bytes under the opaque format. It does not depend on itself: held.",
  Cbase, [held(A1, UB1), held(A2_CITES_OPAQUE, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "To refer to such a version, a retraction cites its bytes under another format")
D2_CITES_A1 = rec(OTH, 2, 4, 9, "fail", cites=((VR, A1), (OPAQUE, X)), supersedes=D1, retracts=True, key="k-d")
V(28, "two-retractions-in-a-cycle", "VR", "7.1", "bites",
  "A2 retracts A1 and cites D1. D2 retracts D1 and cites A1. Each depends on the other. The checker relies on neither "
  "and names both: released.",
  Cbase, [held(A1, UB1), held(A2_CITES_D1, UB2), held(D1, UB1), held(D2_CITES_A1, UB2)], "released", P3, "PASS", 0,
  [E("released", False, None, 1, "version 1", True), E("released", False, None, 1, "version 1", True)], 0,
  "If R depends on itself, directly or through other retractions, the checker relies on no retraction in that cycle.")
V(29, "decide-dependency-first", "VR", "7.1", "bites",
  "The records of r20. A2 depends on D2, so the checker decides on D2 first. It relies on D2, so A2 is held: released.",
  Cbase, [held(A1, UB1), held(A2_CITES_D1, UB2), held(D1, UB1), held(D2, UB2)], "released", P3, "PASS", 0,
  [E("held", False, None, 1, "version 1")], 0,
  "It decides whether it relies on S before it decides on any retraction that depends on S.")
A2_CITES_D1_OPAQUE = rec(W, 2, 5, 7, "fail", cites=((OPAQUE, D1), (OPAQUE, X)), supersedes=A1, retracts=True)
V(30, "no-dependence-other-format", "VR", "7.1", "admits",
  "As r29, but A2 cites D1's bytes under the opaque format. A2 does not depend on D2, so A2 is released: held.",
  Cbase, [held(A1, UB1), held(A2_CITES_D1_OPAQUE, UB2), held(D1, UB1), held(D2, UB2)], "held", HELD2,
  "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "R depends on S when the check of R follows a citation at step 2 to a record that the walk of S reaches.")

# ---------------------------------------------------------------- VR-10: depth
E1 = rec(OTH2, 1, 4, 1, "pass", key="k-e")
A2_CITES_E1 = rec(W, 2, 5, 7, "fail", cites=((VR, E1), (OPAQUE, X)), supersedes=A1, retracts=True)
V(31, "retraction-checked-at-depth-2", "VR", "7.1", "bites",
  "C cites B, which cites A1. A1 is reached at depth 2, so A2 is checked as if at depth 2. A2 cites E1, at depth 3, "
  "beyond citation_depth 2. A2 is held. The checker does not rely on it, B is released: released.",
  rec(CIT, 1, 2, 1, "pass", cites=((VR, B1), (OPAQUE, X)), key="k-c"),
  [held(B1, UB3), held(A1, UB1), held(A2_CITES_E1, UB2), held(E1, UB1)], "released", P3, "PASS", 0,
  [E("held", False, None, 1, "version 1")], 0,
  "The checker checks a retraction of a record that it reaches at citation depth d as if the retraction were at "
  "depth d.")
V(32, "retraction-checked-at-depth-1", "VR", "7.1", "admits",
  "C cites A1 directly. A2 is checked as if at depth 1, and its citation of E1 is at depth 2. A2 is released: held.",
  Cbase, [held(A1, UB1), held(A2_CITES_E1, UB2), held(E1, UB1)], "held", HELD2, "NOT RUN at step 2", 1,
  [A2_RELIED], 0,
  "The checker checks a retraction of a record that it reaches at citation depth d as if the retraction were at "
  "depth d.")
POLICY_D1 = dict(POLICY, citation_depth=1)
V(33, "retraction-beyond-depth-not-shown", "VR", "7.3", "bites",
  "citation_depth is 1. C cites B, which cites A1 at depth 2. B is held for depth. The checker holds A2, but A1 is not "
  "reached, so the report lists no retraction: held.",
  rec(CIT, 1, 2, 1, "pass", cites=((VR, B1), (OPAQUE, X)), key="k-c"),
  [held(B1, UB3), held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [], 0,
  "The report then does not show whether a retraction lies there.", policy=POLICY_D1)
V(34, "retraction-within-depth-shown", "VR", "7.3", "admits",
  "As r33 with citation_depth 2. A1 is reached, and the report lists A2: held.",
  rec(CIT, 1, 2, 1, "pass", cites=((VR, B1), (OPAQUE, X)), key="k-c"),
  [held(B1, UB3), held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "No citation beyond citation_depth is followed.")

# ---------------------------------------------------------------- VR-11: resting
V(35, "rests-by-verdict-record-citation", "VR", "7.2", "bites",
  "C cites A1 as \"verdict-record/1\", so C rests on A1, and A2 retracts A1: held.",
  Cbase, [held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "Record B rests on record A when an entry of B's evidence has A's digest as its sha256 and names the format")
V(36, "cites-bytes-other-format", "VR", "7.2", "admits",
  "C cites A1's bytes under the opaque format. C does not rest on A1: released.",
  rec(CIT, 1, 2, 1, "pass", cites=((OPAQUE, A1), (OPAQUE, X)), key="k-c"),
  [held(A1, UB1), held(A2, UB2)], "released", P3, "PASS", 0, [], 0,
  "A record that cites A's bytes under another format does not rest on A.")

# ---------------------------------------------------------------- VR-12: never a FAIL
C_WRONG = rec(CIT, 1, None, None, "pass", cites=((VR, A1), (OPAQUE, X)), key="k-c",
              inputs={"value": {"evidence": 0, "pointer": "/body/min"}, "min": {"evidence": 0, "pointer": "/body/value"}})
V(37, "retraction-holds-not-fails", "VR", "7.3", "bites",
  "C binds value to A1's min (3) and min to A1's value (5), and states \"pass\": a re-run gives \"fail\". A2 retracts "
  "A1, so step 3 is NOT RUN, not FAIL: held.",
  C_WRONG, [held(A1, UB1), held(A2, UB2)], "held", {"1": "PASS", "2": "NOT RUN", "3": "NOT RUN"},
  "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "A retraction never makes a step FAIL.")
V(38, "no-retraction-fails", "VR", "7.3", "admits",
  "As r37 without A2. Step 3 re-runs and FAILs: refused.",
  C_WRONG, [held(A1, UB1)], "refused", {"1": "PASS", "2": "PASS", "3": "FAIL"}, "FAIL at step 3", 0, [], 0,
  "A retraction never makes a step FAIL.")

# ---------------------------------------------------------------- VR-13: the report lists the retractions
F1 = rec(OTH, 1, 4, 1, "pass", key="k-f")
F2_HELD = rec(OTH, 2, 4, 9, "fail", cites=((OPAQUE, Y_NOT_HELD),), supersedes=F1, retracts=True, key="k-f")
V(39, "two-retractions-listed", "VR", "7.3", "bites",
  "C cites A1 and F1. A2 retracts A1 and is released. F2 retracts F1 and is held. The report lists both, with their "
  "states and whether the checker relied on them: held.",
  rec(CIT, 1, 2, 1, "pass", cites=((VR, A1), (VR, F1), (OPAQUE, X)), key="k-c"),
  [held(A1, UB1), held(A2, UB2), held(F1, UB1), held(F2_HELD, UB2)], "held", HELD2, "NOT RUN at step 2", 1,
  [A2_RELIED, E("held", False, None, 1, "version 1")], 0,
  "For each, it gives the retraction's state and whether the checker relied on it.")
F2 = rec(OTH, 2, 4, 9, "fail", supersedes=F1, retracts=True, key="k-f")
V(40, "retraction-of-unreached-record-not-listed", "VR", "7.3", "admits",
  "The checker holds F2, a retraction of F1, but C does not reach F1. The report lists no retraction: released.",
  Cbase, [held(A1, UB1), held(F1, UB1), held(F2, UB2)], "released", P3, "PASS", 0, [], 0,
  "The report lists each retraction that the checker holds and that retracts a record this check reaches.")

# ---------------------------------------------------------------- VR-14: time
V(41, "retraction-later-than-record", "VR", "7.3", "bites",
  "A2's upper time bound is later than C's. The checker applies the retraction whatever its time, and states A2's "
  "bound: held.",
  Cbase, [held(A1, UB1), held(A2, UB_LATE)], "held", HELD2, "NOT RUN at step 2", 1,
  [E("released", True, UB_LATE, 1, "version 1")], 0,
  "It also states the upper time bound of each retraction that the checker relied on.")
V(42, "later-version-later-than-record", "VR", "7.3", "admits",
  "A later version of A1, bound later than C, that does not retract: released.",
  Cbase, [held(A1, UB1), held(A2_SAME, UB_LATE)], "released", P3, "PASS", 0, [], 0,
  "A state speaks as of the record's upper time bound, except that a checker applies a retraction whatever its time")

# ---------------------------------------------------------------- VR-15: a retracted record checked itself
V(43, "retracted-record-checked-itself", "VR", "7.3", "bites",
  "The checker checks A1 itself and holds A2. It reports A2 beside the state, and the state is unchanged: released.",
  A1, [held(A2, UB2)], "released", P3, "PASS", 0, [A2_RELIED], 0,
  "When a checker checks a retracted record itself, it reports each retraction it holds beside the state.",
  top_container=cont(A1, W), ub_top=UB1)
V(44, "record-checked-itself-no-retraction", "VR", "7.3", "admits",
  "The checker checks A1 itself and holds no retraction of it: released.",
  A1, [], "released", P3, "PASS", 0, [], 0,
  "The state of the retracted record does not change.", top_container=cont(A1, W), ub_top=UB1)

# ---------------------------------------------------------------- VR-16, VR-17: results of adjacent versions
A2_DIFF = rec(W, 2, 5, 7, "fail", supersedes=A1)
V(45, "result-differs-no-retraction", "VR", "7.4", "bites",
  "A2 gives \"fail\" where A1 gave \"pass\", and does not retract. It is not a retraction, so C is released, and the "
  "report counts one pair that differs without a retraction.",
  Cbase, [held(A1, UB1), held(A2_DIFF, UB2)], "released", P3, "PASS", 0, [], 1,
  "Where they differ as JSON values, its writer MUST set retracts to true.")
V(46, "result-differs-retracts", "VR", "7.4", "admits",
  "As r45, but A2 retracts: held, and no pair is counted.",
  Cbase, [held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "That version is a retraction, and propagation continues from it.")
V(47, "checked-version-differs-no-retraction", "VR", "7.4", "bites",
  "The checker checks A2, which differs from A1 and does not retract. A2 is released, and the report says that it "
  "differs without a retraction.",
  A2_DIFF, [held(A1, UB1)], "released", P3, "PASS", 0, [], 1,
  "Where they differ and the later one does not retract, the report says so.", top_container=cont(A2_DIFF, W),
  ub_top=UB2)
V(48, "checked-version-same-result", "VR", "7.4", "admits",
  "The checker checks A2, with the same result as A1, not retracting: released, and no pair is counted.",
  A2_SAME, [held(A1, UB1)], "released", P3, "PASS", 0, [], 0,
  "A new version with the same result need not retract.", top_container=cont(A2_SAME, W), ub_top=UB2)

# ---------------------------------------------------------------- VR-18: a closed question
J1 = rec(W, 1, None, None, "the claim holds", kind="model-decision", rule="judgement", key="k-j")
J2_CLOSED_R = rec(W, 2, None, None, {"closed": "the judged sentence was removed from the cited source"},
                  kind="model-decision", rule="judgement", key="k-j", supersedes=J1, retracts=True)
J2_CLOSED = rec(W, 2, None, None, {"closed": "the judged sentence was removed from the cited source"},
                kind="model-decision", rule="judgement", key="k-j", supersedes=J1)
CJ = rec(CIT, 1, 2, 1, "pass", cites=((VR, J1), (OPAQUE, X)), key="k-c")
V(49, "closed-question-retracts", "VR", "6", "bites",
  "J2 closes the question of J1 and retracts it. C cites J1: held.",
  CJ, [held(J1, UB1), held(J2_CLOSED_R, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "So the writer sets retracts to true, and the new version is a retraction")
V(50, "closed-question-no-retraction", "VR", "6", "admits",
  "J2 closes the question of J1 but does not retract. C is released, and the report counts one pair that differs.",
  CJ, [held(J1, UB1), held(J2_CLOSED, UB2)], "released", P3, "PASS", 0, [], 1,
  "The closed result differs from the earlier result.")

# ---------------------------------------------------------------- VR-21: the one absence a step reads
V(51, "version-on-walk-withheld", "VR", "7.3", "bites",
  "A3 retracts A2, which supersedes A1. A2 is not presented. The walk of A3 cannot step, so C's citation of A1 "
  "PASSes: released. The report lists no retraction, because nothing shows that A3 reaches A1.",
  Cbase, [held(A1, UB1), held(A3_R, UB3)], "released", P3, "PASS", 0, [], 0,
  "It can also withhold bytes that the checker needs to rely on one.")
V(52, "retraction-withheld", "VR", "7.3", "bites",
  "A2 exists but is not presented. Step 2 PASSes over A1: released.",
  Cbase, [held(A1, UB1)], "released", P3, "PASS", 0, [], 0,
  "A presenter can bring it about by withholding a retraction.")
V(53, "retraction-presented", "VR", "7.3", "admits",
  "As r52, with A2 presented: held.",
  Cbase, [held(A1, UB1), held(A2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [A2_RELIED], 0,
  "Step 2 PASSes over a cited verdict record when the checker relies on no retraction of it.")

# ---------------------------------------------------------------- payment -01: withdrawal signals
S1 = rec("verifier.example", 1, 5, 3, "pass", key="k-pay", kind="payment-settlement")
S2 = rec("verifier.example", 2, 5, 7, "fail", key="k-pay", kind="payment-settlement", supersedes=S1, retracts=True)
S2_OTHER_KEY = rec("verifier.example", 2, 5, 7, "fail", key="k-pay-other", kind="payment-settlement", supersedes=S1,
                   retracts=True)
S2_DIFF = rec("verifier.example", 2, 5, 7, "fail", key="k-pay", kind="payment-settlement", supersedes=S1)
S2_AUTH = rec("authority.example", 2, 5, 7, "fail", key="k-pay", kind="payment-settlement", supersedes=S1,
              retracts=True)
P = rec("payer.example", 1, 2, 1, "pass", cites=((VR, S1), (OPAQUE, X)), key="k-p", kind="payment-record")
S2_RELIED = E("released", True, UB2, 1, "version 1")
V(54, "verifier-signal-retracts", "PAY", "3.9", "bites",
  "The verifier writes S2, a later version of the settling record S1 with retracts true. It is a retraction, so a "
  "record that rests on S1 is held.",
  P, [held(S1, UB1), held(S2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [S2_RELIED], 0,
  "A withdrawal signal from the verifier is a retraction of the settling record")
V(55, "signal-walk-does-not-reach", "PAY", "3.9", "admits",
  "S2 has retracts true but another key. Its walk does not reach S1, so it is no withdrawal signal: released.",
  P, [held(S1, UB1), held(S2_OTHER_KEY, UB2)], "released", P3, "PASS", 0,
  [E("released", True, UB2, 2, "not adjacent")], 0,
  "Its walk reaches the settling record")
V(56, "changed-result-no-retraction", "PAY", "3.9", "bites",
  "S2 changes the result and does not retract. It is no withdrawal signal: released, and one pair differs.",
  P, [held(S1, UB1), held(S2_DIFF, UB2)], "released", P3, "PASS", 0, [], 1,
  "A later version that changes the result but does not retract is not a withdrawal signal either")
V(57, "changed-result-retracts", "PAY", "3.9", "admits",
  "S2 changes the result and retracts: held.",
  P, [held(S1, UB1), held(S2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [S2_RELIED], 0,
  "A later version that changes the result but does not retract is not a withdrawal signal either")
V(58, "signal-does-not-change-settling-state", "PAY", "3.9", "bites",
  "The checker checks S1 itself and holds S2. S1 stays released, with S2 reported beside it.",
  S1, [held(S2, UB2)], "released", P3, "PASS", 0, [S2_RELIED], 0,
  "A withdrawal signal does not change its state", top_container=cont(S1, "verifier.example"), ub_top=UB1)
V(59, "settling-record-no-signal", "PAY", "3.9", "admits",
  "The checker checks S1 itself and holds no withdrawal signal: released.",
  S1, [], "released", P3, "PASS", 0, [], 0,
  "A withdrawal signal does not change its state", top_container=cont(S1, "verifier.example"), ub_top=UB1)
V(60, "authority-record-does-not-retract", "PAY", "3.12", "bites",
  "An authority record with the settling record's kind and key supersedes S1 and has retracts true. Its writer is not "
  "the verifier, so its walk takes no step: released.",
  P, [held(S1, UB1), held(S2_AUTH, UB2)], "released", P3, "PASS", 0,
  [E("released", True, UB2, 2, "not adjacent")], 0,
  "Such an authority record does not retract the settling record.")
V(61, "verifier-retraction-retracts", "PAY", "3.12", "admits",
  "The verifier's own retraction S2: held.",
  P, [held(S1, UB1), held(S2, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [S2_RELIED], 0,
  "Such an authority record does not retract the settling record.")

# ---------------------------------------------------------------- authority -01: later versions
AR1 = rec("issuer.example", 1, 5, 3, "pass", key="k-auth", kind="agent-authority")
AR2_R = rec("issuer.example", 2, 5, 7, "fail", key="k-auth", kind="agent-authority", supersedes=AR1, retracts=True)
AR2_SAME = rec("issuer.example", 2, 5, 3, "pass", key="k-auth", kind="agent-authority", supersedes=AR1)
REVOCATION = rec("grantor.example", 2, 5, 7, "fail", key="k-auth", kind="agent-authority", supersedes=AR1,
                 retracts=True, claim="The grant is revoked.")
ACT = rec("agent.example", 1, 2, 1, "pass", cites=((VR, AR1), (OPAQUE, X)), key="k-act", kind="agent-act")
AR2_RELIED = E("released", True, UB2, 1, "version 1")
V(62, "authority-later-version-retracts", "AUTH", "4.1", "bites",
  "The issuer writes AR2, which changes the result of AR1 and retracts it. A record that rests on AR1 is held.",
  ACT, [held(AR1, UB1), held(AR2_R, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [AR2_RELIED], 0,
  "A checker that holds and relies on that retraction can check a record that rests on the earlier version.")
V(63, "authority-later-version-same-result", "AUTH", "4.1", "admits",
  "AR2 has the same result as AR1 and does not retract: released.",
  ACT, [held(AR1, UB1), held(AR2_SAME, UB2)], "released", P3, "PASS", 0, [], 0,
  "Where the later version changes the result")
V(64, "revocation-is-not-retraction", "AUTH", "4.1", "bites",
  "The grantor, not the issuer, writes a record with AR1's kind and key that supersedes AR1 and has retracts true. "
  "Its walk takes no step: released. A revocation does not retract the authority record.",
  ACT, [held(AR1, UB1), held(REVOCATION, UB2)], "released", P3, "PASS", 0,
  [E("released", True, UB2, 2, "not adjacent")], 0,
  "A revocation is not a retraction.")
V(65, "issuer-retraction-retracts", "AUTH", "4.1", "admits",
  "The issuer's own retraction AR2: held.",
  ACT, [held(AR1, UB1), held(AR2_R, UB2)], "held", HELD2, "NOT RUN at step 2", 1, [AR2_RELIED], 0,
  "A revocation is not a retraction.")
V(66, "later-version-without-retracts", "AUTH", "4.1", "admits",
  "AR2 is a later version of AR1 without retracts true. It is not a retraction: released.",
  ACT, [held(AR1, UB1), held(AR2_SAME, UB2)], "released", P3, "PASS", 0, [], 0,
  "A retraction is a later version of a verdict record")

for v in vectors:
    with open(os.path.join(HERE, v["name"] + ".json"), "w", encoding="utf-8") as f:
        json.dump(v, f, indent=2, ensure_ascii=False)
        f.write("\n")
print("%d retraction vectors written (r01-r%02d)" % (len(vectors), len(vectors)))
