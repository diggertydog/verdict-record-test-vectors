"""Vectors for draft-wright-verdict-record-06 (18 Dec 2026). Run after gen06b.py and after
tools/add_not_checked.py, then seal: python3 tools/answer_seal.py seal <reveal outside this repository>.

As in the other generators, every expected answer is written here by hand from the -06 sentence named in
decided_by, before the reference checker runs the case. The role of each case (bites or admits) is in the reveal.

g90-g94  -06 Section 2.2, not_checked: absent (refused), empty (released), one entry (released, and the report
         repeats it), a string (refused), an empty string in the array (refused).
g95-g96  -06 Section 2.2: an evidence entry whose digest sits under another name than sha256 FAILs step 2; the same
         record with sha256 is released.
g97      -06 Section 2.3: a claim ref that is in evidence, released (row 20: the rule had no admitting case).
d06-d10  -06 Sections 1.3, 4.4 and 5: a rule result is not a state. The merchant case's five outcomes are rule
         results (held/merchant_case.py). A record whose rule result is question-open or evidence-missing is
         released. A record that states "held" where the rule gives question-open is refused at step 3. A record
         whose rule result is the string "held" (rule echo) is released. Cited evidence not held makes it held.
r68      -06 Section 7.1: the cause of a stop at two versions does not reach a citation under another format.
r67      -06 Section 7.1: a retraction whose walk stops before two versions affects both, and one
         that cites one of them depends on itself. The checker relies on no retraction in that cycle.
This generator also repoints r30's decided_by to the -06 sentence that now defines dependence. Its record and its
answer do not change.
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
MERCHANT = "urn:example:verdict-record:rule:merchant-case:v1"
ECHO = "urn:example:verdict-record:rule:echo:v1"
UB = "2026-11-01T12:00:00.000000Z"
POLICY = {"judgement_kinds": ["model-decision"], "formats": [OPAQUE, VR], "citation_depth": 2}
P3 = {"1": "PASS", "2": "PASS", "3": "PASS"}
ITEM = b"evidence item one: an opaque test item"
D06 = "draft-wright-verdict-record-06 Section %s"


def rec(evidence, check, body, not_checked=(), drop_nc=False, nc_raw=None):
    r = {"v": VR, "kind": "check-run", "key": "k-rev", "version": 1, "supersedes": None, "writer": "issuer.example",
         "actor": {"type": "system", "id": "runner-1", "model": "none", "model_version": "0"},
         "act_time": "2026-11-01T10:00:00.000000Z", "evidence": evidence, "check": check, "body": body}
    if nc_raw is not None:
        r["not_checked"] = nc_raw
    elif not drop_nc:
        r["not_checked"] = list(not_checked)
    return C(r)


def at_least(**kw):
    return rec([{"format": OPAQUE, "sha256": H(ITEM)}],
               {"rule": AT_LEAST, "inputs": {"value": "measured", "min": "threshold"}, "result": "pass"},
               {"claim": {"text": "The measured value is at least the threshold."}, "measured": 7, "threshold": 5},
               **kw)


vectors = []


def V(name, sec, role, desc, top, items, state, steps, named, decided_by, hold=(), extra=None):
    exp = {"state": state, "named": named, "role": role}
    if steps is None:
        exp["no_step_runs"] = True
        exp["steps"] = None
    else:
        exp["steps"] = steps
    if extra:
        exp.update(extra)
    v = {"name": name, "section": D06 % sec, "description": desc, "record_b64": B(top), "record_sha256": H(top),
         "evidence_items": [{"b64": B(b)} for b in items], "upper_time_bound": UB, "policy": POLICY,
         "policy_sha256": H(C(POLICY)), "expected": exp}
    if hold:
        v["hold"] = list(hold)
    v["decided_by"] = decided_by
    vectors.append(v)


# ---------------------------------------------------------------- not_checked (row 2)
V("g90-not-checked-absent", "2.2", "bites",
  "The record of g91 without the member not_checked. It does not state its scope: refused by Section 2.2.",
  at_least(drop_nc=True), [ITEM], "refused", None, "Section 2.2",
  "A record without the member does not state its scope, so it breaks this section.")
V("g91-not-checked-empty", "2.2", "admits",
  "not_checked is the empty array: the issuer names nothing that it left unchecked. Released.",
  at_least(), [ITEM], "released", P3, "PASS",
  "An empty array states that the issuer names nothing that it left unchecked.")
V("g92-not-checked-one-entry", "2.2, 4.4", "admits",
  "not_checked names one thing the issuer did not check. No step reads it: released. The report repeats it.",
  at_least(not_checked=["whether the threshold was the one in force"]), [ITEM], "released", P3, "PASS",
  "The report repeats the record's not_checked list, as the issuer's statement.")
V("g93-not-checked-a-string", "2.2", "bites",
  "not_checked is a string, not an array: refused by Section 2.2.",
  at_least(nc_raw="whether the threshold was the one in force"), [ITEM], "refused", None, "Section 2.2",
  "An array of strings, each of them non-empty.")
V("g94-not-checked-empty-string", "2.2", "bites",
  "not_checked holds an empty string: refused by Section 2.2.",
  at_least(nc_raw=[""]), [ITEM], "refused", None, "Section 2.2",
  "An array of strings, each of them non-empty.")

# ---------------------------------------------------------------- the digest names its rule (row 3)
SHA3 = hashlib.sha3_256(ITEM).hexdigest()
G95 = rec([{"format": OPAQUE, "sha3-256": SHA3}],
          {"rule": AT_LEAST, "inputs": {"value": "measured", "min": "threshold"}, "result": "pass"},
          {"claim": {"text": "The measured value is at least the threshold."}, "measured": 7, "threshold": 5})
V("g95-entry-digest-under-another-name", "2.2", "bites",
  "The evidence entry gives the SHA3-256 digest of the item under the name sha3-256, in place of sha256. The entry "
  "breaks Section 2.2 inside evidence, which step 2 reads: FAIL at step 2, refused.",
  G95, [ITEM], "refused", {"1": "PASS", "2": "FAIL", "3": "PASS"}, "FAIL at step 2",
  "An entry that gives its digest under another name breaks this section.")
V("g96-entry-digest-named-sha256", "2.2", "admits",
  "g95 with the entry's digest under sha256, the name this document gives it: released.",
  at_least(), [ITEM], "released", P3, "PASS",
  "Its name names the rule by which the digest was computed: SHA-256 over the item's exact bytes.")


ENTRY = {"format": OPAQUE, "sha256": H(ITEM)}
G97 = rec([ENTRY], {"rule": AT_LEAST, "inputs": {"value": "measured", "min": "threshold"}, "result": "pass"},
          {"claim": {"ref": ENTRY}, "measured": 7, "threshold": 5})
V("g97-claim-ref-in-evidence-released", "2.3", "admits",
  "body.claim is a ref, and the same entry is in evidence: released. Until this case no released case used a ref, "
  "so the rule of Section 2.3 had cases that bite it (c11, g36) and none that admits it.",
  G97, [ITEM], "released", P3, "PASS",
  "When ref is used, the same entry MUST also appear in evidence.")


# ---------------------------------------------------------------- rule results and states (row 4)
def case_item(law, policy, owed, cited):
    return C({"law": law, "policy": policy, "owed": owed, "cited": cited})


def merchant(item, result, cite_item=True):
    ev = [{"format": OPAQUE, "sha256": H(item)}]
    return rec(ev, {"rule": MERCHANT, "inputs": {"case": {"evidence": 0, "pointer": ""}}, "result": result},
               {"claim": {"text": "The agent payment of the merchant case complies."}})


OPEN = case_item("open", "kept", ["receipt"], ["receipt"])
MISSING = case_item("kept", "kept", ["receipt", "delivery"], ["receipt"])
RR = {"rule_ran": "specification"}
V("d06-rule-result-question-open-released", "5", "admits",
  "The merchant case with an open legal question. The rule gives question-open, and the record states it. A rule "
  "result is not a state: released.", merchant(OPEN, "question-open"), [OPEN], "released", P3, "PASS",
  "None of the five is a state.", hold=["merchant_case.py"], extra=RR)
V("d07-rule-result-stated-as-held-refused", "5", "bites",
  "The case of d06. The record states \"held\", the -05 reading of the fifth outcome. The re-run gives "
  "question-open: FAIL at step 3, refused.", merchant(OPEN, "held"), [OPEN], "refused",
  {"1": "PASS", "2": "PASS", "3": "FAIL"}, "FAIL at step 3",
  "Each is a rule result with its own name:", hold=["merchant_case.py"], extra=RR)
V("d08-rule-result-evidence-missing-released", "5", "admits",
  "The case owes a delivery record that the record does not cite. The rule gives evidence-missing, and the record "
  "states it: released.", merchant(MISSING, "evidence-missing"), [MISSING], "released", P3, "PASS",
  "The result evidence-missing names an owed record that the record does not cite.", hold=["merchant_case.py"],
  extra=RR)
V("d09-cited-case-not-held-held", "5", "bites",
  "The record of d08, but the checker does not hold the cited case item. Step 2 is NOT RUN, and so is step 3, "
  "whose input is bound to it: held.", merchant(MISSING, "evidence-missing"), [], "held",
  {"1": "PASS", "2": "NOT RUN", "3": "NOT RUN"}, "NOT RUN at step 2",
  "It makes step 2 NOT RUN, and the record is held unless a step FAILs.", hold=["merchant_case.py"], extra={"not_relied_on": 1})
ECHO_REC = rec([{"format": OPAQUE, "sha256": H(ITEM)}],
               {"rule": ECHO, "inputs": {"value": "said"}, "result": "held"},
               {"claim": {"text": "The rule result is the word in body."}, "said": "held"})
V("d10-rule-result-string-held-released", "4.4", "bites",
  "Rule echo gives the string held, and the record states it. Steps 1 to 3 PASS, so the state is released.",
  ECHO_REC, [ITEM], "released", P3, "PASS",
  "A record whose rule result is the string \"held\" is released when steps 1 to 3 PASS.",
  hold=["merchant_case.py"], extra=RR)

# ---------------------------------------------------------------- dependence through the stop (row 9)
W, CIT = "writer.example", "citer.example"
ANCHORS = {"writers": {W: ["key-w"], CIT: ["key-c"]}}
X = C({"item": "x", "note": "an opaque test item"})


def vrec(writer, version, value, cites, supersedes=None, retracts=None):
    body = {"claim": {"text": "The value is at least the minimum."}, "value": value, "min": 3}
    if retracts is not None:
        body["retracts"] = retracts
    r = {"v": VR, "kind": "check-run", "key": "k-a", "version": version, "writer": writer,
         "actor": {"type": "system", "id": "checker-1", "model": "none", "model_version": "0"},
         "act_time": "2026-11-01T07:00:00.000000Z", "evidence": [{"format": f, "sha256": H(b)} for f, b in cites],
         "check": {"rule": AT_LEAST, "inputs": {"value": "value", "min": "min"}, "result": "pass"},
         "body": body, "not_checked": []}
    if supersedes is not None:
        r["supersedes"] = H(supersedes)
    return C(r)


A1a = vrec(W, 1, 5, [(OPAQUE, X)])
A1b = vrec(W, 1, 6, [(OPAQUE, X)])
S2 = vrec(W, 2, 4, [(OPAQUE, X), (VR, A1b)], supersedes=A1a, retracts=True)
T = vrec(CIT, 1, 9, [(OPAQUE, X), (VR, A1b)])


def held_item(b, ub):
    return {"b64": B(b), "upper_time_bound": ub,
            "container": {"kind": "test-writer-key", "record_sha256": H(b), "writer": W, "key_ref": "key-w"}}


r67 = {"name": "r67-stop-at-two-versions-self-dependence", "section": D06 % "7.1",
       "description": "Two held versions 1 of one record, A1a and A1b. A2 retracts, supersedes A1a and cites A1b as "
                      "\"verdict-record/1\". Its walk stops before the two versions, so A2 affects both. A2 cites one "
                      "of them, so it depends on itself. The checker relies on no retraction in that cycle, and the "
                      "report names it. C cites A1b: released. Before -06, dependence named only what a "
                      "walk reaches, and the order of these checks was not defined.",
       "record_b64": B(T), "record_sha256": H(T),
       "evidence_items": [{"b64": B(X)}, held_item(A1a, "2026-11-01T08:00:00.000000Z"),
                          held_item(A1b, "2026-11-01T08:00:00.000000Z"),
                          held_item(S2, "2026-11-01T09:00:00.000000Z")],
       "upper_time_bound": UB, "policy": POLICY, "policy_sha256": H(C(POLICY)),
       "expected": {"state": "released", "named": "PASS", "steps": P3, "not_relied_on": 0, "role": "bites",
                    "retractions": [{"state": "released", "relied_on": False, "upper_time_bound": None,
                                     "walk_stopped_at": 2, "walk_why": "two versions", "in_cycle": True}],
                    "differs_without_retraction": 0},
       "hold": ["test_writer_key.py"], "trust_anchors": ANCHORS,
       "decided_by": "A retraction that cites, with the format \"verdict-record/1\", a version that it affects "
                     "depends on itself."}
vectors.append(r67)

# r68 (third non-writer read, NX07): the cause of 7.1 reaches only citations with the format
# "verdict-record/1" (vrcheck applies it inside that branch). A citation of the bytes under another format is not
# affected, which is the route 7.1 gives a retraction for a version it affects. Answer written by hand first.
S2o = vrec(W, 2, 4, [(OPAQUE, X), (OPAQUE, A1b)], supersedes=A1a, retracts=True)
To = vrec(CIT, 1, 9, [(OPAQUE, X), (OPAQUE, A1b)])
r68 = {"name": "r68-stop-at-two-versions-other-format-released", "section": D06 % "7.1",
       "description": "Two held versions 1 of one record, A1a and A1b. A2 retracts and supersedes A1a, and cites A1b's "
                      "bytes under the opaque format. Its walk stops before the two versions. A2 does not depend on "
                      "itself, so the checker relies on it. C cites A1b's bytes under the opaque format, not as "
                      "\"verdict-record/1\". The cause of Section 7.1 does not reach that citation: released. r16 is "
                      "the same stop with a \"verdict-record/1\" citation: held.",
       "record_b64": B(To), "record_sha256": H(To),
       "evidence_items": [{"b64": B(X)}, held_item(A1a, "2026-11-01T08:00:00.000000Z"),
                          held_item(A1b, "2026-11-01T08:00:00.000000Z"),
                          held_item(S2o, "2026-11-01T09:00:00.000000Z")],
       "upper_time_bound": UB, "policy": POLICY, "policy_sha256": H(C(POLICY)),
       "expected": {"state": "released", "named": "PASS", "steps": P3, "not_relied_on": 0, "role": "admits",
                    "retractions": [], "differs_without_retraction": 0},
       "hold": ["test_writer_key.py"], "trust_anchors": ANCHORS,
       "decided_by": "A citation of their bytes under another format is not affected."}
vectors.append(r68)

p = os.path.join(HERE, "r30-no-dependence-other-format.json")
v = json.load(open(p, encoding="utf-8"))
v["decided_by"] = "R depends on S when the check of R follows a citation at step 2 to a record that S affects."
v["description"] = ("As r29, but A2 cites D1's bytes under the opaque format. So A2 does not depend on D2. The "
                    "checker decides on A2 on its own, A2 is released, and the checker relies on it. So C's citation "
                    "of A1 is NOT RUN at step 2, and C is held.")   # reading A16: "released: held" read two ways
with open(p, "w", encoding="utf-8") as f:
    json.dump(v, f, indent=2, ensure_ascii=False)
    f.write("\n")

for v in vectors:
    with open(os.path.join(HERE, v["name"] + ".json"), "w", encoding="utf-8") as f:
        json.dump(v, f, indent=2, ensure_ascii=False)
        f.write("\n")
print("%d new vectors; r30 repointed" % len(vectors))
