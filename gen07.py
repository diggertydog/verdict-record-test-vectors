"""Vectors for draft-wright-verdict-record-07 (30 Dec 2026), first part: the ordered tests of Section 4.3 and the other
sentences that give one answer where -06 allowed two. Run, then seal: python3 tools/answer_seal.py seal <reveal outside
this repository>.

step-tests.json names the cases of each test and of each sentence. A case here takes its decided_by from that file, so a
case cannot name a sentence that the file does not hold, and this generator stops when the file names a case of this part
that does not exist. Every expected answer is written here by hand from that sentence. No checker computes it.

h32 is the case that a reader of -05 found: an item is held, the policy does not list its format, and its bytes do not
parse. A file that exists is not written again: once sealed, its plain answer is gone.
"""
import base64
import copy
import glob
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SEC = "draft-wright-verdict-record-07 Section "
UB = "2026-11-01T12:00:00.000000Z"
EARLY = "2026-11-01T11:00:00.000000Z"
X = "urn:example:verdict-record:"
OPAQUE, NEVER, UNKNOWN = X + "format:opaque", X + "format:never-verifies", X + "format:no-rules-held:v1"
VR = "verdict-record/2"
P, N, F = "PASS", "NOT RUN", "FAIL"


def C(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def H(b): return hashlib.sha256(b).hexdigest()
def B(b): return base64.b64encode(b).decode()


with open(os.path.join(HERE, "step-tests.json"), encoding="utf-8") as f:
    SOURCE = json.load(f)
BY = {}                                     # case name -> (section, the sentence or the test that decides it)
for x in [dict(t, section=lst["section"]) for lst in SOURCE["lists"] for t in lst["tests"]] + SOURCE["sentences"]:
    for c in x.get("cases", ()):
        BY.setdefault(c, (x["section"], x["text"]))


def posted(prefix):
    return json.load(open(glob.glob(os.path.join(HERE, prefix + "-*.json"))[0], encoding="utf-8"))


def policy(formats=(OPAQUE, NEVER, VR), depth=2, **k):
    return dict({"judgement_kinds": ["model-decision"], "formats": list(formats), "citation_depth": depth}, **k)


NOTE = C({"note": "an item of a test", "n": 7, "m": 5})
NC = [{"field": "who set the smaller number", "cause": "not_assessed", "reason": "The rule compares two numbers."}]


def record(evidence, inputs=None, key="k-0700", rule="at-least", result="pass", body=None, **more):
    r = {"v": VR, "kind": "check-run", "key": key, "version": 1, "writer": "assessor.example",
         "actor": {"type": "system", "id": "assessor-1", "model": "at-least-check", "model_version": "1.0"},
         "act_time": "2026-11-01T10:00:00.000000Z", "evidence": evidence,
         "check": {"rule": X + "rule:" + rule, "inputs": inputs or {"value": "value", "min": "min"}, "result": result},
         "body": dict({"claim": {"text": "The value is not below the minimum."}, "value": 7, "min": 5}, **(body or {})),
         "not_checked": NC}
    r.update(more)
    return r


def entry(b, fmt=OPAQUE):
    return {"sha256": H(b), "format": fmt}


def item(b, ub=None, **k):
    return dict({"b64": B(b)}, **dict({"upper_time_bound": ub} if ub is not None else {}, **k))


def released(**k): return dict({"state": "released", "named": P, "role": "admits", "steps": {"1": P, "2": P, "3": P}}, **k)


def steps(s1, s2, s3, **k):
    s = {"1": s1, "2": s2, "3": s3}
    bad = [i for i in "123" if s[i] == F]
    first = bad[0] if bad else next(i for i in "123" if s[i] == N)
    return dict({"state": "refused" if bad else "held", "named": "%s at step %s" % (s[first], first), "role": "bites",
                 "steps": s}, **k)


def before(sec): return {"state": "refused", "named": "Section " + sec, "role": "bites", "no_step_runs": True, "steps": None}


NOVERDICT = {"state": "no verdict", "named": None, "role": "bites", "no_step_runs": True, "steps": None}
OUT = []


def case(name, what, expected, rec, items=(), pol=None, ub=UB, by=None, raw=None, **more):
    sec, text = by or BY[name]
    b = raw if raw is not None else C(rec)
    p = pol if pol is not None else policy()
    v = {"name": name, "section": SEC + sec, "description": what, "record_b64": B(b), "record_sha256": H(b),
         "evidence_items": list(items), "upper_time_bound": ub}
    if isinstance(p, bytes):
        v.update(policy_b64=B(p), policy_sha256=H(p))
    else:
        v.update(policy=p, policy_sha256=H(C(p)))
    v.update(expected=expected, decided_by=text, **more)
    OUT.append(v)


# ------------------------------------------------------------------------------------------------ step 2, the entries
c13, c14 = posted("c13"), posted("c14")
HOP = json.loads(base64.b64decode(c13["record_b64"]))["evidence"][0]["format"]
BROKEN = base64.b64decode(c13["evidence_items"][0]["b64"])
NOT_A_RECORD = base64.b64decode(c14["evidence_items"][0]["b64"])
hop = dict(hold=c13["hold"])
case("h32-format-not-listed-and-does-not-parse", "The checker holds the item. The policy does not "
     "list its format, and its bytes do not parse. The first test that applies is that the policy does not list the "
     "format: step 2 is NOT RUN, and the record is held.", steps(P, N, P, not_relied_on=1),
     record([entry(BROKEN, HOP)]), [item(BROKEN)], **hop)
case("h33-format-not-listed-and-bad-bound", "The policy does not list the format of the item, and the bound of the item "
     "names no instant: step 2 is NOT RUN.", steps(P, N, P, not_relied_on=1), record([entry(NOTE)]),
     [item(NOTE, "not-a-time")], policy(formats=[VR]))
case("h34-no-rules-held-and-bad-bound", "The policy lists the format of the item. The checker holds no rules for it, and "
     "the bound of the item names no instant: step 2 is NOT RUN.", steps(P, N, P, not_relied_on=1),
     record([entry(NOTE, UNKNOWN)]), [item(NOTE, "not-a-time")], policy(formats=[UNKNOWN]))
case("h35-no-rules-held-for-the-format", "The policy lists the format of the item, and the checker holds no rules for it: "
     "step 2 is NOT RUN.", steps(P, N, P, not_relied_on=1), record([entry(NOTE, UNKNOWN)]), [item(NOTE)],
     policy(formats=[UNKNOWN]))
case("h36-too-deep-and-does-not-parse", "The cited bytes are not a verdict record, and the policy follows no citation: "
     "step 2 is NOT RUN.", steps(P, N, P, not_relied_on=1), record([entry(NOT_A_RECORD, VR)]),
     [item(NOT_A_RECORD, EARLY)], policy(depth=0))
case("h37-cited-record-broken-without-a-bound", "The cited bytes are not a verdict record, and they come with no upper "
     "time bound: step 2 FAILs.", steps(P, F, P, not_relied_on=1), record([entry(NOT_A_RECORD, VR)]), [item(NOT_A_RECORD)])
case("h38-does-not-verify-and-bad-bound", "The item does not verify, and its bound names no instant: step 2 is NOT RUN.",
     steps(P, N, P, not_relied_on=1), record([entry(NOTE, NEVER)]), [item(NOTE, "not-a-time")])
GOOD = C(record([entry(NOTE)], key="k-0701"))
HELD = C(record([entry(NOTE, NEVER)], key="k-0702"))
case("h39-cited-record-held-and-bad-bound", "The cited record is held, because its own item does not verify. The bound of "
     "the cited record names no instant: step 2 is NOT RUN.", steps(P, N, P, not_relied_on=1), record([entry(HELD, VR)]),
     [item(HELD, "not-a-time"), item(NOTE)])
case("h40-cited-record-released-and-bad-bound", "The cited record passes its three steps, and its bound names no instant: "
     "step 2 FAILs.", steps(P, F, P, not_relied_on=1), record([entry(GOOD, VR)]), [item(GOOD, "not-a-time"), item(NOTE)])
case("h42-cited-record-without-a-bound", "The cited record passes its three steps, and it comes with no upper time bound: "
     "step 2 is NOT RUN.", steps(P, N, P, not_relied_on=1), record([entry(GOOD, VR)]), [item(GOOD), item(NOTE)])
case("h50-one-entry-fails-and-one-is-not-held", "The checker does not hold the first item, and the second does not parse: "
     "step 2 FAILs, and the report names both.", steps(P, F, P, not_relied_on=2),
     record([entry(NOTE), entry(NOT_A_RECORD, VR)]), [item(NOT_A_RECORD, EARLY)])
case("h52-inner-bound-under-a-bad-bound", "The cited record cites an item with a bound. The bound of the cited record names "
     "no instant, so its own check compares no bound with it, and the cited record passes. Its bad bound then decides: "
     "step 2 FAILs.", steps(P, F, P, not_relied_on=1), record([entry(GOOD, VR)]),
     [item(GOOD, "2026-02-30T00:00:00Z"), item(NOTE, EARLY)])

# ------------------------------------------------------------------------------------------------- step 3, the inputs
TWO = {"value": {"evidence": 0, "pointer": "/n"}, "min": {"evidence": 0, "pointer": "/m"}}


def bound(**k):
    return dict(copy.deepcopy(TWO), **k)


case("h43-binding-of-wrong-form-to-an-item-not-relied-on", "The binding of an input has a member that Section 2.2 does not "
     "allow. Step 2 does not rely on the item: step 3 FAILs.", steps(P, N, F),
     record([entry(NOTE, NEVER)], bound(value={"evidence": 0, "pointer": "/n", "note": "x"})), [item(NOTE)])
case("h44-input-value-is-a-number", "The input a is the number 8. It is neither a name nor a binding: step 3 FAILs. A "
     "checker that takes 8 as the value, or that takes no value, compares it with 7 and finds \"different\", as the record "
     "states.", steps(P, P, F), record([entry(NOTE)], {"a": 8, "b": {"evidence": 0, "pointer": "/n"}}, rule="equals",
                                       result="different"), [item(NOTE)])
case("h45-evidence-is-not-an-array", "The member evidence is an object. So step 2 FAILs, no evidence entry exists, and "
     "step 3 FAILs.", steps(P, F, F), record({"0": entry(NOTE)}, bound()), [item(NOTE)])
case("h46-absent-body-member-under-evidence-only", "An input names a member that body does not have. The policy reads inputs "
     "from evidence only: step 3 is NOT RUN.", steps(P, P, N), record([entry(NOTE)], bound(value="absent")), [item(NOTE)],
     policy(inputs_from_evidence_only=True))
case("h47-bad-pointer-into-an-item-not-relied-on", "The pointer of an input does not resolve. Step 2 does not rely on the "
     "item: step 3 is NOT RUN.", steps(P, N, N), record([entry(NOTE, NEVER)], bound(value={"evidence": 0, "pointer": "/z"})),
     [item(NOTE)])
case("h48-one-malformed-entry-in-evidence", "The second entry of evidence has no format, so step 2 FAILs and relies on no "
     "item. The inputs are bound to the first entry, which exists: step 3 is NOT RUN.", steps(P, F, N),
     record([entry(NOTE), {"sha256": H(NOTE)}], bound()), [item(NOTE)])
case("h49-no-such-body-member", "An input names a member that body does not have: step 3 FAILs.", steps(P, P, F),
     record([entry(NOTE)], {"value": "absent", "min": "min"}), [item(NOTE)])

# ---------------------------------------------------------------------------------- times, policy, container, limits
case("h53-act-time-year-0000", "The year of act_time is 0000: refused before any step.", before("2.1"),
     record([entry(NOTE)], act_time="0000-01-01T00:00:00.000000Z"), [item(NOTE)])
case("h54-item-bound-year-0000", "The year of the bound of the item is 0000, so the bound names no instant: step 2 FAILs.",
     steps(P, F, P, not_relied_on=1), record([entry(NOTE)]), [item(NOTE, "0000-12-31T00:00:00Z")])
case("h55-act-time-digits-outside-ascii", "act_time has the year 2026 in Arabic-Indic digits: refused before any step.",
     before("2.1"), record([entry(NOTE)], act_time="\u0662\u0660\u0662\u0666-11-01T10:00:00.000000Z"), [item(NOTE)])
case("h56-second-60-on-a-day-without-one", "The bound of the item is 23:59:60 UTC on 15 October 2026, a day with no leap "
     "second. A checker does not test that: released.", released(), record([entry(NOTE)]),
     [item(NOTE, "2026-10-15T23:59:60Z")])
ONCE = C(policy())
case("h57-policy-with-one-member-twice", "The policy has the member citation_depth twice: no verdict.", NOVERDICT,
     record([entry(NOTE)]), [item(NOTE)], ONCE[:-1] + b',"citation_depth":0}')
case("h58-policy-with-a-lone-surrogate", "The policy has a member that Section 4.5 does not define, and its value has a lone "
     "surrogate: no verdict.", NOVERDICT, record([entry(NOTE)]), [item(NOTE)], ONCE[:-1] + b',"note":"\\ud800"}')
case("h59-invalid-policy-and-broken-record", "The policy has no member formats, and the bytes of the record are not JSON: "
     "no verdict.", NOVERDICT, None, [], {"judgement_kinds": [], "citation_depth": 0}, raw=b'{"v":')
case("h60-own-bound-names-no-instant", "The upper time bound that the checker holds for the record names no instant: no "
     "verdict.", NOVERDICT, record([entry(NOTE)]), [item(NOTE)], ub="2026-02-30T12:00:00.000000Z")
case("h61-no-container-and-breaks-section-2-2", "The checker holds no container, and the record has no member writer: refused "
     "before any step.", before("2.2"), {k: x for k, x in record([entry(NOTE)]).items() if k != "writer"}, [item(NOTE)],
     container=None)
case("h62-no-container", "The three steps PASS, and the checker holds no container: held.",
     {"state": "held", "named": P, "role": "bites", "steps": {"1": P, "2": P, "3": P}}, record([entry(NOTE)]), [item(NOTE)],
     container=None)
case("h63-no-container-and-a-step-fails", "The result differs from the re-run, so step 3 FAILs. The checker holds no "
     "container: held.", {"state": "held", "named": "FAIL at step 3", "role": "bites", "steps": {"1": P, "2": P, "3": F}},
     record([entry(NOTE)], result="fail"), [item(NOTE)], container=None)
case("h64-held-rule-stops-at-its-limit", "The software of the held rule stops at its limit on every input: step 3 is NOT "
     "RUN.", steps(P, P, N), record([entry(NOTE)], {"item": {"evidence": 0}}, rule="stops-at-its-limit:v1"), [item(NOTE)],
     hold=["rules_07.py"])
case("h65-depth-0-and-an-item-of-another-format", "The policy follows no citation of a verdict record. The cited item has "
     "another format, so the depth does not touch it: released.", released(), record([entry(NOTE)]), [item(NOTE)],
     policy(depth=0))

# ------------------------------------------------------------------------------------------------------- retractions
W, D = "assessor.example", "other-assessor.example"
ANCHORS = {"writers": {W: ["key-w"], D: ["key-d"]}}
KEYED = dict(hold=["test_writer_key.py"], trust_anchors=ANCHORS)
B8, B9 = "2026-11-01T08:00:00.000000Z", "2026-11-01T09:00:00.000000Z"
OLD = "2026-11-01T07:00:00.000000Z"


def kept(b, ub=None):
    """A held verdict record with the container that shows it (held/test_writer_key.py)."""
    w = json.loads(b)["writer"]
    return item(b, ub, container={"kind": "test-writer-key", "record_sha256": H(b), "writer": w,
                                  "key_ref": ANCHORS["writers"][w][0]})


def chain(key, writer):
    """Version 1, which passes, and a maker of version 2, which retracts it and cites the records it is given."""
    one = C(record([entry(NOTE)], key=key, writer=writer, act_time=OLD))
    return one, (lambda *cited: C(record([entry(NOTE)] + [entry(b, VR) for b in cited], key=key, writer=writer, version=2,
                                        supersedes=H(one), act_time=OLD, result="fail",
                                        body={"retracts": True, "value": 4})))


def listed(*entries):
    """The member retractions of an answer, in the order of the checker's report."""
    e = [{"state": s, "relied_on": rel, "upper_time_bound": ub if rel else None, "walk_stopped_at": 1,
          "walk_why": "version 1", "in_cycle": cyc} for s, rel, ub, cyc in entries]
    return {"retractions": sorted(e, key=lambda x: json.dumps(x, sort_keys=True)), "differs_without_retraction": 0}


A1, a2 = chain("k-0710", W)
D1, d2 = chain("k-0711", D)
A2 = a2()
CITES = record([entry(A1, VR), entry(NOTE)], key="k-0712", writer="citer.example")
case("h41-cited-record-retracted-and-bad-bound", "The checker relies on a retraction of the cited record. The bound of the "
     "cited record names no instant: step 2 FAILs.", steps(P, F, P, not_relied_on=1, **listed(("released", True, B9, False))),
     CITES, [item(NOTE), kept(A1, "not-a-time"), kept(A2, B9)], **KEYED)
case("h68-retraction-without-a-bound", "The checker holds a retraction of the cited record, and the retraction comes with no "
     "upper time bound. It is held, so the checker does not rely on it: released.",
     released(not_relied_on=0, **listed(("held", False, None, False))), CITES,
     [item(NOTE), kept(A1, B8), kept(A2)], **KEYED)
case("h69-retraction-with-a-bad-bound", "As h68, but the bound of the retraction names no instant: released.",
     released(not_relied_on=0, **listed(("held", False, None, False))), CITES,
     [item(NOTE), kept(A1, B8), kept(A2, "2026-02-30T09:00:00Z")], **KEYED)
A2D, D2A = a2(D1), d2(A1)
case("h66-cycle-only-beyond-the-depth", "A2 retracts A1 and cites D1. D2 retracts D1 and cites A1. The policy follows one "
     "citation, so the check of neither retraction reaches the record that it cites. Each still depends on the other. "
     "The report names both as a cycle, and the checker relies on neither: released.",
     released(not_relied_on=0, **listed(("held", False, None, True), ("held", False, None, True))), CITES,
     [item(NOTE), kept(A1, B8), kept(A2D, B9), kept(D1, B8), kept(D2A, B9)], policy(depth=1), **KEYED)
G1 = C(record([entry(NOTE)], key="k-0713", act_time=OLD))
A2G = a2(G1)
VIA = C(record([entry(A1, VR)], key="k-0714", act_time=OLD))
case("h67-retraction-reached-at-two-depths", "The record cites A1, and it cites B, which cites A1 too. A2 retracts A1 and "
     "cites G. The policy follows two citations. The checker reaches A2 at depth 1 and at depth 2. At depth 1 it can check G, "
     "so A2 is released and the checker relies on it at both places: it relies on neither A1 nor B, and step 2 is NOT RUN.",
     steps(P, N, P, not_relied_on=2, **listed(("released", True, B9, False))),
     record([entry(A1, VR), entry(VIA, VR), entry(NOTE)], key="k-0715", writer="citer.example"),
     [item(NOTE), kept(A1, B8), kept(A2G, B9), item(G1, B8), item(VIA, EARLY)], **KEYED)

g97 = posted("g97")
case("h70-record-made-under-06", "The record of case g97, byte for byte. It was made under -06, and -06 releases it. A "
     "checker of -07 cannot tell it from a record of -07, and it gives the same result: released.",
     released(revision_used="draft-wright-verdict-record-07"), None, g97["evidence_items"], g97["policy"],
     g97["upper_time_bound"], raw=base64.b64decode(g97["record_b64"]), **({"hold": g97["hold"]} if "hold" in g97 else {}))


def write(cases):
    n = 0
    for v in cases:
        p = os.path.join(HERE, v["name"] + ".json")
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write(json.dumps(v, indent=1, ensure_ascii=False))
            n += 1
    print("cases %d, files written %d" % (len(cases), n))


if __name__ == "__main__":
    write(OUT)
