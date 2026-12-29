"""Vectors added for draft-wright-verdict-record-04 (working copy, not posted). No existing vector is changed.

Run after gen.py, gen02.py and gen03.py. As there, every expected answer is written here by hand from the draft text
and is NOT computed by any checker. decided_by is the -04 sentence that decides each vector; run_all.py --draft
<-04 xml> refuses a vector whose sentence is not in the draft.

1. Section 4.3, a held item that does not parse FAILs step 2 (c13, c14). The -04 rule moves no published vector:
   every item of the 91 vectors parses by its format's rules.
2. Section 4.3, upper time bounds compared as instants, never as text (c15-c22). The time forms are those of Brandon
   Davis's probes, WS-IETF-VR-002 (WorldShepherd R&D, 25 Nov 2026), restated against this suite's record bound.
3. Sections 2.2 and 4.3, check.environment (g47, g48), asked for by Alex Konviser (Gravit Open Network Foundation)
   and Thomas Meister.
4. Section 2.1, member names outside ASCII (a19, a20): Alex Konviser asked for non-BMP names; Xinghua Zhao measured
   why the restriction matters.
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
NEVER = "urn:example:verdict-record:format:never-verifies"
VR = "verdict-record/1"
HOPS = "https://datatracker.ietf.org/doc/draft-durga-agenttrust-trace-verification/"
AT_LEAST = "urn:example:verdict-record:rule:at-least"
UB = "2026-11-01T12:00:00.000000Z"
POLICY = {"judgement_kinds": ["model-decision"], "formats": [OPAQUE, NEVER, VR], "citation_depth": 2}
JITEM = b'{"m":5,"n":7,"s":"seven"}'
P3 = {"1": "PASS", "2": "PASS", "3": "PASS"}
BRANDON = "Brandon Ray Davis, WS-IETF-VR-002"


def rec(**over):
    r = {"v": "verdict-record/1", "kind": "check-run", "key": "k-0004", "version": 1,
         "writer": "issuer.example",
         "actor": {"type": "system", "id": "runner-1", "model": "none", "model_version": "0"},
         "act_time": "2026-11-01T10:00:00.000000Z",
         "evidence": [{"format": OPAQUE, "sha256": H(JITEM)}],
         "check": {"rule": AT_LEAST, "inputs": {"value": {"evidence": 0, "pointer": "/n"},
                                                "min": {"evidence": 0, "pointer": "/m"}}, "result": "pass"},
         "body": {"claim": {"text": "The value n of the cited item is at least its value m."}}}
    r.update(over)
    return r


vectors = []


def V(name, section, desc, record=None, state=None, steps=None, named=None, items=((JITEM, None),), policy=POLICY,
      raw=None, no_step_runs=False, decided_by=None, hold=None, credit=None):
    rb = raw if raw is not None else C(record)
    evi = []
    for b, ub in items:
        e = {"b64": B(b)}
        if ub is not None:
            e["upper_time_bound"] = ub
        evi.append(e)
    v = {"name": name, "section": "draft-wright-verdict-record-04 (working copy) " + section, "description": desc,
         "record_b64": B(rb), "record_sha256": H(rb), "evidence_items": evi,
         "upper_time_bound": UB, "policy": policy, "policy_sha256": H(C(policy)),
         "expected": {"state": state, "steps": steps, "named": named}}
    if no_step_runs:
        v["expected"]["no_step_runs"] = True
    if hold:
        v["hold"] = hold
    if credit:
        v["credit"] = credit
    v["decided_by"] = decided_by
    vectors.append(v)


BODY_INPUTS = {"rule": AT_LEAST, "inputs": {"value": "n", "min": "m"}, "result": "pass"}
BODY = {"claim": {"text": "The value n is at least the value m."}, "n": 7, "m": 5}

# ---------------------------------------------------------------- 1. Section 4.3: an item that does not parse
NOTJSON = b"a hop record that is not JSON"
V("c13-held-item-does-not-parse", "Section 4.3",
  "The checker holds the cited item, and the item does not parse by its format's rules (a hop record that is not "
  "a JSON object): step 2 FAILs, naming the item; refused. Before -04 this was NOT RUN.",
  rec(evidence=[{"format": HOPS, "sha256": H(NOTJSON)}], check=BODY_INPUTS, body=BODY), items=((NOTJSON, None),),
  policy={"judgement_kinds": [], "formats": [HOPS], "citation_depth": 0},
  state="refused", steps={"1": "PASS", "2": "FAIL", "3": "PASS"}, named="FAIL at step 2",
  hold=["appendix_a2_hops_parse_only.py"],
  decided_by="If the checker holds an item and the item does not parse by the rules of its format, step 2 FAILs, naming the item.")
NOTREC = b"bytes cited as a verdict record that are not one"
V("c14-cites-record-that-does-not-parse", "Section 4.3",
  "The cited item is named as a verdict record and is refused by Section 2.1 (not JSON): it does not parse; "
  "step 2 FAILs; refused. A cited record refused at a step still parses and leaves step 2 NOT RUN (c10).",
  rec(evidence=[{"format": VR, "sha256": H(NOTREC)}], check=BODY_INPUTS, body=BODY),
  items=((NOTREC, "2026-11-01T11:00:00.000000Z"),),
  state="refused", steps={"1": "PASS", "2": "FAIL", "3": "PASS"}, named="FAIL at step 2",
  decided_by="does not parse either.")

# ---------------------------------------------------------------- 2. Section 4.3: bounds compared as instants
NR2 = {"1": "PASS", "2": "NOT RUN", "3": "NOT RUN"}
F2 = {"1": "PASS", "2": "FAIL", "3": "NOT RUN"}
AS_INSTANTS = "The two bounds are compared as the instants they name, never as text."
NO_INSTANT = "If an item's bound names no instant, the item does not parse, and step 2 FAILs, naming the item."
for name, ub, desc, state, steps, named, dec in [
    ("c15-item-bound-offset-earlier", "2026-11-01T12:30:00+01:00",
     "Item bound 12:30+01:00 is 11:30Z, earlier than the record's 12:00Z; as text it sorts later (probe t07). Released.",
     "released", P3, "PASS", AS_INSTANTS),
    ("c16-item-bound-offset-later", "2026-11-01T11:30:00-01:00",
     "Item bound 11:30-01:00 is 12:30Z, later than the record's 12:00Z; as text it sorts earlier (probe t08). Held.",
     "held", NR2, "NOT RUN at step 2", AS_INSTANTS),
    ("c17-item-bound-equal-short-fraction", "2026-11-01T12:00:00Z",
     "Item bound 12:00:00Z with no fraction names the record's own instant; as text it sorts later (probe t04). "
     "Released.", "released", P3, "PASS", AS_INSTANTS),
    ("c18-item-bound-seven-digits-later", "2026-11-01T12:00:00.0000001Z",
     "Item bound 100 ns after the record's; a checker that keeps six digits would call them equal (probe t12). Held.",
     "held", NR2, "NOT RUN at step 2", AS_INSTANTS),
    ("c19-item-bound-invalid-date", "2026-02-30T12:00:00.000000Z",
     "Item bound names 30 February, no instant; as text it sorts earlier and was released (probe t15). Refused.",
     "refused", F2, "FAIL at step 2", NO_INSTANT),
    ("c20-item-bound-not-a-time", "not-a-time",
     "Item bound is not a time at all (probe t09). Refused.", "refused", F2, "FAIL at step 2", NO_INSTANT),
    ("c21-item-bound-leap-second", "2016-12-31T23:59:60.500000Z",
     "Item bound in a real leap second, 23:59:60.5 UTC: an instant, earlier than the record's. Released.",
     "released", P3, "PASS", "A second of 60 is a leap second, at 23:59:60 UTC only."),
    ("c22-item-bound-second-60-not-23-59", "2026-11-01T11:00:60.000000Z",
     "Item bound with a second of 60 outside 23:59 UTC names no instant. Refused.",
     "refused", F2, "FAIL at step 2", "A second of 60 is a leap second, at 23:59:60 UTC only."),
]:
    V(name, "Section 4.3", desc, rec(), items=((JITEM, ub),), state=state, steps=steps, named=named,
      decided_by=dec, credit=BRANDON)

# ---------------------------------------------------------------- 3. check.environment
ENV = {"machine": "x86_64", "system": "Linux", "software": {"checker": "example 1.0"}, "vantage": "none"}
c = rec()["check"]
V("g47-check-environment-object", "Section 2.2",
  "check carries environment, an object: allowed, read by no step; released.",
  rec(check=dict(c, environment=ENV)), state="released", steps=P3, named="PASS",
  decided_by="optional, an object that states where and how the result was obtained", credit="Alex Konviser; Thomas Meister")
V("g48-check-environment-not-object", "Section 4.3",
  "check.environment is a string: step 1 FAILs; refused.",
  rec(check=dict(c, environment="laptop")), state="refused", steps={"1": "FAIL", "2": "PASS", "3": "PASS"},
  named="FAIL at step 1", decided_by="If check.environment is present, it MUST be an object.", credit="Alex Konviser")

# ---------------------------------------------------------------- 4. Section 2.1: member names outside ASCII
ASCII = "A member name that holds a character outside ASCII (U+0000 to U+007F), at any depth, breaks this section."
for name, key, desc in [
    ("a19-member-name-outside-ascii", "état", "A body member named with U+00E9 (in the BMP)."),
    ("a20-member-name-outside-bmp", "\U0001d4b3", "A body member named with U+1D4B3 (outside the BMP): UTF-16 code "
                                                    "units and code points sort such names differently."),
]:
    body = dict(rec()["body"], **{key: 1})
    V(name, "Section 2.1", desc + " Refused before any step, named by Section 2.1.", rec(body=body),
      state="refused", named="Section 2.1", no_step_runs=True, decided_by=ASCII,
      credit="Alex Konviser (asked for the vectors); Xinghua Zhao (measured the ordering)")

for v in vectors:
    with open(os.path.join(HERE, v["name"] + ".json"), "w", encoding="utf-8") as f:
        json.dump(v, f, indent=2, ensure_ascii=False)
        f.write("\n")
print("%d new vectors" % len(vectors))
