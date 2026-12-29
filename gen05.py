"""Vectors for the -04 working copy, second set (28 Nov 2026), and the correction of c03. Run after gen04.py.

As in the other generators, every expected answer is written here by hand from the draft text and is NOT computed by
any checker. decided_by is the sentence of the draft that decides each vector; run_all.py --draft <xml> refuses a
vector whose sentence is not in the draft. So each vector below fails until the text carries its sentence.

1. c03 is corrected. Its record is unchanged: an evidence entry whose sha256 is upper-case hex. Section 2.1 of -03,
   and of -04, says "A rule of form that this section states and Section 2.2 applies to a member, such as the form of
   a time or of hex, is a rule of this section", and bytes that break Section 2.1 are refused before any step. Only a
   breach of Section 2.2 is carried to the steps ("other than in evidence and check"). So c03 is refused before any
   step, named by Section 2.1, as g45 and g46 are for the same fault in supersedes and claim.ref. Until 28 Nov 2026
   it expected FAIL at step 2, and its decided_by was the citation_depth sentence, which does not decide it. An
   outside blind run on -03 raised it.
2. c23 marks the boundary: lowercase hex of the wrong length is not a digest, a breach of Section 2.2 inside
   evidence, which step 2 reads: FAIL at step 2.
3. Section 4.3, how a rule reads a number (g49, g50, g51). The same item holds 9007199254740993 and 9007199254740992.
   Read exactly they differ; read as IEEE 754 binary64 they are one value. g49's rule reads exactly and g50's reads
   binary64, and each record states the result its own rule gives, so a checker that ignores what the rule states
   refuses one of the two. g51's rule takes the item's digest and reads the held bytes itself.
4. Section 1.3, a rule name that binds a released implementation (g52, g53). The checker holds held/impl/at_least-
   1.0.0.py under the name that carries its SHA-256 (held/impl_at_least.py). g52 names that digest: released, and the
   report names the implementation as what ran. g53 names another digest: the checker holds no implementation under
   that name, so step 3 is NOT RUN.
"""
import os as _g_os, sys as _g_sys; _g_sys.path.insert(0, _g_os.path.normpath(_g_os.path.join(_g_os.path.dirname(_g_os.path.abspath(__file__)), "."))); import tools.v1_guard  # noqa: E402,F401  refuses a write over a case carried to -06
import base64
import hashlib
import importlib.util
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
AT_LEAST = "urn:example:verdict-record:rule:at-least"
UB = "2026-11-01T12:00:00.000000Z"
POLICY = {"judgement_kinds": ["model-decision"], "formats": [OPAQUE, NEVER, VR], "citation_depth": 2}
JITEM = b'{"m":5,"n":7,"s":"seven"}'
BIG = b'{"m":9007199254740993,"n":9007199254740992}'
P3 = {"1": "PASS", "2": "PASS", "3": "PASS"}
SEC21 = "such as the form of a time or of hex, is a rule of this section."
NUMBERS = "A rule specification MUST state how the rule reads a number in an input."
BYTES = "The rule then reads the held bytes itself, by the rules its specification states."
BINDS = ("A rule name can then also bind a released implementation, for example a release tag and the SHA-256 digest "
         "of its source archive.")
HOLDS = "A checker then holds an implementation under that name only if the implementation it holds has that digest."


def rec(item=JITEM, **over):
    r = {"v": "verdict-record/1", "kind": "check-run", "key": "k-0005", "version": 1,
         "writer": "issuer.example",
         "actor": {"type": "system", "id": "runner-1", "model": "none", "model_version": "0"},
         "act_time": "2026-11-01T10:00:00.000000Z",
         "evidence": [{"format": OPAQUE, "sha256": H(item)}],
         "check": {"rule": AT_LEAST, "inputs": {"value": {"evidence": 0, "pointer": "/n"},
                                                "min": {"evidence": 0, "pointer": "/m"}}, "result": "pass"},
         "body": {"claim": {"text": "The value n of the cited item is at least its value m."}}}
    r.update(over)
    return r


vectors = []


def V(name, section, desc, record, state, steps, named, items=(JITEM,), no_step_runs=False, decided_by=None,
      hold=None, rule_ran=None):
    rb = C(record)
    v = {"name": name, "section": "draft-wright-verdict-record-04 (working copy) " + section, "description": desc,
         "record_b64": B(rb), "record_sha256": H(rb), "evidence_items": [{"b64": B(b)} for b in items],
         "upper_time_bound": UB, "policy": POLICY, "policy_sha256": H(C(POLICY)),
         "expected": {"state": state, "steps": steps, "named": named}}
    if no_step_runs:
        v["expected"]["no_step_runs"] = True
    if rule_ran:
        v["expected"]["rule_ran"] = rule_ran
    if hold:
        v["hold"] = hold
    v["decided_by"] = decided_by
    vectors.append(v)


# ---------------------------------------------------------------- 1, 2. c03 corrected; c23 the boundary
p = os.path.join(HERE, "c03-entry-uppercase-hex.json")
c03 = json.load(open(p, encoding="utf-8"))
c03_record = json.loads(base64.b64decode(c03["record_b64"]))
assert any(e["sha256"] != e["sha256"].lower() for e in c03_record["evidence"]), "c03's record is not the one expected"
c03.update(section="draft-wright-verdict-record-03 Section 2.1 (and -04)",
           description="An entry whose sha256 is upper-case hex. The form of hex is a rule of Section 2.1, which has "
                       "no exception for evidence, so the record is refused before any step, named by Section 2.1 "
                       "(as g45, g46). Until 28 Nov 2026 this vector expected FAIL at step 2.",
           expected={"state": "refused", "steps": None, "no_step_runs": True, "named": "Section 2.1"},
           decided_by=SEC21)
with open(p, "w", encoding="utf-8") as f:
    json.dump(c03, f, indent=2, ensure_ascii=False)
    f.write("\n")

r23 = json.loads(json.dumps(c03_record))
r23["evidence"] = [dict(e, sha256=e["sha256"].lower()[:62]) for e in r23["evidence"]]
V("c23-entry-hex-wrong-length", "Section 2.1, 2.2, 4.3 step 2",
  "An entry whose sha256 is lowercase hex of 31 bytes: hex in the form of Section 2.1, but not a digest, which breaks "
  "Section 2.2 inside evidence. Step 2 reads it and FAILs; the record is not refused before any step (beside c03).",
  r23, "refused", {"1": "PASS", "2": "FAIL", "3": "PASS"}, "FAIL at step 2",
  items=tuple(base64.b64decode(i["b64"]) for i in c03["evidence_items"]),
  decided_by="other than in evidence and check")

# ---------------------------------------------------------------- 3. how a rule reads a number
V("g49-number-read-exact", "Section 4.3",
  "The item holds m = 9007199254740993 and n = 9007199254740992. The rule at-least reads each number as the exact "
  "integer written, so n < m and it gives fail, as the record states: released. A checker that read the numbers as "
  "binary64 would get pass and refuse the record.",
  rec(item=BIG, check=dict(rec()["check"], result="fail")), "released", P3, "PASS", items=(BIG,),
  decided_by=NUMBERS, rule_ran="specification")
V("g50-number-read-binary64", "Section 4.3",
  "The same item. The rule at-least-binary64 reads each number as the nearest IEEE 754 binary64 value, so n and m are "
  "one value and it gives pass, as the record states: released. A checker that read the numbers exactly would get "
  "fail and refuse the record.",
  rec(item=BIG, check=dict(rec()["check"], rule="urn:example:verdict-record:rule:at-least-binary64", result="pass")),
  "released", P3, "PASS", items=(BIG,), decided_by=NUMBERS, rule_ran="specification")
V("g51-number-read-by-the-rule-from-bytes", "Section 4.3",
  "The same item, bound with no pointer: the input is its digest. The rule at-least-from-bytes reads the held bytes "
  "itself and reads n and m exactly, so it gives fail, as the record states: released. The checker's own reading of "
  "numbers takes no part.",
  rec(item=BIG, check={"rule": "urn:example:verdict-record:rule:at-least-from-bytes", "inputs": {"item": {"evidence": 0}},
                       "result": "fail"}), "released", P3, "PASS", items=(BIG,), decided_by=BYTES,
  rule_ran="specification")

# ---------------------------------------------------------------- 4. a rule name that binds a released implementation
_spec = importlib.util.spec_from_file_location("impl_at_least", os.path.join(HERE, "held", "impl_at_least.py"))
_m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_m)
BOUND = _m.AtLeastRelease.NAME
OTHER = "%s;impl=1.0.1;sha256=%s" % (AT_LEAST, H(open(_m.SOURCE_PATH, "rb").read() + b"# 1.0.1\n"))
V("g52-rule-binds-implementation-held", "Section 1.3",
  "The rule name binds release 1.0.0 of at-least by the SHA-256 of its source, and the checker holds that release: "
  "released, and the report names the implementation as what ran.",
  rec(check=dict(rec()["check"], rule=BOUND)), "released", P3, "PASS", decided_by=BINDS, hold=["impl_at_least.py"],
  rule_ran="implementation")
V("g53-rule-binds-implementation-not-held", "Section 1.3, 4.3 step 3",
  "The rule name binds a release whose source has another digest. The checker holds release 1.0.0 only, so it holds "
  "no implementation under that name: step 3 is NOT RUN, naming the rule, and the record is held.",
  rec(check=dict(rec()["check"], rule=OTHER)), "held", {"1": "PASS", "2": "PASS", "3": "NOT RUN"}, "NOT RUN at step 3",
  decided_by=HOLDS, hold=["impl_at_least.py"])

for v in vectors:
    with open(os.path.join(HERE, v["name"] + ".json"), "w", encoding="utf-8") as f:
        json.dump(v, f, indent=2, ensure_ascii=False)
        f.write("\n")
print("c03 corrected; %d new vectors" % len(vectors))
