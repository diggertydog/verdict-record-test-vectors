"""Vectors for draft-wright-verdict-record-06 (22 Dec 2026): the entries of not_checked, a record of an
earlier revision, and the key that bound a record. Run, then seal: python3 tools/answer_seal.py seal <reveal outside
this repository>.

Darren approved the two -06 texts on 22 Dec 2026. Every expected answer is written here by hand from the -06 sentence
in decided_by, before the reference checker runs the case.

g92, g93 and g94 change: their decided_by quoted the old text, and the entry of g92 becomes an object. Their answers
do not change. Each new case starts from g91, whose not_checked is the empty array.

A case can have the member revisions_held: the earlier values of v that the checker of the case also implements. Without
it, the checker implements only -06. The field revision_used of an answer is the revision that the report names.

A vector file that exists is not written again: once sealed, its plain answer is gone.
"""
import base64
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
R05, R06 = "draft-wright-verdict-record-05", "draft-wright-verdict-record-06"


def C(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
def H(b): return hashlib.sha256(b).hexdigest()
def B(b): return base64.b64encode(b).decode()


g91 = json.load(open(os.path.join(HERE, "g91-not-checked-empty.json"), encoding="utf-8"))
PASS3 = {"1": "PASS", "2": "PASS", "3": "PASS"}
ENTRY = {"field": "whether the threshold was the one in force", "cause": "not_assessed",
         "reason": "The rule compares two numbers. It does not read who set the threshold."}
NOACC = {"field": "whether the measured value was changed before the issuer got it", "cause": "no_access",
         "reason": "The issuer did not hold the log of the measuring device."}


def released(role="admits", **k): return dict({"state": "released", "named": "PASS", "role": role, "steps": PASS3}, **k)
def refused(**k): return dict({"state": "refused", "named": "Section 2.2", "role": "bites", "no_step_runs": True,
                               "steps": None}, **k)


def case(name, section, description, decided_by, expected, change=None, policy=None, **more):
    r = json.loads(base64.b64decode(g91["record_b64"]))
    if change:
        change(r)
    p = dict(g91["policy"], **(policy or {}))
    b = C(r)
    v = {"name": name, "section": "draft-wright-verdict-record-06 Section " + section, "description": description,
         "record_b64": B(b), "record_sha256": H(b), "evidence_items": g91["evidence_items"],
         "upper_time_bound": g91["upper_time_bound"], "policy": p, "policy_sha256": H(C(p)), "expected": expected,
         "decided_by": decided_by}
    v.update(more)
    return v


def nc(*entries):
    return lambda r: r.update(not_checked=list(entries))


def without(m):
    e = dict(ENTRY)
    del e[m]
    return e


THREE = "Each entry of not_checked is an object with exactly three members."
OTHER = "An entry of any other form breaks this section."
BYRULES = "A checker that also implements an earlier revision checks a record of that revision by its rules."
NAMES = "The report names the revision used"
OLD = "verdict-record/1"


def v05(r):
    r["v"] = OLD
    del r["not_checked"]


def container(key):
    return {"kind": "test-writer-key", "record_sha256": g91["record_sha256"], "writer": writer, "key_ref": key}


writer = json.loads(base64.b64decode(g91["record_b64"]))["writer"]
ANCH = {"writers": {writer: ["key-i"], "other.example": ["key-o"]}}
KEY = ("Where steps 1 to 3 run and the container does not show the record to be the writer's, the state is "
       "held")

CASES = [
    case("g92-not-checked-one-entry", "2.2, 4.4", "not_checked has one entry, with the cause not_assessed. No step reads "
         "it: released. The report repeats it.", "The report repeats the record's not_checked list, as the issuer's "
         "statement.", released(), nc(ENTRY)),
    case("g93-not-checked-a-string", "2.2", "not_checked is a string, not an array: refused by Section 2.2.",
         "An array. " + THREE, refused(), lambda r: r.update(not_checked=ENTRY["field"])),
    case("g94-not-checked-empty-string", "2.2", "The one entry of not_checked is an empty string, not an object: refused "
         "by Section 2.2.", OTHER, refused(), nc("")),
    case("h05-not-checked-no-access", "2.2", "not_checked has two entries, one with each cause: released.",
         "The member cause is \"not_assessed\" or \"no_access\".", released(), nc(ENTRY, NOACC)),
    case("h06-not-checked-no-reason", "2.2", "The entry of not_checked has no member reason: refused by Section 2.2.",
         THREE, refused(), nc(without("reason"))),
    case("h07-not-checked-unknown-cause", "2.2", "The cause of the entry is \"out_of_scope\", which Section 2.2 does not "
         "name: refused.", "The member cause is \"not_assessed\" or \"no_access\".", refused(),
         nc(dict(ENTRY, cause="out_of_scope"))),
    case("h08-not-checked-fourth-member", "2.2", "The entry has a fourth member, impact: refused by Section 2.2.", THREE,
         refused(), nc(dict(ENTRY, impact="none"))),
    case("h09-not-checked-string-entry", "2.2", "The entry is a non-empty string, not an object: refused by Section 2.2.",
         OTHER, refused(), nc(ENTRY["field"])),
    case("h10-not-checked-empty-reason", "2.2", "The reason of the entry is the empty string: refused by Section 2.2.",
         "The member reason is a non-empty string that says why.", refused(), nc(dict(ENTRY, reason=""))),
    case("h11-not-checked-empty-field", "2.2", "The field of the entry is the empty string: refused by Section 2.2.",
         "The member field is a non-empty string that names what was not checked.", refused(), nc(dict(ENTRY, field=""))),
    case("h12-second-entry-breaks", "2.2", "The first entry is as Section 2.2 says. The second has no member field: "
         "refused.", OTHER, refused(), nc(ENTRY, without("field"))),
    case("h13-record-05-both-revisions", "4.2", "A record written to -05. The checker also implements -05, and its policy "
         "states no earliest revision. It uses the rules of -05: released.", BYRULES, released(revision_used=R05), v05,
         revisions_held=[OLD]),
    case("h14-record-05-only-06", "4.2", "The record of h13. The checker implements only -06: refused by Section 2.2.",
         "A checker that does not implement -05 refuses such a record, because its v breaks",
         refused(revision_used=R06), v05),
    case("h15-record-05-policy-later", "4.2", "The record of h13. The checker also implements -05. The policy accepts no "
         "revision before -06: refused by Section 2.2, as in h14.",
         "So does a checker whose policy does not accept that revision", refused(revision_used=R06), v05,
         {"earliest_revision": "verdict-record/2"}, revisions_held=[OLD]),
    case("h16-record-05-policy-accepts", "4.5", "The record of h13. The policy states -05 as the earliest revision: "
         "released by the rules of -05.", "the value of v of the earliest revision that the checker accepts",
         released(revision_used=R05), v05, {"earliest_revision": OLD}, revisions_held=[OLD]),
    case("h17-record-06-both-revisions", "4.2", "The record of g91, written to -06. The checker also implements -05. It "
         "uses the rules of -06: released.", NAMES, released(revision_used=R06), revisions_held=[OLD]),
    case("h18-record-05-with-not-checked", "4.2", "A record with v \"verdict-record/1\" and the member not_checked. The "
         "checker also implements -05. Section 2.2 of -05 does not allow that member: refused.", BYRULES,
         refused(revision_used=R05), lambda r: r.update(v=OLD), revisions_held=[OLD]),
    case("h19-earliest-revision-other-value", "4.5", "The policy member earliest_revision is \"-05\", which is no value of "
         "v: the policy is invalid, no verdict.",
         "It is also invalid when it states any of these five members in a form other than these.",
         {"state": "no verdict", "named": None, "role": "bites", "steps": None}, None, {"earliest_revision": "-05"}),
    case("h20-earliest-revision-06-record-06", "4.5", "The policy accepts no revision before -06. The record is written to "
         "-06: released.", "the value of v of the earliest revision that the checker accepts",
         released(revision_used=R06), None, {"earliest_revision": "verdict-record/2"}),
    case("h23-record-05-earliest-other-value", "4.2, 4.5", "The record of h13, and a checker that also implements -05. The "
         "policy member earliest_revision is the integer 1: the policy is invalid, no verdict.",
         "This document decides whether the policy is valid",
         {"state": "no verdict", "named": None, "role": "bites", "steps": None}, v05, {"earliest_revision": 1},
         revisions_held=[OLD]),
    case("h21-key-of-the-writer", "3", "The container shows that a key of the writer bound the record. The checker's trust "
         "anchors list that key for the writer, so this sentence does not apply: released.", KEY, released(), None, hold=["test_writer_key.py"],
         trust_anchors=ANCH, container=container("key-i")),
    case("h22-key-of-another-party", "3", "The record names the same writer as in h21. The key that bound it belongs to "
         "another party. Steps 1 to 3 PASS, and the state is held.",
         KEY,
         {"state": "held", "named": "PASS", "role": "bites", "steps": PASS3}, None, hold=["test_writer_key.py"],
         trust_anchors=ANCH, container=container("key-o")),
]


def retraction_of_an_05_record():
    """h24: the record and the retraction of r43, with v "verdict-record/1" in the first. The checker implements both."""
    r43 = json.load(open(os.path.join(HERE, "r43-retracted-record-checked-itself.json"), encoding="utf-8"))
    a1 = json.loads(base64.b64decode(r43["record_b64"]))
    v05(a1)
    b1, items, n = C(a1), [], 0
    for it in r43["evidence_items"]:
        it = dict(it)
        raw = base64.b64decode(it["b64"])
        if b'"retracts":true' in raw:
            a2 = json.loads(raw)
            a2["supersedes"] = H(b1)
            raw, n = C(a2), n + 1
            it["b64"] = B(raw)
            if "container" in it:
                it["container"] = dict(it["container"], record_sha256=H(raw))
        items.append(it)
    assert n == 1
    out = {k: x for k, x in r43.items() if k != "answer_commitment"}
    out.update(name="h24-retraction-of-record-05", section="draft-wright-verdict-record-06 Sections 4.2 and 7.1",
               description="A1 is written to -05. The checker also implements -05, and holds A2, a retraction of -06 whose "
               "supersedes names A1. No walk reaches A1, so A2 does not retract it: released by the rules of -05.",
               record_b64=B(b1), record_sha256=H(b1), evidence_items=items,
               container=dict(r43["container"], record_sha256=H(b1)), revisions_held=[OLD],
               expected=released("bites", revision_used=R05),
               decided_by="so no walk reaches it and no retraction retracts it.")
    return out


CASES.append(retraction_of_an_05_record())
if __name__ == "__main__":
    n = 0
    for x in CASES:
        p = os.path.join(HERE, x["name"] + ".json")
        old = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else None
        if old is not None and old["decided_by"] == x["decided_by"] and old["record_sha256"] == x["record_sha256"]:
            continue
        with open(p, "w", encoding="utf-8") as f:
            json.dump(x, f, indent=2, ensure_ascii=False)
            f.write("\n")
        n += 1
        print("written:", x["name"])
    print(n, "vectors written")
