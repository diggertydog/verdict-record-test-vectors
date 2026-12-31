"""Give the test records opaque keys and versioned format names (23 Dec 2026).

-06 Section 2.2 says that a key is opaque: its characters tell a reader nothing about the claim, the evidence or a
party. Many test records had a key that named the case. Section 8 says that a format URI SHOULD identify the version of
the specification that it names, and one format URI of the test records named no version. No checker can test the first
rule, so this tool uses a form that cannot carry a meaning. A key of a test record is one of these:
  * 32 hex digits: a random value of 128 bits;
  * a serial number: "k-0001", "verdict-0001", "k-a" to "k-j", or "k-" and six random hex digits (the blind cases).

What it changes, and only this, in a record of -06 or an earlier record that a case of ours holds:
  * a key of another form becomes the value that tools/issuer_keys.json has for it. That file is the issuer's own list.
    A real issuer keeps such a list private. It is how an issuer finds its record for a question again.
  * a format URI in FORMATS below gets the revision of the document that it names, also in the case's policy.
  * a record of an example states what was not checked. The list was empty, which says that nothing was left unchecked, and
    the draft or the example's README said otherwise. NOT_CHECKED below has the entries, by the rule of the record.
  * a record of kind "model-decision" whose model was "none" names a model, because the kind says that a model decided.
  * every digest that named a changed record, as tools/add_not_checked.py does.
What it leaves alone: a record that Section 2.1 refuses, a key that is empty or not a string (g24), the answers and their
commitments, and records of other parties. tools/compare_answers.py shows that no answer changes.

Usage: python3 tools/carry_opaque.py <file or glob> ...      rewrite in place
       python3 tools/carry_opaque.py --check <file or glob> ...   change nothing; exit 1 when a file would change
       python3 tools/carry_opaque.py --new <old key> ...     (Sencor) add a random key to the list
"""
import glob
import json
import os
import re
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import vrcheck  # noqa: E402
import tools.add_not_checked as anc  # noqa: E402

LIST = os.path.join(HERE, "issuer_keys.json")
OPAQUE = re.compile(r"[0-9a-f]{32}|(k|verdict)-[0-9]{4}|k-[a-j]|k-[0-9a-f]{6}")
DOC = "https://datatracker.ietf.org/doc/"
FORMATS = {DOC + "draft-durga-agenttrust-trace-verification/": DOC + "draft-durga-agenttrust-trace-verification/01/",
           DOC + "draft-gruszka-signed-evaluation-receipts/": DOC + "draft-gruszka-signed-evaluation-receipts/04/"}
A1_CLAIM = "f4747f1fa1ad63eaad90e41b587794f8f5c82f9215b9a8e23a6c204edabc7d48"      # the claim record of Appendix A.1
A1_NOT_CHECKED = [{"field": "each test of the acceptance suite", "cause": "not_assessed",
                   "reason": "The issuer ran no test. It read the two cited items."}]
A2_NOT_CHECKED = [
    {"field": "the signature of each hop", "cause": "no_access", "reason": "The hops carry no signature."},
    {"field": "the other checks of Section 5 of the format", "cause": "not_assessed",
     "reason": "The rule applies items 2 and 3 of that section only."}]
NOT_CHECKED = {
    "urn:example:verdict-record:rule:hop-continuity-attenuation:v1": A2_NOT_CHECKED,
    "urn:example:effective-authority:rule:chain-in-force-at-action:v1": [
        {"field": "the signature of each item", "cause": "not_assessed", "reason": "The formats of this example read JSON only."},
        {"field": "whether the source made other revocations", "cause": "no_access",
         "reason": "The rule reads the one revocation that the inputs name."}],
    "urn:example:lemonnier:rule:reference-names-its-digest-rule:v1": [
        {"field": "the signature of the statement", "cause": "not_assessed", "reason": "The format reads the structure only."}],
    "urn:example:mckenna:rule:conduct-within-certifier-policy:v2": [
        {"field": "the signature of each item", "cause": "no_access", "reason": "The items are built and carry no signature."}],
}


def issuer_key(question):
    """The key of the issuer's record for this question."""
    keys = json.load(open(LIST, encoding="utf-8"))["keys"]
    if question not in keys:
        sys.exit("KEY OF ANOTHER FORM %r: tools/issuer_keys.json has no new key for it" % question)
    return keys[question]


def opaque(key):
    return OPAQUE.fullmatch(key) is not None


def migrate_bytes(b, is_main):
    try:
        o = vrcheck.parse_record(b)
    except Exception:  # noqa: BLE001 - a record Section 2.1 refuses is left as it is
        return None
    if not isinstance(o, dict) or not str(o.get("v")).startswith("verdict-record/"):
        return None
    before = vrcheck.canonical(o)
    k = o.get("key")
    if isinstance(k, str) and k and not opaque(k):
        o["key"] = issuer_key(k)
    ref = ((o.get("body") or {}).get("claim") or {}).get("ref") if isinstance(o.get("body"), dict) \
        and isinstance(o["body"].get("claim"), dict) else None
    for e in (o.get("evidence") if isinstance(o.get("evidence"), list) else []) + [ref]:
        if isinstance(e, dict) and isinstance(e.get("format"), str):
            e["format"] = FORMATS.get(e["format"], e["format"])
    rule = o["check"].get("rule") if isinstance(o.get("check"), dict) else None
    if o.get("not_checked") == []:
        a1 = rule == "judgement" and isinstance(ref, dict) and ref.get("sha256") == A1_CLAIM
        o["not_checked"] = A1_NOT_CHECKED if a1 else NOT_CHECKED.get(rule, []) if isinstance(rule, str) else []
    a = o.get("actor")
    if o.get("kind") == "model-decision" and isinstance(a, dict) and a.get("model") == "none":
        a["model"], a["model_version"] = "example-model", "1"
    after = vrcheck.canonical(o)
    return after if after != before else None


def main(argv):
    if argv[:1] == ["--new"]:
        d = json.load(open(LIST, encoding="utf-8"))
        for q in argv[1:]:
            d["keys"].setdefault(q, secrets.token_hex(16))
        with open(LIST, "w", encoding="utf-8") as f:
            f.write(json.dumps(d, indent=1, sort_keys=True) + "\n")
        return 0
    check = argv[:1] == ["--check"]
    cases = {}
    for a in argv[1:] if check else argv:
        for p in sorted(glob.glob(a)) or [a]:
            v = json.load(open(p, encoding="utf-8"))
            if isinstance(v, dict) and "record_b64" in v:
                cases[p] = v
    anc.migrate_bytes = migrate_bytes          # the carrying machinery of add_not_checked.py, with this transform
    new, dmap = anc.carry(cases)
    changed = 0
    for p, w in new.items():
        pol = w.get("policy")
        if isinstance(pol, dict) and isinstance(pol.get("formats"), list):
            pol["formats"] = [FORMATS.get(x, x) if isinstance(x, str) else x for x in pol["formats"]]
            if pol != cases[p]["policy"] and "policy_sha256" in w:
                w["policy_sha256"] = vrcheck.sha256hex(vrcheck.canonical(pol))
        if w == cases[p]:
            continue
        changed += 1
        if check:
            print("WOULD CHANGE", p)
            continue
        indent, ea, nl = anc.layout(open(p, "rb").read(), cases[p])
        with open(p, "w", encoding="utf-8") as f:
            f.write(json.dumps(w, ensure_ascii=ea, indent=indent) + nl)
    print("cases read %d, cases changed %d, digests carried %d" % (len(cases), changed, len(dmap)))
    return 1 if check and changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
