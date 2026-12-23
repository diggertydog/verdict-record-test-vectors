"""Builds the PRIA V2 example: three verdict records (draft-wright-verdict-record-03) over Laurent Lemonnier's
reference-comparison fixture, one per case, plus three built controls. Run from this directory:

    python3 build.py statement.cose vectors.json

statement.cose: https://ts.isoluce.net/entries/ab776ad42a389176a3ba879e5381e73f861a04f9dedd7f63747e7e29866713b8/statement
vectors.json:   https://raw.githubusercontent.com/Laurent-Lemonnier/agent-evidence-matrix/45fe4b1e2/records/pria-reference/vectors.json
Each is kept only if its SHA-256 is the one pinned below. The cases embed both items, so check.py needs no network.
"""
import os as _g_os, sys as _g_sys; _g_sys.path.insert(0, _g_os.path.normpath(_g_os.path.join(_g_os.path.dirname(_g_os.path.abspath(__file__)), "../.."))); import tools.v1_guard  # noqa: E402,F401  refuses a write over a case carried to -06
import base64, hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import vrcheck as V  # noqa: E402

PIN = {"statement": "82d79b1000536d512a3dae5555c081aa9aea63172e08abbee9f52282853b91ea",
       "fixture": "5e75ee6de059b168d7466321385a28ea9336597f26757fb9473709344987f72c"}
COSE, FIX = "urn:example:sencor:format:cose-sign1-structure:v1", "urn:example:lemonnier:pria-reference-fixture:v1"
RULE = "urn:example:lemonnier:rule:reference-names-its-digest-rule:v1"
UTB = "2026-11-26T22:00:00.000000Z"
POL = {"judgement_kinds": [], "formats": [COSE, FIX], "citation_depth": 1, "inputs_from_evidence_only": True}
HOLD = ["../examples/pria-v2/held/pria_formats.py", "../examples/pria-v2/held/pria_rule.py"]


def record(stmt, fix, case_index, case_id, result, claim_extra=""):
    r = {"v": "verdict-record/1", "kind": "check-run", "key": "sencor/examples/pria-v2/" + case_id, "version": 1,
         "supersedes": None, "writer": "sencor.ai",
         "actor": {"type": "system", "id": "sencor-examples-builder", "model": "none", "model_version": "0"},
         "act_time": "2026-11-26T21:55:00.000000Z",
         "body": {"claim": {"text": "Under the digest rule that case " + case_id + " of the PRIA V2 fixture names, the "
                                    "fixture's reference digest is the SHA-256 of that rule's preimage of the cited "
                                    "statement." + claim_extra}},
         "evidence": [{"format": COSE, "sha256": V.sha256hex(stmt)}, {"format": FIX, "sha256": V.sha256hex(fix)}],
         "check": {"rule": RULE, "inputs": {"statement": {"evidence": 0},
                                            "digest_rule": {"evidence": 1, "pointer": "/cases/%d/rule" % case_index},
                                            "reference_digest": {"evidence": 1, "pointer": "/reference_digest"}},
                   "result": result}}
    return V.canonical(r)


def main(stmt_path, fix_path):
    stmt, fix = open(stmt_path, "rb").read(), open(fix_path, "rb").read()
    for k, b in (("statement", stmt), ("fixture", fix)):
        if hashlib.sha256(b).hexdigest() != PIN[k]:
            sys.exit("%s does not match its pin" % k)
    cases = json.loads(fix)["cases"]
    out = []
    for i, c in enumerate(cases):                       # real: the stated result is the fixture's expected answer
        out.append(("real", c["id"], "The stated result is the fixture's expected answer for this case.",
                    record(stmt, fix, i, c["id"], c["expected"]), [stmt, fix], "released"))
    # BUILT controls (labelled as built; they say nothing about the population)
    out.append(("built", "control-stated-result-wrong", "BUILT: correct-rule with the result stated as mismatch.",
                record(stmt, fix, 0, "control-stated-result-wrong", "mismatch"), [stmt, fix], "refused"))
    out.append(("built", "control-statement-not-held", "BUILT: correct-rule; the statement is not handed to the checker.",
                record(stmt, fix, 0, "control-statement-not-held", "match"), [fix], "held"))
    out.append(("built", "control-rule-name-unknown", "BUILT: a case pointer that names no case (the binding cannot resolve).",
                record(stmt, fix, 7, "control-rule-name-unknown", "indeterminate"), [stmt, fix], "refused"))
    held = V.load_held([V.TEST_SUITE] + [os.path.join(HERE, "held", p) for p in ("pria_formats.py", "pria_rule.py")])
    os.makedirs(os.path.join(HERE, "cases"), exist_ok=True)
    for kind, name, what, rec, items, exp in out:
        its = {V.sha256hex(x): {"bytes": x, "upper_time_bound": None} for x in items}
        rep = V.run(rec, POL, UTB, its, held)
        rep.pop("held", None)
        json.dump({"name": name, "material": kind, "description": what, "record_b64": base64.b64encode(rec).decode(),
                   "evidence_items": [{"b64": base64.b64encode(x).decode()} for x in items], "policy": POL,
                   "upper_time_bound": UTB, "expected": {"state": exp}, "hold": HOLD},
                  open(os.path.join(HERE, "cases", name + ".json"), "w"), indent=1)
        print("%-30s %-5s expect %-8s got %-8s %s" % (name, kind, exp, rep["state"], rep["summary"][:120]))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
