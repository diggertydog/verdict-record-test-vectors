"""Builds the effective-authority example: Sankarshan Mukhopadhyay's two revocation cases (2 Dec 2026, described
in README.md), over the two delegation hops of Appendix A.2 (the hops of h01, unchanged).
Run from this directory:  python3 build.py

Each case holds five items: the parent hop and the child hop (A.2's bytes; h01 shows they pass A.2), a revocation of
the parent's grant by the authority source, the child's action, and an independent time bound on the revocation.
Each verdict record re-runs held/effective_authority.py, OUR reading of them. A case is written with its plain
answer in "expected"; Sencor then seals it (tools/answer_seal.py seal), as every case here is sealed.
"""
import base64, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import vrcheck as V  # noqa: E402
from tools.carry_opaque import issuer_key  # noqa: E402
sys.path.insert(0, os.path.join(HERE, "held"))
import effective_authority as E  # noqa: E402

DURGA = "https://datatracker.ietf.org/doc/draft-durga-agenttrust-trace-verification/01/"
PARENT = b'{"expires_at":1793463600,"granted_scopes":["mcp:tool:erp.ledger.read","mcp:max_rows:100"],"issued_at":1793460000}'
CHILD = V.canonical({"expires_at": 1793463600, "granted_scopes": ["mcp:tool:erp.ledger.read"], "issued_at": 1793460000,
                     "parent_record_hash": V.sha256hex(PARENT)})
# The A.2 digests (-02 lines 1095-1096, 1102-1104); the build refuses to write if they differ.
assert V.sha256hex(PARENT) == "1336337e88adc67853b80b4998363210dc5c0797cc7b7c722128cecc56a38c14"
assert V.sha256hex(CHILD) == "8886795d4403b5cd8820eb813ee0724f1d6d5d383124364b09cdc5020639e00c"
T_ACTION = 1793462400        # 2026-10-31T16:00:00Z, inside both hops' interval (15:20 to 16:20)
T_REVOKED = 1793461200       # 2026-10-31T15:40:00Z, the effective time the source states, before the action
POL = {"judgement_kinds": [], "formats": [DURGA, E.F_REV, E.F_ACT, E.F_TIME], "citation_depth": 0,
       "inputs_from_evidence_only": True}
UTB = "2026-12-03T12:00:00.000000Z"
HOLD = ["appendix_a2_hops_parse_only.py", "../examples/effective-authority/held/effective_authority.py"]
INPUTS = {"parent_digest": {"evidence": 0}, "parent_issued_at": {"evidence": 0, "pointer": "/issued_at"},
          "parent_expires_at": {"evidence": 0, "pointer": "/expires_at"},
          "child_digest": {"evidence": 1}, "child_issued_at": {"evidence": 1, "pointer": "/issued_at"},
          "child_expires_at": {"evidence": 1, "pointer": "/expires_at"},
          "child_scopes": {"evidence": 1, "pointer": "/granted_scopes"},
          "revocation_digest": {"evidence": 2}, "revocation_issuer": {"evidence": 2, "pointer": "/issuer"},
          "revocation_revokes": {"evidence": 2, "pointer": "/revokes"},
          "revocation_effective_at": {"evidence": 2, "pointer": "/effective_at"},
          "action_authorised_by": {"evidence": 3, "pointer": "/authorised_by"},
          "action_scope": {"evidence": 3, "pointer": "/scope"}, "action_time": {"evidence": 3, "pointer": "/act_time"},
          "time_bound_authority": {"evidence": 4, "pointer": "/time_authority"},
          "time_bound_subject": {"evidence": 4, "pointer": "/sha256"},
          "time_bound_not_after": {"evidence": 4, "pointer": "/not_after"}}
TEXT = {"effective": "The delegation chain from the authority source was in force when the child acted.",
        "not_effective": "The delegation chain from the authority source was no longer in force when the child acted.",
        "indeterminate": "The evidence cannot establish whether the delegation chain was in force when the child acted."}


def revocation(effective_at):
    return V.canonical({"effective_at": effective_at, "issuer": E.AUTHORITY_SOURCE, "revokes": V.sha256hex(PARENT)})


ACTION = V.canonical({"act_time": T_ACTION, "actor": "urn:example:agent:child", "authorised_by": V.sha256hex(CHILD),
                      "scope": "mcp:tool:erp.ledger.read"})


def bound(rev, not_after):
    return V.canonical({"not_after": not_after, "sha256": V.sha256hex(rev), "time_authority": E.TIME_AUTHORITY})


def record(case, items, result):
    r = {"v": "verdict-record/2", "not_checked": [], "kind": "check-run", "key": issuer_key("sencor/examples/effective-authority/" + case),
         "version": 1, "supersedes": None, "writer": "sencor.ai",
         "actor": {"type": "system", "id": "sencor-examples-builder", "model": "examples/effective-authority/build.py", "model_version": "2"},
         "act_time": "2026-10-31T18:00:00.000000Z", "body": {"claim": {"text": TEXT[result]}},
         "evidence": [{"format": f, "sha256": V.sha256hex(b)} for f, b in zip([DURGA, DURGA, E.F_REV, E.F_ACT, E.F_TIME], items)],
         "check": {"rule": E.RULE, "inputs": INPUTS, "result": result}}
    return V.canonical(r)


REV_1 = revocation(T_REVOKED)
CASE_1 = [PARENT, CHILD, REV_1, ACTION, bound(REV_1, 1793461500)]       # bound 15:45, before the action at 16:00
CASE_2 = [PARENT, CHILD, REV_1, ACTION, bound(REV_1, 1793463000)]       # bound 16:10, only after the action
REV_LATE = revocation(1793463000)                                       # effective 16:10, after the action
CASE_LATE = [PARENT, CHILD, REV_LATE, ACTION, bound(REV_LATE, 1793463060)]
P3, F3 = {"1": "PASS", "2": "PASS", "3": "PASS"}, {"1": "PASS", "2": "PASS", "3": "FAIL"}

CASES = [
    ("contributed", "ea01-revoked-before-action", CASE_1, "not_effective", "released", P3,
     "Case 1: the hops pass A.2; the source revokes the parent's grant before the child acts, and the evidence "
     "orders the revocation before the action. Effective authority is not established: not_effective."),
    ("contributed", "ea02-revocation-not-ordered", CASE_2, "indeterminate", "released", P3,
     "Case 2: the hops pass A.2; the only independent bound on the revocation is after the action, so the "
     "evidence cannot order it against the action. Effective authority: indeterminate."),
    ("built", "ea03-control-case-1-stated-effective", CASE_1, "effective", "refused", F3,
     "BUILT: case 1, with a record that treats the valid hop chain as proof of authority: refused at step 3."),
    ("built", "ea04-control-case-2-stated-effective", CASE_2, "effective", "refused", F3,
     "BUILT: case 2, with a record that states effective: refused at step 3."),
    ("built", "ea05-control-case-2-stated-not-effective", CASE_2, "not_effective", "refused", F3,
     "BUILT: case 2, with a record that states not_effective: refused at step 3."),
    ("built", "ea06-control-revoked-after-action", CASE_LATE, "effective", "released", P3,
     "BUILT: the source revokes the parent's grant only after the action: effective, released."),
]


def main():
    held = V.load_held([V.TEST_SUITE] + [os.path.join(HERE, "..", "..", "held", h) for h in HOLD])
    os.makedirs(os.path.join(HERE, "cases"), exist_ok=True)
    for kind, name, items, result, want, steps, what in CASES:
        rec = record(name, items, result)
        its = {V.sha256hex(x): {"bytes": x, "upper_time_bound": None} for x in items}
        rep = V.run(rec, POL, UTB, its, held)
        json.dump({"name": name, "material": kind, "description": what, "record_b64": base64.b64encode(rec).decode(),
                   "evidence_items": [{"b64": base64.b64encode(x).decode()} for x in items], "policy": POL,
                   "upper_time_bound": UTB, "expected": {"state": want, "steps": steps}, "hold": HOLD},
                  open(os.path.join(HERE, "cases", name + ".json"), "w"), indent=1)
        print("%-42s %-5s states %-13s expect %-8s got %-8s %s" % (name, kind, result, want, rep["state"],
                                                                    rep["summary"][:90]))


if __name__ == "__main__":
    main()
