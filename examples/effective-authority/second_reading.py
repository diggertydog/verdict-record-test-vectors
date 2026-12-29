"""A second reading of the effective-authority cases, by code that shares nothing with vrcheck.py or
held/effective_authority.py and did not write the cases. It reads Sankarshan Mukhopadhyay's two cases as the README
states them, not from the rule module:

  - the hops pass A.2 when the child names the parent by the SHA-256 of its bytes and narrows its scopes;
  - the chain is no longer effective when the authority source revoked the parent's grant before the child acted,
    and the evidence shows both the time of the revocation and its order against the action;
  - when the evidence cannot show whether the revocation came before the action, the result is
    indeterminate, not proof that authority continued.

It finds each item by what it holds, not by the record's inputs or pointers, and gives its own answer per case. It
then says what a checker should do with the record: release it when the record states that answer, refuse it when
the record states another. Same author as the cases (one Sencor session), so it is a different path, not a
different mind.  Run: python3 second_reading.py
"""
import base64, glob, hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read_case(path):
    v = json.load(open(path, encoding="utf-8"))
    raw = [base64.b64decode(e["b64"]) for e in v["evidence_items"]]
    objs = [(b, json.loads(b)) for b in raw]
    hops = [(b, o) for b, o in objs if "granted_scopes" in o]
    child = next((b, o) for b, o in hops if "parent_record_hash" in o)
    parent = next((b, o) for b, o in hops if "parent_record_hash" not in o)
    action = next(o for b, o in objs if "authorised_by" in o)
    revs = [(b, o) for b, o in objs if "revokes" in o]
    bounds = [o for b, o in objs if "not_after" in o]
    stated = json.loads(base64.b64decode(v["record_b64"]))["check"]["result"]
    return v["name"], parent, child, action, revs, bounds, stated


def a2_passes(parent, child):
    return (child[1]["parent_record_hash"] == sha(parent[0])
            and set(child[1]["granted_scopes"]) <= set(parent[1]["granted_scopes"]))


def effective_authority(parent, child, action, revs, bounds):
    t = action["act_time"]
    if action["authorised_by"] != sha(child[0]) or action["scope"] not in child[1]["granted_scopes"]:
        return "not_effective"
    for hop in (parent[1], child[1]):
        if not hop["issued_at"] <= t < hop["expires_at"]:
            return "not_effective"
    answer = "effective"
    for rb, r in revs:
        if r["issuer"] != "urn:example:org:authority-source" or r["revokes"] != sha(parent[0]):
            continue                        # not a change to this chain's authority state
        if r["effective_at"] > t:
            continue                        # took effect after the action
        ordered = any(b["sha256"] == sha(rb) and b["time_authority"] == "urn:example:independent-time-authority"
                      and b["not_after"] <= t for b in bounds)
        if ordered:
            return "not_effective"
        answer = "indeterminate"
    return answer


def main():
    out = {}
    for p in sorted(glob.glob(os.path.join(HERE, "cases", "*.json"))):
        name, parent, child, action, revs, bounds, stated = read_case(p)
        ea = effective_authority(parent, child, action, revs, bounds)
        out[name] = {"a2_hops_pass": a2_passes(parent, child), "effective_authority": ea, "record_states": stated,
                     "checker_should": "released" if stated == ea else "refused"}
    json.dump(out, sys.stdout, indent=1, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
