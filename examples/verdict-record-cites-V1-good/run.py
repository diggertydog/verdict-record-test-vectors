"""Check the verdict record of this folder. Python 3.8 or later, standard library only, no network.

    python3 run.py             check the record, print the report, compare it with expected.json
    python3 run.py --controls  also run twelve altered checks in memory; expected.json states each answer

Exit 0 means that every answer is the expected one. Exit 1 means that at least one is not.
"""
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "checker"))
sys.dont_write_bytecode = True
import vrcheck  # noqa: E402

# The Ed25519 signature of the test key of checker.example over the DSSE signature input of V1-good (RFC 8032).
SECOND_SIGNATURE = "wDO13k6T55q9RZAeSKJN4FtqLk1QsiA6wEOo1qVEMfacetGQnkgJ5sJmJPnGVH86/+sZtesTJQID30hPTvRACw=="
# The Ed25519 signature of the same test key over the DSSE signature input of V1-good with one member added to its
# predicate and its subject digest computed again. That receipt breaks step 7 of Section 3.2 and no earlier step.
STEP_7_SIGNATURE = "0kQylsQmNExNfvISIOR3O83vkwBQFqyxnkgKeLxPXMMxTy3pkeib8T+eAgvbzYjv09DhvLlSLuEC6T6yqUE5Bw=="
EV = ("v1-approval-good.dsse.json", "v1-approval-good.payload.json", "v1-action.txt", "v1-approval-record.json")


def rd(*p):
    with open(os.path.join(HERE, *p), "rb") as f:
        return f.read()


def check(record=None, evidence=None, container="file", anchors=None):
    held = vrcheck.load_held([os.path.join(HERE, "checker", "decision_receipts_16.py")])
    items = {hashlib.sha256(b).hexdigest(): {"bytes": b} for b in (evidence or [rd("evidence", n) for n in EV])}
    return vrcheck.run(rd("record", "verdict-record.json") if record is None else record,
                       json.loads(rd("checker", "policy.json")), rd("checker", "upper-time-bound.txt").decode().strip(),
                       items, held, anchors=anchors or json.loads(rd("checker", "trust-anchors.json")),
                       container=json.loads(rd("record", "container.json")) if container == "file" else container,
                       container_presented=container is not None)


def reason(rep):
    """Why the record is not released, in the checker's words. None where every step passes and the container shows it."""
    r = rep.get("reasons") or {}
    said = [str(r[k]) for k in sorted(r, key=str) if r[k]]
    return " | ".join(said) or None


def brief(rep):
    return {"state": rep["state"], "steps": rep.get("steps"), "refused_by_section": rep.get("refused_by_section"),
            "container": rep.get("container"), "re_run_result": rep.get("re_run_result"),
            "reason": reason(rep)}


def differs(got, want):
    """The answer as a whole, and the words that the reason must contain."""
    got, want = dict(got), dict(want)
    said, part = got.pop("reason"), want.pop("reason_contains", "expected.json has no such entry")
    return got != want or (said is None) != (part is None) or (part is not None and part not in said)


def altered():
    """Each control changes one thing. An altered record is not signed again. So it is checked with no container, and its
    state is the state that the steps give."""
    r = json.loads(rd("record", "verdict-record.json"))
    ev = [rd("evidence", n) for n in EV]

    def rec(f):
        c = json.loads(json.dumps(r))
        f(c)
        return vrcheck.canonical(c)

    def bare(record, evidence=None):
        return brief(check(record, evidence, container=None))

    def swap(i, b):                       # a record that cites other bytes at entry i, and those bytes
        return rec(lambda c: c["evidence"][i].update(sha256=hashlib.sha256(b).hexdigest())), ev[:i] + [b] + ev[i + 1:]
    yield "the action bytes are not held", brief(check(evidence=[ev[0], ev[1], ev[3]]))
    b = ev[2].replace(b"topic", b"other", 1)
    yield "the record cites other action bytes", bare(*swap(2, b))
    env = json.loads(ev[0])
    s = bytearray(base64.b64decode(env["signatures"][0]["sig"]))
    s[40] ^= 1
    env["signatures"][0]["sig"] = base64.b64encode(bytes(s)).decode()
    yield "one bit of the receipt signature is changed", bare(*swap(0, json.dumps(env).encode()))
    yield "the evaluation time is the end of the validity", bare(rec(
        lambda c: c["body"].update(evaluation_time="2026-10-15T09:05:05Z")))
    env = json.loads(ev[0])               # a second signature, by the writer of the record, and the writer's key as decision_key
    k = json.loads(rd("record", "container.json"))["public_key_b64"]
    env["signatures"].append({"sig": SECOND_SIGNATURE})
    two, held2 = swap(0, json.dumps(env).encode())
    two = json.loads(two)
    two["body"]["decision_key"] = k
    yield "the record names its writer's own key as the key of the decision maker", bare(vrcheck.canonical(two), held2)
    yield "the record states another content root", bare(rec(
        lambda c: c["check"]["result"].update(content_root="0" * 64)))
    a = json.loads(rd("checker", "trust-anchors.json"))
    yield "the checker binds the key to another decision maker", brief(check(
        anchors=dict(a, decision_makers={k: ["gate-2"] for k in a["decision_makers"]})))
    yield "the checker does not know the writer's key", brief(check(anchors=dict(a, writers={})))
    import decision_receipts_16 as d      # two keys are bound to gate-1: the receipt's own key, and one that sorts after it
    st = json.loads(ev[1])
    st["predicate"]["notListed"] = "x"
    st["subject"][0]["digest"]["sha256"] = d.sha(d.jcs(st["predicate"]).encode("utf-8"))
    env = dict(json.loads(ev[0]), payload=base64.b64encode(d.jcs(st).encode("utf-8")).decode(),
               signatures=[{"sig": STEP_7_SIGNATURE}])
    seven, held7 = swap(0, json.dumps(env).encode())
    yield "the receipt fails step 7 under its own key, and the anchors hold a second key", brief(check(
        seven, held7, container=None, anchors=dict(a, decision_makers=dict(a["decision_makers"], **{k: ["gate-1"]}))))
    yield "an entry of not_checked has no reason", bare(rec(lambda c: c["not_checked"][0].pop("reason")))
    yield "an entry of not_checked has an unknown cause", bare(rec(
        lambda c: c["not_checked"][0].update(cause="other")))
    yield "v is \"verdict-record/1\"", bare(rec(lambda c: c.update(v="verdict-record/1")))


def main():
    rep = check()
    got = {"record": brief(rep)}
    print(json.dumps(rep, indent=1, ensure_ascii=False))
    if "--controls" in sys.argv:
        got["controls"] = dict(altered())
    want = json.loads(rd("expected.json"))
    bad = ["record"] if differs(got["record"], want["record"]) else []
    bad += [k for k in got.get("controls", {}) if differs(got["controls"][k], want["controls"].get(k) or {})]
    if "controls" in got and set(got["controls"]) != set(want["controls"]):
        bad.append("the set of controls")
    print("\nsummary: %s" % rep["summary"])
    print("answers compared: %d, not as expected: %d %s" % (1 + len(got.get("controls", {})), len(bad), bad or ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
