"""Change every field of a signed verdict record in turn. No altered record is released.

    python3 tools/every_field.py                     exit 0 only when no altered record is released
    python3 tools/every_field.py --break-signature   the same, with a signature check that accepts every signature.
                                                     The test must then fail: exit 1
    python3 tools/every_field.py --table             also print one line for each alteration

It needs the package cryptography, as held/container_detached_ed25519.py does. It makes the key and the signatures when it
runs, so no private key is in this repository.

Three records are tested: a version 1 whose rule reads its evidence, a version 2 that retracts it, and a record that
cites another verdict record. The test changes each value, removes each member and each array entry, and adds one member to
each object. It checks each altered record twice:
  kept     the container is the one that came with the record;
  relabel  the container names the digest of the altered bytes, and keeps its old signature.

What each answer must be (-07 Sections 2.1 to 2.3 and 3). A record that breaks the form is refused before any step. Any
other altered record is held, because the container does not show it to be the writer's. That is so even where a step
FAILs. So an altered record is refused or held, and never released.

Not covered: a SCITT container (Section 3.1). This checker holds no rule for one.
"""
import base64
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import vrcheck as V  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization as S  # noqa: E402

VR, OPAQUE = "verdict-record/2", "urn:example:verdict-record:format:opaque"
BOUND = "2026-11-01T12:00:00.000000Z"
POLICY = {"judgement_kinds": [], "formats": [VR, OPAQUE], "citation_depth": 1}


def entry(fmt, b):
    return {"format": fmt, "sha256": V.sha256hex(b)}


def record(key, item, claim, **more):
    r = {"v": VR, "kind": "check-run", "key": key, "version": 1, "supersedes": None, "writer": "issuer.example",
         "actor": {"type": "system", "id": "runner-1", "model": "example-checker", "model_version": "1.0"},
         "act_time": "2026-11-01T10:00:00.000000Z", "evidence": [entry(OPAQUE, item)],
         "check": {"rule": "urn:example:verdict-record:rule:at-least", "result": "pass", "environment": {"os": "Linux"},
                   "inputs": {"value": {"evidence": 0, "pointer": "/n"}, "min": {"evidence": 0, "pointer": "/m"}}},
         "not_checked": [{"field": "who measured n", "cause": "no_access", "reason": "The item does not name a person."}],
         "body": {"claim": claim}}
    r.update(more)
    return r


def subjects():
    """name, the record's bytes, and the items that the checker holds."""
    a, b = V.canonical({"n": 7, "m": 5}), V.canonical({"n": 9, "m": 5})
    text = {"text": "The value n is at least the value m."}
    one = record("k-0001", a, text)
    yield "version 1", V.canonical(one), [a]
    two = record("k-0001", b, text, version=2, supersedes=V.sha256hex(V.canonical(one)))
    two["body"]["retracts"] = True
    yield "version 2, a retraction", V.canonical(two), [b]
    inner = V.canonical(record("k-0002", b, text))
    outer = record("k-0003", a, {"ref": entry(VR, inner)})
    outer["evidence"].append(entry(VR, inner))
    yield "a record that cites a verdict record", V.canonical(outer), [a, b, inner]


def paths(x, at=()):
    for k, v in x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else ():
        yield at + (k,), v
        yield from paths(v, at + (k,))


def other(v):
    """A different value of the same JSON type, close to the first."""
    if v is None:
        return "0" * 64
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v + 1
    if isinstance(v, str):
        return v[:-1] + ("1" if v[-1:] == "0" else "0")
    if isinstance(v, list):
        return v + [copy.deepcopy(v[-1])] if v else ["x"]
    return {}


def put(r, path, f):
    r = copy.deepcopy(r)
    parent = r
    for k in path[:-1]:
        parent = parent[k]
    f(parent, path[-1])
    return r


def alterations(r):
    for p, v in paths(r):
        yield "change", p, put(r, p, lambda o, k, v=v: o.__setitem__(k, other(v)))
        yield "remove", p, put(r, p, lambda o, k: o.__delitem__(k))
    for p in [()] + [p for p, v in paths(r) if isinstance(v, dict)]:
        yield "add", p + ("added",), put(r, p + ("added",), lambda o, k: o.__setitem__(k, "x"))


def main(argv):
    held = V.load_held([V.TEST_SUITE, os.path.join(HERE, "held", "container_detached_ed25519.py")])
    kind = "detached-ed25519-signature"
    if "--break-signature" in argv:
        class Broken:
            KIND = kind

            @staticmethod
            def shows(b, writer, c, anchors):            # the digest and the writer are tested, the signature is not
                return None if c["record_sha256"] == V.sha256hex(b) and c["writer"] == writer else "names other bytes"
        held.containers[kind] = Broken
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw).hex()
    anchors = {"writers": {"issuer.example": {"key-1": pub}}}
    bad, checks, count = [], 0, {}
    for name, signed, held_items in subjects():
        def signed_box(b):
            return {"kind": kind, "algorithm": "Ed25519", "writer": "issuer.example", "key_ref": "key-1",
                    "record_sha256": V.sha256hex(b), "signature_b64": base64.b64encode(sk.sign(b)).decode()}

        # A cited verdict record has its own container: it verifies only when its own state is released (-07 Section 4.3).
        items = {V.sha256hex(b): dict({"bytes": b, "upper_time_bound": BOUND},
                                      **({"container": signed_box(b)} if b'"v":"verdict-record/2"' in b else {})) for b in held_items}
        box = signed_box(signed)

        def check(b, container):
            return V.run(b, POLICY, BOUND, items, held, anchors=anchors, container=container, container_presented=True)
        if check(signed, box)["state"] != "released":
            bad.append("%s, as signed: %s" % (name, check(signed, box).get("reasons")))
        for how, path, r in alterations(json.loads(signed)):
            b = V.canonical(r)
            what = "%s: %s %s" % (name, how, "/".join(map(str, path)))
            if b == signed:
                bad.append(what + ": the alteration changes nothing")
                continue
            got = []
            for c in (box, dict(box, record_sha256=V.sha256hex(b))):
                rep = check(b, c)
                checks += 1
                got.append(rep["state"])
                count[rep["state"]] = count.get(rep["state"], 0) + 1
                if rep["state"] != ("refused" if rep.get("steps") is None else "held"):
                    bad.append("%s: %s" % (what, rep["state"]))
            if "--table" in argv:
                print("%-90s kept %-8s relabel %s" % (what, got[0], got[1]))
    print("altered records checked %d; %s; released %d" % (
        checks, ", ".join("%s %d" % kv for kv in sorted(count.items())), count.get("released", 0)))
    print("not as stated: %d %s" % (len(bad), bad[:5] or ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
