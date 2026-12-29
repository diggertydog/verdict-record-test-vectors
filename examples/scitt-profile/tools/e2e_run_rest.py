#!/usr/bin/env python3
"""Second invocation of the run (ietf-04-scitt-profile leg): the other three published verdict records, each in the
same B-form envelope (published protected header + kid), registered on the same local scittles TS; then a fresh
Receipt for every entry, so each inclusion path is read in a tree of size 4. Bytes saved under runs/e2e/."""
import base64, hashlib, json, os, urllib.request, urllib.error, cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
REPO = os.path.expanduser("~/ietf-04-scitt/ext/vrepo-fresh/scitt-composition"); OUT = os.path.expanduser("~/ietf-04-scitt/runs/e2e"); TS = "http://127.0.0.1:18431"
KEY_FILE = os.path.expanduser(json.load(open(os.path.expanduser("~/verdicts-over-vectors/vectors/scitt-composition/config.json")))["key_file"])
def http(m, p, b=None, h=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(TS + p, data=b, method=m, headers=h or {}), timeout=30) as r: return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e: return e.code, dict(e.headers), e.read()
k = Ed25519PrivateKey.from_private_bytes(open(KEY_FILE, "rb").read())
x = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
kid = hashlib.sha256(cbor2.dumps({1: 1, -1: 6, -2: x}, canonical=True)).digest()
log = []
for name in ("unrecognized/v1", "late-correction/v1", "late-correction/v2"):
    rec = open(os.path.join(REPO, "verdicts/%s.record.json" % name), "rb").read()
    A = base64.b64decode(json.load(open(os.path.join(REPO, "verdicts/%s.container.json" % name)))["statement_b64"])
    pa = cbor2.loads(cbor2.loads(A).value[0]); assert cbor2.loads(A).value[2] == rec and pa[15][8][1][-2] == x
    pb = dict(pa); pb[4] = kid; pbb = cbor2.dumps(pb, canonical=True)
    B = cbor2.dumps(cbor2.CBORTag(18, [pbb, {}, rec, k.sign(cbor2.dumps(["Signature1", pbb, b"", rec]))]))
    tag = name.replace("/", "-")
    open(os.path.join(OUT, "record-%s.json" % tag), "wb").write(rec); open(os.path.join(OUT, "statement-B-%s.cose" % tag), "wb").write(B)
    s, h, body = http("POST", "/entries", B, {"Content-Type": "application/cose", "Accept": "application/cose"})
    log.append({"step": "register " + name, "status": s, "location": h.get("location"), "statement_sha256": hashlib.sha256(B).hexdigest(), "record_sha256": hashlib.sha256(rec).hexdigest()})
del k
for e in [{"name": "current/v1", "id": hashlib.sha256(open(os.path.join(OUT, "record.json"), "rb").read()).hexdigest()}] + \
         [{"name": n, "id": hashlib.sha256(open(os.path.join(REPO, "verdicts/%s.record.json" % n), "rb").read()).hexdigest()} for n in ("unrecognized/v1", "late-correction/v1", "late-correction/v2")]:
    s, h, rc = http("GET", "/entries/" + e["id"], None, {"Accept": "application/cose"})
    f = "receipt-fresh-%s.cose" % e["name"].replace("/", "-"); open(os.path.join(OUT, f), "wb").write(rc)
    o = cbor2.loads(rc); size, idx, path = cbor2.loads(o.value[1][396][-1][0])
    log.append({"step": "resolve " + e["name"], "status": s, "file": f, "bytes": len(rc), "tree_size": size, "leaf_index": idx, "path_len": len(path), "entry": e["id"]})
open(os.path.join(OUT, "run-log-rest.json"), "w").write(json.dumps(log, indent=1)); print(json.dumps(log, indent=1))
