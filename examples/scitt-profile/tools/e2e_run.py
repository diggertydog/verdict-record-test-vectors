#!/usr/bin/env python3
"""One end-to-end run, started once by the ietf-04-scitt-profile leg (28 Nov 2026).

The record: verdict-record-test-vectors main ba9ea21, scitt-composition/verdicts/current/v1.record.json (published
26 Nov, Sencor's verdict record over Justin Dobson's 'current' vector). Its bytes are not changed.

Two Signed Statements over those exact bytes (payload attached, whole):
  A  the published envelope, byte for byte (statement_b64 of v1.container.json; sebbi.pro entry 5a8d5bde).
  B  the same protected header plus kid (label 4) = the RFC 9679 thumbprint of the writer's COSE key, because
     RFC 9943 Section 6 requires kid when neither x5t nor x5chain is present. Signed by the writer key that signed A
     (sencor.ai). The private key is read from its file in this process and never printed.

Each is POSTed to a local scittles Transparency Service (SCRAPI POST /entries); the Receipt is resolved
(GET /entries/{id}); the key resources are read. Every byte sent and received is saved under runs/e2e/.
"""
import base64, hashlib, json, os, sys, time, urllib.request, urllib.error
import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

REPO = os.path.expanduser("~/ietf-04-scitt/ext/vrepo-fresh/scitt-composition")
OUT = os.path.expanduser("~/ietf-04-scitt/runs/e2e")
TS = "http://127.0.0.1:18431"
KEY_FILE = os.path.expanduser(json.load(open(os.path.expanduser(
    "~/verdicts-over-vectors/vectors/scitt-composition/config.json")))["key_file"])
os.makedirs(OUT, exist_ok=True)
log = []

def save(name, data):
    p = os.path.join(OUT, name)
    open(p, "wb").write(data)
    return {"file": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

def http(method, path, body=None, headers=None):
    req = urllib.request.Request(TS + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()

record = open(os.path.join(REPO, "verdicts/current/v1.record.json"), "rb").read()
cont = json.load(open(os.path.join(REPO, "verdicts/current/v1.container.json")))
A = base64.b64decode(cont["statement_b64"])
a_tag = cbor2.loads(A)
prot_a = cbor2.loads(a_tag.value[0])
assert a_tag.value[2] == record, "published statement payload is not the record bytes"

# B: same header, plus kid. The key must be the one A names in cnf.
k = Ed25519PrivateKey.from_private_bytes(open(KEY_FILE, "rb").read())
x = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
assert x == prot_a[15][8][1][-2], "writer key is not the key the published statement names"
cose_key = {1: 1, -1: 6, -2: x}
kid = hashlib.sha256(cbor2.dumps(cose_key, canonical=True)).digest()   # RFC 9679 thumbprint (OKP: 1, -1, -2)
prot_b = dict(prot_a); prot_b[4] = kid
pb = cbor2.dumps(prot_b, canonical=True)
sig = k.sign(cbor2.dumps(["Signature1", pb, b"", record]))
B = cbor2.dumps(cbor2.CBORTag(18, [pb, {}, record, sig]))
del k
open(os.path.join(OUT, "writer-pub.pem"), "wb").write(
    serialization.load_der_public_key(b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" + x).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

log.append({"step": "inputs", "record": save("record.json", record), "statement_A_published": save("statement-A.cose", A),
            "statement_B_with_kid": save("statement-B.cose", B), "kid_hex": kid.hex(),
            "writer_pub_x": x.hex(), "repo_commit": os.popen("git -C %s log -1 --format=%%H" % REPO).read().strip()})

for name, st in (("B", B), ("A", A)):
    t0 = time.time()
    s, h, body = http("POST", "/entries", st, {"Content-Type": "application/cose", "Accept": "application/cose"})
    ent = {"step": "register " + name, "status": s, "location": h.get("location") or h.get("Location"),
           "content_type": h.get("content-type") or h.get("Content-Type"), "ms": round((time.time() - t0) * 1000),
           "body": save("register-%s.body" % name, body)}
    if s >= 400:
        try: ent["problem"] = {str(kk): vv for kk, vv in cbor2.loads(body).items()}
        except Exception: ent["problem_raw"] = body[:300].decode("utf-8", "replace")
    log.append(ent)
    loc = ent["location"]
    if loc:
        path = loc.replace(TS, "")
        s2, h2, rc = http("GET", path, None, {"Accept": "application/cose"})
        log.append({"step": "resolve " + name, "path": path, "status": s2,
                    "content_type": h2.get("content-type") or h2.get("Content-Type"), "receipt": save("receipt-%s.cose" % name, rc)})

for path in ("/.well-known/scitt-keys", "/.well-known/transparency-configuration"):
    s, h, body = http("GET", path, None, {"Accept": "application/cbor"})
    log.append({"step": "GET " + path, "status": s, "content_type": h.get("content-type") or h.get("Content-Type"),
                "body": save("get%s.body" % path.replace("/", "_"), body)})

open(os.path.join(OUT, "run-log.json"), "w").write(json.dumps(log, indent=1))
print(json.dumps(log, indent=1))
