"""Harness only: runs the scitt-cose 0.5.0 CLI (Action State Group; python -I -m scitt_cose.cli) on files, exactly as
its README gives it, and records exit code and JSON. It computes nothing about validity itself."""
import json, os, subprocess, sys, shutil, cbor2, base64, hashlib
PY = os.path.expanduser("~/ietf-04-scitt/venv/bin/python"); TSPUB = os.path.expanduser("~/ietf-04-scitt/runs/ts/ts-pub.pem")
def run(label, args):
    r = subprocess.run([PY, "-I", "-m", "scitt_cose.cli"] + args + ["--json"], capture_output=True, text=True)
    try: d = json.loads(r.stdout); s, rc = d.get("statement"), d.get("receipt")
    except Exception: s, rc = None, {"raw": (r.stdout + r.stderr)[:300]}
    out = {"case": label, "exit": r.returncode,
           "statement_sig": None if not s else s.get("signature_verified"),
           "receipt_ok": None if not rc else rc.get("ok"), "errors": (rc or {}).get("errors") if rc else None,
           "tree_size": (rc or {}).get("tree_size"), "leaf_index": (rc or {}).get("leaf_index")}
    print(json.dumps(out)); return out
res = []
for tag, rec in (("current-v1", "record.json"), ("unrecognized-v1", "record-unrecognized-v1.json"), ("late-correction-v1", "record-late-correction-v1.json"), ("late-correction-v2", "record-late-correction-v2.json")):
    st = "statement-B.cose" if tag == "current-v1" else "statement-B-%s.cose" % tag
    leaf = hashlib.sha256(open(rec, "rb").read()).hexdigest()
    res.append(run("pass:" + tag, ["--statement", st, "--statement-pubkey", "writer-pub.pem", "--receipt", "receipt-fresh-%s.cose" % tag, "--receipt-log-pubkey", TSPUB, "--leaf-entry-hex", leaf]))
# negative controls on current-v1
b = bytearray(open("statement-B.cose", "rb").read()); i = b.find(b'"result"'); b[i + 2] ^= 0x01; open("neg-statement-tampered.cose", "wb").write(bytes(b))
res.append(run("neg:payload byte flipped", ["--statement", "neg-statement-tampered.cose", "--statement-pubkey", "writer-pub.pem"]))
res.append(run("neg:wrong leaf entry", ["--receipt", "receipt-fresh-current-v1.cose", "--receipt-log-pubkey", TSPUB, "--leaf-entry-hex", "00" * 32]))
res.append(run("neg:wrong log key", ["--receipt", "receipt-fresh-current-v1.cose", "--receipt-log-pubkey", "writer-pub.pem", "--leaf-entry-hex", hashlib.sha256(open("record.json", "rb").read()).hexdigest()]))
# the published sebbi.pro envelopes (A) and their live MMR receipts (vds 3)
SEB = os.path.expanduser("~/ietf-04-scitt/evidence/sebbi"); REPO = os.path.expanduser("~/ietf-04-scitt/ext/vrepo-fresh/scitt-composition/verdicts")
from cryptography.hazmat.primitives import serialization
k = cbor2.loads(open(SEB + "/keys.cbor", "rb").read())[0]
open(SEB + "/sebbi-pub.pem", "wb").write(serialization.load_der_public_key(b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" + k[-2]).public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
for name in ("current/v1", "unrecognized/v1", "late-correction/v1", "late-correction/v2"):
    c = json.load(open("%s/%s.container.json" % (REPO, name))); A = base64.b64decode(c["statement_b64"]); eid = c["registration"]["entry_id"]
    open("sebbi-A-%s.cose" % name.replace("/", "-"), "wb").write(A)
    idx = cbor2.loads(cbor2.loads(open("%s/%s.cose" % (SEB, eid), "rb").read()).value[1][396][-1][0])[0]
    leaf = hashlib.sha256(b"\x00sebbi-scitt-entry/1|" + idx.to_bytes(8, "big") + hashlib.sha256(A).digest()).hexdigest()
    res.append(run("sebbi:" + name, ["--statement", "sebbi-A-%s.cose" % name.replace("/", "-"), "--statement-pubkey", "writer-pub.pem", "--receipt", "%s/%s.cose" % (SEB, eid), "--receipt-log-pubkey", SEB + "/sebbi-pub.pem", "--leaf-entry-hex", leaf]))
json.dump(res, open("outside-check-results.json", "w"), indent=1)
