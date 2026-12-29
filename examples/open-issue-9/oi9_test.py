"""Open Issue 9 on its merits: which bytes a reference cites once a Receipt is added later.

Usage: python3 examples/open-issue-9/oi9_test.py            (from a clone of this repository; writes result.json
       beside this file and prints a table; exit 0 when the run is complete, whatever the answers)
Needs cbor2 and cryptography. Reads nothing from the network.

Two rules for the digest a reference carries:
  A  whole envelope: SHA-256 over the exact COSE_Sign1 bytes ([VERDICT] -04 Sections 2.1 and 7).
  B  Sig_structure: SHA-256 over ["Signature1", protected, h'', payload] ([STMT-ID] Section 5.1), and the issuer
     signature checked as a separate step (RFC 9052 Section 4.4).
  B0 is B's digest alone, with no signature step, to show Laurent Lemonnier's control.
  C  the Signed Statement as registered: SHA-256 over the COSE_Sign1 with tag 18, its unprotected header replaced by
     an empty map, and the protected header, payload and signature as received. This is the data-hash of
     draft-ietf-scitt-receipts-ccf-profile-06 Section 2.2 and the entry-digest of
     draft-ietf-scitt-receipts-mmr-profile-01 Section 4.1, recovered by the four steps of the CCF text.

Records (real, published):
  verdict   Sencor's verdict record, late-correction v1, as registered at sebbi.pro
            (scitt-composition/verdicts/late-correction/v1.container.json), with sebbi.pro's MMR Receipt from the
            same file. Issuer key: the COSE_Key in its CWT cnf claim.
  pria      Laurent Lemonnier's PRIA V2 release statement and its Receipt, as ts.isoluce.net serves them
            (entries/ab776ad4.../statement and .../receipt), held here in base64. Issuer key: the key his repository
            dps-scitt-decision-layer publishes at commit e444fff for its one-chain case,
            held here; the run reports whether it verifies.
Forms of each record, the reference always made from the form as registered (before the Receipt):
  registered            as registered, unprotected header empty            right answer: accept
  with-receipt          Transparent Statement: Receipt at label 394        right answer: accept (same statement)
  sig-byte-changed      one byte of the issuer signature changed           right answer: refuse
  receipt-and-sig       both changes                                       right answer: refuse
"""
import base64, hashlib, json, os, sys

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

HERE = os.path.dirname(os.path.abspath(__file__))
vec = os.path.dirname(os.path.dirname(HERE))
out = os.path.join(HERE, "result.json")
b64 = lambda name: base64.b64decode(open(os.path.join(HERE, name), "rb").read())
H = lambda b: hashlib.sha256(b).hexdigest()


def parts(b):
    t = cbor2.loads(b)
    assert isinstance(t, cbor2.CBORTag) and t.tag == 18
    return t.value


def build(pb, unprot, payload, sig):
    return cbor2.dumps(cbor2.CBORTag(18, [pb, unprot, payload, sig]))


def tbs(pb, payload):
    return cbor2.dumps(["Signature1", pb, b"", payload])


def sig_ok(pub, pb, payload, sig):
    if pub is None:
        return None
    try:
        pub.verify(sig, tbs(pb, payload))
        return True
    except InvalidSignature:
        return False


def registered_form(b):
    """CCF -06 Section 2.2: take the COSE_Sign1, replace its unprotected header with an empty map, keep tag 18 and the
    encoded protected header, payload and signature as received, and hash the result."""
    pb, _unprot, payload, sig = parts(b)
    return build(pb, {}, payload, sig)


def key_from_cnf(pb):
    p = cbor2.loads(pb)
    x = p[15][8][1][-2]
    return Ed25519PublicKey.from_public_bytes(x)


records = {}
con = json.load(open(os.path.join(vec, "scitt-composition/verdicts/late-correction/v1.container.json")))
records["verdict"] = {"statement": base64.b64decode(con["statement_b64"]), "receipt": base64.b64decode(con["receipt_b64"]),
                      "key": "cnf", "source": "vectors ef6be3d scitt-composition/verdicts/late-correction/v1.container.json"}
records["pria"] = {"statement": b64("pria-statement.cose.b64"), "receipt": b64("pria-receipt.cose.b64"),
                   "key": os.path.join(HERE, "pria-issuer-ed25519.pub.pem"),
                   "source": "ts.isoluce.net entry ab776ad4...; key dps-scitt-decision-layer e444fff"}

RIGHT = {"registered": "accept", "with-receipt": "accept", "sig-byte-changed": "refuse", "receipt-and-sig": "refuse"}
res = {"records": {}, "tally": {}}
for name, r in records.items():
    st = r["statement"]
    pb, unprot, payload, sig = parts(st)
    assert unprot == {} or unprot == cbor2.FrozenDict({}), "registered form must have an empty unprotected header"
    assert build(pb, {}, payload, sig) == st, "re-encoding changes the registered bytes"
    pub = key_from_cnf(pb) if r["key"] == "cnf" else serialization.load_pem_public_key(open(r["key"], "rb").read())
    reg_sig_ok = sig_ok(pub, pb, payload, sig)
    if reg_sig_ok is not True:
        pub_note = "the issuer key held does not verify the registered statement; signature step reported as not established"
        pub = None
    else:
        pub_note = "the issuer key verifies the registered statement"
    bad = bytes([sig[0] ^ 0x01]) + sig[1:]
    forms = {
        "registered": st,
        "with-receipt": build(pb, {394: [r["receipt"]]}, payload, sig),
        "sig-byte-changed": build(pb, {}, payload, bad),
        "receipt-and-sig": build(pb, {394: [r["receipt"]]}, payload, bad),
    }
    refA, refB, refC = H(st), H(tbs(pb, payload)), H(registered_form(st))
    rows = {}
    for f, b in forms.items():
        fpb, fun, fpay, fsig = parts(b)
        a = "accept" if H(b) == refA else "refuse"
        d_b = H(tbs(fpb, fpay)) == refB
        b0 = "accept" if d_b else "refuse"
        s = sig_ok(pub, fpb, fpay, fsig)
        if not d_b:
            bb = "refuse"
        elif s is True:
            bb = "accept"
        elif s is False:
            bb = "refuse"
        else:
            bb = "indeterminate (no issuer key verifies)"
        c = "accept" if H(registered_form(b)) == refC else "refuse"
        rows[f] = {"bytes": len(b), "sha256_envelope": H(b), "sha256_sig_structure": H(tbs(fpb, fpay)),
                   "sha256_registered_form": H(registered_form(b)), "signature_verifies": s, "right": RIGHT[f],
                   "rule_A_whole_envelope": a, "rule_B0_sig_structure_only": b0, "rule_B_sig_structure_plus_signature": bb,
                   "rule_C_registered_form": c}
        for rule in ("rule_A_whole_envelope", "rule_B0_sig_structure_only", "rule_B_sig_structure_plus_signature",
                     "rule_C_registered_form"):
            k = res["tally"].setdefault(rule, {"right": 0, "wrong": 0, "not_established": 0})
            if rows[f][rule].startswith("indeterminate"):
                k["not_established"] += 1
            elif rows[f][rule] == RIGHT[f]:
                k["right"] += 1
            else:
                k["wrong"] += 1
    res["records"][name] = {"source": r["source"], "statement_sha256": refA, "sig_structure_sha256": refB,
                            "registered_form_sha256": refC,
                            "receipt_sha256": H(r["receipt"]), "issuer_key": pub_note,
                            "registered_signature_verifies": reg_sig_ok, "forms": rows}
open(out, "w").write(json.dumps(res, indent=1, sort_keys=True) + "\n")
for n, r in res["records"].items():
    print("==", n, "|", r["issuer_key"])
    print("   %-18s %-7s %-6s %-6s %-6s %-6s %s" % ("form", "right", "A", "B0", "B", "C", "sig"))
    for f, row in r["forms"].items():
        print("   %-18s %-7s %-6s %-6s %-6s %-6s %s" % (f, row["right"], row["rule_A_whole_envelope"],
              row["rule_B0_sig_structure_only"], row["rule_B_sig_structure_plus_signature"][:6],
              row["rule_C_registered_form"], row["signature_verifies"]))
print("tally", json.dumps(res["tally"]))
