#!/usr/bin/env python3
"""Generates Appendix A of draft-wright-verdict-record from the objects it shows,
and checks that no digest in the built draft came from anywhere else.

    appendix_gen.py build  DRAFT.xml   rewrite every <!-- gen:NAME --> region in place
                                       and write appendix-objects.json beside it
    appendix_gen.py check  DRAFT.xml [DRAFT.txt ...]
                                       every 64-hex-digit value in each file, after
                                       RFC 8792 unfolding, must be a digest this run
                                       derived from bytes, or be named in
                                       NOT_RECHECKABLE with its reason; else exit 1

Inputs other than this file:
  - the complete vector file of draft-gruszka-signed-evaluation-receipts-04,
    https://signed-evidence.org/eval-receipt/v1/test-vectors.json, at --receipts
    (default: ../cites/gruszka-eval-receipt-v1-test-vectors.json). It is used only
    after its size and SHA-256 equal what Appendix A.3 of that draft states.
  - optionally that draft's text (--receipts-draft), from whose Appendix A.2.1 the
    receipt bytes of P1 are read a second way and must be equal.

Nothing here copies a digest: every digest written is hashlib.sha256 over bytes.
The two asserts against -02 values are regression checks that the generator
reproduces what -02 printed where the objects did not change.
"""
import argparse, base64, hashlib, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from tools.carry_opaque import A1_NOT_CHECKED, A2_NOT_CHECKED, issuer_key  # noqa: E402

def C(o):  # canonical form of Section 2.1 (integers only, code-point member order, UTF-8)
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")
def H(b): return hashlib.sha256(b).hexdigest()

# ---------------------------------------------------------------- the objects
GRUSZKA_FORMAT = "https://datatracker.ietf.org/doc/draft-gruszka-signed-evaluation-receipts/04/"
DURGA_FORMAT = "https://datatracker.ietf.org/doc/draft-durga-agenttrust-trace-verification/01/"
A2_KEY_05 = "agenttrust/trace/hop-1"      # the key of A.2's record from -02 to -05. -06 says that a key is opaque.
RECEIPT_TYPE = b"application/vnd.signed-evidence.eval-receipt+json"
# Pins stated by draft-gruszka-signed-evaluation-receipts-04, Appendix A.3. They are
# checked against the file, never written into the draft.
RECEIPTS_FILE_SIZE = 232309
RECEIPTS_FILE_SHA256 = "710cb8abab7ca51cf61b85c5610018f9a153add4c3db4f71b2d597e57b1671d1"
# Issuer test key seed, draft-gruszka-signed-evaluation-receipts-04 Appendix A.1.
ISSUER_TEST_SEED = "2365520410748de8778b544410b15792fcf174e0fba4806a8c1afbdbb0946b07"

# Values that appear in the draft as 64 hex digits but are not digests this
# generator can derive. Each needs a name and a reason; an empty dict is the goal.
NOT_RECHECKABLE = {}


def load_p1(receipts_path, receipts_draft=None):
    raw = open(receipts_path, "rb").read()
    if len(raw) != RECEIPTS_FILE_SIZE or H(raw) != RECEIPTS_FILE_SHA256:
        sys.exit("receipts vector file does not match its pin (size %d, sha256 %s)" % (len(raw), H(raw)))
    vs = json.loads(raw)
    p1 = [v for v in vs["vectors"] if v["id"] == "P1"]
    if len(p1) != 1 or p1[0]["expected"] != "PASS":
        sys.exit("P1 not found exactly once with expected PASS")
    by = {b["label"]: bytes.fromhex(b["hex"]) for b in p1[0]["bytes"]}
    receipt, payload = by["Receipt"], by["B"]
    r = json.loads(receipt)
    if base64.b64decode(r["payload_b64"]) != payload:
        sys.exit("P1 receipt does not carry B of P1")
    # Signature, Section 4 of that draft: Ed25519 over PAE(type, B).
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    pae = b"DSSEv1 %d %s %d %s" % (len(RECEIPT_TYPE), RECEIPT_TYPE, len(payload), payload)
    key = base64.b64decode(r["signature"]["key"])
    Ed25519PublicKey.from_public_bytes(key).verify(base64.b64decode(r["signature"]["sig"]), pae)
    issuer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ISSUER_TEST_SEED)).public_key() \
        .public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    if key != issuer:
        sys.exit("P1 is not signed by the issuer test key")
    if receipts_draft:
        t = open(receipts_draft, encoding="utf-8").read().split("\n")
        i0 = next(k for k, l in enumerate(t) if l.startswith("A.2.1.  P1"))
        s = next(k for k in range(i0, len(t)) if "Receipt (hex):" in t[k])
        hx = []
        for l in t[s + 1:]:
            if l.startswith("A.2.2."):
                break
            if re.fullmatch(r"   [0-9a-f]{2,64}", l):
                hx.append(l.strip())
        if bytes.fromhex("".join(hx)) != receipt:
            sys.exit("P1 receipt in the draft text differs from the vector file")
    return receipt


def objects(receipt):
    o = {}
    claim = C({"statement": "Release 2.1 of example-service passed its acceptance suite.",
               "made_by": "builder.example"})
    ev_claim = {"format": "application/json", "sha256": H(claim)}
    ev_receipt = {"format": GRUSZKA_FORMAT, "sha256": H(receipt)}
    a1 = C({"v": "verdict-record/2", "kind": "model-decision", "key": "verdict-0001", "version": 1,
            "supersedes": None, "writer": "verifier.example",
            "actor": {"type": "system", "id": "checker-7", "model": "example-model", "model_version": "1"},
            "act_time": "2026-10-23T10:00:00.000000Z",
            "evidence": [ev_claim, ev_receipt],
            "check": {"rule": "judgement", "result": "supported"},
            "not_checked": A1_NOT_CHECKED,
            "body": {"claim": {"ref": ev_claim}}})
    o["A.1"] = {"record": a1, "items": [("claim record", "application/json", claim),
                                        ("P1 receipt, draft-gruszka-signed-evaluation-receipts-04 A.2.1",
                                         GRUSZKA_FORMAT, receipt)]}

    parent = C({"granted_scopes": ["mcp:tool:erp.ledger.read", "mcp:max_rows:100"],
                "issued_at": 1793460000, "expires_at": 1793463600})
    child = C({"granted_scopes": ["mcp:tool:erp.ledger.read"], "issued_at": 1793460000,
               "expires_at": 1793463600, "parent_record_hash": H(parent)})
    a2 = C({"v": "verdict-record/2", "kind": "check-run", "key": issuer_key(A2_KEY_05), "version": 1,
            "supersedes": None, "writer": "agenttrust-reference-verifier",
            "actor": {"type": "system", "id": "agenttrust-trace-checker", "model": "none", "model_version": "0"},
            "act_time": "2026-10-31T18:00:00.000000Z",
            "evidence": [{"format": DURGA_FORMAT, "sha256": H(parent)},
                         {"format": DURGA_FORMAT, "sha256": H(child)}],
            "check": {"rule": "urn:example:verdict-record:rule:hop-continuity-attenuation:v1",
                      "inputs": {"parent_hash": {"evidence": 1, "pointer": "/parent_record_hash"},
                                 "parent_digest": {"evidence": 0},
                                 "parent_scopes": {"evidence": 0, "pointer": "/granted_scopes"},
                                 "child_scopes": {"evidence": 1, "pointer": "/granted_scopes"}},
                      "result": "attenuated_and_linked"},
            "not_checked": A2_NOT_CHECKED,
            "body": {"claim": {"text": "hop[1] preserves SHA-256 parent_record_hash continuity and "
                                       "monotonic scope attenuation from hop[0]"}}})
    o["A.2"] = {"record": a2, "items": [("parent hop", DURGA_FORMAT, parent),
                                        ("child hop", DURGA_FORMAT, child)]}
    # Regression: A.2 was unchanged from -02 to -05 (digest 62017940...). -06 adds the required member not_checked
    # and sets v to "verdict-record/2" (18 Dec 2026). It also gives the record an opaque key and names the
    # revision of the hop format (23 Dec 2026). So the generator must reproduce -05's record when those four
    # changes are undone.
    a2_05 = json.loads(a2)
    del a2_05["not_checked"]
    a2_05["v"] = "verdict-record/1"
    a2_05["key"] = A2_KEY_05
    for e in a2_05["evidence"]:
        e["format"] = DURGA_FORMAT[:-len("01/")]
    assert H(C(a2_05)) == "62017940a8ddddd5ddd7ff46c8ff2a6ce79dfcccb775d767b8dff8db0ebe19ed", H(C(a2_05))
    assert H(claim) == "f4747f1fa1ad63eaad90e41b587794f8f5c82f9215b9a8e23a6c204edabc7d48", H(claim)
    return o


# ---------------------------------------------------------------- RFC 8792 '\' folding
HEADER = "=============== NOTE: '\\' line wrapping per RFC 8792 ================"

def fold(text, width=69):
    out, folded = [], False
    for line in text.split("\n"):
        if line.endswith("\\"):
            raise ValueError("a line ends in a backslash; the single-backslash strategy cannot fold it")
        while len(line) > width:
            cut = width - 1
            # unfolding strips leading spaces of the continuation line: never cut before a space
            while cut > 1 and line[cut] == " ":
                cut -= 1
            out.append(line[:cut] + "\\")
            line = line[cut:]
            folded = True
        out.append(line)
    res = "\n".join(out)
    if unfold(res) != text:
        raise ValueError("folding does not round-trip")
    return res, folded

def unfold(text):
    lines = text.split("\n")
    out, cur = [], None
    for l in lines:
        if cur is not None:
            l = cur + l.lstrip(" ")
            cur = None
        if l.endswith("\\"):
            cur = l[:-1]
        else:
            out.append(l)
    if cur is not None:
        out.append(cur)
    return "\n".join(out)

def xesc(s): return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def block(tag, typ, text):
    body, folded = fold(text)
    inner = (HEADER + "\n\n" + body) if folded else body
    return '<%s type="%s">\n%s\n</%s>' % (tag, typ, xesc(inner), tag)

def pretty(b):
    return json.dumps(json.loads(b), indent=2, sort_keys=True, ensure_ascii=False)


def regions(o):
    a1, a2 = o["A.1"], o["A.2"]
    return {
        "a1-claim": block("artwork", "ascii-art", a1["items"][0][2].decode()),
        "a1-receipt": block("artwork", "ascii-art", a1["items"][1][2].decode()),
        "a1-record": block("sourcecode", "json", pretty(a1["record"])),
        "a1-digest": block("artwork", "ascii-art", H(a1["record"])),
        "a1-receipt-size": "%d bytes" % len(a1["items"][1][2]),
        "a2-parent": block("artwork", "ascii-art", a2["items"][0][2].decode()),
        "a2-child": block("artwork", "ascii-art", a2["items"][1][2].decode()),
        "a2-record": block("sourcecode", "json", pretty(a2["record"])),
        "a2-digest": block("artwork", "ascii-art", H(a2["record"])),
    }

RX = re.compile(r"<!-- gen:([a-z0-9-]+) -->(.*?)<!-- /gen:\1 -->", re.S)

def derived_digests(o):
    d = {}
    for ex, v in o.items():
        d[H(v["record"])] = "%s record" % ex
        for name, fmt, b in v["items"]:
            d[H(b)] = "%s evidence: %s" % (ex, name)
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["build", "check"])
    ap.add_argument("files", nargs="+")
    ap.add_argument("--receipts", default=os.path.join(HERE, "..", "..", "cites", "gruszka-eval-receipt-v1-test-vectors.json"))
    ap.add_argument("--receipts-draft", default=os.path.join(HERE, "..", "..", "cites", "draft-gruszka-signed-evaluation-receipts-04.txt"))
    a = ap.parse_args()
    o = objects(load_p1(a.receipts, a.receipts_draft if os.path.exists(a.receipts_draft) else None))

    if a.mode == "build":
        xml_path = a.files[0]
        src = open(xml_path, encoding="utf-8").read()
        reg = regions(o)
        seen = set()
        def sub(m):
            seen.add(m.group(1))
            if m.group(1) not in reg:
                sys.exit("unknown region %s" % m.group(1))
            return "<!-- gen:%s -->%s<!-- /gen:%s -->" % (m.group(1), reg[m.group(1)], m.group(1))
        out = RX.sub(sub, src)
        missing = set(reg) - seen
        if missing:
            sys.exit("regions not present in the source: %s" % sorted(missing))
        open(xml_path, "w", encoding="utf-8").write(out)
        objs = {ex: {"record_b64": base64.b64encode(v["record"]).decode(),
                     "items": [{"name": n, "format": f, "b64": base64.b64encode(b).decode()} for n, f, b in v["items"]]}
                for ex, v in o.items()}
        objs["_note"] = ("Bytes of the Appendix A examples of the draft, written by tools/appendix_gen.py. "
                         "Digests are not stored here: a reader computes them.")
        p = os.path.join(os.path.dirname(os.path.abspath(xml_path)), "appendix-objects.json")
        open(p, "w", encoding="utf-8").write(json.dumps(objs, indent=2, sort_keys=True) + "\n")
        for k, v in sorted(derived_digests(o).items(), key=lambda kv: kv[1]):
            print("%s  %s" % (k, v))
        print("regions written:", len(seen))
        return

    der = derived_digests(o)
    bad = 0
    for path in a.files:
        text = open(path, encoding="utf-8").read()
        if path.endswith(".txt"):
            # rendered text: artwork is indented; unfold per RFC 8792 on stripped lines
            text = unfold("\n".join(l.strip() for l in text.split("\n")))
        else:
            text = unfold(text)
        toks = re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", text)
        uniq = sorted(set(toks))
        n_der = sum(1 for t in uniq if t in der)
        n_named = sum(1 for t in uniq if t in NOT_RECHECKABLE)
        others = [t for t in uniq if t not in der and t not in NOT_RECHECKABLE]
        print("%s: 64-hex values %d (occurrences %d); derived %d; named not re-checkable %d; unaccounted %d"
              % (os.path.basename(path), len(uniq), len(toks), n_der, n_named, len(others)))
        for t in uniq:
            print("   ", t, "=", der.get(t) or NOT_RECHECKABLE.get(t) or "UNACCOUNTED")
        bad += len(others)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
