"""Verify a sebbi.pro COSE Receipt (draft-ietf-scitt-receipts-mmr-profile-00, as sebbi.pro implements it).

Standard library plus `cryptography`. Leaf form is sebbi.pro's, stated at https://sebbi.pro/x/scitt/spec ("leaf"):
SHA-256(0x00 || 'sebbi-scitt-entry/1|' || mmr index (8 bytes BE) || SHA-256(Signed Statement)).
The receipt's payload is detached: the MMR peak the inclusion path leads to. The signature is checked over
Sig_structure ['Signature1', protected, h'', peak] under the service key the caller holds as a trust anchor.
"""
import hashlib, struct
import cbor

def _height(i):
    pos = i + 1
    def all_ones(x): return x != 0 and (x & (x + 1)) == 0
    while not all_ones(pos):
        pos = pos - ((1 << (pos.bit_length() - 1)) - 1)
    return pos.bit_length() - 1

def _pair(pos, a, b):
    return hashlib.sha256(struct.pack(">Q", pos) + a + b).digest()

def included_root(i, node, proof):
    root, g = node, _height(i)
    for sib in proof:
        if _height(i + 1) > g:
            i = i + 1
            root = _pair(i + 1, sib, root)
        else:
            i = i + (2 << g)
            root = _pair(i + 1, root, sib)
        g += 1
    return root

def leaf(index, statement_bytes):
    return hashlib.sha256(b"\x00" + b"sebbi-scitt-entry/1|" + struct.pack(">Q", index)
                          + hashlib.sha256(statement_bytes).digest()).digest()

def verify(receipt_bytes, statement_bytes, service_key_x):
    """Returns (ok, detail). service_key_x: the 32-byte Ed25519 public key of the service (trust anchor)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    r = cbor.loads(receipt_bytes)
    r = r.value if isinstance(r, cbor.Tag) else r
    prot_b, unprot, payload, sig = r
    prot = cbor.loads(prot_b)
    if prot.get(1) != -8:
        return False, "receipt alg is not EdDSA"
    if prot.get(395) != 3:
        return False, "receipt vds is not 3 (MMR_SHA256, provisional)"
    if payload is not None:
        return False, "receipt payload is not detached"
    proofs = unprot.get(396, {}).get(-1)
    if not proofs:
        return False, "receipt carries no inclusion proof"
    idx, path = cbor.loads(proofs[0])
    peak = included_root(idx, leaf(idx, statement_bytes), path)
    ss = cbor.dumps(["Signature1", prot_b, b"", peak])
    try:
        Ed25519PublicKey.from_public_bytes(service_key_x).verify(sig, ss)
    except InvalidSignature:
        return False, "the signature over the peak does not hold under the service key (index %d)" % idx
    cwt = prot.get(15, {})
    return True, {"mmr_index": idx, "path_length": len(path), "peak": peak.hex(),
                  "iss": cwt.get(1), "sub": cwt.get(2), "kid": prot.get(4, b"").hex()}
