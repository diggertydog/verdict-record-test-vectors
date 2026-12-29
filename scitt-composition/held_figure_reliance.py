"""Held by the checker: the rule, format rules and container rule that the verdicts over the SCITT composition
test vectors need (draft-wright-verdict-record-03, Sections 3, 4.3 and 7). Specification: RULE.md beside this file.

Hand this module to vrcheck.py as a held input (Section 4.2: rule specifications and format rules are the checker's
own inputs). The trust anchors it reads are the checker's too (anchors.json beside this file is one choice of them,
with the place and time each was read; a checker can hold its own instead).

STOPGAP, labelled: the format and rule names are URNs under urn:sencor, defined in RULE.md, because no registry for
verdict-record rule or format names exists (-03 Appendix B). Retires when such a registry exists and these are named
there, or when the figure-receipts draft names its digest list as a format of its own.
"""
import base64, datetime, hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cbor

SOURCE = {"spec": "scitt-composition/RULE.md", "module": "scitt-composition/held_figure_reliance.py",
          "stopgap": "urn:sencor names; retires when a registry for rule and format names exists"}

F_COSE = 'application/cose; cose-type="cose-sign1"'
F_PAYLOAD = "urn:sencor:verdict-record:format:cose-sign1-payload:1"
F_LIST = "urn:sencor:verdict-record:format:figure-statement-digest-list:1"
F_BUNDLE = "urn:sencor:verdict-record:format:cosign-bundle-hashedrekord:1"
RULE_NAME = "urn:sencor:verdict-record:rule:figure-reliance:1"


def _iso(ts):
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")


# ------------------------------------------------------------------ COSE_Sign1 Signed Statements (SCITT, RFC 9943)

def cose_open(b):
    """Returns (protected_bytes, protected_map, payload, signature) or raises ValueError."""
    v = cbor.loads(b)
    if isinstance(v, cbor.Tag):
        if v.tag != 18:
            raise ValueError("CBOR tag %d is not COSE_Sign1 (18)" % v.tag)
        v = v.value
    if not (isinstance(v, list) and len(v) == 4 and isinstance(v[0], bytes) and isinstance(v[1], dict)):
        raise ValueError("not a COSE_Sign1 array")
    return v[0], cbor.loads(v[0]) if v[0] else {}, v[2], v[3]


def cose_key_from_cnf(prot):
    cwt = prot.get(15)
    if not isinstance(cwt, dict):
        raise ValueError("no CWT claims (15) in the protected header")
    key = (cwt.get(8) or {}).get(1)
    if not isinstance(key, dict):
        raise ValueError("no COSE_Key in cnf (15 -> 8 -> 1)")
    return cwt, key


def key_ref(key):
    """The key's identity for trust anchors: lowercase hex of x (Ed25519) or of x||y (P-256)."""
    if key.get(1) == 1 and key.get(-1) == 6:
        return key[-2].hex()
    if key.get(1) == 2 and key.get(-1) == 1:
        return key[-2].hex() + key[-3].hex()
    raise ValueError("key type is neither OKP Ed25519 nor EC2 P-256")


def cose_verify(b):
    """Verifies the signature under the key the statement carries in cnf. Returns (iss, sub, key_ref, payload)."""
    from cryptography.exceptions import InvalidSignature
    pb, prot, payload, sig = cose_open(b)
    if payload is None:
        raise ValueError("payload is detached")
    cwt, key = cose_key_from_cnf(prot)
    ss = cbor.dumps(["Signature1", pb, b"", payload])
    try:
        if prot.get(1) == -8 and key.get(1) == 1:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(key[-2]).verify(sig, ss)
        elif prot.get(1) == -7 and key.get(1) == 2:
            from cryptography.hazmat.primitives.asymmetric import ec, utils
            from cryptography.hazmat.primitives import hashes
            pub = ec.EllipticCurvePublicNumbers(int.from_bytes(key[-2], "big"), int.from_bytes(key[-3], "big"),
                                                ec.SECP256R1()).public_key()
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
            pub.verify(utils.encode_dss_signature(r, s), ss, ec.ECDSA(hashes.SHA256()))
        else:
            raise ValueError("algorithm %r with key type %r is not read by this rule" % (prot.get(1), key.get(1)))
    except InvalidSignature:
        raise ValueError("the signature does not hold under the key in cnf")
    return cwt.get(1), cwt.get(2), key_ref(key), payload


def sig_structure_digest(b):
    pb, prot, payload, sig = cose_open(b)
    return hashlib.sha256(cbor.dumps(["Signature1", pb, b"", payload])).hexdigest()


class CoseSignedStatement:
    """A SCITT Signed Statement. It verifies when its signature holds under the COSE_Key in its CWT cnf, and that key
    is one the checker's trust anchors hold for the statement's iss (anchors member statement_keys)."""
    NAME = F_COSE

    @staticmethod
    def parses(b, ctx):
        # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. Parsing is: a COSE_Sign1 with its CWT claims and cnf key.
        try:
            cose_open(b)
            return True
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def check_item(b, ctx):
        try:
            iss, sub, ref, _ = cose_verify(b)
        except (ValueError, KeyError, IndexError, TypeError) as e:
            return False, str(e), None
        held = (ctx.get("anchors", {}).get("statement_keys") or {}).get(iss, [])
        if ref not in held:
            return False, "the trust anchors hold no key %s... for iss %r" % (ref[:16], iss), None
        return True, None, None


class CosePayload:
    """The exact payload bytes of a Signed Statement the checker also holds and that verifies by CoseSignedStatement.
    Its upper time bound is that statement's, where the statement has one."""
    NAME = F_PAYLOAD

    @staticmethod
    def parses(b, ctx):
        # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. Any bytes can be a payload; it verifies only when a held statement carries them.
        return True

    @staticmethod
    def check_item(b, ctx):
        for it in ctx["items"].values():
            try:
                _, _, payload, _ = cose_open(it["bytes"])
            except Exception:
                continue
            if payload == b:
                met, why, _ = CoseSignedStatement.check_item(it["bytes"], ctx)
                if met:
                    return True, None, it.get("upper_time_bound")
        return False, "the checker holds no verifying Signed Statement whose payload is these bytes", None


# ------------------------------------------------------------------ Sigstore (cosign) bundle over the digest list

def _canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def bundle_verify(b, anchors):
    """A cosign bundle (base64Signature, cert, rekorBundle) for a hashedrekord entry. Returns (data_sha256 hex,
    integratedTime) or raises ValueError naming what does not hold."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.exceptions import InvalidSignature
    d = json.loads(b)
    rb = d["rekorBundle"]; p = rb["Payload"]
    body = json.loads(base64.b64decode(p["body"]))
    if body.get("kind") != "hashedrekord" or body["spec"]["data"]["hash"]["algorithm"] != "sha256":
        raise ValueError("not a sha256 hashedrekord entry")
    data_hash = body["spec"]["data"]["hash"]["value"]
    rekor = serialization.load_pem_public_key(anchors["rekor_public_key_pem"].encode())
    der = rekor.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if p["logID"] != hashlib.sha256(der).hexdigest():
        raise ValueError("logID is not the anchored Rekor key")
    try:
        rekor.verify(base64.b64decode(rb["SignedEntryTimestamp"]),
                     _canon({"body": p["body"], "integratedTime": p["integratedTime"], "logID": p["logID"],
                             "logIndex": p["logIndex"]}), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise ValueError("the signed entry timestamp does not hold under the anchored Rekor key")
    cert_pem = base64.b64decode(d["cert"])
    if base64.b64decode(body["spec"]["signature"]["publicKey"]["content"]) != cert_pem:
        raise ValueError("the log entry names another certificate")
    if body["spec"]["signature"]["content"] != d["base64Signature"]:
        raise ValueError("the log entry names another signature")
    leaf = x509.load_pem_x509_certificate(cert_pem)
    chain = [x509.load_pem_x509_certificate(c.encode()) for c in anchors["fulcio_chain_pem"]]
    issuer = next((c for c in chain if c.subject == leaf.issuer), None)
    if issuer is None:
        raise ValueError("the certificate's issuer is not in the anchored Fulcio chain")
    try:
        issuer.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))
    except InvalidSignature:
        raise ValueError("the certificate is not signed by the anchored Fulcio intermediate")
    t = datetime.datetime.fromtimestamp(p["integratedTime"], datetime.timezone.utc)
    nb = getattr(leaf, "not_valid_before_utc", None) or leaf.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    na = getattr(leaf, "not_valid_after_utc", None) or leaf.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    if not (nb <= t <= na):
        raise ValueError("the entry's integrated time is outside the certificate's validity")
    san = [str(x.value) for x in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    signers = anchors.get("digest_list_signers", {})
    if not any(s in signers.values() for s in san):
        raise ValueError("the certificate's identity %r is not an anchored digest-list signer" % san)
    try:
        leaf.public_key().verify(base64.b64decode(d["base64Signature"]), bytes.fromhex(data_hash),
                                 ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except InvalidSignature:
        raise ValueError("the signature does not hold over the logged digest")
    it = p["integratedTime"]
    if not (isinstance(it, int) and not isinstance(it, bool)):
        # A time is compared as the instant it names, never as text (-04 Section 2.1): integratedTime is an integer.
        raise ValueError("integratedTime is not an integer")
    return data_hash, it


class CosignBundle:
    """A cosign bundle whose hashedrekord entry is signed by an anchored digest-list signer and logged in the
    anchored Rekor log. Its upper time bound is the entry's integratedTime."""
    NAME = F_BUNDLE

    @staticmethod
    def parses(b, ctx):
        # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. Parsing is: a JSON object with base64Signature, cert and rekorBundle.
        try:
            d = json.loads(b)
        except ValueError:
            return False
        return isinstance(d, dict) and {"base64Signature", "cert", "rekorBundle"} <= set(d)

    @staticmethod
    def check_item(b, ctx):
        try:
            _, it = bundle_verify(b, ctx.get("anchors", {}))
        except (ValueError, KeyError, TypeError) as e:
            return False, str(e), None
        return True, None, _iso(it)


class DigestList:
    """A publisher's Figure Statement digest list (draft-yetis-scitt-figure-receipts). It verifies when the checker
    holds a cosign bundle, verifying by CosignBundle, whose logged digest is this item's SHA-256. Its upper time bound
    is the earliest integratedTime among such bundles."""
    NAME = F_LIST

    @staticmethod
    def parses(b, ctx):
        # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. Parsing is: a JSON object.
        try:
            return isinstance(json.loads(b), dict)
        except ValueError:
            return False

    @staticmethod
    def check_item(b, ctx):
        h = hashlib.sha256(b).hexdigest()
        times = []
        for it in ctx["items"].values():
            try:
                dh, t = bundle_verify(it["bytes"], ctx.get("anchors", {}))
            except Exception:
                continue
            if dh == h:
                times.append(t)
        if not times:
            return False, "the checker holds no verifying signature bundle for these bytes", None
        return True, None, _iso(min(times))


# ------------------------------------------------------------------ the rule

class FigureReliance:
    """RULE.md, rule urn:sencor:verdict-record:rule:figure-reliance:1. Inputs: list (object), relied (array)."""
    NAME = RULE_NAME
    INPUTS = ["list", "relied"]

    @classmethod
    def input_problems(cls, values, names):
        if names != cls.INPUTS:
            return ["the rule's inputs are exactly " + ", ".join(cls.INPUTS)]
        out = []
        if "list" in values and not isinstance(values["list"], dict):
            out.append("input list is not an object")
        if "relied" in values and not (isinstance(values["relied"], list) and all(
                isinstance(x, dict) and all(isinstance(x.get(k), str) for k in ("iss", "sub", "digest"))
                for x in values["relied"])):
            out.append("input relied is not an array of objects with string iss, sub and digest")
        return out

    @staticmethod
    def rerun(v, ctx=None):
        lst = v["list"]
        key_url = lst.get("key")
        origin = None
        if isinstance(key_url, str) and key_url.startswith("https://"):
            origin = "https://" + key_url[len("https://"):].split("/", 1)[0]
        seq = lst.get("sequence")
        seq = seq if isinstance(seq, int) and not isinstance(seq, bool) else None   # true/false is not a number
        out = []
        for r in v["relied"]:
            row = {"iss": r["iss"], "sub": r["sub"], "digest": r["digest"]}
            if origin is None or r["iss"] != origin or not r["sub"].startswith(origin + "/"):
                row.update(state="not comparable", figure=None, position=None, entries=0,
                           receipt_before_next_revision="not applicable")
                out.append(row); continue
            fig = r["sub"].rsplit("/", 1)[1]
            fig = fig[:-5] if fig.endswith(".json") else fig
            groups = [lst.get("digests"), lst.get("test_vectors")]
            entries = None
            for g in groups:
                if isinstance(g, dict) and isinstance(g.get(fig), list):
                    entries = g[fig]; break
            if entries is None:
                row.update(state="unrecognized", figure=None, position=None, entries=0,
                           receipt_before_next_revision="not applicable")
                out.append(row); continue
            ds = [e.get("digest") if isinstance(e, dict) else None for e in entries]
            if r["digest"] not in ds:
                row.update(state="unrecognized", figure=fig, position=None, entries=len(ds),
                           receipt_before_next_revision="not applicable")
            else:
                pos = ds.index(r["digest"]) + 1
                last = pos == len(ds)
                row.update(state="current" if last else "superseded", figure=fig, position=pos, entries=len(ds),
                           receipt_before_next_revision="no later revision listed" if last else "not shown")
            out.append(row)
        return {"list_sequence": seq, "relied": out}


# ------------------------------------------------------------------ the container (Section 3)

class ScittSignedStatement:
    """Section 3's named container: a SCITT Signed Statement whose payload is the record's exact bytes. It shows the
    record when the signature holds under the key in cnf, that key is one the trust anchors hold for the record's
    writer (anchors member writers), and the statement's iss is the writer."""
    KIND = "scitt-signed-statement"

    @staticmethod
    def shows(record_bytes, writer, c, anchors):
        try:
            iss, sub, ref, payload = cose_verify(base64.b64decode(c["statement_b64"]))
        except (ValueError, KeyError, TypeError) as e:
            return "the container does not verify: %s" % e
        if payload != record_bytes:
            return "the container's payload is not the record's bytes"
        if iss != writer:
            return "the container's iss %r is not the record's writer" % iss
        if ref not in (anchors.get("writers") or {}).get(writer, {}).values():
            return "the trust anchors hold no such key for this writer"
        return None


RULES = (FigureReliance,)
FORMATS = (CoseSignedStatement, CosePayload, DigestList, CosignBundle)
CONTAINERS = (ScittSignedStatement,)
