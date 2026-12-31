"""Held by the checker for the agent-authority-02 example only: the two rules of draft-wright-agent-authority-record-02,
and the two formats its evidence comes in. SOURCE names the bytes of the text that this module implements
(held/source.json, written by build.py from the text it was given).

This module is the -01 module (examples/agent-authority-01/held/agent_authority_01.py) with the changes of -02:
- a scope entry can have a total, and the item type act_list is the signed list of earlier acts (rule step 10);
- the checks of Section 3.1 that the -01 module left out: every rule of Section 2.1 of the verdict record on the bytes
  of an item, capitals in a time, and the key form of RFC 8032;
- Section 3.3: genTime with all its digits, certificate paths by RFC 5280 of any length, and RSA and ECDSA signatures.
  A token that states no accuracy is read with an accuracy of 60 seconds, not of zero;
- Section 5.4: two items are also in order when their witness times are apart by more than the accuracies;
- rule step 11: the signer of a grant above can revoke a grant;
- rule steps 15 and 17: under "notice", a cited revocation with no receipt can leave the result undecided;
- rule step 18: an effect shown before each revocation event does not give "outside_authority";
- Section 6, rule step 6: under "issue", "omitted" needs a receipt shown before the instruction.
The report names the rule step that gave the result (Section 5.3).

Limits of this software, which it reports as "does not verify": a critical name constraints, policy constraints or
inhibit-any-policy extension on a path. It does not process them.

Each rule's NAME is derived from the bytes of the text, as Section 5.1 says.

Formats (draft Sections 3.1 and 3.3), each named like the rules: the ni URI of the text with "#authority-item" or
"#rfc3161-token":
- AuthorityItem: canonical JSON {"item": {...}, "key": <Ed25519 public key, 64 hex>, "sig": <base64 with padding of a
  64-byte Ed25519 signature over canonical(item)>}. It verifies when sig holds under key. Its signer is key.
- Rfc3161Token: an RFC 3161 TimeStampToken (DER) whose imprint uses id-sha256. It verifies when its SignedData signature
  holds under the signer certificate it carries, that certificate carries a critical EKU id-kp-timeStamping, it is
  issued by the intermediate it carries, the intermediate is issued by a root in this checker's time_stamp_roots, and
  each of the three is valid at genTime. No revocation status is fetched; no clock is read.

Rules (results are JSON strings, draft Sections 5.3 and 6):
- AuthorityAtAction: "within_authority", "outside_authority", "principal_act", "undecided:<reason>".
- ActsStatementComplete: "listed", "omitted", "not_after_revocation", "undecided:<reason>".
A rule raises NotRun when it cannot read an item it needs: the checker does not hold it, or it does not verify by its
format. The reference checker then reports step 3 NOT RUN, as the draft's Section 5.2 says.

Order (draft Section 5.4): A is shown before B when a chain of links leads from A to B, and none from B to A:
item -> token over it; token -> item whose "after" array names it; item -> item whose earliest time is after the first item's
latest time. The first two links rest on digests, and the third on the clocks of the witnesses. A token that states no
accuracy is read with an accuracy of 60 seconds.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", ".."))
import vrcheck as _V  # noqa: E402  the strict reader of Section 2.1 of the verdict record
SOURCE = json.load(open(os.path.join(HERE, "source.json"), encoding="utf-8"))
ANCHORS = json.load(open(os.path.join(HERE, "agent_authority_anchors.json"), encoding="utf-8"))


def _ni(hexdigest, frag):
    return "ni:///sha-256;" + base64.urlsafe_b64encode(bytes.fromhex(hexdigest)).decode().rstrip("=") + "#" + frag


RULE_AUTH = _ni(SOURCE["text_sha256"], "authority")
RULE_ACTS = _ni(SOURCE["text_sha256"], "acts-statement")
FORMAT_ITEM = _ni(SOURCE["text_sha256"], "authority-item")
FORMAT_TOKEN = _ni(SOURCE["text_sha256"], "rfc3161-token")


class NotRun(Exception):
    """The rule cannot read an item it needs: step 3 is NOT RUN (draft Section 5.2)."""


def _canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ----------------------------------------------------------------------------------------------- minimal DER reader

def _tlv(b, i):
    tag = b[i]
    n = b[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4:
            raise ValueError("unsupported DER length")
        n = int.from_bytes(b[j:j + k], "big")
        j += k
    if j + n > len(b):
        raise ValueError("DER element runs past the end")
    return tag, j, j + n            # tag, start of contents, end of contents


def _children(b, s, e):
    out = []
    i = s
    while i < e:
        tag, cs, ce = _tlv(b, i)
        out.append((tag, i, cs, ce))
        i = ce
    if i != e:
        raise ValueError("DER contents do not end on an element")
    return out


def _oid(raw):
    first = raw[0]
    parts = [first // 40, first % 40]
    v = 0
    for c in raw[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
DIGESTS = {OID_SHA256: "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
# The signature algorithms of Section 3.3: name of the scheme, and the digest that the OID fixes (None: the SignerInfo's).
SCHEMES = {"1.2.840.113549.1.1.1": ("rsa", None), "1.2.840.113549.1.1.11": ("rsa", "sha256"),
           "1.2.840.113549.1.1.12": ("rsa", "sha384"), "1.2.840.113549.1.1.13": ("rsa", "sha512"),
           "1.2.840.10045.4.3.2": ("ecdsa", "sha256"), "1.2.840.10045.4.3.3": ("ecdsa", "sha384"),
           "1.2.840.10045.4.3.4": ("ecdsa", "sha512")}


def parse_token(b):
    """A TimeStampToken: returns {tstinfo, imprint_alg, imprint, gentime, signed_attrs, sig_alg_digest, signature,
    certs, message_digest}. Raises ValueError when the bytes are not one."""
    tag, cs, ce = _tlv(b, 0)
    if tag != 0x30 or ce != len(b):
        raise ValueError("not one DER SEQUENCE")
    ci = _children(b, cs, ce)
    if len(ci) != 2 or ci[0][0] != 0x06 or _oid(b[ci[0][2]:ci[0][3]]) != OID_SIGNED_DATA or ci[1][0] != 0xA0:
        raise ValueError("not a ContentInfo holding SignedData")
    sd_t, sd_s, sd_e = _tlv(b, ci[1][2])
    sd = _children(b, sd_s, sd_e)
    # SignedData: version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls?, signerInfos
    eci = _children(b, sd[2][2], sd[2][3])
    if _oid(b[eci[0][2]:eci[0][3]]) != OID_TSTINFO:
        raise ValueError("the content is not a TSTInfo")
    oct_t, oct_s, oct_e = _tlv(b, eci[1][2])
    tstinfo = b[oct_s:oct_e]
    certs = []
    signer_infos = None
    for t, i0, s0, e0 in sd[3:]:
        if t == 0xA0:
            certs = [b[i1:e1] for _, i1, _, e1 in _children(b, s0, e0)]
        elif t == 0x31:
            signer_infos = _children(b, s0, e0)
    if not signer_infos or len(signer_infos) != 1:
        raise ValueError("not exactly one SignerInfo")
    si = _children(b, signer_infos[0][2], signer_infos[0][3])
    # SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature
    dig_alg = _oid(b[_children(b, si[2][2], si[2][3])[0][2]:_children(b, si[2][2], si[2][3])[0][3]])
    if si[3][0] != 0xA0:
        raise ValueError("no signed attributes")
    signed_attrs = b"\x31" + b[si[3][1] + 1:si[3][3]]          # signed as a SET OF (RFC 5652 Section 5.4)
    md = None
    for _, _, as_, ae in _children(b, si[3][2], si[3][3]):
        a = _children(b, as_, ae)
        if _oid(b[a[0][2]:a[0][3]]) == OID_MESSAGE_DIGEST:
            vals = _children(b, a[1][2], a[1][3])
            md = b[vals[0][2]:vals[0][3]]
    signature = b[si[5][2]:si[5][3]]
    sig_alg = _oid(b[_children(b, si[4][2], si[4][3])[0][2]:_children(b, si[4][2], si[4][3])[0][3]])
    sid = (si[1][0], b[si[1][2]:si[1][3]])
    # TSTInfo: version, policy, messageImprint, serialNumber, genTime, ...
    ti = _children(tstinfo, *_tlv(tstinfo, 0)[1:])
    mi = _children(tstinfo, ti[2][2], ti[2][3])
    alg = _children(tstinfo, mi[0][2], mi[0][3])
    imprint_alg = _oid(tstinfo[alg[0][2]:alg[0][3]])
    imprint = tstinfo[mi[1][2]:mi[1][3]].hex()
    if ti[4][0] != 0x18:
        raise ValueError("genTime is not a GeneralizedTime")
    gt = tstinfo[ti[4][2]:ti[4][3]].decode("ascii")
    return {"tstinfo": tstinfo, "imprint_alg": imprint_alg, "imprint": imprint, "gentime": _gentime(gt),
            "signed_attrs": signed_attrs, "digest_alg": dig_alg, "signature": signature, "certs": certs,
            "message_digest": md, "sig_alg": sig_alg, "sid": sid}


def _seconds(y, mo, d, h, mi, sec, frac=""):
    """Seconds from the start of 1 January of the year 1, UTC, exact: every digit of a fraction counts."""
    if not (h <= 23 and mi <= 59 and sec <= 59):
        raise ValueError("no such time of day")
    days = datetime.date(y, mo, d).toordinal() - 1                  # ValueError: no such day, or the year 0
    return days * 86400 + h * 3600 + mi * 60 + sec + (Fraction(int(frac), 10 ** len(frac)) if frac else 0)


def _gentime(s):
    """GeneralizedTime YYYYMMDDHHMMSS[.f*]Z -> exact seconds."""
    m = re.fullmatch(r"([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})(?:\.([0-9]+))?Z", s)
    if not m:
        raise ValueError("genTime %r is not a UTC GeneralizedTime with seconds" % s)
    return Fraction(_seconds(*map(int, m.groups()[:6]), m.group(7) or ""))


def rfc3339(t):
    """Exact seconds -> an RFC 3339 date-time in UTC with every digit, and six at least."""
    whole, frac = divmod(Fraction(t), 1)
    digits = ""
    while frac:                                   # genTime and an accuracy are decimal, so this ends
        frac *= 10
        digits += str(frac.numerator // frac.denominator)
        frac %= 1
    day = datetime.date.fromordinal(whole // 86400 + 1)
    s = whole % 86400
    return "%04d-%02d-%02dT%02d:%02d:%02d.%sZ" % (day.year, day.month, day.day, s // 3600, s // 60 % 60, s % 60,
                                                  digits.ljust(6, "0"))


def _valid_at(cert, t):
    f = lambda x: _seconds(x.year, x.month, x.day, x.hour, x.minute, x.second)
    return f(cert.not_valid_before) <= t <= f(cert.not_valid_after)


def _holds(pub, scheme, digest, sig, data):
    """The signature holds under the key, by an algorithm of Section 3.3."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    h = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[digest]()
    try:
        if scheme == "rsa" and isinstance(pub, rsa.RSAPublicKey) and pub.key_size >= 2048:
            pub.verify(sig, data, padding.PKCS1v15(), h)
            return True
        if scheme == "ecdsa" and isinstance(pub, ec.EllipticCurvePublicKey) and \
                pub.curve.name in ("secp256r1", "secp384r1", "secp521r1"):
            pub.verify(sig, data, ec.ECDSA(h))
            return True
    except (InvalidSignature, ValueError):
        pass
    return False


def _issued(cert, issuer):
    s = SCHEMES.get(cert.signature_algorithm_oid.dotted_string)
    return bool(s and s[1] and cert.issuer == issuer.subject
                and _holds(issuer.public_key(), s[0], s[1], cert.signature, cert.tbs_certificate_bytes))


KNOWN_CRITICAL = {"2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.32", "2.5.29.17"}     # processed below, or no limit


def _ext(cert, cls):
    from cryptography import x509
    try:
        return cert.extensions.get_extension_for_class(cls)
    except x509.ExtensionNotFound:
        return None


def _may_issue(cert, below):
    """RFC 5280 Section 6.1.4: a CA certificate that may sign certificates, with `below` CA certificates under it."""
    from cryptography import x509
    bc, ku = _ext(cert, x509.BasicConstraints), _ext(cert, x509.KeyUsage)
    return bool(bc and bc.value.ca and (bc.value.path_length is None or bc.value.path_length >= below)
                and (ku is None or ku.value.key_cert_sign))


def _path(cert, pool, roots, t, below=0, seen=()):
    """None when a path from cert to a root in the trust anchors holds at t, else why the best try failed."""
    if not _valid_at(cert, t):
        return "a certificate on the path is not valid at genTime"
    if any(e.critical and e.oid.dotted_string not in KNOWN_CRITICAL for e in cert.extensions):
        return "a certificate on the path has a critical extension that this software does not process"
    for r in roots:
        if r == cert or _issued(cert, r):
            if _valid_at(r, t):
                return None
            return "a certificate on the path is not valid at genTime"
    why = "the signer certificate does not chain to a time-stamp root in the trust anchors"
    for c in pool:
        if c not in seen and c != cert and _issued(cert, c):
            if not _may_issue(c, below):
                why = "an issuer certificate on the path is not a CA certificate that may sign certificates"
                continue
            w = _path(c, pool, roots, t, below + (c.subject != c.issuer), seen + (cert,))
            if w is None:
                return None
            why = w
    return why


def verify_token(b):
    """Returns (parses, verifies, why, token)."""
    try:
        tok = parse_token(b)
    except (ValueError, IndexError) as x:
        return False, False, "not an RFC 3161 TimeStampToken (%s)" % x, None
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    if tok["imprint_alg"] != OID_SHA256:
        return False, False, "the message imprint does not use id-sha256", tok
    digest = DIGESTS.get(tok["digest_alg"])
    scheme = SCHEMES.get(tok["sig_alg"])
    if not digest or not scheme or scheme[1] not in (None, digest):
        return True, False, "the signature uses an algorithm that Section 3.3 does not name", tok
    if tok["message_digest"] != hashlib.new(digest, tok["tstinfo"]).digest():
        return True, False, "messageDigest is not the digest of the TSTInfo", tok
    roots = [x509.load_pem_x509_certificate(p.encode()) for p in ANCHORS["time_stamp_roots"].values()]
    certs = []
    for c in tok["certs"]:
        try:
            certs.append(x509.load_der_x509_certificate(c))
        except ValueError:
            pass                                  # not a certificate, so no path uses it
    signer = next((c for c in certs if _is_signer(c, tok["sid"])), None)
    if signer is None or not _holds(signer.public_key(), scheme[0], digest, tok["signature"], tok["signed_attrs"]):
        return True, False, "the SignedData signature does not hold under the signer certificate", tok
    eku, ku = _ext(signer, x509.ExtendedKeyUsage), _ext(signer, x509.KeyUsage)
    if eku is None or ExtendedKeyUsageOID.TIME_STAMPING not in eku.value or not eku.critical:
        return True, False, "the signer certificate has no critical extended key usage id-kp-timeStamping", tok
    if ku is not None and not (ku.value.digital_signature or ku.value.content_commitment):
        return True, False, "the signer certificate's key usage does not allow a signature", tok
    why = _path(signer, certs, roots, tok["gentime"])
    return True, why is None, why, tok


def _is_signer(cert, sid):
    """The certificate that the SignerInfo names: by issuer and serial number, or by subject key identifier."""
    from cryptography import x509
    tag, body = sid
    if tag == 0x30:
        k = _children(body, 0, len(body))
        return (body[k[0][1]:k[0][3]] == cert.issuer.public_bytes()
                and int.from_bytes(body[k[1][2]:k[1][3]], "big", signed=True) == cert.serial_number)
    e = _ext(cert, x509.SubjectKeyIdentifier)
    return tag == 0x80 and e is not None and e.value.digest == body


class Rfc3161Token:
    NAME = FORMAT_TOKEN

    @staticmethod
    def parses(b, ctx):
        return verify_token(b)[0]

    @staticmethod
    def check_item(b, ctx):
        parses, ok, why, tok = verify_token(b)
        if not ok:
            return False, why, None
        return True, None, rfc3339(tok["gentime"] + _accuracy(tok))      # the upper time bound: genTime plus its accuracy


NOT_STATED = Fraction(60)                        # Section 3.3: the accuracy of a token that states none, in seconds


def _accuracy(tok):
    """Seconds of the TSTInfo accuracy (RFC 3161 Section 2.4.2), or 60 where the token states none (Section 3.3)."""
    ti = tok["tstinfo"]
    kids = _children(ti, *_tlv(ti, 0)[1:])
    if len(kids) > 5 and kids[5][0] == 0x30:
        acc = Fraction(0)
        for t, s, cs, ce in [(k[0], None, k[2], k[3]) for k in _children(ti, kids[5][2], kids[5][3])]:
            n = int.from_bytes(ti[cs:ce], "big", signed=True)        # a DER INTEGER
            acc += {0x02: Fraction(1), 0x80: Fraction(1, 1000), 0x81: Fraction(1, 1000000)}.get(t, 0) * n
        return acc
    return NOT_STATED


def read_item(b):
    """An authority-item/1: returns (item, key). Raises ValueError when the bytes are not one."""
    try:
        d = _V.parse_record(b)                    # Section 2.1 of the verdict record
    except _V.ParseError as x:
        raise ValueError(str(x))
    if not isinstance(d, dict) or set(d) != {"item", "key", "sig"} or not isinstance(d["item"], dict):
        raise ValueError("not {item, key, sig}")
    if _canonical(d) != b:
        raise ValueError("not in canonical form")
    if not _is_key(d["key"]):
        raise ValueError("key is not 64 lowercase hex digits")
    sig = d["sig"]
    try:
        raw = base64.b64decode(sig, validate=True) if isinstance(sig, str) else None
    except ValueError:
        raw = None
    if raw is None or len(raw) != 64 or base64.b64encode(raw).decode() != sig:
        raise ValueError("sig is not the base64, with padding, of 64 bytes")
    return d["item"], d["key"]


def _key_decodes(k):
    """The two encodings that RFC 8032 Section 5.1.3 refuses and that a library can take: y not below p, and x zero with
    its sign bit set. The other checks of Section 5.1.7, the range of S among them, are the library's."""
    p = 2 ** 255 - 19
    n = int.from_bytes(k, "little")
    y, sign = n & (2 ** 255 - 1), n >> 255
    return y < p and not (sign and y in (1, p - 1))


class AuthorityItem:
    NAME = FORMAT_ITEM

    @staticmethod
    def parses(b, ctx):
        try:
            read_item(b)
            return True
        except ValueError:
            return False

    @staticmethod
    def check_item(b, ctx):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            item, key = read_item(b)
        except ValueError as x:
            return False, str(x), None
        if not _key_decodes(bytes.fromhex(key)):
            return False, "the key is not the encoding of a point (RFC 8032 Section 5.1.3)", None
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                base64.b64decode(json.loads(b)["sig"], validate=True), _canonical(item))
        except (InvalidSignature, ValueError):
            return False, "the signature does not hold under the item's key", None
        return True, None, None


# ------------------------------------------------------------------------------------------- the rules (Sections 5, 6)

HEX = set("0123456789abcdef")


def _is_digest(x):
    return isinstance(x, str) and len(x) == 64 and set(x) <= HEX


_is_key = _is_digest


def _is_time(x):
    try:
        _instant(x)
        return True
    except (TypeError, ValueError):
        return False


def _instant(s):
    m = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?"
                     r"(?:Z|([+-])([0-9]{2}):([0-9]{2}))", s)
    if not m:
        raise ValueError("not a date-time in the form of Section 3.1")
    t = Fraction(_seconds(*map(int, m.groups()[:6]), m.group(7) or ""))
    if m.group(8):
        h, mi = int(m.group(9)), int(m.group(10))
        if h > 23 or mi > 59:
            raise ValueError("no such offset")
        t -= (1 if m.group(8) == "+" else -1) * (h * 3600 + mi * 60)
    return t


def _is_amount(x):
    return isinstance(x, str) and x.isascii() and x.isdigit() and (x == "0" or x[0] != "0")


def _is_entry(x, *amounts):
    return (isinstance(x, dict) and isinstance(x.get("action"), str) and isinstance(x.get("object"), str)
            and set(x) <= {"action", "object", *amounts}
            and all(m not in x or _is_amount(x[m]) for m in amounts))


def _is_name(x):
    return isinstance(x, str) and x != ""


def _is_list(f):
    return lambda x: isinstance(x, list) and all(f(y) for y in x)


def _is_notice(x):
    return isinstance(x, dict) and set(x) == {"grant", "revocation", "receipt"} and _is_digest(x["grant"]) \
        and _is_digest(x["revocation"]) and _is_digest(x["receipt"])


def _is_number(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 1


def _is_earlier(x):
    return isinstance(x, dict) and set(x) == {"number", "instruction", "act", "outcome"} \
        and _is_number(x["number"]) and _is_digest(x["instruction"]) \
        and _is_entry(x["act"], "amount") and x["outcome"] in ("effect", "stopped", "unknown")


MEMBERS = {
    "grant": {"principal": _is_key, "agent_key": _is_key, "scope": _is_list(lambda e: _is_entry(e, "limit", "total")),
              "not_before": _is_time, "not_after": _is_time, "parent": lambda x: x is None or _is_digest(x),
              "terms": _is_digest, "operator": _is_key},
    "revocation": {"grant": _is_digest},
    "revocation_statement": {"grant": _is_digest, "revocations": _is_list(_is_digest)},
    "notice_receipt": {"revocation": _is_digest},
    "notice_statement": {"grants": _is_list(_is_digest), "notices": _is_list(_is_notice)},
    "instruction": {"grant": _is_digest, "act": lambda x: _is_entry(x, "amount"),
                    "authenticated_by_key": lambda x: x is None or _is_key(x),
                    "request": lambda x: x is None or _is_digest(x)},
    "request": {"grant": _is_digest, "act": lambda x: _is_entry(x, "amount"), "model": _is_name,
                "model_version": _is_name, "operator_binding": _is_digest},
    "operator_binding": {"agent_key": _is_key},
    "point_of_no_return": {"instruction": _is_digest},
    "effect": {"instruction": _is_digest},
    "act_stopped": {"instruction": _is_digest},
    "terms": {"effective_on": lambda x: x in ("issue", "notice")},
    "commit_rule": {},
    "acts_statement": {"grant": _is_digest, "acts": _is_list(_is_digest)},
    "act_list": {"grant": _is_digest, "instruction": _is_digest, "number": _is_number, "earlier": _is_list(_is_earlier)},
    "item_list": {"items": _is_list(_is_digest)},
}


class Undecided(Exception):
    """A step gives "undecided:<reason>" (the rule declines; this is a result, not a missing input)."""


def _well_formed(it):
    t = it.get("type")
    if t not in MEMBERS or ("after" in it and not (isinstance(it["after"], list) and it["after"]
                                                and all(_is_digest(a) for a in it["after"]))):
        return False
    return all(m in it and ok(it[m]) for m, ok in MEMBERS[t].items())


class _View:
    """The items a rule reads: the items its inputs name, and each item the item_list lists (draft Section 5.2)."""

    def __init__(self, v, ctx, input_types):
        self.ctx = ctx
        self.json, self.tok = {}, {}
        lst = self.read(v["items"])
        if lst is None or lst[0].get("type") != "item_list" or not _well_formed(lst[0]):
            raise Undecided("wrong_item")
        self.listed = list(lst[0]["items"])
        for dg in self.listed:
            self.read(dg, listed=True)
        for name, t in input_types.items():
            it = self.read(v[name])
            if it is None or it[0].get("type") != t:
                raise Undecided("wrong_item")
        if not all(_well_formed(it) for it, k in self.json.values()):
            raise Undecided("wrong_item")
        self.covers = {}
        for dg, tok in self.tok.items():
            if tok["imprint_alg"] == OID_SHA256:
                self.covers.setdefault(tok["imprint"], []).append(dg)
        self._reach = {}

    def read(self, dg, listed=False):
        """An input the rule cannot read, or a listed item or token it cannot read, makes step 3 NOT RUN (draft Section
        5.2): reading the input items includes reading the bytes its item_list lists."""
        def cannot(why):
            raise NotRun(("the input items: " if listed else "") + why)
        held = self.ctx["items"].get(dg)
        if held is None:
            cannot("the checker does not hold the item %s that the rule reads" % dg)
        if "relied_on" in self.ctx and dg not in self.ctx["relied_on"]:      # Section 5.2
            cannot("step 2 does not rely on the item %s that the rule reads" % dg)
        b = held["bytes"]
        if b[:1] == b"{":
            ok, why, _ = AuthorityItem.check_item(b, self.ctx)
            if not ok:
                cannot("step 2 does not rely on the item %s: %s" % (dg, why))
            self.json[dg] = read_item(b)
            return self.json[dg]
        parses, ok, why, tok = verify_token(b)
        if not ok:
            cannot("step 2 does not rely on the item %s: %s" % (dg, why))
        tok["accuracy"] = _accuracy(tok)
        self.tok[dg] = tok
        return None

    def items_of(self, t, **eq):
        return [(dg, it, k) for dg, (it, k) in self.json.items() if dg in self.listed and it.get("type") == t
                and all(it.get(m) == x for m, x in eq.items())]

    def witnessed(self, dg):
        return bool(self.covers.get(dg))

    def latest(self, dg):
        ts = [self.tok[t] for t in self.covers.get(dg, [])]
        return min(t["gentime"] + t["accuracy"] for t in ts) if ts else None

    def earliest(self, dg):
        a = self.json.get(dg, ({},))[0].get("after")
        if not a or not all(x in self.listed and x in self.tok for x in a):
            return None                     # a named digest that is not a listed token: no earliest time
        return max(self.tok[x]["gentime"] - self.tok[x]["accuracy"] for x in a)

    def _next(self, node):
        if node in self.tok:
            return [dg for dg, (it, k) in self.json.items() if node in (it.get("after") or [])]
        return list(self.covers.get(node, [])) + self._after_by_time(node)

    def _after_by_time(self, a):
        """The third link of Section 5.4: each item whose earliest time is after the latest time of a."""
        hi = self.latest(a)
        if hi is None:
            return []
        return [dg for dg in self.json if (self.earliest(dg) or hi) > hi]

    def _reached(self, a):
        if a not in self._reach:
            seen, todo = set(), [a]
            while todo:
                for n in self._next(todo.pop()):
                    if n not in seen:
                        seen.add(n)
                        todo.append(n)
            self._reach[a] = seen
        return self._reach[a]

    def before(self, a, b):
        """a is shown before b (draft Section 5.4): links lead from a to b, and none from b to a."""
        return b in self._reached(a) and a not in self._reached(b)


def _amount_ok(entry, amount):
    return all(m not in entry or (amount is not None and int(amount) <= int(entry[m])) for m in ("limit", "total"))


def _act_in_scope(act, scope):
    return any(e["action"] == act["action"] and e["object"] == act["object"] and _amount_ok(e, act.get("amount"))
               for e in scope)


def _scope_within(child, parent):
    return all(any(c["action"] == p["action"] and c["object"] == p["object"]          # a total is not read here
                   and ("limit" not in p or ("limit" in c and int(c["limit"]) <= int(p["limit"])))
                   for p in parent) for c in child)


def _chain(view, v, ins):
    """Step 3: the input grant, then each parent, to a null parent."""
    chain, seen = [(v["grant"],) + view.json[v["grant"]]], {v["grant"]}
    while chain[-1][1]["parent"] is not None:
        p = chain[-1][1]["parent"]
        if p not in view.listed or p in seen or view.json.get(p, ({},))[0].get("type") != "grant":
            raise Undecided("chain_not_given")
        seen.add(p)
        chain.append((p,) + view.json[p])
    return chain


def _terms(view, v, chain, rp):
    """Step 5."""
    it, k = view.json[v["terms"]]
    if v["terms"] != chain[-1][1]["terms"] or k != rp:
        raise Undecided("wrong_item")
    return it["effective_on"]


def _revocations(view, chain):
    """Step 11: the revocations of a grant in the chain, signed by its signer or by the signer of a grant above it."""
    above = {g: {k for _, _, k in chain[n:]} for n, (g, it, k) in enumerate(chain)}
    return {dg for dg, it, k in view.items_of("revocation") if k in above.get(it["grant"], ())}


def _revocation_events(view, chain, eff, rp):
    """Step 11: the revocation events, read from the item_list."""
    revs = _revocations(view, chain)
    if eff == "issue":
        return revs
    return {dg for dg, it, k in view.items_of("notice_receipt") if k == rp and it["revocation"] in revs}


def _statements(view, chain, eff, rp, ins_dg, event_items, events, at=None):
    """Steps 12 to 14."""
    at = at if at is not None else [0]
    at[0] = 12
    signer = {g: k for g, it, k in chain}
    if eff == "issue":
        groups = [[(dg, it) for dg, it, k in view.items_of("revocation_statement", grant=g) if k == signer[g]]
                  for g, it0, k0 in chain]
        if any(not grp for grp in groups):
            raise Undecided("revocation_statement_missing")
    else:
        grp = [(dg, it) for dg, it, k in view.items_of("notice_statement") if k == rp
               and set(signer) <= set(it["grants"])]
        if not grp:
            raise Undecided("notice_statement_missing")
        groups = [grp]
    at[0] = 13
    read = []
    for grp in groups:
        ok = [(dg, it) for dg, it in grp if view.before(ins_dg, dg) and all(view.before(e, dg) for e in event_items)]
        if not ok:
            raise Undecided("statement_too_early")
        read += ok
    at[0] = 14
    entries = []                                  # step 14: (event, digests of the entry, notices entry or None)
    for dg, it in read:
        if eff == "issue":
            entries += [(r, [r], None) for r in it["revocations"]]
        else:
            entries += [(n["receipt"], [n["revocation"], n["receipt"]], n) for n in it["notices"] if n["grant"] in signer]
    if any(d not in view.listed for ev, ds, n in entries for d in ds):
        raise Undecided("revocation_not_given")
    for ev, ds, n in entries:
        if n is not None and (view.json[n["receipt"]][0].get("revocation") != n["revocation"]
                              or view.json[n["revocation"]][0].get("grant") != n["grant"]):
            raise Undecided("wrong_item")
        if ev not in events:
            raise Undecided("wrong_item")


def _event_grant(view, ev, eff):
    """The grant a revocation event is about: the revocation's grant, or the grant of the receipt's revocation."""
    it = view.json[ev][0]
    if eff == "notice":
        it = view.json[it["revocation"]][0]
    return it["grant"]


def _period(view, chain, ins_dg):
    """Step 10."""
    lo, hi = view.earliest(ins_dg), view.latest(ins_dg)
    if lo is not None and lo > hi:                  # the tokens disagree with each other
        return "undecided:order_not_established"
    for g, it, k in chain:
        nb, na = _instant(it["not_before"]), _instant(it["not_after"])
        if view.before(ins_dg, g) or hi < nb or (lo is not None and lo > na):
            return "outside_authority"
    for g, it, k in chain:
        nb, na = _instant(it["not_before"]), _instant(it["not_after"])
        if not view.before(g, ins_dg) or lo is None or lo < nb or hi > na:
            return "undecided:order_not_established"
    return None


def _totals(view, ins_dg, act, chain, rp):
    """Step 10, last part: the act and every earlier act that counts, against the totals of each grant of the chain."""
    same = lambda a, b: a["action"] == b["action"] and a["object"] == b["object"]
    for g, it, k in chain:
        taken = [e for e in it["scope"] if same(e, act) and _amount_ok(e, act.get("amount"))]
        if not taken:
            return "outside_authority"
        if any("total" not in e for e in taken):
            continue
        lists = [(dg, x) for dg, x, lk in view.items_of("act_list", grant=g, instruction=ins_dg) if lk == rp]
        if not lists:
            return "undecided:total_not_shown"
        if len(lists) > 1:
            return "undecided:wrong_item"
        dg, x = lists[0]
        names, numbers = [e["instruction"] for e in x["earlier"]], [e["number"] for e in x["earlier"]]
        if ins_dg in names or len(set(names)) != len(names):
            return "undecided:wrong_item"
        if len(set(numbers)) != len(numbers) or any(n >= x["number"] for n in numbers):
            return "undecided:wrong_item"
        if not view.before(ins_dg, dg):
            return "undecided:statement_too_early"
        if len(numbers) != x["number"] - 1:            # each is lower than the list's own number, and none stands twice
            return "undecided:act_missing"
        counted = [e["act"] for e in x["earlier"] if e["outcome"] != "stopped" and same(e["act"], act)]
        if any("amount" not in a for a in counted):
            return "undecided:total_not_shown"
        total = int(act["amount"]) + sum(int(a["amount"]) for a in counted)
        if all(total > int(e["total"]) for e in taken):
            return "outside_authority"
    return None


def _event_items(view, ins_dg, rp, t):
    return [dg for dg, it, k in view.items_of(t, instruction=ins_dg) if k == rp]


def _problems(names, want, v):
    if sorted(names) != sorted(want):
        return ["the rule's inputs are exactly " + ", ".join(sorted(want))]
    return ["input %s is not a digest" % n for n in want if n in v and not _is_digest(v[n])]


AUTH_TYPES = {"instruction": "instruction", "grant": "grant", "terms": "terms", "commit_rule": "commit_rule"}
ACTS_TYPES = {"instruction": "instruction", "grant": "grant", "terms": "terms", "acts_statement": "acts_statement"}


def _request(view, ins, chain):
    """Step 8: the agent's request and the operator's binding of its key."""
    rq = ins["request"]
    if rq is None:
        return "undecided:not_signed_by_agent"
    if rq not in view.listed or rq not in view.json:
        return "undecided:request_not_given"
    req, rk = view.json[rq]
    ob = req.get("operator_binding")
    if req.get("type") != "request":
        return "undecided:wrong_item"
    if ob not in view.listed or ob not in view.json:
        return "undecided:request_not_given"
    bind, bk = view.json[ob]
    if bind.get("type") != "operator_binding":
        return "undecided:wrong_item"
    acting = chain[0][1]
    if rk != acting["agent_key"] or bk != acting["operator"] or bind["agent_key"] != acting["agent_key"]:
        return "outside_authority"
    if req["grant"] != chain[0][0] or req["act"] != ins["act"]:
        return "undecided:request_differs"
    return None


class AuthorityAtAction:
    NAME = RULE_AUTH
    INPUTS = sorted(list(AUTH_TYPES) + ["items"])
    RAN = "the specification: code written from the draft's text (SOURCE)"

    @classmethod
    def input_problems(cls, v, names):
        return _problems(names, cls.INPUTS, v)

    @staticmethod
    def rerun(v, ctx):
        at = [1]
        try:
            return AuthorityAtAction._steps(v, ctx, at)
        except Undecided as u:
            return "undecided:" + str(u)
        finally:
            ctx["rule_test"] = "rule step %d" % at[0]

    @staticmethod
    def _steps(v, ctx, at):
        view = _View(v, ctx, AUTH_TYPES)                                                 # step 1
        ins_dg = v["instruction"]
        ins, rp = view.json[ins_dg]
        key = ins["authenticated_by_key"]
        if ins["grant"] != v["grant"]:                                                    # step 1, last check
            return "undecided:wrong_item"
        at[0] = 2
        if key is None:                                                                   # step 2
            return "undecided:key_not_stated"
        at[0] = 3
        chain = _chain(view, v, ins)                                                      # step 3
        root = chain[-1][1]
        at[0] = 4
        if chain[-1][2] != root["principal"] or any(it["principal"] != root["principal"] for g, it, k in chain):
            return "outside_authority"                                                    # step 4
        for (cd, c, ck), (pd, p, pk) in zip(chain, chain[1:]):
            if ck != p["agent_key"] or not _scope_within(c["scope"], p["scope"]):
                return "outside_authority"
        at[0] = 5
        eff = _terms(view, v, chain, rp)                                                  # step 5
        at[0] = 6
        if key == root["principal"]:                                                      # step 6
            return "principal_act"
        at[0] = 7
        if key != chain[0][1]["agent_key"] or not _act_in_scope(ins["act"], chain[0][1]["scope"]):
            return "outside_authority"                                                    # step 7
        at[0] = 8
        r = _request(view, ins, chain)                                                   # step 8
        if r:
            return r
        at[0] = 9
        if not view.witnessed(ins_dg) or not all(view.witnessed(g) for g, it, k in chain):
            return "undecided:not_witnessed"                                              # step 9
        at[0] = 10
        r = _period(view, chain, ins_dg) or _totals(view, ins_dg, ins["act"], chain, rp)                                                  # step 10
        if r:
            return r
        at[0] = 11
        events = _revocation_events(view, chain, eff, rp)                                 # step 11
        if any(view.before(e, ins_dg) for e in events):
            return "outside_authority"
        ponr = _event_items(view, ins_dg, rp, "point_of_no_return")
        effect = _event_items(view, ins_dg, rp, "effect")
        stopped = _event_items(view, ins_dg, rp, "act_stopped")
        if not ponr and not stopped:                                                      # step 11, gate
            return "undecided:point_of_no_return_not_given"
        if len(ponr) > 1 or (stopped and (ponr or effect)):                               # step 11, conflict
            return "undecided:wrong_item"
        _statements(view, chain, eff, rp, ins_dg, ponr + effect + stopped, events, at)    # steps 12 to 14
        at[0] = 15
        clear = "within_authority"
        if eff == "notice" and not stopped:                                               # steps 15 and 17
            told = {view.json[e][0]["revocation"] for e in events}
            if any(not all(view.before(p, x) for p in ponr) for x in _revocations(view, chain) - told):
                clear = "undecided:notice_not_shown"
        if not events:                                                                    # step 15
            return clear
        if not all(view.witnessed(e) for e in events):
            return "undecided:not_witnessed"
        at[0] = 16
        if any(view.before(e, ins_dg) for e in events):                                   # step 16
            return "outside_authority"
        if not all(view.before(ins_dg, e) for e in events):
            return "undecided:order_not_established"
        at[0] = 17
        P = ponr                                                                          # step 17
        if P and all(view.before(p, e) for p in P for e in events):
            return clear
        at[0] = 18
        if not P or any(view.before(e, p) for p in P for e in events):                   # step 18
            if any(not view.before(x, e) for x in effect for e in events):
                return "outside_authority"
            if any(view.witnessed(s) for s in stopped):
                return "within_authority"
            return "undecided:act_not_shown_stopped"
        at[0] = 19
        return "undecided:order_not_established"                                          # step 19


class ActsStatementComplete:
    NAME = RULE_ACTS
    INPUTS = sorted(list(ACTS_TYPES) + ["items"])
    RAN = AuthorityAtAction.RAN

    @classmethod
    def input_problems(cls, v, names):
        return _problems(names, cls.INPUTS, v)

    @staticmethod
    def rerun(v, ctx):
        try:
            return ActsStatementComplete._steps(v, ctx)
        except Undecided as u:
            return "undecided:" + str(u)

    @staticmethod
    def _steps(v, ctx):
        view = _View(v, ctx, ACTS_TYPES)                                                 # step 1: steps 1 to 3, 5
        ins_dg = v["instruction"]
        ins, rp = view.json[ins_dg]
        if ins["grant"] != v["grant"]:
            return "undecided:wrong_item"
        if ins["authenticated_by_key"] is None:
            return "undecided:key_not_stated"
        chain = _chain(view, v, ins)
        eff = _terms(view, v, chain, rp)
        acts, ak = view.json[v["acts_statement"]]
        if ak != rp or acts["grant"] not in {g for g, it, k in chain}:
            return "undecided:wrong_item"
        if not view.witnessed(ins_dg):                                                    # step 2
            return "undecided:not_witnessed"
        if not view.before(ins_dg, v["acts_statement"]):                                 # step 3
            return "undecided:statement_too_early"
        events = _revocation_events(view, chain, eff, rp)                                 # step 4
        ev_items = [d for t in ("point_of_no_return", "effect", "act_stopped") for d in _event_items(view, ins_dg, rp, t)]
        _statements(view, chain, eff, rp, ins_dg, ev_items, events)
        above = {g for g, it, k in chain[[g for g, it, k in chain].index(acts["grant"]):]}
        events = {e for e in events if _event_grant(view, e, eff) in above}
        if not events:                                                                    # step 5
            return "not_after_revocation"
        if not all(view.witnessed(e) for e in events):
            return "undecided:not_witnessed"
        early = {e for e in events if view.before(e, ins_dg)}
        if early:                                                                         # step 6
            if ins_dg in acts["acts"]:
                return "listed"
            told = {it["revocation"] for dg, it, k in view.items_of("notice_receipt") if k == rp and view.before(dg, ins_dg)}
            return "omitted" if eff == "notice" or early & told else "undecided:notice_not_shown"
        if all(view.before(ins_dg, e) for e in events):                                   # step 7
            return "not_after_revocation"
        return "undecided:order_not_established"                                          # step 8


RULES = (AuthorityAtAction, ActsStatementComplete)
FORMATS = (AuthorityItem, Rfc3161Token)
