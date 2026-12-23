"""Held by the checker for the agent-authority-01 example only: the two rules of draft-wright-agent-authority-record-01
(28 Dec 2026), and the two formats its evidence comes in. SOURCE names the
bytes of the text this module implements (held/source.json, written by build.py from the text it was given).

This module is the -00 module (examples/agent-authority/held/agent_authority.py on branch agent-authority-final,
commit 1fc7f61) with the changes of -01: the item types request and operator_binding, the grant member operator,
the instruction member request, and rule step 8, with rule steps 8 to 18 of -00 renumbered 9 to 19. Each rule's NAME is derived from those bytes, as the draft's Section 5.1
says: the ni URI of the SHA-256 digest of the text, with "#authority" or "#acts-statement". So a record built against
another text names a rule this module does not hold, and the checker reports step 3 NOT RUN.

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
item -> token over it; token -> item whose "after" array names it. Both links rest on digests, not on clocks. A token that
states no accuracy is read with accuracy zero.
"""
import base64
import datetime
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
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
            "message_digest": md}


def _gentime(s):
    """GeneralizedTime YYYYMMDDHHMMSS[.f*]Z -> aware UTC datetime."""
    if not s.endswith("Z") or len(s) < 15:
        raise ValueError("genTime %r is not UTC" % s)
    base = datetime.datetime.strptime(s[:14], "%Y%m%d%H%M%S")
    frac = s[14:-1]
    us = 0
    if frac:
        if frac[0] != "." or not frac[1:].isdigit():
            raise ValueError("genTime %r fraction" % s)
        us = int((frac[1:] + "000000")[:6])
    return base.replace(microsecond=us, tzinfo=datetime.timezone.utc)


def rfc3339(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _valid_at(cert, t):
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return nb <= t <= na


def verify_token(b):
    """Returns (parses, verifies, why, token)."""
    try:
        tok = parse_token(b)
    except (ValueError, IndexError) as x:
        return False, False, "not an RFC 3161 TimeStampToken (%s)" % x, None
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.x509.oid import ExtendedKeyUsageOID
    if tok["imprint_alg"] != OID_SHA256:
        return False, False, "the message imprint does not use id-sha256", tok
    if tok["digest_alg"] != OID_SHA256 or tok["message_digest"] != hashlib.sha256(tok["tstinfo"]).digest():
        return True, False, "messageDigest is not the SHA-256 of the TSTInfo", tok
    roots = [x509.load_pem_x509_certificate(p.encode()) for p in ANCHORS["time_stamp_roots"].values()]
    certs = [x509.load_der_x509_certificate(c) for c in tok["certs"]]
    for signer in certs:
        try:
            signer.public_key().verify(tok["signature"], tok["signed_attrs"], padding.PKCS1v15(), hashes.SHA256())
        except (InvalidSignature, TypeError, ValueError):
            continue
        try:
            ext = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        except x509.ExtensionNotFound:
            return True, False, "the signer certificate does not allow time stamping", tok
        if ExtendedKeyUsageOID.TIME_STAMPING not in ext.value or not ext.critical:
            return True, False, "the signer certificate has no critical extended key usage id-kp-timeStamping", tok
        if not _valid_at(signer, tok["gentime"]):
            return True, False, "genTime is outside the signer certificate's validity", tok
        for inter in certs:
            try:
                signer.verify_directly_issued_by(inter)
            except (InvalidSignature, ValueError, TypeError):
                continue
            for root in roots:
                try:
                    inter.verify_directly_issued_by(root)
                except (InvalidSignature, ValueError, TypeError):
                    continue
                if _valid_at(inter, tok["gentime"]) and _valid_at(root, tok["gentime"]):
                    return True, True, None, tok
                return True, False, "a certificate on the path is not valid at genTime", tok
        return True, False, "the signer certificate does not chain to a time-stamp root in the trust anchors", tok
    return True, False, "the SignedData signature does not hold under any certificate the token carries", tok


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
        acc = _accuracy(tok)                     # the upper time bound: genTime plus its accuracy (zero if none)
        return True, None, rfc3339(tok["gentime"] + datetime.timedelta(seconds=acc or 0.0))



def _accuracy(tok):
    """Seconds of the TSTInfo accuracy (RFC 3161 Section 2.4.2), or None where the token states none."""
    ti = tok["tstinfo"]
    kids = _children(ti, *_tlv(ti, 0)[1:])
    if len(kids) > 5 and kids[5][0] == 0x30:
        acc = 0.0
        for t, s, cs, ce in [(k[0], None, k[2], k[3]) for k in _children(ti, kids[5][2], kids[5][3])]:
            n = int.from_bytes(ti[cs:ce], "big")
            acc += {0x02: 1.0, 0x80: 1e-3, 0x81: 1e-6}.get(t, 0.0) * n
        return acc
    return None


def read_item(b):
    """An authority-item/1: returns (item, key). Raises ValueError when the bytes are not one."""
    d = json.loads(b)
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
    import re
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(\.\d{1,6})?([Zz]|[+-]\d{2}:\d{2})$", s)
    if not m:
        raise ValueError("not an RFC 3339 date-time")
    frac = (m.group(3) or ".0")[1:]
    tz = "+00:00" if m.group(4) in "Zz" else m.group(4)
    return datetime.datetime.fromisoformat("%sT%s.%s%s" % (m.group(1), m.group(2), (frac + "000000")[:6], tz))


def _is_amount(x):
    return isinstance(x, str) and x.isascii() and x.isdigit() and (x == "0" or x[0] != "0")


def _is_entry(x, amount_member):
    return (isinstance(x, dict) and isinstance(x.get("action"), str) and isinstance(x.get("object"), str)
            and set(x) <= {"action", "object", amount_member}
            and (amount_member not in x or _is_amount(x[amount_member])))


def _is_name(x):
    return isinstance(x, str) and x != ""


def _is_list(f):
    return lambda x: isinstance(x, list) and all(f(y) for y in x)


def _is_notice(x):
    return isinstance(x, dict) and set(x) == {"grant", "revocation", "receipt"} and _is_digest(x["grant"]) \
        and _is_digest(x["revocation"]) and _is_digest(x["receipt"])


MEMBERS = {
    "grant": {"principal": _is_key, "agent_key": _is_key, "scope": _is_list(lambda e: _is_entry(e, "limit")),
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
        tok["accuracy"] = _accuracy(tok)            # None where the token states none
        self.tok[dg] = tok
        return None

    def items_of(self, t, **eq):
        return [(dg, it, k) for dg, (it, k) in self.json.items() if dg in self.listed and it.get("type") == t
                and all(it.get(m) == x for m, x in eq.items())]

    def witnessed(self, dg):
        return bool(self.covers.get(dg))

    def latest(self, dg):
        ts = [self.tok[t] for t in self.covers.get(dg, [])]
        return min(t["gentime"] + datetime.timedelta(seconds=t["accuracy"] or 0.0) for t in ts) if ts else None

    def earliest(self, dg):
        a = self.json.get(dg, ({},))[0].get("after")
        if not a or not all(x in self.listed and x in self.tok for x in a):
            return None                     # a named digest that is not a listed token: no earliest time
        return max(self.tok[x]["gentime"] - datetime.timedelta(seconds=self.tok[x]["accuracy"] or 0.0) for x in a)

    def _next(self, node):
        if node in self.tok:
            return [dg for dg, (it, k) in self.json.items() if node in (it.get("after") or [])]
        return list(self.covers.get(node, []))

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
    if "limit" not in entry:
        return True
    return amount is not None and int(amount) <= int(entry["limit"])


def _act_in_scope(act, scope):
    return any(e["action"] == act["action"] and e["object"] == act["object"] and _amount_ok(e, act.get("amount"))
               for e in scope)


def _scope_within(child, parent):
    return all(any(c["action"] == p["action"] and c["object"] == p["object"] and _amount_ok(p, c.get("limit"))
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


def _revocation_events(view, chain, eff, rp):
    """Step 11: the revocation events, read from the item_list."""
    signer = {g: k for g, it, k in chain}
    revs = {dg for dg, it, k in view.items_of("revocation") if it["grant"] in signer and k == signer[it["grant"]]}
    if eff == "issue":
        return revs
    return {dg for dg, it, k in view.items_of("notice_receipt") if k == rp and it["revocation"] in revs}


def _statements(view, chain, eff, rp, ins_dg, event_items, events):
    """Steps 12 to 14."""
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
    read = []
    for grp in groups:
        ok = [(dg, it) for dg, it in grp if view.before(ins_dg, dg) and all(view.before(e, dg) for e in event_items)]
        if not ok:
            raise Undecided("statement_too_early")
        read += ok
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
    RAN = "the specification: code written from the revised draft's text (SOURCE)"

    @classmethod
    def input_problems(cls, v, names):
        return _problems(names, cls.INPUTS, v)

    @staticmethod
    def rerun(v, ctx):
        try:
            return AuthorityAtAction._steps(v, ctx)
        except Undecided as u:
            return "undecided:" + str(u)

    @staticmethod
    def _steps(v, ctx):
        view = _View(v, ctx, AUTH_TYPES)                                                 # step 1
        ins_dg = v["instruction"]
        ins, rp = view.json[ins_dg]
        key = ins["authenticated_by_key"]
        if ins["grant"] != v["grant"]:                                                    # step 1, last check
            return "undecided:wrong_item"
        if key is None:                                                                   # step 2
            return "undecided:key_not_stated"
        chain = _chain(view, v, ins)                                                      # step 3
        root = chain[-1][1]
        if chain[-1][2] != root["principal"] or any(it["principal"] != root["principal"] for g, it, k in chain):
            return "outside_authority"                                                    # step 4
        for (cd, c, ck), (pd, p, pk) in zip(chain, chain[1:]):
            if ck != p["agent_key"] or not _scope_within(c["scope"], p["scope"]):
                return "outside_authority"
        eff = _terms(view, v, chain, rp)                                                  # step 5
        if key == root["principal"]:                                                      # step 6
            return "principal_act"
        if key != chain[0][1]["agent_key"] or not _act_in_scope(ins["act"], chain[0][1]["scope"]):
            return "outside_authority"                                                    # step 7
        r = _request(view, ins, chain)                                                   # step 8
        if r:
            return r
        if not view.witnessed(ins_dg) or not all(view.witnessed(g) for g, it, k in chain):
            return "undecided:not_witnessed"                                              # step 9
        r = _period(view, chain, ins_dg)                                                  # step 10
        if r:
            return r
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
        _statements(view, chain, eff, rp, ins_dg, ponr + effect + stopped, events)        # steps 12 to 14
        if not events:                                                                    # step 15
            return "within_authority"
        if not all(view.witnessed(e) for e in events):
            return "undecided:not_witnessed"
        if any(view.before(e, ins_dg) for e in events):                                   # step 16
            return "outside_authority"
        if not all(view.before(ins_dg, e) for e in events):
            return "undecided:order_not_established"
        P = ponr                                                                          # step 17
        if P and all(view.before(p, e) for p in P for e in events):
            return "within_authority"
        if not P or any(view.before(e, p) for p in P for e in events):                   # step 18
            if effect:
                return "outside_authority"
            if any(view.witnessed(s) for s in stopped):
                return "within_authority"
            return "undecided:act_not_shown_stopped"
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
        if any(view.before(e, ins_dg) for e in events):                                   # step 6
            return "listed" if ins_dg in acts["acts"] else "omitted"
        if all(view.before(ins_dg, e) for e in events):                                   # step 7
            return "not_after_revocation"
        return "undecided:order_not_established"                                          # step 8


RULES = (AuthorityAtAction, ActsStatementComplete)
FORMATS = (AuthorityItem, Rfc3161Token)
