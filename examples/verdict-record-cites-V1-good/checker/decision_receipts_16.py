"""Held by the checker: what a verdict record that cites a decision receipt of
draft-gruszka-audit-decision-receipts-16 needs. Written from the text of that draft (Sections 3.1 to 3.3, 3.8 and
3.10). It uses the Python standard library only. It opens no connection.

It gives a verdict-record checker three things:
  FORMATS     how each cited item is verified (step 2 of a verdict-record check);
  RULES       the rule that RULE.md specifies, run again over the held bytes (step 3);
  CONTAINERS  how a detached Ed25519 signature shows that the record is the writer's.

STOPGAP, labelled: the container is a test stand-in for a SCITT Signed Statement. It retires when this vector carries
a Signed Statement and the checker holds a rule for it.
"""
import base64
import hashlib
import json
import math
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
DRAFT_URI = "https://datatracker.ietf.org/doc/html/draft-gruszka-audit-decision-receipts-16"
STATEMENT_URI = "https://in-toto.io/Statement/v1"
DECISION_TYPE = "https://signed-evidence.org/receipts/decision/v0.1"
SOURCE = {"url": DRAFT_URI, "sections": ["3.1", "3.2", "3.3 Case 1", "3.8 Figure 1", "3.10"],
          "implementation": "written from the text; no code of that draft's author was used"}


class Fail(Exception):
    """A step that does not hold. where names it as the receipt draft does."""

    def __init__(self, where, why):
        super().__init__("%s: %s" % (where, why))
        self.where, self.why = where, why


# ---------------------------------------------------------------- Ed25519, RFC 8032 Section 5.1, step 3 of Section 3.2
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _decode_point(b):
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    sign, y = n >> 255, n & (2**255 - 1)
    if y >= _P:
        return None
    u, v = (y * y - 1) % _P, (_D * y * y + 1) % _P
    x = u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P) % _P
    if (v * x * x - u) % _P:
        x = x * _I % _P
        if (v * x * x - u) % _P:
            return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


def _add(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % _P, (p[1] + p[0]) * (q[1] + q[0]) % _P
    c, d = 2 * p[3] * q[3] * _D % _P, 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, p):
    r = (0, 1, 1, 0)
    while s:
        if s & 1:
            r = _add(r, p)
        p = _add(p, p)
        s >>= 1
    return r


def _same(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


_IDENT = (0, 1, 1, 0)
_B = _decode_point((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))


def usable_key(key):
    """Step 3: the key decodes, it is not the identity point, and L times it is the identity point."""
    a = _decode_point(key)
    return a is not None and not _same(a, _IDENT) and _same(_mul(_L, a), _IDENT)


def ed25519_verifies(key, message, sig):
    """Step 3: S is less than L, and the group equation holds in its form without the cofactor 8."""
    if len(sig) != 64 or not usable_key(key):
        return False
    r, s = _decode_point(sig[:32]), int.from_bytes(sig[32:], "little")
    if r is None or s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + key + message).digest(), "little") % _L
    return _same(_mul(s, _B), _add(r, _mul(k, _decode_point(key))))


# ---------------------------------------------------------------- JSON: Section 3.1 (depth), step 4 (RFC 8785)
class _Int(int):
    """An integer literal, without frac and exp."""


def _pairs(ps):
    o = {}
    for k, v in ps:
        if k in o:
            raise ValueError("duplicate member name %r" % k)
        o[k] = v
    return o


def _const(name):
    raise ValueError("%s is not JSON" % name)


def _depth_and_strings(x, d=0):
    if d > 64:
        raise ValueError("deeper than 64")
    if isinstance(x, str) and re.search("[\ud800-\udfff]", x):
        raise ValueError("unpaired surrogate")
    if isinstance(x, dict):
        for k, v in x.items():
            _depth_and_strings(k, d)
            _depth_and_strings(v, d + 1)
    elif isinstance(x, list):
        for v in x:
            _depth_and_strings(v, d + 1)


def parse_json(b):
    if b.startswith(b"\xef\xbb\xbf"):
        raise ValueError("byte order mark")
    try:
        # 400 digits are already outside binary64, so a longer literal gives the same answer on every Python version
        x = json.loads(b.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_const,
                       parse_int=lambda s: _Int(s[:400]))
    except RecursionError:
        raise ValueError("deeper than 64")
    _depth_and_strings(x)
    return x


def _number(x):
    """RFC 8785 Section 3.2.2.3: the ECMAScript form of the nearest binary64 value."""
    try:
        f = float(x)
    except OverflowError:
        raise ValueError("a number outside binary64")
    if math.isinf(f) or math.isnan(f):
        raise ValueError("a number outside binary64")
    if f == 0:
        return "0"
    sign, r = ("-", repr(-f)) if f < 0 else ("", repr(f))
    m, _, e = r.partition("e")
    whole, _, frac = m.partition(".")
    frac = "" if frac == "0" else frac
    digits = (whole + frac).lstrip("0")
    n = len(whole) + int(e or 0) - (len(whole + frac) - len(digits))     # the value is 0.digits times 10 to the n
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        t = digits + "0" * (n - k)
    elif 0 < n <= 21:
        t = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        t = "0." + "0" * -n + digits
    else:
        t = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if n > 0 else "-") + str(abs(n - 1))
    return sign + t


def jcs(x):
    if x is None or isinstance(x, bool):
        return {None: "null", True: "true", False: "false"}[x]
    if isinstance(x, (int, float)):
        return _number(x)
    if isinstance(x, str):
        return json.dumps(x, ensure_ascii=False)
    if isinstance(x, list):
        return "[" + ",".join(jcs(v) for v in x) + "]"
    return "{" + ",".join(jcs(k) + ":" + jcs(x[k]) for k in sorted(x, key=lambda k: k.encode("utf-16-be"))) + "}"


def _big_integers(x):
    if isinstance(x, _Int):
        return abs(int(x)) > 9007199254740991
    if isinstance(x, dict):
        return any(_big_integers(v) for v in x.values())
    return isinstance(x, list) and any(_big_integers(v) for v in x)


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------- Section 3.8, Figure 1: the members of a decision
_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z", re.ASCII)


def timestamp(s):
    """A key that orders timestamps of Section 3.8, or None where s is not one."""
    import datetime
    m = _TIME.fullmatch(s) if isinstance(s, str) else None
    if not m:
        return None
    try:
        return datetime.datetime(*(int(g) for g in m.groups()[:6]), int((m.group(7) or "0").ljust(6, "0")))
    except ValueError:
        return None


def _s(x): return isinstance(x, str)
def _ns(x): return isinstance(x, str) and x != ""
def _bool(x): return isinstance(x, bool)
def _hex(x): return isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x) is not None
def _dig(x): return isinstance(x, dict) and set(x) == {"sha256"} and _hex(x["sha256"])
def _ts(x): return timestamp(x) is not None
def _any(x): return x is not None and not _has_null(x)
def _open(x): return isinstance(x, dict) and not _has_null(x)
def _anys(x): return isinstance(x, list) and not _has_null(x)
def _seq(x): return isinstance(x, _Int) and 0 <= x <= 9007199254740991
def _one(*vals): return lambda x: isinstance(x, str) and x in vals


def _has_null(x):
    if x is None:
        return True
    if isinstance(x, dict):
        return any(_has_null(v) for v in x.values())
    return isinstance(x, list) and any(_has_null(v) for v in x)


def _typed(x):
    return (isinstance(x, dict) and {"type", "digestAlgorithm", "digest"} <= set(x)
            <= {"type", "digestAlgorithm", "digest", "purpose"} and _ns(x["type"])
            and x["digestAlgorithm"] == "jcs-sha256-v1" and _hex(x["digest"]) and ("purpose" not in x or _ns(x["purpose"])))


def _reldig(x):
    return isinstance(x, dict) and set(x) == {"digestAlgorithm", "digest"} and x["digestAlgorithm"] == "jcs-sha256-v1" \
        and _hex(x["digest"])


def _obj(**members):
    """An object that admits only the members listed. A name that ends in _ is required."""
    spec = {k.rstrip("_"): (k.endswith("_"), t) for k, t in members.items()}

    def ok(x):
        return isinstance(x, dict) and set(x) <= set(spec) and all(n in x for n, (q, _) in spec.items() if q) \
            and all(spec[n][1](v) for n, v in x.items())
    return ok


def _arr(t, lo=0, hi=None):
    return lambda x: isinstance(x, list) and lo <= len(x) and (hi is None or len(x) <= hi) and all(t(v) for v in x)


def _or(*ts): return lambda x: any(t(x) for t in ts)
def _null(x): return x is None


_REL = _obj(relation_=_one("supersedes", "revises", "corrects", "retracts", "renews", "derivedFrom", "amends"),
            targetReceiptDigest_=_reldig, targetSubjectDigest=_reldig, reason=_s, declaredAt=_ts,
            reasonCode=_one("correction", "rerun", "data-update", "methodology-update", "policy-change", "withdrawal",
                            "other"))
_uri_dig = _obj(uri=_s, digest=_dig)
_PREDICATE = {
    "schemaVersion": (True, lambda x: _s(x) and re.fullmatch(r"0\.1\.[0-9]+", x, re.ASCII) is not None),
    "decisionId": (True, _ns), "decisionType": (True, _one("preActionAuthorization")), "decidedAt": (True, _ts),
    "recordedAt": (False, _ts), "decisionMaker": (True, _obj(id_=_ns, version=_or(_null, _any))),
    "agent": (True, _obj(id_=_ns, version=_s, configurationDigest=_dig)),
    "principal": (True, _obj(id_=_ns, authnContextRef=_uri_dig)), "delegationRefs": (False, _anys),
    "proposedAction": (True, _obj(actionType_=_s, target=_obj(name=_s, uri=_s, digest=_dig), method=_s,
                                  parametersDigest=_dig, parametersRef=_open, parametersSchemaRef=_uri_dig)),
    "inputSnapshot": (True, _arr(_obj(name=_s, uri=_s, digest_=_dig, mediaType=_s))),
    "policyBoundary": (True, _obj(policyEngine_=_ns, policyId_=_ns, decisionPath_=_ns, policyDigest_=_dig,
                                  bundleRevision=_s, validFrom=_ts, validUntil=_ts)),
    "evidenceRefs": (True, _arr(_obj(relation_=_s, digest_=_dig, artifactDigest=_dig, uri=_s, predicateType=_s,
                                     typedDigest=_typed))),
    "decision": (True, _obj(verdict_=_one("ALLOW", "DENY", "REFUSE", "ESCALATE", "DEFER", "OBSERVE"),
                            reasonCodes_=_arr(_ns, 1), humanReadableSummary=_s, obligations=_anys, allowedScope=_anys)),
    "notChecked": (True, _arr(_or(_s, _obj(field=_s, reason=_s, impact=_s)))),
    "decisionChangeConditions": (True, _arr(_obj(conditionType=_s, description=_s, requiredEvidenceType=_s))),
    "approvalStatusCheck": (False, _obj(checked_=_bool, result=_one("inForce", "withdrawn", "unknown"),
                                        answeredAt=_ts, sourceRef=_dig)),
    "actionOutcome": (False, _obj(status=_one("notAttempted", "blocked", "refused", "attempted", "executed", "failed",
                                              "unknown"), performedAt=_or(_null, _ts), outcomeRef=_or(_null, _uri_dig))),
    "traceContext": (False, _open),
    "privacy": (True, _obj(rawInputsIncluded_=_bool, redactionProfile=_s, erased=_anys, masked=_anys)),
    "validity": (True, _obj(audience_=_arr(_ns, 1), nonce_=_ns, expiresAt_=_ts)),
    "sequence": (False, _obj(runId_=_ns, seq_=_seq)), "relationships": (False, _arr(_REL, 1, 64)),
}


def field_rules(p):
    """Step 7: the first rule of Section 3.8 that the predicate p breaks, or None."""
    for n in sorted(p):
        if n not in _PREDICATE:
            return "member not listed: %s" % n
        if not _PREDICATE[n][1](p[n]):
            return "member %s is not as Figure 1 states" % n
    for n, (req, _) in _PREDICATE.items():
        if req and n not in p:
            return "member %s is missing" % n
    if not {"parametersDigest", "parametersRef"} & set(p["proposedAction"]):
        return "note (1): neither parametersDigest nor parametersRef"
    if "not_assessable" in p["decision"]["reasonCodes"]:
        if not (p["decision"]["verdict"] == "REFUSE"
                and any(isinstance(e, dict) and e.get("field") and e.get("reason") for e in p["notChecked"])
                and any(e.get("description") for e in p["decisionChangeConditions"])):
            return "note (6): not_assessable without its verdict or its entries"
    a = p.get("approvalStatusCheck")
    if a is not None:
        if not a["checked"] and set(a) != {"checked"}:
            return "note (7): checked is false and another member is present"
        if a["checked"] and "result" not in a:
            return "note (7): checked is true and result is absent"
        if (a.get("result") in ("inForce", "withdrawn") or "sourceRef" in a) and "answeredAt" not in a:
            return "note (7): answeredAt is absent"
    return None


# ---------------------------------------------------------------- Section 3.2 with the binding of Section 3.10
def _b64(s):
    if not re.fullmatch(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", s, re.ASCII):
        return None
    b = base64.b64decode(s)
    return b if base64.b64encode(b).decode() == s else None               # pad bits of zero


def steps_1_to_8(receipt, key, signer):
    """Steps 1 to 8. key is the 32-byte key the trust policy selects; signer is the expected decisionMaker.id.
    Returns (P, content root, predicate). Raises Fail at the first step that does not hold."""
    try:
        e = parse_json(receipt)
    except ValueError as x:
        raise Fail("3.2 step 1", x)
    if not (isinstance(e, dict) and {"payload", "payloadType", "signatures"} <= set(e)):
        raise Fail("3.2 step 1", "payload, payloadType or signatures is absent")
    if e["payloadType"] != "application/vnd.in-toto+json":
        raise Fail("3.2 step 1", "payloadType")
    if not (isinstance(e["signatures"], list)
            and all(isinstance(g, dict) and isinstance(g.get("sig"), str) for g in e["signatures"])):
        raise Fail("3.2 step 1", "signatures")
    p = _b64(e["payload"]) if isinstance(e["payload"], str) else None
    if p is None:
        raise Fail("3.2 step 2", "payload is not base64 in the form of Section 3.10")
    t = e["payloadType"].encode()
    pae = b"DSSEv1 %d %s %d %s" % (len(t), t, len(p), p)
    sigs = [_b64(g["sig"]) for g in e["signatures"]]
    if not (usable_key(key) and any(g is not None and ed25519_verifies(key, pae, g) for g in sigs)):
        raise Fail("3.2 step 3", "no signature verifies under the expected key")
    try:
        st = parse_json(p)
        same = jcs(st).encode("utf-8") == p
    except ValueError as x:
        raise Fail("3.2 step 4", x)
    if not same or _big_integers(st):
        raise Fail("3.2 step 4", "P is not its own RFC 8785 serialization, or holds an integer that is too large")
    root = sha(p)                                                                                          # step 5
    if not (isinstance(st, dict) and st.get("_type") == STATEMENT_URI and st.get("predicateType") == DECISION_TYPE
            and isinstance(st.get("predicate"), dict) and isinstance(st.get("subject"), list)
            and len(st["subject"]) == 1 and isinstance(st["subject"][0], dict)
            and isinstance(st["subject"][0].get("digest"), dict)
            and st["subject"][0]["digest"].get("sha256") == sha(jcs(st["predicate"]).encode("utf-8"))):
        raise Fail("3.2 step 6", "the Statement is not a decision receipt")
    pred = st["predicate"]
    why = field_rules(pred)
    if why:
        raise Fail("3.2 step 7", why)
    if pred["decisionMaker"]["id"] != signer:
        raise Fail("3.2 step 8", "decisionMaker.id is not the expected signer")
    return p, root, pred


def steps_9_and_10(pred, t, audience, nonce, action):
    v = pred["validity"]
    if not (timestamp(pred["decidedAt"]) <= t < timestamp(v["expiresAt"])):
        raise Fail("3.2 step 9", "T is outside the validity")
    if audience is not None and audience not in v["audience"]:
        raise Fail("3.2 step 9", "audience")
    if nonce is not None and nonce != v["nonce"]:
        raise Fail("3.2 step 9", "nonce")
    if action is not None and pred["proposedAction"].get("parametersDigest") != {"sha256": sha(action)}:
        raise Fail("3.2 step 10", "the action bytes have another digest")


def case_1(pred, t, a_bytes):
    def need(ok, why):
        if not ok:
            raise Fail("3.3 Case 1", why)
    need(pred["decision"]["verdict"] == "ALLOW" and "user_approval" in pred["decision"]["reasonCodes"],
         "the decision is not ALLOW with user_approval")
    es = [e for e in pred["inputSnapshot"] if e.get("name") == "approval record"]
    need(len(es) == 1, "not exactly one entry is named approval record")
    need(a_bytes is not None and es[0]["digest"]["sha256"] == sha(a_bytes), "the approval record has another digest")
    try:
        a = parse_json(a_bytes)
        same = jcs(a).encode("utf-8") == a_bytes
    except ValueError as x:
        need(False, x)
    need(same and isinstance(a, dict), "the approval record is not its own RFC 8785 serialization of an object")
    need(all(_ns(a.get(k)) for k in ("approvalId", "approver", "session")), "approvalId, approver or session")
    need(_dig(a.get("actionDigest")) and a["actionDigest"] == pred["proposedAction"].get("parametersDigest"),
         "actionDigest")
    need(a["approver"] == pred["principal"]["id"], "the approver is not principal.id")
    at, until = timestamp(a.get("approvedAt")), timestamp(a.get("validUntil"))
    need(at is not None and until is not None, "approvedAt or validUntil is not a timestamp")
    dec, exp = timestamp(pred["decidedAt"]), timestamp(pred["validity"]["expiresAt"])
    need(at <= dec <= t < exp <= until, "the time bounds do not hold")
    s = pred.get("approvalStatusCheck")
    if s is not None:
        need(s.get("result") != "withdrawn", "the approval was withdrawn")
        need("answeredAt" not in s or timestamp(s["answeredAt"]) <= dec, "answeredAt is later than decidedAt")


# ================================================================ what the verdict-record checker holds
class DecisionReceipt:
    """The format of a decision receipt: steps 1 to 8 of Section 3.2, under a key that the checker's own trust anchors
    bind to decisionMaker.id. The receipt says who it claims to be from. The anchors say whose key signs for that name."""
    NAME = DRAFT_URI

    @staticmethod
    def parses(b, ctx):
        try:
            e = parse_json(b)
            return isinstance(e, dict) and isinstance(e.get("payload"), str) and _b64(e["payload"]) is not None
        except ValueError:
            return False

    @staticmethod
    def check_item(b, ctx):
        # Every key that the anchors hold is tried. Only a key under which the signature verifies gets past step 3. So the
        # reason of the receipt's own key is the one of the attempt that got furthest, whatever the order of the keys.
        why, furthest = "the trust anchors bind no key to the decision maker", 0
        for key, names in sorted((ctx["anchors"].get("decision_makers") or {}).items()):
            for name in names:
                try:
                    steps_1_to_8(b, base64.b64decode(key), name)
                    return True, None, None
                except Fail as x:
                    step = int(x.where.rsplit(" ", 1)[1])          # "3.2 step N"
                    if step > furthest:
                        why, furthest = str(x), step
        return False, why, None


class Statement:
    """The payload bytes P of a receipt, cited as an item of its own. They carry no signature. The rule relates them to
    the receipt: P is the payload that the receipt's signature covers."""
    NAME = STATEMENT_URI

    @staticmethod
    def parses(b, ctx):
        try:
            s = parse_json(b)
            return isinstance(s, dict) and s.get("_type") == STATEMENT_URI
        except ValueError:
            return False

    @classmethod
    def check_item(cls, b, ctx):
        ok = cls.parses(b, ctx)
        return ok, None if ok else "not an in-toto Statement v1", None


class Text:
    NAME = "text/plain"

    @staticmethod
    def parses(b, ctx):
        try:
            b.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False

    @classmethod
    def check_item(cls, b, ctx):
        ok = cls.parses(b, ctx)
        return ok, None if ok else "not UTF-8 text", None


class Json(Text):
    NAME = "application/json"

    @staticmethod
    def parses(b, ctx):
        try:
            parse_json(b)
            return True
        except ValueError:
            return False


def rule_name():
    """An ni URI (RFC 6920) over the bytes of RULE.md. Another RULE.md gives another name, so the checker would then not
    hold the rule that the record names."""
    d = hashlib.sha256(open(os.path.join(HERE, "RULE.md"), "rb").read()).digest()
    return "ni:///sha-256;" + base64.urlsafe_b64encode(d).decode().rstrip("=")


ORDER = "not established"      # RULE.md, "The order of the events": no item carries a time from another party


class ApprovalPass:
    """The rule that RULE.md specifies."""
    NAME = rule_name()
    RAN = "specification"
    DIGESTS = ("action", "approval_record", "payload", "receipt")
    STRINGS = ("audience", "decision_key", "decision_maker", "evaluation_time", "nonce")

    @classmethod
    def input_problems(cls, values, names):
        if sorted(names) != sorted(cls.DIGESTS + cls.STRINGS):
            return ["the rule's inputs are exactly %s" % ", ".join(sorted(cls.DIGESTS + cls.STRINGS))]
        bad = ["input %s is not a digest" % n for n in cls.DIGESTS if n in values and not _hex(values[n])]
        return bad + ["input %s is not a string" % n for n in cls.STRINGS if n in values and not _s(values[n])]

    @classmethod
    def rerun(cls, values, ctx):
        held = {n: ctx["items"][values[n]]["bytes"] for n in cls.DIGESTS}
        root = None
        try:
            t = timestamp(values["evaluation_time"])
            if t is None:
                raise Fail("3.1", "T is not a timestamp")
            p, r5, pred = steps_1_to_8(held["receipt"], _b64(values["decision_key"]) or b"", values["decision_maker"])
            # Step 8 also asks for the trust policy. That is the checker's own input (its trust anchors), never the record's.
            if values["decision_maker"] not in ((ctx["anchors"].get("decision_makers") or {}).get(values["decision_key"]) or []):
                raise Fail("3.2 step 8", "the trust anchors do not bind decision_key to decision_maker")
            root = r5
            steps_9_and_10(pred, t, values["audience"], values["nonce"], held["action"])
            case_1(pred, t, held["approval_record"])
            if p != held["payload"]:
                raise Fail("payload item", "the payload item is not the payload P of the receipt")
        except Fail as x:
            return {"content_root": root, "failed_at": x.where, "order": ORDER, "result": "fail"}
        return {"content_root": root, "failed_at": None, "order": ORDER, "result": "pass"}


class DetachedEd25519:
    KIND = "detached-ed25519-signature"

    @staticmethod
    def shows(record_bytes, writer, c, anchors):
        if set(c) != {"kind", "algorithm", "writer", "public_key_b64", "record_sha256", "signature_b64"}:
            return "the container has other members"
        if c["record_sha256"] != sha(record_bytes):
            return "the container names other bytes"
        if c["algorithm"] != "Ed25519" or c["writer"] != writer:
            return "the container names another algorithm or another writer"
        if c["public_key_b64"] not in ((anchors.get("writers") or {}).get(writer) or []):
            return "the trust anchors do not bind this key to the writer"
        key, sig = _b64(c["public_key_b64"]), _b64(c["signature_b64"])
        if key is None or sig is None or not ed25519_verifies(key, record_bytes, sig):
            return "the signature does not hold under the writer's key"
        return None


FORMATS = (DecisionReceipt, Statement, Text, Json)
RULES = (ApprovalPass,)
CONTAINERS = (DetachedEd25519,)
