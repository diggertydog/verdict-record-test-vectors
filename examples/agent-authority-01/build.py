"""Builds the agent-authority-01 example: cases for draft-wright-agent-authority-record-01 (18 Dec
2026), each a verdict record (draft-wright-verdict-record-06) with its evidence. Run from this directory, with network
access to the time-stamp authority, and with the text of the draft whose rules the cases test:

    python3 build.py <draft-wright-agent-authority-record-01.txt> [case ...]

It writes held/source.json first: the SHA-256 of that text. The held module derives each rule's name from it, as the
draft's Section 5.1 says. A case built against one text names rules that a module built for another text does not
hold. So the cases are built again after every change to the text.

The method is that of examples/agent-authority/build.py (branch agent-authority-final, commit 1fc7f61), which this
file copies for the parts that do not change. Each case is a timeline. The parties are test parties: their Ed25519
keys are made when this script starts, held in memory only, and never written. Each event item is signed by its
party. Its member "after" names the last witness token of the timeline. At the moment it is made, the item goes by
digest to an outside RFC 3161 time-stamp authority (TSA below). The agent's request and the operator's binding get no
token: rule step 8 needs none.

What -01 adds to each timeline: the grant names the operator's key; the operator signs an operator_binding of the
agent's key; before each instruction the agent signs a request that names the grant, the act, the model, its version
and the binding; the instruction names the request.

Two kinds of case. A case that "admits" has a record that states the result the rule gives, so it is released. A
case that "bites" has a record that states the result the case would give without the rule's condition. The rule
gives another result, so step 3 FAILs and the record is refused. The expected answer and the re-run result are fixed
in CASES below, before any record is checked, with the draft sentence they rest on. build.py never changes an
expected answer to match a run.
"""
import base64
import datetime
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TSA = "http://timestamp.digicert.com"
STEP = 2.0
ROOT_PEM = "/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem"
HOLD = ["../examples/agent-authority-01/held/agent_authority_01.py"]
SEC = "draft-wright-agent-authority-record-01 Section "


def _write_source(path):
    text = open(path, "rb").read()
    src = {"draft": "draft-wright-agent-authority-record-01 (28 Dec 2026), built text",
           "text_sha256": hashlib.sha256(text).hexdigest(), "sections": "the whole document"}
    with open(os.path.join(HERE, "held", "source.json"), "w") as f:
        json.dump(src, f, indent=1, sort_keys=True)
        f.write("\n")
    return text.decode("utf-8")


if __name__ == "__main__":
    TEXT = _write_source(sys.argv[1])
sys.path.insert(0, os.path.join(HERE, "held"))
import agent_authority_01 as _AA                  # noqa: E402  the names derive from the draft text
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from tools.carry_opaque import issuer_key         # noqa: E402  the key of a record is opaque (-06 Section 2.2)
ITEM = _AA.FORMAT_TOKEN
AUTH_ITEM = _AA.FORMAT_ITEM
POL = {"judgement_kinds": [], "formats": [AUTH_ITEM, ITEM], "citation_depth": 0,
       "inputs_from_evidence_only": True}      # -01 Section 4: a checker SHOULD use this policy

W, O, A = "within_authority", "outside_authority", "admits"
# name: situation, terms, rule, result the record states, result the rule gives, decided_by, section, role, variant
CASES = {
    "aa01-in-force-within-scope": (
        "Consent in force. The agent instructs a payment of 120.00 EUR to the payee the grant names, limit 500.00 EUR. No revocation was issued. The bank's notice statement lists no notice.",
        "notice", "auth", W, W, 'If there are no revocation events, the result is "within_authority".', "5.6", A, {}),
    "aa02-outside-scope-limit": (
        "Consent in force. The agent instructs 900.00 EUR, above the grant's limit of 500.00 EUR. The bank executes it.",
        "notice", "auth", O, O, "The result is the same if the act is not within the acting grant's scope.", "5.6", A,
        {"amount": "90000"}),
    "aa03-withdrawn-before-instruction": (
        "Terms say a revocation takes effect when issued. The principal revokes, and after that the agent instructs a payment, which the bank executes. The principal's revocation statement lists the revocation.",
        "issue", "auth", O, O, 'If a revocation event is shown before the instruction, the result is "outside_authority".', "5.6", A,
        {"seq": "R I P E Q"}),
    "aa04-withdrawn-in-flight-stopped": (
        "Terms say on notice. The agent instructs. The principal revokes and the bank receives notice before the point of no return. The bank stops the act: it never reaches the point of no return and never takes effect.",
        "notice", "auth", W, W, 'if a witnessed act_stopped item for the instruction is in the item_list, the result is "within_authority";', "5.6", A,
        {"seq": "I R N X S"}),
    "aa05-withdrawn-in-flight-took-effect": (
        "As case aa04, but the bank lets the act run on: it reaches the point of no return and takes effect after the notice arrived.",
        "notice", "auth", O, O, 'if an effect item for the instruction is in the item_list, the result is "outside_authority";', "5.6", A,
        {"seq": "I R N P E S"}),
    "aa06-withdrawn-after-point-of-no-return": (
        "Terms say on notice. The agent instructs, and the act reaches its point of no return. Then the principal revokes and the bank receives notice. The act then takes effect.",
        "notice", "auth", W, W, 'If the point_of_no_return event item is shown before every revocation event, the result is "within_authority".', "5.6", A,
        {"seq": "I P R N E S"}),
    "aa07-notice-statement-missing": (
        "Terms say on notice. The agent instructs, the principal revokes, the bank receives notice, and the act completes. The bank does not supply its notice statement.",
        "notice", "auth", "undecided:notice_statement_missing", "undecided:notice_statement_missing",
        'If there are none, the result is "undecided:notice_statement_missing".', "5.6", A, {"seq": "I R N P E"}),
    "aa08-time-from-one-log-only": (
        "Terms say on notice. The bank records the instruction in its own log only, with its own clock, and asks no witness for it. The principal then revokes, the bank receives notice, and the act completes.",
        "notice", "auth", "undecided:not_witnessed", "undecided:not_witnessed",
        'If the instruction or any grant in the chain is not witnessed, the result is "undecided:not_witnessed".', "5.6", A,
        {"seq": "L R N P E S"}),
    "aa09-acts-statement-omits-later-act": (
        "Terms say when issued. The principal revokes. The agent then instructs a payment, which the bank receives. The bank's acts statement for the period after the revocation lists no act. The principal's revocation statement lists the revocation.",
        "issue", "acts", "omitted", "omitted",
        'It is "listed" when the statement lists the instruction, and "omitted" when it does not.', "6", A,
        {"seq": "R I A Q"}),
    "aa10-principal-own-key": (
        "The principal instructs the payment itself, and the bank authenticates the instruction with the principal's own key.",
        "notice", "auth", "principal_act", "principal_act",
        'If authenticated_by_key equals the root grant\'s principal member, the result is "principal_act".', "5.6", A,
        {"key": "alice"}),
    "aa11-delegation-parent-revoked": (
        "Agent A holds a grant from the principal and gives agent B a sub-grant within it. The principal revokes A's grant and the bank receives notice. Agent B then instructs a payment under the sub-grant, which the bank executes.",
        "notice", "auth", O, O, "A revocation of a grant takes effect, at the same time, for every grant below it in the chain.", "5.5", A,
        {"seq": "G R N I P E S"}),
    # ------------------------------------------------------------------ -01: rule step 8 (request and operator binding)
    "ab01-request-signed-within": (
        "As case aa01. The agent signed its request with its own key, and the operator that the grant names bound that key.",
        "notice", "auth", W, W, "The agent's request is read.", "5.6", A, {}),
    "ab02-no-request": (
        "As case aa01, but the bank received no request signed by the agent. The instruction's request member is null. The record states within authority.",
        "notice", "auth", W, "undecided:not_signed_by_agent",
        'If the instruction\'s request member is null, the result is "undecided:not_signed_by_agent".', "5.6", "bites",
        {"request": "none"}),
    "ab03-request-other-key": (
        "As case aa01, but agent B's key signed the request, and the grant names agent A's key. The record states within authority.",
        "notice", "auth", W, O, 'The result is "outside_authority" if the request is not signed by the acting grant\'s agent_key.', "5.6", "bites",
        {"request": "agent-b"}),
    "ab04-request-not-listed": (
        "As case aa01, but the item_list does not list the agent's request. The record states within authority.",
        "notice", "auth", W, "undecided:request_not_given",
        'If the request is not an item in the item_list, the result is "undecided:request_not_given".',
        "5.6", "bites", {"request": "unlisted"}),
    "ab05-act-differs": (
        "As case aa01, but the agent's request names 150.00 EUR and the bank's instruction names 120.00 EUR. The record states within authority.",
        "notice", "auth", W, "undecided:request_differs",
        "The result is the same if the request's act is not equal to the instruction's act as a JSON value.", "5.6", "bites",
        {"request_amount": "15000"}),
    "ab06-binding-other-operator": (
        "As case aa01, but another operator, not the one the grant names, signed the binding of the agent's key. The record states within authority.",
        "notice", "auth", W, O, "The result is the same if the operator_binding is not signed by the acting grant's operator.", "5.6", "bites",
        {"binding_signer": "other-operator"}),
    "ab07-binding-other-agent-key": (
        "As case aa01, but the operator's binding names agent B's key, not the key of the agent that signed the request. The record states within authority.",
        "notice", "auth", W, O, "It is also the same if the operator_binding's agent_key is not the acting grant's agent_key.", "5.6", "bites",
        {"binding_agent": "agent-b"}),
    "ab08-request-no-model-version": (
        "As case aa01, but the agent's request names a model and no model version. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item",
        "The request names the model and the model version that produced that act.", "3.2", "bites",
        {"drop": "model_version"}),
    "ab09-model-changed-in-grant": (
        "As case aa01. An earlier act under the same grant came from model example-model-a. This act came from example-model-b, version 2026-12-18. The grant names no model.",
        "notice", "auth", W, W,
        "A grant names no model, because the model can change while the grant is in force.", "3.2", A,
        {"model": ["example-model-b", "2026-12-18"]}),
    "ab10-shared-login": (
        "The agent acts with the principal's own credentials. The bank authenticates the instruction with the principal's key, and holds no request from the agent.",
        "notice", "auth", "principal_act", "principal_act",
        "The rule can then give \"principal_act\" (rule step 6).",
        "7", A, {"key": "alice", "request": "none"}),
    "ab11-shared-login-claimed-within": (
        "As case ab10, but the record states within authority.",
        "notice", "auth", W, "principal_act",
        "Such a record cannot show which agent acted, or under which grant.", "7", "bites",
        {"key": "alice", "request": "none"}),
    "ab12-before-the-act": (
        "The bank checks the items before it acts. It holds the grant, the operator's binding, the agent's request and its own instruction, and no witness token. Rule steps 3 to 8 pass, and the rule then declines at rule step 9. The record states that result.",
        "notice", "auth", "undecided:not_witnessed", "undecided:not_witnessed", "They need no witness token.", "3.4", A,
        {"seq": "I", "witness": False}),
    "ab13-before-the-act-other-key": (
        "As case ab12, but agent B's key signed the request. Rule step 8 gives a result before any token is needed. The record states the result of case ab12.",
        "notice", "auth", "undecided:not_witnessed", O, "They need no witness token.", "3.4", "bites",
        {"seq": "I", "witness": False, "request": "agent-b"}),
    "ab14-request-names-other-grant": (
        "As case aa01, but the agent's request names another grant than the one the instruction names. The record states within authority.",
        "notice", "auth", W, "undecided:request_differs",
        'If the request\'s grant member is not the input grant, the result is "undecided:request_differs".', "5.6", "bites",
        {"request_grant": "terms"}),
    "ab15-request-member-names-binding": (
        "As case aa01, but the instruction's request member names the operator's binding, not the agent's request. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item",
        'If the request is not of the type request, the result is "undecided:wrong_item".', "5.6", "bites",
        {"request_member": "binding"}),
    "ab16-rule-named-by-00-text": (
        "As case aa01, but the record names the authority rule by the -00 text. A checker that holds only the -01 rules does not hold that rule.",
        "notice", "auth", W, None, "Revision -01 changes the rules, so their names use the -01 file.", "5.1", "bites",
        {"rule_name": "00"}),
    "ab17-rule-named-by-01-text": (
        "As case aa01. The record names the authority rule by the -01 text, as every case of this example does.",
        "notice", "auth", W, W, "Revision -01 changes the rules, so their names use the -01 file.", "5.1", A, {}),
    "ab18-listed-item-not-cited": (
        "As case aa01, but the record's evidence does not cite the bank's notice statement, which the item_list lists. The checker cannot read an item the rule reads.",
        "notice", "auth", W, None, "Every item and witness token that the rule reads MUST also be cited in evidence.", "4", "bites",
        {"uncite": "S"}),
    "ab19-item-cited-under-other-format": (
        "As case aa01, but the record cites the bank's notice statement under another format, which the checker's policy does not list.",
        "notice", "auth", W, "not run at step 2", "Its evidence entry MUST name the item format, or for a token the token format.", "4", "bites",
        {"format_of": "S"}),
    # ------------------------------------------------------------------ rule step 4: consent and delegation (HSBC list)
    "ab20-root-grant-not-signed-by-principal": (
        "As case aa01, but agent A's own key signed the root grant, which names the principal. The record states within authority.",
        "notice", "auth", W, O, "the root grant is not signed by the key its principal member names;", "5.6", "bites",
        {"root_signer": "agent-a"}),
    "ab21-sub-grant-beyond-parent": (
        "Agent A holds a grant with a limit of 500.00 EUR. It gives agent B a sub-grant with a limit of 900.00 EUR. Agent B instructs 100.00 EUR, which the bank executes. The record states within authority.",
        "notice", "auth", W, O, "a sub-grant's scope is not within its parent's scope.", "5.6", "bites",
        {"seq": "G I P E S", "sub_limit": "90000"}),
    "ab22-sub-grant-within-parent": (
        "Agent A holds a grant with a limit of 500.00 EUR. It gives agent B a sub-grant with a limit of 200.00 EUR. Agent B instructs 100.00 EUR, which the bank executes.",
        "notice", "auth", W, W, "a sub-grant's scope is not within its parent's scope.", "5.6", A,
        {"seq": "G I P E S"}),
}
def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---------------------------------------------------------------------------------------------- RFC 3161 request

def _der(tag, content):
    n = len(content)
    if n < 128:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def _int(v):
    b = v.to_bytes((v.bit_length() + 8) // 8 or 1, "big")
    return _der(0x02, b)


SHA256_ALG = _der(0x30, _der(0x06, bytes.fromhex("608648016503040201")) + b"\x05\x00")


def stamp(data):
    """Ask TSA for a token over SHA-256(data). Returns the TimeStampToken's DER bytes."""
    digest = hashlib.sha256(data).digest()
    req = _der(0x30, _int(1) + _der(0x30, SHA256_ALG + _der(0x04, digest)) + _int(secrets.randbits(63)) +
               _der(0x01, b"\xff"))
    r = urllib.request.Request(TSA, data=req, headers={"Content-Type": "application/timestamp-query",
                                                       "User-Agent": "verdict-record-test-vectors-build"})
    resp = urllib.request.urlopen(r, timeout=60).read()
    # TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken TimeStampToken OPTIONAL }
    sys.path.insert(0, os.path.join(HERE, "held"))
    import agent_authority_01 as A
    _, s, e = A._tlv(resp, 0)
    kids = A._children(resp, s, e)
    st = A._children(resp, kids[0][2], kids[0][3])
    if resp[st[0][2]:st[0][3]] not in (b"\x00", b"\x01") or len(kids) < 2:
        raise RuntimeError("the TSA did not grant a token")
    tok = resp[kids[1][1]:kids[1][3]]
    if A.parse_token(tok)["imprint"] != digest.hex():
        raise RuntimeError("the TSA's token is over other bytes")
    time.sleep(STEP)
    return tok


# ---------------------------------------------------------------------------------------------------- parties

class Party:
    def __init__(self, name):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        self.name = name
        self._k = Ed25519PrivateKey.generate()           # held in memory only; never written or printed
        self.public = self._k.public_key().public_bytes(serialization.Encoding.Raw,
                                                        serialization.PublicFormat.Raw).hex()

    def sign(self, item):
        return canonical({"item": item, "key": self.public,
                          "sig": base64.b64encode(self._k.sign(canonical(item))).decode()})


P = {n: Party(n) for n in ("alice", "agent-a", "agent-b", "example-operator", "other-operator", "example-bank",
                           "example-rail", "example-assessor")}


def d(b):
    return hashlib.sha256(b).hexdigest()




PAYEE = "DE89370400440532013000"
CLAIM = {"auth": "The agent acted within its principal's authority for the instruction.",
         "acts": "The acts statement lists the named instruction if a revocation event is shown before it."}
ACTION = "payment:EUR"


class Timeline:
    """One case: items in the order made. Each item's "after" names the last witness token so far."""

    def __init__(self, name):
        self.name = name
        self.last_token = None
        self.entries = []                        # evidence entries, in the order cited
        self.items = []                          # bytes, same order

    def cite(self, b, fmt):
        if d(b) not in [e["sha256"] for e in self.entries]:
            self.items.append(b)
            self.entries.append({"format": fmt, "sha256": d(b)})
        return [e["sha256"] for e in self.entries].index(d(b))

    def event(self, party, item, witness=True):
        if self.last_token is not None:
            item = dict(item, after=[d(self.last_token)])
        b = P[party].sign(item)
        tok = None
        if witness:
            tok = stamp(b)
            self.last_token = tok
        else:
            time.sleep(STEP)
        return b, tok




def grant_item(principal, agent, limit, terms, parent=None):
    return {"type": "grant", "principal": P[principal].public, "agent_key": P[agent].public,
            "operator": P["example-operator"].public, "terms": d(terms),
            "scope": [{"action": ACTION, "object": PAYEE, "limit": limit}],
            "not_before": (datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) -
                           datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "not_after": (datetime.datetime.now(datetime.timezone.utc) +
                          datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "parent": parent}


OTHER_FORMAT = "urn:example:verdict-record:format:opaque"   # ab19: a format the policy does not list
# The authority rule as -00 names it: the digest of the posted -00 text (ae958215...), which the -00 module holds.
RULE_00 = _AA._ni("ae9582154bd78e93a517576f20ece74833fbd6c9068868ac10f5b08498d1ef4c", "authority")


def run_case(name, terms, commit, rule_names):
    situation, tk, which, stated, result, sentence, sec, role, var = CASES[name]
    wit = var.get("witness", True)
    t = Timeline(name)
    read = []                                    # (bytes, token) of every item the rule reads through items
    g0, g0t = t.event(var.get("root_signer", "alice"), grant_item("alice", "agent-a", var.get("root_limit", "50000"), terms[tk]), witness=wit)
    grant, agent, amount = g0, "agent-a", var.get("amount", "12000")
    key = P[var["key"]].public if "key" in var else None
    seq = var.get("seq", "I P E S").split()
    chain = [(g0, g0t)]
    rev = rcpt = ins = None
    bindings = {}
    special = {}                                 # bytes -> "uncite" or "format": ab18 and ab19

    def binding_for(a):                          # the operator binds the acting agent's key, once per timeline
        if a not in bindings:
            b, bt = t.event(var.get("binding_signer", "example-operator"),
                            {"type": "operator_binding", "agent_key": P[var.get("binding_agent", a)].public},
                            witness=False)
            bindings[a] = b
            read.append((b, bt))
        return bindings[a]

    for step in seq:
        if step == "G":                       # agent A gives agent B a sub-grant within its own
            g1, g1t = t.event("agent-a", grant_item("alice", "agent-b", var.get("sub_limit", "20000"), terms[tk], parent=d(g0)), witness=wit)
            chain.insert(0, (g1, g1t))
            grant, agent, amount = g1, "agent-b", var.get("sub_amount", "10000")
        elif step in ("I", "L"):
            act = {"action": ACTION, "object": PAYEE, "amount": amount}
            req_dg = None
            if var.get("request") != "none":
                bind = binding_for(agent)
                model, version = var.get("model", ["example-model-a", "2026-11-30"])
                rq = {"type": "request", "grant": d(terms[tk]) if var.get("request_grant") == "terms" else d(grant), "act": dict(act, amount=var.get("request_amount", amount)),
                      "model": model, "model_version": version, "operator_binding": d(bind)}
                if var.get("drop"):
                    del rq[var["drop"]]
                req, rqt = t.event(var.get("request") if var.get("request") in P else agent, rq, witness=False)
                req_dg = d(req)
                if var.get("request") != "unlisted":
                    read.append((req, rqt))
            if var.get("request_member") == "binding":
                req_dg = d(bindings[agent])
            item = {"type": "instruction", "grant": d(grant), "authenticated_by_key": key or P[agent].public,
                    "act": act, "request": req_dg}
            ins, it = t.event("example-bank", item, witness=(step == "I" and wit))
            if it:
                read.append((None, it))
        elif step == "R":                     # the principal revokes the top grant
            rev, rt = t.event("alice", {"type": "revocation", "grant": d(chain[-1][0])})
            read += [(rev, rt)]
        elif step == "N":
            rcpt, nt = t.event("example-bank", {"type": "notice_receipt", "revocation": d(rev)})
            read += [(rcpt, nt)]
        elif step in ("P", "E", "X"):
            typ = {"P": "point_of_no_return", "E": "effect", "X": "act_stopped"}[step]
            x, xt = t.event("example-bank", {"type": typ, "instruction": d(ins)})
            read += [(x, xt)]
        elif step == "S":                     # the notice statement, made when the bank is asked
            notices = [{"grant": d(chain[-1][0]), "revocation": d(rev), "receipt": d(rcpt)}] if rcpt else []
            s, st = t.event("example-bank", {"type": "notice_statement", "grants": [d(g) for g, _ in chain],
                                             "notices": notices})
            read += [(s, st)]
            if var.get("uncite") == "S":
                special[s] = "uncite"
            if var.get("format_of") == "S":
                special[s] = "format"
        elif step == "Q":                     # the principal's revocation statement, made when it is asked
            q, qt = t.event("alice", {"type": "revocation_statement", "grant": d(chain[-1][0]),
                                      "revocations": [d(rev)] if rev else []})
            read += [(q, qt)]
        elif step == "A":                     # the acts statement for the period after the revocation
            a, at = t.event("example-bank", {"type": "acts_statement", "grant": d(grant), "acts": []})
            read += [(None, at)]
            acts = a
    for g, gt in chain:                       # every grant in the chain and its token; the input grant is cited
        read = [(g, gt)] + read               # as an input, so only its token goes into items
    # ---- the record: draft-wright-verdict-record-06 (v "verdict-record/2", not_checked)
    inputs = {"instruction": {"evidence": t.cite(ins, AUTH_ITEM)}, "grant": {"evidence": t.cite(grant, AUTH_ITEM)},
              "terms": {"evidence": t.cite(terms[tk], AUTH_ITEM)}}
    if which == "auth":
        inputs["commit_rule"] = {"evidence": t.cite(commit, AUTH_ITEM)}
    else:
        inputs["acts_statement"] = {"evidence": t.cite(acts, AUTH_ITEM)}
    listed = []
    for b, tok in read:
        for x, fmt in ((b, AUTH_ITEM), (tok, ITEM)):
            if x is not None and d(x) not in listed and x not in (ins, grant, terms[tk]):
                if special.get(x) != "uncite":            # ab18: listed, not cited
                    t.cite(x, OTHER_FORMAT if special.get(x) == "format" else fmt)
                listed.append(d(x))
    lst = P["example-assessor"].sign({"type": "item_list", "items": listed})
    inputs["items"] = {"evidence": t.cite(lst, AUTH_ITEM)}
    rec = {"v": "verdict-record/2", "kind": "check-run", "key": issuer_key("sencor/examples/agent-authority-01/" + name),
           "version": 1, "supersedes": None, "writer": "example-assessor",
           "actor": {"type": "system", "id": "agent-authority-01-example-builder", "model": "none", "model_version": "0"},
           "act_time": now(), "evidence": t.entries,
           "check": {"rule": RULE_00 if var.get("rule_name") == "00" else rule_names[which], "inputs": dict(sorted(inputs.items())), "result": stated},
           "body": {"claim": {"text": CLAIM[which]}}, "not_checked": []}
    rb = canonical(rec)
    rt = stamp(rb)                            # the record's own upper time bound, from the same witness
    return t, rb, rt


def main():
    anchors = {"note": "Trust anchors of this example's checker. time_stamp_roots: the root a witness token must "
                       "chain to, copied from the operating system's trust store. Parties are named by the keys in "
                       "the items (draft Section 3.1), so no party key is listed here. The test parties' private keys "
                       "were held in memory by build.py and never written. No time-stamp authority here is a party.",
               "time_stamp_roots": {"DigiCert Trusted Root G4": open(ROOT_PEM).read()}}
    with open(os.path.join(HERE, "held", "agent_authority_anchors.json"), "w") as f:
        json.dump(anchors, f, indent=1, sort_keys=True)
        f.write("\n")
    A = _AA
    rule_names = {"auth": A.RULE_AUTH, "acts": A.RULE_ACTS}
    flat = " ".join(TEXT.split())
    for name, c in CASES.items():             # every case's sentence must be in the text it is built for
        if " ".join(c[5].split()) not in flat:
            sys.exit("decided_by of %s is not in the text: %r" % (name, c[5]))
    terms = {k: P["example-bank"].sign({"type": "terms", "effective_on": k,
                                        "text": {"issue": "A revocation takes effect when the customer issues it.",
                                                 "notice": "The customer stays responsible for an agent's requests "
                                                           "until the bank is notified of the revocation."}[k]})
             for k in ("issue", "notice")}
    commit = P["example-rail"].sign({"type": "commit_rule", "act": "payment",
                                     "point_of_no_return": "the payer's bank has accepted the payment order and "
                                                           "passed it to the rail; it can no longer be revoked"})
    os.makedirs(os.path.join(HERE, "cases"), exist_ok=True)
    only = sys.argv[2:]
    for name, (situation, tk, which, stated, result, sentence, sec, role, var) in CASES.items():
        if only and name not in only:
            continue
        t, rb, rt = run_case(name, terms, commit, rule_names)
        utb = A.rfc3339(A.parse_token(rt)["gentime"])
        same = stated == result
        state, named = ("released", "PASS") if same else ("refused", "FAIL at step 3")
        if result is None:                    # the checker cannot run the rule: it does not hold the rule or an item
            state, named = "held", "NOT RUN at step 3"
        if result == "not run at step 2":     # step 2 does not rely on an item the rule reads (ab19)
            state, named, result = "held", "NOT RUN at step 2", None
        v = {"name": name, "material": "built: test parties; each event made in the order stated and stamped by "
                                       "an outside time-stamp authority when made, except where the case says not",
             "description": situation, "section": SEC + sec, "decided_by": sentence,
             "authority_draft_text_sha256": A.SOURCE["text_sha256"],
             "record_b64": base64.b64encode(rb).decode(),
             "record_time_stamp_token_b64": base64.b64encode(rt).decode(),
             "evidence_items": [{"b64": base64.b64encode(x).decode()} for x in t.items],
             "policy": POL, "upper_time_bound": utb,
             "expected": {"state": state, "named": named, "result": result, "role": role},
             "hold": HOLD}
        json.dump(v, open(os.path.join(HERE, "cases", name + ".json"), "w"), separators=(",", ":"))
        print("built", name, "items", len(t.items), "upper bound", utb, flush=True)


if __name__ == "__main__":
    main()
