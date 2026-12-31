"""Held by the checker: the test-only rules and the one format added for draft-wright-verdict-record-07.

Source: README.md of this repository, section "Test-only rules added for -07". Each rule states its inputs and their JSON
types, how it reads a number, the position of each input relative to the act, the results that it can give, and what a
result does not say, as Section 4.3 asks. No rule here is a model for a real case.
"""
import decimal
import hashlib
import json
import os
import re

R = "urn:example:verdict-record:rule:"
SOURCE = {"url": "README.md of this repository", "sections": ["Test-only rules added for -07"]}
DIGEST = re.compile(r"[0-9a-f]{64}")
HERE = os.path.dirname(os.path.abspath(__file__))


def _once(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("member %s twice" % k)
        out[k] = v
    return out


class Limit(Exception):
    """A limit of this software. The checker then gives step 3 NOT RUN (Section 4.3)."""


def _digits(s):
    if len(s) > 4300:
        raise Limit("an integer of %d digits" % len(s))
    return int(s)


def _constant(s):
    raise ValueError("%s is not JSON" % s)


def _surrogate(o):
    """Does a string or a member name hold a lone surrogate? Section 2.1 of the draft: such text is not strict JSON."""
    todo = [o]
    while todo:
        x = todo.pop()
        if isinstance(x, str) and any("\ud800" <= c <= "\udfff" for c in x):
            return True
        todo += list(x) + list(x.values()) if isinstance(x, dict) else x if isinstance(x, list) else []
    return False


def read(b):
    """The item as strict JSON with each member name once, or None. A number keeps every digit. An item that is nested
    more deeply than this software reads stops the rule at its limit: that is not a fault of the item."""
    try:
        out = json.loads(b.decode("utf-8"), object_pairs_hook=_once, parse_int=_digits, parse_float=decimal.Decimal,
                         parse_constant=_constant)
        return None if _surrogate(out) else out
    except RecursionError:
        raise Limit("the nesting of an item")
    except (UnicodeDecodeError, ValueError):
        return None


def equal(a, b):
    """Two JSON values are equal as Section 4.3 of the draft says: numbers by their mathematical value."""
    num = lambda x: isinstance(x, (int, decimal.Decimal)) and not isinstance(x, bool)
    if num(a) and num(b):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return set(a) == set(b) and all(equal(a[k], b[k]) for k in a)
    return a == b


def obj(ctx, digest):
    o = read(ctx["items"][digest]["bytes"])
    return o if isinstance(o, dict) else {}


def whole(x):
    return isinstance(x, int) and not isinstance(x, bool)


def text(x):
    return isinstance(x, str) and x != ""


def digest(x):
    return isinstance(x, str) and DIGEST.fullmatch(x) is not None


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class Rule:
    RAN = "specification"
    TYPES = {}                                   # input name -> (test, words)

    @classmethod
    def input_problems(cls, values, names):
        if names != sorted(cls.TYPES):
            return ["the rule's inputs are exactly " + ", ".join(sorted(cls.TYPES))]
        return ["input %s is not %s" % (n, cls.TYPES[n][1]) for n in names if n in values and not cls.TYPES[n][0](values[n])]


DG = (digest, "a digest")


class StopsAtItsLimit(Rule):
    """The software of every checker that holds this rule stops at its limit, on every input. So step 3 is NOT RUN."""
    NAME = R + "stops-at-its-limit:v1"
    TYPES = {"item": DG}

    @staticmethod
    def rerun(values, ctx):
        raise Limit("this rule stops at its limit on every input")


class AtLeastFromBytes2(Rule):
    """at-least-from-bytes:v2. As at-least-from-bytes, and an item with one member name twice, at any depth, is not
    comparable."""
    NAME = R + "at-least-from-bytes:v2"
    TYPES = {"item": DG}

    @staticmethod
    def rerun(values, ctx):
        o = obj(ctx, values["item"])
        if not (whole(o.get("n")) and whole(o.get("m"))):
            return "not-comparable"
        return "pass" if o["n"] >= o["m"] else "fail"


class TriesAndFailures(Rule):
    """The outcome of each try, in order. The result gives both counts."""
    NAME = R + "tries-and-failures:v1"
    TYPES = {"tries": (lambda x: isinstance(x, list) and x != [] and all(y in ("pass", "fail") for y in x),
                       "an array of one or more strings \"pass\" or \"fail\"")}

    @staticmethod
    def rerun(values, ctx):
        return {"tries": len(values["tries"]), "failures": values["tries"].count("fail")}


class TestedIsInUse(Rule):
    """Is the model and the prompt that a test covered the one in use?"""
    NAME = R + "tested-is-in-use:v1"
    TYPES = {"tested_model": DG, "tested_prompt": DG, "model_in_use": DG, "prompt_in_use": DG}

    @staticmethod
    def rerun(values, ctx):
        same = values["tested_model"] == values["model_in_use"] and values["tested_prompt"] == values["prompt_in_use"]
        return "holds" if same else "out of date"


class DistinctSources(Rule):
    """How many sources stand behind five documents? Two documents have one source when their member source is equal."""
    NAME = R + "distinct-sources:v1"
    TYPES = {"doc_%d" % i: DG for i in range(1, 6)}

    @staticmethod
    def rerun(values, ctx):
        s = [obj(ctx, values[n]).get("source") for n in sorted(values)]
        if not all(text(x) for x in s):
            return "not comparable"
        return {"documents": len(s), "sources": len(set(s))}


class FactApartFromLaw(Rule):
    """A date is compared with a date. The rule tests no question of law, and its result says so."""
    NAME = R + "fact-apart-from-law:v1"
    DATE = (lambda x: isinstance(x, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", x) is not None,
            "a string of the form YYYY-MM-DD")
    TYPES = {"due_on": DATE, "paid_on": DATE}

    @staticmethod
    def rerun(values, ctx):
        late = values["paid_on"] > values["due_on"]
        return {"fact": "paid after the due date" if late else "paid by the due date", "law": "not tested"}


class StatementsCompared(Rule):
    """Two statements contradict each other only on a member that both have, with values that differ."""
    NAME = R + "statements-compared:v1"
    TYPES = {"a": DG, "b": DG}

    @staticmethod
    def rerun(values, ctx):
        a, b = obj(ctx, values["a"]), obj(ctx, values["b"])
        both = set(a) & set(b)
        if not both:
            return "not comparable"
        return "contradict" if not all(equal(a[k], b[k]) for k in both) else "compatible"


class CriteriaBeforeStart(Rule):
    """The statement that a search starts names the criteria by digest. So the criteria existed before that statement."""
    NAME = R + "criteria-before-start:v1"
    TYPES = {"criteria": DG, "start": DG}

    @staticmethod
    def rerun(values, ctx):
        shown = obj(ctx, values["start"]).get("criteria_sha256") == values["criteria"]
        return "criteria existed before the start was written" if shown else "order not established"


class StatusAsStated(Rule):
    """The status that the item states, and never a status that the software supplies."""
    NAME = R + "status-as-stated:v1"
    TYPES = {"item": DG}

    @staticmethod
    def rerun(values, ctx):
        s = obj(ctx, values["item"]).get("kyc_status")
        return s if text(s) else "not stated"


class ActWithinLimit(Rule):
    """An act above the limit is refused, and the refusal is a result like any other."""
    NAME = R + "act-within-limit:v1"
    TYPES = {"amount_minor": (whole, "an integer"), "limit_minor": (whole, "an integer")}

    @staticmethod
    def rerun(values, ctx):
        return "allowed" if values["amount_minor"] <= values["limit_minor"] else "refused: over the limit"


def terms(o):
    """The member terms of an item: an object with one member or more, each a text, an integer or a list of texts."""
    t = o.get("terms")
    ok = lambda x: text(x) or whole(x) or (isinstance(x, list) and all(text(y) for y in x))
    return t if isinstance(t, dict) and t and all(ok(x) for x in t.values()) else None


def changed(a, b):
    """The names of the terms that only one side has, or whose values are not equal."""
    return sorted(k for k in set(a) | set(b) if k not in a or k not in b or not equal(a[k], b[k]))


class TermsAsApproved(Rule):
    """Every term of an act against every term of its approval. A term that only one of them has is a change."""
    NAME = R + "terms-as-approved:v1"
    TYPES = {"approval": DG, "act": DG}

    @staticmethod
    def rerun(values, ctx):
        p, a = obj(ctx, values["approval"]), obj(ctx, values["act"])
        if a.get("approval_sha256") != values["approval"]:
            return "order not established"
        if terms(p) is None or terms(a) is None:
            return "not comparable"
        return {"changed": changed(terms(p), terms(a))}


class ShownApprovedDone(Rule):
    """What a system prepared and a person was shown, what the person approved, and what was done."""
    NAME = R + "shown-approved-done:v1"
    TYPES = {"shown": DG, "approval": DG, "act": DG}

    @staticmethod
    def rerun(values, ctx):
        s, p, a = (obj(ctx, values[n]) for n in ("shown", "approval", "act"))
        if p.get("shown_sha256") != values["shown"] or a.get("approval_sha256") != values["approval"]:
            return "order not established"
        if None in (terms(s), terms(p), terms(a)):
            return "not comparable"
        return {"shown": terms(s), "changed_by_person": changed(terms(s), terms(p)), "changed_in_act": changed(terms(p), terms(a))}


class ChecksRan(Rule):
    """How many checks a list has, how many of them ran, and how many found a fault."""
    NAME = R + "checks-ran:v1"
    TYPES = {"list": DG}

    @staticmethod
    def rerun(values, ctx):
        got, x = {}, obj(ctx, values["list"]).get("checks")
        if not (isinstance(x, list) and x):
            return "not comparable"
        for e in x:
            if not (isinstance(e, dict) and set(e) == {"id", "outcome"} and text(e["id"])
                    and e["outcome"] in ("no fault", "fault", "not run")) or got.setdefault(e["id"], e["outcome"]) != e["outcome"]:
                return "not comparable"
        ran = [o for o in got.values() if o != "not run"]
        return {"checks": len(got), "ran": len(ran), "faults": ran.count("fault")}


def merkle(leaves):
    """The Merkle Tree Hash of RFC 9162 Section 2.1.1."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + merkle(leaves[:k]) + merkle(leaves[k:])).digest()


class MerkleRoot(Rule):
    """Is this the root of the RFC 9162 tree over these leaves?"""
    NAME = R + "merkle-root-rfc9162:v1"
    TYPES = {"leaves": (lambda x: isinstance(x, list) and all(isinstance(y, str) for y in x), "an array of strings"),
             "root": DG}

    @staticmethod
    def rerun(values, ctx):
        got = merkle([x.encode("utf-8") for x in values["leaves"]]).hex()
        return "root matches" if got == values["root"] else "root differs"


class DecisionOnOpenedInput(Rule):
    """One input of a decision is opened, and the others stay hidden behind salted digests."""
    NAME = R + "decision-on-opened-input:v1"
    TYPES = {"decision": DG, "opening": DG, "policy": DG}

    @staticmethod
    def rerun(values, ctx):
        d, o, p = (obj(ctx, values[n]) for n in ("decision", "opening", "policy"))
        hidden = d.get("inputs") if isinstance(d.get("inputs"), dict) else {}
        if not (text(o.get("name")) and digest(o.get("salt")) and whole(o.get("value")) and set(o) == {"name", "salt", "value"}
                and whole(p.get("max")) and p.get("name") == o["name"]):
            return "not comparable"
        if hidden.get(o["name"]) != hashlib.sha256(canon(o)).hexdigest():
            return "the opened value is not the one decided on"
        if d.get("policy_sha256") != values["policy"]:
            return "the decision names another policy"
        want = "declined" if o["value"] > p["max"] else "accepted"
        return "the decision follows the policy" if d.get("decision") == want else "the decision does not follow the policy"


class ParsesAsJson(Rule):
    """Do the held bytes parse as strict JSON? The item is cited as plain bytes, so step 2 does not FAIL on it."""
    NAME = R + "parses-as-json:v1"
    TYPES = {"item": DG}

    @staticmethod
    def rerun(values, ctx):
        return "does not parse" if read(ctx["items"][values["item"]]["bytes"]) is None else "parses"


def _limit_implementation(fn):
    p = os.path.join(HERE, "impl", fn)
    b = open(p, "rb").read()
    ns = {}
    exec(compile(b, p, "exec"), ns)              # noqa: S102  a file of this repository, bound by its digest

    class Bound(ActWithinLimit):
        """The limit is a constant of the implementation. The rule name binds the digest of the whole source."""
        NAME = R + "act-within-fixed-limit;sha256=" + hashlib.sha256(b).hexdigest()
        RAN = "implementation"
        IMPLEMENTATION = {"source": "held/impl/" + fn, "source_sha256": hashlib.sha256(b).hexdigest()}
        TYPES = {"amount_minor": (whole, "an integer")}

        @staticmethod
        def rerun(values, ctx):
            return ns["decide"](values["amount_minor"])
    return Bound


class OctetStream:
    """The media type application/octet-stream: every byte string is an item of it."""
    NAME = "application/octet-stream"

    @staticmethod
    def parses(b, ctx):
        return True

    @staticmethod
    def check_item(b, ctx):
        return (True, None, None)


RULES = (StopsAtItsLimit, AtLeastFromBytes2, TriesAndFailures, TestedIsInUse, DistinctSources, FactApartFromLaw,
         StatementsCompared, CriteriaBeforeStart, StatusAsStated, ActWithinLimit, MerkleRoot, DecisionOnOpenedInput,
         TermsAsApproved, ShownApprovedDone, ChecksRan, ParsesAsJson, _limit_implementation("fixed_limit-1000000.py"))
FORMATS = (OctetStream,)
