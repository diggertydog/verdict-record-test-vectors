"""Held by the checker: the test-only rule as-approved-ordered (added for -06, g86-g89).

Source: README.md of this repository, section "Test-only rules", rule as-approved-ordered:v1. It applies -06 Section
4.3: a rule specification states, for each input bound to an evidence item, the position relative to the act from
which that input must come, and the rule reads the order of its inputs only from the evidence. The case is Jameel
Ahmed Siddiqui's (note 3 on -05, 7 Dec 2026): the refund example of Section 1.1, where nothing in the evidence shows
that the approval came before the execution receipt.
"""
import json
import re

SOURCE = {"url": "README.md of this repository", "sections": ["Test-only rules"],
          "rule": "urn:example:verdict-record:rule:as-approved-ordered:v1"}

DIGEST = re.compile(r"[0-9a-f]{64}")


def _obj(b):
    if re.search(rb"[0-9]{4301}", b):            # -07 Section 4.3: a limit of this software is not a fault of the item
        raise OverflowError("an item holds a number of more than 4300 digits")
    try:
        o = json.loads(b.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return o if isinstance(o, dict) else None


def _whole(o, k):
    v = o.get(k)
    return isinstance(v, int) and not isinstance(v, bool)


class AsApprovedOrdered:
    """urn:example:verdict-record:rule:as-approved-ordered:v1. check.inputs has exactly the members approval, receipt
    and outcome, each bound to an evidence entry with no pointer, so each input is an item's digest; otherwise the
    input is of the wrong type, a FAIL of step 3. Positions relative to the act (a payment): approval, before the last
    point at which the payment could still be stopped; receipt, at the commit of the payment; outcome, after its
    effect. The rule reads the held bytes of each item itself.

    Order. When the member approval_sha256 of the receipt is the approval's digest, the approval existed before the
    receipt was written. That is all it shows. Nothing shows when the receipt was written, so it does not show that the
    approval came before the commit. A time that an item states is never read.
    Amounts. amount_minor of the approval and of the outcome, whole numbers in the minor unit of currency (cents for
    EUR), read as the exact integers written; currency, a string compared by code points.
    An amount written with a fraction or an exponent, such as 12000.0, is not a whole number here. Where an item has one
    member name twice, the last one counts.
    Result, the first that applies: "order not established" when the receipt does not show the order; "not comparable"
    when either item lacks a whole-number amount_minor or a currency; else "as approved" when the amounts and the currencies are
    equal; else "not as approved"."""
    NAME = "urn:example:verdict-record:rule:as-approved-ordered:v1"
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        if names != ["approval", "outcome", "receipt"]:
            return ["the rule's inputs are exactly approval, receipt and outcome"]
        return ["input %s is not a digest" % n for n in names
                if n in values and not (isinstance(values[n], str) and DIGEST.fullmatch(values[n]))]

    @staticmethod
    def rerun(values, ctx):
        items = ctx["items"]
        approval = _obj(items[values["approval"]]["bytes"])
        receipt = _obj(items[values["receipt"]]["bytes"])
        outcome = _obj(items[values["outcome"]]["bytes"])
        if receipt is None or receipt.get("approval_sha256") != values["approval"]:
            return "order not established"
        if approval is None or outcome is None or not (_whole(approval, "amount_minor") and
                                                       _whole(outcome, "amount_minor")):
            return "not comparable"
        if not (isinstance(approval.get("currency"), str) and isinstance(outcome.get("currency"), str)):
            return "not comparable"
        same = approval["amount_minor"] == outcome["amount_minor"] and approval["currency"] == outcome["currency"]
        return "as approved" if same else "not as approved"


RULES = (AsApprovedOrdered,)
