"""Held by the checker: two test-only rules for draft-wright-verdict-record-06 Sections 1.3, 4.4 and 5 (18 Dec 2026). They let the vectors d06 to d10 show that a rule result is not a state.

Source: README.md of this repository, section "Test-only rules". Not part of any draft.
"""

SOURCE = {"url": "README.md of this repository", "sections": ["Test-only rules"]}

OUTCOMES = ("complies", "breaks-law", "breaks-policy", "evidence-missing", "question-open")


class MerchantCase:
    """urn:example:verdict-record:rule:merchant-case:v1. check.inputs has exactly the member case, bound to an
    evidence entry with the pointer "", so the input is the whole parsed item. The item is an object with the members
    law ("kept", "broken" or "open"), policy ("kept" or "broken"), owed and cited (arrays of strings: the records the
    case owes, and the records the verdict record cites). Any other shape is an input of the wrong type, a FAIL of
    step 3. The result is the first of these that holds: "evidence-missing" when owed names a record that cited does
    not; "breaks-law" when law is "broken"; "breaks-policy" when policy is "broken"; "question-open" when law is
    "open"; else "complies". These are the five outcomes of the merchant case of -06 Section 5."""
    NAME = "urn:example:verdict-record:rule:merchant-case:v1"
    RAN = "specification"

    @staticmethod
    def _ok(c):
        return (isinstance(c, dict) and set(c) == {"law", "policy", "owed", "cited"}
                and c["law"] in ("kept", "broken", "open") and c["policy"] in ("kept", "broken")
                and all(isinstance(c[k], list) and all(isinstance(s, str) for s in c[k]) for k in ("owed", "cited")))

    @staticmethod
    def input_problems(values, names):
        if names != ["case"]:
            return ["the rule's input is exactly case"]
        if "case" in values and not MerchantCase._ok(values["case"]):
            return ["input case is not a merchant case object"]
        return []

    @staticmethod
    def rerun(values, ctx):
        c = values["case"]
        if set(c["owed"]) - set(c["cited"]):
            return "evidence-missing"
        if c["law"] == "broken":
            return "breaks-law"
        if c["policy"] == "broken":
            return "breaks-policy"
        if c["law"] == "open":
            return "question-open"
        return "complies"


class Echo:
    """urn:example:verdict-record:rule:echo:v1. check.inputs has exactly the member value, a string. The result is
    that string. It exists to give a rule result that is spelled like a state (d10)."""
    NAME = "urn:example:verdict-record:rule:echo:v1"
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        if names != ["value"]:
            return ["the rule's input is exactly value"]
        if "value" in values and not isinstance(values["value"], str):
            return ["input value is not a string"]
        return []

    @staticmethod
    def rerun(values, ctx):
        return values["value"]


RULES = (MerchantCase, Echo)
