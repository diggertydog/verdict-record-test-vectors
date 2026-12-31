"""Held by the checker: the test-only rule and evidence formats these vectors define.

Source: README.md of this repository, sections "Test-only evidence formats" and "Test-only rule", and
proposals/README.md for the three proposal formats. These are not part of draft-wright-verdict-record-02; a checker
holds them only to run these vectors (-02 lines 367-369: the rule specifications a checker holds are its own input).
"""

SOURCE = {"url": "https://github.com/diggertydog/verdict-record-test-vectors/blob/checker-to-02/README.md",
          "sections": ["Test-only evidence formats", "Test-only rule"],
          "also": "proposals/README.md (provider-attestation, inference-proof)"}


class AtLeast:
    """urn:example:verdict-record:rule:at-least. check.inputs has exactly the members value and min, each resolved
    as Section 2.2 of -02 says (a member of body, or an evidence binding). Both must be integers, otherwise the input
    is of the wrong type, a FAIL of step 3. The result is "pass" when value >= min, else "fail".
    How it reads a number (-04 Section 4.3): as the exact integer written, of any size. 9007199254740993 is read as
    itself, not as the nearest binary64 value (g49)."""
    NAME = "urn:example:verdict-record:rule:at-least"
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        if names != ["min", "value"]:
            return ["the rule's inputs are exactly value and min"]
        return ["input %s is not an integer" % n for n in names
                if n in values and not (isinstance(values[n], int) and not isinstance(values[n], bool))]

    @staticmethod
    def rerun(values, ctx):
        return "pass" if values["value"] >= values["min"] else "fail"


class Equals:
    """urn:example:verdict-record:rule:equals (added for -02). check.inputs has exactly the members a and b, each
    resolved as Section 2.2 of -02 says; any JSON value. The result is "equal" when the two values are equal as JSON
    values, else "different". It lets a vector bind an input to an item's digest (no pointer), which is a string."""
    NAME = "urn:example:verdict-record:rule:equals"
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        return [] if names == ["a", "b"] else ["the rule's inputs are exactly a and b"]

    @staticmethod
    def rerun(values, ctx):
        # "equal as JSON values", as -03 Section 4.3 defines equality (numbers by mathematical value).
        import decimal

        def num(x):
            return isinstance(x, (int, float, decimal.Decimal)) and not isinstance(x, bool)

        def eq(a, b):
            if num(a) and num(b):
                return decimal.Decimal(str(a)) == decimal.Decimal(str(b))
            if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
                return a is b
            if isinstance(a, str) and isinstance(b, str):
                return a == b
            if isinstance(a, list) and isinstance(b, list):
                return len(a) == len(b) and all(eq(x, y) for x, y in zip(a, b))
            if isinstance(a, dict) and isinstance(b, dict):
                return set(a) == set(b) and all(eq(a[k], b[k]) for k in a)
            return False
        return "equal" if eq(values["a"], values["b"]) else "different"


def _number(x):
    import decimal
    return isinstance(x, (int, float, decimal.Decimal)) and not isinstance(x, bool)


class AtLeastBinary64:
    """urn:example:verdict-record:rule:at-least-binary64 (added for -04). check.inputs has exactly the members value
    and min; each must be a JSON number, otherwise the input is of the wrong type, a FAIL of step 3. How it reads a
    number (-04 Section 4.3): as the nearest IEEE 754 binary64 value, rounding to even, as many JSON parsers do
    (RFC 8259 Section 6). 9007199254740993 and 9007199254740992 are then the same value (g50). The result is "pass"
    when value >= min so read, else "fail"."""
    NAME = "urn:example:verdict-record:rule:at-least-binary64"
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        if names != ["min", "value"]:
            return ["the rule's inputs are exactly value and min"]
        return ["input %s is not a number" % n for n in names if n in values and not _number(values[n])]

    @staticmethod
    def rerun(values, ctx):
        def nearest(x):                      # beyond the largest binary64 value, the nearest value is an infinity
            try:
                return float(x)
            except OverflowError:
                return float("inf") if x > 0 else float("-inf")
        return "pass" if nearest(values["value"]) >= nearest(values["min"]) else "fail"


class AtLeastFromBytes:
    """urn:example:verdict-record:rule:at-least-from-bytes (added for -04). check.inputs has exactly the member item,
    bound to an evidence entry with no pointer, so the input is the item's digest (-04 Section 2.2), a string of 64
    lowercase hex digits; otherwise the input is of the wrong type, a FAIL of step 3. The rule reads the held bytes
    with that digest itself (-04 Section 4.3: a rule can take an item's digest and read the held bytes by its own
    stated rules). It parses them as JSON and reads the members n and m as the exact integers written, of any size.
    That is the rule. This program reads at most 4300 digits in one number. A longer number is a limit of the program:
    step 3 is NOT RUN (-07 Section 4.3), and the rule gives no result.
    The result is "pass" when n >= m, "fail" when n < m, and "not-comparable" when the bytes are not a JSON object
    with integer members n and m. The checker's own reading of numbers takes no part (g51). Where the item has one
    member name twice, the last one counts. at-least-from-bytes:v2 (held/rules_07.py) refuses that reading."""
    NAME = "urn:example:verdict-record:rule:at-least-from-bytes"
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        import re
        if names != ["item"]:
            return ["the rule's input is exactly item"]
        v = values.get("item")
        if "item" in values and not (isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)):
            return ["input item is not a digest"]
        return []

    @staticmethod
    def rerun(values, ctx):
        import json
        import re
        b = ctx["items"][values["item"]]["bytes"]
        if re.search(rb"[0-9]{4301}", b):        # -07 Section 4.3: a limit of this software is not a fault of the item
            raise OverflowError("the item holds a number of more than 4300 digits")
        try:
            o = json.loads(b.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return "not-comparable"
        if not (isinstance(o, dict) and all(isinstance(o.get(k), int) and not isinstance(o.get(k), bool)
                                            for k in ("n", "m"))):
            return "not-comparable"
        return "pass" if o["n"] >= o["m"] else "fail"


class TestFormat:
    def __init__(self, name, met, note):
        self.NAME, self._met, self._note = name, met, note

    @staticmethod
    def parses(b, ctx):
        # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. Every byte string is an item of a test-only format, so no item fails to parse.
        return True

    def check_item(self, b, ctx):
        return (self._met, None if self._met else self._note, None)


RULES = (AtLeast, Equals, AtLeastBinary64, AtLeastFromBytes)
FORMATS = (
    TestFormat("urn:example:verdict-record:format:opaque", True, ""),
    TestFormat("urn:example:verdict-record:format:never-verifies", False, "this test format's rules are never met"),
    TestFormat("urn:example:verdict-record:format:provider-attestation", True, ""),
    TestFormat("urn:example:verdict-record:format:inference-proof", True, ""),
)
