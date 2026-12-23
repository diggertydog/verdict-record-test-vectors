"""Held by the checker: the test-only rule response-closes-attempt (cases lr-01 to lr-06 of Laurent Lemonnier).

Source: contributions/lemonnier-late-response-05/README.md, section "The rule". The specification is Laurent Lemonnier's.
This module is Sencor's own, written after we read his module. It is not his module.
"""
SOURCE = {"url": "contributions/lemonnier-late-response-05/README.md", "sections": ["The rule"],
          "rule": "urn:example:verdict-record:rule:response-closes-attempt:v1"}
TYPES = (("attempts", list), ("current", str), ("response", dict))


def comparable(attempts, current, response):
    """True when each attempt has its own string id and a string digest, current is one of the ids, and the response has a
    string digest and, if it names an attempt, a string there."""
    seen = set()
    for a in attempts:
        if not isinstance(a, dict) or not isinstance(a.get("id"), str) or not isinstance(a.get("request_sha256"), str):
            return False
        if a["id"] in seen:
            return False
        seen.add(a["id"])
    if current not in seen or not isinstance(response.get("request_sha256"), str):
        return False
    return isinstance(response.get("attempt", ""), str)


class ResponseClosesAttempt:
    """urn:example:verdict-record:rule:response-closes-attempt:v1. check.inputs has exactly the members attempts (an
    array), current (a string) and response (an object); another type is a FAIL of step 3. An attempt matches when its
    request digest is that of the response and, where the response names an attempt, its id is that name. Result:
    "inputs_not_comparable" when the inputs cannot be compared; "no_matching_attempt" when none matches;
    "not_determined" when more than one matches; else "current_attempt" or "earlier_attempt"."""
    NAME = SOURCE["rule"]
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        if sorted(names) != [n for n, _ in TYPES]:
            return ["the rule's inputs are exactly attempts, current and response"]
        return ["input %s is of the wrong JSON type" % n for n, t in TYPES if n in values and not isinstance(values[n], t)]

    @staticmethod
    def rerun(values, ctx):
        attempts, current, response = values["attempts"], values["current"], values["response"]
        if not comparable(attempts, current, response):
            return "inputs_not_comparable"
        hit = [a["id"] for a in attempts if a["request_sha256"] == response["request_sha256"]]
        if "attempt" in response:
            hit = [i for i in hit if i == response["attempt"]]
        if len(hit) > 1:
            return "not_determined"
        if not hit:
            return "no_matching_attempt"
        return "current_attempt" if hit[0] == current else "earlier_attempt"


RULES = (ResponseClosesAttempt,)
