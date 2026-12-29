"""Test-only rule response-closes-attempt, version 1. Specification: README.md, "The rule"."""
NAME = "urn:example:verdict-record:rule:response-closes-attempt:v1"
INPUTS = ["attempts", "current", "response"]


def evaluate(attempts, current, response):
    ids = [a.get("id") if isinstance(a, dict) else None for a in attempts]
    readable = (
        all(isinstance(i, str) for i in ids) and len(set(ids)) == len(ids) and current in ids
        and all(isinstance(a.get("request_sha256"), str) for a in attempts)
        and isinstance(response.get("request_sha256"), str)
        and ("attempt" not in response or isinstance(response["attempt"], str)))
    if not readable:
        return "inputs_not_comparable"
    matches = [a["id"] for a in attempts if a["request_sha256"] == response["request_sha256"]
               and ("attempt" not in response or a["id"] == response["attempt"])]
    if not matches:
        return "no_matching_attempt"
    if len(matches) > 1:
        return "not_determined"
    return "current_attempt" if matches[0] == current else "earlier_attempt"


class ResponseClosesAttempt:
    NAME = NAME

    @staticmethod
    def input_problems(values, names):
        if names != INPUTS:
            return ["the rule's inputs are exactly attempts, current and response"]
        types = {"attempts": list, "current": str, "response": dict}
        return ["input %s is of the wrong JSON type" % n for n in names
                if n in values and not isinstance(values[n], types[n])]

    @staticmethod
    def rerun(values, ctx):
        return evaluate(values["attempts"], values["current"], values["response"])


RULES = (ResponseClosesAttempt,)
