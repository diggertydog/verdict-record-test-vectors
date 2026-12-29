"""Held by the checker: the test-only rule delivered-in-time (added for -06, h29-h31).

Source: README.md of this repository, section "Test-only rules", rule delivered-in-time:v1. The case is Takao Sato's
(audit list, 2 Nov 2026): a required receipt that is first missing, and later present but late.
"""
import datetime
import re

SOURCE = {"url": "README.md of this repository", "sections": ["Test-only rules"],
          "rule": "urn:example:verdict-record:rule:delivered-in-time:v1"}
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def is_time(s):
    if not (isinstance(s, str) and TIME.fullmatch(s)):
        return False
    try:
        datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return s[17:19] <= "59"


class DeliveredInTime:
    """urn:example:verdict-record:rule:delivered-in-time:v1. check.inputs has exactly the members deadline and
    received_at, each bound to an evidence entry. deadline is the delivery deadline that the obligation states.
    received_at is the time at which the receiver's own log says that the receipt came, or null where the log
    holds null for the receipt at the cutoff of the log. Each time is a string YYYY-MM-DDThh:mm:ssZ that names a real day
    and a second from 00 to 59; otherwise the input is of the wrong type, a FAIL of step 3. The rule never reads the time at which the receipt says it was issued.
    Result: "missing" when received_at is null; "present but late" when it is after deadline; else "present in time"."""
    NAME = "urn:example:verdict-record:rule:delivered-in-time:v1"
    RAN = "specification"

    @staticmethod
    def input_problems(values, names):
        if names != ["deadline", "received_at"]:
            return ["the rule's inputs are exactly deadline and received_at"]
        return ["input %s is not a time" % n for n in names if n in values and not (
            (n == "received_at" and values[n] is None) or is_time(values[n]))]

    @staticmethod
    def rerun(values, ctx):
        if values["received_at"] is None:
            return "missing"
        return "present but late" if values["received_at"] > values["deadline"] else "present in time"


RULES = (DeliveredInTime,)
