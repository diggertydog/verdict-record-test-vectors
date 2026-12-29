"""Held by the checker for the effective-authority example only: Sencor's reading of the two revocation cases that
Sankarshan Mukhopadhyay suggested on 2 Dec 2026 (examples/effective-authority/README.md states them).

His words decide. This module is OUR reading of them, for this example; it is not a rule of any draft. Appendix A.2's
rule (held/appendix_a2_rule.py) establishes only that the child hop links to the parent hop and narrows its scopes.
This rule asks a separate question: was the chain from the authority source still in force when the child acted?

The model, from his email: an organisational authority source grants to the parent; the parent grants to the child.
The source of authority state is the one named below (AUTHORITY_SOURCE). The rule considers one change
to that state: the revocation that the record's inputs name. An independent time
authority (TIME_AUTHORITY) bounds when the revocation statement existed. All times are integer seconds since
1970-01-01T00:00:00Z, as the A.2 hops write them.

Result:
  "not_effective"  the action is not within the child's grant (digest, scope or interval), or the source revoked the
                   parent's grant with an effective time at or before the action AND the independent time bound shows
                   the revocation existed at or before the action;
  "effective"      the action is within both grants, and the named revocation is not one by the source of the parent's
                   grant that took effect at or before the action;
  "indeterminate"  the source states an effective time at or before the action, but no independent bound shows the
                   revocation existed by then, so the evidence cannot order the revocation against the action.

What this rule does not establish: who bears responsibility (a further finding under a policy or legal framework);
whether the source was entitled to grant the parent's scope (the source is taken as the root); and whether the cited
evidence holds every revocation the source made. The formats below parse JSON only and check no signature.
"""
import json
import re

SOURCE = {"url": "examples/effective-authority/README.md (Sankarshan Mukhopadhyay, email of 2 Dec 2026)",
          "note": "test-only rule and formats for the effective-authority example; Sencor's reading"}
F_REV = "urn:example:effective-authority:revocation:v1"
F_ACT = "urn:example:effective-authority:action:v1"
F_TIME = "urn:example:effective-authority:independent-time-bound:v1"
RULE = "urn:example:effective-authority:rule:chain-in-force-at-action:v1"
AUTHORITY_SOURCE = "urn:example:org:authority-source"
TIME_AUTHORITY = "urn:example:independent-time-authority"
HEX = re.compile(r"(?:[0-9A-Fa-f]{2})+")


def _obj(b):
    try:
        d = json.loads(b)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def _format(name):
    class F:
        NAME = name

        @staticmethod
        def parses(b, ctx):
            return _obj(b) is not None

        @staticmethod
        def check_item(b, ctx):
            ok = _obj(b) is not None
            return ok, None if ok else "not a JSON object", None
    F.__name__ = name.rsplit(":", 2)[-2].replace("-", "_")
    return F


def _same_digest(a, b):
    """A digest is compared as the bytes it names, not as text (-04 Section 2.1)."""
    ra = bytes.fromhex(a) if isinstance(a, str) and HEX.fullmatch(a) else None
    rb = bytes.fromhex(b) if isinstance(b, str) and HEX.fullmatch(b) else None
    return ra is not None and ra == rb


class ChainInForceAtAction:
    NAME = RULE
    INPUTS = sorted(["action_authorised_by", "action_scope", "action_time", "child_digest", "child_expires_at",
                     "child_issued_at", "child_scopes", "parent_digest", "parent_expires_at", "parent_issued_at",
                     "revocation_digest", "revocation_effective_at", "revocation_issuer", "revocation_revokes",
                     "time_bound_authority", "time_bound_not_after", "time_bound_subject"])
    STRINGS = ("action_authorised_by", "action_scope", "child_digest", "parent_digest", "revocation_digest",
               "revocation_issuer", "revocation_revokes", "time_bound_authority", "time_bound_subject")
    TIMES = ("action_time", "child_expires_at", "child_issued_at", "parent_expires_at", "parent_issued_at",
             "revocation_effective_at", "time_bound_not_after")

    @classmethod
    def input_problems(cls, v, names):
        if names != cls.INPUTS:
            return ["the rule's inputs are exactly " + ", ".join(cls.INPUTS)]
        out = []
        for n in cls.STRINGS:
            if n in v and not isinstance(v[n], str):
                out.append("input %s is not a string" % n)
        for n in cls.TIMES:
            if n in v and not (isinstance(v[n], int) and not isinstance(v[n], bool)):
                out.append("input %s is not an integer time" % n)
        if "child_scopes" in v and not (isinstance(v["child_scopes"], list)
                                        and all(isinstance(x, str) for x in v["child_scopes"])):
            out.append("input child_scopes is not an array of strings")
        return out

    @staticmethod
    def rerun(v, ctx):
        t = v["action_time"]
        if not _same_digest(v["action_authorised_by"], v["child_digest"]) or v["action_scope"] not in v["child_scopes"]:
            return "not_effective"
        if not (v["parent_issued_at"] <= t < v["parent_expires_at"] and v["child_issued_at"] <= t < v["child_expires_at"]):
            return "not_effective"
        revokes_parent = (v["revocation_issuer"] == AUTHORITY_SOURCE
                          and _same_digest(v["revocation_revokes"], v["parent_digest"]))
        if not revokes_parent or v["revocation_effective_at"] > t:
            return "effective"
        bounded = (v["time_bound_authority"] == TIME_AUTHORITY
                   and _same_digest(v["time_bound_subject"], v["revocation_digest"]))
        if bounded and v["time_bound_not_after"] <= t:
            return "not_effective"
        return "indeterminate"


RULES = (ChainInForceAtAction,)
FORMATS = (_format(F_REV), _format(F_ACT), _format(F_TIME))
