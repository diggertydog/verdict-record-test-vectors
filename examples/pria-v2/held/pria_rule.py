"""Held by the checker for the PRIA V2 example only: the reference-comparison rule, as Laurent Lemonnier's replay
(adapters/pria_reference.py at Laurent-Lemonnier/agent-evidence-matrix 45fe4b1e2) states it, re-implemented here
from his text and run beside his code.

Inputs: statement (the digest of the cited statement bytes, which the checker holds), digest_rule (the rule the
reference names, or null), reference_digest (hex). The rule builds the preimage the named rule defines and compares
SHA-256 of it with the reference digest:
  to-be-signed    the COSE Sig_structure ["Signature1", protected, h'', payload]
  exact-envelope  the exact bytes of the statement
  any other name, or null: no preimage, so the result is "indeterminate"
Result: "match", "mismatch" or "indeterminate". It speaks only about which bytes the reference digest names.
"""
import hashlib, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scitt-composition"))
import cbor  # noqa: E402

SOURCE = {"url": "https://github.com/Laurent-Lemonnier/agent-evidence-matrix/blob/45fe4b1e2/adapters/pria_reference.py",
          "note": "Laurent Lemonnier's PRIA V2 reference-comparison replay, re-implemented from its text"}


class ReferenceDigestRule:
    NAME = "urn:example:lemonnier:rule:reference-names-its-digest-rule:v1"
    INPUTS = ["digest_rule", "reference_digest", "statement"]

    @classmethod
    def input_problems(cls, v, names):
        if names != cls.INPUTS:
            return ["the rule's inputs are exactly " + ", ".join(cls.INPUTS)]
        out = []
        if v.get("digest_rule") is not None and not isinstance(v.get("digest_rule"), str):
            out.append("input digest_rule is not a string or null")
        if not isinstance(v.get("reference_digest"), str):
            out.append("input reference_digest is not a string")
        return out

    @staticmethod
    def rerun(v, ctx):
        raw = ctx["items"][v["statement"]]["bytes"]
        t = cbor.loads(raw).value
        pre = {"to-be-signed": cbor.dumps(["Signature1", t[0], b"", t[2]]), "exact-envelope": raw}.get(v["digest_rule"])
        if pre is None:
            return "indeterminate"
        return "match" if hashlib.sha256(pre).hexdigest() == v["reference_digest"] else "mismatch"


RULES = (ReferenceDigestRule,)
