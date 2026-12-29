"""Held by the checker for the PRIA V2 example only: two format rules. OUR readings, labelled as ours.

- A COSE_Sign1 statement as registered at ts.isoluce.net: the item is the exact bytes of a CBOR tag 18 holding a
  four-element array (protected bstr, unprotected map, payload bstr or nil, signature bstr). The rule checks the
  structure only. It does not verify the signature: this example asks which bytes a reference digest names, and the
  answer does not depend on who signed. A checker that needs the signature holds a stronger rule.
- Laurent Lemonnier's reference-comparison fixture (records/pria-reference/vectors.json at
  Laurent-Lemonnier/agent-evidence-matrix 45fe4b1e2): a JSON object with statement_sha256, reference_digest and
  cases, each case naming the digest rule a reference uses (or null).
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scitt-composition"))
import cbor  # noqa: E402  (minimal deterministic CBOR, standard library only)

SOURCE = {"url": "https://github.com/Laurent-Lemonnier/agent-evidence-matrix/tree/45fe4b1e2/records/pria-reference",
          "note": "test readings for the PRIA V2 example; the structure check is ours, not the TS operator's"}
HEX64 = set("0123456789abcdef")


class CoseSign1Bytes:
    NAME = "urn:example:sencor:format:cose-sign1-structure:v1"

    @staticmethod
    def parses(b, ctx):
        # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. This format's rules are structure only.
        return CoseSign1Bytes.check_item(b, ctx)[0]

    @staticmethod
    def check_item(b, ctx):
        try:
            t = cbor.loads(b)
        except Exception as x:  # noqa: BLE001
            return False, "not CBOR (%s)" % x, None
        if not isinstance(t, cbor.Tag) or t.tag != 18:
            return False, "not a tagged COSE_Sign1 (tag 18)", None
        v = t.value
        if not (isinstance(v, list) and len(v) == 4 and isinstance(v[0], bytes) and isinstance(v[1], dict)
                and (v[2] is None or isinstance(v[2], bytes)) and isinstance(v[3], bytes)):
            return False, "COSE_Sign1 array is not [bstr, map, bstr / nil, bstr]", None
        return True, None, None


class PriaReferenceFixture:
    NAME = "urn:example:lemonnier:pria-reference-fixture:v1"

    @staticmethod
    def parses(b, ctx):
        # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. This format's rules are structure only.
        return PriaReferenceFixture.check_item(b, ctx)[0]

    @staticmethod
    def check_item(b, ctx):
        try:
            d = json.loads(b)
        except ValueError:
            return False, "not JSON", None
        if not isinstance(d, dict) or not {"statement_sha256", "reference_digest", "cases"} <= set(d):
            return False, "missing statement_sha256, reference_digest or cases", None
        for k in ("statement_sha256", "reference_digest"):
            if not (isinstance(d[k], str) and len(d[k]) == 64 and set(d[k]) <= HEX64):
                return False, "%s is not 64 lowercase hex digits" % k, None
        return True, None, None


FORMATS = (CoseSign1Bytes, PriaReferenceFixture)
