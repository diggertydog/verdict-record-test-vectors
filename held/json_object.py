"""Held by our checker for the blind cases of -07: the test-only format json-object:v1, as blind-07/README.md states it."""
import json
import vrcheck as V
class JsonObject:
    NAME = "urn:example:verdict-record:format:json-object:v1"
    @staticmethod
    def parses(b, ctx):
        try: return isinstance(V.parse_strict_json(b), dict)
        except V.ParseError: return False
    @staticmethod
    def check_item(b, ctx):
        if not JsonObject.parses(b, ctx): return False, "not a strict JSON object", None
        o = V.parse_strict_json(b); return (o.get("ok") is True, None if o.get("ok") is True else "its member ok is not true", None)
SOURCE = {"url": "blind-07/README.md", "sections": ["Formats"]}
RULES = (); FORMATS = (JsonObject,)
