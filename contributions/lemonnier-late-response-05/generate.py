#!/usr/bin/env python3
"""Writes vectors/ and expected.json. Standard library only; reads nothing; two runs give identical bytes.

The expected answers are written by hand below, from the text of draft-wright-verdict-record-05. No checker is run here.
"""
import base64
import hashlib
import json
import pathlib

OUT = pathlib.Path(__file__).resolve().parent
RULE = "urn:example:verdict-record:rule:response-closes-attempt:v1"
OPAQUE = "urn:example:verdict-record:format:opaque"
POLICY = {"judgement_kinds": ["model-decision"], "formats": [OPAQUE, "verdict-record/1"], "citation_depth": 2}
SECTION = "draft-wright-verdict-record-05 Section "


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


R = sha(b'{"amount":"120.00","operation":"refund","order":"8812"}')
S = sha(b'{"amount":"120.00","operation":"refund","order":"8813"}')
ATTEMPTS = {"attempts": [{"id": "T1", "request_sha256": R}, {"id": "T2", "request_sha256": R}], "current": "T2"}


def response(request, attempt=None):
    r = {"outcome": "success", "request_sha256": request}
    return r if attempt is None else {**r, "attempt": attempt}


RELEASED = ("released", "PASS", {"1": "PASS", "2": "PASS", "3": "PASS"})
REFUSED = ("refused", "FAIL at step 3", {"1": "PASS", "2": "PASS", "3": "FAIL"})
HELD = ("held", "NOT RUN at step 2", {"1": "PASS", "2": "NOT RUN", "3": "NOT RUN"})
EQUAL = "The result of the re-run MUST equal check.result as a JSON value."

# name, response, result the record states, response held by the checker, expected, section, description, sentence
CASES = [
    ("lr-01-fresh", response(R, "T2"), "current_attempt", True, RELEASED, "4.3",
     "The response names T2, the current attempt. The rule gives current_attempt, as the record states.", EQUAL),
    ("lr-02-late", response(R, "T1"), "earlier_attempt", True, RELEASED, "4.3",
     "Same request bytes; the response names T1. The success is evidence about the earlier attempt, not T2.", EQUAL),
    ("lr-03-unbound-declined", response(R), "not_determined", True, RELEASED, "4.3, 5",
     "The response names no attempt and the request digest matches both. The rule declines and the record says so.",
     "A record whose rule declined is released when the re-run also declines."),
    ("lr-04-unbound-claimed", response(R), "current_attempt", True, REFUSED, "4.3",
     "The response of lr-03. The record states that it concerns T2; the re-run declines.",
     EQUAL + " If it does not, step 3 FAILs."),
    ("lr-05-wrong-request", response(S, "T2"), "no_matching_attempt", True, RELEASED, "4.3",
     "The response names T2 with the digest of another request. No attempt matches both.", EQUAL),
    ("lr-06-response-not-held", response(R), "not_determined", False, HELD, "4.1, 4.3",
     "The record of lr-03, byte for byte; the checker does not hold the response.",
     "An input the checker cannot read is not a reason for a rule to decline. It makes step 3 NOT RUN."),
]


def build(name, resp, result, held, section, description, sentence):
    items = [canon(resp), canon(ATTEMPTS)]
    record = canon({
        "act_time": "2026-12-20T10:00:00.000000Z",
        "actor": {"id": "runner-1", "model": "none", "model_version": "0", "type": "system"},
        "body": {"claim": {"text": "This success report concerns the current attempt."}},
        "check": {"rule": RULE, "result": result, "inputs": {
            "response": {"evidence": 0, "pointer": ""},
            "attempts": {"evidence": 1, "pointer": "/attempts"},
            "current": {"evidence": 1, "pointer": "/current"}}},
        "evidence": [{"format": OPAQUE, "sha256": sha(b)} for b in items],
        "key": "k-0005", "kind": "check-run", "v": "verdict-record/1", "version": 1, "writer": "issuer.example"})
    return {
        "name": name, "section": SECTION + section, "description": description,
        "record_b64": base64.b64encode(record).decode(), "record_sha256": sha(record),
        "evidence_items": [{"b64": base64.b64encode(b).decode()} for b in (items if held else items[1:])],
        "upper_time_bound": "2026-12-20T12:00:00.000000Z",
        "policy": POLICY, "policy_sha256": sha(canon(POLICY)), "decided_by": sentence}


def dump(path, x):
    path.write_text(json.dumps(x, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    (OUT / "vectors").mkdir(exist_ok=True)
    answers = {}
    for name, resp, result, held, (state, named, steps), section, description, sentence in CASES:
        dump(OUT / "vectors" / (name + ".json"), build(name, resp, result, held, section, description, sentence))
        answers[name] = {"state": state, "named": named, "steps": steps}
    dump(OUT / "expected.json", {"fields": ["state", "named", "steps"], "answers": answers})
    print(len(CASES), "vectors")
