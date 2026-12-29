"""Held module for the public checker of draft-wright-verdict-record (vrcheck.py): the rule and the formats that
Sencor's own records of its own change decisions use (own-verdicts-as-verdict-records leg, 29 Nov 2026).

A checker holds rule specifications as its own inputs, never from the record or the issuer (-02 lines 367-369).
This file is the issuer's reference implementation of the rule specification below; a checker that wants to hold
the rule without the issuer's code writes its own from this docstring. RAN says which of the two this is
(-04 Section 1.3).

RULE urn:sencor:rule:landing-gate:1
  Inputs (all bound to evidence; the policy may read inputs from evidence only):
    diff      evidence entry with no pointer: the SHA-256 of the diff bytes the landing judged.
    commit    evidence entry with no pointer: the digest of the raw git commit object of the commit main moves to
              (the bytes `git cat-file commit <id>` prints). The rule reads the held bytes itself.
    decision  evidence entry with pointer "": the gate's own account of the move, a JSON object with at least
              old, new, verdict (ADMITTED | REFUSED | BYPASSED), basis (the evidence name the gate gave), and,
              for an admission, zone1_mode, observation_source, steps_named, check_steps_total.
    admission optional; evidence entry with pointer "": the admission record (a verdict record) the landing
              rests on, when its basis is zone1.
  Result: {"verdict": V, "evidence": B, "commit": C}, where C is the git commit id computed from the commit
  object bytes (SHA-1 of "commit <length>\\0" followed by the bytes), and V and B are worked out in this order:
    1. If decision.new is not C, the result is REFUSED with basis input_mismatch.
    2. If decision.verdict is BYPASSED or REFUSED, the result repeats decision.verdict and decision.basis, with
       one exception: a REFUSED with basis none whose admission record names gate fail, or names another
       artifact than the diff held, is worked out from that record (a refusal the bytes show).
       Otherwise these are CARRIED: the rule cannot show from the bytes what the gate read in the store.
    3. For ADMITTED with basis zone1 and zone1_mode whole: the admission record must be present, its
       check.result.gate must be "pass", and its check.result.artifact_sha256 must equal the diff input.
       Otherwise the result is REFUSED with basis none. Any other admitted basis is CARRIED.
    4. For ADMITTED with observation_source trailer and steps_named 1: the commit message (the bytes after the
       first empty line of the commit object) must carry Closing-Observation trailer text of 20 characters or
       more (all such trailers joined by " | "), else REFUSED unnamed; and, where check_steps_total is 1, at
       least one Closing-Check trailer, else REFUSED uncheckable.
    5. Otherwise the result is ADMITTED with decision.basis.
  What the rule never shows: the critic's reading of each closing check, and the gate's store reads (safety
  floor, declared mechanisms, four proofs, migration numbers, standing set, root route, carried-forward tests,
  machinery classification, signatures, change classes). Those enter as the issuer's statement, and the rule
  detail lists them as carried.

FORMATS
  urn:sencor:format:git-diff:1            any bytes (the output of git diff); no further rule.
  urn:sencor:format:git-commit-object:1   the bytes of a git commit object: a header block that starts with
                                           "tree <40 hex>" and ends at the first empty line.
  urn:sencor:format:landing-decision:1    a JSON object with the members old, new, verdict and basis.
  urn:sencor:format:store-claim:1         a JSON object: a claim of Sencor's store as the gate read it.
  urn:sencor:format:store-answer:1        a JSON object: an answer of a store function as the gate read it.
  None of these formats carries its own time, so none gives an upper time bound.
"""
import hashlib
import json
import re

SOURCE = {"url": None,
          "path": "ops/verdict_emit_held/sencor_own_decisions_v1.py in Sencor's workspace repository",
          "note": ("Sencor's reference implementation of urn:sencor:rule:landing-gate:1 and its formats. NOT published at "
                   "a public location: the workspace repository has no public remote, so a checker receives this file "
                   "with the records it checks, and its SHA-256 is what binds it.")}

_HEX64 = re.compile(r"[0-9a-f]{64}")


def _commit_id(b):
    return hashlib.sha1(b"commit %d\x00" % len(b) + b).hexdigest()


def _message(b):
    parts = b.split(b"\n\n", 1)
    return parts[1].decode("utf-8", "replace") if len(parts) == 2 else ""


class LandingGate:
    NAME = "urn:sencor:rule:landing-gate:1"
    RAN = "released implementation"
    IMPLEMENTATION = {"module": "sencor_own_decisions_v1.py", "version": 1}

    @staticmethod
    def input_problems(values, names):
        if names not in (["commit", "decision", "diff"], ["admission", "commit", "decision", "diff"]):
            return ["the rule's inputs are diff, commit, decision and, optionally, admission"]
        out = []
        for n in ("diff", "commit"):
            if n in values and not (isinstance(values[n], str) and _HEX64.fullmatch(values[n])):
                out.append("input %s is not a digest" % n)
        if "decision" in values and not isinstance(values["decision"], dict):
            out.append("input decision is not an object")
        if "admission" in values and not isinstance(values["admission"], dict):
            out.append("input admission is not an object")
        return out

    @staticmethod
    def rerun(values, ctx):
        cb = ctx["items"][values["commit"]]["bytes"]
        cid = _commit_id(cb)
        dec, adm = values["decision"], values.get("admission")
        shown, carried = ["the commit id, from the commit object bytes"], []

        def out(v, b):
            ctx["rule_detail"] = {"shown_from_bytes": shown, "carried_as_issuer_statement": carried}
            return {"verdict": v, "evidence": b, "commit": cid}

        if dec.get("new") != cid:
            return out("REFUSED", "input_mismatch")
        verdict, basis = dec.get("verdict"), dec.get("basis")
        res = ((adm or {}).get("check") or {}).get("result") or {}
        if verdict in ("BYPASSED", "REFUSED"):
            if verdict == "REFUSED" and basis == "none" and adm is not None:
                if res.get("gate") != "pass" or res.get("artifact_sha256") != values["diff"]:
                    shown.append("the admission record does not admit the diff held")
                    return out("REFUSED", "none")
            carried.append("the gate's reason for %s (%s)" % (verdict, basis))
            return out(verdict, basis)
        if verdict != "ADMITTED":
            return out("REFUSED", "input_mismatch")
        if basis == "zone1" and dec.get("zone1_mode") == "whole":
            if adm is None or res.get("gate") != "pass" or res.get("artifact_sha256") != values["diff"]:
                return out("REFUSED", "none")
            shown.append("the admission record names gate pass over the diff held")
        else:
            carried.append("the admission arm %s (mode %s)" % (basis, dec.get("zone1_mode")))
        if dec.get("observation_source") == "trailer" and dec.get("steps_named") == 1:
            msg = _message(cb)
            obs = " | ".join(m.strip() for m in re.findall(r"^Closing-Observation:\s*(.+?)\s*$", msg, re.M | re.I)).strip()
            if len(obs) < 20:
                return out("REFUSED", "unnamed")
            shown.append("the Closing-Observation trailer, from the commit message bytes")
            if dec.get("check_steps_total") == 1:
                if not re.findall(r"^Closing-Check:\s*(.+?)\s*$", msg, re.M | re.I):
                    return out("REFUSED", "uncheckable")
                shown.append("a Closing-Check trailer, from the commit message bytes")
        else:
            carried.append("the closing observation (source %s)" % dec.get("observation_source"))
        carried.append("the critic's reading of each closing check, and the gate's store reads")
        return out("ADMITTED", basis)


class _Format:
    def __init__(self, name, parse):
        self.NAME, self._parse = name, parse

    def parses(self, b, ctx):
        return self._parse(b)

    def check_item(self, b, ctx):
        ok = self._parse(b)
        return (ok, None if ok else "the bytes are not an item of %s" % self.NAME, None)


def _json_object(b, need=()):
    try:
        o = json.loads(b.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    return isinstance(o, dict) and all(k in o for k in need)


def _commit_object(b):
    head = b.split(b"\n\n", 1)[0]
    return re.match(rb"tree [0-9a-f]{40}\n", head) is not None


RULES = (LandingGate,)
FORMATS = (
    _Format("urn:sencor:format:git-diff:1", lambda b: True),
    _Format("urn:sencor:format:git-commit-object:1", _commit_object),
    _Format("urn:sencor:format:landing-decision:1", lambda b: _json_object(b, ("old", "new", "verdict", "basis"))),
    _Format("urn:sencor:format:store-claim:1", _json_object),
    _Format("urn:sencor:format:store-answer:1", _json_object),
)
