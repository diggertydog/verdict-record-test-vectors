"""Vectors for draft-wright-verdict-record-07, second part: what a rule states and what a result shows (Sections 1.3, 2.2,
4.3 and 5). Run after gen07.py, then seal. The rules are held/rules_07.py; README.md, "Test-only rules added for -07",
specifies them. Every expected answer is written here by hand from that specification and from the sentence named in
decided_by. SAYS holds the sentences that -07 adds for these cases; the draft carries each of them word for word.

h71 to h73 answer three points that a reader raised on g86 to g89.
"""
import hashlib
import os

import gen07 as G
from gen07 import B, C, H, NOTE, OPAQUE, N, P, F, X, entry, item, record, released, steps

T4 = "4.3"
SAYS = {
    "order": (T4, "Where more than one result can apply, the specification states which one the rule gives."),
    "twice": (T4, "A rule that reads the bytes of an item states how it reads a member name that occurs twice."),
    "tries": (T4, "A result that rests on repeated tries gives the number of tries and the number of failures."),
    "in-use": (T4, "A rule can compare the digest of the model or prompt that was tested with the digest of the one in use."),
    "supplies": (T4, "A rule never supplies a value that its input lacks, unless its specification declares a default."),
    "tree": (T4, "A rule that computes the hash of a tree names the construction of the tree."),
    "constant": ("1.3", "The digest then covers each fixed value that the implementation uses, such as a limit."),
    "broken": ("2.2", "An issuer can cite bytes that do not parse with the format application/octet-stream."),
    "salt": ("12", "An issuer can keep an input private with a digest over the value and a random salt."),
    "alias": ("2.2", "Where the issuer knows only an alias of the model, or does not know the effort level, not_checked says so."),
    "source": ("5", "Documents that rest on one source count as one source."),
    "law": ("5", "A result about a fact does not decide a question of law."),
    "contradict": ("5", "Two statements contradict each other only where both state the same member and the values differ."),
    "first": ("5", "Criteria were fixed first only where a later item cites them by digest."),
    "refusal": ("5", "An issuer can record an act that was refused as it records an act that ran."),
}
NUMBER = (T4, "A rule specification MUST state how the rule reads a number in an input.")
TYPE = (T4, "For a rule the checker holds, a different set of inputs, or an input of another JSON type, is a FAIL of this step.")
DECLINE = (T4, "That result is compared with check.result like any other result.")
ORDER = (T4, "The rule reads the order of its inputs only from the evidence.")
OUT = G.OUT = []                              # this file's cases; case() appends to it
M7, REFUND = ["rules_07.py"], ["refund_order.py"]


def over(rule, names, docs, result, **k):
    """A record whose rule takes the digest of each document, in the order of names."""
    return record([entry(d) for d in docs], {n: {"evidence": i} for i, n in enumerate(names)}, rule=rule, result=result,
                  key="k-07" + H(C([rule, result]))[:8], **k), [item(d) for d in docs]


def pair(name, what, says, rule, names, docs, result, ok, hold=M7, wrong=F, **k):
    r, items = over(rule, names, docs, result, **k)
    G.case(name, what, released() if ok else steps(P, P, wrong), r, items, by=says if isinstance(says, tuple) else SAYS[says],
           hold=hold)


# ---------------------------------------------------------------------------- the refund rule: the three missing results
OAR = ["approval", "receipt", "outcome"]


def refund(approved, paid, cites):
    a = C(dict({"approved_by": "person.example", "currency": "EUR", "refund": "r-2"}, **approved))
    r = {"agent": "agent-1", "currency": "EUR", "refund": "r-2"}
    if cites:
        r["approval_sha256"] = H(a)
    return [a, C(r), C(dict({"currency": "EUR", "provider": "psp.example", "refund": "r-2"}, **paid))]


EQUAL = refund({"amount_minor": 12000}, {"amount_minor": 12000}, False)
pair("h71-equal-amounts-order-not-shown", "The approved amount and the paid amount are equal. The receipt does not cite the "
     "approval, so nothing shows the order. The record states \"as approved\", and the re-run gives \"order not "
     "established\": step 3 FAILs.", ORDER, "as-approved-ordered:v1", OAR, EQUAL, "as approved", False, REFUND)
pair("h72-not-comparable", "The receipt cites the approval, and the approval states no amount. The record states \"not "
     "comparable\", and the re-run gives the same: released.", DECLINE, "as-approved-ordered:v1", OAR,
     refund({}, {"amount_minor": 12000}, True), "not comparable", True, REFUND)
pair("h73-two-results-can-apply", "The receipt does not cite the approval, and the approval states no amount. The "
     "specification puts \"order not established\" first, and the record states it: released.", "order",
     "as-approved-ordered:v1", OAR, refund({}, {"amount_minor": 12000}, False), "order not established", True, REFUND)
DOTTED = refund({"amount_minor": 12000}, {"amount_minor": 12000}, True)
DOTTED[2] = DOTTED[2].replace(b"12000", b"12000.0")
pair("h74-amount-written-with-a-fraction", "The paid amount is written 12000.0. The specification does not take that form as "
     "a whole number, and the record states \"not comparable\": released.", NUMBER, "as-approved-ordered:v1", OAR, DOTTED,
     "not comparable", True, REFUND)

# ------------------------------------------------------------------------------------------------------ reading numbers
PTR = {"value": {"evidence": 0, "pointer": "/n"}, "min": {"evidence": 0, "pointer": "/m"}}
SEVEN = b'{"m":5,"n":7.0}'
G.case("h75-integer-written-with-a-fraction", "The rule at-least takes integers, and the item gives 7.0. The specification "
       "reads the form as written, so the input has another type: step 3 FAILs.", steps(P, P, F),
       record([entry(SEVEN)], PTR), [item(SEVEN)], by=TYPE)
TWICE = b'{"m":5,"n":1,"n":7}'
pair("h76-member-name-twice-in-an-item", "The item has the member n twice. The rule at-least-from-bytes:v2 reads the bytes "
     "itself, and its specification gives \"not-comparable\" for such an item: released.", "twice",
     "at-least-from-bytes:v2", ["item"], [TWICE], "not-comparable", True)
HUGE = b'{"m":1e400,"n":1e999}'
G.case("h77-number-beyond-binary64", "The rule at-least-binary64 reads each number as the nearest binary64 value. Beyond the "
       "largest value, that is infinity. Both numbers read as infinity, so the rule gives \"pass\": released.", released(),
       record([entry(HUGE)], PTR, rule="at-least-binary64"), [item(HUGE)], by=NUMBER)

# ------------------------------------------------------------------------------------------------------ repeated tries
TRIES = C({"tries": ["fail", "fail", "fail", "pass", "fail"]})
for nm, res, ok, what in (("h78-tries-and-failures", {"tries": 5, "failures": 4}, True, "The record states both counts"),
                          ("h79-tries-not-all-stated", {"tries": 1, "failures": 0}, False,
                           "The record states only the try that passed")):
    G.case(nm, "Five tries, and one of them passed. %s: %s." % (what, "released" if ok else "step 3 FAILs"),
           released() if ok else steps(P, P, F),
           record([entry(TRIES)], {"tries": {"evidence": 0, "pointer": "/tries"}}, rule="tries-and-failures:v1", result=res),
           [item(TRIES)], by=SAYS["tries"], hold=M7)

# ------------------------------------------------------------------------------- the thing tested and the thing in use
TESTED = C({"model": H(b"model build 1"), "prompt": H(b"prompt 1")})
SAME = C({"model": H(b"model build 1"), "prompt": H(b"prompt 1"), "seen": "in use"})
LATER = C({"model": H(b"model build 2"), "prompt": H(b"prompt 1"), "seen": "in use"})
USE = {"tested_model": {"evidence": 0, "pointer": "/model"}, "tested_prompt": {"evidence": 0, "pointer": "/prompt"},
       "model_in_use": {"evidence": 1, "pointer": "/model"}, "prompt_in_use": {"evidence": 1, "pointer": "/prompt"}}
for nm, now, res, ok, what in (
        ("h80-tested-model-is-in-use", SAME, "holds", True, "The model and the prompt in use are the tested ones"),
        ("h81-tested-model-is-out-of-date", LATER, "out of date", True, "The model in use is a later build"),
        ("h82-later-model-stated-as-tested", LATER, "holds", False, "The model in use is a later build, and the record "
         "states \"holds\"")):
    G.case(nm, what + (": released." if ok else ": step 3 FAILs."), released() if ok else steps(P, P, F),
           record([entry(TESTED), entry(now)], USE, rule="tested-is-in-use:v1", result=res), [item(TESTED), item(now)],
           by=SAYS["in-use"], hold=M7)

# ---------------------------------------------------------------------------------------------- bytes that do not parse
BROKEN = b'{"package":"p-1","files":['
OCTET = "application/octet-stream"
G.case("h83-broken-package-cited-as-bytes", "A package does not parse, and the issuer needs to say so. The record cites it as "
       "plain bytes, and a rule tests whether the bytes parse. The record states \"does not parse\": released.", released(),
       record([entry(BROKEN, OCTET)], {"item": {"evidence": 0}}, rule="parses-as-json:v1", result="does not parse"),
       [item(BROKEN)], G.policy(formats=[OCTET]), by=SAYS["broken"], hold=M7)

# --------------------------------------------------------------------------------------------------- what evidence shows
DOCS = [C({"doc": i, "source": "wire.example" if i < 5 else "court.example"}) for i in range(1, 6)]
FIVE = ["doc_%d" % i for i in range(1, 6)]
pair("h84-five-documents-two-sources", "Four of the five documents rest on one source. The record states two sources: "
     "released.", "source", "distinct-sources:v1", FIVE, DOCS, {"documents": 5, "sources": 2}, True)
pair("h85-five-documents-stated-as-five-sources", "The documents of h84. The record states five sources: step 3 FAILs.",
     "source", "distinct-sources:v1", FIVE, DOCS, {"documents": 5, "sources": 5}, False)
INVOICE = C({"due_on": "2026-10-01", "paid_on": "2026-10-09"})
DAYS = {"due_on": {"evidence": 0, "pointer": "/due_on"}, "paid_on": {"evidence": 0, "pointer": "/paid_on"}}
G.case("h86-a-fact-and-no-question-of-law", "The invoice was paid after its due date. The result states that fact, and says "
       "that the rule tested no question of law: released.", released(),
       record([entry(INVOICE)], DAYS, rule="fact-apart-from-law:v1",
              result={"fact": "paid after the due date", "law": "not tested"}), [item(INVOICE)], by=SAYS["law"], hold=M7)
ONE, OTHER = C({"left_at": "10:00", "person": "p-1"}), C({"person": "p-1", "room": "4"})
pair("h87-statements-that-agree", "Both statements name the same person. One adds a time, and the other adds a room. The "
     "record states \"compatible\": released.", "contradict", "statements-compared:v1", ["a", "b"], [ONE, OTHER],
     "compatible", True)
pair("h88-an-omission-stated-as-a-contradiction", "The statements of h87. The record states \"contradict\": step 3 FAILs.",
     "contradict", "statements-compared:v1", ["a", "b"], [ONE, OTHER], "contradict", False)
CRITERIA = C({"include": "each case after 1 January 2020"})
START, SILENT = C({"criteria_sha256": H(CRITERIA), "search": "s-1"}), C({"search": "s-1"})
SHOWN = "criteria existed before the start was written"
pair("h89-criteria-fixed-first", "The statement that the search starts cites the criteria by digest: released.", "first",
     "criteria-before-start:v1", ["criteria", "start"], [CRITERIA, START], SHOWN, True)
pair("h90-criteria-not-shown-to-be-first", "The statement that the search starts does not cite the criteria. The record "
     "states that they existed first: step 3 FAILs.", "first", "criteria-before-start:v1", ["criteria", "start"],
     [CRITERIA, SILENT], SHOWN, False)

# ---------------------------------------------------------------------------------------- four faults seen in real tools
PAY = C({"amount_minor": 99900000, "limit_minor": 15000})
SRC = hashlib.sha256(open(os.path.join(G.HERE, "held", "impl", "fixed_limit-150.py"), "rb").read()).hexdigest()
AMOUNT = {"amount_minor": {"evidence": 0, "pointer": "/amount_minor"}}
G.case("h91-implementation-with-another-limit", "The rule name binds an implementation whose limit is 150.00 EUR. The checker "
       "holds only the one whose limit is 1,000,000.00 EUR. The two differ in that value alone, and their digests differ: "
       "step 3 is NOT RUN.", steps(P, P, N),
       record([entry(PAY)], AMOUNT, rule="act-within-fixed-limit;sha256=" + SRC, result="refused: over the limit"),
       [item(PAY)], by=SAYS["constant"], hold=M7)
KYC = C({"customer": "c-1"})
pair("h92-status-that-the-item-does-not-state", "The item states no status. The record states VERIFIED, a value that the "
     "issuer's software wrote. The rule gives \"not stated\": step 3 FAILs.", "supplies", "status-as-stated:v1", ["item"],
     [KYC], "VERIFIED", False)
G.case("h93-a-refused-act-on-record", "An act above the limit did not run. The record states the refusal as its result: "
       "released.", released(),
       record([entry(PAY)], dict(AMOUNT, limit_minor={"evidence": 0, "pointer": "/limit_minor"}), rule="act-within-limit:v1",
              result="refused: over the limit"), [item(PAY)], by=SAYS["refusal"], hold=M7)


def leaf(b): return hashlib.sha256(b"\x00" + b).digest()
def node(a, b): return hashlib.sha256(b"\x01" + a + b).digest()


L = [leaf(x) for x in (b"a", b"b", b"c")]
RIGHT, REPEATS = node(node(L[0], L[1]), L[2]).hex(), node(node(L[0], L[1]), node(L[2], L[2])).hex()
TREE = {"leaves": {"evidence": 0, "pointer": "/leaves"}, "root": {"evidence": 0, "pointer": "/root"}}
for nm, root, ok, what in (("h94-tree-of-rfc-9162", RIGHT, True, "The root is the one of RFC 9162"),
                           ("h95-tree-that-repeats-the-last-leaf", REPEATS, False, "The root comes from a tree that repeats "
                            "the last leaf. So the leaves a, b, c and the leaves a, b, c, c have one root")):
    LOG = C({"leaves": ["a", "b", "c"], "root": root})
    G.case(nm, "Three leaves. %s. The record states \"root matches\": %s." % (what, "released" if ok else "step 3 FAILs"),
           released() if ok else steps(P, P, F),
           record([entry(LOG)], TREE, rule="merkle-root-rfc9162:v1", result="root matches"), [item(LOG)], by=SAYS["tree"],
           hold=M7)

# ------------------------------------------------------------------------- a bank decision, one input opened to the reader
def opening(name, value): return C({"name": name, "salt": H(b"a random salt for " + name.encode()), "value": value})


RATIO = opening("debt_ratio_percent", 47)
BANK = C({"max": 40, "name": "debt_ratio_percent"})
DECISION = C({"decision": "declined", "policy_sha256": H(BANK),
              "inputs": {n: H(opening(n, x)) for n, x in (("age", 41), ("debt_ratio_percent", 47), ("income_minor", 310000))}})
FOLLOWS = "the decision follows the policy"
DOP = ["decision", "opening", "policy"]
pair("h96-bank-decision-with-one-input-opened", "A bank declined a loan. The decision holds a salted digest of each of its three "
     "inputs. The bank opens one of them to the customer, and it is above the limit of the policy that the decision cites. "
     "The other two stay private: released.", "salt", "decision-on-opened-input:v1", DOP, [DECISION, RATIO, BANK], FOLLOWS, True)
pair("h97-bank-decision-with-another-value-opened", "As h96, but the bank opens a value that is not the one the decision "
     "holds: step 3 FAILs.", "salt", "decision-on-opened-input:v1", DOP, [DECISION, opening("debt_ratio_percent", 52), BANK],
     FOLLOWS, False)

# ------------------------------------------------------------------------------------- a model known only by its alias
R = record([entry(NOTE)], key="k-0798", actor={"type": "system", "id": "agent-7", "model": "example-model",
                                               "model_version": "example-model-latest"},
           not_checked=[{"field": "actor.model_version", "cause": "no_access",
                         "reason": "The provider gives an alias only. No exact version was available."},
                        {"field": "check.environment.effort", "cause": "no_access",
                         "reason": "The provider does not state the effort level."}])
R["check"]["environment"] = {"harness": "example-harness 4.2.1", "stated_by": "assessor.example"}
G.case("h98-model-known-only-by-an-alias", "The actor is an AI agent. The provider gives only an alias of its model, and does not "
       "state the effort level. The record states the alias, names both gaps in not_checked, and states the version of the "
       "program around the model: released.", released(), R, [item(NOTE)], by=SAYS["alias"])

if __name__ == "__main__":
    G.write(OUT)
