"""Vectors for draft-wright-verdict-record-07, sixth part: evidence against the result (30 December 2026). Run after gen07e.py, then
seal. Every expected answer is written here by hand from the text.

NEW and OLD state the same two members. NEW passes the rule at-least, and OLD does not. j39 to
j43 differ in one fact: what the record says of OLD. No record ends as "released" alone, and the member headline of the answer says why.
"""
import gen07 as G
from gen07 import B8, C, H, KEYED, N, OPAQUE, P, case, entry, item, kept, policy, record, released, steps

OUT = G.OUT = []
NEW = C({"measured_on": "2026-10-30", "n": 7, "m": 5})
OLD = C({"measured_on": "2024-10-30", "n": 3, "m": 5})
IN = {"value": {"evidence": 0, "pointer": "/n"}, "min": {"evidence": 0, "pointer": "/m"}}
WHY = {"field": H(OLD), "cause": "not_assessed", "reason": "The item is two years old. A newer measurement replaces it."}
BY22 = ("2.2", "The issuer MUST then cite that item in evidence, and name it in an entry of not_checked.")
BY44 = ("4.4", "For a rule other than judgement, this is an item that no input names and that the rule did not read.")
LINE = ("4.4", "Where a step ran, it also gives the number of entries in not_checked, if there are any.")
HELD = [item(NEW), item(OLD)]


def one(name, what, line, evidence, not_checked, by, rule=None, answer=released, claim=None):
    r = record([entry(b) for b in evidence], IN, key="k-08" + name[1:3], not_checked=not_checked)
    if claim:
        r["body"]["claim"] = claim
    if rule == "judgement":
        r.update(kind="model-decision", check={"rule": rule, "result": "not below the minimum"})
    elif rule:
        r["check"]["rule"] = rule
    case(name, what, answer(headline=line), r, HELD, policy(), by=by, container=kept(C(r), B8)["container"], **KEYED)


one("j39-old-item-against-the-result-named", "The record cites an old item that speaks against its result. An entry of not_checked "
    "names the item and says why the issuer did not use it. The state is released, and the headline shows the item.",
    "released, 1 item not checked, 1 item not used", [NEW, OLD], [WHY], LINE)
one("j40-old-item-against-the-result-with-no-reason", "As j39, but not_checked is empty. The report names the old item and says that "
    "the record gives no reason.", "released, 1 item not used", [NEW, OLD], [], BY44)
one("j41-old-item-against-the-result-not-cited", "As j40, but the record does not cite the old item. The checker holds it. The "
    "report names it as an item that is not cited.", "released, 1 item not cited", [NEW], [],
    ("4.4", "Where a step ran, the report also names each item not cited."))
one("j42-judgement-with-an-old-item-named", "As j39, but the rule is judgement.",
    "released, 1 item not checked, 1 item not used, by judgement", [NEW, OLD], [WHY], BY22, "judgement")
one("j43-judgement-with-an-old-item-and-no-reason", "As j40, but the rule is judgement. The record does not show which entries the "
    "issuer used, so the report cannot name the old item. The headline says that the result comes from a judgement.",
    "released, by judgement", [NEW, OLD], [], ("4.4", "For a judgement, it says that the result comes from a judgement."), "judgement")
one("j44-old-item-and-a-rule-that-is-not-held", "As j40, but the checker does not hold the rule. No rule ran to a result, so the "
    "report names no item as not used.", "held", [NEW, OLD], [],
    ("4.4", "It names them only where step 3 ran a rule to a result, or where the rule is judgement."),
    "urn:example:verdict-record:rule:not-held:v1", lambda **k: steps(P, P, N, **k))
one("j45-the-claim-names-the-old-item", "As j40, but the claim is the old item: its ref names it. The rule does not read that item, "
    "so the report names it as not used.", "released, 1 item not used", [NEW, OLD], [],
    ("4.4", "The item that the claim's ref names can be one of them."), claim={"ref": entry(OLD)})

if __name__ == "__main__":
    G.write(OUT)
