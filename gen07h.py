"""Vectors for draft-wright-verdict-record-07, eighth part: five questions about what a result leaves open (31 December 2026).
Run after gen07g.py, then seal. Every expected answer is written here by hand from the text and from the README, "Test-only
rules added for -07".

  j53 to j55  an item with no time, and the same item with a time
  j56 to j58  an act that differs from its approval in a charge or in the cancellation rule
  j59 to j61  an act that an agent prepared with a wrong amount, and that a person approved
  j62 to j64  a set of 227 checks, of which 6 ran
  j65         one item that evidence gives twice
"""
import gen07 as G
from gen07 import B8, C, H, KEYED, N, NOTE, P, EARLY, case, entry, item, kept, record, released, steps
from gen07 import F as FAIL

OUT = G.OUT = []
M7 = ["rules_07.py"]
LATE = "2026-11-01T12:00:01.000000Z"
NO_TIME = ("4.4", "For the record checked, the report also names each cited item that step 2 relies on and that has no upper time bound.")
UNREAD = ("8", "Examples are a charge that was added, and a cancellation rule that changed.")
BOTH = ("8", "Its result can then name what the person was shown, and what the person changed.")
SET = ("4.3", "A result that rests on a set of checks gives the number of checks in the set, and the number that ran.")
TWICE = ("4.3", "A rule that counts the entries of a list states how it counts an entry that the list gives twice.")
SAME = ("4.3", "The result of the re-run MUST equal check.result as a JSON value.")
INDEX = ("4.3", "An index names an entry by its position, whatever the form of that entry.")
LATER = next((lst["section"], t["text"]) for lst in G.SOURCE["lists"] for t in lst["tests"] if t["id"] == "bound-missing-or-later")


# ---------------------------------------------------------------------------------------------- an item with no time
IN = {"value": {"evidence": 0, "pointer": "/n"}, "min": {"evidence": 0, "pointer": "/m"}}
for name, what, ub, answer, by in (
        ("j53-item-with-no-time", "The item comes with no upper time bound, and its format gives none. Step 2 relies on it, and the report "
         "names it.", None, released(no_time_bound=[H(NOTE)]), NO_TIME),
        ("j54-the-same-item-with-a-late-time", "The item of j53 with a bound one second after the bound of the record: step 2 is NOT RUN. "
         "So the state is better when nobody states the time.", LATE, steps(P, N, N, not_relied_on=1, no_time_bound=[]), LATER),
        ("j55-the-same-item-with-an-early-time", "The item of j53 with a bound before the bound of the record: released, and the report "
         "names no item with no time.", EARLY, released(no_time_bound=[]), NO_TIME)):
    case(name, what, answer, record([entry(NOTE)], IN), [item(NOTE, ub)], by=by)


def over(rule, names, docs, result, **k):
    return (record([entry(d) for d in docs], {n: {"evidence": i} for i, n in enumerate(names)}, rule=rule, result=result,
                   key="k-07" + H(C([rule, result]))[:8], **k), [item(d) for d in docs])


def pair(name, what, by, rule, names, docs, result, ok=True, **k):
    r, items = over(rule, names, docs, result, **k)
    case(name, what, released() if ok else steps(P, P, FAIL), r, items, by=by, hold=M7)


# ------------------------------------------------------------------------------------ a booking that changed after its approval
FARE = {"amount_minor": 45000, "currency": "EUR", "from": "MAD", "to": "OSL", "cancellation": "free until 24 hours before"}


def approved(t, **k): return C(dict({"terms": t}, **k))


OK = approved(FARE, approved_by="person.example")
CHARGE = approved(dict(FARE, charges=["seat"]), approval_sha256=H(OK))
CANCEL = approved(dict(FARE, cancellation="no refund"), approval_sha256=H(OK))
TA = ("terms-as-approved:v1", ["approval", "act"])
pair("j56-a-charge-added-after-the-approval", "The booking has a charge that the approval does not have. Every other term is equal. The rule "
     "reads every term of both, and its result names the charge.", UNREAD, *TA, [OK, CHARGE], {"changed": ["charges"]})
pair("j57-the-cancellation-rule-changed-after-the-approval", "The amount is the approved one, and the cancellation rule is not. The result "
     "names it.", UNREAD, *TA, [OK, CANCEL], {"changed": ["cancellation"]})
pair("j58-an-added-charge-not-stated", "The items of j56. The record states that nothing changed: refused.", SAME, *TA, [OK, CHARGE],
     {"changed": []}, ok=False)

# ------------------------------------------------------------------- an act that an agent prepared, with an amount that is wrong
BILL = {"amount_minor": 210000, "currency": "EUR", "payee": "supplier.example"}
RIGHT = dict(BILL, amount_minor=21000)
SHOWN = approved(BILL, prepared_by="agent-7")
YES = approved(BILL, approved_by="person.example", shown_sha256=H(SHOWN))
LESS = approved(RIGHT, approved_by="person.example", shown_sha256=H(SHOWN))
SD = ("shown-approved-done:v1", ["shown", "approval", "act"])
pair("j59-a-wrong-amount-shown-and-approved", "An agent prepared a payment of 2,100 euros in place of 210. The person approved what was shown. "
     "The result names the amount that was shown, and it says that the person changed nothing. It does not say that the amount is right.", BOTH,
     *SD, [SHOWN, YES, approved(BILL, approval_sha256=H(YES))], {"shown": BILL, "changed_by_person": [], "changed_in_act": []})
pair("j60-a-wrong-amount-that-the-person-changed", "As j59, but the person changed the amount to 210 euros, and that amount was paid. The result "
     "names what was shown and what the person changed.", BOTH, *SD, [SHOWN, LESS, approved(RIGHT, approval_sha256=H(LESS))],
     {"shown": BILL, "changed_by_person": ["amount_minor"], "changed_in_act": []})
pair("j61-the-change-of-the-person-not-stated", "The items of j60. The record states that the person changed nothing: refused.", SAME, *SD,
     [SHOWN, LESS, approved(RIGHT, approval_sha256=H(LESS))], {"shown": BILL, "changed_by_person": [], "changed_in_act": []}, ok=False)

# ------------------------------------------------------------------------------------------------- 6 of 227 checks ran
LIST = [{"id": "check-%03d" % i, "outcome": "no fault" if i <= 6 else "not run"} for i in range(1, 228)]
NOT_RUN = [{"field": "221 of the 227 checks", "cause": "not_assessed", "reason": "The time for the review ended."}]
CR = ("checks-ran:v1", ["list"])
r, items = over(*CR, [C({"checks": LIST})], {"checks": 227, "ran": 6, "faults": 0}, not_checked=NOT_RUN)
case("j62-six-of-227-checks-ran", "No check found a fault, and 6 of 227 ran. The result gives the three numbers. The headline shows that something "
     "was not checked.", released(headline="released, 1 item not checked"), r, items, by=SET,
     container=kept(C(r), B8)["container"], **dict(KEYED, hold=KEYED["hold"] + M7))
pair("j63-six-of-227-checks-read-as-all", "The list of j62. The record states that all 227 checks ran: refused.", SET, *CR, [C({"checks": LIST})],
     {"checks": 227, "ran": 227, "faults": 0}, ok=False)
pair("j64-one-check-twice-in-the-list", "The list of j62, and it gives the first check twice. The rule counts one check for one id: 227 and 6.",
     TWICE, *CR, [C({"checks": LIST[:1] + LIST})], {"checks": 227, "ran": 6, "faults": 0})

# ------------------------------------------------------------------------------------------------------- one item twice
case("j65-one-item-twice-in-evidence", "Evidence gives one item twice. Each entry is examined, and both pass step 2. The inputs name one entry "
     "each: released, as with one entry.", released(), record([entry(NOTE), entry(NOTE)], {
         "value": {"evidence": 0, "pointer": "/n"}, "min": {"evidence": 1, "pointer": "/m"}}), [item(NOTE)], by=INDEX)

if __name__ == "__main__":
    G.write(OUT)
