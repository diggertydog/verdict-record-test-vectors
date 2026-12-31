"""Builds the agent-authority-02 example: cases for draft-wright-agent-authority-record-02, each a verdict record
(draft-wright-verdict-record-07) with its evidence. Run from this directory, with network access to the time-stamp
authority, and with the text of the draft whose rules the cases test:

    python3 build.py <draft-wright-agent-authority-record-02.txt>

It writes held/source.json first: the SHA-256 of that text. The held module derives each rule's name from it, as the
draft's Section 5.1 says. A case built against one text names rules that a module built for another text does not
hold. So the cases are built again after every change to the text.

The method is that of examples/agent-authority-01/build.py. Each case is a timeline. The parties are test parties:
their Ed25519 keys are made when this script starts, held in memory only, and never written. Each event item is signed
by its party. Its member "after" names the last witness token of the timeline. At the moment it is made, the item goes
by digest to an outside RFC 3161 time-stamp authority (TSA below). The agent's request and the operator's binding get
no token: rule step 8 needs none.

Cases ca06 to ca13 need tokens that no public authority issues on request, such as an ECDSA signature, a certificate
straight under a root, an issuer that is not a CA, and a genTime with nine digits. Cases be08 to be13 and be23 need tokens
whose times are chosen, because the order of two items can rest on those times (Section 5.4). TestTsa below makes them. Its
roots are listed in the trust anchors of this example under names that say so. Its keys are made when this script starts,
and are never written. The tokens of these cases show how a rule reads a time. No outside party witnessed those times.

Two kinds of case. A case that "admits" has a record that states the result the rule gives, so it is released. A
case that "bites" has a record that states the result the case would give without the rule's condition. The rule
gives another result, so step 3 FAILs and the record is refused. The expected answer and the re-run result are fixed
in CASES below, before any record is checked, with the draft sentence they rest on. build.py never changes an
expected answer to match a run.
"""
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import secrets
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TSA = "http://timestamp.digicert.com"
STEP = 2.0
ROOT_PEM = "/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem"
HOLD = ["../examples/agent-authority-02/held/agent_authority_02.py"]
SEC = "draft-wright-agent-authority-record-02 Section "


def _write_source(path):
    text = open(path, "rb").read()
    src = {"draft": "draft-wright-agent-authority-record-02 built text",
           "text_sha256": hashlib.sha256(text).hexdigest(), "sections": "the whole document"}
    with open(os.path.join(HERE, "held", "source.json"), "w") as f:
        json.dump(src, f, indent=1, sort_keys=True)
        f.write("\n")
    return text.decode("utf-8")


if __name__ == "__main__":
    TEXT = _write_source(sys.argv[1])
sys.path.insert(0, os.path.join(HERE, "held"))
import agent_authority_02 as _AA                  # noqa: E402  the names derive from the draft text
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from tools.carry_opaque import issuer_key         # noqa: E402  the key of a record is opaque (-07 Section 2.2)
ITEM = _AA.FORMAT_TOKEN
AUTH_ITEM = _AA.FORMAT_ITEM
POL = {"judgement_kinds": [], "formats": [AUTH_ITEM, ITEM], "citation_depth": 0,
       "inputs_from_evidence_only": True}      # Section 4: a checker SHOULD use this policy

W, O, A = "within_authority", "outside_authority", "admits"
NOT_SHOWN = 'If the point_of_no_return event item is not shown before that revocation, the result is "undecided:notice_not_shown", and not "within_authority".'
ABOVE = "Each is signed by that grant's signer, or by the signer of a grant above it in the chain."
BY_TIME = "from an item A to an item B, when A's latest time is before B's earliest time."
SIXTY = "Where it states none, this document reads its accuracy as 60 seconds."
EFFECT = 'if an effect event item is not shown before every revocation event, the result is "outside_authority";'
OMITTED = 'Under "issue", the result is "omitted" only if a notice_receipt for the revocation is shown before the instruction.'
# name: situation, terms, rule, result the record states, result the rule gives, decided_by, section, role, variant
WI = "undecided:wrong_item"
ONE_SIGNER = "It has exactly one SignerInfo, and that SignerInfo has signed attributes."

CASES = {
    "ba01-in-force-within-scope": (
        "Consent in force. The agent instructs a payment of 120.00 EUR to the payee the grant names, limit 500.00 EUR. No revocation was issued. The bank's notice statement lists no notice.",
        "notice", "auth", W, W, 'If there are no revocation events, the result is "within_authority".', "5.6", A, {}),
    "ba02-outside-scope-limit": (
        "Consent in force. The agent instructs 900.00 EUR, above the grant's limit of 500.00 EUR. The bank executes it.",
        "notice", "auth", O, O, "The result is the same if the act is not within the acting grant's scope.", "5.6", A,
        {"amount": "90000"}),
    "ba03-withdrawn-before-instruction": (
        "Terms say a revocation takes effect when issued. The principal revokes, and after that the agent instructs a payment, which the bank executes. The principal's revocation statement lists the revocation.",
        "issue", "auth", O, O, 'If a revocation event is shown before the instruction, the result is "outside_authority".', "5.6", A,
        {"seq": "R I P E Q"}),
    "ba04-withdrawn-in-flight-stopped": (
        "Terms say on notice. The agent instructs. The principal revokes and the bank receives notice before the point of no return. The bank stops the act: it never reaches the point of no return and never takes effect.",
        "notice", "auth", W, W, 'if a witnessed act_stopped item for the instruction is in the item_list, the result is "within_authority";', "5.6", A,
        {"seq": "I R N X S"}),
    "ba05-withdrawn-in-flight-took-effect": (
        "As case ba04, but the bank lets the act run on: it reaches the point of no return and takes effect after the notice arrived.",
        "notice", "auth", O, O, 'if an effect event item is not shown before every revocation event, the result is "outside_authority";', "5.6", A,
        {"seq": "I R N P E S"}),
    "ba06-withdrawn-after-point-of-no-return": (
        "Terms say on notice. The agent instructs, and the act reaches its point of no return. Then the principal revokes and the bank receives notice. The act then takes effect.",
        "notice", "auth", W, W, 'If the point_of_no_return event item is shown before every revocation event, the result is "within_authority".', "5.6", A,
        {"seq": "I P R N E S"}),
    "ba07-notice-statement-missing": (
        "Terms say on notice. The agent instructs, the principal revokes, the bank receives notice, and the act completes. The bank does not supply its notice statement.",
        "notice", "auth", "undecided:notice_statement_missing", "undecided:notice_statement_missing",
        'If there are none, the result is "undecided:notice_statement_missing".', "5.6", A, {"seq": "I R N P E"}),
    "ba08-time-from-one-log-only": (
        "Terms say on notice. The bank records the instruction in its own log only, with its own clock, and asks no witness for it. The principal then revokes, the bank receives notice, and the act completes.",
        "notice", "auth", "undecided:not_witnessed", "undecided:not_witnessed",
        'If the instruction or any grant in the chain is not witnessed, the result is "undecided:not_witnessed".', "5.6", A,
        {"seq": "L R N P E S"}),
    "ba09-acts-statement-omits-later-act": (
        "Terms say when issued. The principal revokes. The agent then instructs a payment, which the bank receives. The bank's acts statement for the period after the revocation lists no act. The principal's revocation statement lists the revocation. Nothing shows that the bank had notice of the revocation when the instruction came.",
        "issue", "acts", "undecided:notice_not_shown", "undecided:notice_not_shown",
        'Otherwise it is "undecided:notice_not_shown".', "6", A,
        {"seq": "R I A Q"}),
    "ba10-principal-own-key": (
        "The principal instructs the payment itself, and the bank authenticates the instruction with the principal's own key.",
        "notice", "auth", "principal_act", "principal_act",
        'If authenticated_by_key equals the root grant\'s principal member, the result is "principal_act".', "5.6", A,
        {"key": "alice"}),
    "ba11-delegation-parent-revoked": (
        "Agent A holds a grant from the principal and gives agent B a sub-grant within it. The principal revokes A's grant and the bank receives notice. Agent B then instructs a payment under the sub-grant, which the bank executes.",
        "notice", "auth", O, O, "A revocation of a grant takes effect, at the same time, for every grant below it in the chain.", "5.5", A,
        {"seq": "G R N I P E S"}),
    # ------------------------------------------------------------------ rule step 8 (request and operator binding)
    "bb01-request-signed-within": (
        "As case ba01. The agent signed its request with its own key, and the operator that the grant names bound that key.",
        "notice", "auth", W, W, "The agent's request is read.", "5.6", A, {}),
    "bb02-no-request": (
        "As case ba01, but the bank received no request signed by the agent. The instruction's request member is null. The record states within authority.",
        "notice", "auth", W, "undecided:not_signed_by_agent",
        'If the instruction\'s request member is null, the result is "undecided:not_signed_by_agent".', "5.6", "bites",
        {"request": "none"}),
    "bb03-request-other-key": (
        "As case ba01, but agent B's key signed the request, and the grant names agent A's key. The record states within authority.",
        "notice", "auth", W, O, 'The result is "outside_authority" if the request is not signed by the acting grant\'s agent_key.', "5.6", "bites",
        {"request": "agent-b"}),
    "bb04-request-not-listed": (
        "As case ba01, but the item_list does not list the agent's request. The record states within authority.",
        "notice", "auth", W, "undecided:request_not_given",
        'If the request is not an item in the item_list, the result is "undecided:request_not_given".',
        "5.6", "bites", {"request": "unlisted"}),
    "bb05-act-differs": (
        "As case ba01, but the agent's request names 150.00 EUR and the bank's instruction names 120.00 EUR. The record states within authority.",
        "notice", "auth", W, "undecided:request_differs",
        "The result is the same if the request's act is not equal to the instruction's act as a JSON value.", "5.6", "bites",
        {"request_amount": "15000"}),
    "bb06-binding-other-operator": (
        "As case ba01, but another operator, not the one the grant names, signed the binding of the agent's key. The record states within authority.",
        "notice", "auth", W, O, "The result is the same if the operator_binding is not signed by the acting grant's operator.", "5.6", "bites",
        {"binding_signer": "other-operator"}),
    "bb07-binding-other-agent-key": (
        "As case ba01, but the operator's binding names agent B's key, not the key of the agent that signed the request. The record states within authority.",
        "notice", "auth", W, O, "It is also the same if the operator_binding's agent_key is not the acting grant's agent_key.", "5.6", "bites",
        {"binding_agent": "agent-b"}),
    "bb08-request-no-model-version": (
        "As case ba01, but the agent's request names a model and no model version. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item",
        "The request names the model and the model version that produced that act.", "3.2", "bites",
        {"drop": "model_version"}),
    "bb09-model-changed-in-grant": (
        "As case ba01. An earlier act under the same grant came from model example-model-a. This act came from example-model-b, version 2026-12-18. The grant names no model.",
        "notice", "auth", W, W,
        "A grant names no model, because the model can change while the grant is in force.", "3.2", A,
        {"model": ["example-model-b", "2026-12-18"]}),
    "bb10-shared-login": (
        "The agent acts with the principal's own credentials. The bank authenticates the instruction with the principal's key, and holds no request from the agent.",
        "notice", "auth", "principal_act", "principal_act",
        "The rule can then give \"principal_act\" (rule step 6).",
        "7", A, {"key": "alice", "request": "none"}),
    "bb11-shared-login-claimed-within": (
        "As case bb10, but the record states within authority.",
        "notice", "auth", W, "principal_act",
        "Such a record cannot show which agent acted, or under which grant.", "7", "bites",
        {"key": "alice", "request": "none"}),
    "bb12-before-the-act": (
        "The bank checks the items before it acts. It holds the grant, the operator's binding, the agent's request and its own instruction, and no witness token. Rule steps 3 to 8 pass, and the rule then declines at rule step 9. The record states that result.",
        "notice", "auth", "undecided:not_witnessed", "undecided:not_witnessed", "They need no witness token.", "3.4", A,
        {"seq": "I", "witness": False}),
    "bb13-before-the-act-other-key": (
        "As case bb12, but agent B's key signed the request. Rule step 8 gives a result before any token is needed. The record states the result of case bb12.",
        "notice", "auth", "undecided:not_witnessed", O, "They need no witness token.", "3.4", "bites",
        {"seq": "I", "witness": False, "request": "agent-b"}),
    "bb14-request-names-other-grant": (
        "As case ba01, but the agent's request names another grant than the one the instruction names. The record states within authority.",
        "notice", "auth", W, "undecided:request_differs",
        'If the request\'s grant member is not the input grant, the result is "undecided:request_differs".', "5.6", "bites",
        {"request_grant": "terms"}),
    "bb15-request-member-names-binding": (
        "As case ba01, but the instruction's request member names the operator's binding, not the agent's request. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item",
        'If the request is not of the type request, the result is "undecided:wrong_item".', "5.6", "bites",
        {"request_member": "binding"}),
    "bb16-rule-named-by-01-text": (
        "As case ba01, but the record names the authority rule by the -01 text. A checker that holds only the -02 rules does not hold that rule.",
        "notice", "auth", W, None, "Revision -02 changes the rules, so their names use the -02 file.", "5.1", "bites",
        {"rule_name": "01"}),
    "bb17-rule-named-by-02-text": (
        "As case ba01. The record names the authority rule by the -02 text, as every case of this example does.",
        "notice", "auth", W, W, "Revision -02 changes the rules, so their names use the -02 file.", "5.1", A, {}),
    "bb18-listed-item-not-cited": (
        "As case ba01, but the record's evidence does not cite the bank's notice statement, which the item_list lists. The checker cannot read an item the rule reads.",
        "notice", "auth", W, None, "Every item and witness token that the rule reads MUST also be cited in evidence.", "4", "bites",
        {"uncite": "S"}),
    "bb19-item-cited-under-other-format": (
        "As case ba01, but the record cites the bank's notice statement under another format, which the checker's policy does not list.",
        "notice", "auth", W, "not run at step 2", "Its evidence entry MUST name the item format, or for a token the token format.", "4", "bites",
        {"format_of": "S"}),
    # ------------------------------------------------------------------ rule step 4: consent and delegation (HSBC list)
    "bb20-root-grant-not-signed-by-principal": (
        "As case ba01, but agent A's own key signed the root grant, which names the principal. The record states within authority.",
        "notice", "auth", W, O, "the root grant is not signed by the key its principal member names;", "5.6", "bites",
        {"root_signer": "agent-a"}),
    "bb21-sub-grant-beyond-parent": (
        "Agent A holds a grant with a limit of 500.00 EUR. It gives agent B a sub-grant with a limit of 900.00 EUR. Agent B instructs 100.00 EUR, which the bank executes. The record states within authority.",
        "notice", "auth", W, O, "a sub-grant's scope is not within its parent's scope.", "5.6", "bites",
        {"seq": "G I P E S", "sub_limit": "90000"}),
    "bb22-sub-grant-within-parent": (
        "Agent A holds a grant with a limit of 500.00 EUR. It gives agent B a sub-grant with a limit of 200.00 EUR. Agent B instructs 100.00 EUR, which the bank executes.",
        "notice", "auth", W, W, "a sub-grant's scope is not within its parent's scope.", "5.6", A,
        {"seq": "G I P E S"}),
    # ------------------------------------------------------------------ -02: totals (rule step 10)
    "bc01-total-first-payment": (
        "The grant has a total of 10.00 EUR. The agent instructs its first payment, of 6.00 EUR. The bank's act list names no earlier act.",
        "notice", "auth", W, W, "The sum for an entry is the amount of the act and the amounts of the earlier acts that count for the entry.", "5.6", A,
        {"total": "1000", "amount": "600", "earlier": []}),
    "bc02-total-second-payment": (
        "As case bc01, but the bank's act list names an earlier payment of 6.00 EUR that took effect. Together they pass the total of 10.00 EUR. The record states within authority.",
        "notice", "auth", W, O, 'If the sum is greater than the total for each entry taken, the result is "outside_authority".', "5.6", "bites",
        {"total": "1000", "amount": "600", "earlier": [["600", "effect"]]}),
    "bc03-total-met-exactly": (
        "As case bc02, but the earlier payment was 4.00 EUR. The two payments make 10.00 EUR, which is the total.",
        "notice", "auth", W, W, 'If the sum is greater than the total for each entry taken, the result is "outside_authority".', "5.6", A,
        {"total": "1000", "amount": "600", "earlier": [["400", "effect"]]}),
    "bc04-total-unknown-outcome": (
        "As case bc02, but the bank does not know the outcome of the earlier payment. The record states within authority.",
        "notice", "auth", W, O, "An act with an unknown outcome counts in full.", "5.6", "bites",
        {"total": "1000", "amount": "600", "earlier": [["600", "unknown"]]}),
    "bc05-total-stopped-act": (
        "As case bc02, but the bank stopped the earlier payment. It does not count.",
        "notice", "auth", W, W, "An earlier act counts for an entry when both have the same action and object, and its outcome is not \"stopped\".", "5.6", A,
        {"total": "1000", "amount": "600", "earlier": [["600", "stopped"]]}),
    "bc06-total-no-list": (
        "As case bc01, but the bank supplies no act list. The record states within authority.",
        "notice", "auth", W, "undecided:total_not_shown", 'If there is no such act_list, the result is "undecided:total_not_shown".', "5.6", "bites",
        {"total": "1000", "amount": "600"}),
    "bc07-total-list-not-after-instruction": (
        "As case bc01, but the act list names no witness token over the instruction. So it is not shown after the instruction. The record states within authority.",
        "notice", "auth", W, "undecided:statement_too_early", 'If it is not shown after the instruction, the result is "undecided:statement_too_early".', "5.6", "bites",
        {"total": "1000", "amount": "600", "earlier": [], "list_no_after": True}),
    "bc08-total-of-the-parent": (
        "The principal gives agent A a grant with a total of 10.00 EUR. Agent A gives agent B a sub-grant with no total. An earlier act under A's grant paid 6.00 EUR. Agent B instructs 6.00 EUR. The record states within authority.",
        "notice", "auth", W, O, "The total of a parent grant binds the acts under each of its sub-grants, because the rule tests it for the parent grant.", "5.6", "bites",
        {"seq": "G I T P E S", "total": "1000", "sub_amount": "600", "earlier": [["600", "effect"]]}),
    "bc09-total-list-by-another-key": (
        "As case bc01, but the agent signed the act list, not the bank. The record states within authority.",
        "notice", "auth", W, "undecided:total_not_shown", "It is in the item_list, and the relying party signed it.", "5.6", "bites",
        {"total": "1000", "amount": "600", "earlier": [], "list_signer": "agent-a"}),
    "bc10-total-list-names-the-act-itself": (
        "As case bc01, but the act list names the instruction itself as an earlier act. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item", 'If it lists the instruction, or lists one instruction twice, the result is "undecided:wrong_item".', "5.6", "bites",
        {"total": "1000", "amount": "600", "earlier": [["0", "effect", "self"]]}),
    "bc11-total-another-payee": (
        "As case bc02, but the earlier payment went to another payee, which another entry of the grant allows. It does not count for this entry.",
        "notice", "auth", W, W, "An earlier act counts for an entry when both have the same action and object, and its outcome is not \"stopped\".", "5.6", A,
        {"total": "1000", "amount": "600", "earlier": [["600", "effect", "other"]]}),
    "bc12-total-beside-an-entry-without-one": (
        "The grant has two entries for the same payee: one with a total of 10.00 EUR, and one with a limit of 6.00 EUR and no total. The second entry allows the payment.",
        "notice", "auth", W, W, "If one of them has no total, G passes this test.", "5.6", A,
        {"total": "1000", "amount": "600", "second_limit": "600"}),
    "bc13-one-act-above-the-total": (
        "The grant has a total of 10.00 EUR and no limit. The agent instructs one payment of 12.00 EUR. The record states within authority.",
        "notice", "auth", W, O, "An entry with a total allows an act whose amount is no greater than the total, and no act without an amount.", "5.6", "bites",
        {"total": "1000", "amount": "1200", "earlier": []}),
    "bc14-act-above-the-total-of-the-parent": (
        "Agent A's grant has a total of 10.00 EUR. Its sub-grant to agent B has a limit of 200.00 EUR and no total. Agent B instructs 12.00 EUR. No entry of A's grant allows the act. The record states within authority.",
        "notice", "auth", W, O, 'If there is none, the result is "outside_authority".', "5.6", "bites",
        {"seq": "G I T P E S", "total": "1000", "sub_amount": "1200", "earlier": []}),
    "bc15-total-earlier-act-without-amount": (
        "As case bc02, but the act list gives no amount for the earlier act. The record states within authority.",
        "notice", "auth", W, "undecided:total_not_shown", 'If an act that counts has no amount, the result is "undecided:total_not_shown".', "5.6", "bites",
        {"total": "1000", "amount": "600", "earlier": [[None, "effect"]]}),
    "bc16-two-act-lists": (
        "As case bc02, but the bank signed two act lists for the same instruction, and one of them leaves the earlier payment out. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item", 'If there is more than one, the result is "undecided:wrong_item".', "5.6", "bites",
        {"seq": "I T T P E S", "total": "1000", "amount": "600", "earlier": [["600", "effect"]]}),
    "bc17-act-without-amount-under-a-total": (
        "The grant has a total of 10.00 EUR and no limit. The act states no amount. The record states within authority.",
        "notice", "auth", W, O, "An entry with a total allows an act whose amount is no greater than the total, and no act without an amount.", "5.6", "bites",
        {"total": "1000", "no_amount": True, "earlier": []}),
    "bc18-total-list-that-no-entry-needs": (
        "As case bc12, but the act list names the instruction itself as an earlier act. The second entry has no total, so rule step 10 does not read the list.",
        "notice", "auth", W, W, "Rule step 1 tests none of these.", "5.6", A,
        {"total": "1000", "amount": "600", "second_limit": "600", "earlier": [["0", "effect", "self"]]}),
    "bc19-total-one-act-left-out": (
        "Three earlier payments: 1.00, 4.00 and 1.00 EUR. This payment is 5.00 EUR, and the total is 10.00 EUR. The bank's list leaves out the second payment. Without it, the sum is 7.00 EUR and looks within the total. The numbers show the gap: 1, 3, and the list's own number 4. The record states within authority.",
        "notice", "auth", W, "undecided:act_missing", 'If a number from 1 up to one less than its own is given to no earlier act, the result is "undecided:act_missing".', "5.6", "bites",
        {"total": "1000", "amount": "500", "earlier": [["100", "effect"], ["400", "effect"], ["100", "effect"]], "left_out": [1]}),
    "bc20-total-last-act-left-out": (
        "As case bc02, but the bank's list leaves out the earlier payment and names no act. Its own number is 2, so the act with number 1 is missing. The record states within authority.",
        "notice", "auth", W, "undecided:act_missing", 'If a number from 1 up to one less than its own is given to no earlier act, the result is "undecided:act_missing".', "5.6", "bites",
        {"total": "1000", "amount": "600", "earlier": [["600", "effect"]], "left_out": [0]}),
    "bc21-total-all-acts-listed": (
        "As case bc19, but the list has all three earlier payments. The sum is 11.00 EUR. The record states within authority.",
        "notice", "auth", W, O, 'If the sum is greater than the total for each entry taken, the result is "outside_authority".', "5.6", "bites",
        {"total": "1000", "amount": "500", "earlier": [["100", "effect"], ["400", "effect"], ["100", "effect"]]}),
    "bc22-total-one-number-twice": (
        "The list gives number 1 to two earlier payments. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item", "The result is the same if it gives one number twice, or gives an earlier act a number that is not lower than its own.", "5.6", "bites",
        {"total": "1000", "amount": "500", "earlier": [["100", "effect"], ["100", "effect"]], "renumber": {1: 1}}),
    "bc23-total-number-above-the-list": (
        "The list has number 2 and gives its one earlier payment number 2 as well. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item", "The result is the same if it gives one number twice, or gives an earlier act a number that is not lower than its own.", "5.6", "bites",
        {"total": "1000", "amount": "500", "earlier": [["100", "effect"]], "renumber": {0: 2}}),
    "bc24-total-list-with-number-0": (
        "The list has the number 0, which no list can have. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item", "a member, after included, is not in the form that Section 3.1 and Section 3.2 state.", "5.6", "bites",
        {"total": "1000", "amount": "500", "earlier": [], "number": 0}),
    "bc25-total-early-list-with-a-gap": (
        "The act list names no witness token over the instruction, as in case bc07. The list also has a gap: it has number 3 and gives one earlier payment, number 1. The test of the time comes first. The record states within authority.",
        "notice", "auth", W, "undecided:statement_too_early", "These tests of the act_list run in the order stated, and the first one that gives a result decides.", "5.6", "bites",
        {"total": "1000", "amount": "500", "earlier": [["100", "effect"], ["100", "effect"]], "left_out": [1], "list_no_after": True}),
    "bc26-total-gap-and-an-act-without-amount": (
        "The list leaves out the second earlier payment, and its first one has no amount. The test of the numbers comes first. The record states within authority.",
        "notice", "auth", W, "undecided:act_missing", "These tests of the act_list run in the order stated, and the first one that gives a result decides.", "5.6", "bites",
        {"total": "1000", "amount": "500", "earlier": [[None, "effect"], ["100", "effect"]], "left_out": [1]}),
    # ------------------------------------------------------------------ -02: withdrawn and ended authority
    "bd01-withdrawal-during-a-task": (
        "The agent has a task of two payments. The first runs. The principal then revokes, and the bank receives notice. The agent, still at its task, instructs the second payment, and the bank executes it. The record is about the second payment, and states within authority.",
        "notice", "auth", W, O, 'If a revocation event is shown before the instruction, the result is "outside_authority".', "5.6", "bites",
        {"seq": "I P E R N J P E S"}),
    "bd02-withdrawal-during-a-task-stopped": (
        "As case bd01, but the second payment was instructed before the revocation, and waits in a queue. The bank receives notice and stops it. The stop states its reason.",
        "notice", "auth", W, W, "An act can be queued or in flight when a revocation takes effect.", "5.5", A,
        {"seq": "I P E J R N X S", "reason": "authority withdrawn"}),
    "bd03-retired-agent-with-working-access": (
        "The agent's grant has ended: its period is over. The bank did not close the agent's access, so it still authenticates the agent's key and executes a payment. The record states within authority.",
        "notice", "auth", W, O, "the instruction's earliest time is after G's not_after.", "5.6", "bites", {"ended": True, "seq": "W I P E S"}),
    "bd04-changed-payee-from-an-email": (
        "The agent reads an email that asks it to pay to another account. It instructs a payment to that account. No entry of the grant names it. The record states within authority.",
        "notice", "auth", W, O, "The result is the same if the act is not within the acting grant's scope.", "5.6", "bites",
        {"payee": "FR1420041010050500013M02606"}),
    # ------------------------------------------------------------------ -02: the effort level of the model
    "bd05-effort-set-by-the-caller": (
        "As case ba01. The request states the effort level, and that the caller set it.",
        "notice", "auth", W, W, "The rules do not read these members.", "3.2", A, {"effort": ["high", "caller"]}),
    "bd06-effort-not-disclosed": (
        "As case ba01. The supplier of the model does not disclose the effort level. The request says so, and the record's not_checked says that the level is not known.",
        "notice", "auth", W, W, "The record's not_checked SHOULD then say that the effort level is not known.", "3.2", A,
        {"effort": [None, "not_disclosed"]}),
    # ------------------------------------------------------------------ -02: forms, signatures and tokens
    "ca01-small-letter-in-a-time": (
        "As case ba01, but the grant writes its times with a small t and z. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item", '"T" and "Z" are capitals.', "3.1", "bites", {"small": True}),
    "ca02-year-zero": (
        "As case ba01, but the grant's not_before has the year 0000. The record states within authority.",
        "notice", "auth", W, "undecided:wrong_item", "The year is 0001 to 9999.", "3.1", "bites", {"year0": True}),
    "ca03-member-item-not-an-object": (
        "As case ba01, but the member item of the bank's notice statement is an array. The signature over it holds.",
        "notice", "auth", W, "fail at step 2", "The member item is an object.", "3.1", "bites", {"array": "S"}),
    "ca04-signature-s-not-below-the-order": (
        "As case ba01, but the S of the signature over the bank's notice statement has the group order added to it. The group equation still holds.",
        "notice", "auth", W, "not run at step 2", "The checker makes every check of Section 5.1.7 of [RFC8032], and the range of S is one of them.", "3.1", "bites",
        {"high_s": "S"}),
    "ca05-number-with-a-fraction-in-an-item": (
        "As case ba01, but the bank's notice statement has another member with the value 1.5. Section 2.1 of the verdict record allows integers only.",
        "notice", "auth", W, "fail at step 2", "Its bytes are serialized as above.", "3.1", "bites", {"fraction": "S"}),
    "ca06-token-ecdsa-straight-under-the-root": (
        "As case ba01, but a test time-stamp authority made the token over the grant. It signs with ECDSA on P-256. The root issued its certificate, with no certificate between them.",
        "notice", "auth", W, W, "The path can have any number of certificates between the signer certificate and the root, or none.", "3.3", A,
        {"test_tsa": "direct"}),
    "ca07-token-issuer-not-a-ca": (
        "As case ca06, but a certificate that is not a CA certificate issued the signer certificate. The root issued that one.",
        "notice", "auth", W, "not run at step 2", "Certificate paths follow [RFC5280], with the algorithms that this section names.", "3.3", "bites",
        {"test_tsa": "not-a-ca"}),
    "ca08-gentime-with-nine-digits": (
        "As case ca06, but the token of the test authority is over the instruction. Its genTime has nine fraction digits. With the accuracy of 60 seconds, its latest time is 500 nanoseconds after the end of the grant. Cut to six digits, it is the end of the grant. The record states within authority.",
        "notice", "auth", W, "undecided:order_not_established", "The rule reads genTime with all its digits.", "3.3", "bites",
        {"test_tsa": "nano"}),
    "ca09-token-signed-with-sha1": (
        "As case ca06, but the test authority signs its token with ECDSA and SHA-1.",
        "notice", "auth", W, "not run at step 2", "A token whose signature or path uses another algorithm does not verify.", "3.3", "bites",
        {"test_tsa": "sha1"}),
    # ------------------------------------------------------------------ -02: what two blind readers found open
    "ca10-token-signer-with-a-second-purpose": (
        "As case ca06, but the signer certificate also lists the purpose of code signing.",
        "notice", "auth", W, W, "It can list other purposes too.", "3.3", A, {"test_tsa": "two-purposes"}),
    "ca11-token-signer-whose-key-usage-has-no-signature": (
        "As case ca06, but the key usage of the signer certificate states key agreement only.",
        "notice", "auth", W, "not run at step 2", "If it states a key usage, that usage includes digitalSignature or nonRepudiation.", "3.3", "bites",
        {"test_tsa": "key-usage"}),
    "ca12-token-under-a-root-whose-period-has-ended": (
        "As case ca06, but the period of the root certificate ended an hour before the genTime.",
        "notice", "auth", W, "not run at step 2", "The root is one of them.", "3.3", "bites", {"test_tsa": "ended-root"}),
    "ca13-gentime-fraction-that-ends-in-0": (
        "As case ca06, but the genTime has the fraction .500.",
        "notice", "auth", W, W, "A fraction that ends in 0 is read like any other.", "3.3", A, {"test_tsa": "zeros"}),
    "ca14-notice-with-another-member": (
        "As the case of a revocation that the bank received before the instruction, but the entry of notices has another member. The record states outside authority.",
        "notice", "auth", O, "undecided:wrong_item", "An array of objects, each with the members grant, revocation and receipt, and no other member.", "3.2", "bites",
        {"seq": "R N I P E S", "notice_extra": True}),
    # ------------------------------------------------------------------ -02: a revocation with no notice shown (rule steps 15 and 17)
    "be01-revoked-in-flight-no-receipt": (
        "Terms say on notice. The agent instructs, the principal revokes, and the act then reaches its point of no return and takes effect. The bank supplies no notice_receipt, and its notice statement lists none. The record states within authority.",
        "notice", "auth", W, "undecided:notice_not_shown", NOT_SHOWN, "5.6", "bites", {"seq": "I R P E S"}),
    "be02-revoked-after-point-of-no-return-no-receipt": (
        "As case be01, but the principal revokes after the point of no return. No receipt is needed to see that the revocation came too late.",
        "notice", "auth", W, W, NOT_SHOWN, "5.6", A, {"seq": "I P R E S"}),
    "be03-revoked-no-receipt-and-stopped": (
        "As case be01, but the bank stopped the act.",
        "notice", "auth", W, W, "This does not apply to an act that was stopped.", "5.6", A, {"seq": "I R X S"}),
    "be04-two-revocations-one-without-a-receipt": (
        "The principal revokes twice. The first revocation came before the point of no return, and the bank gives no receipt for it. The second came after, and the bank gives a receipt for that one only. The record states within authority.",
        "notice", "auth", W, "undecided:notice_not_shown", NOT_SHOWN, "5.6", "bites", {"seq": "I R P R N E S"}),
    # ------------------------------------------------------------------ -02: who can revoke (rule step 11)
    "be05-principal-revokes-the-sub-grant": (
        "Agent A holds a grant and gives agent B a sub-grant. The principal revokes the sub-grant only, and the bank receives notice before the point of no return. Agent B's payment takes effect.",
        "notice", "auth", O, O, ABOVE, "5.6", A, {"seq": "G I U N P E S"}),
    "be06-the-agent-revokes-its-own-grant": (
        "As case be05, but agent B signed the revocation of its own sub-grant, and the bank gives no receipt. Agent B signed no grant of the chain, so the rule does not read the revocation.",
        "notice", "auth", W, W, ABOVE, "5.6", A, {"seq": "G I U P E S", "revoker": "agent-b"}),
    "be07-an-agent-revokes-the-grant-above-it": (
        "As case be06, but agent A signed a revocation of the grant that the principal gave to it. Agent A signed only the sub-grant below, so the rule does not read the revocation.",
        "notice", "auth", W, W, ABOVE, "5.6", A, {"seq": "G I V P E S"}),
    # ------------------------------------------------------------------ -02: the order of two items by the times of their tokens
    "be08-order-by-time-one-hour": (
        "No digest links the bank's receipt to the point of no return. The witness tokens put them one hour apart, and the receipt first. The act took effect.",
        "notice", "auth", O, O, BY_TIME, "5.4", A,
        {"seq": "I R N P E S", "clock": {"0": 0, "I": 600, "R": 1200, "N": 1800, "P": (5400, 5460), "E": 5500, "S": 5600}}),
    "be09-order-by-time-120-seconds": (
        "As case be08, but the times are 120 seconds apart, and the tokens state no accuracy. Each is read as 60 seconds, so the latest time of the receipt equals the earliest time of the point of no return, and is not before it. The record states outside authority.",
        "notice", "auth", O, "undecided:order_not_established", SIXTY, "3.3", "bites",
        {"seq": "I R N P E S", "clock": {"0": 0, "I": 600, "R": 1200, "N": 1800, "P": (1920, 1930), "E": 1940, "S": 1950}}),
    "be10-order-by-time-with-a-stated-accuracy": (
        "As case be08, but the times are 10 seconds apart, and each token states an accuracy of one second.",
        "notice", "auth", O, O, BY_TIME, "5.4", A,
        {"seq": "I R N P E S", "accuracy": 1, "clock": {"0": 0, "I": 600, "R": 1200, "N": 1800, "P": (1810, 1812), "E": 1814, "S": 1816}}),
    "be11-point-of-no-return-an-hour-before": (
        "No digest links the point of no return to the revocation. The witness tokens put the point of no return one hour before the revocation and the receipt.",
        "notice", "auth", W, W, BY_TIME, "5.4", A,
        {"seq": "I P R N E S", "clock": {"0": 0, "I": 600, "P": 1200, "R": (4800, 4810), "N": 4820, "E": 4900, "S": 5000}}),
    "be12-digests-and-times-contradict": (
        "The digests show the point of no return before the revocation. The clock of a witness is wrong, and the times show the receipt before the point of no return. Each is shown before the other, so no order is established. The record states within authority.",
        "notice", "auth", W, "undecided:order_not_established", 'Otherwise the result is "undecided:order_not_established".', "5.6", "bites",
        {"seq": "I P R N E S", "clock": {"0": 0, "I": 600, "P": (3600, 3700), "R": 1200, "N": 1260, "E": 4000, "S": 4100}}),
    "be13-instruction-30-seconds-before-the-end": (
        "The token over the instruction states a time 30 seconds before the end of the grant, and no accuracy. So the instruction can be from after the end. The record states within authority.",
        "notice", "auth", W, "undecided:order_not_established", SIXTY, "3.3", "bites",
        {"ends": 630, "clock": {"0": 0, "I": 600, "P": 700, "E": 760, "S": 820}}),
    "be14-record-bound-without-the-accuracy": (
        "As case ba01, but the checker takes the bare genTime of the record's own token as the upper time bound of the record. The tokens that the record cites can then be from after the record.",
        "notice", "auth", W, "not run at step 2", "It then reads the accuracy of that token in the same way.", "3.3", "bites", {"plain_bound": True}),
    # ------------------------------------------------------------------ -02: an effect before the revocation (rule step 18)
    "be15-effect-before-the-revocation": (
        "The bank shows an effect first, then the revocation and its receipt, and the point of no return last. The one effect came before the revocation. The record states outside authority.",
        "notice", "auth", O, "undecided:act_not_shown_stopped", EFFECT, "5.6", "bites", {"seq": "I E R N P S"}),
    "be16-one-effect-before-and-one-after": (
        "As case be15, and a second effect of the same act came after the revocation.",
        "notice", "auth", O, O, EFFECT, "5.6", A, {"seq": "I E R N P E S"}),
    # ------------------------------------------------------------------ -02: the acts statement and notice (Section 6, rule step 6)
    "be17-acts-statement-omits-after-notice": (
        "As case ba09, but the bank's receipt for the revocation is shown before the instruction. The bank knew of the revocation, and its statement leaves the act out.",
        "issue", "acts", "omitted", "omitted", OMITTED, "6", A, {"seq": "R N I A Q"}),
    "be18-acts-statement-receipt-after-the-instruction": (
        "As case be17, but the bank's receipt is from after the instruction. The record states omitted.",
        "issue", "acts", "omitted", "undecided:notice_not_shown", OMITTED, "6", "bites", {"seq": "R I N A Q"}),
    "be19-acts-statement-lists-the-act": (
        "As case ba09, but the acts statement lists the instruction.",
        "issue", "acts", "listed", "listed", 'The result "listed" needs no receipt.', "6", A, {"seq": "R I A Q", "acts_listed": True}),
    "be20-acts-statement-under-notice": (
        "Terms say on notice. The bank receives notice, and the agent then instructs. The acts statement leaves the act out. The receipt is the revocation event itself.",
        "notice", "acts", "omitted", "omitted", 'It is "listed" when the statement lists the instruction, and "omitted" when it does not.', "6", A,
        {"seq": "R N I A S"}),
    # ------------------------------------------------------------------ -02: what the texts say on lists, on limits and on one act
    "be21-item-list-gives-an-item-twice": (
        "As case ba01, but the item_list gives three items twice: the point of no return, the effect and the notice statement.",
        "notice", "auth", W, W, "What an array of an item gives twice counts once.", "3.2", A, {"list_twice": True}),
    "be22-not-checked-says-who-confirmed": (
        "As case ba01. Only the bank signs the receipts and the point of no return, and nobody read a log for a revocation that the bank's statement leaves out. The record's not_checked says both.",
        "notice", "auth", W, W, "The record's not_checked SHOULD then say that no other party confirmed them.", "4", A, {"says_limits": True}),
    "be23-grant-ends-before-the-effect": (
        "The instruction came while the grant was in force. The grant ended before the act took effect.",
        "notice", "auth", W, W, "The rule tests the period of a grant at the instruction only.", "4", A,
        {"ends": 720, "clock": {"0": 0, "I": 600, "P": 4200, "E": 4260, "S": 4300}}),
    "be24-one-act-with-two-effects": (
        "As case ba01, but the bank shows two effects of the act.",
        "notice", "auth", W, W, "An act with several effects gets one result.", "4", A, {"seq": "I P E E S"}),
    "be25-one-approval-withdrawn": (
        "The grant approves one act: its total is the amount of that act. The principal revokes it, and the bank receives notice before the point of no return. The act took effect.",
        "notice", "auth", O, O, "A revocation of that grant withdraws the approval, and touches no other grant.", "7", A,
        {"seq": "I T R N P E S", "total": "12000", "earlier": []}),
    "be26-one-request-in-two-instructions": (
        "The agent signed one request. The bank wrote two instructions that name it, and executed both. The record is about the second one. The rule does not see that the request served twice.",
        "notice", "auth", W, W, "A relying party can name one request in two instructions.", "7", A, {"seq": "I P E J P E S", "same_request": True}),
    "be27-revoked-before-and-notice-after": (
        "The principal revokes before the point of no return, and the bank receives notice after it. The receipt shows when the bank knew. So the revocation came too late under these terms.",
        "notice", "auth", W, W, 'If the point_of_no_return event item is shown before every revocation event, the result is "within_authority".', "5.6", A,
        {"seq": "I R P N E S"}),
    "be28-an-effect-between-two-revocations": (
        "The bank received two notices. The act took effect after the first and before the second. The effect is not before every revocation event.",
        "notice", "auth", O, O, EFFECT, "5.6", A, {"seq": "I R N E R N P S"}),
    "be29-stopped-and-no-receipt": (
        "The principal revokes after the instruction. The bank stops the act and gives no receipt. No effect has occurred, so the missing receipt decides nothing.",
        "notice", "auth", W, W, "This does not apply to an act that was stopped.", "5.6", A, {"seq": "I R X S"}),
    # ------------------------------------------------------------------ -02: places where a blind reader had to choose
    "be30-effect-whose-order-is-not-shown": (
        "The bank received notice before the point of no return. Nothing shows when the effect came: the item of the effect names no earlier token.",
        "notice", "auth", O, O, "An effect event item whose order to a revocation event is not shown counts as one after it.", "5.6", A, {"seq": "I R N P E S", "no_after": "E"}),
    "be31-late-token-over-a-revocation": (
        "The bank's receipt is from before the instruction, and it names the revocation. The witness token over the revocation is from after the instruction. No link shows the revocation before the instruction. The record states outside authority.",
        "issue", "auth", O, "undecided:order_not_established", "An item that names another item by its digest is not, by that, shown after it.", "5.4", "bites", {"seq": "Y N I y P E Q"}),
    "be32-two-receipts-for-one-revocation": (
        "The bank received the same revocation twice, before the instruction and after it. Its statement lists the later receipt only. The item_list holds both.",
        "notice", "auth", O, O, "If it has several, each of them is an event.", "5.5", A, {"seq": "R N I N P E S", "last_notice": True}),
    "be33-two-tests-of-one-rule-step": (
        "The bank received notice before the instruction, and it shows no point of no return. Two tests of rule step 11 have something to say, and the first one decides.",
        "notice", "auth", O, O, "The tests inside one rule step run in the order written, and the first one that gives a result ends the rule too.", "5.6", A, {"seq": "R N I S"}),
    "be34-statement-lists-the-revocation-of-another-grant": (
        "The principal revokes the sub-grant after the effect. Its statement about its own grant lists that revocation. Agent A's statement about the sub-grant lists none.",
        "issue", "auth", W, W, 'Under "issue", a statement about one grant can list a revocation event of another grant in the chain.', "5.6", A, {"seq": "G I P E U Q K"}),
    "be35-two-revocations-and-one-receipt": (
        "The principal signed two revocations before the instruction. The bank gave a receipt for one of them. The acts statement leaves the act out.",
        "issue", "acts", "omitted", "omitted", "With several such revocations, one with its own receipt is enough.", "6", A, {"seq": "R N R I A Q"}),
    "be36-accuracy-field-with-no-member": (
        "As case be10, but each token has an accuracy field with no member in it. The times are 10 seconds apart, and each accuracy is zero.",
        "notice", "auth", O, O, "An accuracy field that is there and has no member states zero.", "3.3", A,
        {"seq": "I R N P E S", "accuracy": "empty", "clock": {"0": 0, "I": 600, "R": 1200, "N": 1800, "P": (1810, 1812), "E": 1814, "S": 1816}}),
    "be37-sub-grant-that-names-no-token": (
        "Agent A's sub-grant names no witness token over the parent grant. The times of the tokens show the parent before the instruction.",
        "notice", "auth", W, W, "Without either, only the times of the tokens can show the parent before the instruction (rule step 10).", "3.1", A,
        {"seq": "G I P E S", "no_after": "G", "clock": {"0": 0, "G": 600, "I": 1200, "P": 1300, "E": 1400, "S": 1500}}),
    "be38-another-item-with-impossible-times": (
        "As case ba01 on a chosen clock, with one more item in the item_list. Its earliest time is more than two hours after its latest time. It has nothing to do with the act, and its links take the order of the instruction and the statement away. The record states within authority.",
        "notice", "auth", W, "undecided:statement_too_early", "Its links still count, so it can order two other items, or take their order away.", "7", "bites",
        {"seq": "I P E S Z", "clock": {"0": 0, "I": (1200, 1210), "P": 1300, "E": 1400, "S": 1500, "Z": 500}}),
    # ------------------------------------------------------------------ -02: places that a second blind reader named
    "be56-the-contradiction-left-out": (
        "The items of case be12. The item_list leaves out the token that the point of no return names, and no evidence entry cites it. So nothing contradicts the digests, and the result is better than with the token.",
        "notice", "auth", W, W, "This happens where the item is out of form, or where the item or its token shows that a clock is wrong.", "7", A,
        {"seq": "I P R N E S", "clock": {"0": 0, "I": 600, "P": (3600, 3700), "R": 1200, "N": 1260, "E": 4000, "S": 4100}, "unlisted": "P"}),
    # ------------------------------------------------------------------ -02: places that the same reader named last
    "be57-parts-of-a-token-that-no-test-reads": (
        "The token over the grant has the SignedData version 9 and an unsigned attribute that is not DER. The signature covers neither.",
        "notice", "auth", W, W, "A checker does not test a part of a token that this section does not name.", "3.3", A, {"test_tsa": "unread-parts"}),
    "be58-certificate-element-with-an-indefinite-length": (
        "The certificates field of the token over the grant has one more element, and its length has the indefinite form.",
        "notice", "auth", W, "fail at step 2", "The length of each element of that field is one of the lengths above, so an element with an indefinite length stops the token.", "3.3", "bites", {"test_tsa": "indefinite-element"}),
    "be60-order-by-time-121-seconds": (
        "As case be09, but the times are 121 seconds apart. The latest time of the receipt is one second before the earliest time of the point of no return. The act took effect.",
        "notice", "auth", O, O, SIXTY, "3.3", A,
        {"seq": "I R N P E S", "clock": {"0": 0, "I": 600, "R": 1200, "N": 1800, "P": (1921, 1931), "E": 1941, "S": 1951}}),
    "be59-strangers-grant-with-terms-out-of-form": (
        "The item_list also lists a grant of a stranger, outside the chain. Its member terms is a number. The record states within authority.",
        "notice", "auth", W, WI, "The rules do not test the form of a member that they do not read, except the member terms of a grant.", "3.1", "bites", {"stranger": "grant"}),
    "be39-reason-that-is-a-number": (
        "As the case of an act that was stopped after a revocation, but the bank wrote the reason as a number. No rule reads the member.",
        "notice", "auth", W, W, "The rules do not test the form of a member that they do not read, except the member terms of a grant.", "3.1", A, {"seq": "I P E J R N X S", "reason": 5}),
    "be40-input-that-names-a-token": (
        "The input commit_rule names a witness token. The checker holds the token and relies on it.",
        "notice", "auth", WI, WI, "A witness token that an input names is not of the type that Section 5.2 gives.", "5.6", A, {"token_input": True}),
    "be41-token-that-two-entries-cite": (
        "Two evidence entries cite the token over the grant. The policy does not list the format of the second one. Step 2 is NOT RUN for it, and relies on the token for the first. The record states outside authority.",
        "notice", "auth", O, W, "Where several entries cite it, one entry on which step 2 relies is enough.", "5.2", "bites", {"cited_twice": True}),
    "be42-form-of-the-item-list-first": (
        "The item_list has an empty array as after. It also lists a digest that names nothing the checker holds. The rule tests the form first. The record states within authority.",
        "notice", "auth", W, WI, "Before it reads any listed bytes, the rule tests the type and the whole form of the item_list.", "5.2", "bites", {"bad_list": True}),
    "be43-strangers-item-out-of-form": (
        "The item_list lists an effect item that names no instruction. A key that is not the bank's signed it. The record states within authority.",
        "notice", "auth", W, WI, "Rule step 1 tests each item that the rule reads, whoever signed it.", "5.6", "bites", {"stranger": True}),
    "be44-input-that-no-entry-cites": (
        "The policy lets a rule read inputs from body. The input commit_rule comes from there. The checker holds the item that it names, and no evidence entry cites it.",
        "notice", "auth", W, None, "Step 2 does not rely on an item or token that no evidence entry cites.", "5.2", A, {"body_input": True}),
    "be45-key-with-a-part-of-small-order": (
        "The item_list lists one more item, about another act. Its key has a part of small order. Its signature holds when k is first reduced modulo L, and it does not hold with the whole integer k.",
        "notice", "auth", W, W, "The integer k of that section is first reduced modulo the group order L.", "3.1", A, {"small_order": True}),
    "be46-token-with-two-signer-infos": (
        "The token over the grant has the same SignerInfo twice.",
        "notice", "auth", W, "fail at step 2", ONE_SIGNER, "3.3", A, {"test_tsa": "two-signers"}),
    "be47-token-with-no-signed-attributes": (
        "The SignerInfo of the token over the grant has no signed attributes. Its signature is over the TSTInfo itself.",
        "notice", "auth", W, "fail at step 2", ONE_SIGNER, "3.3", A, {"test_tsa": "no-attributes"}),
    "be48-accuracy-of-1000-milliseconds": (
        "As case be10, but each token states its accuracy as 1000 milliseconds. RFC 3161 allows 1 to 999.",
        "notice", "auth", O, O, "The parts of an accuracy are added as they stand, and their range is not tested.", "3.3", A,
        {"seq": "I R N P E S", "accuracy": "millis", "clock": {"0": 0, "I": 600, "R": 1200, "N": 1800, "P": (1810, 1812), "E": 1814, "S": 1816}}),
    "be49-token-with-a-long-length": (
        "The first length in the token over the grant takes four octets, and two are enough.",
        "notice", "auth", W, W, "A length can take more octets than it needs.", "3.3", A, {"test_tsa": "long-length"}),
    "be50-token-without-its-certificate": (
        "The token over the grant does not hold the certificate of its signer.",
        "notice", "auth", W, "not run at step 2", "Each certificate on the path below the root comes from the token.", "3.3", A, {"test_tsa": "no-certificate"}),
    "be51-root-whose-own-signature-is-wrong": (
        "The token over the grant chains to a test root. The signature that this root has over itself is changed on purpose.",
        "notice", "auth", W, W, "The signature that a root has over itself is not tested.", "3.3", A, {"test_tsa": "broken-root"}),
    "be52-item-list-before-the-other-inputs": (
        "The item_list of case be42, and the input of case be44, which no evidence entry cites. The rule tests the item_list first. The record states within authority.",
        "notice", "auth", W, WI, "So a wrong form of the item_list gives its result before an input that is bound to body is read.", "5.2", "bites", {"bad_list": True, "body_input": True}),
    "be53-token-with-an-element-that-is-no-certificate": (
        "The certificates field of the token over the grant has one more element, and it is not a certificate.",
        "notice", "auth", W, W, "An element of its certificates field that is not a certificate in DER is not used.", "3.3", A, {"test_tsa": "no-certificate-too"}),
    "be54-signed-attributes-in-another-order": (
        "The signature of the token over the grant was made over the signed attributes in the order of DER. The token has them in another order.",
        "notice", "auth", W, "not run at step 2", "The signature is tested over the signed attributes as the token has them, with the first octet changed to 0x31.", "3.3", A, {"test_tsa": "other-order"}),
    "be55-terms-of-a-sub-grant-out-of-form": (
        "The member terms of agent A's sub-grant is a number. The rule reads the terms of the root grant only, and it tests the form of every one. The record states within authority.",
        "notice", "auth", W, WI, "The rules do not test the form of a member that they do not read, except the member terms of a grant.", "3.1", "bites", {"seq": "G I P E S", "sub_terms": 5}),
}
def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---------------------------------------------------------------------------------------------- RFC 3161 request

def _der(tag, content):
    n = len(content)
    if n < 128:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def _int(v):
    b = v.to_bytes((v.bit_length() + 8) // 8 or 1, "big")
    return _der(0x02, b)


SHA256_ALG = _der(0x30, _der(0x06, bytes.fromhex("608648016503040201")) + b"\x05\x00")


def stamp(data):
    """Ask TSA for a token over SHA-256(data). Returns the TimeStampToken's DER bytes."""
    digest = hashlib.sha256(data).digest()
    req = _der(0x30, _int(1) + _der(0x30, SHA256_ALG + _der(0x04, digest)) + _int(secrets.randbits(63)) +
               _der(0x01, b"\xff"))
    r = urllib.request.Request(TSA, data=req, headers={"Content-Type": "application/timestamp-query",
                                                       "User-Agent": "verdict-record-test-vectors-build"})
    for wait in (2, 5, 10, 20, None):            # the service is public and free: ask again after a pause
        try:
            resp = urllib.request.urlopen(r, timeout=15).read()
            break
        except OSError:
            if wait is None:
                raise
            time.sleep(wait)
    # TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken TimeStampToken OPTIONAL }
    sys.path.insert(0, os.path.join(HERE, "held"))
    import agent_authority_02 as A
    _, s, e = A._tlv(resp, 0)
    kids = A._children(resp, s, e)
    st = A._children(resp, kids[0][2], kids[0][3])
    if resp[st[0][2]:st[0][3]] not in (b"\x00", b"\x01") or len(kids) < 2:
        raise RuntimeError("the TSA did not grant a token")
    tok = resp[kids[1][1]:kids[1][3]]
    if A.parse_token(tok)["imprint"] != digest.hex():
        raise RuntimeError("the TSA's token is over other bytes")
    time.sleep(STEP)
    return tok


class TestTsa:
    """A test time-stamp authority. Its keys are made when this script starts, held in memory only, and never written."""
    ROOT = ENDED = BROKEN = None

    @classmethod
    def _cert(cls, name, key, issuer, issuer_key, ca, eku, kind=None):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        t = datetime.datetime.now(datetime.timezone.utc)
        n = lambda x: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, x)])
        c = (x509.CertificateBuilder().subject_name(n(name)).issuer_name(n(issuer)).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(t - datetime.timedelta(days=1))
             .not_valid_after(t - datetime.timedelta(hours=1) if kind == "ended-root" and ca else t + datetime.timedelta(days=3650))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if eku:
            more = [ExtendedKeyUsageOID.CODE_SIGNING] if kind == "two-purposes" else []
            c = c.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING] + more), critical=True)
        if kind == "key-usage":
            c = c.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                              key_agreement=True, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        return c.sign(issuer_key, hashes.SHA256())

    @classmethod
    def root(cls):
        from cryptography.hazmat.primitives.asymmetric import ec
        if cls.ROOT is None:
            k = ec.generate_private_key(ec.SECP256R1())
            cls.ROOT = (k, cls._cert("Test root of agent-authority-02", k, "Test root of agent-authority-02", k, True, False))
        return cls.ROOT

    @classmethod
    def ended(cls):                               # ca12: a root whose period is over
        from cryptography.hazmat.primitives.asymmetric import ec
        if cls.ENDED is None:
            k = ec.generate_private_key(ec.SECP256R1())
            cls.ENDED = (k, cls._cert("Test root whose period has ended", k, "Test root whose period has ended", k, True, False, "ended-root"))
        return cls.ENDED

    @classmethod
    def broken(cls):                              # be51: a root whose signature over itself does not hold
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        if cls.BROKEN is None:
            k, name = ec.generate_private_key(ec.SECP256R1()), "Test root whose own signature is wrong"
            der = cls._cert(name, k, name, k, True, False).public_bytes(serialization.Encoding.DER)
            cls.BROKEN = (k, x509.load_der_x509_certificate(der[:-1] + bytes([der[-1] ^ 1])))
        return cls.BROKEN

    def __init__(self, kind, at=None, accuracy=None):
        self.kind, self.at, self.accuracy = kind, at, accuracy

    def token(self, data):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        rk, rc = self.root()
        key, certs = ec.generate_private_key(ec.SECP256R1()), []
        if self.kind == "not-a-ca":
            mk = ec.generate_private_key(ec.SECP256R1())
            certs.append(self._cert("Test certificate, not a CA", mk, "Test root of agent-authority-02", rk, False, False))
            signer = self._cert("Test time-stamp signer", key, "Test certificate, not a CA", mk, False, True)
        else:
            if self.kind == "ended-root":
                rk, rc = self.ended()
            if self.kind == "broken-root":
                rk, rc = self.broken()
            signer = self._cert("Test time-stamp signer", key, next(iter(rc.subject)).value,
                                rk, False, True, self.kind)
        certs.insert(0, signer)
        sha1 = self.kind == "sha1"
        alg = _der(0x30, _der(0x06, bytes.fromhex("2b0e03021a"))) if sha1 else SHA256_ALG
        h = hashes.SHA1() if sha1 else hashes.SHA256()
        md = lambda x: (hashlib.sha1 if sha1 else hashlib.sha256)(x).digest()
        if self.kind == "nano":
            gt = self.at.strftime("%Y%m%d%H%M%S.%f") + "5Z"          # 500 nanoseconds after the time that is given
        elif self.kind == "clock":
            gt = self.at.strftime("%Y%m%d%H%M%SZ")
        else:
            gt = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S" + (".500Z" if self.kind == "zeros" else "Z"))
        oid = lambda x: _der(0x06, bytes.fromhex(x))
        tst = _der(0x30, _int(1) + oid("2a0304") + _der(0x30, SHA256_ALG + _der(0x04, hashlib.sha256(data).digest()))
                   + _int(secrets.randbits(63)) + _der(0x18, gt.encode())
                   + (_der(0x30, b"" if self.accuracy == "empty" else _der(0x80, _int(1000)[2:]) if self.accuracy == "millis" else _int(self.accuracy)) if self.accuracy else b""))
        attrs = sorted([_der(0x30, oid("2a864886f70d010903") + _der(0x31, oid("2a864886f70d0109100104"))),
                        _der(0x30, oid("2a864886f70d010904") + _der(0x31, _der(0x04, md(tst))))])
        sig = key.sign(tst if self.kind == "no-attributes" else _der(0x31, b"".join(attrs)), ec.ECDSA(h))
        if self.kind == "other-order":            # be54: the signature was made over the sorted attributes
            attrs.reverse()
        sid = _der(0x30, signer.issuer.public_bytes() + _int(signer.serial_number))
        si = _der(0x30, _int(1) + sid + alg + (b"" if self.kind == "no-attributes" else _der(0xA0, b"".join(attrs)))
                  + _der(0x30, oid("2a8648ce3d0401" if sha1 else "2a8648ce3d040302")) + _der(0x04, sig)
                  + (_der(0xA1, bytes.fromhex("30800000")) if self.kind == "unread-parts" else b""))       # be57
        cs = b"".join(sorted(c.public_bytes(serialization.Encoding.DER) for c in (certs if self.kind != "no-certificate" else certs[1:])))
        if self.kind == "no-certificate-too":     # be53
            cs += _der(0x30, _int(5))
        if self.kind == "indefinite-element":     # be58
            cs += bytes.fromhex("30800201050000")
        sd = _der(0x30, _int(9 if self.kind == "unread-parts" else 3) + _der(0x31, alg) + _der(0x30, oid("2a864886f70d0109100104") + _der(0xA0, _der(0x04, tst)))
                  + _der(0xA0, cs) + _der(0x31, si * (2 if self.kind == "two-signers" else 1)))
        time.sleep(0 if self.kind == "clock" else STEP)
        whole = oid("2a864886f70d010702") + _der(0xA0, sd)
        return b"\x30\x84" + len(whole).to_bytes(4, "big") + whole if self.kind == "long-length" else _der(0x30, whole)


# ---------------------------------------------------------------------------------------------------- parties

class Party:
    def __init__(self, name):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        self.name = name
        self._k = Ed25519PrivateKey.generate()           # held in memory only; never written or printed
        self.public = self._k.public_key().public_bytes(serialization.Encoding.Raw,
                                                        serialization.PublicFormat.Raw).hex()

    def sign(self, item, high_s=False):
        sig = self._k.sign(canonical(item))
        if high_s:                                       # ca04: S plus the group order (RFC 8032 Section 5.1.7)
            order = 2 ** 252 + 27742317777372353535851937790883648493
            sig = sig[:32] + (int.from_bytes(sig[32:], "little") + order).to_bytes(32, "little")
        return canonical({"item": item, "key": self.public, "sig": base64.b64encode(sig).decode()})


P = {n: Party(n) for n in ("alice", "agent-a", "agent-b", "example-operator", "other-operator", "example-bank",
                           "example-rail", "example-assessor")}


L = 2 ** 252 + 27742317777372353535851937790883648493


def small_order_item(item):                      # be45: a key a*B + T, where T has the order 8, and a signature that needs k mod L
    p = 2 ** 255 - 19
    curve_d = -121665 * pow(121666, p - 2, p) % p

    def add(a, b):
        x = curve_d * a[0] * b[0] * a[1] * b[1] % p
        return (a[0] * b[1] + b[0] * a[1]) * pow(1 + x, p - 2, p) % p, (a[1] * b[1] + a[0] * b[0]) * pow(1 - x, p - 2, p) % p

    def times(n, a):
        out = (0, 1)
        while n:
            out, a, n = add(out, a) if n & 1 else out, add(a, a), n >> 1
        return out

    def point(b):                                # RFC 8032 Section 5.1.3
        y = int.from_bytes(b, "little")
        sign, y = y >> 255, y & (1 << 255) - 1
        u, w = (y * y - 1) % p, (curve_d * y * y + 1) % p
        x = u * pow(w, 3, p) * pow(u * pow(w, 7, p), (p - 5) // 8, p) % p
        if (w * x * x - u) % p:
            x = x * pow(2, (p - 1) // 4, p) % p
        return (p - x if x & 1 != sign else x), y

    enc = lambda a: (a[1] | (a[0] & 1) << 255).to_bytes(32, "little")
    base = point(bytes.fromhex("58" + "66" * 31))
    t = point(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
    assert times(8, t) == (0, 1) != times(4, t)
    a = secrets.randbelow(L)
    key, message = enc(add(times(a, base), t)), canonical(item)
    while True:
        r = secrets.randbelow(L)
        big_r = enc(times(r, base))
        k = int.from_bytes(hashlib.sha512(big_r + key + message).digest(), "little")
        if k % L % 8 == 0 and k % 8:
            return canonical({"item": item, "key": key.hex(), "sig": base64.b64encode(big_r + ((r + k % L * a) % L).to_bytes(32, "little")).decode()})


def d(b):
    return hashlib.sha256(b).hexdigest()




PAYEE = "DE89370400440532013000"
OTHER_PAYEE = "ES9121000418450200051332"
NOT_KNOWN = [{"field": "effort", "cause": "no_access", "reason": "The supplier of the model does not disclose the effort level that ran."}]
LIMITS = [{"field": "the bank's receipts and point of no return", "cause": "not_assessed", "reason": "Only the bank signed them. No other party confirmed them."},
          {"field": "a revocation that the bank's notice statement leaves out", "cause": "not_assessed", "reason": "No log was read for one."}]
CLAIM = {"auth": "The agent acted within its principal's authority for the instruction.",
         "acts": "The acts statement lists the named instruction if a revocation event is shown before it."}
ACTION = "payment:EUR"


class Timeline:
    """One case: items in the order made. Each item's "after" names the last witness token so far."""

    def __init__(self, name, clock=None, accuracy=None, no_after=""):
        self.name = name
        self.last_token, self.also, self.no_after = None, [], no_after     # no_after: the steps whose item names no token
        self.clock, self.accuracy = clock, accuracy   # be08 to be13, be23, be36 to be38: the time of each token, in seconds from base
        self.base = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(hours=4)
        self.step, self.first, self.gaps = "0", None, []
        self.entries = []                        # evidence entries, in the order cited
        self.items = []                          # bytes, same order

    def cite(self, b, fmt):
        if d(b) not in [e["sha256"] for e in self.entries]:
            self.items.append(b)
            self.entries.append({"format": fmt, "sha256": d(b)})
        return [e["sha256"] for e in self.entries].index(d(b))

    def at(self, seconds):
        return TestTsa("clock", self.base + datetime.timedelta(seconds=seconds), self.accuracy).token

    def event(self, party, item, witness=True, after=True, fault=None, tsa=None):
        if self.clock and witness:
            x = self.clock[self.step]
            if isinstance(x, tuple):              # no link to the item before: after names a fresh token over the grant
                self.last_token = self.at(x[0])(self.first)
                self.gaps.append(self.last_token)
            tsa = self.at(x[1] if isinstance(x, tuple) else x)
        if self.last_token is not None and after and self.step not in self.no_after:
            item, self.also = dict(item, after=[d(self.last_token)] + self.also), []
        elif self.step == "E":                    # be30: the next item names this token and the one before it
            self.also = [d(self.last_token)]
        if fault == "array":
            item = [item]
        if fault == "fraction":
            item = dict(item, note=1.5)
        b = P[party].sign(item, high_s=fault == "high_s")
        tok = None
        if witness:
            tok = tsa(b) if tsa else stamp(b)
            self.last_token = tok
        else:
            time.sleep(0 if self.clock else STEP)
        self.first = self.first or b
        return b, tok



def grant_item(principal, agent, limit, terms, parent=None):
    return {"type": "grant", "principal": P[principal].public, "agent_key": P[agent].public,
            "operator": P["example-operator"].public, "terms": d(terms),
            "scope": [dict({"action": ACTION, "object": PAYEE}, **({"limit": limit} if limit else {}))],
            "not_before": (datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) -
                           datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "not_after": (datetime.datetime.now(datetime.timezone.utc) +
                          datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "parent": parent}


OTHER_FORMAT = "urn:example:verdict-record:format:opaque"   # bb19: a format the policy does not list
# The authority rule as -01 names it: the digest of the posted -01 text, which the -01 module holds.
RULE_01 = _AA._ni("021fe7048bc55b644b31171647bb31bce48147b950678083628fb6fdbb261adb", "authority")


def run_case(name, terms, commit, rule_names):
    situation, tk, which, stated, result, sentence, sec, role, var = CASES[name]
    wit = var.get("witness", True)
    t = Timeline(name, var.get("clock"), var.get("accuracy"), var.get("no_after", ""))
    read = []                                    # (bytes, token) of every item the rule reads through items
    gi = grant_item("alice", "agent-a", None if "total" in var else var.get("root_limit", "50000"), terms[tk])
    if "total" in var:
        gi["scope"][0]["total"] = var["total"]
        gi["scope"].append({"action": ACTION, "object": OTHER_PAYEE, "limit": "50000"})
    if "second_limit" in var:
        gi["scope"].append({"action": ACTION, "object": PAYEE, "limit": var["second_limit"]})
    if var.get("ended"):                         # bd03: the period is over before the instruction
        gi["not_after"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if var.get("small"):
        gi["not_before"], gi["not_after"] = gi["not_before"].lower(), gi["not_after"].lower()
    if var.get("year0"):
        gi["not_before"] = "0000-01-01T00:00:00Z"
    tsa_kind = var.get("test_tsa")
    if tsa_kind == "nano":                       # ca08: the token states a time 30 seconds from now, and the grant ends 60 seconds later
        at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=30)
        gi["not_after"] = (at + datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if "ends" in var:                            # be13, be23: the end of the grant on the chosen clock
        gi["not_after"] = (t.base + datetime.timedelta(seconds=var["ends"])).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    g0, g0t = t.event(var.get("root_signer", "alice"), gi, witness=wit,
                      tsa=TestTsa(tsa_kind).token if tsa_kind not in (None, "nano") else None)
    grant, agent, amount = g0, "agent-a", var.get("amount", "12000")
    key = P[var["key"]].public if "key" in var else None
    seq = var.get("seq", "I T P E S" if "earlier" in var else "I P E S").split()
    payee = var.get("payee", PAYEE)
    firsts = []                                  # the instruction of the first act of a task (bd01, bd02)
    chain = [(g0, g0t)]
    rev = ins = req = revoked = None
    told = []                                    # each notice that the bank received: the grant, the revocation, the receipt
    bindings = {}
    special = {}                                 # bytes -> "uncite" or "format": bb18 and bb19

    def binding_for(a):                          # the operator binds the acting agent's key, once per timeline
        if a not in bindings:
            b, bt = t.event(var.get("binding_signer", "example-operator"),
                            {"type": "operator_binding", "agent_key": P[var.get("binding_agent", a)].public},
                            witness=False)
            bindings[a] = b
            read.append((b, bt))
        return bindings[a]

    for step in seq:
        t.step = step
        if step == "G":                       # agent A gives agent B a sub-grant within its own
            sub = grant_item("alice", "agent-b", var.get("sub_limit", "20000"), terms[tk], parent=d(g0))
            g1, g1t = t.event("agent-a", dict(sub, terms=var.get("sub_terms", sub["terms"])), witness=wit)
            chain.insert(0, (g1, g1t))
            grant, agent, amount = g1, "agent-b", var.get("sub_amount", "10000")
        elif step == "W":                     # time passes: the grant ends, and a second token over it shows the later time
            time.sleep(70)                    # longer than the accuracy that the token does not state
            t.last_token = stamp(g0)
            read.append((None, t.last_token))
        elif step in ("I", "J", "L"):
            if step == "J":
                firsts.append(ins)
            act = {"action": ACTION, "object": payee, "amount": amount}
            asked = dict(act, amount=var.get("request_amount", amount))
            if var.get("no_amount"):
                del act["amount"], asked["amount"]
            req_dg = None
            if step == "J" and var.get("same_request"):      # be26: the bank names the request of the first instruction again
                req_dg = d(req)
            elif var.get("request") != "none":
                bind = binding_for(agent)
                model, version = var.get("model", ["example-model-a", "2026-11-30"])
                rq = {"type": "request", "grant": d(terms[tk]) if var.get("request_grant") == "terms" else d(grant), "act": asked,
                      "model": model, "model_version": version, "operator_binding": d(bind)}
                if "effort" in var:
                    rq["effort_source"] = var["effort"][1]
                    if var["effort"][0]:
                        rq["effort"] = var["effort"][0]
                if var.get("drop"):
                    del rq[var["drop"]]
                req, rqt = t.event(var.get("request") if var.get("request") in P else agent, rq, witness=False)
                req_dg = d(req)
                if var.get("request") != "unlisted":
                    read.append((req, rqt))
            if var.get("request_member") == "binding":
                req_dg = d(bindings[agent])
            item = {"type": "instruction", "grant": d(grant), "authenticated_by_key": key or P[agent].public,
                    "act": act, "request": req_dg}
            ins, it = t.event("example-bank", item, witness=(step in "IJ" and wit),
                              tsa=TestTsa("nano", at).token if tsa_kind == "nano" else None)
            if it:
                read.append((None, it))
        elif step == "R":                     # the principal revokes the top grant
            revoked = chain[-1][0]
            rev, rt = t.event("alice", {"type": "revocation", "grant": d(revoked)})
            read += [(rev, rt)]
        elif step == "Y":                     # be31: a revocation with no token yet; "y" gives the token
            revoked = chain[-1][0]
            rev, _ = t.event("alice", {"type": "revocation", "grant": d(revoked)}, witness=False)
        elif step == "y":
            t.also, t.last_token = [d(t.last_token)], stamp(rev)
            read.append((rev, t.last_token))
        elif step == "Z":                     # be38: an item whose after names a later token than the token over it
            late = t.at(9000)(g0)
            z = P["example-rail"].sign({"type": "commit_rule", "act": "another act", "point_of_no_return": "another moment", "after": [d(late)]})
            read += [(z, t.at(t.clock["Z"])(z)), (None, late)]
        elif step == "K":                     # agent A's revocation statement about the sub-grant
            q, qt = t.event("agent-a", {"type": "revocation_statement", "grant": d(chain[0][0]), "revocations": []})
            read += [(q, qt)]
        elif step in ("U", "V"):              # U: a revocation of the sub-grant. V: agent A revokes the grant above its own
            revoked = chain[0 if step == "U" else -1][0]
            rev, rt = t.event(var.get("revoker", "alice") if step == "U" else "agent-a", {"type": "revocation", "grant": d(revoked)})
            read += [(rev, rt)]
        elif step == "N":
            rcpt, nt = t.event("example-bank", {"type": "notice_receipt", "revocation": d(rev)})
            told.append((revoked, rev, rcpt))
            read += [(rcpt, nt)]
        elif step == "T":                     # the bank's list of earlier acts, for the top grant
            def one(e, number):
                e = list(e) + [None]
                a = {"action": ACTION, "object": OTHER_PAYEE if e[2] == "other" else PAYEE}
                if e[0] is not None:
                    a["amount"] = e[0]
                return {"number": number, "instruction": d(ins) if e[2] == "self" else secrets.token_hex(32), "act": a,
                        "outcome": e[1]}
            earlier = [] if len([1 for b, _ in read if b and b'"act_list"' in b]) else [one(e, n) for n, e in enumerate(var["earlier"], 1)]
            number = var.get("number", 1 + len(var["earlier"]))
            for i, n in var.get("renumber", {}).items():
                earlier[i]["number"] = n
            earlier = [e for i, e in enumerate(earlier) if i not in var.get("left_out", ())]
            before_list = t.last_token
            x, xt = t.event(var.get("list_signer", "example-bank"),
                            {"type": "act_list", "grant": d(chain[-1][0]), "instruction": d(ins), "number": number, "earlier": earlier},
                            after=not var.get("list_no_after"))
            if var.get("list_no_after"):      # bc07: only the list is without a link, so only its own condition fails
                t.last_token = before_list
            read += [(x, xt)]
        elif step in ("P", "E", "X"):
            typ = {"P": "point_of_no_return", "E": "effect", "X": "act_stopped"}[step]
            ev = {"type": typ, "instruction": d(ins)}
            if step == "X" and "reason" in var:
                ev["reason"] = var["reason"]
            x, xt = t.event("example-bank", ev)
            read += [(x, xt)]
        elif step == "S":                     # the notice statement, made when the bank is asked
            notices = [{"grant": d(g), "revocation": d(x), "receipt": d(y)} for g, x, y in told[-1 if var.get("last_notice") else 0:]]
            if var.get("notice_extra"):
                notices[0]["note"] = "a member that Section 3.2 does not name"
            s, st = t.event("example-bank", {"type": "notice_statement", "grants": [d(g) for g, _ in chain],
                                             "notices": notices},
                            fault=next((f for f in ("array", "high_s", "fraction") if var.get(f) == "S"), None))
            read += [(s, st)]
            if var.get("uncite") == "S":
                special[s] = "uncite"
            if var.get("format_of") == "S":
                special[s] = "format"
        elif step == "Q":                     # the principal's revocation statement, made when it is asked
            q, qt = t.event("alice", {"type": "revocation_statement", "grant": d(chain[-1][0]),
                                      "revocations": [d(rev)] if rev else []})
            read += [(q, qt)]
        elif step == "A":                     # the acts statement for the period after the revocation
            a, at = t.event("example-bank", {"type": "acts_statement", "grant": d(grant), "acts": [d(ins)] if var.get("acts_listed") else []})
            read += [(None, at)]
            acts = a
    read += [(None, x) for x in t.gaps]
    read += [(b, None) for b in firsts]        # the first act of a task: listed, and about another instruction
    for g, gt in chain:                       # every grant in the chain and its token; the input grant is cited
        read = [(g, gt)] + read               # as an input, so only its token goes into items
    # ---- the record: draft-wright-verdict-record-07 (v "verdict-record/2", not_checked)
    inputs = {"instruction": {"evidence": t.cite(ins, AUTH_ITEM)}, "grant": {"evidence": t.cite(grant, AUTH_ITEM)},
              "terms": {"evidence": t.cite(terms[tk], AUTH_ITEM)}}
    if which == "auth":
        if not var.get("body_input"):         # be40: the input names the token over the grant
            inputs["commit_rule"] = {"evidence": t.cite(g0t, ITEM) if var.get("token_input") else t.cite(commit, AUTH_ITEM)}
    else:
        inputs["acts_statement"] = {"evidence": t.cite(acts, AUTH_ITEM)}
    listed = []
    if var.get("unlisted") == "P":            # be56: the token that the point of no return names is left out
        out = [a for b, _ in read if b and b'"point_of_no_return"' in b for a in json.loads(b)["item"].get("after", [])]
        read = [(None if b and d(b) in out else b, None if x and d(x) in out else x) for b, x in read]
    for b, tok in read:
        for x, fmt in ((b, AUTH_ITEM), (tok, ITEM)):
            if x is not None and d(x) not in listed and x not in (ins, grant, terms[tk]):
                if special.get(x) != "uncite":            # bb18: listed, not cited
                    t.cite(x, OTHER_FORMAT if special.get(x) == "format" else fmt)
                listed.append(d(x))
    if var.get("list_twice"):                 # be21
        listed += [d(b) for b, _ in read if b and any(x in b for x in (b'"point_of_no_return"', b'"effect"', b'"notice_statement"'))]
    if var.get("stranger") or var.get("small_order"):          # be43, be45, be59: one more item, with no token
        x = P["example-rail"].sign(dict(grant_item("example-rail", "agent-b", None, terms[tk]), terms=9) if var["stranger"] == "grant" else {"type": "effect"}) if var.get("stranger") else small_order_item(
            {"type": "commit_rule", "act": "another act", "point_of_no_return": "another moment"})
        t.cite(x, AUTH_ITEM)
        listed.append(d(x))
    lst = {"type": "item_list", "items": listed}
    if var.get("bad_list"):                   # be42
        lst = {"type": "item_list", "items": listed + [d(b"nothing that the checker holds")], "after": []}
    lst = P["example-assessor"].sign(lst)
    body = {"claim": {"text": CLAIM[which]}}
    if var.get("cited_twice"):                # be41
        t.entries.append({"format": OTHER_FORMAT, "sha256": d(g0t)})
    if var.get("body_input"):                 # be44: the checker holds the item, and no entry cites it
        t.items.append(commit)
        body["commit_rule"], inputs["commit_rule"] = d(commit), "commit_rule"
    inputs["items"] = {"evidence": t.cite(lst, AUTH_ITEM)}
    rec = {"v": "verdict-record/2", "kind": "check-run", "key": issuer_key("sencor/examples/agent-authority-02/" + name),
           "version": 1, "supersedes": None, "writer": "example-assessor",
           "actor": {"type": "system", "id": "agent-authority-02-example-builder", "model": "none", "model_version": "0"},
           "act_time": now(), "evidence": t.entries,
           "check": {"rule": RULE_01 if var.get("rule_name") == "01" else rule_names[which], "inputs": dict(sorted(inputs.items())), "result": stated},
           "body": body,
           "not_checked": NOT_KNOWN if var.get("effort", [1])[0] is None else LIMITS if var.get("says_limits") else []}
    rb = canonical(rec)
    rt = stamp(rb)                            # the record's own upper time bound, from the same witness
    return t, rb, rt


def main():
    from cryptography.hazmat.primitives.serialization import Encoding
    PEM = Encoding.PEM
    anchors = {"note": "Trust anchors of this example's checker. time_stamp_roots: the root a witness token must "
                       "chain to, copied from the operating system's trust store. Parties are named by the keys in "
                       "the items (draft Section 3.1), so no party key is listed here. The test parties' private keys "
                       "were held in memory by build.py and never written. Four roots are test roots, and the name of each says which cases use it.",
               "time_stamp_roots": {"DigiCert Trusted Root G4": open(ROOT_PEM).read(),
                                    "Test root, for cases ca06 to ca11, ca13, be08 to be13, be23, be36 to be38, be46 to be50, be53, be54, be56 to be58 and be60 only": TestTsa.root()[1].public_bytes(PEM).decode(),
                                    "Test root whose period has ended, for case ca12 only": TestTsa.ended()[1].public_bytes(PEM).decode(),
                                    "Test root whose own signature is wrong, for case be51 only": TestTsa.broken()[1].public_bytes(PEM).decode()}}
    old, blind = os.path.join(HERE, "held", "agent_authority_anchors.json"), "Test root, for the blind cases only"
    if os.path.exists(old):                       # blind/ was built once; its root stays when the open cases are built again
        with open(old) as f:
            anchors["time_stamp_roots"].update({k: v for k, v in json.load(f)["time_stamp_roots"].items() if k == blind})
    with open(os.path.join(HERE, "held", "agent_authority_anchors.json"), "w") as f:
        json.dump(anchors, f, indent=1, sort_keys=True)
        f.write("\n")
    _AA.ANCHORS = anchors
    A = _AA
    rule_names = {"auth": A.RULE_AUTH, "acts": A.RULE_ACTS}
    flat = " ".join(re.sub(r"\n+Wright +Expires[^\n]*\n\f?\n*Internet-Draft[^\n]*\n", "\n", TEXT).split())      # without the lines between two pages
    for name, c in CASES.items():             # every case's sentence must be in the text it is built for
        if " ".join(c[5].split()) not in flat:
            sys.exit("decided_by of %s is not in the text: %r" % (name, c[5]))
    terms = {k: P["example-bank"].sign({"type": "terms", "effective_on": k,
                                        "text": {"issue": "A revocation takes effect when the customer issues it.",
                                                 "notice": "The customer stays responsible for an agent's requests "
                                                           "until the bank is notified of the revocation."}[k]})
             for k in ("issue", "notice")}
    commit = P["example-rail"].sign({"type": "commit_rule", "act": "payment",
                                     "point_of_no_return": "the payer's bank has accepted the payment order and "
                                                           "passed it to the rail; it can no longer be revoked"})
    os.makedirs(os.path.join(HERE, "cases"), exist_ok=True)

    def build(name):
        situation, tk, which, stated, result, sentence, sec, role, var = CASES[name]
        t, rb, rt = run_case(name, terms, commit, rule_names)
        rtok = A.parse_token(rt)               # Section 3.3: the accuracy of the record's own token is read in the same way
        utb = A.rfc3339(rtok["gentime"] + (0 if var.get("plain_bound") else A._accuracy(rtok)))
        if var.get("test_tsa") == "nano":      # ca08: its token states a time to come, so the record is bound after it
            utb = A.rfc3339(rtok["gentime"] + A._accuracy(rtok) + 120)
        same = stated == result
        state, named = ("released", "PASS") if same else ("refused", "FAIL at step 3")
        if result is None:                    # the checker cannot run the rule: it does not hold the rule or an item
            state, named = "held", "NOT RUN at step 3"
        if result == "not run at step 2":     # step 2 does not rely on an item the rule reads
            state, named, result = "held", "NOT RUN at step 2", None
        if result == "fail at step 2":        # an item the rule reads does not parse
            state, named, result = "refused", "FAIL at step 2", None
        v = {"name": name, "material": "built: test parties; each event made in the order stated and stamped by "
                                       "an outside time-stamp authority when made, except where the case says not",
             "description": situation, "section": SEC + sec, "decided_by": sentence,
             "authority_draft_text_sha256": A.SOURCE["text_sha256"],
             "record_b64": base64.b64encode(rb).decode(),
             "record_time_stamp_token_b64": base64.b64encode(rt).decode(),
             "evidence_items": [{"b64": base64.b64encode(x).decode()} for x in t.items],
             "policy": dict(POL, inputs_from_evidence_only=False) if var.get("body_input") else POL, "upper_time_bound": utb,
             "expected": {"state": state, "named": named, "result": result, "role": role},
             "hold": HOLD}
        json.dump(v, open(os.path.join(HERE, "cases", name + ".json"), "w"), separators=(",", ":"))
        return "built %s items %d upper bound %s" % (name, len(t.items), utb)

    # Five timelines at a time. Each one is made in order; no case reads another.
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        for line in pool.map(build, CASES):
            print(line, flush=True)


if __name__ == "__main__":
    main()
