# Rule: a decision receipt passes Section 3 for Case 1

This text specifies one rule for a verdict record. The rule runs a check of another draft again over held bytes.
That draft is draft-gruszka-audit-decision-receipts-16. Below, "the receipt draft" means that draft.

## Inputs

The rule takes exactly nine inputs. Each input is a JSON string.

| Input | Read from | Meaning |
|---|---|---|
| receipt | evidence, no pointer | the digest of the receipt bytes, the envelope included |
| payload | evidence, no pointer | the digest of the payload bytes P, held as an item of its own |
| action | evidence, no pointer | the digest of the action bytes |
| approval_record | evidence, no pointer | the digest of the approval record bytes |
| evaluation_time | body | the time T of Section 3.1 of the receipt draft |
| decision_key | body | the Ed25519 public key, in base64 with padding |
| decision_maker | body | the expected decisionMaker.id |
| audience | body | the expected audience |
| nonce | body | the expected nonce |

The first four inputs are digests. The rule reads the held bytes with each digest itself. An input whose digest names
no held item cannot be read, so step 3 is NOT RUN.

The column "Read from" says how a record binds each input. A record that binds one in another way is not the record
that this text describes. The rule still runs on the values that it gets.

The five inputs from body are statements of the writer of the record. The report of the checker names them.

The rule also reads one input of the checker: its trust anchors. They are the trust policy of Section 3.1 of the
receipt draft. The rule never reads them from the record.

## Procedure

The rule runs these parts in this order. It stops at the first part that does not hold.

1. Section 3.1 of the receipt draft: evaluation_time is a timestamp of its Section 3.8.
2. Steps 1 to 10 of Section 3.2 of the receipt draft, with the DSSE binding of its Section 3.10. The key of step 3 is
   decision_key. A decision_key that is not base64 of a usable key fails step 3. Step 8 holds only if two tests hold.
   The member decisionMaker.id equals decision_maker. The checker's trust anchors bind decision_key to decision_maker.
3. Case 1 of Section 3.3 of the receipt draft.
4. The payload item: its bytes equal the payload bytes P of the receipt.

## Results

The result is an object with exactly four members.

- result: "pass" or "fail".
- content_root: the content root R of step 5 of the receipt draft, or null where the rule stops at or before step 8.
- failed_at: null for a pass. For a fail, it is one of these strings: "3.1", "3.2 step N" with N from 1 to 10 but not
  5, "3.3 Case 1", or "payload item".
- order: always "not established". The section "The order of the events" says why.

The rule gives a result for every set of nine strings whose first four name held items. It never declines.

Where a record cites the receipt in the format of the receipt draft, step 2 also runs steps 1 to 8. A receipt that
fails them there is not relied on, or does not parse. Step 3 is then NOT RUN, or step 2 FAILs. So such a record is not
released, also when its stated result is "fail".

## How the rule reads and compares

- Numbers: the rule reads each JSON number as the nearest IEEE 754 binary64 value. In P and in the approval record, a
  number outside that range fails the step that parses the item. In P, step 4 also limits integers. The rule compares
  no number of the envelope.
- Times: the rule compares the timestamps that the items state, as the instants they name. This is the comparison that
  the receipt draft asks for. It is a test of stated values.
- Digests: the rule compares lowercase hex strings, character by character.
- Absent values: no input of this rule can be absent. A member that is absent from the receipt or from the approval
  record is read as the receipt draft states.

## The order of the events

The act is the action that the receipt decides on. Each input from evidence belongs before the last point at which the
act could still be stopped:

- approval_record: the approval comes before the decision.
- action: the bytes are the proposed action. They do not show that the act took place.
- receipt and payload: the type preActionAuthorization is a decision before the act.

No item here carries a time from another party, and the signer states the times. So the evidence does not show this
order. The rule gives the result that this text names for that case: the member order is "not established". A pass
means that the stated times agree with each other. It does not mean that the events happened at those times.

## What a result speaks to

A pass says two things. The receipt passes the steps named above, for Case 1, at the stated evaluation time. The cited
payload item is the payload of that receipt.

A pass does not show that the approval came from the named person. It does not show that the approval was still in
force. It does not show that the approval was unused. It does not show that the action took place.

A fail names the first part that does not hold for these bytes and these values. It says nothing about later parts. It
does not say that the decision was wrong.
