# A verdict record that cites V1-good

For Konrad Gruszka. From Darren Wright, Sencor AI. Built on 22 December 2026. Second version, 23 December 2026. Not
published.

This folder holds one test vector. A verdict record cites your receipt V1-good and states the result of your Section 3
for Case 1. It is a later signed result of a check, in the wide sense of that entry in Appendix C of your -16. It does
not test the narrow sense: no consumption state is an input here. The record says so in its not_checked list.

## What changed in the second version

Konrad Gruszka read the first version and reported two faults on 22 December 2026. Both are repaired.

- **The reason of step 2.** The trust anchors can hold several keys for a decision maker. The first version then reported
  the reason of the last key that it tried. A receipt that fails step 7 under its own key could be reported with step 3.
  The reason is now that of the receipt's own key. One new altered check tests this.
- **The key of the record.** Section 2.2 of our draft asks for an opaque key. The first version had "k-v1-good", which
  names the test case. The key is now a random value of 128 bits, in hex.

The state, the steps and the rule result of the record are the same as before. These files changed: the record, its
container, decision_receipts_16.py, run.py, expected.json, SHA256SUMS and this file. The other files are the same bytes.

## Run it

    python3 run.py
    python3 run.py --controls

You need Python 3.8 or later. You need no other package and no network. The second command also runs twelve altered
checks in memory. Exit 0 means that every answer is the expected one.

## The expected verdict

- State: **released**. Step 1 PASS, step 2 PASS, step 3 PASS. The container shows the record.
- Rule result: "pass", with content root
  2e08be4d82c086f229975c73dc8970c53cf844ebbf06782783698949bdb2f972.
- Order of the events: "not established". No item carries a time from another party.

Each of the twelve altered checks changes the record, the evidence or the trust anchors. The file expected.json states
each answer and its reason.

## The files

| File | What it is | Bytes | SHA-256 |
|---|---|---|---|
| evidence/v1-approval-good.dsse.json | V1-good, the receipt. These are your bytes, unchanged. | 2689 | 75f62c99971c97ab764a874fd4f9bbd4de1d06aa8592d37a3716499ee395336d |
| evidence/v1-approval-good.payload.json | The payload bytes P of V1-good. The digest is the content root R. | 1809 | 2e08be4d82c086f229975c73dc8970c53cf844ebbf06782783698949bdb2f972 |
| evidence/v1-action.txt | The action bytes. These are your bytes, unchanged. | 50 | dec54f771352454097310ae4bd6608c0070ebebb3955c6be013c1b3a8e310bd0 |
| evidence/v1-approval-record.json | The approval record bytes. These are your bytes, unchanged. | 231 | 88e5b6d69b3e4bc250a42aeffea0414d406e5f04ba4f991ee432a78231da1170 |
| record/verdict-record.json | The verdict record. It has no line end after the last brace. | 2226 | 396afc68dc367b8035652243855c50e288d223729f8dc7299d6c0dd943be6133 |
| record/container.json | A test signature over the exact bytes of the verdict record. | 360 | 314928563e168adb36a1760c92c27787de05d4fdc849d75200357fa7c75f529a |
| checker/RULE.md | The specification of the rule. Its digest is in the rule name. | 5215 | 48c392b298e20a4a6add97ffcb12b124cb214fbeee112a67013cc0e3dbb73ef1 |
| checker/policy.json | The policy of the checker. | 247 | b9a3ef8e9f1304f8ac4898e20c972582f14aa67e68114b654ef17cffad906b3f |
| checker/trust-anchors.json | The keys that the checker trusts: yours for gate-1, and ours for checker.example. | 192 | bbba0409b2c0b082db0f712ab243b7c3e4b49295b7e06bb8483fc53f4d64650d |
| checker/upper-time-bound.txt | The upper time bound of the record, as the checker sets it. | 28 | c3bd7563dbaee0fba46c5eb62cefa763e28b6f36df033d33032cf48189c32336 |
| checker/decision_receipts_16.py | The rule and the formats as code, written from the text of your -16. | 24907 | 4b64ab62a94ebd6646a8701b8bf4cbda7c57faa3ab884cd8faf0dc9e29e1e3e6 |
| checker/vrcheck.py | Our reference checker, as a working copy for -06. | 60511 | c514d28a9e6aa723afabbefa9f48526785b3c2abe3cc9fa38ef7a255b202e419 |
| run.py | The command that checks everything. | 7113 | 48cc727fcbaa7878ae2e77289507a96e02bac55bd821b1fe53658bfbbf944663 |
| expected.json | The expected answers, with the reason for each. | 4691 | 3c95457e6f719c80e197ad504001718f0a053571f2ca6a29ad65ad5a02d07fb3 |

The file SHA256SUMS holds the same digests, and the digest of this file. The command `sha256sum -c SHA256SUMS` checks
them.

The four evidence files come from your published package. Its SHA-256 is
bafec66f7d357a8d317e2bea30795598fade438c6b88a839c002a7aac200a8df. We ran no code of the package.

## What the record does

- It cites V1-good by the SHA-256 of its envelope bytes, as Section 2.1 of our draft states.
- It cites the payload bytes P as a second item. The digest of that item is your content root R.
- It names the action bytes and the approval record as items three and four.
- Its rule runs your Sections 3.1 to 3.3 again, for Case 1, over those held bytes. The rule also checks that the second
  item is the payload of the first.
- It is later than the decision and names the decision. V1-good does not need to name the record.
- Its not_checked list names four things that the check did not cover. The first is the consumption state of your
  Section 4.1.

A released record does not show that the claim is true. It shows that the named rule gives the stated result again. The
rule reads the cited bytes, five values that the writer states in body, and the trust anchors of the checker. The
report names the five values.

## Read this before you use another checker

The record is written to our revision -06. That revision is not posted. The posted revision is -05:
https://datatracker.ietf.org/doc/html/draft-wright-verdict-record-05. Its Sections 2.1, 2.2 and 4.1 to 4.5 define the
record, the steps and the states. For this record, -06 differs from them in two members. A checker of -05
refuses this record, for two reasons:

- The member v has the value "verdict-record/2". In -05, the value is "verdict-record/1".
- The member not_checked is new and required in -06.

The planned text for not_checked is: "Each entry of not_checked is an object with exactly three members. The member field
names what was not checked. The member cause is "not_assessed" or "no_access". The member reason is a non-empty string
that says why." The words can still change before the posting.

One sentence in Section 6 of your -16 says that notChecked has no member of its own in a verdict record. That is right
for -05. It will not be right for -06. Your members reasonCodes and decisionChangeConditions still have none.

## Where this check differs from yours

- **A missing approval record.** This check is held before the rule runs, because step 2 needs every cited item. Under
  Section 3.1 of your draft, a requested Case 1 check without the approval record bytes fails Case 1.
- **Where the key comes from.** In your draft, the trust policy selects the key. This rule takes the key from the record,
  and step 8 checks that the trust anchors bind it to the decision maker. Take V1-good with a second signature, under a
  key that the anchors do not bind. Your check passes with your key. If the record names the second key, this rule fails
  at step 8.
- **Narrower inputs.** The audience, the nonce and the action bytes are required here. They are optional in your draft.

## Limits

- The keys are test keys. The seed of the key of checker.example is the SHA-256 of the text "verdict-record-test-vectors
  v1-good test key checker.example", without a line end. Anyone can make this signature, so it proves nothing about a
  person.
- The container is a plain Ed25519 signature. It stands in for a SCITT Signed Statement.
- The evaluation time is the time of your test case, 15 October 2026. The result was reached on 22 December 2026. Its
  upper time bound is a test value that we set on that day. No Receipt and no time-stamp token supports it.
- The file vrcheck.py names other files, such as DUTIES.md. They are in our public repository, not in this folder.
- We checked decision_receipts_16.py against 77 published vectors of your package that test Section 3.2 or Case 1. It
  gave your published result, at your published step, for all 77. It does not cover Case 2, Case 3, outcome receipts,
  Section 3.5 or Section 3.11.

We will not publish the vector before you have looked at it.
