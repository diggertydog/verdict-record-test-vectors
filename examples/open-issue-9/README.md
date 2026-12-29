# Open Issue 9: which bytes a reference cites once a Receipt is added

Open Issue 9 of the common SCITT document asks which bytes a reference cites when a Receipt is added later to the
unprotected header of a Signed Statement, which makes a Transparent Statement (RFC 9943, Section 7). This test
settles it on two published Signed Statements. It does not change draft-wright-verdict-record: there, an evidence
entry still gives the digest of the exact bytes the checker holds.

## The two rules

- A: SHA-256 over the whole COSE_Sign1 envelope, its exact bytes.
- B: SHA-256 over the COSE Sig_structure (RFC 9052, Section 4.4), and the issuer signature checked as a separate step.
- B0 is B without the signature step. It is reported to show Laurent Lemonnier's control: a changed signature byte
  leaves the Sig_structure unchanged (SCITT thread, 30 November 2026).
- C: SHA-256 over the Signed Statement as registered: the COSE_Sign1 with tag 18, its unprotected header replaced by
  an empty map, and the other elements as received. This is the data-hash of draft-ietf-scitt-receipts-ccf-profile-06
  (Section 2.2) and the entry-digest of draft-ietf-scitt-receipts-mmr-profile-01 (Section 4.1). The test recovers it
  by the four steps of the CCF text.

## The records

- `verdict`: Sencor's verdict record, late-correction version 1, as registered at sebbi.pro, with sebbi.pro's
  Receipt (`../../scitt-composition/verdicts/late-correction/v1.container.json`).
- `pria`: Laurent Lemonnier's PRIA V2 release statement and its Receipt, as ts.isoluce.net serves them
  (`pria-statement.cose.b64`, `pria-receipt.cose.b64`). The issuer key is the one his repository
  dps-scitt-decision-layer publishes at commit e444fff (`pria-issuer-ed25519.pub.pem`).

## The forms of each record

Each reference is made from the record as registered, before any Receipt.

| Form | What changes | Right answer |
|---|---|---|
| registered | nothing | accept |
| with-receipt | the Receipt is added at label 394 | accept: the same statement |
| sig-byte-changed | one byte of the issuer signature | refuse |
| receipt-and-sig | both | refuse |

## Run it

    python3 examples/open-issue-9/oi9_test.py

It needs `cbor2` and `cryptography`, and reads nothing from the network. It writes `result.json` beside itself and
prints, for each record and form, the answer of A, B0, B and C, and a tally of right and wrong answers per rule.

## Credit

The signature-byte control is Laurent Lemonnier's. The PRIA V2 statement and its Receipt are his.
