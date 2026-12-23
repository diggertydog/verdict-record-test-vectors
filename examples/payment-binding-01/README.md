# Does a record name the challenge that it would settle?

These nine cases test one rule of draft-wright-payment-verdict-intent-01. Section 3.7 defines the object
payment_challenge. Item 5 of Section 3.8 compares it with the challenge, and asks for a record of verdict-record -06.

Each case holds one challenge and one verdict record. Every record is released. Item 5 holds only for the record of
b01. So a released record alone does not settle a challenge.

    python3 check.py

The expected answers are published as commitments. tools/answer_seal.py describes the method.

The other items of Section 3.8 have no public checker.

The request in each case is cut down to what item 5 needs. It is not a complete request of the draft: Section 3.1 requires
more fields, and Section 3.2 requires URIs. So these cases do not show a payment that could settle.
