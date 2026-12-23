# A late response after a retry (proposed)

Target: draft-wright-verdict-record-05, Sections 4.1, 4.3 and 5.

One step, two attempts, identical request bytes. The first attempt timed out; a retry was allowed. A success report
arrives. Which attempt does it concern? Source cases: `interop/decision-evidence/late-response` in
Laurent-Lemonnier/dps-scitt-decision-layer, commit 53c6e669. The four cases there are lr-01, lr-02, lr-03 and lr-05.

| case | response | result the record states | expected |
|---|---|---|---|
| lr-01-fresh | R, T2 | current_attempt | released |
| lr-02-late | R, T1 | earlier_attempt | released |
| lr-03-unbound-declined | R, no attempt | not_determined | released |
| lr-04-unbound-claimed | R, no attempt | current_attempt | refused, step 3 |
| lr-05-wrong-request | S, T2 | no_matching_attempt | released |
| lr-06-response-not-held | as lr-03, not held | not_determined | held, step 2 |

lr-03, lr-04 and lr-06 are the point: the same missing identifier gives three states, by what the record states and
what the checker holds. "Released" on lr-03 says that the rule declined on this evidence, nothing about the claim.
This is a reading of Section 4.3; if the intended answer to lr-03 is "held", `expected.json` changes there.

## The rule

`response-closes-attempt:v1`, test-only. Inputs: `response` (object), `attempts` (array), `current` (string). It reads
no number. An attempt matches when its `request_sha256` equals the response's and, if the response has an `attempt`,
its `id` equals that value.

- one match, equal to `current`: `current_attempt`; one match, another attempt: `earlier_attempt`;
- no match: `no_matching_attempt`;
- several matches: `not_determined`. By this result the rule declines;
- a missing or non-string `request_sha256` or `id`, a repeated `id`, a non-string `attempt`, or a `current` that is not
  listed: `inputs_not_comparable`.

An absent `attempt` is not a default and carries nothing over: the two inputs are not comparable on that value. The
rule takes the response whole for this reason. Bound to `/attempt`, the pointer would not resolve, which Section 4.3
makes a FAIL before the rule can decline.

The result says which attempt the report concerns. It does not say that the report is authentic, that the list of
attempts is complete, or how many effects occurred. The items use the test-only format `opaque`, which checks nothing.

## Status

`python3 generate.py` writes the vectors and `expected.json`. The expected answers are written by hand from the text.
No verdict-record checker has been run on these files. Synthetic data. Prepared with an AI assistant.
