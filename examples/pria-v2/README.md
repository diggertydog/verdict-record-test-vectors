# PRIA V2: a reference must name its digest rule

This example is a set of verdict records (draft-wright-verdict-record-03) over Laurent Lemonnier's PRIA V2
reference-comparison vector. Laurent published the vector on 26 Nov 2026, in
`Laurent-Lemonnier/agent-evidence-matrix`, branch `pria-v2-reference-replay`, commit `45fe4b1e2`.

The vector has one signed statement and one reference digest. Three cases apply three digest rules to the same bytes:

| Case | Digest rule the reference names | Laurent's expected answer |
|---|---|---|
| correct-rule | `to-be-signed` (the COSE Sig_structure) | match |
| wrong-rule | `exact-envelope` (the exact bytes) | mismatch |
| missing-rule | none | indeterminate |

So one statement gives three answers. A reference that does not name its digest rule cannot be checked.

## What is here

- `cases/`: one record per case, with both evidence items embedded. Three cases are real. Three are built controls,
  and each says so in its `material` member.
- `held/pria_formats.py`: our two format rules. One checks the COSE_Sign1 structure only. It does not verify the
  signature, because the question is which bytes a digest names.
- `held/pria_rule.py`: the comparison rule, written from the text of Laurent's replay.
- `build.py`: builds the cases from the two pinned items.
- `check.py`: runs our reference checker on every case. With `--laurent`, it also runs Laurent's own replay and
  compares the two, case by case.

The evidence:

| Item | Source | SHA-256 |
|---|---|---|
| statement | https://ts.isoluce.net/entries/ab776ad42a389176a3ba879e5381e73f861a04f9dedd7f63747e7e29866713b8/statement | 82d79b1000536d512a3dae5555c081aa9aea63172e08abbee9f52282853b91ea |
| fixture | `records/pria-reference/vectors.json` at `45fe4b1e2` | 5e75ee6de059b168d7466321385a28ea9336597f26757fb9473709344987f72c |

## Results, 26 Nov 2026

Disagreements between the two checkers: none.

| Case | Material | Our checker | Steps | Laurent's replay |
|---|---|---|---|---|
| correct-rule | real | released | PASS, PASS, PASS | match (agrees) |
| wrong-rule | real | released | PASS, PASS, PASS | mismatch (agrees) |
| missing-rule | real | released | PASS, PASS, PASS | indeterminate (agrees) |
| control-stated-result-wrong | built | refused | PASS, PASS, FAIL | not applicable |
| control-statement-not-held | built | held | PASS, NOT RUN, NOT RUN | not applicable |
| control-rule-name-unknown | built | refused | PASS, PASS, FAIL | not applicable |

Laurent's replay is his code, run unchanged at `45fe4b1e2`. It needs the `cbor2` package. Our checker needs Python 3
only.

## Where the result is decided by another party

The records state Laurent's expected answers. So agreement on the stated answers is by construction. The check is
not. Our rule recomputes each digest over the bytes the Transparency Service serves. If our rule built the wrong
preimage, step 3 would FAIL. Laurent's replay computes the same digests with his own code and his own CBOR library.
So the two answers come from two implementations over one set of bytes that neither of us wrote.

## Run it

    git clone https://github.com/diggertydog/verdict-record-test-vectors
    cd verdict-record-test-vectors/examples/pria-v2
    python3 check.py

To compare with Laurent's replay, clone his repository at `45fe4b1e2` and fetch the statement:

    curl -o statement.cose https://ts.isoluce.net/entries/ab776ad42a389176a3ba879e5381e73f861a04f9dedd7f63747e7e29866713b8/statement
    python3 check.py --laurent <his checkout>/adapters/pria_reference.py --statement statement.cose

## Credit

The vector, the three rules and the expected answers are Laurent Lemonnier's. The point that a reference must name
its digest rule is also Thomas Meister's (SCITT list, 26 Nov 2026).

The rule names no result for a statement whose bytes are not a COSE_Sign1. Section 4.3 of -06 asks for one. The three cases
do not reach that input.
