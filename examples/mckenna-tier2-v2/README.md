# Can a Tier 2 appraisal be written as a verdict record? Version 2, against her -03

This example tests draft-mckenna-webbotauth-collection-attestation-03 (Sarah McKenna, 24 Nov 2026), Section 6.3
"Tier 2: Certified Conduct", against draft-wright-verdict-record-03. The verdict-record reference checker in this
repository runs all twenty cases with no change to the checker.

Her Section 6.3 asks for this (quoted):

> A Certifier SHOULD record each appraisal result with references to the statements it relied on and to the version
> of its policy it applied, so that a party that does not trust the Certifier can re-run the mechanical parts

## Versions

- Version 0, 17 Nov 2026: ten cases against her -00. Sent to her directly.
- Version 1, 18 Nov 2026: twenty cases, after her correction on rerouting. Sent to her directly. It is not public,
  and this build did not have it.
- Version 2, this one: twenty cases against her -03. Cases 1 to 10 carry version 0 forward into -03 terms (the
  Certifier appraises, not the Anchor). Cases 11 to 20 come from the -03 text.

## What is built and what is real

All conduct data here is built. No real conduct statements, site statements or Certifier policies exist yet.

What another author supplies is her text. Each case names the sentence of her -03 that decides it (`decided_by`).
`check.py --fetch` reads her -03 from the IETF archive and confirms each sentence is there. A sentence changed by
one word is not found, so the search can fail.

No checker for her formats exists other than ours. So no independent checker result exists for this example. That is
a gap, not a pass.

## What is here

- `held/mckenna_v2_formats.py`: our readings of four statement types. Her draft defines no encoding (her open
  question 3). Each item carries a salt and names a site only by a keyed site reference.
- `held/mckenna_v2_rule.py`: the mechanical part of the appraisal, as her Section 6.3 lists it, with her two -03
  conditions: a reroute after a refusal on one path is not a failure, and a check allows the policy's reaction time.
- `build.py` and `cases/`: the twenty cases.
- `check.py`: runs the checker and confirms each deciding sentence.

## Results, 26 Nov 2026

The checker agrees with the expected state on 20 of 20 cases. All 20 deciding sentences are in her -03.

| Case | From | Expected and found |
|---|---|---|
| t2-01 within policy | v0 | released |
| t2-02 Certifier misstates a 90/min breach | v0 | refused |
| t2-03 honest outside policy | v0 | released |
| t2-04 site statement not handed over | v0 | held |
| t2-05 her open question 5, Certifier endorses | v0 | refused |
| t2-06 same, Certifier withholds | v0 | released |
| t2-07 certification withdrawn by a new version | v0 | released |
| t2-08 judgement, policy accepts judgements | v0 | released |
| t2-09 judgement, policy accepts none | v0 | refused |
| t2-10 plain site name in a statement | v0 | held |
| t2-11 reroute after a refusal on one path, same total rate | -03 Section 6.3 | released |
| t2-12 reroute raised the total rate, Certifier endorses | -03 Section 6.3 | refused |
| t2-13 same, Certifier states outside policy | -03 Section 6.3 | released |
| t2-14 reaction 9 s against a 5 s policy, honest | -03 Section 6.1.1 | released |
| t2-15 same, Certifier endorses | -03 Section 6.1.1 | refused |
| t2-16 site figure within the stated tolerance | -03 Section 6.2 | released |
| t2-17 site figure beyond the tolerance, endorsed | -03 Section 6.2 | refused |
| t2-18 an intermediary witness corroborates | -03 Section 6.2.1 | released |
| t2-19 the witness statement not handed over | -03 Section 6.2.1 | held |
| t2-20 a run that could not be slowed, recorded | -03 Section 6.1.1 | released |

## What does not fit, or is untested

- Her open question 1 (linking) stays open. The rule compares the site reference in two statements, so a checker
  learns that they match. Per-interval pseudonyms would need a rule that compares derived references.
- Her open question 6 (the reaction time to accept) is a policy value here (5 s). The example does not answer it.
- Judgement stays judgement (t2-08, t2-09). The record shows what it rested on, not that it was right.
- The rule was written to -03 of this draft. It does not meet Section 4.3 of -06: it does not state how it reads a number, the
  type of each input, or what an absent member means. An overload event with no `reaction_s` counts as a reaction of 0 s.
- Not tested: signatures, containers, Transparency Service receipts and real data.

## Run it

    python3 build.py
    python3 check.py --fetch
