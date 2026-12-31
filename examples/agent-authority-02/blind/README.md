# Blind cases for draft-wright-agent-authority-record-02

These cases were made for a blind run of the two rules of -02: the authority rule (Section 5) and the acts-statement rule
(Section 6). The 90 files x001 to x090 are JSON objects.

- `record_b64`: the exact bytes of a verdict record. It names one of the two rules, by the names of Section 5.1 and Section 6.
- `evidence_items`: the items that the checker holds. Each has `b64`, the exact bytes.
- `upper_time_bound`: the checker's own bound for the record.
- `policy`: the checker's policy.

The cases do not test containers. The checker implements draft-wright-verdict-record-07 only.

The text of the draft is `authority.txt`. Its bytes are the file that Section 5.1 names. So the SHA-256 of `authority.txt`
gives the names of the two rules and of the two formats. The checker holds both rules and both formats, and no other.

This repository does not hold `authority.txt`. It is the text file of draft-wright-agent-authority-record-02, as the IETF serves it.
In this repository, `anchors.json` is `../held/agent_authority_anchors.json`, and `python3 ../check.py --blind` runs these cases.

`anchors.json` holds the trust anchors: the time-stamp roots. Some roots are test roots. The name of each says which cases
use it. Treat all roots alike.

## The earlier builds of this set

This is the ninth build. A change of the text changes the names of the rule and of the formats, so each build has other
choices, other keys and other tokens.

1. Two blind readers wrote their checkers from an earlier build of the text. They gave the same answer to 46 of the 48
   cases. The text then got a sentence for the place where they differed, and six more sentences.
2. The programs of the two readers ran on the second build, with no change by the readers.
3. The text then got numbers for the acts in a relying party's list. A third reader had only the text, and changed one of
   the two programs. The answers were fixed before the reader saw the cases. The reader gave the same answer to each of the 48.
4. The text then got one sentence: the tests of the list run in the order stated. The third reader had asked for it. That
   build was for that text. The answers were fixed before the reader saw the cases, and the reader gave the same answer to each of the 48.
5. The text then got the changes that follow a review by Staford Titus Selvaraj (AMEP), and the set grew to 61 cases. The
   cases of that build named an earlier text by mistake. A fourth reader saw this and gave two answer files. One goes by the
   names as they stood, and there no case reaches a rule. The other reads the names as those of the new text, and it has
   the same answer to each of the 61. That reader also listed the places where it had to choose. The text now has a
   sentence for each place that can change a result.
6. A fifth reader got the text with those sentences, the program of the fourth reader and 74 cases. It gave the same answer to
   each of the 74. It also named ten places where the text allowed two results. The text now has a sentence for each.
7. The same reader changed its program for the new text and got 86 cases. It gave the same answer to each of the 86. It named
   five more places. The text now has a sentence for each of these too.
8. The text then had those sentences. The same reader got 90 cases and gave the same answer to each of the 90. It named three
   more places. The text now has a sentence for each, and two sentences in its Section 7 on an item that an issuer leaves out.

The files here are the ninth and last build. It has the same kinds of case as the eighth, with new random choices. No reader
worked on these files as a blind set. The program that the reader wrote for the eighth build ran on them with no change, and
it gives the same answer on each of the 90.

The answers of builds 5 to 8 were fixed before the reader saw the cases. The fifth reader knew the earlier texts and the
earlier cases, so it is not a fresh reader. All readers are AI models that Sencor started. They are not an outside implementation.

## The answer

The answer to a case is a JSON object with four members:

- `state`: "released", "held", "refused" or "no verdict", as Section 4.4 of the verdict record draft says.
- `named`: "FAIL at step N" or "NOT RUN at step N" for the step of Section 4.3 of that draft that the check names, and "PASS"
  where each step PASSes.
- `result`: the result that the rule gives when the checker runs it again. It is null where the checker does not run it.
- `rule_step`: the number of the rule step of Section 5.6 or Section 6 that gave the result, or null. It is for information. It is not part
  of the sealed answer.

You can use the Python package `cryptography` (version 41) for signatures and certificates.
