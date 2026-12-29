# Test vectors and a reference checker for draft-wright-verdict-record-06

These vectors test the parsing rules (Sections 2.1-2.3), the check (Section 4) and the retraction rules (Section 7) of
draft-wright-verdict-record-06. The reference checker, `vrcheck.py`, implements -06.

**Fixed points.** The vectors that -03 rests on are at the tag `draft-wright-verdict-record-03` (commit a867a23). The
-03 XML as posted is `drafts/draft-wright-verdict-record-03.xml`, and `python3 drafts/fetch_03.py` fetches it again and
checks its SHA-256. The vectors that -05 rests on are at the tag `draft-wright-verdict-record-05` (commit bfc9ffe).
Section 10 of each posted revision names its commit.
 Each duty -02 gave a checker
carries an id and the line of the published -02 text it comes from, and `DUTIES.md` lists every duty with the vectors
that show it; what -03 changed is marked "-03" at the line of `vrcheck.py` that implements it.

## Answers as commitments (from 30 Nov 2026)

No case in this repository publishes its expected answer in plain any more. Each case carries `answer_commitment`:
the method name, the answer's fields, and a SHA-256. The method is written out in `tools/answer_seal.py` (its
first lines), so anyone can reproduce a commitment. In short: SHA-256 over the canonical JSON of the case name, the
fields, the answer and a salt of 32 random bytes.

The salt is not published with the case. An answer has very few possible values, so anyone can hash every one of
them in well under a second. A hash with no salt, or with a published salt, hides nothing. Sencor keeps each salt
until the checker has published its answers. Sencor then publishes the reveal: every salt and every plain answer.

**Two kinds of case.**

- **Open cases**: the vectors a01-h04, `proposals/`, and the cases of `examples/mckenna-tier2-v2/` and
  `examples/pria-v2/`. Their plain answers are public at commit ef6be3d and earlier, in the generators, and in the
  prose of this README. So they are NOT blind, and a commitment cannot make them blind. They carry commitments only so
  that every case has one form. Sencor can publish their reveal at any time; it tells nobody anything new.
  The cases added for -06 are open too, because their generators state the answers: g86-g99, d06-d10, r01-r68, h05-h31,
  and the cases of `examples/agent-authority-01/` and `examples/effective-authority/`.
  Their reveal is published in three files: `reveals/reveal-open.json`, `reveals/reveal-06-vectors.json` and
  `reveals/reveal-06-examples.json`. Together they open every open-case commitment and no blind one: 298 of 370,
  the other 72 being the blind cases. Check that with
  `python3 tools/answer_seal.py check-reveal reveals/reveal-open.json reveals/reveal-06-*.json`. To compare our checker
  with the answers, run
  `python3 run_all.py --reveal reveals/reveal-open.json --reveal reveals/reveal-06-vectors.json`. That compares the
  225 cases in the root folder. `proposals/run.py` and the checks of `examples/mckenna-tier2-v2/` and
  `examples/pria-v2/` take `reveals/reveal-open.json`. The checks of `examples/agent-authority-01/` and
  `examples/effective-authority/` take `reveals/reveal-06-examples.json`. The nine cases of
  `examples/payment-binding-01/` have their own file, `reveals/reveal-payment-binding.json`.
- **Blind cases**: `blind/`, z001-z072. No blind case has the structure of an open case. Their answers were not
  published in plain before 26 December 2026. On that day Sencor published their reveal, `reveals/reveal-blind.json`,
  because an outside checker had published its answers first. So from that day these cases are open, and they cannot
  serve a new blind run. With the three files above, it opens 370 of 370 commitments. See `blind/README.md`.
- **Contributed open cases**: `contributions/ws-numeric-boundary-05/`, 32 numeric-boundary cases for Section 4.3 by
  Brandon Davis (WorldShepherd R&D), merged from PR #5 on 2 Dec 2026 with his generator, manifest and licence unchanged.
  They extend g49 and g50 and carry the case numbers g54-g85 in name order (`reference-run.json` lists each name with
  its number). Their answers are open by origin: he published them in plain in `expected.json`, computed apart from the
  reference checker. As for every open case, a commitment cannot make them blind, so they stay in his form and are
  not sealed. The reference checker at the merge gives each one the state, steps and rule result `expected.json`
  states: 32 of 32 (`reference-run.json`). `sha256sum -c SHA256SUMS` in that folder checks his package.
  `contributions/lemonnier-late-response-05/`, six cases by Laurent Lemonnier: a late response after a retry. His files
  are unchanged. We added `LICENSE`, with his agreement, and `reference-run.json`. His records state
  "verdict-record/1", so the checker runs them with that earlier revision held (-06 Section 4.5). A checker that
  implements only -06 refuses all six before any step, because their v is not "verdict-record/2". We wrote our
  own rule module, `held/response_closes_attempt.py`, after we read his. The section "The rule" of his README states the
  same rule. We did not run his module or his generator. We fixed our answers before we opened his README and his
  `expected.json`. State, named and steps agree in 6 of 6
  cases: `python3 tools/run_late_response.py`. His README asks if the answer to lr-03 is "held". It is "released": the
  record states that the rule did not determine an attempt, and the rule gives that same result.

**A blind run, step by step.**

1. Run your checker on `blind/` and write your answers in the form `tools/answer_seal.py` states.
2. Publish your answers file, or its SHA-256, with a time that you do not control (for example, a commit to a public
   repository).
3. Sencor then publishes the reveal of the blind cases.
4. Anyone runs `python3 tools/answer_seal.py verify <answers file> <reveal file>`. It exits 0 only when every
   answer gives the published commitment.

**What a matching commitment shows, and what it does not.** It shows that your answers equal the answers Sencor
fixed before your run. It does not show that your checker was written without the reference checker: `vrcheck.py`
is in this repository, and anyone can run it on the blind cases. Only your own account of how you worked can say that.

**What changed for a checker pinned at ef6be3d.** Nothing. Commit ef6be3d and the tag `draft-wright-verdict-record-03`
are unchanged. On main, the scripts that compared answers (`run_all.py`, `proposals/run.py`, the two
`examples/*/check.py`) now compare only when they are given a reveal with `--reveal`. Without it, they run every
case, check every report's duties, and compare no answer. `run_all.py` exits 1 when any case carries a plain answer.
`proposals/results-reference-checker.json` no longer holds the reference checker's reports, because those reports
are the answers.

**Stopgap, labelled.** The generators (`gen*.py`, `proposals/gen.py`, `examples/*/build.py`) still write plain
answers into the case files. After any generator runs, `python3 tools/answer_seal.py seal <reveal file>` must run,
with the reveal file outside this repository, before a commit. The check in `run_all.py` refuses a commit that
skips it. This retires when the generators write only commitments, and the generators of blind cases are held
outside this repository (as the generator of `blind/` is now).

**An independent run.** Lars Kersten Kroehl (MolTrust) wrote a checker of -02 from the -02 text and lines 1-82 of this
README alone, committed its result on all 71 vectors before reading the reference checker, and published the run with
its inputs pinned: https://github.com/MoltyCel/reproduction-runs/tree/run-20261111-verdict-record-02 (directory
`verdict-record-02-d302e24d`, against this repository at d302e24d). It agreed with the reference checker on the state
of 69 of 71 vectors and on all three step results of 68. The three differences (c11, g15, g16), and the Appendix A.2
case he raised by mail, are what -03 closes; see "What -03 settled" below. His run does not cover signing,
containers, `proposals/` or `interop/`. The vectors do not test signing or containers: Section 3 leaves those to the container, so each vector
supplies the record's upper time bound directly as a checker input. The retraction cases r01-r66 use a test-only
container for the versions a walk steps to; see "Retraction cases" and reading R-7.

`scitt-composition/` holds Sencor's verdict records over the three SCITT composition test vectors of
https://sebbi.pro/scitt-vectors, signed as SCITT Signed Statements and registered at sebbi.pro, with their rule
text, evidence and an offline check (`python3 scitt-composition/check.py`). See scitt-composition/README.md.

The vectors a01–f01 were written for -01 (f01 now holds the Appendix A.1 example of -03). The vectors a15–a18 and
g31–g46 were added for -03, one for each behaviour -02 left to the checker that -03 now states. The vectors g01–g30
and h01–h04 were added for -02: inputs bound to evidence, the evidence-only policy, the
member rules that -02 refuses before any step, the report, and the four outcomes -02 Appendix A.2 predicts.

`blind-checker.py` was written for -01 by a party that saw only the -01 draft text. It reads a01–f01 only, and it
implements -01. Its value is that it was written from the text alone.

## Vector file format

Each vector is one JSON file at the top of this repository. Each is one JSON object:

- `name`, `section`, `description`: what the vector tests and where in the draft. Vectors added for -02 give the
  lines of the published -02 text, and `duties`, the ids of `DUTIES.md`.
- `record_b64`: the exact bytes of the verdict record, base64. Exact bytes matter: several vectors are records that
  are not canonical.
- `record_sha256`: the SHA-256 of those bytes, in hex.
- `evidence_items`: the items the checker holds, each `{"b64": ..., "upper_time_bound"?: ...}`. An item's
  `upper_time_bound`, where present, is what the item's own verification gives (Section 4.3 step 2).
- `upper_time_bound`: the record's upper time bound, established outside the record.
- `policy`: the checker's policy, with the member names of -03 Section 4.5: `{"judgement_kinds": [...], "formats":
  [...], "citation_depth": n}`, with `"inputs_from_evidence_only": true` where the policy reads inputs from evidence
  only. (The -02 vectors named the depth `max_depth`; under -03 that is a member the document does not define: g17,
  g31.) A member -03 does not define is not applied, and the report names it (g15).
- `policy_sha256`: the SHA-256 of the policy in the canonical form of Section 2.1 (-02 lines 460-461).
- `hold` (vectors from -02 on, optional): the modules under `held/` the checker must hold for this vector, beyond the
  test suite (`held/test_suite.py`).
- `answer_commitment` (from 30 Nov 2026, in place of `expected`): the commitment to the members below. The plain
  members are in the reveal (see "Answers as commitments").
- `expected.state`: `released`, `held`, `refused` or `no verdict`.
- `expected.steps`: each step's result, `PASS`, `FAIL` or `NOT RUN`. It is null where no step runs (bytes refused
  under Sections 2.1–2.3, or an invalid policy), or where two readings of the text give the same state but different
  step results (see I-2). Vectors from -02 on say `expected.no_step_runs: true` where no step may run.
- `expected.named` (from -03 on, every vector): what the check names: `FAIL at step N` or `NOT RUN at step N`
  (-03 Section 4.1: the first step that FAILed, else the first that could not run), `PASS`, `Section 2.N` for a record
  refused before any step (-03 Section 2.1), or null for no verdict.
- `expected.policy_members_not_used` (optional): the policy members the report must name as not used (-03 4.5).
- `decided_by` (from -03 on): the sentence of -03 that decides the expected answer, verbatim, on every vector whose
  answer -03 added or changed, and on every vector whose policy uses the -03 member names. `run_all.py --draft` refuses
  a vector whose sentence is not in the draft.
- `expected.body_inputs_read`, `expected.not_relied_on` (optional): the inputs the report must name as read from
  body (-02 lines 438-439), and how many evidence entries step 2 must name as not relied on.
- `depends_on_interpretation`: present where the expected result rests on a reading of the draft that the text does
  not settle. The label names the open point below.
- `trust_anchors`, `container` and an item's `container` (r01-r66, from -06): the checker's trust anchors, the
  container presented with the record, and the container held with an item. See "Retraction cases".
- `expected.retractions`, `expected.differs_without_retraction` (r01-r66): the retractions the report lists, and the
  number of adjacent version pairs whose results differ without a retraction. See "Retraction cases".

## Retraction cases (r01-r66, -06 Section 7)

`gen06b.py` writes 66 cases for retraction: the rules of -06 Section 7 (and Sections 2.2 and 6 where they name
retraction), of draft-wright-payment-verdict-intent-01 Sections 3.9 and 3.12, and of
draft-wright-agent-authority-record-01 Section 4.1. Each case names its draft and section in `section`, and the
sentence that decides it in `decided_by`. Every expected answer was written by hand from the draft text and sealed
before the reference checker implemented Section 7.

Each rule has at least one case where its condition holds and one that differs from such a case only in that the
condition does not hold. The reveal says which is which (`role`: `bites` or `admits`), so a reader can see that the
rule can be shown to hold and to fail.

**What the checker holds.** Every item in `evidence_items` that parses as a verdict record by Sections 2.1-2.3 is a
version the checker holds, whether or not a record cites it, and so is the record being checked. A held version with
`body.retracts` true is a retraction. The checker computes each retraction's state from the bytes it holds (-06
Section 4.2), with the retraction's own `upper_time_bound`.

**Containers.** The walk steps only to a version whose container shows that the key that bound it belongs to the
writer (-06 Section 7.1). The cases use one test-only container, `held/test_writer_key.py` (`hold:
["test_writer_key.py"]`): `{"kind": "test-writer-key", "record_sha256", "writer", "key_ref"}`. It shows the record
when the digest and the writer match and `trust_anchors.writers[writer]` lists `key_ref`. It carries no signature, and
its own text labels it a stopgap. The record being checked carries its container in the case's `container` member.

**The two report members.**
- `retractions`: one entry per retraction the report lists, `{"state", "relied_on", "upper_time_bound",
  "walk_stopped_at", "walk_why", "in_cycle"}`, sorted by canonical form. `upper_time_bound` is the retraction's bound
  where the checker relied on it, else null (-06 Section 4.4). `walk_stopped_at` is the version at which the walk
  stopped, and `walk_why` says why: `version 1` (it reached version 1), `not held` (the version that supersedes names
  is not held), `not adjacent` (that version differs in writer, kind or key, or its version is not one less),
  `container` (its container does not show the writer's key) or `two versions` (the checker holds two different
  records with that writer, kind, key and version).
- `differs_without_retraction`: how many pairs of held versions are adjacent (the later names the earlier in
  `supersedes`, with the same writer, kind and key, and versions that differ by one) and have `check.result` values
  that differ as JSON values, where the later version does not have `retracts` true (-06 Section 7.4).
Both members are absent where no step ran.

**Readings the text does not settle, labelled.** Each is used by the cases named.
- R-1 (r22). A retraction's state is its state under Section 3 as well as Section 4: a retraction held with no
  container that shows it is held, and the checker does not rely on it.
- R-2 (r11, r17, r28, r40, r51, r55, r60, r64). "A record this check reaches" is the checked record and each verdict
  record that step 2 checks by following citations from it, within citation_depth. Records reached only inside the
  check of a retraction are not among them. The report lists a held retraction when its walk reaches such a record, or
  when its walk stopped at a step whose target is such a record (the version its supersedes names, or a version of a
  conflicting pair or below it). It also lists every retraction in a cycle with a listed one (-06 Section 7.1: "The
  report names each of them").
- R-3 (r16, r17, r18). Step 2 is NOT RUN for a citation of a conflicting pair, or of a lower version, when the walk
  of a retraction that the checker relies on stopped at that pair. Two conflicting versions with no retraction change
  nothing.
- R-4. A retraction listed for records reached at more than one depth gives its state as checked at the least depth.
  A retraction held with no upper time bound is not relied on. No case tests either.
- R-5 (r26, r28). R depends on S when the check of R follows a citation of a record that the walk of S reaches, at
  any depth and whatever the policy's citation_depth (-06 Section 7.1: "The citation can be at any depth"). So a
  cycle is found from the citations alone, before any retraction is checked. The other reading binds dependence to
  the citations a depth-limited check follows; under it r28 has no cycle and is held.
- R-6 (r31, r33). citation_depth counts citations of verdict records only. An opaque item cites nothing, so it is
  never beyond the depth (-06 Section 4.3: "The checker's policy sets how deep such citations are followed").
- R-7 (every r case but r43). A case with no `container` member presents no container with the record being checked,
  as every case before r01 does, so the checker applies no Section 3 hold to that record. r43 presents one. A held
  version's own container is in its item's `container` member.

**How the reference checker implements Section 7** (`vrcheck.py`, commit after the cases). It finds the held
versions, takes each retraction's walk, finds the dependences and the cycles, and decides each retraction in
dependence order, checked as if at the depth where it is reached. Step 2 is NOT RUN for an item that a retraction it
relies on retracts, or that is one of two versions before which such a walk stopped, or a lower version. The report carries the two
members above. Nine single-rule breaks of this code (a walk that ignores the container, the writer or the version
conflict; reliance on a retraction in a cycle or whatever its state; a check at depth 0; a retraction that makes a
step FAIL; any later version as a retraction; no report of results that differ) are each caught by at least one
case, and the unchanged code by none.

## What the checker holds: `held/`

A checker holds rule specifications, format rules and trust anchors as its own inputs (-02 lines 367-369). The
reference checker holds none of them in its code. Each is a module under `held/` that names its published source:

- `test_suite.py`: the test-only rules and formats below.
- `appendix_a2_rule.py`, `appendix_a2_hops_parse_only.py`, `appendix_a2_hops_signature_required.py`: the rule of -02
  Appendix A.2 (lines 1075-1087) and two test-only readings of the hop format, for h01–h04.
- `dps_007f8c9.py`: the format rules of two Decision Provenance Standard formats and the rule `executed-as-approved:v1`,
  as the one chain interop case pins them (below). It loads the Standard's own published reference check at commit
  007f8c9 and needs a checkout of that commit (`DPS_STANDARD`) and the Standard's dependencies (`jsonschema`,
  `referencing`, `cryptography`, `asn1crypto`).
- `container_detached_ed25519.py`: the stand-in container that interop case uses (Section 3). Labelled a stopgap in
  its own text.

- `refund_order.py`: the test-only rule `as-approved-ordered:v1` below, for g86-g89 (added for -06).

Every report lists what was held and from where (`held`), so a rule's author can see which reading of the rule ran.

## Sencor's own rule module: `held/sencor_own_decisions_v1.py`

This file is the rule `urn:sencor:rule:landing-gate:1` and its five formats. Sencor's verdict records of its own
landing decisions name this rule. Until 30 Nov 2026 it had no public home: a checker could get it only with the
records. It is here byte for byte as it is in Sencor's workspace (SHA-256
96a1443995af9dddbfd7d38d2f233a56cea7adae1bcb61a638a69c0dbdf4f8d4). Its own `SOURCE` text still says that it is not
published at a public location. That text is older than this copy. It stays unchanged, because the SHA-256 of the
bytes is what binds a record to the rule. A later version that names this location will be a new file.

Hold it with `python3 vrcheck.py --hold held/sencor_own_decisions_v1.py <case file>`. It is offered under the
BSD 3-Clause Licence, as the Licence section below says. The licence is not written into the module, because a
header would change its bytes and so its SHA-256.

## Test-only evidence formats

The draft verifies each evidence item "by the rules of the format its entry names". So that the vectors do not depend
on any other format's rules, they use these:

- `urn:example:verdict-record:format:opaque`: every item meets the format's rules.
- `urn:example:verdict-record:format:never-verifies`: no item meets them.
- `verdict-record/2`: the item is a verdict record, checked by Section 4 as a record of its own. It is relied on when
  its state is `released`. To -05 this format name, and the value of `v`, was `verdict-record/1`.

## Test-only rules

Each test-only rule states, as -03 Section 4.3 requires, how its inputs are compared and what an absent input means:
an input the rule names that `check.inputs` does not give is a set of inputs other than the one stated (a FAIL of
step 3), never a default.

`urn:example:verdict-record:rule:at-least`:
- `check.inputs` is an object with exactly the members `value` and `min`. Under -01 each named a member of `body`;
  under -02 each is resolved as Section 2.2 says (a member of `body`, or an evidence binding). The -01 vectors use body
  members only, so their answers are unchanged.
- Both inputs must be integers. Otherwise the rule's input is of the wrong type, which is a FAIL of step 3.
- The result is `"pass"` when value >= min, compared as integers, else `"fail"`.

`urn:example:verdict-record:rule:equals` (added for -02): exactly the inputs `a` and `b`, any JSON values; `"equal"`
when they are equal as JSON values as -03 Section 4.3 defines it (numbers by mathematical value, so 1.0 equals 1;
arrays in order; objects by member name), else `"different"`. It lets g02 bind an input to an item's digest.

How each rule reads a number (-04 Section 4.3: "A rule specification MUST state how the rule reads a number in an
input"). `at-least` reads each input as the exact integer written, of any size. `equals` compares numbers by
mathematical value, as above. Two rules were added for -04 to show the difference (g49-g51):

`urn:example:verdict-record:rule:at-least-binary64`: exactly the inputs `value` and `min`, each a JSON number,
otherwise a FAIL of step 3. It reads each as the nearest IEEE 754 binary64 value, rounding to even, as many JSON
parsers do (RFC 8259 Section 6). The result is `"pass"` when value >= min so read, else `"fail"`. Under this
rule 9007199254740993 and 9007199254740992 are one value; under `at-least` they are not.

`urn:example:verdict-record:rule:at-least-from-bytes`: exactly the input `item`, bound with no pointer, so the input
is the item's digest (64 lowercase hex digits), otherwise a FAIL of step 3. The rule reads the held bytes with that
digest itself and parses them as JSON. It reads the members `n` and `m` as the exact integers written. The result
is `"pass"` when n >= m and `"fail"` when n < m. It is `"not-comparable"` when the bytes are not a JSON object with
integer members n and m. The checker's own reading of numbers takes no part.

A rule name that binds a released implementation (-04 Section 1.3, g52, g53):
`urn:example:verdict-record:rule:at-least;impl=1.0.0;sha256=<digest>` is `at-least`, run by release 1.0.0, whose
whole source is `held/impl/at_least-1.0.0.py`; the digest is that file's SHA-256. `held/impl_at_least.py` computes the
digest from the bytes it holds and holds the rule under that one name only. Every report names what ran
(`rule_ran`): `specification` (code written from the rule's specification above) or `implementation`.

`urn:example:verdict-record:rule:as-approved-ordered:v1` (added for -06, g86-g89): exactly the inputs `approval`,
`receipt` and `outcome`, each bound with no pointer, so each input is an item's digest. Otherwise the input is of the
wrong type, a FAIL of step 3. The rule reads the held bytes of each item itself. As -06 Section 4.3 requires, it states
the position of each input relative to the act, a payment:
- `approval`: before the last point at which the payment could still be stopped.
- `receipt`: at the commit of the payment.
- `outcome`: after the effect of the payment.

The rule reads the order only from the evidence. The receipt shows that the approval existed before the commit when
its member `approval_sha256` is the approval's digest. Nothing else shows the order. The rule never reads a time that
an item states. It reads `amount_minor` of the approval and of the outcome as exact integers, in the minor unit of the
currency (cents for EUR). It compares `currency` by code points. The result is one of four:
- `"order not established"`: the receipt does not show the order.
- `"not comparable"`: either item lacks a whole-number `amount_minor` or a `currency`.
- `"as approved"`: the amounts and the currencies are equal.
- `"not as approved"`: otherwise.

`urn:example:verdict-record:rule:delivered-in-time:v1` (`held/delivery_deadline.py`, added for -06, h29-h31): exactly
the inputs `deadline` and `received_at`. Each is a time `YYYY-MM-DDThh:mm:ssZ` that names a real day and a second from
00 to 59. `received_at` can also be null, where the receiver's log holds null for the receipt. Any other input is of the wrong type, a FAIL of step 3. The rule never reads
the time at which a receipt says it was issued. The result is one of three:
- `"missing"`: `received_at` is null.
- `"present but late"`: `received_at` is after `deadline`.
- `"present in time"`: otherwise.

`urn:example:verdict-record:rule:merchant-case:v1` and `urn:example:verdict-record:rule:echo:v1`
(`held/merchant_case.py`, -06): the five outcomes of the merchant case of -06 Section 5, read from one cited
item, and a rule whose result is a string its input gives. Their docstrings state their inputs and results.

What the test-only rules leave out (23 Dec 2026). -06 Section 4.3 asks more of a rule specification than most of these
state. Do not copy one of them as a model specification.

- **The position of each input relative to the act.** In `at-least`, `equals`, `at-least-binary64`, `at-least-from-bytes`
  and `at-least;impl=1.0.0`, an input bound to evidence comes from after the effect of the act. `merchant-case`: the item
  comes from after the effect of the act. `delivered-in-time`: `deadline` comes from before the last point at which the act
  could still be stopped, and `received_at` from after its effect.
- **What the result does not say.** The number rules compare two values. They do not say that a value is right, who set it,
  or whether the threshold was the one in force. `as-approved-ordered` does not say that the approver could approve.
  `merchant-case` does not say that the item reports the case correctly. `echo` says nothing about its input.
- **A time that an item states.** -06 Section 4.3 says that a rule never takes the time of an event from a time that the item
  for that event states. `delivered-in-time` reads the arrival time that the receiver's log states, so it does not meet that
  sentence. A real rule needs a time that a witness signs. The rule of `examples/effective-authority` reads two stated times,
  and does not meet it either. The README there says which.
- **Versions.** The names `at-least`, `equals`, `at-least-binary64` and `at-least-from-bytes`, and the test-only format
  names, state no version. -06 Sections 1.3 and 8 say that a name SHOULD state one.
- **Inputs in `body`.** Many cases read their inputs from `body`, as the -01 vectors did. -06 Section 2.2 says that an issuer
  SHOULD bind an input to evidence.
- `held/sencor_own_decisions_v1.py` is older than these rules, and its bytes are pinned. It does not state how it reads a
  number, or the position of its inputs. It gives no result for an item whose `check` is not an object.
- **Stand-ins.** In r54 to r66 some records stand in for a payment record or an authority record. They hold only what the
  retraction rule reads. They are not complete records of those two kinds.

## Running

    python3 run_all.py                  # every vector; exit 0 when every report meets D39 and D40 (no answer
                                        # is compared: the answers are commitments, see above)
    python3 run_all.py --reveal <reveal file> --draft <draft xml>   # with a reveal, compare each answer as before; with
                                                # the draft, also every decided_by sentence is in the draft, and every
                                                # pointer the draft makes into this repository resolves
    python3 run_all.py --draft <vr xml> --draft <payment xml> --draft <authority xml>   # one --draft per draft: each
                                                # decided_by sentence is looked for in the draft its "section" names,
                                                # with or without a reveal
    python3 gen06b.py                   # the retraction cases r01-r66 (seal them after: tools/answer_seal.py seal)
    python3 tools/answer_seal.py answers <answers file>     # the reference checker's answers, in the published form
    python3 tools/answer_seal.py verify <answers file> <reveal file>   # every answer against its commitment
    python3 check_pointers.py                   # every file a README or a script here names exists (run_all runs it)
    python3 vrcheck.py g01-*.json       # one vector's report
    python3 gen.py; python3 gen02.py; python3 gen03.py    # regenerate (gen03 adds -03 vectors and expected.named)
    python3 gen04.py; python3 gen05.py                    # the -04 vectors; gen05 also corrects c03
    python3 proposals/run.py            # the proposal cases (proposals/README.md)
    python3 blind-checker.py . .        # the -01 blind checker, a01-f01 only
    python3 tools/every_field.py        # change every field of a signed record in turn: no altered record is released
    python3 tools/every_field.py --break-signature   # the same with a broken signature check: it must exit 1

With the -03 XML as posted (`drafts/draft-wright-verdict-record-03.xml`), check the vectors of -03 at their tag; see
`drafts/README.md`. On main, that file reports as NOT IN DRAFT each sentence that -04 adds.

The generators rebuild the vectors from nothing: with no vector file present, `gen.py`, `gen02.py`, `gen03.py`,
`gen04.py` and `gen05.py`, run in that order, write all 111 vectors byte for byte as they were at ef6be3d (checked
30 Nov 2026). Run over existing vector files, `gen03.py` stops on a19, which `gen04.py` adds later. (Until 30 Nov 2026
this paragraph said the generators do not rebuild the tree from nothing. They do, from an empty set.) The committed
vector files are the record; each generator states what it wrote.

The one chain interop case (below):

    git clone https://github.com/decision-provenance-standard/standard dps && git -C dps checkout 007f8c99ec910564bac1c508b76c8ce8391fa11e
    git clone https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer one-chain-repo
    ONE_CHAIN_REPO=one-chain-repo DPS_STANDARD=dps python3 interop/one-chain/run.py
    ONE_CHAIN_REPO=one-chain-repo DPS_STANDARD=dps python3 interop/one-chain/check_required.py

## The one chain interop case

Laurent Lemonnier's case 18 (`dps-scitt-decision-layer`, `interop/one-chain`) joins his decision record to a verdict
record of -02, with 23 directories (the valid chain, the stated negative chain and 21 failing cases), each holding two
verdict records. `interop/one-chain/run.py` hands this checker each record with the case's own policy (verbatim, the
bytes whose digest the case's reports name), the case's own trust anchors and published containers, and the rule and
format rules the case pins, held as `held/dps_007f8c9.py` from their published sources. It writes
`interop/one-chain/results.json`: per record, our state and steps beside the case's stated ones. Nothing the case
states is given to the checker.

The rule `executed-as-approved:v1` requires the reference check to report all eight of its dimensions verified,
`authorisation_recheck` and `rationale_provenance` among them. The held module names those two as required, as the
Standard's steward reads the rule (decision-provenance-standard/standard, issue #106, on the paragraph merged as pull
request #108), and refuses to load if the pinned reference check stops reporting either. No record of the case has
either dimension at anything but verified, so `interop/one-chain/check_required.py` shows the requirement on the
case's positive inputs with each dimension's answer replaced: the held rule gives `not_as_approved` each time.


## The work-acceptance interop case

`interop/work-acceptance/run.py` runs four verdict records from babyblueviper1/preaction-governance-conformance
(`examples/verdict-record-work-acceptance`, commit 3f57ee5). Each record cites a signed work-acceptance record as
evidence and re-derives that record's verdict from its per-criterion results. The evidence is a real record
(`e62b9963...`, holistis/agent-receipt-verify#103), plus one tampered copy of it.

The format and the rule are held as `held/invinoveritas_work_acceptance.py`, from that case's README (sections "Format"
and "Rule"). The trust anchor is the issuer's published key document. The format gives no upper time bound, and the
module says so.

The checker agrees with the case on all four records: p1 is released, n1 is refused at step 3, and n2 and n3 are held.
The records are `verdict-record/2` (-06). Each one's `not_checked` says that the per-criterion results were taken as
stated, that the time token beside the cited record was not checked, and that no human review was performed.

    git clone https://github.com/babyblueviper1/preaction-governance-conformance wa
    git -C wa checkout 3f57ee5f94f1d0967126f91c99eafcbca8486de1
    WA_CASE=wa python3 interop/work-acceptance/run.py

## How the expected answers were checked

- The expected answers were written by hand from the draft text, each with the section (from -02 on, the lines) it
  rests on. A reference checker (`vrcheck.py`) was then written and run against them.
- For -01, a second checker was written by a separate agent that was given only the draft, this README (without this
  section or the open points) and the vectors with no expected answers. It is `blind-checker.py`, with the readings it
  had to choose in `blind-checker-readings.md` and its raw results in `blind-checker-results.json`. On the first
  comparison the two agreed on the state of all 37 vectors; they disagreed on step results in two places (b03 and
  c11). The text supported the blind checker's reading on b03, and it was adopted. c11 is tested on its state only.
- For -02, the published -01 checker was run on the -02 vectors: it gives the expected answer on 10 of 34. Two
  are policy cases where -01 and -02 agree (g14, g17). Six FAIL at step 3 under -01 only because it cannot read
  an evidence binding at all (g08–g13); g01, g05 and g15 separate the two. Two are caught only by the report fields
  (g03, g18).
- -02's Appendix A.1 cited, as its second item, the digest of a placeholder string rather than of a receipt (the
  record over it was 2a85c94e…). -03 cites the receipt of vector P1 of draft-gruszka-signed-evaluation-receipts-04 and
  prints its bytes; f01 holds the new record, read from `appendix-objects.json`, which the draft's own generator
  writes. The -02 generator refuses to write unless it reproduces the Appendix A.2 digests (62017940… and both hops).
- For -03, MolTrust's checker and the reference checker were also run side by side over 2,823 records mutated from
  the vectors. Every case where they still answer differently falls in a behaviour -03 now states, each pinned by a
  vector (a18, g15, g31, g33, g34, g37-g42, g44-g46); 331 of those cases are mutations of those vectors themselves and
  were not classified one by one. MolTrust's -02 checker, run unmodified on the 91 -03 vectors, gives no verdict on 90,
  because it reads `citation_depth` as a member it does not know; with only that policy member renamed back by the
  presenter, it agrees on the state of 81 of 91 and on the step or section named of 77, and what differs is those behaviours.
- Both checkers in this repository were written on the author's side. A checker of -02 written by another party,
  Laurent Lemonnier's `verdict.py` in `dps-scitt-decision-layer` (`interop/verdict-record`), was written from the -02
  text alone. No code of it was read in writing this checker.

## Changes for draft-wright-verdict-record-06

-06 is posted: https://datatracker.ietf.org/doc/draft-wright-verdict-record/06/. It names the vectors at commit a69e411.

- **A record that cites a decision receipt** (`examples/verdict-record-cites-V1-good/`). It cites the receipt V1-good of
  draft-gruszka-audit-decision-receipts. Konrad Gruszka checked the case on 23 December 2026, before the posting. The
  files are the ones that he checked. So the README of that folder still says that -06 is not posted.
- **The refund case of Jameel Ahmed Siddiqui** (-06 Section 4.3, g86-g89, `gen06.py`). A rule specification now
  states the position of each input relative to the act. The rule reads the order only from the evidence. In the
  example of Section 1.1, nothing cites the approval, so nothing shows that it came before the execution receipt.
  A record that states "as approved" on that evidence is refused at step 3 (g86). The approval states an earlier time
  in every case, and the rule does not read it. g87-g89 show the other three results. The amounts are whole numbers
  in cents, as Section 2.1 requires. The answers are sealed as for every Sencor case.
- **Four decided_by sentences follow the -06 words** (`gen06.py`). -06 splits long sentences into one idea each.
  c11, g31, g36 and h01 now name the -06 sentence that decides them. Their records and answers do not change.
- **Retraction** (-06 Section 7, r01-r66, `gen06b.py`, 13 Dec 2026). Until this commit no case covered retraction,
  and the reference checker implemented none of Section 7. The cases cover each rule of Section 7 and the retraction
  rules of the payment and authority drafts. See "Retraction cases". The answers were sealed before the checker
  changed. The checker then implemented Section 7 in a separate commit.
- **The reference checker implements -06 Section 7** (`vrcheck.py`, 13 Dec 2026), and two checks of -06 Section 2.2:
  `retracts` must be a boolean, and a version 1 cannot retract. Its answers match every sealed r case.
- **r17 and r18 name the -06 words for two versions with the same number.** A reader that did not write the cases
  read the -06 candidate's sentence two ways. -06 now says the rule applies where the walk of a retraction that the
  checker relies on stops before the pair, as reading R-3 did. Their records and answers do not change.
- **Every record states what was not checked** (-06 Section 2.2, 18 Dec 2026). `not_checked` is now a required
  member: an array of non-empty strings, each naming one thing the issuer did not check. An empty array states that
  nothing was left unchecked. A record without it breaks Section 2.2. `tools/add_not_checked.py` added
  `"not_checked": []` to every test record that Sencor built (the top-level cases, `blind/`, `proposals/` p01-p07,
  `examples/mckenna-tier2-v2` and `examples/pria-v2`), and carried each changed digest into the records and entries
  that cite it. It left alone a record that is not in canonical form, because Section 2.1 refuses it first. The
  generators gen.py to gen06b.py predate the member: their output is carried by that tool, not rewritten by them.
  `tools/compare_answers.py` ran the checker of the tree before the change and the checker after it over all 286
  cases the seal tool reads, the 72 blind cases included: every answer is equal, field by field, so every published
  commitment still holds. The reference checker refuses a record without the member, and every report repeats the
  list (D44 in DUTIES.md). g90-g94 test the member. Records written by other parties to -05 are not rewritten: the
  one chain interop case, `examples/scitt-profile`, p08 and `contributions/ws-numeric-boundary-05`, which targets -05
  at a pinned commit and runs against that checkout.
- **The value of v is "verdict-record/2"** (-06 Section 2.2, 18 Dec 2026). -06 refuses every record written to -05,
  because `not_checked` is required. The new value makes that break visible in `v`. The format name of a verdict
  record cited as evidence is the same string. `tools/carry_v2.py` changed `v`, and each evidence entry's format
  `verdict-record/1`, to `verdict-record/2` in the same records as `tools/add_not_checked.py`, and carried each
  changed digest. It also changed the string in each case's policy, description and decided_by, and recomputed
  `policy_sha256`. `tools/compare_answers.py` over all 301 cases the seal tool reads: 300 answers equal at once.
  g26 differed: it used "verdict-record/2" as a value -02 did not define. It now uses "verdict-record/3", and its
  answer is equal again. g98 is g91 with `verdict-record/1`: refused by Section 2.2. The generators and the records
  of other parties keep `verdict-record/1`, as above. So do `scitt-composition/verdicts`, which are signed and
  registered at https://sebbi.pro under -03, and `blind-checker.py`, the -01 checker.
- **An entry of not_checked says what, with which cause, and why** (-06 Section 2.2, 22 Dec 2026). This replaces the
  "array of non-empty strings" above. Each entry is an object with exactly `field`, `cause` ("not_assessed" or
  "no_access") and `reason`. g92 now has such an entry. g93 and g94 name the new sentences. The three answers do not
  change. h05-h12 (`gen06c.py`) test the entries. The empty array stays valid (g91).
- **A key is opaque** (-06 Section 2.2, 23 Dec 2026). -06 now says what opaque means: the characters of the key tell a
  reader nothing about the claim, the evidence or a party. 61 keys of our own test records named the case, and some named
  its answer. Konrad Gruszka found the first one. `tools/carry_opaque.py` gave each of them a random key. The file
  `tools/issuer_keys.json` is the issuer's list: the old key, and the new one. It shows how an issuer finds its own record
  again. A real issuer keeps that list private. The tool also named the revision in two format URIs.
  It gave `not_checked` true entries in the records of Appendix A and of three examples. `appendix_a2_rule.py` now compares
  its two digests as strings, as Appendix A.2 says. `tools/compare_answers.py` over 369 cases: every answer is equal.
  `python3 tools/carry_opaque.py --check <files>` exits 1 when a record has a key of another form.
- **What these test records do not show.** They are test material. In most of them `not_checked` is empty. A tool
  put the empty list there, and it is not a statement about what was checked. In most of them `model` is "none", which names no program. Do not copy
  these two values. -06 Section 2.2 says what an issuer writes. The generators of earlier revisions, `appendix-objects.json`
  and the records of other parties keep the old keys and names.
- **Every field, changed in turn** (`tools/every_field.py`, 23 Dec 2026). Three signed records: a version 1, a version 2 and
  a record that cites another verdict record. An altered record is refused where the change breaks the form. Otherwise it is
  held (-06 Section 3). None is released. A SCITT container is not covered, because this checker holds no rule for one.
- Cases that other readers gave (`gen06d.py`): h25 (Raghuvar Karthik Durga) has a child hop that names another parent.
  h26-h28 (Songbo Bu) have pointers that RFC 6901 does not allow. h29-h31 (Takao Sato) have a receipt that is first
  missing, and later present but late.
- `examples/effective-authority` has the six cases built from the two that Sankarshan Mukhopadhyay suggested.
- **A record of an earlier revision** (-06 Sections 4.2, 4.4 and 4.5, 22 Dec 2026). `vrcheck.py` can also implement
  -05. It then runs `revisions/vrcheck_05.py`, which is `vrcheck.py` of commit bfc9ffe, byte for byte. A case says so
  with the member `revisions_held`. Without it, the checker implements only -06, and a -05 record is refused (g98,
  h14). Every report names the revision used. The policy member `earliest_revision` states the earliest revision that
  the checker accepts. h13-h20, h23 and h24 test this.
- **The key that bound the record** (-06 Section 3). In h21 the key belongs to the writer: released. In h22 it belongs
  to another party: held, although steps 1 to 3 PASS.
- **The digest of the payment request** (draft-wright-payment-verdict-intent-01 Sections 3.7 and 3.8).
  `examples/payment-binding-01` has nine cases and a small check of that one binding. It is a stopgap. It retires when
  a checker of the payment rules is public.
- **A digest's member name names its rule** (-06 Section 2.2). An evidence entry that gives its digest under another
  name than `sha256` FAILs step 2 (g95). The same record with `sha256` is released (g96).
- **Rule results are not states** (-06 Sections 1.3, 4.4 and 5; d06-d10; `held/merchant_case.py`). The merchant case
  names its five outcomes as rule results. A record with the rule result question-open or evidence-missing is
  released (d06, d08). A record that states "held" where the rule gives question-open is refused at step 3 (d07). A
  record whose rule result is the string "held" is released (d10). Cited evidence that the checker does not hold
  makes it held (d09).
- **Dependence covers a stop before two versions** (-06 Section 7.1, r67). A retraction affects
  the versions its walk reaches and, where the walk stops before two versions, both of them and each lower version.
  One that cites a version it affects depends on itself. The reference checker follows this. Under the earlier rule
  it relied on such a retraction although the retraction's own citation was one that it held (r67). No earlier case
  changes its answer. r30 names the new sentence.
- **p08 is not run by the seal tool.** Its items are handed over by URL and SHA-256 (`proposals/run.py`); the seal
  tool reads them only from `proposals/p08-evidence` (or `$P08_EVIDENCE`), which this repository does not hold. So
  its commitment is counted as not checked, with the 72 blind cases.
- **run_all.py checks decided_by without a reveal** and once per draft (`--draft` can be given more than once). Before,
  the check ran only with `--reveal`, so a public run reported "found 0, not found 0" whatever the cases said.

## Changes for draft-wright-verdict-record-04

This section states what changed for -04, as written before -04 was posted.

- **Times are compared as the instants they name, never as text** (-04 Section 4.3). Brandon Ray Davis (WorldShepherd R&D)
  sent fifteen time probes, WS-IETF-VR-002. Run unchanged at a867a23, the checker held an offset bound that is really
  earlier, released one that is really later, released an invalid date, and crashed on a missing record bound. It now
  reads each upper time bound as an RFC 3339 instant. A bound that names no instant FAILs step 2. With no record bound,
  the checker uses its own default, the time it first held the bytes, and the report says so
  (`upper_time_bound_set_by`). On his files, unchanged: WS-IETF-VR-001 agrees on 10 of 10, before and after.
  WS-IETF-VR-002 agrees with his proposed reading on 12 of 15 (8 before). The three that differ are decided by -04:
  t09 and t15 FAIL, where he proposes NOT RUN (Section 4.3: a bound that names no instant does not parse), and t10
  PASSes, where he proposes NOT RUN (Section 3: the checker always has a bound). Vectors c15-c22 restate his forms.
- **A held item that does not parse FAILs step 2** (-04 Section 4.3). Each held format now states what parsing is
  (`parses`); a signature, seal, anchor or privacy rule that does not hold is "does not verify" and leaves step 2
  NOT RUN. A cited verdict record refused by Section 2.1, 2.2 or 2.3 does not parse. **No published vector changes
  its answer**: every item of the 91 vectors, the proposals and the worked examples parses. c13 and c14 show the rule.
- **Member names outside ASCII are refused** (Section 2.1, already in -03). The checker did not implement this rule;
  a19 and a20, written because Alex Konviser asked for non-BMP names, found it.
- **check.environment** (-04 Sections 2.2, 4.3 and 4.4), asked for by Alex Konviser and Thomas Meister: an optional
  object stating where and how a result was obtained. No step reads it; step 1 FAILs if it is not an object (g47,
  g48). The report states the checker's own environment and repeats the record's.
- The same rule for the rest of the class: the McKenna example takes fractions as numbers and compares intervals as
  instants; the Appendix A.2 rule compares digests as bytes; the composition rule needs an integer integratedTime;
  the writer compares results as JSON values.
- One historical file is kept unchanged: `blind-checker.py`, the -01 checker, compares bounds as fixed-width
  strings (its reading R11). It is the record of that run, not a checker of -04.

Added on 28 Nov 2026 (`gen05.py`). Each new vector fails `run_all.py --draft` until the draft carries its sentence.

- **c03 changes its answer.** An evidence entry whose sha256 is upper-case hex is refused before any step, named by
  Section 2.1. Section 2.1 of -03 already says so: "A rule of form that this section states and Section 2.2 applies
  to a member, such as the form of a time or of hex, is a rule of this section" (quoted from -03). Only a breach
  of Section 2.2 is carried to the steps. The vector expected FAIL at step 2, and so did the reference checker,
  which applied the hex rule to supersedes and claim.ref only (g45, g46). c03's decided_by was the citation_depth
  sentence, which does not decide it. An outside blind run on -03 at a867a23 found the difference. New vector c23
  marks the boundary: lowercase hex of the wrong length breaks Section 2.2 inside evidence, and step 2 FAILs.
- **How a rule reads a number** (-04 Section 4.3). g49 and g50 hold the same item and differ only in their rule's
  stated reading. So a checker that ignores the reading refuses one of them. g51's rule reads the held bytes itself.
- **A rule name that binds a released implementation** (-04 Section 1.3). g52 is released and its report names the
  implementation as what ran. g53 names another build, and the checker holds none under that name: held.
- **No pointer without its target** (`check_pointers.py`, run by `run_all.py`). It found three files that -03 or this
  repository named, in six places, and that the repository never held. They are now here: `related-work.md` (named by -03 Section 8), the -03 XML
  (named by Running, `run_all.py` and `proposals/`; kept as posted, and `drafts/fetch_03.py` fetches it again from
  the IETF archive and checks it by SHA-256), and `tools/appendix_gen.py` (named by `gen.py`).
- **The Receipts of the four statements with kid**, registered at sebbi.pro on 28 Nov 2026, with the commands that
  checked them and their raw output: `examples/scitt-profile/sebbi-2026-11-28/`.

## Open points

### From -01, and where -02 leaves them

Points marked * were found only by the blind checker.

- **I-1** Resolved by -02 lines 216-219: bytes that break Sections 2.1–2.2 are refused before any step runs.
- **I-2** Settled by -03 Section 2.3: a ref that does not appear in evidence is refused before any step, named by
  Section 2.3 (c11, g36). The -02 vectors read it as a step 2 FAIL; MolTrust's checker refused it before any step, as
  -03 now says.
- **I-3** Stated by -03 Section 4.3: an empty evidence array passes step 2 (c12).
- **I-4** Stated by -03 Section 4.3: for `judgement`, step 3 re-runs nothing and PASSes.
- **I-5** Resolved by lines 410-413 (depth 0 is the record checked).
- **I-6** Resolved by lines 406-408 (a cited record is relied on only when released).
- **I-7** Resolved by lines 285-298 (the shape of check.inputs).
- **I-8** Resolved: -03 Section 4.5 names the members.
- **I-9** Still open (Appendix B): what "verify" means for a plain media type, or a format whose signature is absent.
- **I-10** Resolved by lines 207-209.
- **I-11** Resolved by lines 460-461 (the policy's canonical form).
- **I-12\*** Settled by -03 Section 2.1: `\b \t \n \f \r` where one applies, else `\u` and four lowercase hex digits
  (a15, a16).
- **I-13\*** Resolved by lines 216-219: a record that breaks Section 2.2 is refused before any step (g19–g26).
- **I-14\*** Resolved by line 271 ("exactly the members"); g27.
- **I-15\*** Resolved by lines 329-330 (held, with the reason). The one chain case exercises it.
- **I-16\*** Resolved by lines 216-219: a non-integer number breaks Section 2.1 and is refused before any step.

### What -03 settled

Each point below was left to the checker by -02. -03 states each one, in the section named, and a vector pins it.
Where -03 decided against the reading an independent checker of -02 took, that is said.

- O-1, O-2: -03 Section 4.5 names the members (`citation_depth`, as agreed with Laurent Lemonnier on 10 Nov 2026) and
  says an undefined member is not applied and is named in the report (g15, g16, g17, g31). MolTrust's -02 checker read
  an unknown member as making the policy invalid; -03 decided the other way.
- O-3: -03 Section 4.3, step 2 names every entry it cannot rely on (g18).
- O-4: -03 Section 4.3, a format the policy lists but the checker holds no rules for is not relied on.
- O-5: -03 Section 4.3, inputs are resolved whether or not the rule is held (g39). MolTrust's checker did not resolve
  them when it did not hold the rule.
- O-7: -03 Section 4.3, a rule specification MUST give a result for every set of inputs of the types it states.
- O-12: -03 Section 4.3, an item read by pointer is parsed by the strict-JSON and nesting rules only.
- O-13: -03 Section 2.2, any string is read as a kind (g32); the reference checker had refused an empty kind.
- O-14: -03 Section 2.2, body.claim MUST be present (g35); the reference checker had read a body without one.
- Found by the side-by-side run over mutated records: the step a check names when two FAIL (the first; g41), a FAIL
  outranking a NOT RUN within step 3 (g40), inputs that are not an object when the rule is not held (g44), JSON value equality (g42, g43), actor values as strings (g33), supersedes
  present for a later version (g34), non-empty format and rule (g37, g38), the section that names a refusal when a
  record breaks more than one (a18), and that the form of hex, like that of a time, is a rule of Section 2.1 (g45, g46).

Still open under -03 (its Appendix B): I-9 (what "verify" means for an unsigned item or a plain media type); O-6
(steps under a container that does not show the record); how an item's own upper time bound is compared when it is
not in the form of Section 2.1, or when the checker has no bound for the citing record.

`blind-checker.py` is a checker of -01 and reads the -01 policy names; it gives no verdict on the -03 vectors and is
kept as it was written.

### Readings -02 does not settle (as written for -02; see above for what -03 settled)

Each is a reading this checker takes where the -02 text does not decide. The quoted sentence states the reading;
it is not draft text.

- **O-1 The policy's member names.** -02 lines 467-471 say what a policy states, not its members' names, so two
  checkers of -02 can each reject the other's policy (this repository's `max_depth`; a second checker's
  `citation_depth`). The reading: "A policy is a JSON object with the members `judgement_kinds` (an array of
  strings), `formats` (an array of strings), `citation_depth` (an integer of 0 or more) and, optionally,
  `inputs_from_evidence_only` (a boolean, false when absent)." This checker reads either depth name (a stopgap,
  labelled in `vrcheck.py` with the condition on which it retires).
- **O-2 A member a checker does not know.** Lines 472-474 make a policy invalid only when it lacks one of the first
  three members or states one in another form. The reading: "A member the checker does not know is read past, and
  the policy runs without it." (g15.) The second checker reads it the same way. What the reading costs: a limit
  stated under a name the checker does not know is not applied. The report's policy digest covers the policy as
  given, unknown members included.
- **O-3 Which entries step 2 names.** Line 400 says step 2 is NOT RUN "naming the entry". The reading: "Step 2 names
  every entry it does not rely on, with the reason for each." Step 3 needs the whole set (lines 417-419) (g18).
- **O-4 A format the policy lists but the checker holds no rules for.** The reading, for step 2: "An item whose format
  the checker cannot verify is not relied on, as if the policy did not list it." (proposal case p08.)
- **O-5 A binding that cannot be resolved, when the rule is not held.** The reading, for step 3: "Inputs are resolved
  before the rule is re-run; an input that cannot be resolved makes step 3 FAIL whether or not the checker holds the
  rule."
- **O-6 Steps under a container that does not show the record.** The reading, for Section 3: "The steps still run and
  are reported; the state is held."
- **O-7 A rule the checker holds but cannot run on the resolved inputs.** The reading: step 3 is NOT RUN, naming the
  rule.
- **O-12 Numbers in an item read by pointer.** Line 297 parses the item "as strict JSON by the rules of Section 2.1";
  this checker applies the strict-JSON rules (UTF-8, no byte-order mark, no member twice, no lone surrogate, depth)
  and not the record's integer rule. The text does not say which.
- **O-13 Values of v and kind.** -02 defines one v and two kinds, plus private `x-` kinds. This checker refuses any
  other v (g26) and reads any non-empty kind. The reading: "A record whose v is not "verdict-record/1" is refused before
  any step; a kind that is neither defined here nor private is read, and only step 1 depends on it." -06 Section 2.2
  states it, with the value "verdict-record/2". g26 used "verdict-record/2" as its other value, so it now uses
  "verdict-record/3"; its answer does not change.
- **O-14 The claim's shape.** The reading, for Section 2.3: "body.claim is required; a claim with both text and ref, or
  with neither, is refused before any step." (g28, g30; this checker reads a body without claim, since -02 does not
  say it is required.)

## Licence

The vectors, the reference checker and Sencor's own rule module `held/sencor_own_decisions_v1.py` are offered under
the BSD 3-Clause Licence (the Revised BSD Licence), the terms the IETF uses for code components. The copyright holder
is Sencor AI, S.L. The full text is in `LICENSE`.
The files under `contributions/` belong to their authors. Each folder there has its own `LICENSE`.
