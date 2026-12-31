# Blind cases for draft-wright-verdict-record-07

These 180 cases, y001 to y180, were made for a blind run of -07. Each file is one JSON object.

- `record_b64`: the exact bytes of the verdict record. `record_sha256` is their SHA-256.
- `evidence_items`: the items that the checker holds. Each has `b64`, the exact bytes. Where an item has
  `upper_time_bound`, that is the bound that the verification of the item gives. Where it has none, the verification gives none.
- `upper_time_bound`: the checker's own bound for the record.
- `policy`: the checker's policy. Some cases have `policy_b64` in its place: the exact bytes of the policy.
- `container` and `trust_anchors`, in some cases: see "The container" below.
- An item can have a member `container`: the container that the checker holds with that item.

The checker implements -07 only.

## What the checker holds

It holds rules for these formats. Each name starts with `urn:example:verdict-record:format:`.

- `opaque`: every byte string parses and verifies.
- `never-verifies`: every byte string parses, and none verifies.
- `json-object:v1`: an item parses when it is one JSON object by the strict-JSON rules and the nesting rule of Section 2.1.
  It need not be in canonical form, and its numbers need not be integers. It verifies when its member `ok` is true.

It also checks the format `verdict-record/2`, as the draft says. It holds rules for no other format. A format of the
policy for which it holds no rules has the name `no-rules-held:v1`.

It holds the specifications of these rules. Each name starts with `urn:example:verdict-record:rule:`.

- `at-least`: exactly the inputs `value` and `min`, each an integer. An integer is written with no fraction and no exponent.
  The result is "pass" when value >= min, else "fail".
- `equals`: exactly the inputs `a` and `b`, each any JSON value. The result is "equal" when they are equal as Section 4.3
  says, else "different".
- `at-least-from-bytes:v2`: exactly the input `item`, the digest of an item: a string of 64 lowercase hex digits. The rule
  reads the held bytes with that digest as strict JSON: UTF-8, no byte order mark, no member name twice. The result is
  "not-comparable" when the bytes are not such a JSON object, or have no integer `n` or no integer `m`. Else it is "pass"
  when n >= m, and "fail" when n < m.
- `stops-at-its-limit:v1`: exactly the input `item`, a digest as above. The software of this rule stops at its limit on every
  input.

It holds no other rule. The rule `judgement` is the one that the draft defines.

## The container

The container of these cases is for tests only. It is an object with the members `kind` ("test-writer-key"),
`record_sha256`, `writer` and `key_ref`. It shows that a key of the writer bound the record when three things hold:

- `record_sha256` is the SHA-256 of the record's bytes;
- `writer` is the writer that the record names;
- the list `trust_anchors.writers[writer]` has `key_ref`.

A container of another kind, or null, shows nothing.

A case with no member `container` does not test containers: the record's container is taken to show that the record is the
writer's. In a case where `container` is null, the checker has no container for the record.

## The answer

The answer to a case is a JSON object with three members:

- `state`: "released", "held", "refused" or "no verdict".
- `steps`: an object with the members "1", "2" and "3", each "PASS", "FAIL" or "NOT RUN". It is null where no step has a result.
- `named`: "FAIL at step N" or "NOT RUN at step N" for the step that the check names, and "PASS" where each step PASSes.
  For a refusal before any step it is "Section 2.1", "Section 2.2" or "Section 2.3". For "no verdict" it is null.

## The second set, w001 to w178

The words above are the packet of the first set, y001 to y180, as its two readers had them. The first run showed places where
the packet and the text left a choice. So the packet of the second set has these changes:

- The rule `at-least-from-bytes:v2` also refuses an escape that forms a lone surrogate. It does not apply the limit of 32
  levels. It reads any bytes that the checker holds, also bytes that no entry cites. Bytes that the checker does not hold
  make step 3 NOT RUN.
- A case with no member `container` does not test the container of the record that is checked. An item with a member
  `container` is judged by it. In a case with the member `container`, an item without one has no container. In any other
  case, an item without one is not tested.
- `policy_sha256`, where a case has it, is the digest of the policy. No answer needs it.

Of these 178 cases, 80 have an answer that came from the way the case was built. The other 98 are graphs of records, and records
that two readers had read in two ways. Their answers came from `vrcheck.py`. They test if readers agree with each other and
with `vrcheck.py`. They do not test `vrcheck.py` itself.

The packet did not say what a null `upper_time_bound` of an item means. Both readers read it as a bound that is not a time, so
they gave "FAIL at step 2" for w138. In this repository, null means that the verification gives no bound. The sealed answer
of w138 follows that meaning. The draft is not concerned, because it does not define the files of these cases.
