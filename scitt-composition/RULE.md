# Rule figure-reliance/1, and the formats it reads

This file specifies one rule and four evidence formats. Sencor's verdict records over the SCITT composition test
vectors use them. Each specification follows draft-wright-verdict-record-03 (-03), Sections 4.3 and 7.
`held_figure_reliance.py` beside this file is one implementation. This file is the authority, not that code.

The names are URNs under `urn:sencor`. No registry for rule names or format names exists (-03 Appendix B).
That is a stopgap. It ends when such a registry exists, or when the figure-receipts draft names its digest list
as a format.

## The rule: `urn:sencor:verdict-record:rule:figure-reliance:1`

### What the rule tests

An agent receipt names the figure statements it relied on, each as `{iss, sub, digest}`. A publisher keeps a
signed list of every statement digest it has issued for each figure, oldest first. The rule finds each relied-on
digest in that list. It gives the digest's place in the list.

### What a result does not say

- A result speaks only for the list version that the record cites. A later list version can give another result.
- "current" does not show that the statement was in force when the agent relied on it.
- "superseded" does not show that the agent relied on it after the next revision existed.
- A result says nothing about whether the figure is correct. It says nothing about the source the figure restates.
- The rule does not read the publisher's check endpoint. That endpoint answers without a signature.

### Inputs

The rule takes exactly two inputs.

| Input | JSON type | What it is |
|---|---|---|
| `list` | object | The publisher's digest list. |
| `relied` | array of objects, each with string members `iss`, `sub` and `digest` | The references the receipt carries. |

A different set of inputs, or an input of another type, is a FAIL of step 3 (-03 Section 4.3).

### How the rule runs

For the list, the rule reads the member `key`. If `key` is a string that starts with `https://`, the publisher's
origin is `https://` and the host part of `key`. Otherwise the list has no origin.

The rule reads `sequence` as the list's sequence number when it is an integer. Otherwise the sequence is null.

For each entry of `relied`, in order, the rule gives one result row:

1. If the list has no origin, or `iss` is not equal to the origin, or `sub` does not start with the origin and
   "/": the state is "not comparable". The rule declines to decide for this row.
2. Otherwise the figure name is the last path segment of `sub`, without a final ".json".
3. The rule looks for the figure name as a member of the list's `digests` object. If it is not there, the rule
   looks in the list's `test_vectors` object. A member counts only if its value is an array.
4. If neither object has the figure: the state is "unrecognized" and the figure is null.
5. Otherwise the rule takes the `digest` member of each element of that array, in order.
6. If the relied-on `digest` is not equal to any of them: the state is "unrecognized".
7. If it is equal to the last: the state is "current".
8. If it is equal to an earlier one: the state is "superseded". The position is the first equal element, counted
   from 1.

### Comparisons, and absent values

- Strings are equal when they have the same sequence of code points. The rule does not change case. An uppercase
  hex digest is not equal to the same digest in lowercase.
- An absent `digests` or `test_vectors` member is a default: an empty object.
- An absent `key` member gives the list no origin. Each row is then "not comparable".
- An absent `sequence` member gives a null sequence. It does not change any row.
- An element of a figure's array that is not an object, or has no string `digest`, is counted as an entry. It is
  equal to no digest.

### Result

The result is an object with two members:

- `list_sequence`: the list's sequence number, or null.
- `relied`: an array with one row per entry of `relied`, in order.

Each row has these members:

| Member | Value |
|---|---|
| `iss`, `sub`, `digest` | As in the input entry. |
| `state` | "current", "superseded", "unrecognized" or "not comparable". |
| `figure` | The figure name, or null where no figure was found. |
| `position` | The position of the relied-on digest, counted from 1, or null. |
| `entries` | The number of elements in the figure's array, or 0. |
| `receipt_before_next_revision` | See below. |

`receipt_before_next_revision` states whether the records show that the agent relied on the statement before the
publisher issued the next revision:

- "no later revision listed" where the state is "current";
- "not shown" where the state is "superseded";
- "not applicable" otherwise.

In this version of the rule, a superseded row always gives "not shown". The list dates each entry by the
publisher's statement only. The receipt and the list version each have an upper time bound ("no later than").
Two upper bounds do not order two events. An order follows only if the later record carries something that did
not exist before the earlier one, such as a Bitcoin block hash (Tiago Pinto, SCITT list, 26 Nov 2026). A later
version of this rule can give "shown" where the next revision's signed bytes carry such a value.

## The formats

### `application/cose; cose-type="cose-sign1"`: a SCITT Signed Statement

The item is the exact bytes of a COSE_Sign1 (RFC 9052), tagged 18 or untagged. The item verifies when all of these
hold:

- the payload is attached;
- the protected header carries CWT claims (label 15) with a COSE_Key in `cnf` (15, then 8, then 1);
- the algorithm is EdDSA (-8) with an OKP Ed25519 key, or ES256 (-7) with an EC2 P-256 key;
- the signature holds over `["Signature1", protected, h'', payload]` under that key;
- the checker's trust anchors hold that key for the statement's `iss` (anchors member `statement_keys`).

The key's identity is the lowercase hex of `x`, or of `x` then `y` for P-256.

### `urn:sencor:verdict-record:format:cose-sign1-payload:1`: the payload of a Signed Statement

The item is the exact payload bytes of a Signed Statement. It verifies when the checker also holds a Signed
Statement that verifies by the format above and whose payload is these bytes. Its upper time bound is that
statement's, where the statement has one. A rule can then read the payload through a JSON Pointer (-03 Section 7:
an issuer can cite a payload as an item of its own).

### `urn:sencor:verdict-record:format:cosign-bundle-hashedrekord:1`: a Sigstore signature bundle

The item is a cosign bundle (members `base64Signature`, `cert`, `rekorBundle`) for a `hashedrekord` entry with a
SHA-256 data hash. It verifies when all of these hold:

- the log ID is the SHA-256 of the anchored Rekor public key (anchors member `rekor_public_key_pem`);
- the signed entry timestamp holds under that key, over the canonical JSON of `body`, `integratedTime`, `logID`
  and `logIndex`;
- the log entry names the bundle's certificate and signature;
- an anchored Fulcio certificate signed the bundle's certificate (anchors member `fulcio_chain_pem`);
- `integratedTime` lies inside the certificate's validity;
- a subject alternative name of the certificate is an anchored digest-list signer (anchors member
  `digest_list_signers`);
- the signature holds over the logged data hash under the certificate's key.

Its upper time bound is `integratedTime`.

### `urn:sencor:verdict-record:format:figure-statement-digest-list:1`: a publisher's digest list

The item is the exact bytes of a digest list of draft-yetis-scitt-figure-receipts. It verifies when the checker
holds a bundle that verifies by the format above and whose data hash is the item's SHA-256. Its upper time bound is
the earliest `integratedTime` among such bundles.

## The container

The verdict records are carried as SCITT Signed Statements (-03 Section 3). The container shows the record when
all of these hold:

- the statement verifies by the first format above, except that the key is matched against the anchors member
  `writers`;
- its payload is the record's exact bytes;
- its `iss` is the record's `writer`.

Each statement is registered at https://sebbi.pro. Its protected header carries `inputs` (-03 is silent on this;
it is sebbi.pro's composition policy). `inputs` names the agent receipt's registered statement. For a version after
the first, it also names the registered statement of the version before.
