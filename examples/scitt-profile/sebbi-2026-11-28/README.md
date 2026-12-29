# The four Signed Statements with kid, registered at sebbi.pro on 28 Nov 2026

The draft's author registered the four Signed Statements of `../statements/` at sebbi.pro on 28 Nov 2026. These are the
statements of the -04 profile run, and each carries kid. Each POST to `https://sebbi.pro/entries` returned HTTP 201
with a Receipt in the body. The four response headers are in `responses/`, as received.

| Subject | Entry (the SHA-256 of the Signed Statement) | MMR index |
|---|---|---|
| current-v1 | https://sebbi.pro/entries/d8ffa669370ce75e39a2d3f081504021c8d277f3de4271456d34993c3c4e6d40 | 6413 |
| unrecognized-v1 | https://sebbi.pro/entries/65118ef0dacc5ba212cf72ff6b1df6de6d1963699d8aa4573ca3984587a1984d | 6415 |
| late-correction-v1 | https://sebbi.pro/entries/0a7e1bda48d86b5f4c653b43a0af84eb6a892c267e092a0651880444fd811968 | 6416 |
| late-correction-v2 | https://sebbi.pro/entries/abf6cd0f9ad0c5636c372f4d165693ea6559e17d97f7b92b2b48f53a100d7583 | 6419 |

The statement bytes that were posted are the files in `../statements/`, byte for byte. Each entry id is the SHA-256
of those bytes. The earlier statements registered there on 26 Nov carry no kid. Their Receipts are in `../sebbi/`.

## What was checked, and the result

| Check | Code | Result | Raw output |
|---|---|---|---|
| Does each Receipt's MMR peak recompute from its statement, and does the service's key sign it? | forestrie `@forestrie/merklelog` 0.7.1 `calculateRoot` (github.com/forestrie/canopy, commit a7d2469), and Node's crypto for Ed25519 | Yes, 4 of 4. The three controls each give false. | `results/forestrie-merklelog-0.7.1.jsonl` |
| Does a generic RFC 9942 verifier accept the Receipts? | scitt-cose 0.5.0 (github.com/action-state-group/scitt-cose, tag v0.5.0) | No, 4 of 4 refused: "unsupported verifiable data structure (protected label 395)". It verifies all 4 statement signatures. | `results/scitt-cose-0.5.0.txt` |

The three controls of the forestrie check are: one statement byte flipped; a statement checked against another
subject's Receipt; and a key that is not the service's.

Facts read from the Receipts (forestrie output):
- Each Receipt names vds 3. No registry and no adopted draft assigns 3. So a verifier that follows Section 4.3 of
  RFC 9942, or Section 3 of the MMR profile, rejects it. scitt-cose does.
- Each Receipt's CWT Claims are iss (1) and sub (2) only. No Receipt carries a signed time, so none sets an upper
  time bound (-04 Section 3.1).
- Each Receipt's kid equals the kid of the one key in `scitt-keys.cbor.b64`. That file is the service's key
  resource, read on 28 Nov 2026. It is byte-identical to `../sebbi/scitt-keys.cbor.b64`, read on 27 Nov.

## Run

    FORESTRIE_CANOPY=/path/to/canopy npx tsx check_receipts.mts                # needs cbor-x and tsx; Node 22
    python3 check_receipts_scitt_cose.py                                       # needs scitt-cose 0.5.0

The receipts are kept as base64 text (`receipts/*.receipt.cose.b64`), as in the rest of this example.
`base64 -d` gives the exact bytes the service returned.
