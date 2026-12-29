# One run of the SCITT profile (draft-wright-verdict-record-04, Section 3.1)

This example carries published verdict records as the payload of SCITT Signed Statements. It registers them through
SCRAPI and verifies the Receipts with a checker that Sencor did not write. It also reads the sebbi.pro Receipts of
the same records. It was run on 27 Nov 2026 by Sencor.

## What it shows, and what it does not

| Question | Answer | Evidence |
|---|---|---|
| Can a published verdict record be the attached payload of a COSE_Sign1 Signed Statement? | Yes, for 4 of 4 records. | `statements/` |
| Does the Signed Statement meet RFC 9943 Section 6 (content type, CWT iss and sub, kid)? | Yes, for the statements in `statements/`. | decode them |
| Does it register through SCRAPI `POST /entries`? | Yes: 4 of 4 answered 201 with a Location. | `results/run-log-*.json` |
| Does a checker that Sencor did not write verify the statement and the Receipt? | Yes: scitt-cose 0.5.0 passes 4 of 4. | `verify.py` |
| Does it refuse what it should? | Yes: 3 of 3 negative controls fail. | `results/outside-check-results.json` |
| Is the Transparency Service of this run conforming? | No. See below. | |
| Is its structure one of the two the SCITT working group adopted (CCF, MMR)? | No: RFC9162_SHA256. | |
| Do the sebbi.pro Receipts (MMR) verify by code from outside Sencor and sebbi.pro? | Yes: 4 of 4 by forestrie merklelog. | `results/mmr-outside-results.jsonl` |
| Do the sebbi.pro Receipts pass scitt-cose? | No: it refuses vds 3. | `verify.py` |

The Transparency Service of this run is scittles, run on the author's machine. It falls short of the architecture and
of SCRAPI in four ways:

- It registers a Signed Statement without verifying its signature. RFC 9943 Section 6.3 says the service MUST verify it.
- It serves no `/.well-known/scitt-keys`. SCRAPI Section 2.1 requires it. The service key of this run is in `keys/`.
- Its Receipt carries no sub Claim. RFC 9943 Section 6 requires iss and sub in a Receipt.
- Its entry is the SHA-256 of the payload, not of the Signed Statement. So it refused the first Signed Statement of
  `current` ("Already Registered"), because another Signed Statement with the same payload was already registered.

With cbor2 6.3.0, scittles cannot decode any COSE message, because pycose 1.1.0 accepts only a list. Its
requirements also admit cbor2 5.x. The run used cbor2 5.9.0 in its own environment. The first attempt is in
`results/run-log-attempt-1-cbor2-6.json`.

No open-source service that runs on the author's machine conforms to RFC 9943, SCRAPI and CCF or MMR. scitt-ccf-ledger
needs a container runtime, and forestrie needs Cloudflare and Kubernetes. So the adopted structures appear here only
through the sebbi.pro Receipts.

## The records

The payloads are the four published records in `../../scitt-composition/verdicts/`, unchanged:
`current/v1`, `unrecognized/v1`, `late-correction/v1` and `late-correction/v2`.

Each Signed Statement in `statements/` has the protected header of the record's first Signed Statement (in the
record's `.container.json`), plus `kid` (label 4). The kid is the RFC 9679 thumbprint of the writer's COSE key. The
key is the writer key of `sencor.ai`, which signed the first statements. RFC 9943 Section 6 requires kid when neither
x5t nor x5chain is present. The first statements carry the key only in the CWT `cnf` Claim, and no kid.

## Re-run the check

    pip install "scitt-cose==0.5.0"
    python3 examples/scitt-profile/verify.py

`verify.py` decodes the base64 files and passes them to the scitt-cose command line. It judges nothing itself. It
exits 0 when every result is the one in the table above.

To re-run the MMR check, use forestrie canopy at a7d2469, `packages/merklelog` (0.7.1), with `tools/mmr_outside.mts`
(Node 22, tsx, cbor-x). The tool recomputes each peak with forestrie's `calculateRoot`. Node's crypto then checks the
Ed25519 signature. The first run of that tool had a fault of ours: cbor-x writes a Uint8Array as tag 64. That run
is kept in `results/mmr-outside-results-harness-fault.jsonl`.

## Files

| Path | What it is |
|---|---|
| `statements/<subject>.cose.b64` | The Signed Statement over the published record, in base64 |
| `receipts/<subject>.cose.b64` | The Receipt from the run, at tree size 4 |
| `receipts/current-v1-at-tree-size-1.cose.b64` | The first Receipt for `current`, when the tree held one entry |
| `keys/writer-sencor.ai.pem` | The writer's public key |
| `keys/scittles-run-service.pem` | The public key of the run's Transparency Service |
| `sebbi/<entry>.receipt.cose.b64` | The sebbi.pro Receipts, read from `https://sebbi.pro/entries/<entry>` on 27 Nov 2026 |
| `sebbi/scitt-keys.cbor.b64`, `sebbi/sebbi-service.pem` | sebbi.pro's key set, from `/.well-known/scitt-keys`, and its key as PEM |
| `sebbi/spec.json` | sebbi.pro's own description of its service, from `https://sebbi.pro/x/scitt/spec` |
| `results/` | The run logs, the scitt-cose results, the MMR results and the negative controls |
| `tools/` | The scripts that ran: registration, the scitt-cose harness and the MMR harness |
| `verify.py` | The check above |

## Credits

- scittles: vcon-dev, https://github.com/vcon-dev/scittles, commit 6653ab2.
- scitt-cose 0.5.0: Action State Group, https://github.com/action-state-group/scitt-cose, tag v0.5.0.
- merklelog 0.7.1: forestrie, https://github.com/forestrie/canopy, commit a7d2469.
- The sebbi.pro Transparency Service, which holds Justin Dobson's SCITT test vectors, and its published client.
- The request for examples that conform to the architecture, SCRAPI and an adopted structure: Jon Geater.
