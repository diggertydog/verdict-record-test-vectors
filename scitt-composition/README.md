# Verdict records over the SCITT composition test vectors

This folder holds Sencor's verdict records over the three SCITT composition test vectors that Justin Dobson
publishes at https://sebbi.pro/scitt-vectors: current, late-correction and unrecognized. Ziya Yetis's publisher,
financeratecalc.com, issues the figure statements the vectors cite. On 25 Nov 2026 Darren Wright offered these
records on the SCITT list. Justin and Ziya accepted.

Each record follows draft-wright-verdict-record-03 (-03). Each states its rule, its evidence and its result. Each
is signed as a SCITT Signed Statement under the key of writer `sencor.ai`. Each is registered at
https://sebbi.pro under its composition policy.

## What each record says

The rule is `figure-reliance/1` (RULE.md). It finds each figure statement the agent relied on in the publisher's
signed digest list. It gives the statement's place: current, superseded or unrecognized.

| Vector | What the rule gives over the publisher's list now |
|---|---|
| current | current: the relied-on statement is the last one listed for its figure. |
| late-correction | superseded: revision 1 of 2. The records do not show that the agent relied on it before revision 2. |
| unrecognized | unrecognized: the publisher's list does not hold the relied-on digest. |

A result speaks only for the list version the record cites. It does not say that a figure is correct.

### The late-correction vector, plainly

Ziya issued revision 2 of the late-correction test subject on 26 Nov 2026 at 02:33 UTC. Justin asked for one
verdict before revision 2 and one after. No verdict was written before revision 2, so that chance is gone. Every
version here was written after revision 2 existed.

Version 1 cites the list at sequence 3, the last version before revision 2 was listed. There, revision 1 is the
last entry. Version 2 cites sequence 4, where revision 1 is superseded. The writer wrote version 2 without a person.

The revision-2 statement says it was issued after Bitcoin block 977556, where the receipt's seal is anchored. Its
signed bytes carry that height and that block's time, but not the block hash. The receipt and the list each have
only an upper time bound. So the bytes do not order the receipt before revision 2 (Tiago Pinto, SCITT list,
26 Nov 2026). The rule reports this as "not shown".

## How a record stays true

A record stays true for the list version it cites. Whether it is still current matters only when someone relies on
it. So currency is answered at that moment.

- A reader runs `python3 scitt-composition/check.py --fetch --current`. The check reads the publisher's live signed
  list and verifies its signature. It re-runs the rule over that list. It says whether the cited list has changed,
  whether the rule still gives the record's result, and which later version held here supersedes the record.
- Inside Sencor, a process that relies on a verdict asks the writer (`writer.py ask <vector> [version]`). The writer
  reads the live list and answers the same question. When the rule's result differs from the latest version's, the
  writer writes the next version at that moment. The next version supersedes the one before (-03 Section 6). It is
  signed and registered, and its `inputs` header names the version before, so sebbi.pro holds the chain.

No timer starts the writer. The publisher's site, its repository, Rekor and sebbi.pro offer no change notification
that reaches Sencor (read on 26 Nov 2026). If one appears, it becomes a second way to start the writer.

The publisher's site is served through a cache with a 600-second limit. A currency answer is as recent as the copy
that the publisher's host serves.

## Re-run the check offline

From a clean checkout of this repository:

    python3 scitt-composition/check.py --fetch

It needs Python 3 and the `cryptography` package. `--fetch` downloads, once, the publisher's digest lists. They are
too large to hold here, so FETCH.json names each by SHA-256, with its URL in the publisher's own repository at a
pinned commit. The check keeps a download only if its SHA-256 matches. After that it reads nothing from the network.
Without the lists, step 2 is NOT RUN for each record, naming the list. For each record it runs the reference checker
(../vrcheck.py) with these inputs:

- the record's exact bytes (`verdicts/<vector>/v<n>.record.json`);
- every file under `evidence/` and `evidence-fetched/`, each named by its SHA-256 (a `.b64` file holds a binary item
  in base64);
- the policy, `policy.json`;
- the trust anchors, `anchors.json` (choose your own: `--anchors FILE`);
- `held_figure_reliance.py`, as the held rule, format rules and container rule;
- the record's container, the Signed Statement (`statement_b64` in `v<n>.container.json`).

Beside each state it also reports whether sebbi.pro's receipt holds (`receipt_b64` in the same file), and the state of the
version a record supersedes. No step relies on either.

## Files

| File | What it is |
|---|---|
| RULE.md | The rule and the four evidence formats, specified. This file is the authority. |
| held_figure_reliance.py | One implementation of RULE.md, held by the checker. |
| check.py | The offline check over every record. `--current` also asks the live list whether each record is still current. |
| writer.py, config.json | The writer, and its subjects. |
| anchors.json | One choice of trust anchors, with where and when each was read. |
| policy.json | The checker policy. |
| verdicts/ | Each record (`v<n>.record.json`), and its container file: the Signed Statement, sebbi.pro's receipt and the registration answer. |
| evidence/ | The items the records cite, by SHA-256. Binary items are in base64 (`.b64`). |
| FETCH.json | The cited items not held here (the publisher's digest lists), with where to fetch each. |
| index.json | Every version written, by subject. |
| cbor.py, mmr_receipt.py | A small CBOR codec, and a receipt check for sebbi.pro's MMR receipts. |

## Limits

- The publisher check endpoint answers without a signature. Each record reports its answer and vantage point in
  `body.publisher_checks`. No step relies on it.
- The trust anchor for Justin's statement key is the key his three registered statements carry. No other
  publication of that key was found.
- The writer key is Sencor's record-writer key. This is its first public use.
