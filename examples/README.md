# Worked examples

Each example is a set of verdict records (draft-wright-verdict-record-03) over records that other authors' drafts
define. Each one cites its evidence by SHA-256, and each is checked by the reference checker in this repository. Where
another party's checker exists, the example runs it too and reports agreement and disagreement.

| Example | Owed to | Evidence | Independent checker | State on 26 Nov 2026 |
|---|---|---|---|---|
| `pria-v2/` | Laurent Lemonnier | his signed statement at ts.isoluce.net and his fixture at `45fe4b1e2` | his replay, `adapters/pria_reference.py` | 3 of 3 agree, no disagreement |
| `mckenna-tier2-v2/` | Sarah McKenna | built conduct data; her -03 text decides each case | none exists | 20 of 20 as expected; 20 of 20 deciding sentences in her -03 |
| `../scitt-composition/` | Justin Dobson, Ziya Yetiş | Justin's registered vectors and Ziya's signed digest list | Justin's `verify_vector.py` (receipts and publisher check) | see that directory |
| `scitt-profile/` | Jon Geater (request) | the four scitt-composition records as SCITT Signed Statements, registered through SCRAPI on scittles; sebbi.pro's MMR Receipts | scitt-cose 0.5.0 (Action State Group); forestrie merklelog 0.7.1 | 4 of 4 pass; sebbi.pro Receipts refused by scitt-cose for vds 3 |
| `effective-authority/` | Sankarshan Mukhopadhyay | two revocation cases, built over the Appendix A.2 hops | `effective-authority/second_reading.py` (same author, no shared code) | 6 of 6 agree (22 Dec 2026) |
| `open-issue-9/` | the SCITT common-layer group | the late-correction verdict as registered at sebbi.pro, with its Receipt; Laurent Lemonnier's PRIA V2 statement and Receipt | none | see that directory |
| `agent-authority-01/` | draft-wright-agent-authority-record-01 (Sencor) | 33 authority records with their items, signed by keys made for the case, with RFC 3161 tokens from DigiCert | none exists | 33 of 33 equal to the sealed answers on 18 Dec 2026 |
| `agent-authority-02/` | draft-wright-agent-authority-record-02 (Sencor) | 139 authority records with their items, signed by keys made for the case, with RFC 3161 tokens from DigiCert; in 30 cases, tokens are from a test authority | none exists | 139 of 139 equal to the sealed answers on 31 Dec 2026 |

Owed and not yet here:

- The 120 EUR payment chain through the four parts (approval, execution receipt, outcome, verdict), against the
  current revisions of each draft.
- Three use cases that no author owns.
- Brandon Davis's test cases, and a salted-commitment fixture.
- Francesco Marinoni Moretto's merchant case, under his name.

Each owed item is a record in Sencor's store, with the trigger that starts it and the condition that closes it.
