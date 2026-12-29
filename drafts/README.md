# The drafts these vectors were checked against

| File | Source | Bytes | SHA-256 |
|---|---|---|---|
| `draft-wright-verdict-record-03.xml` | https://www.ietf.org/archive/id/draft-wright-verdict-record-03.xml, as posted on 25 Nov 2026 | 141280 | 2aa0b13e19fe411828362bbbac4953706f4808e4bedf84944fc22cca2a25d0c2 |

The file is kept here, byte for byte as posted. `python3 drafts/fetch_03.py` fetches it again from the IETF archive and
writes it only if its size and SHA-256 are those above, so a reader can confirm the copy.

The vectors of -03 are at the tag `draft-wright-verdict-record-03` (commit a867a23). There, every vector agrees with
the reference checker, and every decided_by sentence is in this file:

    python3 drafts/fetch_03.py
    git worktree add ../vrtv-03 draft-wright-verdict-record-03
    python3 ../vrtv-03/run_all.py --draft drafts/draft-wright-verdict-record-03.xml

The vectors on main follow -06. A check of main against the -03 file reports, as NOT IN DRAFT, each sentence that a
later revision adds.
