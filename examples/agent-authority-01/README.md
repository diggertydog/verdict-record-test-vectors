# Agent authority -01 cases

These 33 cases test the rules of draft-wright-agent-authority-record-01. Each case is an authority record: a verdict record (-06)
that cites its items and witness tokens. Each case carries its answer as a commitment. The reveal is
`reveals/reveal-06-examples.json` in the root of this repository.

- `aa01`-`aa11` rebuild the eleven -00 situations under the -01 rules.
- `ab01`-`ab19` test what -01 adds. These are:
  - the agent's request (rule step 8);
  - the operator's binding of the agent key;
  - the model and model version on each act;
  - the tests before the act (Section 3.4);
  - shared login (Section 7);
  - the rule names of Section 5.1;
  - the cited-item rules of Section 5.2.
- `ab20`-`ab22` test rule step 4: a root grant that its principal did not sign, and a sub-grant beyond or within its parent.

Each case names its section and the sentence that decides it (`decided_by`). Each new rule has a case where it bites
and a case where it admits.

## Run

    python3 check.py --text <draft-wright-agent-authority-record-01.txt>

`check.py` runs `vrcheck.py` over each case with the held rule module `held/agent_authority_01.py`. With `--text`, it
first checks that the text is the one the cases were built for (`held/source.json`), and that each `decided_by`
sentence is in it. With `--reveal <file>`, it compares each answer with the revealed answer.

## Build

    python3 build.py <draft-wright-agent-authority-record-01.txt> [case ...]

`build.py` makes new keys for each run and keeps them only in memory. It asks DigiCert's public time-stamp service for
each witness token. So a new build gives new bytes and the same answers. A build writes `held/source.json`, the
SHA-256 of the text whose rule names the cases use.

The held module reads an item only when step 2 of -06 Section 4.3 relies on that item (Section 5.2). It needs the
`relied_on` set that `vrcheck.py` gives it from 18 Dec 2026.
