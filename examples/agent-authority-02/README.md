# Agent authority -02 cases

These 139 cases test the rules of draft-wright-agent-authority-record-02. Each case is an authority record: a verdict record (-07)
that cites its items and witness tokens. Each case carries its answer as a commitment.

- `ba01`-`ba11` and `bb01`-`bb22` rebuild the 33 situations of `examples/agent-authority-01/` under the -02 rules.
  `bb16` names the authority rule by the -01 text, so a checker that holds only the -02 rules does not hold that rule.
- `bc01`-`bc26` test the total of a scope entry, and the relying party's list of earlier acts (Section 5.6, rule step 10).
  The acts of that list have numbers. In `bc19` and `bc20`, the list leaves out one act, and the numbers show the gap.
  In `bc25` and `bc26`, two tests of the list have something to say, and the first one decides.
- `bd01`-`bd06` test these situations:
  - a revocation during a task;
  - an agent whose grant ended, and that still has access;
  - a payee that an email changed;
  - the effort level of the model.
- `ca01`-`ca14` test the forms of Sections 3.1 and 3.2 and the tokens of Section 3.3.
- `be01`-`be60` test what changed after Staford Titus Selvaraj (AMEP) reviewed -00, and what our own readings added:
  - `be01`-`be04`, `be27` and `be29`: a revocation for which the bank gives no receipt, or a late one;
  - `be05`-`be07`: who can revoke a grant;
  - `be08`-`be14`: an order that rests on the times of two tokens, and a token that states no accuracy;
  - `be15`, `be16` and `be28`: an effect before a revocation;
  - `be17`-`be20`: the acts statement, with and without notice;
  - `be21`-`be26`: a list that gives an item twice, what `not_checked` says, a grant that ends before the effect, two effects,
    one approval that is withdrawn, and one request in two instructions;
  - `be30`-`be38`: places where a blind reader of this text had to choose;
  - `be39`-`be55`: places that a second blind reader named: a member that no rule reads, an input that names a token,
    an item that no entry or that two entries cite, two faults in one record, a key with a part of small order, and tokens in an unusual form.
    The text now has a sentence for each of these places;
  - `be56`: a better result, because the list leaves out a token that shows a wrong clock;
  - `be57`-`be59`: three more places that the second blind reader named, on the parts of a token and on a stranger's grant;
  - `be60`: two times 121 seconds apart, beside `be09` with 120. Together they show the 60 seconds exactly.

Each case names its section and the sentence that decides it (`decided_by`).

## The test time-stamp authority

No public authority gives the tokens that `ca06` to `ca13`, `be08` to `be13`, `be23`, `be36` to `be38`, `be46` to `be51`,
`be53`, `be54`, `be56` to `be58` and `be60` need. So `build.py` makes them with a test authority.
Its roots are in `held/agent_authority_anchors.json`, under names that say so. The tokens of these cases show how a
checker reads a token. They do not show a time that an outside party witnessed.
In `ca08`, the test token states a time 30 seconds after it was made. In `be08` to `be13`, `be23`, `be36` to `be38`, `be48` and `be56`, the
tokens state times that `build.py` chose, because the order of two items can rest on those times.

## Run

    python3 check.py --text <draft-wright-agent-authority-record-02.txt>

`check.py` runs `vrcheck.py` over each case with the held rule module `held/agent_authority_02.py`. With `--text`, it
first checks that the text is the one the cases were built for (`held/source.json`). It also checks that each
`decided_by` sentence is in that text. With `--reveal <file>`, it compares each answer with the revealed answer.

## Build

    python3 build.py <draft-wright-agent-authority-record-02.txt>

`build.py` makes new keys for each run and keeps them only in memory. It asks DigiCert's public time-stamp service for
the other witness tokens. So a new build gives new bytes and the same answers. A build writes `held/source.json`, the
SHA-256 of the text whose rule names the cases use.

## Limits

- Under "issue", a revocation by the signer of a grant above can be left out of the `item_list`, and no statement has to list it.
  Section 7 of the draft says so. No case tests a revocation that nobody shows.
- The held module does not process name constraints, policy constraints or inhibit-any-policy on a certificate path.
  When one of them is critical, the module reports that the token does not verify.
- It fetches no revocation status, as Section 3.3 says. So a token under a revoked certificate can verify.
- Sencor wrote the text, the cases and the module. So these cases show that the text can be tested. They do not show
  that another reader agrees with us.
