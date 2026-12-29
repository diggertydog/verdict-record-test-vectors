# Related work: the comparison of draft-wright-verdict-record-02

draft-wright-verdict-record-03 cut its Related Work section (Section 8) to one entry for each document. Its
Changes Since -02 say that "the longer comparison moves to the test vectors repository" (quoted from -03). Section 8
of -03 and of the -04 working copy then pointed here. This file did not exist until 28 Nov 2026.

No comparison longer than the one -02 printed was found in this repository's history, or in the author's working
files for -03. So this file holds that comparison: Section 8 of -02, verbatim, as xml2rfc 3.35.0
renders it from the XML as posted. Page headers and footers are removed. Nothing else is changed.

- Source: https://www.ietf.org/archive/id/draft-wright-verdict-record-02.xml, SHA-256
  6e6e5605ccb0c552de16a134ddf4c860e604922185662f312a03d9f4855bcb48.
- The references in brackets are those of -02. -02's reference list gives each one.
- Documents first cited in -03 or -04 have only their entry in Section 8 of that revision.

```
8.  Related Work

   Several documents define records of what an AI agent did, was
   permitted to do, or was decided about.  A verdict record differs from
   each in the same way: it records a result reached on a claim, cites
   such records as evidence, and names a rule that a checker re-runs
   where the rule is mechanical.  This section describes the published
   revisions cited.

   *  The audit architecture [I-D.kuehlewind-audit-architecture] defines
      Interaction, Action, Delegation and Authorization Transition
      Records, and an Auditor that reaches a determination over them.  A
      verdict record can carry that determination, with those records as
      its evidence.

   *  The AI Agent Execution Profile of SCITT
      [I-D.emirdag-scitt-ai-agent-execution] records material agent
      actions in a hash-chained, independently held evidence chain, and
      places content evaluation out of its scope.  Its records can be
      evidence items.

   *  The pre-execution authorization profile
      [I-D.munoz-scitt-permit-profile] binds an allow, deny or challenge
      decision to the canonical bytes of the request later dispatched.
      It records a decision about an action before it runs; a verdict
      record records a result on a claim, and can cite such a decision
      as evidence.

   *  The AI-agent action receipt profile
      [I-D.noa-scitt-ai-agent-receipt] records an action with its
      recorded verdict at a governed boundary, and states that it does
      not claim the agent was correct.

   *  The proofbundle decision receipt [PROOFBUNDLE-DR] records a signed
      verdict on a proposed action, with a policy digest, evidence
      digests, what was not checked, and the conditions that would
      change the decision.  It identifies the policy by digest; it does
      not specify a re-run of the policy by a checker.

   *  Permission receipts [I-D.izmaylov-agent-permission-receipts] and
      MUSUBI settlement [I-D.oga-musubi-settlement] each specify a
      verifier that recomputes from records whether recorded actions
      stayed within a signed permission or grant.  Each fixes one rule.
      A verdict record names its rule per record and compares the
      issuer's result with the re-run.

   *  The Gravit Epistemic Verification Protocol [I-D.gravit-gevp] moves
      claims through states backed by records from verifiers, with a
      committed state reached by convergence.  A check of a verdict
      record never shows that a claim is true; each record is one
      issuer's statement.

   *  What an agent audit record can and cannot establish
      [I-D.zhang-audit-record-limits] states limits that hold for any
      record format, including that a verifier never reports an
      unchecked property as passed.  Section 5 and Section 4.4 follow
      the same discipline.

   *  Decision receipts for approvals, declined actions and executed
      actions [I-D.gruszka-audit-decision-receipts] give each of those a
      signed record with exact bytes and map them onto the record types
      of the audit architecture.  They can be evidence items.  That
      document cites this one; its digests cover the envelope's payload,
      so a verdict record that relates the two cites the payload as an
      item of its own (Section 7).

   *  Execution-trace verification for agents
      [I-D.durga-agenttrust-trace-verification] chains delegation hop
      records by the digest of their canonical form and requires that

      scopes do not widen along the chain.  Its hop records can be
      evidence items, and two of its Section 5 checks can be applied by
      the rule of a verdict record (Appendix A.2).

   *  Post-quantum agentic delegation
      [I-D.durga-pquip-pqc-agentic-delegation] defines hybrid signatures
      over delegation chains and aggregated execution receipts.  Its
      receipts can be evidence items.

   *  The Verifiable Agent Trust Envelope [VATE] records verifier-side
      admission decisions and links them to receipts.  Where a required
      receipt arrives after its deadline, it records a new assessment
      and keeps the earlier one.  Section 6 takes the same approach.

   *  PALA-1 [I-D.sparysh-pala-audit] separates internal consistency,
      completeness and existence in time, and reports completeness as
      not checked where it cannot be checked.  A verdict record makes no
      completeness claim (Section 5).
```
