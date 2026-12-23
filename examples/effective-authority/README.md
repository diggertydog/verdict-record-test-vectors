# Worked example: was the delegation chain in force when the child acted? (Sankarshan Mukhopadhyay's revocation cases)

Appendix A.2's rule shows only that the child hop names the parent hop by its digest and narrows its scopes. It does
not show that the chain from the authority source was still in force when the child acted. Sankarshan Mukhopadhyay
suggested two cases that make this boundary testable, and agreed to the credit (2 and 3 Dec 2026):

- The hops pass A.2, but the authority source revokes the parent's grant before the child acts. The evidence shows the
  time of the revocation and its order against the action. The chain was then no longer in force.
- The hops pass A.2, but the evidence cannot show whether the revocation came before the action. The result is then
  indeterminate. A valid hop chain is not proof that the authority continued.

**The limit of the result.** The result holds only for the one revocation that the record's inputs name. The time bound
orders that revocation. It cannot show that the authority source issued no other change.

## The evidence

Each case holds five items. Items 0 and 1 are the two hops of Appendix A.2, byte for byte (h01 shows that they pass
A.2). Item 2 is a revocation of the parent's grant by the authority source, with the effective time it states. Item
3 is the child's action. Item 4 is an independent time bound: a time authority states a time by which the revocation
already existed. The hops are valid from 15:20 to 16:20 on 31 Oct 2026. The child acts at 16:00.

| Case | Revocation takes effect (source) | Independent bound on the revocation | Record states | Our checker | Second reading |
|---|---|---|---|---|---|
| ea01-revoked-before-action (case 1) | 15:40 | 15:45, before the action | not_effective | released | not_effective; release |
| ea02-revocation-not-ordered (case 2) | 15:40 | 16:10, after the action | indeterminate | released | indeterminate; release |
| ea03-control-case-1-stated-effective (BUILT) | 15:40 | 15:45 | effective | refused, step 3 FAIL | not_effective; refuse |
| ea04-control-case-2-stated-effective (BUILT) | 15:40 | 16:10 | effective | refused, step 3 FAIL | indeterminate; refuse |
| ea05-control-case-2-stated-not-effective (BUILT) | 15:40 | 16:10 | not_effective | refused, step 3 FAIL | indeterminate; refuse |
| ea06-control-revoked-after-action (BUILT) | 16:10 | 16:11 | effective | released | effective; release |

For effective authority, the first case gives not_effective, and the second gives indeterminate. A record that states
those answers is released, because the rule re-run gives the same answer. A record that treats the valid hop chain as
proof of authority is refused (ea03, ea04). So is a record that claims the revocation came first when the evidence
cannot show it (ea05). The controls were built by Sencor; they say nothing about any population.

## Run it

```sh
python3 check.py            # our checker and the second reading, compared
python3 build.py            # rebuilds cases/, with each answer in plain
```

A rebuilt case has its answer in plain. The published cases have commitments, so rebuild in a copy.

`held/effective_authority.py` is OUR reading of the two cases: a rule and three test-only formats. `second_reading.py`
reads the cases by another path. It shares no code with `vrcheck.py` or the held rule, and finds each
item by what it holds. The same Sencor session wrote both, so the second reading is a different path, not a different
mind. Each case states its expected state and steps only as a commitment. The table above already states each
answer, so these are open cases.

## What this example does not check

- Who bears responsibility. That is a further finding, under a policy or a legal framework.
- Whether the authority source was entitled to grant the parent's scope. The rule takes the source as the root.
- Whether the evidence holds every revocation the source made. The rule reads the one revocation
  that the inputs name.
- Any signature. The formats parse JSON only, as h01 reads the hops.
- The action's own time. The rule takes it as the action record states it.
- The time at which the revocation takes effect. The rule takes it as the revocation states it. Only the independent bound
  shows when the revocation existed. So this rule does not meet Section 4.3 of -06, which says that a rule never takes the
  time of an event from a time that the item for that event states. In ea06 the result rests on such a time.

**Inputs.** The rule takes 17 inputs, each bound to an item. The nine names in `STRINGS` of the held module are strings, and
the seven in `TIMES` are whole numbers of seconds. `child_scopes` is an array of strings, compared by code points. The act
is the child's action. The hops come from before the last point at which it could still be stopped. The action record, the
revocation and the bound come from after its effect.

Credit: Sankarshan Mukhopadhyay, the two cases and the questions they test.
