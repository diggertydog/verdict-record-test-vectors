"""Answers as commitments: every case in this repository publishes its expected answer only as a salted SHA-256.

Method vectors-answer-commitment/1 (the text a checker needs to reproduce a commitment):

  1. A case's answer is a JSON object. Its members are the case's answer_commitment.fields, and nothing else.
     Each member is computed from a checker's report as answer_of() below says:
       state                    the state: "released", "held", "refused" or "no verdict".
       steps                    the step results, {"1": .., "2": .., "3": ..}, or null where no step ran.
       named                    what the check names (-03 Section 4.1): "PASS", "FAIL at step N",
                                "NOT RUN at step N", "Section 2.N", or null for no verdict.
       body_inputs_read         the inputs the report names as read from body, a list ([] when none).
       not_relied_on            how many evidence entries step 2 names as not relied on, an integer.
       policy_members_not_used  the policy members the report names as not used, a list, or null.
       rule_ran                 what the report names as having run (-04 Section 1.3), a string, or null.
       retractions              (-06 Section 7.3, r01-r66) the retractions the report lists, each an object
                                {state, relied_on, upper_time_bound}, sorted by their canonical form (from -07;
                                in -06 also walk_stopped_at, walk_why and in_cycle); null where no step ran (README, "Retraction cases").
       differs_without_retraction  (-06 Section 7.4) how many pairs of adjacent held versions have results that
                                differ where the later one does not retract, an integer; null where no step ran.
       revision_used            (-06 Section 4.4) the revision whose rules the checker used, as a document name.
  2. The commitment input is the JSON object
       {"answer": <answer>, "case": <case name>, "fields": <fields, in the order published>,
        "salt": <64 lowercase hex digits>, "v": "vectors-answer-commitment/1"}
     written canonically: members sorted by name, no white space, UTF-8, characters outside ASCII written as
     themselves (Python: json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).
  3. The commitment is the SHA-256 of those bytes, in lowercase hex. It is published as
     answer_commitment.sha256 in the case file.

Why a salt, and why it is not published with the case. An answer has very few possible values: a state of four
values, three steps of three values each, and a named step. Anyone can hash every possible answer in well under a
second. A hash with no salt, or with a published salt, therefore hides nothing. Each case has its own salt of 32
random bytes, and Sencor keeps the salts until the checker has published its answers. After that, Sencor publishes
the reveal file (every salt and every plain answer), and anyone can recompute every commitment.

What a commitment does not do. It does not prove that a checker was written without the reference checker: vrcheck.py
is in this repository, and anyone can run it. A matching answer shows agreement, not blindness. And it makes nothing
blind whose answer was ever published in plain: see README, "Answers as commitments".

Commands (run from the repository root):
  python3 tools/answer_seal.py answers <answers file>           run vrcheck.py over every case and write its answers in
                                                            the form above (an outside checker writes the same form)
  python3 tools/answer_seal.py verify <answers file> <reveal file> [<reveal file> ...]
                                                            recompute each commitment from a checker's answer and the
                                                            revealed salt; exit 0 only when every case matches
  python3 tools/answer_seal.py check-reveal <reveal file> [<reveal file> ...]
                                                            the reveal itself: each plain answer and salt give the
                                                            published commitment
  python3 tools/answer_seal.py seal <reveal file>       (Sencor, after a generator ran) replace every plain answer
                                                            with its commitment; the plain answers and salts go to
                                                            <reveal file>, which must be outside this repository
  python3 tools/answer_seal.py refuse-plain                 exit 1 when any case still carries a plain answer
"""
import glob
import hashlib
import json
import os
import secrets
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
METHOD = "vectors-answer-commitment/1"

# Each set of cases: the files, the member that held the plain answer, the members moved to the reveal with it, and
# how the fields are chosen from the plain answer.
SETS = [
    ("vectors", "[a-hjr][0-9][0-9]-*.json", "expected", ()),
    ("proposals", "proposals/p[0-9][0-9]-*.json", "expected_under_03", ("expected_under_02",)),
    ("mckenna-tier2-v2", "examples/mckenna-tier2-v2/cases/*.json", "expected", ()),
    ("pria-v2", "examples/pria-v2/cases/*.json", "expected", ()),
    ("effective-authority", "examples/effective-authority/cases/*.json", "expected", ()),
    ("blind", "blind/z[0-9][0-9][0-9].json", "expected", ("plan",)),
    ("blind-07", "blind-07/[wy][0-9][0-9][0-9].json", "expected", ()),
    ("agent-authority-01", "examples/agent-authority-01/cases/*.json", "expected", ()),
    ("agent-authority-02 blind", "examples/agent-authority-02/blind/x[0-9][0-9][0-9].json", "expected", ()),
    ("agent-authority-02", "examples/agent-authority-02/cases/*.json", "expected", ()),
]
OPTIONAL = ("body_inputs_read", "not_relied_on", "policy_members_not_used", "rule_ran", "retractions",
            "differs_without_retraction", "revision_used", "headline", "no_time_bound")


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def commitment(case, fields, answer, salt):
    return hashlib.sha256(canonical({"answer": answer, "case": case, "fields": list(fields), "salt": salt,
                                     "v": METHOD})).hexdigest()


def fields_of(set_name, plain):
    """The members of the answer a case tests, from its plain answer (Sencor side, at sealing)."""
    if set_name in ("mckenna-tier2-v2", "pria-v2"):
        return ["state"]
    if set_name in ("proposals", "effective-authority"):
        return ["state", "steps"]
    f = ["state", "named"]
    if plain.get("steps") is not None or plain.get("no_step_runs"):
        f.append("steps")            # no_step_runs is steps null; e01, g14 and g31 do not test steps (README I-2)
    f += [k for k in OPTIONAL if k in plain]
    return f


def answer_from_plain(plain, fields):
    a = {}
    for k in fields:
        if k == "steps":
            a[k] = None if plain.get("no_step_runs") else plain.get("steps")
        else:
            a[k] = plain.get(k)
    return a


def named_of(rep):
    if rep["state"] == "no verdict":
        return None
    if rep.get("steps") is None:
        return "Section " + rep["refused_by_section"] if rep.get("refused_by_section") else "?"
    n = rep.get("named_step")
    return "PASS" if n is None else "%s at step %s" % (rep["steps"][n], n)


def answer_of(rep, fields):
    """A checker's answer for one case, from the reference checker's report (vrcheck.run_vector)."""
    full = {"state": rep["state"], "steps": rep.get("steps"), "named": named_of(rep),
            "body_inputs_read": rep.get("body_inputs_read", []), "not_relied_on": len(rep.get("not_relied_on", [])),
            "policy_members_not_used": rep.get("policy_members_not_used"),
            "rule_ran": (rep.get("rule_ran") or {}).get("ran"),
            "retractions": rep.get("retractions"), "differs_without_retraction": rep.get("differs_without_retraction"),
            "revision_used": rep.get("revision_used"), "headline": rep.get("headline"),
            "no_time_bound": rep.get("no_time_bound")}
    return {k: full[k] for k in fields}


def cases():
    for set_name, pat, member, moved in SETS:
        for p in sorted(glob.glob(os.path.join(ROOT, pat))):
            yield set_name, p, member, moved


def with_fetched(v):
    """p08 hands its items over by URL and SHA-256 (proposals/run.py); a checker fetches them into P08_EVIDENCE."""
    if "evidence_fetch" not in v:
        return v, None
    d = os.environ.get("P08_EVIDENCE", os.path.join(ROOT, "proposals", "p08-evidence"))
    items = []
    for f in v["evidence_fetch"]:
        p = os.path.join(d, f["url"].rsplit("/", 1)[1])
        if os.path.exists(p):
            b = open(p, "rb").read()
            if hashlib.sha256(b).hexdigest() == f["sha256"]:
                import base64
                items.append({"b64": base64.b64encode(b).decode()})
    if len(items) != len(v["evidence_fetch"]):
        return None, "evidence_fetch items not present in " + d
    return dict(v, evidence_items=v.get("evidence_items", []) + items), None


def cmd_answers(out):
    sys.path.insert(0, ROOT)
    import vrcheck
    res = {"v": METHOD, "checker": "vrcheck.py (reference checker)", "answers": {}, "not_run": {}}
    for set_name, p, member, moved in cases():
        v = json.load(open(p, encoding="utf-8"))
        ac = v.get("answer_commitment")
        if ac is None:
            res["not_run"][v["name"]] = "the case carries no answer_commitment"
            continue
        v2, why = with_fetched(v)
        if v2 is None:
            res["not_run"][v["name"]] = why
            continue
        res["answers"][v["name"]] = answer_of(vrcheck.run_vector(v2), ac["fields"])
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, sort_keys=True, ensure_ascii=False)
    print("answers written %d, not run %d -> %s" % (len(res["answers"]), len(res["not_run"]), out))
    return 0 if not res["not_run"] else 1


def published():
    out = {}
    for set_name, p, member, moved in cases():
        v = json.load(open(p, encoding="utf-8"))
        out[v["name"]] = (v.get("answer_commitment"), os.path.relpath(p, ROOT))
    return out


def load_reveal(paths):
    rev = {}
    for p in paths:
        rev.update(json.load(open(p, encoding="utf-8"))["cases"])
    return rev


def cmd_verify(answers_path, reveal_paths):
    ans = json.load(open(answers_path, encoding="utf-8"))["answers"]
    rev = load_reveal(reveal_paths)
    match = differ = missing = 0
    for name, (ac, rel) in sorted(published().items()):
        if ac is None or name not in ans or name not in rev:
            missing += 1
            print("NOT CHECKED", name, "(no commitment, no answer or no salt)")
            continue
        h = commitment(name, ac["fields"], ans[name], rev[name]["salt"])
        if h == ac["sha256"]:
            match += 1
        else:
            differ += 1
            print("DIFFERS", name, json.dumps(ans[name], ensure_ascii=False))
    print("commitments %d: matched %d, differ %d, not checked %d" % (match + differ + missing, match, differ, missing))
    return 0 if differ == 0 and missing == 0 else 1


def cmd_check_reveal(reveal_paths):
    rev = load_reveal(reveal_paths)
    ok = bad = 0
    for name, (ac, rel) in sorted(published().items()):
        r = rev.get(name)
        if ac is None or r is None or commitment(name, ac["fields"], r["answer"], r["salt"]) != ac["sha256"]:
            bad += 1
            print("REVEAL DOES NOT OPEN", name)
        else:
            ok += 1
    print("reveal opens %d of %d commitments" % (ok, ok + bad))
    return 0 if bad == 0 else 1


def cmd_seal(reveal_out):
    reveal_out = os.path.abspath(reveal_out)
    if reveal_out.startswith(ROOT + os.sep):
        sys.exit("the reveal file must be outside this repository: a public repository's files and branches are public")
    rev = json.load(open(reveal_out, encoding="utf-8")) if os.path.exists(reveal_out) else {"v": METHOD, "cases": {}}
    sealed = 0
    for set_name, p, member, moved in cases():
        raw = open(p, encoding="utf-8").read()
        v = json.loads(raw)
        if member not in v:
            continue
        plain = v[member]
        fields = fields_of(set_name, plain)
        salt = secrets.token_hex(32)
        answer = answer_from_plain(plain, fields)
        rev["cases"][v["name"]] = {"set": set_name, "file": os.path.relpath(p, ROOT), "salt": salt, "answer": answer,
                                   "plain": {k: v[k] for k in (member,) + moved if k in v}}
        out = {}
        for k, val in v.items():          # the commitment takes the plain answer's place; other members keep order
            if k == member:
                out["answer_commitment"] = {"method": METHOD, "fields": fields,
                                            "sha256": commitment(v["name"], fields, answer, salt)}
            elif k not in moved:
                out[k] = val
        layout = (1, "") if json.dumps(v, indent=1, ensure_ascii=False) == raw else (2, "\n")   # keep the file's own
        with open(p, "w", encoding="utf-8") as f:
            f.write(json.dumps(out, indent=layout[0], ensure_ascii=False) + layout[1])
        sealed += 1
    fd = os.open(reveal_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(rev, f, indent=1, sort_keys=True, ensure_ascii=False)
    print("sealed %d cases; reveal (private) -> %s" % (sealed, reveal_out))
    return 0


def plain_answers():
    out = []
    for set_name, p, member, moved in cases():
        v = json.load(open(p, encoding="utf-8"))
        if any(k in v for k in (member,) + moved):
            out.append(os.path.relpath(p, ROOT))
    return out


def cmd_refuse_plain():
    bad = plain_answers()
    for b in bad:
        print("PLAIN ANSWER", b)
    print("cases carrying a plain answer: %d" % len(bad))
    return 1 if bad else 0


def main(argv):
    if len(argv) >= 2 and argv[0] == "answers":
        return cmd_answers(argv[1])
    if len(argv) >= 3 and argv[0] == "verify":
        return cmd_verify(argv[1], argv[2:])
    if len(argv) >= 2 and argv[0] == "check-reveal":
        return cmd_check_reveal(argv[1:])
    if len(argv) >= 2 and argv[0] == "seal":
        return cmd_seal(argv[1])
    if argv[:1] == ["refuse-plain"]:
        return cmd_refuse_plain()
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
