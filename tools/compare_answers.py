"""Show that carrying the test records to -06 changed no answer (18 Dec 2026).

  python3 tools/compare_answers.py answers <tree> <output file>
      Run the checker of <tree> (its vrcheck.py) over every case the seal tool reads in <tree>, and write each case's
      full answer: every field of tools/answer_seal.py's answer_of, whether or not the case commits to it. The
      blind cases are included. No reveal is read.
  python3 tools/compare_answers.py compare <answers before> <answers after>
      Exit 0 only when both name the same cases and every answer is equal, field by field.

Run "answers" on the tree before the change with its own checker, and on the tree after it with the new checker.
Equal answers mean that every published commitment still holds, because a commitment covers the answer, the case
name, the fields and the salt, and no record digest.
"""
import importlib.util
import json
import os
import sys

FIELDS = ["state", "steps", "named", "body_inputs_read", "not_relied_on", "policy_members_not_used", "rule_ran",
          "retractions", "differs_without_retraction"]


def load(tree, name, file):
    sys.path.insert(0, tree)
    spec = importlib.util.spec_from_file_location(name, os.path.join(tree, file))
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


def answers(tree, out):
    tree = os.path.abspath(tree)
    vr = load(tree, "vrcheck", "vrcheck.py")
    seal = load(tree, "answer_seal", "tools/answer_seal.py")
    res, skipped = {}, []
    for set_name, p, member, moved in seal.cases():
        v = json.load(open(p, encoding="utf-8"))
        v, why = seal.with_fetched(v)
        rel = os.path.relpath(p, tree)
        if v is None:
            skipped.append([rel, why])
            continue
        rep = vr.run_vector(v)
        res[rel] = seal.answer_of(rep, FIELDS)
    json.dump({"tree": tree, "answers": res, "skipped": skipped}, open(out, "w"), indent=1, sort_keys=True)
    print("cases %d, skipped %d %s" % (len(res), len(skipped), skipped))


def compare(a, b):
    A, B = json.load(open(a))["answers"], json.load(open(b))["answers"]
    only = sorted(set(A) ^ set(B))
    diff = [k for k in sorted(set(A) & set(B)) if A[k] != B[k]]
    for k in only:
        print("ONLY IN ONE:", k)
    for k in diff:
        print("DIFFERS:", k, [f for f in FIELDS if A[k].get(f) != B[k].get(f)])
    print("cases compared %d, equal %d, differ %d, only in one %d" % (len(set(A) & set(B)),
          len(set(A) & set(B)) - len(diff), len(diff), len(only)))
    return 0 if not diff and not only else 1


if __name__ == "__main__":
    if sys.argv[1] == "answers":
        answers(sys.argv[2], sys.argv[3])
    else:
        sys.exit(compare(sys.argv[2], sys.argv[3]))
