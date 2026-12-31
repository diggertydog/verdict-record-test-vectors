#!/usr/bin/env python3
"""Changes one fact at a time, for each rule in this repository, and looks for weaker evidence that gives a better result.

    python3 -B tools/one_fact.py            exit 0 when one-fact-pairs.json names each rule, each pair gives the results it
                                            states, and each case of "weaker and better" is one that the file explains
    python3 -B tools/one_fact.py --find     also print what the search found, one line for each rule

Part 1, the rules. The tool takes the inputs that each rule had in the public cases. It changes one value, or takes one member,
one array entry or one item away, and runs the rule again. A pair is two runs that differ in one fact and give two results.
Taking something away makes the evidence weaker. one-fact-pairs.json names the good results of each rule. A weaker run that gives a
good result, where the full one did not, is "weaker and better".

Part 2, the records. For each public case, the tool takes away one item that is held, its container, or its time bound, and checks
the record again. A state that moves up (refused, held, released) is "weaker and better".

Part 3, the authority rules. They read signed items, so one byte of an item cannot change alone. Their pairs are pairs of
cases that differ in one fact of the situation (examples/agent-authority-02/build.py). Any key can sign an item_list. So
the tool leaves one item out of the list of each case, signs the list with a new key, and lets the record state
within_authority. Such a record must not be released where the full list gives another result.

one-fact-pairs.json holds no result of a rule, because the answers of the cases are commitments. --find prints results."""
import base64
import collections
import concurrent.futures
import copy
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True
import vrcheck as V  # noqa: E402

FILES = ("[a-hjr][0-9][0-9]-*.json", "blind/z*.json", "blind-07/[wy]*.json", "proposals/p[0-9][0-9]-*.json",
         "examples/*/cases/*.json", "examples/*/blind/*.json", "contributions/*/vectors/*.json")
LATE = "response_closes_attempt.py"
RANK = {"refused": 0, "held": 1, "released": 2}
X = "urn:example:verdict-record:rule:"


def load(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        v = json.load(f)
    if path.startswith("contributions/"):                       # records of -05: run the rule, whatever the revision
        v["revisions_held"] = ["verdict-record/1"]
        v["hold"] = [LATE]
    return v


def paths():
    out = [os.path.relpath(p, ROOT) for g in FILES for p in sorted(glob.glob(os.path.join(ROOT, g)))]
    return [p for p in out if "record_b64" in json.load(open(os.path.join(ROOT, p), encoding="utf-8"))]


def rule_of(v):
    try:
        c = json.loads(base64.b64decode(v["record_b64"])).get("check")
        return c.get("rule") if isinstance(c, dict) and isinstance(c.get("rule"), str) else None
    except (ValueError, AttributeError):
        return None


def family(name):
    """One name for the rules whose name binds a changing digest, and for the names that no checker holds."""
    if name.startswith("ni:///"):
        part = name.partition("#")[2] or "a rule that a text names"
        return {"authority": "the authority rule (agent-authority-record)", "acts-statement":
                "the acts-statement rule (agent-authority-record)"}.get(part, part)
    if name.startswith(X):
        s = name[len(X):]
        s = s.split(";")[0] + (";" if ";" in s else "")
        return "a rule that no checker holds" if s.startswith(("not-held", "unknown", "none")) else X + s
    return name


def runs(v):
    """Each run of a rule in the check of one case: the rule, its input values, the held items, its result."""
    seen, was = [], V.Held

    class Watch:
        def __init__(self, rule):
            self.rule = rule

        def __getattr__(self, k):
            return getattr(self.rule, k)

        def rerun(self, values, ctx):
            got = self.rule.rerun(values, ctx)
            seen.append((self.rule, copy.deepcopy(values), ctx, got))
            return got
    real = V.load_held

    def watched(p):
        h = real(p)
        h.rules = {k: Watch(r) for k, r in h.rules.items()}
        return h
    V.load_held = watched
    try:
        V.run_vector(v)
    except Exception:  # noqa: BLE001  a case that no rule runs for gives nothing here
        pass
    finally:
        V.load_held, V.Held = real, was
    return seen


def leaves(x, at=()):
    for k, y in list(x.items()) if isinstance(x, dict) else list(enumerate(x)) if isinstance(x, list) else ():
        yield at + (k,), y
        yield from leaves(y, at + (k,))


def others(y):
    if isinstance(y, bool):
        return [not y]
    if isinstance(y, int):
        return [y - 1, y + 1, 0, y * 100 + 1, y * 1000000 + 1]
    if isinstance(y, str):
        if y in ("pass", "fail"):
            return ["fail" if y == "pass" else "pass"]
        if V.is_time(y):
            return [str(int(y[:4]) - 1) + y[4:], str(int(y[:4]) + 1) + y[4:]]
        return [y + "x"] if not V.is_hex64(y) else [("0" if y[0] != "0" else "1") + y[1:]]
    return []


def changed(x):
    """(what was done, is the evidence weaker, the new value) for one fact of x."""
    for path, y in leaves(x):
        name = "/".join(map(str, path))
        for z in others(y):
            n = copy.deepcopy(x)
            p = n
            for k in path[:-1]:
                p = p[k]
            p[path[-1]] = z
            yield "%s: %s, then %s" % (name, json.dumps(y, ensure_ascii=False)[:60], json.dumps(z, ensure_ascii=False)[:60]), False, n
        n = copy.deepcopy(x)
        p = n
        for k in path[:-1]:
            p = p[k]
        del p[path[-1]]
        yield "%s taken away" % name, True, n


def rule_changes(rule, values, ctx, got):
    """Runs the rule with one fact changed: (what, weaker, the result). None where the inputs are not the rule's own."""
    def again(vals, items):
        if rule.input_problems(vals, sorted(vals)):
            return "no result: step 3 FAILs"
        try:
            return rule.rerun(vals, dict(ctx, items=items))
        except Exception:  # noqa: BLE001
            return "no result: step 3 is NOT RUN"
    for name, weaker, vals in changed(values):
        yield "input " + name, weaker, again(vals, ctx["items"]), vals, ctx["items"]
    for n, y in values.items():
        if isinstance(y, str) and y in ctx["items"]:
            try:
                o = V.parse_strict_json(ctx["items"][y]["bytes"], decimals=False)
            except V.ParseError:
                continue
            for name, weaker, new in changed(o):
                try:
                    b = V.canonical(new)
                except (TypeError, ValueError):
                    continue
                items = dict(ctx["items"], **{y: dict(ctx["items"][y], bytes=b)})
                yield "the item of %s, %s" % (n, name), weaker, again(values, items), values, items


def one_case(path):
    """Part 1 for one case: per rule family, some pairs and the weaker-and-better candidates. Part 2: moves of the state."""
    v = load(path)
    name = rule_of(v)
    pairs, weak = {}, []
    if "agent-authority" not in path:
        for rule, values, ctx, got in runs(v):
            f = family(rule.NAME)
            starts = {}
            for what, weaker, res, vals, items in rule_changes(rule, values, ctx, got):
                if not V.json_equal(res, got):
                    pairs.setdefault(f, []).append([path, what, got, res, weaker])
                    if not str(res).startswith("no result"):
                        starts.setdefault(json.dumps(res), (what, res, vals, items))
            # From one input for each other result, take one thing away. So a result that no case has is a start too.
            for first, res, vals, items in list(starts.values())[:12]:
                for what, weaker, two, _, _ in rule_changes(rule, vals, dict(ctx, items=items), res):
                    if weaker and not V.json_equal(two, res):
                        pairs[f].append([path, first + "; then " + what, res, two, True])
    if path.startswith("contributions/"):
        return path, name and family(name), pairs, weak
    try:
        base = V.run_vector(v)
    except Exception:  # noqa: BLE001
        return path, name and family(name), pairs, weak
    if base["state"] in RANK:
        for i, it in enumerate(v.get("evidence_items", [])):
            for part in [None] + [k for k in ("container", "upper_time_bound") if k in it]:
                w = copy.deepcopy(v)
                if part is None:
                    del w["evidence_items"][i]
                else:
                    del w["evidence_items"][i][part]
                st = V.run_vector(w)["state"]
                if RANK.get(st, -1) > RANK[base["state"]]:
                    weak.append([path, i, part or "item", base["state"], st, why_up(v, i)])
    return path, name and family(name), pairs, weak


def why_up(v, i):
    """What the item that was taken away is."""
    def rec(b):
        try:
            return V.parse_record(b)
        except V.ParseError:
            return {}
    docs = [base64.b64decode(x["b64"]) for x in v["evidence_items"]]
    me, h = rec(docs[i]), V.sha256hex(docs[i])
    top = rec(base64.b64decode(v["record_b64"]))
    R = [o for o in map(rec, docs) if isinstance(o, dict) and V._retracts(o)] if hasattr(V, "_retracts") else []
    if me and V._retracts(me):
        return "a retraction"
    if isinstance(me, dict) and str(me.get("v", "")).startswith("verdict-record/") and any(
            all(me.get(k) == o.get(k) for k in ("writer", "kind", "key")) for o in R):
        return "a version between a retraction and the version that it retracts"
    if any(h in [e.get("sha256") for e in o.get("evidence", []) if isinstance(e, dict)] for o in R):
        return "an item that a retraction cites"
    if any(isinstance(e, dict) and e.get("sha256") == h for e in top.get("evidence", []) or []):
        return "an item that the record cites"
    return "another item"


def flat(what):
    """The change with no value and no place in an array: "input attempts/N taken away"."""
    what = what.split("; then ")[-1]
    return "/".join("N" if x.split(" ")[0].isdigit() and " " not in x else re.sub(r"^\d+(?= )", "N", x) for x in what.split("/"))


def result_of(path):
    v = load(path)
    rep = V.run_vector(v)
    return rep.get("re_run_result", rep["state"])


def why_left_out(v, full):
    """Why a shorter list gives a better result, or None. The two reasons are in Section 7 of the authority draft ("The issuer
    chooses what to cite"): the item was out of form, or it showed that a clock is wrong. The second one is tested: the whole list
    is read again without the links that the wrong clock gave, and the result must then be within_authority. It is read twice: once
    with the links by digests only, and once without each link by time that the digests contradict."""
    if full == "undecided:wrong_item":
        return "out of form"
    load_held = V.load_held

    def none(view, by_time):
        return lambda self, a: []

    def not_contradicted(view, by_time):
        def links(self, a):
            def shown_after(dg):                           # the items that the digests alone show after dg
                seen, todo = set(), [dg]
                while todo:
                    n = todo.pop()
                    for x in ([d for d, (it, _) in self.json.items() if n in (it.get("after") or [])] if n in self.tok
                              else self.covers.get(n, [])):
                        if x not in seen:
                            seen.add(x)
                            todo.append(x)
                return seen
            return [dg for dg in by_time(self, a) if a not in shown_after(dg)]
        return links

    def held_with(change):
        def load(paths_):
            held = load_held(paths_)
            for rule in held.rules.values():
                view = getattr(rule.rerun, "__globals__", {}).get("_View")
                if view is not None:
                    view._after_by_time = change(view, view._after_by_time)
            return held
        return load
    try:
        for change in (none, not_contradicted):
            V.load_held = held_with(change)
            if V.run_vector(v).get("re_run_result") == "within_authority":
                return "a wrong clock"
        return None
    finally:
        V.load_held = load_held


def list_left_short(path):
    """Part 3 for one authority case: the kinds of item that raise the result when the issuer leaves them out of the list."""
    from cryptography.hazmat.primitives import serialization as S
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    v = load(path)
    r = json.loads(base64.b64decode(v["record_b64"]))
    if not str((r.get("check") or {}).get("rule")).endswith("#authority"):
        return 0, []
    full, n, up = V.run_vector(v).get("re_run_result"), 0, []
    at = r["check"]["inputs"]["items"]["evidence"]
    where = [i for i, x in enumerate(v["evidence_items"])
             if V.sha256hex(base64.b64decode(x["b64"])) == r["evidence"][at]["sha256"]]
    if not where or full in (None, "within_authority"):
        return 0, []
    kind = {}
    for x in v["evidence_items"]:
        b = base64.b64decode(x["b64"])
        try:
            kind[V.sha256hex(b)] = json.loads(b)["item"]["type"]
        except (ValueError, KeyError, TypeError):
            kind[V.sha256hex(b)] = "witness token"
    items = json.loads(base64.b64decode(v["evidence_items"][where[0]]["b64"]))["item"]
    if not isinstance(items.get("items"), list):
        return 0, []
    k = Ed25519PrivateKey.generate()                       # held in memory only
    pub = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw).hex()
    for i, dg in enumerate(items["items"]):
        short = dict(items, items=items["items"][:i] + items["items"][i + 1:])
        b = V.canonical({"item": short, "key": pub, "sig": base64.b64encode(k.sign(V.canonical(short))).decode()})
        w, q = copy.deepcopy(v), copy.deepcopy(r)
        w["evidence_items"][where[0]]["b64"] = base64.b64encode(b).decode()
        q["evidence"][at]["sha256"] = V.sha256hex(b)
        q["check"]["result"] = "within_authority"
        w["record_b64"] = base64.b64encode(V.canonical(q)).decode()
        n += 1
        if V.run_vector(w)["state"] == "released":
            up.append([path, kind.get(dg, "an item not held"), full, why_left_out(v, full)])
    return n, up


def main(argv):
    with open(os.path.join(ROOT, "one-fact-pairs.json"), encoding="utf-8") as f:
        doc = json.load(f)
    find, bad = "--find" in argv, []
    with concurrent.futures.ProcessPoolExecutor(6) as ex:
        res = list(ex.map(one_case, paths(), chunksize=16))
        short = list(ex.map(list_left_short, [p for p in paths() if p.startswith("examples/agent-authority-02/")], chunksize=8))
    names, pairs, moves = collections.Counter(), collections.defaultdict(list), collections.Counter()
    for path, f, p, w in res:
        if f:
            names[f] += 1
        for k, x in p.items():
            pairs[k] += x
        for x in w:
            moves[(x[5], x[2], x[3], x[4])] += 1
    listed = {r["rule"]: r for r in doc["rules"]}
    bad += ["not listed: " + f for f in sorted(set(names) - set(listed))]
    lacking = 0
    for f, r in listed.items():
        if "lacking" in r:
            lacking += 1
            if pairs.get(f):
                bad.append("listed as lacking a pair, and the search finds one: " + f)
        elif "cases" in r["pair"]:
            a, b = map(result_of, r["pair"]["cases"])
            if V.json_equal(a, b):
                bad.append("the two cases give one result: " + f)
        elif "direct" in r["pair"]:
            d = r["pair"]["direct"]
            rule = next(x for k, x in V.load_held([os.path.join(ROOT, d["module"])]).rules.items() if family(k) == f)
            if V.json_equal(rule.rerun(d["one"], {"items": {}}), rule.rerun(d["other"], {"items": {}})):
                bad.append("the two inputs give one result: " + f)
        elif not any(x[0] == r["pair"]["case"] and x[1] == r["pair"]["change"] for x in pairs.get(f, [])):
            bad.append("the change gives no other result: " + f)
        good, why = r.get("good", []), {x["taken_away"] for x in r.get("weaker_and_better", [])}

        def is_good(x):
            return any(V.json_equal(x, g) or isinstance(g, dict) and isinstance(x, dict) and all(x.get(k) == y for k, y in g.items())
                       for g in good)

        def better(a, b):
            if r.get("fewer_is_better"):
                k = r["fewer_is_better"]
                return isinstance(a, dict) and isinstance(b, dict) and b.get(k, 0) < a.get(k, 0)
            return is_good(b) and not is_good(a)
        ups = sorted({flat(x[1]) for x in pairs.get(f, []) if x[4] and better(x[2], x[3])})
        bad += ["weaker and better, not explained: %s: %s" % (f, u) for u in ups if u not in why]
        bad += ["explained, and not found: %s: %s" % (f, u) for u in sorted(why - set(ups))]
        if find:
            print("%-75s cases %4d, runs with another result %5d, weaker and better %s" % (f[-75:], names[f], len(pairs.get(f, [])), ups))
            for x in pairs.get(f, [])[:2]:
                print("      ", json.dumps(x, ensure_ascii=False)[:260])
    known = {(x["taken_away_from"], x["part"], x["from"], x["to"]) for x in doc["records"]}
    for k, n in sorted(moves.items()):
        if find:
            print("state up %4d" % n, *k, sep=" | ")
        if k not in known:
            bad.append("the state goes up, not explained: %s" % (k,))
    tried, ups = sum(n for n, _ in short), [x for _, u in short for x in u]
    bad += ["an item left out of the list raises the result: %s" % x for x in ups if x[3] is None or x[3] not in doc["lists_left_short"]]
    bad += ["a reason that no case shows: %s" % k for k in doc["lists_left_short"] if k not in [x[3] for x in ups]]
    print("rules listed %d: with a pair %d, lacking one %d; runs with one fact changed and another result %d" % (
        len(listed), len(listed) - lacking, lacking, sum(map(len, pairs.values()))))
    print("weaker and better: in %d rules, each explained; moves of a state %d of %d kinds; authority lists left short %d, "
          "released %d" % (sum(bool(r.get("weaker_and_better")) for r in listed.values()), sum(moves.values()), len(moves), tried, len(ups)))
    print("one fact at a time: %s" % ("; ".join(bad) or "each rule has a pair or is listed as lacking one"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
