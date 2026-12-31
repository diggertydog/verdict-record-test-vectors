"""Runs every vector (a01-f01 for -01 text that -02 keeps, g01-h04 added for -02) through the reference checker and
compares each with its expected answer. Also checks, over every report, the report duties of -02 Section 4.4:
D39 (lines 453-457: no word that speaks for the whole record; a summary line naming the state and every step) and
D40 (lines 459-463: the upper time bound and the policy's digest over its canonical form are stated).

Usage: python3 run_all.py [--reveal <reveal json> ...] [--draft <draft xml> ...]   (-03 as posted: drafts/draft-wright-verdict-record-03.xml)
       From 30 Nov 2026 the cases publish each expected answer only as a commitment (README, "Answers as
       commitments"). Without --reveal this runs every vector and checks every report's duties, and compares no
       answer; tools/answer_seal.py writes the answers and checks them against the commitments. With --reveal (the
       file Sencor publishes after a run), each plain answer in it is compared when it opens the case's commitment, and
       the other cases are counted. A case that still
       carries a plain answer makes the run exit 1.
       exit 0 when every vector agrees and every report meets D39 and D40. From -03 on, each vector also states the
       step or section the check names (expected.named, -03 Sections 2.1 and 4.1) and, where a policy carries members
       -03 does not define, which the report names as not used (expected.policy_members_not_used). With --draft, a
       vector's decided_by sentence must occur in the draft's text (tags removed, white space collapsed), so that an
       expected answer cannot rest on a sentence the draft does not carry.
A disagreement is printed as DIFFERS and is a finding, not something to fix by editing the expected answer.

From -06 retraction (13 Dec 2026): --draft can be given once per draft. A vector's "section" names its draft (for
example "draft-wright-payment-verdict-intent-01 Section 3.9"), and its decided_by sentence must occur in that draft; a
vector with no draft of its own in "section" is checked against the verdict-record draft. The check runs with or without
--reveal (before, it ran only with --reveal, so a public run printed "found 0, not found 0" whatever the vectors said).

From the -04 working copy on (28 Nov 2026): where a vector states expected.rule_ran, the report must name that as
what ran (-04 Section 1.3: the specification or a released implementation). Every report must state the checker's
own environment, and repeat check.environment where the record has one (-04 Section 4.4). And no pointer without its
target (check_pointers.py): every file a README or a script in this repository names must exist, and with --draft,
every pointer the draft makes into this repository must resolve. A vector, a file or a pointer that fails any of
these makes the run exit 1.
"""
import base64
import glob
import html
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vrcheck  # noqa: E402
import check_pointers  # noqa: E402
sys.path.insert(0, os.path.join(HERE, "tools"))
import answer_seal  # noqa: E402

WORD = re.compile(r"\b(%s)\b" % "|".join(vrcheck.FORBIDDEN_WORDS), re.I)


def report_problems(v, got):
    out = []
    if got.get("policy_sha256") != v["policy_sha256"]:
        out.append("D40: policy digest %s, vector %s" % (got.get("policy_sha256"), v["policy_sha256"]))
    if got.get("upper_time_bound") != v["upper_time_bound"]:
        out.append("D40: upper time bound not stated")
    steps = got.get("steps")
    want = vrcheck.summary_line(got)
    if got.get("summary") != want or (steps and not all(("step %s %s" % (k, steps[k])) in got["summary"] for k in "123")):
        out.append("D39: summary line")
    # D39 is about words that speak for the whole record: the state, the steps, the summary and every member name.
    def names(x):
        if isinstance(x, dict):
            for k, val in x.items():
                yield k
                yield from names(val)
        elif isinstance(x, list):
            for val in x:
                yield from names(val)
    spoken = [got.get("state") or "", got.get("summary") or ""] + list(names({k: got[k] for k in got if k != "held"}))
    bad = [w for w in spoken if WORD.search(str(w))]
    if bad:
        out.append("D39: %s" % bad)
    # -04 Section 4.4: the report states the environment in which the checker obtained the state, and repeats
    # check.environment where the record has that member.
    if not isinstance(got.get("environment"), dict):
        out.append("4.4: the checker's environment is not stated")
    try:
        c = json.loads(base64.b64decode(v["record_b64"])).get("check")
    except (ValueError, AttributeError):
        c = None
    if isinstance(c, dict) and isinstance(c.get("environment"), dict) and got.get("record_check_environment") != c["environment"]:
        out.append("4.4: the record's check.environment is not repeated")
    # -06 Section 4.4: "The report repeats the record's not_checked list, as the issuer's statement."
    try:
        nc = json.loads(base64.b64decode(v["record_b64"])).get("not_checked")
    except (ValueError, AttributeError):
        nc = None
    # A record checked by the rules of -05 has no such member that the report could repeat.
    if got.get("revision_used") == vrcheck.DRAFT and vrcheck.not_checked_ok(nc) and got.get("not_checked") != nc:
        out.append("4.4: the record's not_checked is not repeated")
    # -06 Section 4.4: "The report names the revision of this document whose rules the checker used"
    if got.get("revision_used") not in ("draft-wright-verdict-record-05", vrcheck.DRAFT):
        out.append("4.4: the revision used is not named")
    # -07 Section 4.4: "Where the record has no act_time, the report says so."
    try:
        r = json.loads(base64.b64decode(v["record_b64"]))
    except ValueError:
        r = None
    if got.get("revision_used") == vrcheck.DRAFT and got.get("steps") is not None and got.get("act_time") != (r.get("act_time") or "the record states none"):
        out.append("4.4: act_time, or its absence, is not stated")
    return out


def got_named(got):
    if got["state"] == "no verdict":
        return None
    if got.get("steps") is None:
        return "Section " + got["refused_by_section"] if got.get("refused_by_section") else "?"
    n = got.get("named_step")
    if n is None:
        return "PASS"
    return "%s at step %s" % (got["steps"][n], n)


def section_numbers(t):
    """The number of each section with an anchor, counted from the XML: 1, 2, 2.1 and so on; A, A.1 in the back."""
    out, count, depth, back = {}, [0], 0, False
    for m in re.finditer(r"<(/?)(section|back|middle)\b([^>]*)>", t):
        if m.group(2) != "section":
            if not m.group(1):
                back, count, depth = m.group(2) == "back", [0], 0
            continue
        if m.group(1):
            depth -= 1
            continue
        depth += 1
        count = (count + [0])[:depth] if len(count) < depth else count[:depth]
        count[depth - 1] += 1
        a = re.search(r'anchor="([^"]+)"', m.group(3))
        if a:
            n = [str(x) for x in count]
            if back:
                n[0] = chr(64 + count[0])
            out[a.group(1)] = (("Appendix " if back else "Section "), ".".join(n))
    return out


def draft_text(path):
    """The words of the draft, twice: without the text of its cross-references, and with the section that each names."""
    raw = open(path, encoding="utf-8").read()
    num = section_numbers(raw)

    def name(m):
        kind, n = num.get(m.group(1), ("", ""))
        return n if 'format="counter"' in m.group(0) else kind + n
    out = []
    for t in (raw, re.sub(r'<xref target="([^"]+)"[^>]*/>', name, raw)):
        t = html.unescape(re.sub(r"<[^>]+>", " ", t))
        t = re.sub(r"\s+", " ", t)
        out.append(re.sub(r" ([,.;:)])", r"\1", t).replace("( ", "("))
    return "\n".join(out)


def main():
    paths = sorted(glob.glob(os.path.join(HERE, "[a-hjr][0-9][0-9]-*.json")))
    draft_paths = [sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--draft"]
    drafts = {}
    for dp in draft_paths:
        m = re.search(r'docName="(draft-[a-z0-9-]+?)-[0-9]{2}"', open(dp, encoding="utf-8").read())
        drafts[m.group(1) if m else dp] = draft_text(dp)
    draft = drafts or None
    reveal = None
    if "--reveal" in sys.argv:
        reveal = {}                        # --reveal can be given more than once
        for i, x in enumerate(sys.argv):
            if x == "--reveal":
                reveal.update(json.load(open(sys.argv[i + 1], encoding="utf-8"))["cases"])
    plain = answer_seal.plain_answers()
    for rel in plain:
        print("PLAIN ANSWER", rel, "(seal it: tools/answer_seal.py seal <reveal outside this repository>)")
    agree = decided = undecided = compared = closed = 0
    for p in paths:
        v = json.load(open(p, encoding="utf-8"))
        got = vrcheck.run_vector(v)
        if draft is not None and v.get("decided_by"):
            sec = v.get("section") or ""
            name = next((d for d in drafts if sec.startswith(d)), "draft-wright-verdict-record")
            if name in drafts and v["decided_by"] in drafts[name]:
                decided += 1
            else:
                undecided += 1
                print("NOT IN DRAFT", os.path.basename(p), name, repr(v["decided_by"]))
        ac, r = v.get("answer_commitment"), None if reveal is None else reveal.get(v["name"])
        # An answer is compared only when the reveal opens this case's commitment. A reveal of an earlier answer does not.
        opens = r is not None and (ac is None or answer_seal.commitment(v["name"], ac["fields"], r["answer"], r["salt"]) == ac["sha256"])
        if not opens:
            closed += reveal is not None
            probs = report_problems(v, got)
            if draft is not None and v.get("decided_by") and not (name in drafts and v["decided_by"] in drafts[name]):
                probs.append("decided_by not in its draft")
            agree += not probs
            if probs:
                print("DIFFERS", os.path.basename(p), "report duties:", probs)
            continue
        compared += 1
        e = reveal[v["name"]]["plain"]["expected"]
        same = got["state"] == e["state"] and (e["steps"] is None or got["steps"] == e["steps"])
        if "body_inputs_read" in e:
            same = same and got.get("body_inputs_read", []) == e["body_inputs_read"]
        if e.get("no_step_runs"):
            same = same and got.get("steps") is None
        if "not_relied_on" in e:
            same = same and len(got.get("not_relied_on", [])) == e["not_relied_on"]
        if "named" in e:
            same = same and got_named(got) == e["named"]
        if "policy_members_not_used" in e:
            same = same and got.get("policy_members_not_used") == e["policy_members_not_used"]
        if "rule_ran" in e:                                   # -04 Section 1.3: which of the two it ran
            same = same and (got.get("rule_ran") or {}).get("ran") == e["rule_ran"]
        for k in ("retractions", "differs_without_retraction", "headline", "no_time_bound"):  # -06 Sections 7.3, 7.4; -07 4.4
            if k in e:
                same = same and got.get(k) == e[k]
        if draft is not None and v.get("decided_by") and not (name in drafts and v["decided_by"] in drafts[name]):
            same = False
        probs = report_problems(v, got)
        agree += same and not probs
        if not same or probs:
            print("DIFFERS", os.path.basename(p), got["state"], got.get("steps"), got.get("reasons"), probs)
    if reveal is None:
        print("vectors run %d, reports meeting their duties %d; answers compared 0 (they are commitments: "
              "tools/answer_seal.py answers, then verify against the reveal)" % (len(paths), agree))
    else:
        print("vectors run %d, agreeing %d (answers compared from the reveal: %d; commitments that it does not open: %d, "
              "where only the report duties were checked)" % (len(paths), agree, compared, closed))
    if draft is not None:
        print("decided_by sentences found in their drafts %d, not found %d (drafts: %s)"
              % (decided, undecided, ", ".join(sorted(drafts))))
    absent, stale, counted = check_pointers.repo_problems(HERE)
    for rel, t, line in absent:
        print("POINTER ABSENT %s names %s" % (rel, t))
    for k in stale:
        print("POINTER DECLARATION STALE %s %s" % k)
    print("files named by READMEs and scripts: %d, absent %d, stale declarations %d" % (counted, len(absent), len(stale)))
    dabsent = []
    if draft is not None:
        rows, dabsent = check_pointers.draft_problems(draft_paths[0], HERE)
        for kind, ptr, ok, note in rows:
            if ok is False:
                print("DRAFT POINTER ABSENT %s %s (%s)" % (kind, ptr, note))
        print("pointers the draft makes into this repository: %d, present %d, absent %d; other repositories' commits %d"
              % (len(rows), sum(r[2] is True for r in rows), len(dabsent), sum(r[2] is None for r in rows)))
    # The six cases of Laurent Lemonnier, against his own expected.json
    lr = subprocess.run([sys.executable, "-B", os.path.join(HERE, "tools", "run_late_response.py")], capture_output=True,
                        text=True)
    print((lr.stdout or lr.stderr).strip().split("\n")[-1])
    # -06 Section 3: change every field of a signed record; the test must also fail with a broken check
    ef = [subprocess.run([sys.executable, "-B", os.path.join(HERE, "tools", "every_field.py")] + a, capture_output=True,
                         text=True) for a in ([], ["--break-signature"])]
    if any("No module named 'cryptography'" in e.stderr for e in ef):
        fields_ok = True
        print("every field: NOT RUN, it needs the package cryptography")
    else:
        fields_ok = ef[0].returncode == 0 and ef[1].returncode == 1 and ef[1].stdout and "released 0" not in ef[1].stdout
        print("every field: %s\nevery field, signature check broken: %s" % tuple(
            (e.stdout or e.stderr).strip().split("\n")[0 if e.stdout else -1] for e in ef))
    return 0 if (fields_ok and lr.returncode == 0 and agree == len(paths) and not absent and not stale and not dabsent and not plain
                 and undecided == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
