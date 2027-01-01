"""No pointer without its target. Two checks, both run by run_all.py:

    python3 check_pointers.py                    # this repository: every file a README or a script names exists
    python3 check_pointers.py --draft <xml>      # a draft: every pointer it makes into this repository resolves

1. This repository. Every path-like token in a README (*.md), or in a script's (*.py) docstring or comments, must
   name a file of this tree: beside the naming file or from the root. On a command or usage line that is the only
   way; in prose, a module named by its file name alone may also resolve by that name anywhere in the tree. A token that names a file elsewhere must be declared in ELSEWHERE below, with the
   reason. An undeclared token that names no file fails the check. So does a declaration that matches no token,
   so the list cannot go stale without the check saying so.
2. A draft. Every URL into this repository resolves: its ref is a commit, tag or branch here, and its path exists at
   that ref. Every tag the draft names here exists. Every vector the draft names (a01, c03, g45, p08 ...) and every
   path into this tree (examples/..., held/..., drafts/...) exists at --at (default HEAD). Every <xref target> is an
   anchor of the draft. A commit the draft names that is not in this repository is listed as another repository's,
   for a check outside this one; it is not counted as present.

Exit 0 when nothing is absent. Written 28 Nov 2026, after the -03 text and this
README each named a file the repository never held (related-work.md; draft-wright-verdict-record-03.xml).
Stopgap: neither repository runs this on a commit by itself; run_all.py runs it, and so does the -04 working copy's
pre-commit hook. It retires when this repository runs `run_all.py --draft` on every push.
"""
import ast
import html
import io
import os
import re
import subprocess
import sys
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_URL = "https://github.com/diggertydog/verdict-record-test-vectors"
EXT = r"(?:py|json|jsonl|md|xml|txt|cose|b64|pem|cbor|mts|ts|sh|html|yaml|yml|csv|diff|tar|gz|zip)"
COMMAND = re.compile(r"(?:^|:\s+|\$\s+)(?:[A-Z_]+=\S+ )*(?:python3?|curl|git|cd|npx|base64|node|sh|bash) ")
TOK = re.compile(r"(?<![\w/.:-])((?:\.\./)*(?:[\w.-]+/)*[\w-][\w.-]*\." + EXT + r")(?![\w/])")

# (naming file, token): why the file is not in this tree. Reasons are one of: OUTPUT (a command, or the reader
# following the steps, writes it); ELSEWHERE (a file of another repository or service, named with it); RUN_INPUT
# (a historical file names the inputs of its own run, outside this repository, and is kept unchanged); PLACEHOLDER
# (a usage line names an argument the caller supplies).
OUT, ELS, RUN, ARG = "OUTPUT", "ELSEWHERE", "RUN_INPUT", "PLACEHOLDER"
ELSEWHERE = {
    ("examples/agent-authority-01/README.md", "draft-wright-agent-authority-record-01.txt"): (ARG, "the caller gives the path of the draft's text"),
    ("examples/agent-authority-01/build.py", "draft-wright-agent-authority-record-01.txt"): (ARG, "the caller gives the path of the draft's text"),
    ("examples/agent-authority-01/check.py", "draft-wright-agent-authority-record-01.txt"): (ARG, "the caller gives the path of the draft's text"),
    ("examples/agent-authority-02/README.md", "draft-wright-agent-authority-record-02.txt"): (ARG, "the caller gives the path of the draft's text"),
    ("examples/agent-authority-02/build.py", "draft-wright-agent-authority-record-02.txt"): (ARG, "the caller gives the path of the draft's text"),
    ("examples/agent-authority-02/check.py", "draft-wright-agent-authority-record-02.txt"): (ARG, "the caller gives the path of the draft's text"),
    ("examples/agent-authority-01/held/agent_authority_01.py", "examples/agent-authority/held/agent_authority.py"): (ELS, "the -00 module, on branch agent-authority-final, named with it"),
    ("examples/payment-binding-01/check.py", "draft.txt"): (ARG, "the caller gives the path of the draft's text"),
    ("README.md", "verdict.py"): (ELS, "Laurent Lemonnier's checker, in dps-scitt-decision-layer, named with it"),
    ("blind-checker.py", "blind/impl/readings.md"): (RUN, "the -01 blind checker names its own input; the README says it is kept as written; its readings are blind-checker-readings.md here"),
    ("examples/README.md", "adapters/pria_reference.py"): (ELS, "in Laurent-Lemonnier/agent-evidence-matrix at 45fe4b1e2"),
    ("examples/README.md", "verify_vector.py"): (ELS, "Justin Dobson's verifier, named as his"),
    ("examples/pria-v2/README.md", "records/pria-reference/vectors.json"): (ELS, "in agent-evidence-matrix at 45fe4b1e2"),
    ("examples/pria-v2/README.md", "statement.cose"): (OUT, "the curl command on the line writes it"),
    ("examples/pria-v2/build.py", "statement.cose"): (OUT, "an input the docstring says to fetch, with its URL"),
    ("examples/pria-v2/build.py", "vectors.json"): (OUT, "an input the docstring says to fetch, with its URL"),
    ("examples/pria-v2/check.py", "adapters/pria_reference.py"): (ELS, "in agent-evidence-matrix at 45fe4b1e2"),
    ("examples/pria-v2/check.py", "../agent-evidence-matrix/adapters/pria_reference.py"): (ELS, "a checkout of that repository"),
    ("examples/pria-v2/check.py", "statement.cose"): (OUT, "fetched as build.py says"),
    ("examples/pria-v2/held/pria_formats.py", "records/pria-reference/vectors.json"): (ELS, "in agent-evidence-matrix"),
    ("examples/pria-v2/held/pria_rule.py", "adapters/pria_reference.py"): (ELS, "in agent-evidence-matrix"),
    ("handoff-record-replay/README.md", "sample.md"): (OUT, "the reader makes it in step 1"),
    ("handoff-record-replay/README.md", "record.json"): (OUT, "the command on the line writes it"),
    ("handoff-record-replay/README.md", "handoff.md"): (OUT, "the reader's own document"),
    ("held/dps_007f8c9.py", "extensions/action-binding/tests/run_checks.py"): (ELS, "in the Decision Provenance Standard at 007f8c9"),
    ("interop/one-chain/run.py", "interop/verdict-record/out/checker-policy.json"): (ELS, "in the case's repository"),
    ("interop/one-chain/run.py", "interop/verdict-record/out/checker-trust-anchors.json"): (ELS, "in the case's repository"),
    ("interop/one-chain/run.py", "summary.json"): (ELS, "one per directory of the case's repository"),
    ("interop/one-chain/run.py", "trust-policy.json"): (ELS, "one per directory of the case's repository"),
    ("interop/one-chain/run.py", "verdict-record.container.json"): (ELS, "one per directory of the case's repository"),
    ("interop/one-chain/run.py", "what.txt"): (ELS, "in the case's N13 directory"),
    ("interop/one-chain/table.md", "verdict-record.json"): (ELS, "one per directory of the case's repository"),
    ("interop/one-chain/table.md", "verdict-record-other-result.json"): (ELS, "one per directory of the case's repository"),
    ("interop/work-acceptance/run.py", "cases.json"): (ELS, "in the case's repository"),
    ("proposals/gen.py", "vectors.json"): (ELS, "IronTrellis's file, fetched by URL with its digest"),
    ("proposals/gen.py", "histories/budget-v2.json"): (ELS, "IronTrellis's file, fetched by URL with its digest"),
    ("tools/appendix_gen.py", "DRAFT.xml"): (ARG, "the draft the caller builds or checks"),
    ("tools/appendix_gen.py", "DRAFT.txt"): (ARG, "the rendered draft the caller checks"),
    ("tools/appendix_gen.py", "../cites/gruszka-eval-receipt-v1-test-vectors.json"): (ELS, "the vector file of draft-gruszka-signed-evaluation-receipts-04, fetched from the URL the docstring gives and checked by size and SHA-256"),
    ("examples/agent-authority-02/blind/README.md", "authority.txt"): (ELS, "the text file of draft-wright-agent-authority-record-02, which the IETF serves"),
    ("drafts/README.md", "../vrtv-03/run_all.py"): (OUT, "the worktree the line before creates"),
    ("gen05.py", "1.0.0.py"): (OUT, "a line break inside held/impl/at_least-1.0.0.py, which exists"),
}


GIVEN = ("examples/verdict-record-cites-V1-good/",)      # from Konrad Gruszka, kept byte for byte

# Paths a draft names that are in another repository, named with it in the same sentence: path -> why.
DRAFT_ELSEWHERE = {
    "interop/verdict-record": "in Laurent Lemonnier's dps-scitt-decision-layer, quoted with that repository's name (Section 9)",
}


# git is asked about the repository given, never about one an inherited variable points at: a GIT_INDEX_FILE left
# in the environment by another repository's tooling made ls-files list that repository's files (28 Nov 2026).
GIT_ENV = {k: v for k, v in os.environ.items()
           if k not in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR")}

# Files that a tracked script writes from a fixed source, refusing any bytes but the pinned ones: file -> script.
# Such a file counts as present when its script is tracked. None now: the -03 XML is kept as posted.
FETCHED = {}


def _tree_files(root):
    """The files git tracks (the index, so a staged file counts and an untracked one does not), plus each FETCHED
    file whose script is tracked. Outside a git checkout: the files on disk."""
    r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, env=GIT_ENV)
    if r.returncode == 0:
        out = {f for f in r.stdout.decode("utf-8").split("\0") if f}
        out |= {f for f, script in FETCHED.items() if script in out}
        return out
    out = set()
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in (".git", "__pycache__", "node_modules")]
        for f in fn:
            out.add(os.path.relpath(os.path.join(dp, f), root))
    return out


def _py_text(path):
    src = open(path, encoding="utf-8").read()
    parts = []
    try:
        doc = ast.get_docstring(ast.parse(src))
        if doc:
            parts.append(doc)
    except SyntaxError:
        pass
    try:
        for t in tokenize.generate_tokens(io.StringIO(src).readline):
            if t.type == tokenize.COMMENT:
                parts.append(t.string)
    except (tokenize.TokenError, IndentationError):
        pass
    return "\n".join(parts)


def repo_problems(root=HERE):
    """Returns (absent, stale, counted): absent = [(file, token, line)], stale = unmatched ELSEWHERE keys."""
    files = _tree_files(root)
    # A name in prose resolves to a file of our own. A folder that another party gave whole resolves only its own names.
    names = {os.path.basename(f) for f in files if not f.startswith(GIVEN)}
    absent, seen, counted = [], set(), 0
    for rel in sorted(files):
        p = os.path.join(root, rel)
        if rel.endswith(".md"):
            text = open(p, encoding="utf-8").read()
        elif rel.endswith(".py"):
            text = _py_text(p)
        else:
            continue
        for line in text.split("\n"):
            for m in TOK.finditer(line):
                t = m.group(1)
                if re.search(r"https?://\S*$", line[:m.start()]):
                    continue                                   # part of a URL: not a file of this tree
                counted += 1
                d = os.path.dirname(rel)
                exact = os.path.normpath(os.path.join(d, t)) in files or os.path.normpath(t) in files
                # A command or usage line runs from a directory, so its file must resolve exactly. Prose can name a
                # module by its file name alone ("a module under held/"), which resolves by name anywhere.
                command = bool(COMMAND.search(line.strip())) or "Usage:" in line
                if exact or (not command and (os.path.basename(t) in names or rel.startswith(GIVEN) and any(
                        f.startswith(GIVEN) and os.path.basename(f) == os.path.basename(t) for f in files))):
                    continue
                if (rel, t) in ELSEWHERE:
                    seen.add((rel, t))
                    continue
                absent.append((rel, t, line.strip()[:160]))
    stale = sorted(set(ELSEWHERE) - seen)
    return absent, stale, counted


def _git(*a, root=HERE):
    return subprocess.run(["git", "-C", root] + list(a), capture_output=True, text=True, env=GIT_ENV)


def _ref_ok(ref, root=HERE):
    return _git("rev-parse", "--verify", "--quiet", ref + "^{commit}", root=root).returncode == 0


def _path_at(ref, path, root=HERE):
    return _git("cat-file", "-e", "%s:%s" % (ref, path.rstrip("/")), root=root).returncode == 0


def draft_text(xml):
    t = re.sub(r"<[^>]+>", " ", xml)
    t = html.unescape(t)
    return re.sub(r"\s+", " ", t)


def draft_problems(xml_path, root=HERE, at="HEAD"):
    """Returns (rows, absent): rows = [(kind, pointer, present: True/False/None, note)]; None = another repository."""
    xml = open(xml_path, encoding="utf-8").read()
    text = draft_text(xml)
    rows = []
    # URLs into this repository, from the raw XML (targets in attributes are pointers too) and from the text.
    for u in sorted(set(re.findall(re.escape(REPO_URL) + r"[^\s<>\"')\]]*", xml + " " + text))):
        u = u.rstrip(".,;")
        rest = u[len(REPO_URL):].strip("/")
        if rest in ("", ".git"):
            rows.append(("url", u, True, "the repository"))
            continue
        m = re.match(r"(blob|tree)/([^/]+)(?:/(.*))?$", rest)
        if not m:
            rows.append(("url", u, False, "not a blob or tree URL"))
            continue
        ref, path = m.group(2), m.group(3) or ""
        ok = _ref_ok(ref, root) and (path == "" or _path_at(ref, path, root))
        rows.append(("url", u, ok, "ref %s%s" % (ref, ", path " + path if path else "")))
    for tag in sorted(set(re.findall(r"\btag (draft-wright-verdict-record-\d\d)\b", text))):
        rows.append(("tag", tag, _ref_ok("refs/tags/" + tag, root), "a tag of this repository"))
    tree = set(_git("ls-tree", "-r", "--name-only", at, root=root).stdout.split())
    vnames = {os.path.basename(f).split("-")[0]: f for f in tree if re.match(r"(proposals/)?[a-hjp]\d\d-", f)}
    for v in sorted(set(re.findall(r"\b([a-hj]\d\d|p\d\d)\b", text))):
        rows.append(("vector", v, v in vnames, vnames.get(v, "no vector file of that name at %s" % at)))
    # A path inside a URL of another repository or host is that repository's, not a pointer into this one
    #: such URLs are taken out of the text before the path scan; URLs into this repository stay.
    own_text = re.sub(r"https?://[^\s<>\"')\]]+", lambda m: m.group(0) if m.group(0).startswith(REPO_URL) else " ", text)
    for p in sorted(set(re.findall(r"\b((?:examples|held|proposals|interop|scitt-composition|drafts|handoff-record-replay)"
                                   r"/[\w./-]*[\w-])", own_text))):
        if p in DRAFT_ELSEWHERE:
            rows.append(("path", p, None, DRAFT_ELSEWHERE[p]))
            continue
        rows.append(("path", p, any(f == p or f.startswith(p + "/") for f in tree), "at %s" % at))
    # A bare commit hash does not say which repository it is in. One found here is present; one not found here is
    # listed as another repository's, for a check outside this one. Where the draft points at a commit here, it also
    # gives the URL, and the URL is checked above.
    for c in sorted(set(re.findall(r"\bcommit ([0-9a-f]{7,40})\b", text))):
        here = _ref_ok(c, root)
        rows.append(("commit", c, True if here else None, "in this repository" if here else "another repository's"))
    anchors = set(re.findall(r'\banchor="([^"]+)"', xml))
    for x in sorted(set(re.findall(r'<xref target="([^"]+)"', xml))):
        rows.append(("xref", x, x in anchors, "an anchor of the draft"))
    return rows, [r for r in rows if r[2] is False]


def main():
    absent, stale, counted = repo_problems()
    for rel, t, line in absent:
        print("ABSENT %s names %s: %s" % (rel, t, line))
    for k in stale:
        print("STALE declaration, matches no token: %s %s" % k)
    print("this repository: tokens %d, absent %d, declared elsewhere %d, stale declarations %d"
          % (counted, len(absent), len(ELSEWHERE) - len(stale), len(stale)))
    bad = bool(absent or stale)
    if "--draft" in sys.argv:
        at = sys.argv[sys.argv.index("--at") + 1] if "--at" in sys.argv else "HEAD"
        rows, dabsent = draft_problems(sys.argv[sys.argv.index("--draft") + 1], at=at)
        for kind, ptr, ok, note in rows:
            if ok is not True or "-v" in sys.argv:
                print("%s %s %s (%s)" % ({True: "present", False: "ABSENT", None: "elsewhere"}[ok], kind, ptr, note))
        kinds = sorted({r[0] for r in rows})
        print("draft pointers: %d; present %d, absent %d, another repository's %d; by kind: %s" % (
            len(rows), sum(r[2] is True for r in rows), len(dabsent), sum(r[2] is None for r in rows),
            ", ".join("%s %d" % (k, sum(r[0] == k for r in rows)) for k in kinds)))
        bad = bad or bool(dabsent)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
