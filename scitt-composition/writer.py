#!/usr/bin/env python3
"""Sencor's verdict writer for agent receipts that cite figure statements (draft-wright-verdict-record-03 records).

WHAT IT IS FOR. Sencor offered to write verdict records over the SCITT composition test vectors. A verdict that a
person writes once goes stale when a record it cites changes. This writer keeps each verdict true without a person:
for each subject (an agent receipt registered on a Transparency Service), it re-runs rule figure-reliance/1
(RULE.md) over the publisher's current signed digest list. When the result differs from the latest version's, it
writes the next version, which supersedes the one before (-03 Section 6), signs it and registers it. It writes files only: publishing them to the
repository is a separate, gated act.

HOW ITS IMPORTANCE IS JUDGED. By whether any verdict it owns is stale: a published version whose result differs
from the rule's result over the publisher's current list. `python3 writer.py status` answers that.
WHEN IT STOPS MATTERING FOR A VERDICT. When every record the verdict cites is final at its publisher. The digest
list has no finality marker today, so no subject retires yet.

CONDITIONS OF EMISSION. A version is written only when it carries its rule, its inputs bound to evidence, every
item it cites, and a list version whose signature bundle verifies. A list that changed but whose bundle does not
yet verify is reported in the heartbeat and not used: the publisher commits the list and its bundle separately.

WHAT STARTS IT: RELIANCE, NOT A CLOCK (verdicts-on-reliance leg, 26 Nov 2026). A verdict says what held for the
list version it cites, and stays true for that version. Whether it is still CURRENT matters only when someone relies
on it. So currency is answered at the point of reliance: `rely` re-reads the publisher's live signed list, re-runs
the rule, and answers whether the cited record has changed, whether the verdict is current, and which version
supersedes it. When the rule's answer differs from the latest version's, `rely` writes and registers the
superseding version at that moment. Between reliances nothing runs, because nobody relies.
Sencor's reliance route is the socket unit sencor-verdict-writer.socket: each connection starts this writer once
(`serve`), and the journal records it. `ask` is the client. A reader outside Sencor runs check.py --current, which
answers the same question from the live list with no Sencor code.
The publisher, GitHub Pages, Rekor and sebbi.pro offer Sencor no change event (read 26 Nov 2026: no WebSub hub on the
list, MCP resources without `subscribe`, no subscription path in Rekor's API or sebbi.pro's spec). If one appears,
reacting to it is a second route into `rely`, not a clock.
The 900 s timer of 26 Nov (sencor-verdict-writer.timer) is disabled. `watch` remains for a person who asks for every
subject at once; nothing starts it on a schedule.

The private key is read from its file and never printed. Run: writer.py rely <subject> [version] [--no-write] | ask <subject> [version] | serve | emit <subject> [--list F --bundle F --reason T] | register <subject> <version> | watch | status | refusal-test <iss> <sub> <digest>.
"""
import base64, datetime, hashlib, json, os, secrets, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cbor, mmr_receipt, held_figure_reliance as H
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vrcheck import json_equal  # noqa: E402  the checker's own JSON value equality

CONFIG = json.load(open(os.path.join(HERE, "config.json")))
STATE_DIR = os.path.expanduser(CONFIG["state_dir"])
STATE = os.path.join(STATE_DIR, "state.json")
HEARTBEAT = os.path.join(STATE_DIR, "heartbeat.jsonl")
UA = CONFIG["user_agent"]
WRITER = CONFIG["writer"]
TRIGGER = CONFIG["trigger"]


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def http(url, data=None, headers=None, etag=None):
    h = {"User-Agent": UA}
    h.update(headers or {})
    if etag:
        h["If-None-Match"] = etag
    req = urllib.request.Request(url, data=data, headers=h, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}


def load_state():
    if os.path.exists(STATE):
        return json.load(open(STATE))
    return {"subjects": {}}


def save_state(s):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = STATE + ".tmp"
    json.dump(s, open(tmp, "w"), indent=1, sort_keys=True)
    os.replace(tmp, STATE)


def beat(line):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    line = dict(line, at=now())
    with open(HEARTBEAT, "a") as f:
        f.write(json.dumps(line, sort_keys=True) + "\n")
    print(json.dumps(line, sort_keys=True), flush=True)


# ------------------------------------------------------------------ the signing key (never printed)

def _key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    k = Ed25519PrivateKey.from_private_bytes(open(os.path.expanduser(CONFIG["key_file"]), "rb").read())
    x = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, x


def sign_statement(payload, sub, inputs):
    """A SCITT Signed Statement (COSE_Sign1, EdDSA) over the record bytes, with the key in cnf and sebbi.pro's
    composition header `inputs` = [[iss, sub, digest], ...]."""
    k, x = _key()
    prot = {1: -8, 3: "application/json",
            15: {1: WRITER, 2: sub, 6: int(time.time()), 8: {1: {1: 1, -1: 6, -2: x}}}}
    if inputs:
        prot["inputs"] = [[i, s, bytes.fromhex(d)] for i, s, d in inputs]
    pb = cbor.dumps(prot)
    sig = k.sign(cbor.dumps(["Signature1", pb, b"", payload]))
    return cbor.dumps(cbor.Tag(18, [pb, {}, payload, sig]))


# ------------------------------------------------------------------ the Transparency Service

def problem(body):
    try:
        p = cbor.loads(body)
        return {"title": p.get(-1), "detail": p.get(-2)}
    except Exception:
        return {"raw": body[:300].decode("utf-8", "replace")}


def register(statement):
    ts = CONFIG["transparency_service"]
    st, body, hdr = http(ts + "/entries", data=statement, headers={"Content-Type": "application/cose"})
    out = {"status": st, "entry_id": sha(statement), "location": hdr.get("location")}
    if st >= 400:
        out["problem"] = problem(body)
        return out
    receipt = body if body[:1] in (b"\xd2", b"\x84") else None
    for _ in range(10):
        if receipt:
            break
        time.sleep(3)
        s2, b2, _ = http(ts + "/entries/" + out["entry_id"])
        if s2 == 200 and b2:
            receipt = b2
    out["receipt"] = receipt
    if receipt:
        out["receipt_check"] = mmr_receipt.verify(receipt, statement, bytes.fromhex(CONFIG["service_key_x"]))
    return out


def fetch_registered_statement(entry_id):
    ts = CONFIG["transparency_service"]
    st, body, _ = http(ts + "/x/scitt/transparent?id=" + entry_id)
    if st != 200:
        raise RuntimeError("transparent statement %s: HTTP %d" % (entry_id, st))
    t = base64.b64decode(json.loads(body)["transparent_statement_cose_base64"])
    v = cbor.loads(t).value
    b = cbor.dumps(cbor.Tag(18, [v[0], {k: x for k, x in v[1].items() if k != 394}, v[2], v[3]]))
    if sha(b) != entry_id:
        raise RuntimeError("the statement served for %s does not hash to its entry id" % entry_id)
    return b


# ------------------------------------------------------------------ the publisher

def publisher_check(subject, digest):
    """One ask of the publisher's check endpoint, with its vantage point (Ziya Yetis, 25 Nov 2026: a cached fetch once
    gave a stale answer). Unsigned: reported in the record's body, relied on by no step."""
    url = subject["check_url"] + "?digest=" + digest
    t0 = now()
    st, body, hdr = http(url)
    tr_st, tr, _ = http(subject["check_url"].split("/statement/")[0] + "/cdn-cgi/trace")
    trace = dict(l.split("=", 1) for l in tr.decode("utf-8", "replace").splitlines() if "=" in l) if tr_st == 200 else {}
    try:
        ans = json.loads(body)
    except ValueError:
        ans = {}
    return {"url": url, "asked_at": t0, "http_status": st, "state": ans.get("state"),
            "checked_at_by_publisher": ans.get("checked_at"), "current_digest": ans.get("current_digest"),
            "vantage": {"from": CONFIG["vantage"]["from"], "network": "IPv6" if ":" in trace.get("ip", "") else "IPv4",
                        "publisher_edge": trace.get("colo"), "edge_location_of_client": trace.get("loc"),
                        "edge_request_id": hdr.get("cf-ray"),
                        "cache_status": hdr.get("cf-cache-status"),
                        "client": UA, "proxy": "none"},
            "relied_on_by_any_step": False}


def fetch_list(pub, etag=None, fresh=False):
    """fresh=True (every reliance): a query value no edge cache holds, so the answer reads the publisher's own copy."""
    q = ("?reliance=" + secrets.token_hex(8)) if fresh else ""
    st, lb, hdr = http(pub["list_url"] + q, etag=etag)
    if st == 304:
        return {"status": 304}
    bst, bb, _ = http(pub["bundle_url"] + q)
    return {"status": st, "list": lb, "etag": hdr.get("etag"), "bundle_status": bst, "bundle": bb,
            "served_age_s": hdr.get("age")}  # the publisher's host (GitHub Pages) may serve a copy up to its max-age old


def list_signed(lb, bb, anchors):
    try:
        dh, t = H.bundle_verify(bb, anchors)
    except Exception as e:
        return False, "bundle does not verify: %s" % e
    if dh != sha(lb):
        return False, "the bundle signs %s, not this list (%s)" % (dh[:16], sha(lb)[:16])
    return True, H._iso(t)


# ------------------------------------------------------------------ records

def put_item(b):
    """evidence/<sha256> holds an item's exact bytes where they are UTF-8 text; otherwise evidence/<sha256>.b64 holds
    them in base64, so that every published file is text and a reader can see each one."""
    d = os.path.join(HERE, "evidence")
    os.makedirs(d, exist_ok=True)
    try:
        b.decode("utf-8")
        p, data = os.path.join(d, sha(b)), b
    except UnicodeDecodeError:
        p, data = os.path.join(d, sha(b) + ".b64"), base64.b64encode(b) + b"\n"
    if not os.path.exists(p):
        open(p, "wb").write(data)
    return os.path.relpath(p, HERE)


def put_fetched_item(b, urls):
    """An item too large for the repository's review gate (a publisher's digest list) is not committed. Its bytes go
    to evidence-fetched/ (ignored by git) and FETCH.json names its SHA-256 and where its exact bytes can be fetched:
    the publisher's own repository at a pinned commit. check.py --fetch downloads and digest-checks it."""
    d = os.path.join(HERE, "evidence-fetched")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, sha(b))
    if not os.path.exists(p):
        open(p, "wb").write(b)
    fp = os.path.join(HERE, "FETCH.json")
    man = json.load(open(fp)) if os.path.exists(fp) else {"what": FETCH_WHAT, "items": {}}
    if sha(b) not in man["items"]:
        man["items"][sha(b)] = {"bytes": len(b), "urls": urls}
        json.dump(man, open(fp, "w"), indent=1, sort_keys=True)


FETCH_WHAT = ("Evidence items the records cite but this repository does not hold, each by SHA-256 with URLs of its exact "
              "bytes. Run python3 scitt-composition/check.py --fetch once to download and digest-check them.")


def list_source_urls(pub, list_bytes):
    """The publisher's list is a file in a public repository; find the commit whose copy has these exact bytes."""
    h = sha(list_bytes)
    st_, body, _ = http("https://api.github.com/repos/%s/commits?path=%s&per_page=20" % (pub["repo"], pub["list_path"]))
    urls = []
    if st_ == 200:
        for c in json.loads(body):
            u = "https://raw.githubusercontent.com/%s/%s/%s" % (pub["repo"], c["sha"], pub["list_path"])
            s2, b2, _ = http(u)
            if s2 == 200 and sha(b2) == h:
                urls.append(u)
                break
    if not urls:
        urls.append(pub["list_url"] + " (as served when the record was written; the repository history holds it)")
    return urls


def container_path(name, version):
    return os.path.join(HERE, "verdicts", name, "v%d.container.json" % version)


def read_container(name, version):
    return json.load(open(container_path(name, version)))


def write_container(name, version, c):
    json.dump(c, open(container_path(name, version), "w"), indent=1, sort_keys=True, default=str)


def emit(name, subj, st, list_bytes, bundle_bytes, reason, do_register=True):
    anchors = json.load(open(os.path.join(HERE, "anchors.json")))
    ok, why = list_signed(list_bytes, bundle_bytes, anchors)
    if not ok:
        raise RuntimeError("refused to emit: " + why)
    stmt = fetch_registered_statement(subj["entry_id"])
    payload = H.cose_open(stmt)[2]
    relied = json.loads(payload)["receipt"]["inputs"]
    result = H.FigureReliance.rerun({"list": json.loads(list_bytes), "relied": relied})
    s = st["subjects"].setdefault(name, {"key": secrets.token_hex(16), "versions": []})
    prev = s["versions"][-1] if s["versions"] else None
    version = (prev["version"] + 1) if prev else 1
    pcs = [publisher_check(subj, r["digest"]) for r in relied]
    rec = {"v": "verdict-record/1", "kind": "check-run", "key": s["key"], "version": version,
           "supersedes": prev["record_sha256"] if prev else None, "writer": WRITER, "act_time": now(),
           "evidence": [{"sha256": sha(stmt), "format": H.F_COSE},
                        {"sha256": sha(payload), "format": H.F_PAYLOAD},
                        {"sha256": sha(list_bytes), "format": H.F_LIST},
                        {"sha256": sha(bundle_bytes), "format": H.F_BUNDLE}],
           "check": {"rule": H.RULE_NAME,
                     "inputs": {"list": {"evidence": 2, "pointer": ""},
                                "relied": {"evidence": 1, "pointer": "/receipt/inputs"}},
                     "result": result},
           "body": {"claim": {"text": subj["claim"]},
                    "subject": {"transparency_service": CONFIG["transparency_service"], "entry_id": subj["entry_id"],
                                "iss": subj["iss"], "sub": subj["sub"],
                                "sig_structure_sha256": H.sig_structure_digest(stmt)},
                    "publisher_checks": pcs,
                    "notes": subj.get("notes", []) + ([reason] if reason else []),
                    "rule_text": "scitt-composition/RULE.md, in the repository that publishes this record",
                    "trigger": TRIGGER}}
    if version == 1:
        rec.pop("supersedes")
    rb = canon(rec)
    inputs = [(subj["iss"], subj["sub"], H.sig_structure_digest(stmt))]
    if prev and prev.get("registered_sig_structure_sha256"):
        inputs.append((WRITER, subj["verdict_sub"], prev["registered_sig_structure_sha256"]))
    statement = sign_statement(rb, subj["verdict_sub"], inputs)
    vdir = os.path.join(HERE, "verdicts", name)
    os.makedirs(vdir, exist_ok=True)
    for b in (stmt, payload, bundle_bytes):
        put_item(b)
    put_fetched_item(list_bytes, list_source_urls(CONFIG["publishers"][subj["publisher"]], list_bytes))
    open(os.path.join(vdir, "v%d.record.json" % version), "wb").write(rb)
    write_container(name, version, {"kind": "scitt-signed-statement",
                                    "statement_b64": base64.b64encode(statement).decode()})
    entry = {"version": version, "record_sha256": sha(rb), "list_sha256": sha(list_bytes),
             "list_sequence": result["list_sequence"], "result": result, "written_at": rec["act_time"],
             "statement_entry_id": sha(statement), "sig_structure_sha256": H.sig_structure_digest(statement),
             "registration_status": None, "entry_id": None, "registered_sig_structure_sha256": None,
             "reason": reason}
    s["versions"].append(entry)
    save_state(st)
    write_index(st)
    beat({"event": "emitted", "subject": name, "version": version, "record_sha256": sha(rb),
          "list_sequence": result["list_sequence"], "states": [r["state"] for r in result["relied"]],
          "reason": reason})
    if do_register:
        register_version(name, version)
    return entry


def register_version(name, version):
    """Registers a written version's statement at the Transparency Service and keeps the receipt beside it."""
    st = load_state()
    e = st["subjects"][name]["versions"][version - 1]
    c = read_container(name, version)
    statement = base64.b64decode(c["statement_b64"])
    reg = register(statement)
    if reg.get("receipt"):
        c["receipt_b64"] = base64.b64encode(reg["receipt"]).decode()
    regj = {k: v for k, v in reg.items() if k != "receipt"}
    regj["at"] = now()
    c["registration"] = regj
    write_container(name, version, c)
    e.update(registration_status=reg["status"], entry_id=reg["entry_id"],
             registered_sig_structure_sha256=e["sig_structure_sha256"] if reg["status"] < 400 else None)
    save_state(st)
    write_index(st)
    beat({"event": "registered", "subject": name, "version": version, "status": reg["status"],
          "entry_id": reg["entry_id"], "problem": reg.get("problem"),
          "receipt_holds": (reg.get("receipt_check") or [None])[0]})
    return reg


def write_index(st):
    idx = {"writer": WRITER, "rule": H.RULE_NAME, "subjects": {}}
    for name, s in sorted(st["subjects"].items()):
        idx["subjects"][name] = [{k: v[k] for k in ("version", "record_sha256", "list_sequence", "entry_id",
                                                     "registration_status", "written_at")} for v in s["versions"]]
    json.dump(idx, open(os.path.join(HERE, "index.json"), "w"), indent=1, sort_keys=True)


# ------------------------------------------------------------------ commands

def cmd_emit(name, list_file=None, bundle_file=None, reason=None, do_register=False):
    st = load_state()
    subj = CONFIG["subjects"][name]
    pub = CONFIG["publishers"][subj["publisher"]]
    if list_file:
        lb, bb = open(list_file, "rb").read(), open(bundle_file, "rb").read()
    else:
        f = fetch_list(pub)
        lb, bb = f["list"], f["bundle"]
    return emit(name, subj, st, lb, bb, reason, do_register)


def cmd_watch():
    st = load_state()
    anchors = json.load(open(os.path.join(HERE, "anchors.json")))
    seen = {}
    for name, subj in sorted(CONFIG["subjects"].items()):
        s = st["subjects"].get(name)
        if not s or not s["versions"]:
            beat({"event": "skipped", "subject": name, "why": "no first version; run emit"}); continue
        pub_name = subj["publisher"]
        if pub_name not in seen:
            seen[pub_name] = fetch_list(CONFIG["publishers"][pub_name])
        f = seen[pub_name]
        if f["status"] != 200:
            beat({"event": "list_unavailable", "subject": name, "http_status": f["status"]}); continue
        ok, why = list_signed(f["list"], f["bundle"], anchors)
        latest = s["versions"][-1]
        if not ok:
            beat({"event": "list_not_signed_yet", "subject": name, "list_sha256": sha(f["list"]),
                  "cited_list_sha256": latest["list_sha256"], "why": why}); continue
        stmt = fetch_registered_statement(subj["entry_id"])
        relied = json.loads(H.cose_open(stmt)[2])["receipt"]["inputs"]
        result = H.FigureReliance.rerun({"list": json.loads(f["list"]), "relied": relied})
        same = H.json.dumps(result["relied"], sort_keys=True) == H.json.dumps(latest["result"]["relied"], sort_keys=True)
        pc = [publisher_check(subj, r["digest"]) for r in relied]
        if same:
            beat({"event": "unchanged", "subject": name, "version": latest["version"],
                  "live_list_sequence": result["list_sequence"], "cited_list_sequence": latest["list_sequence"],
                  "states": [r["state"] for r in result["relied"]],
                  "publisher_checks": [{"state": p["state"], "edge": p["vantage"]["publisher_edge"],
                                        "cache": p["vantage"]["cache_status"]} for p in pc]})
            continue
        reason = ("Re-issued by the writer without a person: the publisher's signed list moved from sequence %s to %s, "
                  "and the rule's result changed from %s to %s." % (
                      latest["list_sequence"], result["list_sequence"],
                      [r["state"] for r in latest["result"]["relied"]], [r["state"] for r in result["relied"]]))
        emit(name, subj, st, f["list"], f["bundle"], reason)
        st = load_state()


def _states(result):
    return [r["state"] for r in result["relied"]]


def rely(name, version=None, write=True, via="cli"):
    """The point of reliance. Reads the publisher's live list on every call (no conditional request, no cache of its
    own), re-runs the rule, and answers whether the relied-on version is current. Writes the superseding version
    when the rule's answer differs from the latest version's. Returns the answer and records it in the heartbeat."""
    t0 = time.monotonic()
    st = load_state()
    subj = CONFIG["subjects"][name]
    vs = st["subjects"][name]["versions"]
    v = vs[-1] if version is None else vs[int(version) - 1]
    latest = vs[-1]
    ans = {"event": "relied", "via": via, "subject": name, "version_relied_on": v["version"],
           "entry_id_relied_on": v["entry_id"], "cited_list_sequence": v["list_sequence"],
           "cited_list_sha256": v["list_sha256"], "result_at_write": _states(v["result"])}
    f = fetch_list(CONFIG["publishers"][subj["publisher"]], fresh=True)
    if f["status"] != 200:
        ans.update(current=None, answer="cannot say: the live list gave HTTP %s" % f["status"])
    else:
        ok, why = list_signed(f["list"], f["bundle"], json.load(open(os.path.join(HERE, "anchors.json"))))
        live = json.loads(f["list"])
        ans.update(live_list_sequence=live.get("sequence"), live_list_sha256=sha(f["list"]),
                   cited_record_changed=sha(f["list"]) != v["list_sha256"], live_list_signed=ok,
                   live_list_served_age_s=f.get("served_age_s"))
        if not ok:
            ans.update(current=None, answer="cannot say: the live list is not signed yet (%s)" % why)
        else:
            stmt = fetch_registered_statement(subj["entry_id"])
            relied = json.loads(H.cose_open(stmt)[2])["receipt"]["inputs"]
            result = H.FigureReliance.rerun({"list": live, "relied": relied})
            ans["result_now"] = _states(result)
            # Results are compared as JSON values (-03/-04 Section 4.3), not as their serialized text.
            same_v = json_equal(result["relied"], v["result"]["relied"])
            same_latest = json_equal(result["relied"], latest["result"]["relied"])
            if not same_latest and write:
                reason = ("Re-issued at the point of reliance (%s): the publisher's signed list moved from sequence %s to "
                          "%s, and the rule's result changed from %s to %s." % (
                              via, latest["list_sequence"], result["list_sequence"], _states(latest["result"]),
                              _states(result)))
                e = emit(name, subj, st, f["list"], f["bundle"], reason)
                vs = load_state()["subjects"][name]["versions"]
                ans["written"] = {"version": e["version"], "entry_id": vs[-1]["entry_id"],
                                  "registration_status": vs[-1]["registration_status"]}
            later = [{"version": x["version"], "entry_id": x["entry_id"], "result": _states(x["result"])}
                     for x in vs if x["version"] > v["version"]]
            ans["superseded_by"] = later
            ans["current"] = bool(same_v and not later)
            ans["answer"] = (("current: the cited list is unchanged" if not ans["cited_record_changed"] else
                              "current: the list moved from sequence %s to %s and the rule gives the same result" % (
                                  v["list_sequence"], result["list_sequence"])) if ans["current"] else
                             "not current: the rule over the live list gives %s; superseded by version %s" % (
                                 _states(result), later[-1]["version"] if later else "none written (--no-write)"))
    ans["took_seconds"] = round(time.monotonic() - t0, 3)
    beat(ans)
    return ans


def cmd_serve():
    """Started by sencor-verdict-writer.socket (Accept=no): answers the connection that started it, then any
    connection already queued, and exits. Request: one line, `rely <subject> [version] [--no-write]`."""
    import socket
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        sys.exit("serve runs only when started by sencor-verdict-writer.socket")
    ls = socket.socket(fileno=3)
    first = True
    while True:
        ls.setblocking(first)
        try:
            conn, _ = ls.accept()
        except BlockingIOError:
            break
        first = False
        with conn:
            conn.settimeout(30)  # bounds a stalled client's read; it does not decide when work runs
            try:
                words = conn.makefile("r").readline(512).split()
                if len(words) >= 2 and words[0] == "rely" and words[1] in CONFIG["subjects"]:
                    ver = next((w for w in words[2:] if w.isdigit()), None)
                    out = rely(words[1], ver, write="--no-write" not in words, via="socket")
                else:
                    out = {"error": "request: rely <subject> [version] [--no-write]; subjects: %s" % sorted(CONFIG["subjects"])}
            except Exception as e:  # the answer says so; the next connection still gets served
                out = {"error": "%s: %s" % (type(e).__name__, e)}
                beat({"event": "rely_failed", "via": "socket", "error": out["error"]})
            conn.sendall((json.dumps(out, sort_keys=True) + "\n").encode())


def cmd_ask(name, version=None, no_write=False):
    """Sencor's client for the reliance route: one connection to the socket, one answer."""
    import socket
    s = socket.socket(socket.AF_UNIX)
    s.connect(os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/run/user/%d" % os.getuid()), CONFIG["reliance_socket"]))
    s.sendall(("rely %s%s%s\n" % (name, " %s" % version if version else "", " --no-write" if no_write else "")).encode())
    print(s.makefile("r").readline().strip())


def cmd_status():
    st = load_state()
    for name, s in sorted(st["subjects"].items()):
        v = s["versions"][-1]
        print(name, "v%d" % v["version"], "list seq", v["list_sequence"], [r["state"] for r in v["result"]["relied"]],
              "registered", v["registration_status"], (v["entry_id"] or "not registered")[:16])


def cmd_refusal_test(iss, sub, digest):
    """One registration whose inputs cite a statement the Transparency Service does not hold. Expected: refused with
    "Missing Reference", so nothing is registered. Run once and reported."""
    payload = canon({"test": "composition refusal: this statement cites an unregistered statement", "at": now()})
    statement = sign_statement(payload, "verdicts-over-vectors/refusal-test", [(iss, sub, digest)])
    reg = register(statement)
    reg.pop("receipt", None)
    beat({"event": "refusal_test", "cited": [iss, sub, digest], "result": reg})
    return reg


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["emit"]:
        kw = {}
        if "--list" in a: kw["list_file"] = a[a.index("--list") + 1]
        if "--bundle" in a: kw["bundle_file"] = a[a.index("--bundle") + 1]
        if "--reason" in a: kw["reason"] = a[a.index("--reason") + 1]
        cmd_emit(a[1], **kw)
    elif a[:1] == ["register"]:
        register_version(a[1], int(a[2]))
    elif a[:1] == ["rely"]:
        rely(a[1], next((w for w in a[2:] if w.isdigit()), None), write="--no-write" not in a)
    elif a[:1] == ["serve"]:
        cmd_serve()
    elif a[:1] == ["ask"]:
        cmd_ask(a[1], next((w for w in a[2:] if w.isdigit()), None), "--no-write" in a)
    elif a[:1] == ["watch"]:
        cmd_watch()
    elif a[:1] == ["status"]:
        cmd_status()
    elif a[:1] == ["refusal-test"]:
        cmd_refusal_test(a[1], a[2], a[3])
    else:
        print(__doc__)
