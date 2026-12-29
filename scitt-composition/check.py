#!/usr/bin/env python3
"""Checks every verdict record under verdicts/ offline, with the reference checker (../vrcheck.py).

Run from a clean checkout:  python3 scitt-composition/check.py --fetch [--anchors FILE] [--policy FILE] [--out FILE]
Needs Python 3 and the `cryptography` package. --fetch downloads, once, the evidence items too large to hold here
(FETCH.json: the publisher's digest lists, from the publisher's own repository at a pinned commit) and keeps them
only if their SHA-256 is the one named. After that the check reads nothing from the network. Without them, step 2 is
NOT RUN for the records that cite them, naming the item.

For each record it hands vrcheck.py: the record's exact bytes; every file under evidence/ as an item, by its digest;
the policy (policy.json, or yours); the trust anchors (anchors.json, or yours: they are the checker's own input,
-03 Section 4.2); held_figure_reliance.py as the held rule, formats and container; and the record's container, the
SCITT Signed Statement registered at sebbi.pro. The upper time bound is the time this run holds the bytes (-03
Section 3, the default), unless you hold an earlier one.

Beside each state it reports two things no step relies on: whether the Transparency Service receipt holds for the
statement (mmr_receipt.py), and the state of the version the record supersedes (-03 Section 4.4).

--current answers a separate question: is the record still current? A record stays true for the list version it
cites. With --current the check also reads the publisher's live signed list, verifies its signature against your
anchors, re-runs the rule, and says whether the cited list has changed since the record was written, whether the
rule still gives the record's result, and which later version held here supersedes it.
"""
import base64, datetime, glob, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import vrcheck, mmr_receipt


def arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def fetch():
    """Downloads each item FETCH.json names into evidence-fetched/, keeping only bytes whose SHA-256 is the one named."""
    import urllib.request
    man = json.load(open(os.path.join(HERE, "FETCH.json")))
    d = os.path.join(HERE, "evidence-fetched")
    os.makedirs(d, exist_ok=True)
    for h, it in sorted(man["items"].items()):
        p = os.path.join(d, h)
        if os.path.exists(p) and hashlib.sha256(open(p, "rb").read()).hexdigest() == h:
            continue
        for u in it["urls"]:
            try:
                b = urllib.request.urlopen(u.split(" ")[0], timeout=60).read()
            except Exception as e:
                print("fetch", h[:16], "failed from", u, e)
                continue
            if hashlib.sha256(b).hexdigest() == h:
                open(p, "wb").write(b)
                print("fetched", h[:16], "from", u)
                break
            print("fetch", h[:16], "from", u, "gave other bytes; not kept")


def currency(rec, rp, items, anchors, by_digest):
    """--current: is this record still current? A record stays true for the list version it cites. This reads the
    publisher's live signed list (URL in config.json), checks its Sigstore bundle against the anchors you hold, re-runs
    the rule over it, and says whether the cited list has changed and whether the rule still gives the record's
    result. It also names any later version of the record held in this repository. It needs the network; nothing
    else in this check does. It runs no Sencor code beyond the files in this directory."""
    import urllib.request
    import held_figure_reliance as H
    cfg = json.load(open(os.path.join(HERE, "config.json")))
    name = os.path.basename(os.path.dirname(rp))
    pub = cfg["publishers"][cfg["subjects"][name]["publisher"]]

    def get(u):
        u = u + "?reliance=" + os.urandom(8).hex()  # a value no edge cache holds: the publisher's own copy, now
        req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0 (compatible; verdict-check/1)",
                                                 "Cache-Control": "no-cache"})
        return urllib.request.urlopen(req, timeout=60).read()
    cited = rec["evidence"][2]["sha256"]
    out = {"cited_list_sha256": cited, "read_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    if cited in items:
        out["cited_list_sequence"] = json.loads(items[cited]["bytes"]).get("sequence")
    try:
        lb, bb = get(pub["list_url"]), get(pub["bundle_url"])
    except Exception as e:
        return dict(out, current=None, answer="CANNOT SAY: the live list could not be read (%s)" % e)
    live_sha = hashlib.sha256(lb).hexdigest()
    out.update(live_list_url=pub["list_url"], live_list_sha256=live_sha,
               live_list_sequence=json.loads(lb).get("sequence"), cited_record_changed=live_sha != cited)
    try:
        signed_digest, signed_at = H.bundle_verify(bb, anchors)
    except Exception as e:
        return dict(out, current=None, answer="CANNOT SAY: the live list's Sigstore bundle does not verify (%s)" % e)
    if signed_digest != live_sha:
        return dict(out, current=None, answer="CANNOT SAY: the live bundle signs another list version (publisher "
                                              "mid-update); run again")
    relied_bytes = items.get(rec["evidence"][1]["sha256"], {}).get("bytes")
    if relied_bytes is None:
        return dict(out, current=None, answer="CANNOT SAY: the receipt payload (evidence[1]) is not held")
    result = H.FigureReliance.rerun({"list": json.loads(lb), "relied": json.loads(relied_bytes)["receipt"]["inputs"]})
    same = json.dumps(result["relied"], sort_keys=True) == json.dumps(rec["check"]["result"]["relied"], sort_keys=True)
    rd = hashlib.sha256(open(rp, "rb").read()).hexdigest()
    later = sorted(os.path.relpath(p, HERE) for d, p in by_digest.items()
                   if json.loads(open(p, "rb").read()).get("supersedes") == rd)
    out.update(result_at_write=[r["state"] for r in rec["check"]["result"]["relied"]],
               result_now=[r["state"] for r in result["relied"]], later_versions_held_here=later,
               current=bool(same and not later))
    if out["current"]:
        out["answer"] = ("CURRENT: the cited list is unchanged" if not out["cited_record_changed"] else
                         "CURRENT: the list moved from sequence %s to %s; the rule gives the same result" % (
                             out.get("cited_list_sequence"), out["live_list_sequence"]))
    else:
        out["answer"] = ("NOT CURRENT: the cited list changed (sequence %s to %s); the rule now gives %s, not %s. %s" % (
            out.get("cited_list_sequence"), out["live_list_sequence"], out["result_now"], out["result_at_write"],
            ("Superseded here by " + ", ".join(later) + ".") if later else
            "No later version is held here; the writer writes one when someone relies on it."))
    return out


def main():
    anchors = json.load(open(arg("--anchors", os.path.join(HERE, "anchors.json"))))
    policy = json.load(open(arg("--policy", os.path.join(HERE, "policy.json"))))
    held = vrcheck.load_held([os.path.join(HERE, "held_figure_reliance.py")])
    items = {}
    if "--fetch" in sys.argv:
        fetch()
    for p in glob.glob(os.path.join(HERE, "evidence", "*")) + glob.glob(os.path.join(HERE, "evidence-fetched", "*")):
        b = open(p, "rb").read()
        if p.endswith(".b64"):
            b = base64.b64decode(b)
        items[hashlib.sha256(b).hexdigest()] = {"bytes": b}
    ub = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ts_x = bytes.fromhex(anchors["transparency_services"]["https://sebbi.pro"]["ed25519_x"])
    out, by_digest = {}, {}
    for rp in sorted(glob.glob(os.path.join(HERE, "verdicts", "*", "v*.record.json"))):
        rb = open(rp, "rb").read()
        by_digest[hashlib.sha256(rb).hexdigest()] = rp
    for rp in sorted(by_digest.values()):
        rb = open(rp, "rb").read()
        base = rp[:-len(".record.json")]
        cont = json.load(open(base + ".container.json"))
        stmt = base64.b64decode(cont["statement_b64"])
        rep = vrcheck.run(rb, policy, ub, items, held, anchors,
                          container={"kind": cont["kind"], "statement_b64": cont["statement_b64"]},
                          container_presented=True)
        rep.pop("held", None)
        rec = json.loads(rb)
        row = {"record_sha256": hashlib.sha256(rb).hexdigest(), "summary": rep["summary"], "state": rep["state"],
               "steps": rep["steps"], "reasons": rep["reasons"], "container": rep.get("container"),
               "upper_time_bound": ub, "upper_time_bound_set_by": "the time this run held the bytes (-03 Section 3)",
               "policy_sha256": rep["policy_sha256"], "trust_anchors_sha256": rep["trust_anchors_sha256"],
               "result": rec.get("check", {}).get("result")}
        if cont.get("receipt_b64"):
            try:
                ok, detail = mmr_receipt.verify(base64.b64decode(cont["receipt_b64"]), stmt, ts_x)
            except Exception as e:
                ok, detail = False, "the receipt does not parse: %s: %s" % (type(e).__name__, e)
            row["sebbi_receipt"] = {"holds": ok, "detail": detail, "entry_id": hashlib.sha256(stmt).hexdigest()}
        else:
            row["sebbi_receipt"] = "no receipt held"
        sup = rec.get("supersedes")
        if sup:
            if sup in by_digest:
                prev = vrcheck.run(open(by_digest[sup], "rb").read(), policy, ub, items, held, anchors)
                row["supersedes"] = {"digest": sup, "state": prev["state"], "summary": prev["summary"]}
            else:
                row["supersedes"] = {"digest": sup, "state": "supersedes not held"}
        out[os.path.relpath(rp, HERE)] = row
        print(os.path.relpath(rp, HERE), "|", rep["summary"], "| container:", rep.get("container"),
              "| receipt:", row["sebbi_receipt"]["holds"] if isinstance(row["sebbi_receipt"], dict) else row["sebbi_receipt"],
              "| result:", [(r["state"], r["receipt_before_next_revision"]) for r in row["result"]["relied"]])
        for s in ("1", "2", "3"):
            if rep["steps"] and rep["steps"][s] != "PASS":
                print("   step", s, rep["steps"][s], "-", rep["reasons"].get(s))
        if "--current" in sys.argv:
            row["currency"] = currency(rec, rp, items, anchors, by_digest)
            print("   currency:", row["currency"]["answer"])
    p = arg("--out", None)
    if p:
        json.dump(out, open(p, "w"), indent=1, sort_keys=True)
    return out


if __name__ == "__main__":
    main()
