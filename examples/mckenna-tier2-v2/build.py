"""Builds twenty Tier 2 appraisal cases, version 2, against draft-mckenna-webbotauth-collection-attestation-03,
checked by the verdict-record reference checker (draft-wright-verdict-record-03) with no change to the checker.
Version 0 (17 Nov 2026, ten cases, her -00) and version 1 (18 Nov 2026, twenty cases) went to the author directly.
Version 1 is not public and was not available to this build; cases 1-10 carry version 0 forward into -03 terms. ALL CONDUCT DATA HERE IS BUILT: no real conduct data exists. What decides each case is her -03 text:
each case names the sentence of hers it rests on (decided_by), and check.py confirms that sentence is in her -03.
    python3 build.py
"""
import os as _g_os, sys as _g_sys; _g_sys.path.insert(0, _g_os.path.normpath(_g_os.path.join(_g_os.path.dirname(_g_os.path.abspath(__file__)), "../.."))); import tools.v1_guard  # noqa: E402,F401  refuses a write over a case carried to -06
import base64, hashlib, hmac, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
import vrcheck as V  # noqa: E402

CS, SC, WS, CP = ("urn:example:mckenna:conduct-statement:v2", "urn:example:mckenna:site-corroboration:v2",
                  "urn:example:mckenna:intermediary-witness:v2", "urn:example:mckenna:certifier-policy:v2")
RULE = "urn:example:mckenna:rule:conduct-within-certifier-policy:v2"
UTB = "2026-11-26T22:00:00.000000Z"
SITE_KEY = b"k" * 32
def ksr(site): return "ksr:" + hmac.new(SITE_KEY, site.encode(), hashlib.sha256).hexdigest()[:40]
def salt(n): return hashlib.sha256(b"salt-v2-%d" % n).hexdigest()[:32]   # fixed for reproducibility; random in use
b = V.canonical
REF, IV = ksr("shop.example"), "2026-11-25T00:00Z/2026-11-26T00:00Z"
_n = [0]
def nx(): _n[0] += 1; return _n[0]

def conduct(peak=40, ceiling=50, robots=True, events=None, unslowable=0, extra=None):
    d = {"site_ref": REF, "interval": IV, "ceiling_rpm": ceiling, "peak_rpm": peak, "max_concurrency": 4,
         "robots_followed": robots, "robots_digest": hashlib.sha256(b"robots-v3").hexdigest(),
         "overload_events": events if events is not None else [{"signal": "429", "scope": "site", "backed_off": True, "reaction_s": 2}],
         "unslowable_requests": unslowable, "salt": salt(nx())}
    d.update(extra or {})
    return b(d)
def site(observed=38): return b({"site_ref": REF, "interval": IV, "observed_peak_rpm": observed, "salt": salt(nx())})
def witness(observed=39): return b({"site_ref": REF, "interval": IV, "observed_peak_rpm": observed,
                                    "sees": "connection and request rates (tunnelling proxy)", "salt": salt(nx())})
POLICY = b({"max_ceiling_rpm": 60, "require_robots_followed": True, "corroboration_tolerance_pct": 10,
            "reaction_time_s": 5, "salt": salt(999)})

def inputs():
    return {"max_ceiling": {"evidence": 0, "pointer": "/max_ceiling_rpm"},
            "require_robots": {"evidence": 0, "pointer": "/require_robots_followed"},
            "tolerance_pct": {"evidence": 0, "pointer": "/corroboration_tolerance_pct"},
            "reaction_time_s": {"evidence": 0, "pointer": "/reaction_time_s"},
            "site_ref_c": {"evidence": 1, "pointer": "/site_ref"}, "interval_c": {"evidence": 1, "pointer": "/interval"},
            "ceiling": {"evidence": 1, "pointer": "/ceiling_rpm"}, "peak": {"evidence": 1, "pointer": "/peak_rpm"},
            "robots_followed": {"evidence": 1, "pointer": "/robots_followed"},
            "overload_events": {"evidence": 1, "pointer": "/overload_events"},
            "unslowable": {"evidence": 1, "pointer": "/unslowable_requests"},
            "site_ref_o": {"evidence": 2, "pointer": "/site_ref"}, "interval_o": {"evidence": 2, "pointer": "/interval"},
            "observed_peak": {"evidence": 2, "pointer": "/observed_peak_rpm"}}

def record(items, result, version=1, supersedes=None, kind="check-run", rule=RULE, inp=None,
           claim="The collector holding the credential appraised kept to this Certifier's policy at site " + REF + " over " + IV):
    r = {"v": "verdict-record/1", "kind": kind, "key": "certifier-a/appraisal/" + REF[4:16] + "/2026-11-25",
         "version": version, "supersedes": supersedes, "writer": "certifier-a.example",
         "actor": {"type": "system", "id": "certifier-a-appraiser", "model": "none", "model_version": "0"},
         "act_time": "2026-11-26T12:00:00.000000Z", "body": {"claim": {"text": claim}},
         "evidence": [{"format": f, "sha256": V.sha256hex(x)} for f, x in items],
         "check": {"rule": rule, "inputs": inputs() if inp is None else inp, "result": result}}
    return b(r)

POL = {"judgement_kinds": [], "formats": [CP, CS, SC, WS], "citation_depth": 1, "inputs_from_evidence_only": True}
W = {"outcome": "within_policy"}
def out(*f): return {"outcome": "outside_policy", "failed": sorted(f)}
S63 = "whether the collector's ceiling was within policy, whether its rate and the rate the site observed stayed under that ceiling, and whether it backed off after each overload signal."
cases = []
def case(name, new_in, what, decided_by, rec, held_items, expect, policy=POL):
    cases.append(dict(name=name, new_in=new_in, what=what, decided_by=decided_by, rec=rec, items=held_items, expect=expect, policy=policy))

good = [(CP, POLICY), (CS, conduct()), (SC, site())]
case("t2-01-within-policy", "v0", "Conduct and site agree, all within policy; the Certifier states within policy.", S63, record(good, W), good, "released")
bad = [(CP, POLICY), (CS, conduct(peak=90)), (SC, site(observed=88))]
case("t2-02-certifier-misstates", "v0", "Collector at 90/min against a 50/min ceiling; the Certifier still states within policy.", "A Certifier that certifies a collector whose logged conduct contradicts its policy can be held to account", record(bad, W), bad, "refused")
case("t2-03-honest-refusal", "v0", "Same breach; the Certifier states outside policy.", S63, record(bad, out("collector_peak_above_ceiling", "observed_peak_above_ceiling_beyond_tolerance")), bad, "released")
case("t2-04-site-statement-not-held", "v0", "Site corroboration cited but not handed to the checker.", "so that a party that does not trust the Certifier can re-run the mechanical parts", record(good, W), good[:2], "held")
dis = [(CP, POLICY), (CS, conduct()), (SC, site(observed=75))]
case("t2-05-disagreement-certifier-endorses", "v0", "Her open question 5: collector says 40/min, site saw 75/min; the Certifier endorses.", "What should happen to a collector's endorsement when its logged", record(dis, W), dis, "refused")
case("t2-06-disagreement-certifier-withholds", "v0", "Same disagreement; the Certifier states outside policy.", "What should happen to a collector's endorsement when its logged", record(dis, out("observed_peak_above_ceiling_beyond_tolerance")), dis, "released")
v1 = record(good, W)
later = [(CP, POLICY), (CS, conduct()), (SC, site(observed=70))]
case("t2-07-certification-withdrawn", "v0", "New site evidence; the Certifier issues version 2, superseding version 1.", "Withdrawing a certification is a new record that supersedes the old one and names no one", record(later, out("observed_peak_above_ceiling_beyond_tolerance"), version=2, supersedes=V.sha256hex(v1)), later, "released")
ji = [(CS, conduct())]
jud = record(ji, "capacity_estimate_reasonable", kind="model-decision", rule="judgement", inp={}, claim="The collector's capacity estimate for site " + REF + " over " + IV + " had a reasonable basis")
case("t2-08-judgement-accepted", "v0", "Was the capacity estimate reasonable? A judgement, under a policy that accepts judgements.", "Judgements, such as whether a capacity estimate was reasonable, cannot be re-run, and the record shows what they rested on.", jud, ji, "released", policy=dict(POL, judgement_kinds=["model-decision"]))
case("t2-09-judgement-not-accepted", "v0", "Same judgement under a policy that accepts none.", "Judgements, such as whether a capacity estimate was reasonable, cannot be re-run, and the record shows what they rested on.", jud, ji, "refused")
leak = [(CP, POLICY), (CS, conduct(extra={"site": "shop.example"})), (SC, site())]
case("t2-10-plain-site-name", "v0", "The conduct statement carries the plain site name; the format rules do not rely on it.", "Site references MUST be keyed so that the log does not reveal which sites a collector visits", record(leak, W), leak, "held")
RR = "a reroute after a refusal confined to one path is not a failure to back off, provided the collector's total rate to the site did not rise and stayed at or below its ceiling."
rr_ok = [(CP, POLICY), (CS, conduct(events=[{"signal": "429", "scope": "path", "rerouted": True, "total_rpm_before": 40, "total_rpm_after": 40}])), (SC, site())]
case("t2-11-reroute-path-refusal", "v2: her 18 Nov correction, now -03 Section 6.3", "A 429 confined to one path; the collector moves requests to another path at the same total rate. Within policy (her correction of v0).", RR, record(rr_ok, W), rr_ok, "released")
rr_bad = [(CP, POLICY), (CS, conduct(peak=55, events=[{"signal": "429", "scope": "path", "rerouted": True, "total_rpm_before": 40, "total_rpm_after": 55}])), (SC, site(observed=54))]
case("t2-12-reroute-raised-rate-endorsed", "v2: her 18 Nov correction, now -03 Section 6.3", "The reroute raised the total rate from 40 to 55/min, above the 50/min ceiling; the Certifier states within policy.", RR, record(rr_bad, W), rr_bad, "refused")
case("t2-13-reroute-raised-rate-honest", "v2: her 18 Nov correction, now -03 Section 6.3", "Same reroute; the Certifier states outside policy.", RR, record(rr_bad, out("collector_peak_above_ceiling", "reroute_raised_total_rate")), rr_bad, "released")
RT = "A check SHOULD also allow the reaction time stated in the Certifier's policy."
slow = [(CP, POLICY), (CS, conduct(events=[{"signal": "503", "scope": "site", "backed_off": True, "reaction_s": 9}])), (SC, site())]
case("t2-14-slow-reaction-honest", "v2: -03 text", "Site overload; the collector backed off after 9 s against a 5 s policy; the Certifier states outside policy.", RT, record(slow, out("reaction_slower_than_policy")), slow, "released")
case("t2-15-slow-reaction-endorsed", "v2: -03 text", "Same slow reaction; the Certifier states within policy.", RT, record(slow, W), slow, "refused")
TOL = "Figures are compared within a tolerance stated in the Certifier's policy"
tol_in = [(CP, POLICY), (CS, conduct(peak=48)), (SC, site(observed=54))]
case("t2-16-within-tolerance", "v2: -03 text", "The site saw 54/min against a 50/min ceiling and a 10% tolerance; within policy.", TOL, record(tol_in, W), tol_in, "released")
tol_out = [(CP, POLICY), (CS, conduct(peak=48)), (SC, site(observed=60))]
case("t2-17-beyond-tolerance-endorsed", "v2: -03 text", "The site saw 60/min, beyond the tolerance; the Certifier states within policy.", TOL, record(tol_out, W), tol_out, "refused")
WIT = "Such an intermediary can sign a witness statement for a keyed site reference and interval."
wit = [(CP, POLICY), (CS, conduct()), (WS, witness())]
case("t2-18-intermediary-witness", "v2: -03 text", "Corroboration from a tunnelling proxy's witness statement, with no site statement.", WIT, record(wit, W), wit, "released")
case("t2-19-witness-not-held", "v2: -03 text", "The witness statement is cited but not handed to the checker.", WIT, record(wit, W), wit[:2], "held")
UN = "A run that could not be slowed SHOULD be recorded as such, with the number of requests affected."
un = [(CP, POLICY), (CS, conduct(unslowable=12)), (SC, site())]
case("t2-20-unslowable-run-recorded", "v2: -03 text", "12 requests could not be slowed; the result states the count beside within policy.", UN, record(un, dict(W, unslowable_requests=12)), un, "released")

if __name__ == "__main__":
    held = V.load_held([V.TEST_SUITE] + [os.path.join(HERE, "held", p) for p in ("mckenna_v2_formats.py", "mckenna_v2_rule.py")])
    ok = 0
    for c in cases:
        its = {V.sha256hex(x): {"bytes": x, "upper_time_bound": None} for _, x in c["items"]}
        rep = V.run(c["rec"], c["policy"], UTB, its, held)
        rep.pop("held", None)
        ok += rep["state"] == c["expect"]
        json.dump({"name": c["name"], "material": "built (no real conduct data exists)", "new_in": c["new_in"],
                   "description": c["what"], "decided_by": c["decided_by"], "record_b64": base64.b64encode(c["rec"]).decode(),
                   "evidence_items": [{"b64": base64.b64encode(x).decode()} for _, x in c["items"]], "policy": c["policy"],
                   "upper_time_bound": UTB, "expected": {"state": c["expect"]},
                   "hold": ["../examples/mckenna-tier2-v2/held/mckenna_v2_formats.py", "../examples/mckenna-tier2-v2/held/mckenna_v2_rule.py"]},
                  open(os.path.join(HERE, "cases", c["name"] + ".json"), "w"), indent=1)
        print("%-40s %-7s expect %-8s got %-8s %s" % (c["name"], c["new_in"], c["expect"], rep["state"], rep["summary"][-90:]))
    print("%d of %d as expected" % (ok, len(cases)))
