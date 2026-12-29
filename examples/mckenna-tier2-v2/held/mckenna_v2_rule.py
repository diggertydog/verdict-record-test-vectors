"""Held by the checker for this example only: the mechanical part of a Tier 2 appraisal as
draft-mckenna-webbotauth-collection-attestation-03 Section 6.3 lists it, read by us:
  "whether the collector's ceiling was within policy, whether its rate and the rate the site observed stayed under
   that ceiling, and whether it backed off after each overload signal" (quoted, Section 6.3),
with the two -03 conditions on a mechanical check (Section 6.3, quoted):
  "a reroute after a refusal confined to one path is not a failure to back off, provided the collector's total rate
   to the site did not rise and stayed at or below its ceiling", and "A check SHOULD also allow the reaction time
   stated in the Certifier's policy",
and the Tier 1 tolerance (Section 6.2: "Figures are compared within a tolerance stated in the Certifier's policy").
The corroborating figure comes from a site statement or an intermediary witness (Section 6.2.1). OUR reading."""

import decimal
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from vrcheck import instant  # noqa: E402  the reference checker's time parser (-04 Section 2.1)

SOURCE = {"url": "https://www.ietf.org/archive/id/draft-mckenna-webbotauth-collection-attestation-03.txt",
          "note": "test rule for the Tier 2 example, version 2"}


def interval(s):
    """An interval start/end is compared as the two instants it names, not as text. Each end is an RFC 3339 time;
    seconds may be left out, as this example writes them (2026-11-25T00:00Z)."""
    if not isinstance(s, str) or s.count("/") != 1:
        raise ValueError("not start/end")
    out = []
    for t in s.split("/"):
        if len(t) >= 17 and t[16] in "Zz+-":
            t = t[:16] + ":00" + t[16:]
        out.append(instant(t))
    return tuple(out)


class ConductWithinCertifierPolicy:
    NAME = "urn:example:mckenna:rule:conduct-within-certifier-policy:v2"
    INPUTS = sorted(["max_ceiling", "require_robots", "tolerance_pct", "reaction_time_s", "site_ref_c", "interval_c",
                     "ceiling", "peak", "robots_followed", "overload_events", "unslowable", "site_ref_o", "interval_o",
                     "observed_peak"])

    @classmethod
    def input_problems(cls, v, names):
        if names != cls.INPUTS:
            return ["the rule's inputs are exactly " + ", ".join(cls.INPUTS)]
        out = []
        for n in ("max_ceiling", "ceiling", "peak", "observed_peak", "tolerance_pct", "reaction_time_s", "unslowable"):
            # A number is any JSON number: the checker hands fractions from evidence as Decimal (-03 4.3).
            if n in v and (not isinstance(v[n], (int, float, decimal.Decimal)) or isinstance(v[n], bool)):
                out.append("input %s is not a number" % n)
        for n in ("interval_c", "interval_o"):
            if n in v:
                try:
                    interval(v[n])
                except ValueError as x:
                    out.append("input %s is not an interval of two times (%s)" % (n, x))
        for n in ("require_robots", "robots_followed"):
            if n in v and not isinstance(v[n], bool):
                out.append("input %s is not true or false" % n)
        if "overload_events" in v and not isinstance(v["overload_events"], list):
            out.append("input overload_events is not an array")
        return out

    @staticmethod
    def rerun(v, ctx):
        failed = []
        if v["site_ref_c"] != v["site_ref_o"] or interval(v["interval_c"]) != interval(v["interval_o"]):
            failed.append("statements_not_about_same_site_and_interval")
        if v["ceiling"] > v["max_ceiling"]:
            failed.append("ceiling_above_policy_maximum")
        if v["peak"] > v["ceiling"]:
            failed.append("collector_peak_above_ceiling")
        if v["observed_peak"] * 100 > v["ceiling"] * (100 + v["tolerance_pct"]):
            failed.append("observed_peak_above_ceiling_beyond_tolerance")
        if v["require_robots"] and not v["robots_followed"]:
            failed.append("robots_not_followed")
        for e in v["overload_events"]:
            if e.get("scope") == "path":
                if e.get("rerouted") and (e["total_rpm_after"] > e["total_rpm_before"] or e["total_rpm_after"] > v["ceiling"]):
                    failed.append("reroute_raised_total_rate")
            else:
                if not e.get("backed_off"):
                    failed.append("no_backoff_after_site_overload")
                elif e.get("reaction_s", 0) > v["reaction_time_s"]:
                    failed.append("reaction_slower_than_policy")
        failed = sorted(set(failed))
        res = {"outcome": "outside_policy", "failed": failed} if failed else {"outcome": "within_policy"}
        if v["unslowable"]:
            res["unslowable_requests"] = v["unslowable"]
        return res


RULES = (ConductWithinCertifierPolicy,)
