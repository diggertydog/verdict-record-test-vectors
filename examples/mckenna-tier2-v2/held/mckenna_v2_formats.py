"""Held by the checker for this example only: format rules for four statement types of
draft-mckenna-webbotauth-collection-attestation-03, which defines no encoding (its open question 3).
These are OUR test readings, not the author's. Each item is a JSON object with a random salt of at least 128 bits,
and names sites only by a keyed site reference ("ksr:" + hex). An item that carries a plain site, collector or
recipient name is not relied on (her Section 6.2.1 and R1)."""
import json, re

SOURCE = {"url": "https://www.ietf.org/archive/id/draft-mckenna-webbotauth-collection-attestation-03.txt",
          "note": "test readings for the Tier 2 example, version 2; the draft defines no encoding"}
KSR = re.compile(r"^ksr:[0-9a-f]{32,}$")


def _parses(b, required):
    # -04 Section 4.3: an item that does not parse by its format's rules FAILs step 2; one that parses and does not verify leaves it NOT RUN. Parsing is: a JSON object with the format's required members.
    try:
        d = json.loads(b)
    except ValueError:
        return False
    return isinstance(d, dict) and all(m in d for m in required)


def _common(b, required):
    try:
        d = json.loads(b)
    except ValueError:
        return False, "not JSON", None
    if not isinstance(d, dict):
        return False, "not a JSON object", None
    missing = [m for m in required if m not in d]
    if missing:
        return False, "missing " + ",".join(missing), None
    if not (isinstance(d.get("salt"), str) and re.fullmatch(r"[0-9a-f]{32,}", d["salt"])):
        return False, "no salt of 128 bits or more", None
    if "site_ref" in d and not (isinstance(d["site_ref"], str) and KSR.match(d["site_ref"])):
        return False, "site named other than by a keyed site reference", None
    if any(k in d for k in ("site", "site_name", "host", "url", "collector", "recipient")):
        return False, "carries a plain site, collector or recipient name", None
    return True, None, None


class ConductStatement:
    NAME = "urn:example:mckenna:conduct-statement:v2"
    check_item = staticmethod(lambda b, ctx: _common(b, ["site_ref", "interval", "ceiling_rpm", "peak_rpm",
        "max_concurrency", "robots_followed", "overload_events", "unslowable_requests", "salt"]))
    parses = staticmethod(lambda b, ctx: _parses(b, ["site_ref", "interval", "ceiling_rpm", "peak_rpm",
        "max_concurrency", "robots_followed", "overload_events", "unslowable_requests", "salt"]))


class SiteCorroboration:
    NAME = "urn:example:mckenna:site-corroboration:v2"
    check_item = staticmethod(lambda b, ctx: _common(b, ["site_ref", "interval", "observed_peak_rpm", "salt"]))
    parses = staticmethod(lambda b, ctx: _parses(b, ["site_ref", "interval", "observed_peak_rpm", "salt"]))


class IntermediaryWitness:
    NAME = "urn:example:mckenna:intermediary-witness:v2"
    check_item = staticmethod(lambda b, ctx: _common(b, ["site_ref", "interval", "observed_peak_rpm", "sees", "salt"]))
    parses = staticmethod(lambda b, ctx: _parses(b, ["site_ref", "interval", "observed_peak_rpm", "sees", "salt"]))


class CertifierPolicy:
    NAME = "urn:example:mckenna:certifier-policy:v2"
    check_item = staticmethod(lambda b, ctx: _common(b, ["max_ceiling_rpm", "require_robots_followed",
        "corroboration_tolerance_pct", "reaction_time_s", "salt"]))
    parses = staticmethod(lambda b, ctx: _parses(b, ["max_ceiling_rpm", "require_robots_followed",
        "corroboration_tolerance_pct", "reaction_time_s", "salt"]))


FORMATS = (ConductStatement, SiteCorroboration, IntermediaryWitness, CertifierPolicy)
