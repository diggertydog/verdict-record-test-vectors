"""Held by the checker: a released implementation of the test-only rule at-least, bound by its rule name.

-04 Section 1.3: "Where a rule is software, a re-run depends on the implementation as well as the specification. A
rule name can then also bind a released implementation, for example a release tag and the SHA-256 digest of its source
archive. A checker then holds an implementation under that name only if the implementation it holds has that digest.
The checker's report names which of the two it ran."

The name is the rule's name, the release tag and the digest of the release's source (held/impl/at_least-1.0.0.py):

    urn:example:verdict-record:rule:at-least;impl=1.0.0;sha256=<SHA-256 of that file>

This module computes the digest from the bytes it holds and registers the rule under that one name only. A record
whose rule name binds another digest names a build this checker does not hold: step 3 is NOT RUN (g53). The same
pattern is used, with a digest over a list of source files, by the held modules of two outside sets of records:
gon-foundation/verifier interop/verdict-record-03 and stafordtituss/amep interop/verdict-record (an02).
"""
import hashlib
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
TAG = "1.0.0"
SOURCE_PATH = os.path.join(HERE, "impl", "at_least-1.0.0.py")
SOURCE_SHA256 = hashlib.sha256(open(SOURCE_PATH, "rb").read()).hexdigest()
BASE = "urn:example:verdict-record:rule:at-least"

SOURCE = {"implementation": "held/impl/at_least-1.0.0.py", "tag": TAG, "sha256": SOURCE_SHA256,
          "specification": "README.md of this repository, section Test-only rules (at-least)"}

_spec = importlib.util.spec_from_file_location("at_least_1_0_0", SOURCE_PATH)
_impl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_impl)


class AtLeastRelease:
    NAME = "%s;impl=%s;sha256=%s" % (BASE, TAG, SOURCE_SHA256)
    RAN = "implementation"
    IMPLEMENTATION = {"tag": TAG, "source_sha256": SOURCE_SHA256, "source": "held/impl/at_least-1.0.0.py"}

    @staticmethod
    def input_problems(values, names):
        if names != ["min", "value"]:
            return ["the rule's inputs are exactly value and min"]
        return ["input %s is not an integer" % n for n in names
                if n in values and not (isinstance(values[n], int) and not isinstance(values[n], bool))]

    @staticmethod
    def rerun(values, ctx):
        return _impl.at_least(values["value"], values["min"])


RULES = (AtLeastRelease,)
