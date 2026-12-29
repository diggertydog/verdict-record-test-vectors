"""at-least, release 1.0.0: a released implementation of urn:example:verdict-record:rule:at-least (test-only).

This file is the whole source of the release; its SHA-256 is the digest a rule name binds (-04 Section 1.3).
It reads each input as the exact integer written, as the rule's specification states, and gives "pass" when
value >= min, else "fail".
"""


def at_least(value, minimum):
    return "pass" if value >= minimum else "fail"
