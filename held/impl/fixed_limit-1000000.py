"""A test implementation with its limit written in the code: 1,000,000.00 EUR, in cents."""
LIMIT = 100000000


def decide(amount_minor):
    return "allowed" if amount_minor <= LIMIT else "refused: over the limit"
