"""A test implementation with its limit written in the code: 150.00 EUR, in cents."""
LIMIT = 15000


def decide(amount_minor):
    return "allowed" if amount_minor <= LIMIT else "refused: over the limit"
