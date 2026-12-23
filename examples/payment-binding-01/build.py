"""Build the cases of this folder (22 Dec 2026). Each expected answer is written here by hand from the
sentences of draft-wright-payment-verdict-intent-01 in decided_by. The answers and salts go to a reveal file outside
this repository; the cases carry commitments (tools/answer_seal.py, method vectors-answer-commitment/1).

    python3 build.py <reveal file outside this repository>
"""
import base64
import hashlib
import json
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import answer_seal as S  # noqa: E402

C = S.canonical
base = json.load(open(os.path.join(ROOT, "g91-not-checked-empty.json"), encoding="utf-8"))
REQUEST = {"amount": "1000", "currency": "EUR", "recipient": "payee.example", "deadline": "2026-11-02T00:00:00.000000Z"}
OTHER = dict(REQUEST, amount="9000")
sha = lambda o: hashlib.sha256(C(o)).hexdigest()
CH = {"id": "ch-0001", "realm": "shop.example",
      "request": base64.urlsafe_b64encode(C(REQUEST)).decode().rstrip("=")}
LOOSE = json.dumps(REQUEST, sort_keys=True).encode()
GOOD = {"id": "ch-0001", "realm": "shop.example", "request_sha256": sha(REQUEST)}
MEM = "It is an object with exactly the members id, realm and request_sha256."
NEVER = "A record with another digest is not a record for this challenge, so the method never settles on it (item 5 of Section 3.8)."
without = {k: v for k, v in GOOD.items() if k != "request_sha256"}
CASES = [
    ("b01-same-request", "The record names the id, the realm and the digest of the request: item 5 holds.", GOOD, True, MEM),
    ("b02-another-request", "The id and the realm are those of the challenge. The digest is that of a request with another "
     "amount: item 5 does not hold.", dict(GOOD, request_sha256=sha(OTHER)), False, NEVER),
    ("b03-no-digest", "The object has only id and realm, as in -00: item 5 does not hold.", without, False, MEM),
    ("b04-uppercase-digest", "The digest is written in uppercase: item 5 does not hold.",
     dict(GOOD, request_sha256=GOOD["request_sha256"].upper()), False,
     "The digest is written as 64 lowercase hexadecimal digits."),
    ("b05-another-member", "The object has a fourth member: item 5 does not hold.", dict(GOOD, method="card"), False, MEM),
    ("b06-another-id", "The digest is that of the request. The id is that of another challenge: item 5 does not hold.",
     dict(GOOD, id="ch-0002"), False, "its body.payment_challenge equals the object that Section 3.7 states, as a JSON value."),
    ("b07-no-object", "The body has no member payment_challenge: item 5 does not hold.", None, False,
     "The record's body MUST carry a member named payment_challenge."),
    ("b08-record-05", "The record of b01, written to -05. A checker that also implements -05 releases it. Its v is "
     "not that of -06: item 5 does not hold.", GOOD, False, "The record's v is \"verdict-record/2\""),
    ("b09-request-not-canonical", "The request parameter carries JSON with spaces, and the record names the digest of those "
     "bytes: item 5 does not hold.", dict(GOOD, request_sha256=hashlib.sha256(LOOSE).hexdigest()), False,
     "Where the parameter does not carry such bytes, no record meets item 5"),
]


def main(out):
    out = os.path.abspath(out)
    if out.startswith(ROOT + os.sep):
        sys.exit("the reveal file must be outside this repository")
    rev = {}
    for name, desc, obj, holds, by in CASES:
        r = json.loads(base64.b64decode(base["record_b64"]))
        if obj is not None:
            r["body"]["payment_challenge"] = obj
        old = name.startswith("b08")
        if old:
            r["v"] = "verdict-record/1"
            del r["not_checked"]
        b, f, a, salt = C(r), ["state", "item_5_holds"], {"state": "released", "item_5_holds": holds}, secrets.token_hex(32)
        v = {"name": name, "section": "draft-wright-payment-verdict-intent-01 Sections 3.7 and 3.8", "description": desc,
             "challenge": CH if not name.startswith("b09") else
             dict(CH, request=base64.urlsafe_b64encode(LOOSE).decode().rstrip("=")), "record_b64": base64.b64encode(b).decode(), "record_sha256": hashlib.sha256(b).hexdigest(),
             **({"revisions_held": ["verdict-record/1"]} if old else {}),
             "evidence_items": base["evidence_items"], "upper_time_bound": base["upper_time_bound"], "policy": base["policy"],
             "answer_commitment": {"method": S.METHOD, "fields": f, "sha256": S.commitment(name, f, a, salt)},
             "decided_by": by}
        with open(os.path.join(HERE, "cases", name + ".json"), "w", encoding="utf-8") as h:
            h.write(json.dumps(v, indent=1, ensure_ascii=False) + "\n")
        rev[name] = {"answer": a, "salt": salt}
    with os.fdopen(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as h:
        json.dump({"v": S.METHOD, "cases": rev}, h, indent=1, sort_keys=True)
    print("built", len(CASES))


if __name__ == "__main__":
    main(sys.argv[1])
