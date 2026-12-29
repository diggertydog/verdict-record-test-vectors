#!/usr/bin/env python3
"""Re-run the outside check of this example from a clean checkout.

    pip install "scitt-cose==0.5.0"
    python3 examples/scitt-profile/verify.py

For each of the four published verdict records it runs the scitt-cose CLI (Action State Group) on the Signed
Statement and its Receipt from the scittles run, exactly as scitt-cose's README gives the command. It then runs the
same CLI on the sebbi.pro Receipts of the four first Signed Statements, which it is expected to refuse (vds 3).
This script only decodes base64 files and passes them on; it judges nothing itself. Exit 0 when every result is the
one stated in README.md.
"""
import base64, hashlib, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
VERDICTS = os.path.join(HERE, "..", "..", "scitt-composition", "verdicts")
SUBJECTS = {"current-v1": "current/v1", "unrecognized-v1": "unrecognized/v1",
            "late-correction-v1": "late-correction/v1", "late-correction-v2": "late-correction/v2"}


def b64file(src, tmp, name):
    p = os.path.join(tmp, name)
    with open(p, "wb") as f:
        f.write(base64.b64decode(open(src).read()))
    return p


def cli(args):
    r = subprocess.run([sys.executable, "-I", "-m", "scitt_cose.cli"] + args + ["--json"], capture_output=True, text=True)
    try:
        return r.returncode, json.loads(r.stdout)
    except ValueError:
        return r.returncode, {"raw": (r.stdout + r.stderr)[:300]}


def main():
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        for tag, rel in SUBJECTS.items():
            record = open(os.path.join(VERDICTS, rel + ".record.json"), "rb").read()
            st = b64file(os.path.join(HERE, "statements", tag + ".cose.b64"), tmp, tag + ".statement.cose")
            rc = b64file(os.path.join(HERE, "receipts", tag + ".cose.b64"), tmp, tag + ".receipt.cose")
            code, out = cli(["--statement", st, "--statement-pubkey", os.path.join(HERE, "keys", "writer-sencor.ai.pem"),
                             "--receipt", rc, "--receipt-log-pubkey", os.path.join(HERE, "keys", "scittles-run-service.pem"),
                             "--leaf-entry-hex", hashlib.sha256(record).hexdigest()])
            good = code == 0 and out["statement"]["signature_verified"] is True and out["receipt"]["ok"] is True
            ok &= good
            print("%-20s scittles run: statement %s, receipt %s" % (
                tag, out.get("statement", {}).get("signature_verified"), out.get("receipt", {}).get("ok")))
        for tag, rel in SUBJECTS.items():
            c = json.load(open(os.path.join(VERDICTS, rel + ".container.json")))
            st = os.path.join(tmp, tag + ".sebbi.statement.cose")
            open(st, "wb").write(base64.b64decode(c["statement_b64"]))
            eid = c["registration"]["entry_id"]
            rc = b64file(os.path.join(HERE, "sebbi", eid + ".receipt.cose.b64"), tmp, tag + ".sebbi.receipt.cose")
            code, out = cli(["--statement", st, "--statement-pubkey", os.path.join(HERE, "keys", "writer-sencor.ai.pem"),
                             "--receipt", rc, "--receipt-log-pubkey", os.path.join(HERE, "sebbi", "sebbi-service.pem"),
                             "--leaf-entry-hex", "00" * 32])
            refused = out.get("receipt", {}).get("ok") is False and any(
                "unsupported verifiable data structure" in e for e in out.get("receipt", {}).get("errors", []))
            ok &= refused and out["statement"]["signature_verified"] is True
            print("%-20s sebbi.pro: statement %s, receipt refused for vds: %s" % (
                tag, out.get("statement", {}).get("signature_verified"), refused))
    print("all results as stated" if ok else "A RESULT DIFFERS FROM README.md")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
