"""Runs scitt-cose 0.5.0 (github.com/action-state-group/scitt-cose, tag v0.5.0) on the four sebbi.pro Receipts of
28 Nov 2026, with the published Signed Statements, the writer's key and the service's key. Prints scitt-cose's own
JSON output, unchanged, one object per subject, each after a line naming the subject and the exact command.

    python3 check_receipts_scitt_cose.py          (scitt-cose and cbor2<6 installed in that Python)

The leaf entry is the one sebbi.pro publishes in its spec:
SHA-256( 0x00 || "sebbi-scitt-entry/1|" || mmr_index as 8 bytes big-endian || SHA-256(statement) ).
"""
import base64
import hashlib
import os
import subprocess
import sys
import tempfile

import cbor2

HERE = os.path.dirname(os.path.abspath(__file__))
UP = os.path.dirname(HERE)
with tempfile.TemporaryDirectory() as tmp:
    for n in ("current-v1", "unrecognized-v1", "late-correction-v1", "late-correction-v2"):
        st = base64.b64decode(open(os.path.join(UP, "statements", n + ".cose.b64")).read())
        rc = base64.b64decode(open(os.path.join(HERE, "receipts", n + ".receipt.cose.b64")).read())
        sp, rp = os.path.join(tmp, n + ".cose"), os.path.join(tmp, n + ".receipt.cose")
        open(sp, "wb").write(st)
        open(rp, "wb").write(rc)
        idx = cbor2.loads(cbor2.loads(rc).value[1][396][-1][0])[0]
        leaf = hashlib.sha256(b"\x00sebbi-scitt-entry/1|" + idx.to_bytes(8, "big") + hashlib.sha256(st).digest()).hexdigest()
        cmd = [sys.executable, "-I", "-m", "scitt_cose.cli", "--statement", sp,
               "--statement-pubkey", os.path.join(UP, "keys", "writer-sencor.ai.pem"), "--receipt", rp,
               "--receipt-log-pubkey", os.path.join(UP, "sebbi", "sebbi-service.pem"), "--leaf-entry-hex", leaf, "--json"]
        print("# %s: scitt_cose.cli --statement %s.cose --statement-pubkey keys/writer-sencor.ai.pem --receipt %s.receipt.cose "
              "--receipt-log-pubkey sebbi/sebbi-service.pem --leaf-entry-hex %s --json" % (n, n, n, leaf), flush=True)
        r = subprocess.run(cmd, capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        print("# exit %d" % r.returncode, flush=True)
