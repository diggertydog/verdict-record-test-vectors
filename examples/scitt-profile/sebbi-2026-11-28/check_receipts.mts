// Checks the four sebbi.pro Receipts of 28 Nov 2026 against the Signed Statements they register.
// The MMR peak is recomputed by forestrie's own code: @forestrie/merklelog 0.7.1 calculateRoot (canopy a7d2469).
// node:crypto verifies the service's Ed25519 signature over the COSE Sig_structure, with the peak as the detached
// payload. No MMR code of the record's author runs here. The leaf rule is the one sebbi.pro publishes in its spec:
// SHA-256( 0x00 || "sebbi-scitt-entry/1|" || mmr_index as 8 bytes big-endian || SHA-256(statement) ).
//
// Run (Node 22, tsx, cbor-x; FORESTRIE_CANOPY = a checkout of github.com/forestrie/canopy at a7d2469):
//   FORESTRIE_CANOPY=/path/to/canopy npx tsx check_receipts.mts
// (SEBBI_DIR, optional: this directory, when the script is run from a copy beside its node_modules.)
// Prints one JSON line per check. Three controls run after the four entries, and each must come out false.
import { decode, encode, Tag } from "cbor-x";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = process.env.SEBBI_DIR ?? dirname(fileURLToPath(import.meta.url));
const { calculateRoot } = await import(join(process.env.FORESTRIE_CANOPY!, "packages/merklelog/src/mmr/algorithms.ts"));
const b64 = (p: string) => Buffer.from(readFileSync(p, "utf8").trim(), "base64");
class H { h = createHash("sha256"); reset() { this.h = createHash("sha256"); } update(d: Uint8Array) { this.h.update(d); } async digest() { return new Uint8Array(this.h.digest()); } }

const keys: any = decode(b64(join(HERE, "scitt-keys.cbor.b64")));
const k0 = keys[0];
const x = k0.get ? k0.get(-2) : k0[-2];
const pub = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(x)]), format: "der", type: "spki" });

async function one(name: string, st: Buffer, rcBytes: Buffer, key = pub) {
  const rc: any = decode(rcBytes);
  const [p, u, , sig] = rc instanceof Tag ? rc.value : rc;
  const um = u instanceof Map ? u : new Map(Object.entries(u).map(([k, v]) => [Number(k), v]));
  const vdp = um.get(396);
  const proofs = vdp instanceof Map ? vdp.get(-1) : vdp[-1];
  const [idx, path] = decode(proofs[0]);
  const ib = Buffer.alloc(8); ib.writeBigUInt64BE(BigInt(idx));
  const leaf = createHash("sha256").update(Buffer.concat([Buffer.from("\x00sebbi-scitt-entry/1|", "binary"), ib, createHash("sha256").update(st).digest()])).digest();
  const peak = await calculateRoot(new H(), new Uint8Array(leaf), { path: path.map((b: any) => new Uint8Array(b)) } as any, BigInt(idx));
  // Buffer, not Uint8Array: cbor-x writes a Uint8Array as CBOR tag 64, not as a byte string.
  const tbs = encode(["Signature1", Buffer.from(p), Buffer.alloc(0), Buffer.from(peak)]);
  const ok = verify(null, tbs, key, Buffer.from(sig));
  const ph: any = decode(p);
  const g = (m: any, k: number) => (m instanceof Map ? m.get(k) : m[k]);
  const cwt = g(ph, 15);
  const cwtKeys = cwt ? [...(cwt instanceof Map ? cwt.keys() : Object.keys(cwt))].map(Number) : [];
  return {
    check: name, statement_sha256: createHash("sha256").update(st).digest("hex"), mmr_index: Number(idx),
    path_len: path.length, alg: g(ph, 1), vds: g(ph, 395), receipt_kid_hex: Buffer.from(g(ph, 4) ?? []).toString("hex"),
    cwt_claim_labels: cwtKeys, signed_time_in_receipt: cwtKeys.includes(6),
    signature_over_forestrie_peak: ok,
  };
}

const NAMES = ["current-v1", "unrecognized-v1", "late-correction-v1", "late-correction-v2"];
const ST = (n: string) => b64(join(HERE, "..", "statements", n + ".cose.b64"));
const RC = (n: string) => b64(join(HERE, "receipts", n + ".receipt.cose.b64"));
for (const n of NAMES) console.log(JSON.stringify(await one(n, ST(n), RC(n))));

// Controls: each must give signature_over_forestrie_peak false.
const flipped = Buffer.from(ST("current-v1")); flipped[flipped.length - 10] ^= 0x01;
console.log(JSON.stringify(await one("control: current-v1 statement with one byte flipped", flipped, RC("current-v1"))));
console.log(JSON.stringify(await one("control: current-v1 statement against the unrecognized-v1 receipt", ST("current-v1"), RC("unrecognized-v1"))));
const other = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.alloc(32, 7)]), format: "der", type: "spki" });
console.log(JSON.stringify(await one("control: current-v1 with a key that is not the service's", ST("current-v1"), RC("current-v1"), other)));
