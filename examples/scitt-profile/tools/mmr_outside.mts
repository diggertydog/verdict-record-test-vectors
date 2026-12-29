// Harness: forestrie @forestrie/merklelog 0.7.1 calculateRoot (canopy a7d2469) recomputes each sebbi.pro Receipt's peak;
// node:crypto verifies the Ed25519 signature over the COSE Sig_structure encoded by cbor-x. No MMR code of ours.
import { calculateRoot } from "/home/clawdbot/ietf-04-scitt/ext/forestrie_canopy/packages/merklelog/src/mmr/algorithms.ts";
import { decode, encode, Tag } from "cbor-x";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
const SEB = "/home/clawdbot/ietf-04-scitt/evidence/sebbi", E2E = "/home/clawdbot/ietf-04-scitt/runs/e2e";
class H { h = createHash("sha256"); reset() { this.h = createHash("sha256"); } update(d: Uint8Array) { this.h.update(d); } async digest() { return new Uint8Array(this.h.digest()); } }
const keys = decode(readFileSync(SEB + "/keys.cbor")); const x = keys[0].get ? keys[0].get(-2) : keys[0][-2];
const pub = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(x)]), format: "der", type: "spki" });
const entries: [string, string][] = [["current-v1", "5a8d5bde5d316b58fa9122eac4e381e004a1b627572e9de07927aff038388e40"], ["unrecognized-v1", "1646be1023320614c9d794dc52074e3a3b5c84d72e2bc6916c5094b5fe04e397"], ["late-correction-v1", "a09b20d38d229a688871e9069485c430fa9c96e8e674b78749dc00cbebe41a7e"], ["late-correction-v2", "090792fcfccc79c63da6844d5fe30c69674f4e474f20e66dfd4a19f9c184803d"]];
for (const [name, eid] of entries) {
  const st = readFileSync(`${E2E}/sebbi-A-${name}.cose`);
  const rc: any = decode(readFileSync(`${SEB}/${eid}.cose`)); const [p, u, , sig] = rc instanceof Tag ? rc.value : rc;
  const um = u instanceof Map ? u : new Map(Object.entries(u).map(([k, v]) => [Number(k), v]));
  const vdp = um.get(396); const proofs = vdp instanceof Map ? vdp.get(-1) : vdp[-1];
  const [idx, path] = decode(proofs[0]);
  const ib = Buffer.alloc(8); ib.writeBigUInt64BE(BigInt(idx));
  const leaf = createHash("sha256").update(Buffer.concat([Buffer.from("\x00sebbi-scitt-entry/1|", "binary"), ib, createHash("sha256").update(st).digest()])).digest();
  const peak = await calculateRoot(new H(), new Uint8Array(leaf), { path: path.map((b: any) => new Uint8Array(b)) } as any, BigInt(idx));
  const tbs = encode(["Signature1", Buffer.from(p), Buffer.alloc(0), Buffer.from(peak)]); // Buffer, not Uint8Array: cbor-x writes a Uint8Array as tag 64
  const ok = verify(null, tbs, pub, Buffer.from(sig));
  const ph: any = decode(p); const vds = ph instanceof Map ? ph.get(395) : ph[395];
  console.log(JSON.stringify({ entry: name, mmr_index: Number(idx), path_len: path.length, vds, signature_over_forestrie_peak: ok }));
}
