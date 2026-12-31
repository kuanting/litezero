// Times one authorized handshake cut at its message boundaries, with the
// primitives of the reference implementation. The six stages are the ones of
// tools/on-target/lz_bench.c (st1..st6): cryptographic work only, on inputs
// prepared in advance; no PUF regeneration, parsing, policy, or transport.
//
// Usage: node --experimental-transform-types --no-warnings scripts/bench-stages.ts [--n 1000] [--warmup 100]
// Writes out/bench-stages.json.

import { mkdirSync, writeFileSync } from "node:fs";
import { execSync } from "node:child_process";
import { cpus } from "node:os";
import {
  aesGcmDecrypt, aesGcmEncrypt, assertValidP384Point, ecdhComputeRaw, ecdhKeygenRaw,
  generateSigningKey, randBytes, sha384, signEcdsa, timingSafeEqual, verifyEcdsa,
} from "../src/crypto/primitives.ts";
import { deriveSessionKeys, macWithLabel, transcriptHash } from "../src/protocol/litezero.ts";

const arg = (k: string, d: number) => { const i = process.argv.indexOf(`--${k}`); return i >= 0 ? Number(process.argv[i + 1]) : d; };
const n = arg("n", 1000), warmup = arg("warmup", 100);

const signer = generateSigningKey();
const token = randBytes(310), reqBytes = randBytes(80), aad = randBytes(32); // 310 B: canonical token of the fixture run
const digest = sha384(reqBytes);
const tokenSig = signEcdsa(signer.privateKey, token), digestSig = signEcdsa(signer.privateKey, digest);
const stat = ecdhKeygenRaw(), peer = ecdhKeygenRaw();
const statPub = stat.getPublicKey(), peerPub = peer.getPublicKey();
const nU = randBytes(16), nD = randBytes(16);
const kek = randBytes(32), kw = randBytes(32), scalar = randBytes(48);
const rKw = aesGcmEncrypt(kek, kw, aad), rD = aesGcmEncrypt(kw, scalar, aad);
const tr = () => transcriptHash({ tokenBytes: token, cloudSig: tokenSig, userPub: peerPub, nonceU: nU, userSig: digestSig, dronePub: statPub, nonceD: nD });
const km0 = randBytes(48), tr0 = tr(), tauU0 = macWithLabel(km0, tr0, "user");
const must = (ok: boolean) => { if (!ok) throw new Error("stage self-check failed"); };

const stages: Array<[string, () => void]> = [
  ["st1_user_request", () => { ecdhKeygenRaw(); signEcdsa(signer.privateKey, sha384(reqBytes)); }],
  ["st2_cloud", () => { must(verifyEcdsa(signer.publicKey, sha384(reqBytes), digestSig)); signEcdsa(signer.privateKey, token); }],
  ["st3_user_hello", () => { must(verifyEcdsa(signer.publicKey, token, tokenSig)); signEcdsa(signer.privateKey, sha384(reqBytes)); }],
  ["st4_drone_hello", () => {
    must(verifyEcdsa(signer.publicKey, token, tokenSig)); must(verifyEcdsa(signer.publicKey, digest, digestSig));
    assertValidP384Point(peerPub);
    const k = aesGcmDecrypt(kek, rKw, aad); const d = aesGcmDecrypt(k, rD, aad);
    const e = ecdhKeygenRaw();
    const z = Buffer.concat([ecdhComputeRaw(e, peerPub), ecdhComputeRaw(stat, peerPub)]);
    const t = tr(); const s = deriveSessionKeys(z, nU, nD, t); macWithLabel(s.km, t, "drone");
    k.fill(0); d.fill(0); z.fill(0);
  }],
  ["st5_user_finish", () => {
    assertValidP384Point(statPub);
    const z = Buffer.concat([ecdhComputeRaw(peer, statPub), ecdhComputeRaw(peer, statPub)]);
    const t = tr(); const s = deriveSessionKeys(z, nU, nD, t);
    const m = macWithLabel(s.km, t, "drone"); must(timingSafeEqual(m, Buffer.from(m))); macWithLabel(s.km, t, "user");
    z.fill(0);
  }],
  ["st6_drone_ack", () => { must(timingSafeEqual(macWithLabel(km0, tr0, "user"), tauU0)); }],
];

const results = stages.map(([op, fn]) => {
  for (let i = 0; i < warmup; i++) fn();
  const x: number[] = [];
  for (let i = 0; i < n; i++) { const t0 = process.hrtime.bigint(); fn(); x.push(Number(process.hrtime.bigint() - t0) / 1e6); }
  x.sort((a, b) => a - b);
  const mean = x.reduce((a, b) => a + b, 0) / n;
  const sd = Math.sqrt(x.reduce((a, b) => a + (b - mean) ** 2, 0) / (n - 1));
  return { op, n, mean_ms: mean, sd_ms: sd, p50_ms: x[Math.floor(n / 2)], p99_ms: x[Math.floor(n * 0.99)] };
});
const git = (c: string) => { try { return execSync(c, { encoding: "utf8" }).trim(); } catch { return "n/a"; } };
const out = { date: new Date().toISOString(), node: process.version, openssl: process.versions.openssl, cpu: cpus()[0]?.model, commit: git("git rev-parse HEAD"), warmup, results, sum_mean_ms: results.reduce((a, r) => a + r.mean_ms, 0) };
mkdirSync("out", { recursive: true });
writeFileSync("out/bench-stages.json", JSON.stringify(out, null, 2));
for (const r of results) console.log(`${r.op.padEnd(18)} mean ${r.mean_ms.toFixed(3)} ms  sd ${r.sd_ms.toFixed(3)}  p50 ${r.p50_ms.toFixed(3)}  p99 ${r.p99_ms.toFixed(3)}`);
console.log(`sum of means ${out.sum_mean_ms.toFixed(3)} ms (node ${out.node}, OpenSSL ${out.openssl})`);
