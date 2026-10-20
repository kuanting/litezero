// Microbenchmarks for each LiteZero primitive + the full handshake.
//
// Runs `BENCH_TRIALS` iterations of each operation (1/10 of that for the full
// handshake, at most 1000), records mean, stdev, p50, p95, p99, and writes the
// result in JSON and CSV together with the measurement environment (Node,
// OpenSSL, V8, CPU, OS, date, git commit), so a table built from these numbers
// can state where they came from.
//
// The benchmark is NOT seeded: every key, nonce, and ephemeral comes from the
// OS CSPRNG (primitives.ts asserts that key generation never runs under a
// seeded RNG). A repetition therefore reproduces timing distributions, not
// byte-identical traces.
//
// Usage: npm run bench            (BENCH_TRIALS=10000 by default)
//        BENCH_TRIALS=1000 npm run bench

import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  ecdhSharedSecret,
  ephemeralEcdh,
  generateSigningKey,
  hkdf,
  hmacSha256,
  sha256,
  signEcdsa,
  verifyEcdsa,
  randBytes,
} from "../src/crypto/primitives.ts";
import { bchDecode, bchEncode, BCH_K } from "../src/crypto/bch.ts";
import { generatePufSeed, pufEnroll, pufRegenerate } from "../src/crypto/puf.ts";
import { enrollDrone, unsealDroneScalar } from "../src/services/drone.ts";
import { bootstrap, inProcessCloudClient } from "../src/scenarios/bootstrap.ts";
import { runUserHandshake } from "../src/services/user.ts";
import { PUF_MAJORITY_READS, PUF_NOISE_PROB } from "../src/config.ts";
import { writeFileSync, mkdirSync } from "node:fs";
import { execSync } from "node:child_process";
import os from "node:os";

const TRIALS = Number(process.env.BENCH_TRIALS ?? 10000);

interface Stat {
  op: string;
  unit: "us" | "ms";
  mean: number;
  stdev: number;
  p50: number;
  p95: number;
  p99: number;
  n: number;
}

function stats(op: string, samples: number[], unit: "us" | "ms"): Stat {
  const sorted = [...samples].sort((a, b) => a - b);
  const n = sorted.length;
  const mean = sorted.reduce((s, x) => s + x, 0) / n;
  const variance = sorted.reduce((s, x) => s + (x - mean) ** 2, 0) / n;
  const q = (f: number) => sorted[Math.min(n - 1, Math.floor(n * f))];
  return { op, unit, mean, stdev: Math.sqrt(variance), p50: q(0.5), p95: q(0.95), p99: q(0.99), n };
}

function timeUs(body: () => void): number {
  const t0 = process.hrtime.bigint();
  body();
  const t1 = process.hrtime.bigint();
  return Number(t1 - t0) / 1000;
}

function bench(op: string, setup: () => () => void, trials = TRIALS): Stat {
  const body = setup();
  for (let i = 0; i < Math.min(100, trials); i++) body(); // JIT warm-up
  const samples: number[] = [];
  for (let i = 0; i < trials; i++) samples.push(timeUs(body));
  return stats(op, samples, "us");
}

async function benchFullHandshake(): Promise<Stat> {
  const h = await bootstrap();
  const samples: number[] = [];
  const FH_TRIALS = Math.min(TRIALS, 1000);
  for (let i = 0; i < FH_TRIALS; i++) {
    const t0 = process.hrtime.bigint();
    const s = await runUserHandshake({
      identity: h.userIdentity,
      droneId: h.droneId,
      cloud: inProcessCloudClient(h.cloud),
      link: h.connectToDrone(),
    });
    const t1 = process.hrtime.bigint();
    samples.push(Number(t1 - t0) / 1_000_000); // ms
    s.close();
  }
  await h.shutdown();
  return stats("handshake_full", samples, "ms");
}

function environment(): Record<string, unknown> {
  const git = (cmd: string): string => {
    try {
      return execSync(cmd, { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    } catch {
      return "unknown";
    }
  };
  return {
    node: process.version,
    openssl: process.versions.openssl,
    v8: process.versions.v8,
    platform: `${os.platform()} ${os.release()}`,
    arch: os.arch(),
    cpuModel: os.cpus()[0]?.model ?? "unknown",
    cpuCount: os.cpus().length,
    date: new Date().toISOString(),
    gitCommit: git("git rev-parse --short HEAD"),
    gitDirty: git("git status --porcelain") !== "",
    trials: TRIALS,
    pufNoise: PUF_NOISE_PROB,
    pufReads: PUF_MAJORITY_READS,
  };
}

async function main(): Promise<void> {
  const runtime = typeof (globalThis as { Bun?: unknown }).Bun !== "undefined" ? "bun" : "node";
  const env = environment();
  console.log(`[bench] runtime=${runtime} ${env.node} openssl=${env.openssl} cpu=${env.cpuModel} trials=${TRIALS} commit=${env.gitCommit}`);
  const results: Stat[] = [];

  results.push(bench("ecdsa_sign", () => {
    const { privateKey } = generateSigningKey();
    const msg = randBytes(32);
    return () => { signEcdsa(privateKey, msg); };
  }));
  results.push(bench("ecdsa_verify", () => {
    const { privateKey, publicKey } = generateSigningKey();
    const msg = randBytes(32);
    const sig = signEcdsa(privateKey, msg);
    return () => { verifyEcdsa(publicKey, msg, sig); };
  }));
  results.push(bench("ecdh_keygen", () => () => { ephemeralEcdh(); }));
  results.push(bench("ecdh_ka", () => {
    const a = ephemeralEcdh();
    const b = ephemeralEcdh();
    return () => { ecdhSharedSecret(a, b.pub); };
  }));
  results.push(bench("sha256_512B", () => { const m = randBytes(512); return () => { sha256(m); }; }));
  results.push(bench("hmac_sha256_40B", () => { const k = randBytes(32); const m = randBytes(40); return () => { hmacSha256(k, m); }; }));
  results.push(bench("hkdf_64B", () => {
    const ikm = randBytes(64); const salt = randBytes(32); const info = randBytes(50);
    return () => { hkdf(ikm, salt, info, 64); };
  }));
  results.push(bench("hkdf_32B_nosalt", () => {
    const ikm = randBytes(32);
    return () => { hkdf(ikm, Buffer.alloc(0), "litezero/v1/u2d", 32); };
  }));
  for (const size of [16, 64, 1024]) {
    const label = size === 1024 ? "1KB" : `${size}B`;
    results.push(bench(`aes_gcm_seal_${label}`, () => {
      const key = randBytes(32); const pt = randBytes(size); const aad = randBytes(32);
      return () => { aesGcmEncrypt(key, pt, aad); };
    }));
    results.push(bench(`aes_gcm_open_${label}`, () => {
      const key = randBytes(32); const pt = randBytes(size); const aad = randBytes(32);
      const ct = aesGcmEncrypt(key, pt, aad);
      return () => { aesGcmDecrypt(key, ct, aad); };
    }));
  }
  results.push(bench("bch_decode_block_30err", () => {
    const msg = new Uint8Array(BCH_K);
    for (let i = 0; i < BCH_K; i++) msg[i] = randBytes(1)[0] & 1;
    const cw = bchEncode(msg);
    const noisy = new Uint8Array(cw);
    const pos = new Set<number>();
    while (pos.size < 30) pos.add(randBytes(2).readUInt16BE(0) % 511);
    for (const p of pos) noisy[p] ^= 1;
    return () => { bchDecode(noisy); };
  }, Math.min(TRIALS, 2000)));
  results.push(bench("puf_regenerate_sw", () => {
    const seed = generatePufSeed("bench");
    const { kek, helper } = pufEnroll(seed);
    kek.fill(0);
    return () => { pufRegenerate(seed, helper).fill(0); };
  }, Math.min(TRIALS, 2000)));
  results.push(bench("unseal_dD_two_level", () => {
    const seed = generatePufSeed("bench");
    const { sealed, helper } = enrollDrone(seed, "bench");
    return () => { unsealDroneScalar(seed, helper, sealed, "bench").fill(0); };
  }, Math.min(TRIALS, 2000)));
  results.push(await benchFullHandshake());

  for (const r of results) {
    const u = r.unit;
    console.log(
      `  ${r.op.padEnd(24)} mean=${r.mean.toFixed(2)}${u}  sd=${r.stdev.toFixed(2)}${u}  ` +
        `p50=${r.p50.toFixed(2)}${u}  p95=${r.p95.toFixed(2)}${u}  p99=${r.p99.toFixed(2)}${u}  n=${r.n}`,
    );
  }

  mkdirSync("out", { recursive: true });
  writeFileSync(`out/bench-${runtime}.json`, JSON.stringify({ runtime, environment: env, results }, null, 2));
  const csv =
    `# ${JSON.stringify(env)}\nruntime,op,unit,mean,stdev,p50,p95,p99,n\n` +
    results.map((r) => `${runtime},${r.op},${r.unit},${r.mean},${r.stdev},${r.p50},${r.p95},${r.p99},${r.n}`).join("\n") + "\n";
  writeFileSync(`out/bench-${runtime}.csv`, csv);
  console.log(`[bench] wrote out/bench-${runtime}.json and .csv`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
