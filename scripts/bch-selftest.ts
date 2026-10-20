// Self-test and micro-benchmark for the dependency-free BCH[511,259,30]
// encoder/decoder in src/crypto/bch.ts.
//
//   node --experimental-transform-types --no-warnings scripts/bch-selftest.ts
//
// Runs bchSelfTest(50) (round trips with 0, t and t+1 injected errors),
// then times 1000 decodes of codewords carrying exactly t = 30 random bit
// errors and prints the mean and p99 decode latency.  The random source is
// a small seeded xorshift generator so the run is reproducible; pass a
// different seed as the first argument to vary it.

import {
  BCH_GENERATOR,
  BCH_K,
  BCH_N,
  BCH_T,
  bchDecode,
  bchEncode,
  bchSelfTest,
} from "../src/crypto/bch.ts";

/** xorshift32 -> float in [0, 1). Deterministic; not for key material. */
function makeRng(seed: number): () => number {
  let s = seed >>> 0 || 0x9e3779b9;
  return () => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return s / 0x100000000;
  };
}

const seed = process.argv[2] !== undefined ? Number.parseInt(process.argv[2], 10) : 0x4c5a0511;
const rng = makeRng(seed);

const SELFTEST_TRIALS = 50;
const BENCH_DECODES = 1000;
const WARMUP_DECODES = 200;

bchSelfTest(SELFTEST_TRIALS, rng);

// Pre-build the benchmark inputs so neither the RNG nor the encoder is timed.
const idx = new Uint16Array(BCH_N);
function corruptedCodeword(): Uint8Array {
  const msg = new Uint8Array(BCH_K);
  for (let i = 0; i < BCH_K; i++) msg[i] = rng() < 0.5 ? 0 : 1;
  const cw = bchEncode(msg);
  for (let i = 0; i < BCH_N; i++) idx[i] = i;
  for (let i = 0; i < BCH_T; i++) {
    const j = i + Math.min(BCH_N - 1 - i, Math.floor(rng() * (BCH_N - i)));
    const tmp = idx[i];
    idx[i] = idx[j];
    idx[j] = tmp;
    cw[idx[i]] ^= 1;
  }
  return cw;
}
const inputs: Uint8Array[] = [];
for (let i = 0; i < BENCH_DECODES; i++) inputs.push(corruptedCodeword());

for (let i = 0; i < WARMUP_DECODES; i++) bchDecode(inputs[i % inputs.length]);

const samplesMs = new Float64Array(BENCH_DECODES);
let checksum = 0;
for (let i = 0; i < BENCH_DECODES; i++) {
  const t0 = process.hrtime.bigint();
  const res = bchDecode(inputs[i]);
  const t1 = process.hrtime.bigint();
  samplesMs[i] = Number(t1 - t0) / 1e6;
  if (res.errors !== BCH_T) throw new Error(`bench: decode ${i} corrected ${res.errors} != ${BCH_T}`);
  checksum ^= res.message[0];
}
void checksum;

const sorted = Float64Array.from(samplesMs).sort();
let sum = 0;
for (const v of sorted) sum += v;
const mean = sum / sorted.length;
const p99 = sorted[Math.min(sorted.length - 1, Math.ceil(0.99 * sorted.length) - 1)];

console.log(
  `bch[${BCH_N},${BCH_K},${BCH_T}]: selftest ok; decode mean ${mean.toFixed(3)} ms, p99 ${p99.toFixed(3)} ms` +
    ` (deg g = ${BCH_GENERATOR.length - 1}, ${SELFTEST_TRIALS} trials, ${BENCH_DECODES} timed decodes, seed ${seed})`,
);
