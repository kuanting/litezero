// Characterize the simulated PUF + fuzzy extractor.
//
// Produces the numbers behind the paper's PUF table:
//   * inter-device uniqueness (fractional Hamming distance between devices),
//   * intra-device reliability (raw and after majority voting) vs noise,
//   * false-rejection rate (FRR) of the whole regeneration path vs noise and
//     voting depth, both analytic (exact binomial tails over the BCH budget)
//     and Monte Carlo (with a Wilson 95 % upper bound),
//   * helper-data leakage and residual-entropy budget,
//   * regeneration cost (reads + 3 BCH decodes) and corrected errors.
//
// Usage: npm run puf:characterize [-- --quick] [--trials N] [--devices N] [--seed HEX]
// Output: out/puf-characterization.{json,csv,tex}

import { mkdirSync, writeFileSync } from "node:fs";
import { setSeed, clearSeed } from "../src/crypto/rng.ts";
import {
  cleanResponse,
  generatePufSeed,
  pufEnroll,
  pufRegenerateDetailed,
  stableRead,
} from "../src/crypto/puf.ts";
import { PUF_ECC, PUF_RESPONSE_BITS, PUF_NOISE_PROB, PUF_MAJORITY_READS } from "../src/config.ts";
import { randomBytes } from "../src/crypto/rng.ts";

const args = process.argv.slice(2);
const flag = (n: string): boolean => args.includes(n);
const opt = (n: string, d: string): string => {
  const i = args.indexOf(n);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : d;
};
const QUICK = flag("--quick");
const TRIALS = Number(opt("--trials", QUICK ? "100" : "1000"));
const DEVICES = Number(opt("--devices", QUICK ? "16" : "64"));
const SEED = opt("--seed", "c0ffee");
const P_GRID = [0, 0.01, 0.02, 0.03, 0.04, 0.05, 0.06, 0.08, 0.1, 0.12, 0.15];
const R_GRID = [1, 3, 7, 15];
const { n, k, t, blocks } = PUF_ECC;

/* ------------------------------ analytic ------------------------------ */

/** P[Bin(N, p) >= m] via iterative pmf (sums from the tail side, no 1-x cancellation). */
function binomTailAtLeast(N: number, p: number, m: number): number {
  if (p <= 0) return m <= 0 ? 1 : 0;
  if (p >= 1) return m <= N ? 1 : 0;
  // pmf(x) iteratively from x = 0; sum pmf for x >= m directly.
  let pmf = Math.pow(1 - p, N);
  let acc = m <= 0 ? pmf : 0;
  for (let x = 0; x < N; x++) {
    pmf = (pmf * (N - x) * p) / ((x + 1) * (1 - p));
    if (x + 1 >= m) acc += pmf;
  }
  return Math.min(1, acc);
}
/** Effective per-bit error after R-read majority voting. */
function pEff(R: number, p: number): number {
  return R === 1 ? p : binomTailAtLeast(R, p, Math.floor(R / 2) + 1);
}
/** FRR of one regeneration: any of the `blocks` blocks has > t errors. */
function frrAnalytic(R: number, p: number): number {
  const pb = binomTailAtLeast(n, pEff(R, p), t + 1);
  return 1 - Math.pow(1 - pb, blocks);
}
function wilsonUpper(kFail: number, nTrials: number, z = 1.96): number {
  if (nTrials === 0) return 1;
  const ph = kFail / nTrials;
  const denom = 1 + (z * z) / nTrials;
  const centre = ph + (z * z) / (2 * nTrials);
  const half = z * Math.sqrt((ph * (1 - ph)) / nTrials + (z * z) / (4 * nTrials * nTrials));
  return Math.min(1, (centre + half) / denom);
}

/* ------------------------------ empirical ----------------------------- */

function hd(a: Uint8Array, b: Uint8Array): number {
  let d = 0;
  for (let i = 0; i < a.length; i++) d += a[i] ^ b[i];
  return d;
}
function meanSd(xs: number[]): { mean: number; sd: number } {
  const mean = xs.reduce((s, x) => s + x, 0) / xs.length;
  const sd = Math.sqrt(xs.reduce((s, x) => s + (x - mean) ** 2, 0) / xs.length);
  return { mean, sd };
}

function main(): void {
  setSeed(SEED);
  const t0 = Date.now();
  // --- inter-device uniqueness ---
  const challenge = randomBytes(16);
  const devices = Array.from({ length: DEVICES }, (_, i) => generatePufSeed(`dev-${i}`));
  const responses = devices.map((d) => cleanResponse(d, challenge));
  const inter: number[] = [];
  for (let i = 0; i < DEVICES; i++)
    for (let j = i + 1; j < DEVICES; j++) inter.push(hd(responses[i], responses[j]) / PUF_RESPONSE_BITS);
  const interStats = meanSd(inter);

  // --- intra-device reliability vs noise (raw and after voting) ---
  const dev = devices[0];
  const clean = responses[0];
  const intra = P_GRID.map((p) => {
    const raw: number[] = [];
    const voted: number[] = [];
    const reps = QUICK ? 20 : 100;
    for (let i = 0; i < reps; i++) {
      raw.push(hd(clean, stableRead(dev, challenge, { noiseProb: p, reads: 1 })) / PUF_RESPONSE_BITS);
      voted.push(hd(clean, stableRead(dev, challenge, { noiseProb: p, reads: PUF_MAJORITY_READS })) / PUF_RESPONSE_BITS);
    }
    return { p, raw: meanSd(raw), voted: meanSd(voted), votedAnalytic: pEff(PUF_MAJORITY_READS, p) };
  });

  // --- FRR grid: analytic + Monte Carlo ---
  const { kek: enrolledKek, helper } = pufEnroll(dev, { noiseProb: 0, reads: 1 });
  const grid: Array<{
    p: number; R: number; pEff: number; frrAnalytic: number;
    trials: number; failures: number; frrMc: number; frrMcUpper95: number;
    correctedMean: number; correctedMax: number; regenMs: number; regenP99Ms: number;
  }> = [];
  for (const R of R_GRID) {
    for (const p of P_GRID) {
      let failures = 0;
      const corrected: number[] = [];
      const times: number[] = [];
      for (let i = 0; i < TRIALS; i++) {
        const s = process.hrtime.bigint();
        try {
          const r = pufRegenerateDetailed(dev, helper, { noiseProb: p, reads: R });
          times.push(Number(process.hrtime.bigint() - s) / 1e6);
          if (!r.kek.equals(enrolledKek)) throw new Error("wrong KEK without failure");
          r.kek.fill(0);
          corrected.push(Math.max(...r.corrected));
        } catch {
          times.push(Number(process.hrtime.bigint() - s) / 1e6);
          failures++;
        }
      }
      const sorted = [...times].sort((a, b) => a - b);
      grid.push({
        p, R, pEff: pEff(R, p), frrAnalytic: frrAnalytic(R, p),
        trials: TRIALS, failures, frrMc: failures / TRIALS, frrMcUpper95: wilsonUpper(failures, TRIALS),
        correctedMean: corrected.length ? corrected.reduce((a, b) => a + b, 0) / corrected.length : NaN,
        correctedMax: corrected.length ? Math.max(...corrected) : NaN,
        regenMs: meanSd(times).mean, regenP99Ms: sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.99))],
      });
    }
  }
  enrolledKek.fill(0);

  // --- leakage / residual entropy budget (design parameters) ---
  const leakagePerBlock = n - k;
  const leakageTotal = leakagePerBlock * blocks;
  const rho = 0.85; // entropy-rate design parameter of the paper; the SHA-256 model has rho = 1
  const residualBits = rho * PUF_RESPONSE_BITS - leakageTotal;
  const epsExtLog2 = -(residualBits - 256) / 2; // m >= 256 + 2 log2(1/eps)
  const defaultPoint = grid.find((g) => g.p === PUF_NOISE_PROB && g.R === PUF_MAJORITY_READS);

  const result = {
    generated: new Date().toISOString(),
    seed: SEED, quick: QUICK, trials: TRIALS, devices: DEVICES,
    config: { n, k, t, blocks, responseBits: PUF_RESPONSE_BITS, defaultNoise: PUF_NOISE_PROB, defaultReads: PUF_MAJORITY_READS },
    interDevice: { pairs: inter.length, meanFracHd: interStats.mean, sdFracHd: interStats.sd },
    intraDevice: intra,
    frrGrid: grid,
    leakage: { perBlockBits: leakagePerBlock, totalBits: leakageTotal, rhoDesign: rho, residualBitsAtRho: residualBits, epsExtLog2AtRho: epsExtLog2 },
    defaultOperatingPoint: defaultPoint,
    elapsedSeconds: (Date.now() - t0) / 1000,
    note: "Simulated PUF: clean response is SHA-256 of (seed, challenge), so the entropy rate is 1 by construction; rho is a design parameter, not a measurement of silicon.",
  };
  mkdirSync("out", { recursive: true });
  writeFileSync("out/puf-characterization.json", JSON.stringify(result, null, 2));
  const csv = ["p,R,p_eff,frr_analytic,trials,failures,frr_mc,frr_mc_upper95,corrected_mean,corrected_max,regen_ms,regen_p99_ms"]
    .concat(grid.map((g) => [g.p, g.R, g.pEff, g.frrAnalytic, g.trials, g.failures, g.frrMc, g.frrMcUpper95, g.correctedMean, g.correctedMax, g.regenMs.toFixed(3), g.regenP99Ms.toFixed(3)].join(",")))
    .join("\n") + "\n";
  writeFileSync("out/puf-characterization.csv", csv);

  // LaTeX fragment: FRR (analytic) per p x R, with MC failures/trials for the sampled points.
  const fmtE = (x: number): string => {
    if (x === 0) return "$0$";
    if (x >= 1e-3) return `$${x.toFixed(3)}$`;
    const e = Math.floor(Math.log10(x));
    const m = x / Math.pow(10, e);
    return `$${m.toFixed(1)}\\times10^{${e}}$`;
  };
  const texRows = P_GRID.map((p) => {
    const cells = R_GRID.map((R) => {
      const g = grid.find((x) => x.p === p && x.R === R)!;
      return `${fmtE(g.frrAnalytic)} (${g.failures}/${g.trials})`;
    });
    return `${(p * 100).toFixed(0)}\\% & ${cells.join(" & ")} \\\\`;
  });
  const tex = `% Generated by scripts/puf-characterize.ts on ${result.generated} (seed ${SEED}, ${TRIALS} trials/point, ${DEVICES} devices).
% Columns: raw per-bit error rate p; FRR of the regeneration path for R-read majority voting (analytic exact binomial over 3 x BCH[511,259,30]); Monte Carlo failures/trials in parentheses.
\\newcommand{\\pufInterHd}{${(interStats.mean * 100).toFixed(1)}}
\\newcommand{\\pufInterHdSd}{${(interStats.sd * 100).toFixed(2)}}
\\newcommand{\\pufLeakageBits}{${leakageTotal}}
\\newcommand{\\pufResidualBits}{${residualBits.toFixed(0)}}
\\newcommand{\\pufDefaultRegenMs}{${defaultPoint ? defaultPoint.regenMs.toFixed(2) : "?"}}
\\newcommand{\\pufDefaultCorrected}{${defaultPoint ? defaultPoint.correctedMean.toFixed(1) : "?"}}
\\begin{tabular}{@{}l${"c".repeat(R_GRID.length)}@{}}
\\toprule
$p$ & ${R_GRID.map((R) => `$R=${R}$`).join(" & ")} \\\\ \\midrule
${texRows.join("\n")}
\\bottomrule
\\end{tabular}
`;
  writeFileSync("out/puf-characterization.tex", tex);
  clearSeed();

  console.log(`[puf] devices=${DEVICES} pairs=${inter.length} inter-device HD = ${(interStats.mean * 100).toFixed(2)} % (sd ${(interStats.sd * 100).toFixed(2)})`);
  for (const r of intra) console.log(`[puf] p=${r.p}: raw HD ${(r.raw.mean * 100).toFixed(2)} %, after R=${PUF_MAJORITY_READS} vote ${(r.voted.mean * 100).toFixed(3)} % (analytic ${(r.votedAnalytic * 100).toFixed(3)} %)`);
  console.log(`[puf] FRR grid (analytic | MC fail/trials | corrected max | regen ms):`);
  for (const g of grid) console.log(`[puf]   p=${g.p.toFixed(2)} R=${g.R}: ${g.frrAnalytic.toExponential(2)} | ${g.failures}/${g.trials} | ${Number.isNaN(g.correctedMax) ? "-" : g.correctedMax} | ${g.regenMs.toFixed(2)}`);
  console.log(`[puf] leakage ${leakageTotal} bits; residual at rho=${rho}: ${residualBits.toFixed(0)} bits (eps_ext <= 2^${epsExtLog2.toFixed(0)}); elapsed ${result.elapsedSeconds.toFixed(1)} s`);
  console.log("[puf] wrote out/puf-characterization.{json,csv,tex}");
}

main();
