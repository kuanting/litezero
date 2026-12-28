// Render the on-target measurements (tools/on-target/) into the paper's
// table and a JSON summary.
//
// Usage: npm run on-target:ingest -- [tools/on-target/results/zcu102]
// Reads  <dir>/results.csv  (op,n,mean_us,sd_us,p50_us,p95_us,p99_us,min_us,max_us)
//        <dir>/meta.json    (openssl_version, cpu_model, board, max_rss_kb, binary_bytes, libcrypto_bytes, ...)
//        <dir>/power-summary.json (optional: idle_w, active_w, delta_w, loop_n, loop_seconds, energy_per_handshake_mj)
//        out/bench-node.json       (optional: the software reference row)
// Writes out/on-target.json and out/on-target-table.tex (+ macros).

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2] ?? "tools/on-target/results/zcu102";
const need = (f: string): string => {
  const p = join(dir, f);
  if (!existsSync(p)) { console.error(`[on-target] missing ${p}; run the harness on the board first (see tools/on-target/README.md)`); process.exit(2); }
  return readFileSync(p, "utf8");
};
interface Row { op: string; n: number; mean: number; sd: number; p50: number; p95: number; p99: number; min: number; max: number }
const rows: Row[] = need("results.csv").trim().split("\n").slice(1).map((l) => {
  const [op, n, mean, sd, p50, p95, p99, min, max] = l.split(",");
  return { op, n: +n, mean: +mean, sd: +sd, p50: +p50, p95: +p95, p99: +p99, min: +min, max: +max };
});
const meta = JSON.parse(need("meta.json")) as Record<string, string | number | null>;
const powerPath = join(dir, "power-summary.json");
const power = existsSync(powerPath) ? JSON.parse(readFileSync(powerPath, "utf8")) as Record<string, number | string> : null;
const nodeBench = existsSync("out/bench-node.json") ? JSON.parse(readFileSync("out/bench-node.json", "utf8")) : null;
const nodeHandshake = nodeBench?.results?.find((r: { op: string }) => r.op === "handshake_full");

const byOp = Object.fromEntries(rows.map((r) => [r.op, r]));
const LABELS: Array<[string, string]> = [
  ["ecdsa_sign", "ECDSA sign (P-256)"],
  ["ecdsa_verify", "ECDSA verify (P-256)"],
  ["ecdh_keygen", "ECDH key generation"],
  ["ecdh_derive", "ECDH scalar multiplication + point check"],
  ["hkdf_64B", "HKDF-SHA256, 64-B output (master)"],
  ["hkdf_32B", "HKDF-SHA256, 32-B output (subkey)"],
  ["hmac_sha256", "HMAC-SHA256 (confirmation tag)"],
  ["sha256_512B", "SHA-256, 512 B"],
  ["aes_gcm_seal_16B", "AES-256-GCM seal, 16 B"],
  ["aes_gcm_open_16B", "AES-256-GCM open, 16 B"],
  ["aes_gcm_seal_1KB", "AES-256-GCM seal, 1 KiB"],
  ["aes_gcm_open_1KB", "AES-256-GCM open, 1 KiB"],
  ["puf_unseal_sw", "Two-level unseal (2 GCM opens, no PUF)"],
  // The composites time the primitive mix of each side's handshake computation on
  // fixtures prepared in advance (lz_bench.c): no PUF regeneration, parsing,
  // policy or cache processing, or transport. They are not a run of the protocol.
  ["drone_stage", "Drone-side composite workload"],
  ["user_stage", "User-side composite workload"],
];
const f = (x: number, d = 1) => x.toFixed(d);
// Short forms for the running text; the full strings stay in out/on-target.json.
const boardShort = /ZCU\d+/.exec(String(meta.board ?? ""))?.[0] ?? String(meta.board ?? meta.uname ?? "board");
const cpuShort = /\(([^)]+)\)/.exec(String(meta.cpu_model ?? ""))?.[1] ?? String(meta.cpu_model ?? "Cortex-A53");
const opensslShort = /OpenSSL \d+\.\d+\.\d+/.exec(String(meta.openssl_version ?? ""))?.[0] ?? String(meta.openssl_version ?? "OpenSSL 3");
const POWER_METHODS: Record<string, string> = {
  power_rails: "sum of the monitored power rails",
  v_times_i: "sum of voltage times current over the monitored rails",
  none: "not sampled",
};
const railsSummed = power && Array.isArray(power.rails_summed) ? (power.rails_summed as string[]) : [];
const ina226Summed = railsSummed.filter((r) => r.startsWith("ina226")).length;
const fmtRow = (op: string, label: string): string => {
  const r = byOp[op];
  if (!r) return `${label} & \\multicolumn{4}{c}{not measured} \\\\`;
  return `${label} & ${f(r.mean)} & ${f(r.sd)} & ${f(r.p50)} & ${f(r.p99)} \\\\`;
};
const ds = byOp["drone_stage"], us = byOp["user_stage"];
const macros = [
  ["ontargetBoard", boardShort],
  ["ontargetCpu", cpuShort],
  ["ontargetCpuGhz", meta.cpu_khz ? f(Number(meta.cpu_khz) / 1e6, 1) : "?"],
  ["ontargetOpenssl", opensslShort],
  ["ontargetCompiler", String(meta.compiler ?? "gcc")],
  ["ontargetTrials", String(meta.n ?? rows[0]?.n ?? "")],
  ["ontargetDroneStageMs", ds ? f(ds.mean / 1000, 2) : "?"],
  ["ontargetDroneStagePNinetyNineMs", ds ? f(ds.p99 / 1000, 2) : "?"],
  ["ontargetUserStageMs", us ? f(us.mean / 1000, 2) : "?"],
  ["ontargetRssKb", String(meta.max_rss_kb ?? "?")],
  ["ontargetBinaryKb", meta.binary_bytes ? f(Number(meta.binary_bytes) / 1024, 0) : "?"],
  ["ontargetLibcryptoMb", meta.libcrypto_bytes ? f(Number(meta.libcrypto_bytes) / 1048576, 1) : "?"],
  ["ontargetIdleW", power ? f(Number(power.idle_w), 2) : "n/a"],
  ["ontargetActiveW", power ? f(Number(power.active_w), 2) : "n/a"],
  ["ontargetDeltaW", power ? f(Number(power.delta_w), 2) : "n/a"],
  ["ontargetEnergyMj", power ? f(Number(power.energy_per_handshake_mj), 2) : "n/a"],
  ["ontargetPowerMethod", POWER_METHODS[power ? String(power.power_method ?? "none") : "none"] ?? String(power?.power_method)],
  ["ontargetPowerRailCount", ina226Summed ? String(ina226Summed) : "?"],
  ["nodeHandshakeMs", nodeHandshake ? f(nodeHandshake.mean, 2) : "?"],
  ["nodeHandshakeSdMs", nodeHandshake ? f(nodeHandshake.stdev, 2) : "?"],
];
const tex = `% Generated by scripts/on-target-ingest.ts from ${dir} (${meta.date_utc ?? "date unknown"}); microseconds, ${meta.n ?? rows[0]?.n ?? "?"} trials per op, warm-up excluded; ${meta.cpu_model ?? ""}; ${meta.openssl_version ?? ""}.
${macros.map(([k, v]) => `\\newcommand{\\${k}}{${v.replace(/_/g, "\\_")}}`).join("\n")}
\\begin{tabular}{@{}lrrrr@{}}
\\toprule
Operation (on-target, $\\mu$s) & mean & sd & p50 & p99 \\\\ \\midrule
${LABELS.map(([op, label]) => fmtRow(op, label)).join("\n")}
\\bottomrule
\\end{tabular}
`;
mkdirSync("out", { recursive: true });
writeFileSync("out/on-target-table.tex", tex);
writeFileSync("out/on-target.json", JSON.stringify({ dir, meta, power, rows, nodeHandshake }, null, 2));
console.log(`[on-target] ${rows.length} rows; drone stage ${ds ? f(ds.mean / 1000, 3) : "?"} ms, user stage ${us ? f(us.mean / 1000, 3) : "?"} ms; RSS ${meta.max_rss_kb} KB; binary ${meta.binary_bytes} B; power ${power ? `${power.delta_w} W, ${power.energy_per_handshake_mj} mJ/stage` : "not sampled"}`);
console.log("[on-target] wrote out/on-target-table.tex and out/on-target.json");
