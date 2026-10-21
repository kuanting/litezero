// Consistency check between the code and spec/litezero-v1.json.
//
// Two independent checks, both of which must pass:
//   1. DYNAMIC: the protocol helpers are exercised on fixed inputs and their
//      outputs recomputed from the spec's description with node:crypto only.
//   2. STATIC: every string literal in src/ that starts with "lz/" or
//      "litezero/" must be listed in the spec, and vice versa.
// With --latex the constants table for the paper is written to
// out/spec-constants.tex.
//
// Usage: npm run spec:check [-- --latex]

import { readFileSync, readdirSync, statSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createHash, createHmac, hkdfSync, randomBytes } from "node:crypto";
import {
  authorizeDigest, canonicalToken, deriveRekeyKeys, deriveSessionKeys, droneIdentityDigest,
  frameAad, helloSigDigest, macWithLabel, policyDigest, transcriptHash,
} from "../src/protocol/litezero.ts";
import { GCM_IV_BYTES, GCM_TAG_BYTES, seqToIv } from "../src/crypto/primitives.ts";
import { parseMessage, WIRE_LENGTHS } from "../src/protocol/parser.ts";
import { blackKeyAad, enrollDrone, wrapKeyAad } from "../src/services/drone.ts";
import { PUF_KEK_INFO, PUF_TAG_INFO, generatePufSeed } from "../src/crypto/puf.ts";
import {
  AUTH_TOKEN_TTL_MS, KDF_LABEL, MAX_FRAMES_PER_EPOCH_KEY, MAX_PENDING_HANDSHAKES,
  MAX_SEEN_HELLO_NONCES, PUF_ECC, PUF_RESPONSE_BITS, SESSION_REPLAY_WINDOW,
} from "../src/config.ts";

const spec = JSON.parse(readFileSync("spec/litezero-v1.json", "utf8"));
const L = spec.labels as Record<string, string>;
const LEN = spec.lengths as Record<string, number>;
let checks = 0;
const mismatches: string[] = [];
function expect(name: string, ok: boolean, detail = ""): void {
  checks++;
  if (!ok) mismatches.push(`${name}${detail ? ": " + detail : ""}`);
}
const sha = (...parts: Buffer[]) => createHash("sha256").update(Buffer.concat(parts)).digest();
const hk = (ikm: Buffer, salt: Buffer, info: string | Buffer, len: number) =>
  Buffer.from(hkdfSync("sha256", ikm, salt, typeof info === "string" ? Buffer.from(info, "utf8") : info, len));
const B = (s: string) => Buffer.from(s, "utf8");

/* ----------------------------- dynamic ------------------------------ */
const uid = "alice", did = "drone-alpha", ts = 1700000000000;
const nU = randomBytes(16), nD = randomBytes(16);
const EU = Buffer.concat([Buffer.from([4]), randomBytes(64)]);
const ED = Buffer.concat([Buffer.from([4]), randomBytes(64)]);
const QD = Buffer.concat([Buffer.from([4]), randomBytes(64)]);
const sigC = randomBytes(70), sigU = randomBytes(71);
const token = {
  userId: uid, droneId: did, nonceU: nU.toString("base64"), iat: ts, exp: ts + 30000,
  policy: { scope: ["control", "telemetry"] }, userVerifyKeyJwk: { kty: "EC", crv: "P-256", x: "x", y: "y" },
  dronePubKey: QD.toString("base64"),
};
const tokenBytes = canonicalToken(token);
expect("token canonical key order", JSON.stringify(Object.keys(JSON.parse(tokenBytes.toString("utf8")))) ===
  JSON.stringify(["droneId", "dronePubKey", "exp", "iat", "nonceU", "policy", "userId", "userVerifyKeyJwk"]));

expect("authorize digest", authorizeDigest(uid, did, nU.toString("base64"), ts).equals(
  sha(B(L.authorize_digest), B(`${uid}|${did}|${nU.toString("base64")}|${ts}`))));
expect("hello digest", helloSigDigest(tokenBytes, EU, nU).equals(sha(B(L.hello_digest), tokenBytes, EU, nU)));
expect("drone identity digest", droneIdentityDigest(did, QD).equals(sha(B(L.drone_identity_digest), B(did), QD)));
expect("policy digest", policyDigest(did, ["a", "b"], ts).equals(sha(B(L.policy_digest), B(did), B("a,b"), B(String(ts)))));
const tr = transcriptHash({ tokenBytes, cloudSig: sigC, userPub: EU, nonceU: nU, userSig: sigU, dronePub: ED, nonceD: nD });
expect("transcript hash", tr.equals(sha(tokenBytes, sigC, EU, nU, sigU, ED, nD)));
expect("transcript length", tr.length === LEN.transcript);

const ikm = randomBytes(64);
const { km, kU2D, kD2U } = deriveSessionKeys(Buffer.from(ikm), nU, nD, tr);
const master = hk(ikm, Buffer.concat([nU, nD]), Buffer.concat([B(L.master_info), tr]), LEN.master);
const ks = master.subarray(0, 32);
expect("master info label", `${KDF_LABEL}/master` === L.master_info);
expect("K_m = master[32..64)", km.equals(master.subarray(32, 64)));
expect("k_U2D = HKDF(K_s, empty, u2d)", kU2D.equals(hk(ks, Buffer.alloc(0), L.subkey_u2d, 32)));
expect("k_D2U = HKDF(K_s, empty, d2u)", kD2U.equals(hk(ks, Buffer.alloc(0), L.subkey_d2u, 32)));
expect("empty salt == 32 zero bytes (RFC 5869 2.2)", hk(ks, Buffer.alloc(0), L.subkey_u2d, 32).equals(hk(ks, Buffer.alloc(32), L.subkey_u2d, 32)));
expect("tau_D = HMAC(K_m, tr||'drone')", macWithLabel(km, tr, "drone").equals(createHmac("sha256", km).update(Buffer.concat([tr, B(L.mac_drone)])).digest()));
expect("tau_U = HMAC(K_m, tr||'user')", macWithLabel(km, tr, "user").equals(createHmac("sha256", km).update(Buffer.concat([tr, B(L.mac_user)])).digest()));
const z2 = randomBytes(32);
const rk = deriveRekeyKeys(Buffer.from(z2), tr, 3);
const kprime = hk(z2, tr, L.rekey_info.replace("<epoch>", "3"), 32);
expect("rekey k' and subkeys", rk.kU2D.equals(hk(kprime, Buffer.alloc(0), L.rekey_subkey_u2d.replace("<epoch>", "3"), 32)) &&
  rk.kD2U.equals(hk(kprime, Buffer.alloc(0), L.rekey_subkey_d2u.replace("<epoch>", "3"), 32)));

expect("frame AAD", frameAad(did, "u2d", 2, "ctrl", 77).equals(B(L.frame_aad.replace("<droneId>", did).replace("<dir>", "u2d").replace("<epoch>", "2").replace("<chan>", "ctrl").replace("<seq>", "77"))));
const iv = seqToIv(77);
expect("frame IV = 0^32 || BE64(seq)", iv.length === 12 && iv.readUInt32BE(0) === 0 && iv.readBigUInt64BE(4) === 77n);
expect("GCM IV/tag bytes", GCM_IV_BYTES === spec.record_layer.iv_bytes && GCM_TAG_BYTES === spec.record_layer.tag_bytes);
expect("black-key AAD", blackKeyAad(did).equals(B(L.blackkey_aad.replace("<droneId>", did))));
expect("wrap-key AAD", wrapKeyAad(did).equals(B(L.wrapkey_aad.replace("<droneId>", did))));
expect("PUF KEK info", PUF_KEK_INFO === L.puf_kek_info);
expect("PUF tag info", PUF_TAG_INFO === L.puf_tag_info);
expect("PUF ECC params", PUF_ECC.n === spec.puf.n && PUF_ECC.k === spec.puf.k && PUF_ECC.t === spec.puf.t && PUF_ECC.blocks === spec.puf.blocks && PUF_RESPONSE_BITS === spec.puf.response_bits);
expect("PUF leakage bits", (spec.puf.n - spec.puf.k) * spec.puf.blocks === spec.puf.leakage_bits);
const enrolled = enrollDrone(generatePufSeed(did), did);
expect("helper sizes", enrolled.helper.challenge.length === LEN.helper_challenge && enrolled.helper.sketch.length === LEN.helper_sketch &&
  enrolled.helper.salt.length === LEN.helper_salt && enrolled.helper.tag.length === LEN.helper_tag);
const recLen = (r: { iv: Buffer; ct: Buffer; tag: Buffer }) => r.iv.length + r.ct.length + r.tag.length;
expect("sealed record sizes (12+32+16)", recLen(enrolled.sealed.kw) === LEN.sealed_record && recLen(enrolled.sealed.dD) === LEN.sealed_record);
expect("config constants", AUTH_TOKEN_TTL_MS === spec.config.token_ttl_ms && SESSION_REPLAY_WINDOW === spec.config.replay_window &&
  MAX_FRAMES_PER_EPOCH_KEY === spec.config.max_frames_per_epoch_key && MAX_PENDING_HANDSHAKES === spec.config.max_pending_handshakes &&
  MAX_SEEN_HELLO_NONCES === spec.config.max_seen_hello_nonces);
expect("parser length table", WIRE_LENGTHS.nonce === LEN.nonce && WIRE_LENGTHS.point === LEN.point && WIRE_LENGTHS.mac === LEN.mac &&
  WIRE_LENGTHS.iv === LEN.iv && WIRE_LENGTHS.tag === LEN.tag && WIRE_LENGTHS.sigMin === LEN.sig_der_min && WIRE_LENGTHS.sigMax === LEN.sig_der_max);

// Parser enforcement on crafted messages.
const b64 = (n: number, first?: number) => { const b = randomBytes(n); if (first !== undefined) b[0] = first; return b.toString("base64"); };
const goodHello = () => ({ kind: "hello", authToken: token, cloudSig: b64(70), userPub: b64(65, 4), nonceU: nU.toString("base64"), userSig: b64(71) });
const reason = (m: object) => { const r = parseMessage(JSON.stringify(m)); return r.kind === "error" ? r.reason : "ok"; };
expect("parser accepts a well-formed hello", reason(goodHello()) === "ok");
expect("parser rejects 15-byte nonce", reason({ ...goodHello(), nonceU: b64(15) }) === "bad-hello-len:nonceU");
expect("parser rejects 64-byte point", reason({ ...goodHello(), userPub: b64(64) }) === "bad-hello-len:userPub");
expect("parser rejects 7-byte signature", reason({ ...goodHello(), userSig: b64(7) }) === "bad-hello-len:userSig");
expect("parser rejects 73-byte signature", reason({ ...goodHello(), cloudSig: b64(73) }) === "bad-hello-len:cloudSig");
expect("parser rejects extra top-level field", reason({ ...goodHello(), extra: 1 }) === "extra-field:extra");
expect("parser rejects extra token field", reason({ ...goodHello(), authToken: { ...token, extra: 1 } }) === "bad-token");
expect("parser rejects 31-byte MAC", reason({ kind: "finish", dronePub: b64(65, 4), nonceD: b64(16), macD: b64(31) }) === "bad-finish-len:macD");
expect("parser rejects 15-byte tag", reason({ kind: "data", dir: "u2d", epoch: 0, seq: 0, iv: b64(12), ct: b64(8), tag: b64(15) }) === "bad-data-len:tag");
expect("parser rejects 11-byte IV", reason({ kind: "data", dir: "u2d", epoch: 0, seq: 0, iv: b64(11), ct: b64(8), tag: b64(16) }) === "bad-data-len:iv");

/* ------------------------------ static ------------------------------ */
function walk(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (p.endsWith(".ts")) out.push(p);
  }
  return out;
}
const found = new Set<string>();
for (const f of walk("src")) {
  let code = readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  code = code.split("\n").map((l) => l.replace(/^\s*\/\/.*$/, "").replace(/([^:"'`])\/\/.*$/, "$1")).join("\n");
  for (const m of code.matchAll(/["'`]((?:lz|litezero)\/[A-Za-z0-9/_.-]*)/g)) found.add(m[1]);
}
const specSet = new Set<string>(spec.static_literals);
for (const s of found) expect(`static literal ${s} listed in spec`, specSet.has(s));
for (const s of specSet) expect(`spec literal ${s} present in code`, found.has(s));

/* ------------------------------ report ------------------------------ */
if (process.argv.includes("--latex")) {
  mkdirSync("out", { recursive: true });
  const esc = (s: string) => s.replace(/_/g, "\\_").replace(/\|/g, "\\textbar{}").replace(/</g, "$\\langle$").replace(/>/g, "$\\rangle$");
  const rows: Array<[string, string, string]> = [
    ["Authorize digest (M1)", `$H(\\texttt{${esc(L.authorize_digest)}}\\,\\|\\,\\mathit{userId}\\texttt{|}\\mathit{droneId}\\texttt{|}n_U\\texttt{|}\\mathit{ts})$, signed by $\\mathit{sk}_U$`, "\\texttt{authorizeDigest}"],
    ["Hello digest (M3)", `$H(\\texttt{${esc(L.hello_digest)}}\\,\\|\\,\\mathit{tok}\\,\\|\\,E_U\\,\\|\\,n_U)$, signed by $\\mathit{sk}_U$, verified under the pinned $\\mathit{vk}_U$`, "\\texttt{helloSigDigest}"],
    ["Owner certificate", `$H(\\texttt{${esc(L.drone_identity_digest)}}\\,\\|\\,\\mathit{droneId}\\,\\|\\,Q_D)$, signed by $\\mathit{sk}_O$`, "\\texttt{droneIdentityDigest}"],
    ["Policy push", `$H(\\texttt{${esc(L.policy_digest)}}\\,\\|\\,\\mathit{droneId}\\,\\|\\,\\mathit{scope}\\,\\|\\,\\mathit{ts})$, signed by $\\mathit{sk}_C$`, "\\texttt{policyDigest}"],
    ["Token signature", "$\\mathrm{Sig}_{\\mathit{sk}_C}(\\mathit{tok})$ over the canonical JSON encoding (no label)", "\\texttt{canonicalToken}"],
    ["Transcript", "$\\mathit{tr}=H(\\mathit{tok}\\,\\|\\,\\sigma_C\\,\\|\\,E_U\\,\\|\\,n_U\\,\\|\\,\\sigma_U^{\\mathit{hello}}\\,\\|\\,E_D\\,\\|\\,n_D)$", "\\texttt{transcriptHash}"],
    ["Master schedule", `$K_s\\|K_m=\\mathrm{HKDF}(Z_1\\|Z_2,\\ \\mathit{salt}{=}n_U\\|n_D\\ (32\\,\\mathrm{B}),\\ \\mathit{info}{=}\\texttt{${esc(L.master_info)}}\\|\\mathit{tr},\\ 64)$; $K_s$ = bytes 0--31, $K_m$ = bytes 32--63`, "\\texttt{deriveSessionKeys}"],
    ["Directional keys", `$k_{U\\to D}=\\mathrm{HKDF}(K_s,\\varepsilon,\\texttt{${esc(L.subkey_u2d)}},32)$, $k_{D\\to U}$ with \\texttt{${esc(L.subkey_d2u)}}; $\\varepsilon$ is mapped to 32 zero bytes (RFC\\,5869 \\S2.2)`, "\\texttt{deriveSubkey}"],
    ["Confirmation tags", `$\\tau_D=\\mathrm{HMAC}_{K_m}(\\mathit{tr}\\,\\|\\,\\texttt{${L.mac_drone}})$, $\\tau_U=\\mathrm{HMAC}_{K_m}(\\mathit{tr}\\,\\|\\,\\texttt{${L.mac_user}})$`, "\\texttt{macWithLabel}"],
    ["Epoch rekey", `$k'=\\mathrm{HKDF}(Z'_{ee},\\ \\mathit{salt}{=}\\mathit{tr},\\ \\texttt{${esc(L.rekey_info)}},32)$; $k'_{U\\to D}=\\mathrm{HKDF}(k',\\varepsilon,\\texttt{${esc(L.rekey_subkey_u2d)}},32)$, $k'_{D\\to U}$ likewise`, "\\texttt{deriveRekeyKeys}"],
    ["Frame AAD / IV", `AAD = \\texttt{${esc(L.frame_aad)}} (UTF-8); IV = $0^{32}\\,\\|\\,\\mathrm{BE}_{64}(\\mathit{seq})$; tag 16\\,B; receiver rejects IV $\\neq$ enc(seq)`, "\\texttt{frameAad}, \\texttt{seqToIv}"],
    ["Sealed wrapping key $b_W$", `$\\mathrm{Enc}^{\\mathrm{GCM}}_{K_D}(K_W;\\ n{\\leftarrow}\\{0,1\\}^{96},\\ a{=}\\texttt{${esc(L.wrapkey_aad)}})$`, "\\texttt{enrollDrone}"],
    ["Sealed scalar $b_D$", `$\\mathrm{Enc}^{\\mathrm{GCM}}_{K_W}(d_D;\\ n{\\leftarrow}\\{0,1\\}^{96},\\ a{=}\\texttt{${esc(L.blackkey_aad)}})$`, "\\texttt{enrollDrone}"],
    ["PUF key extraction", `$K_D=\\mathrm{HKDF}(w,\\ \\mathit{salt}_h\\ (32\\,\\mathrm{B}),\\ \\texttt{${esc(L.puf_kek_info)}},32)$; $K_t=\\mathrm{HKDF}(w,\\mathit{salt}_h,\\texttt{${esc(L.puf_tag_info)}},32)$; tag $=\\mathrm{HMAC}_{K_t}(\\mathit{ch}\\,\\|\\,\\mathit{sketch}\\,\\|\\,\\mathit{salt}_h)$`, "\\texttt{pufEnroll}"],
    ["Field lengths (bytes)", `nonces ${LEN.nonce}; points ${LEN.point} (uncompressed); MACs ${LEN.mac}; DER signatures ${LEN.sig_der_min}--${LEN.sig_der_max}; IV ${LEN.iv}; tag ${LEN.tag}; helper $${LEN.helper_challenge}{+}${LEN.helper_sketch}{+}${LEN.helper_salt}{+}${LEN.helper_tag}$; sealed record ${LEN.sealed_record}`, "\\texttt{parseMessage}"],
    ["Operational constants", `token TTL ${spec.config.token_ttl_ms / 1000}\\,s, clock skew ${spec.config.clock_skew_ms / 1000}\\,s, replay window ${spec.config.replay_window}, $2^{30}$ records per directional key per epoch, ${spec.config.max_pending_handshakes} half-open handshakes, ${spec.config.max_seen_hello_nonces} live nonces; PUF: 3$\\times$BCH[511,259,30], $p{=}${spec.puf.default_noise}$, $R{=}${spec.puf.default_reads}$`, "\\texttt{config.ts}"],
  ];
  const tex = `% Generated by scripts/spec-check.ts from spec/litezero-v1.json (${checks} checks, ${mismatches.length} mismatches).\n` +
    "\\begin{tabular}{@{}p{2.1cm}p{10.4cm}p{3.3cm}@{}}\n\\toprule\nObject & Construction (byte-exact) & Code \\\\ \\midrule\n" +
    rows.map(([a, b, c]) => `${a} & ${b} & ${c} \\\\`).join("\n") + "\n\\bottomrule\n\\end{tabular}\n";
  writeFileSync("out/spec-constants.tex", tex);
  console.log("[spec-check] wrote out/spec-constants.tex");
}
if (mismatches.length) {
  console.error(`spec-check: ${checks} checks, ${mismatches.length} MISMATCHES:\n  - ` + mismatches.join("\n  - "));
  process.exit(1);
}
console.log(`spec-check: ${checks} constants verified, 0 mismatches (static literals: ${[...found].sort().join(", ")})`);
