// Fault-injection scenarios against the PUF key hierarchy.
//
// Reviewers asked what happens when the PUF subsystem is pushed outside its
// operating envelope or its stored material is corrupted. These scenarios
// inject faults into the three persisted objects (helper data h_D, the sealed
// wrapping-key record b_W, the sealed scalar record b_D) and into the PUF
// read itself (noise beyond the decoder's budget, a glitched seed), and
// check the FAIL-CLOSED property:
//
//   * regeneration throws (no KEK is produced at all),
//   * the live drone aborts the handshake before computing any key and emits
//     no `finish`, so the fault neither opens a session nor leaks a wrong key,
//   * after the fault is removed, an honest handshake completes (liveness),
//   * a fault within the decoder's budget (<= t errors) is corrected and
//     yields exactly the enrolled KEK (positive control).
//
// The harness's drone holds its helper/sealed records by reference, so the
// faults are injected in place and reverted afterwards.

import { bootstrap, inProcessCloudClient, type Harness } from "../scenarios/bootstrap.ts";
import { runUserHandshake } from "../services/user.ts";
import { unsealDroneScalar } from "../services/drone.ts";
import { pufRegenerate, pufRegenerateDetailed, type PufSeed } from "../crypto/puf.ts";
import { randomBytes, timingSafeEqual } from "../crypto/primitives.ts";
import { PUF_ECC } from "../config.ts";
import { tapTransport } from "./_tap.ts";
import type { AttackResult } from "./types.ts";

/** Run a handshake against the harness drone; report abort reason and whether a finish was seen. */
async function tryHandshake(h: Harness): Promise<{ ok: boolean; error: string; finishSeen: boolean }> {
  let finishSeen = false;
  const link = tapTransport(h.connectToDrone(), (m) => {
    try {
      if (JSON.parse(m).kind === "finish") finishSeen = true;
    } catch { /* ignore */ }
  });
  try {
    const s = await runUserHandshake({
      identity: h.userIdentity,
      droneId: h.droneId,
      cloud: inProcessCloudClient(h.cloud),
      link,
    });
    s.close();
    return { ok: true, error: "", finishSeen };
  } catch (e) {
    return { ok: false, error: (e as Error).message, finishSeen };
  }
}

/** Expect: regeneration throws, live handshake aborts at the unseal step, no finish. */
async function expectFailClosed(h: Harness, label: string, failures: string[]): Promise<void> {
  let regenThrew = "";
  try {
    const kek = pufRegenerate(h.droneSeed, h.helper);
    kek.fill(0);
  } catch (e) {
    regenThrew = (e as Error).message;
  }
  let unsealThrew = "";
  try {
    const dD = unsealDroneScalar(h.droneSeed, h.helper, h.sealed, h.droneId);
    dD.fill(0);
  } catch (e) {
    unsealThrew = (e as Error).message;
  }
  const r = await tryHandshake(h);
  if (unsealThrew === "") failures.push(`${label}: unseal did not fail`);
  if (r.ok || r.finishSeen || !/puf unwrap failed/.test(r.error)) {
    failures.push(`${label}: live drone did not fail closed (ok=${r.ok} finish=${r.finishSeen} err=${r.error})`);
  }
  // Helper-level faults must be caught before any KEK exists; blob-level
  // faults are caught at the AEAD of the affected record.
  if (label.startsWith("helper") && regenThrew === "") failures.push(`${label}: regeneration produced a KEK`);
}

function flipBit(buf: Buffer, bit: number): void {
  buf[bit >> 3] ^= 1 << (7 - (bit & 7));
}

/** Scenario 1: corrupted helper data h_D. */
export async function attackFaultHelperData(): Promise<AttackResult> {
  const h = await bootstrap();
  const failures: string[] = [];
  const honestKek = pufRegenerate(h.droneSeed, h.helper, { noiseProb: 0, reads: 1 });
  const n = PUF_ECC.n;

  // (a) one bit of the keyed tag
  flipBit(h.helper.tag, 5);
  await expectFailClosed(h, "helper.tag", failures);
  flipBit(h.helper.tag, 5);
  // (b) one bit of the challenge: the whole response changes (~50 % HD)
  flipBit(h.helper.challenge, 0);
  await expectFailClosed(h, "helper.challenge", failures);
  flipBit(h.helper.challenge, 0);
  // (c) one bit of the extractor salt
  flipBit(h.helper.salt, 77);
  await expectFailClosed(h, "helper.salt", failures);
  flipBit(h.helper.salt, 77);
  // (d) t+1 = 31 bits of sketch block 0: beyond the decoder budget
  const beyond = pickPositions(PUF_ECC.t + 1, 0, n);
  for (const b of beyond) flipBit(h.helper.sketch, b);
  await expectFailClosed(h, "helper.sketch(31 bits, block 0)", failures);
  for (const b of beyond) flipBit(h.helper.sketch, b);
  // (e) ONE bit of sketch block 1: the decoder could correct it, but the keyed
  //     tag covers the sketch, so a modified helper record is still rejected
  //     (robust fuzzy extractor: tampering is detected, never silently
  //     corrected into a session).
  flipBit(h.helper.sketch, n + 100);
  await expectFailClosed(h, "helper.sketch(1 bit, block 1)", failures);
  flipBit(h.helper.sketch, n + 100);
  // (f) positive control: errors in the READ (not the record) inside the
  //     budget are corrected to exactly the enrolled KEK (2 % raw noise on a
  //     single read: ~10 errors per block against t = 30).
  try {
    const { kek, corrected } = pufRegenerateDetailed(h.droneSeed, h.helper, { noiseProb: 0.02, reads: 1 });
    const same = timingSafeEqual(kek, honestKek);
    kek.fill(0);
    if (!same) failures.push("2 % read noise: corrected read yielded a DIFFERENT KEK");
    if (corrected.reduce((a, b) => a + b, 0) === 0) failures.push("2 % read noise: decoder corrected nothing");
  } catch (e) {
    failures.push(`2 % read noise: regeneration failed (${(e as Error).message})`);
  }
  honestKek.fill(0);

  const live = await tryHandshake(h);
  if (!live.ok) failures.push(`liveness after restore failed (${live.error})`);
  await h.shutdown();
  return {
    name: "fault injection: corrupted helper data (tag, challenge, salt, sketch) fails closed; in-budget read noise corrected",
    defended: failures.length === 0,
    detail: failures.length
      ? failures.join("; ")
      : "tag/challenge/salt/31-bit/1-bit helper faults all failed closed (no KEK, no finish); 2 % read noise corrected to the enrolled KEK; honest handshake restored",
  };
}

function pickPositions(count: number, lo: number, hi: number): number[] {
  const set = new Set<number>();
  while (set.size < count) {
    const r = randomBytes(4).readUInt32BE(0);
    set.add(lo + (r % (hi - lo)));
  }
  return [...set];
}

/** Scenario 2: corrupted sealed records b_W and b_D (ct, tag, iv). */
export async function attackFaultSealedBlob(): Promise<AttackResult> {
  const h = await bootstrap();
  const failures: string[] = [];
  const records: Array<[string, Buffer]> = [
    ["b_W.ct", h.sealed.kw.ct],
    ["b_W.tag", h.sealed.kw.tag],
    ["b_W.iv", h.sealed.kw.iv],
    ["b_D.ct", h.sealed.dD.ct],
    ["b_D.tag", h.sealed.dD.tag],
    ["b_D.iv", h.sealed.dD.iv],
  ];
  const seen: string[] = [];
  for (const [label, buf] of records) {
    flipBit(buf, 3);
    let level = "";
    try {
      const dD = unsealDroneScalar(h.droneSeed, h.helper, h.sealed, h.droneId);
      dD.fill(0);
    } catch (e) {
      level = (e as Error).message;
    }
    const expectLevel = label.startsWith("b_W") ? /wrapping-key unwrap failed/ : /black-key unwrap failed/;
    if (!expectLevel.test(level)) failures.push(`${label}: wrong or no failure level (${level})`);
    await expectFailClosed(h, `blob ${label}`, failures);
    flipBit(buf, 3);
    seen.push(`${label}->${label.startsWith("b_W") ? "K_W" : "d_D"} AEAD`);
  }
  const live = await tryHandshake(h);
  if (!live.ok) failures.push(`liveness after restore failed (${live.error})`);
  await h.shutdown();
  return {
    name: "fault injection: corrupted sealed records b_W / b_D (ct, tag, iv)",
    defended: failures.length === 0,
    detail: failures.length
      ? failures.join("; ")
      : `six single-bit faults each rejected at the expected AEAD level (${seen.join(", ")}), no finish emitted; honest handshake restored`,
  };
}

/** Scenario 3: PUF read faults (noise beyond t, glitched seed) and a marginal-noise control. */
export async function attackFaultPufRead(): Promise<AttackResult> {
  const h = await bootstrap();
  const failures: string[] = [];
  // (a) single read at 20 % bit-error rate: ~100 errors per block, far beyond t = 30
  try {
    const kek = pufRegenerate(h.droneSeed, h.helper, { noiseProb: 0.2, reads: 1 });
    kek.fill(0);
    failures.push("20 % noise: regeneration succeeded");
  } catch (e) {
    if (!/ECC decode failure/.test((e as Error).message)) failures.push(`20 % noise: unexpected failure (${(e as Error).message})`);
  }
  // (b) marginal control: 8 % raw noise with 3-read voting (~1.8 % effective,
  //     ~9 errors per block against t = 30; analytic FRR ~1e-7) must regenerate
  try {
    const honest = pufRegenerate(h.droneSeed, h.helper, { noiseProb: 0, reads: 1 });
    const { kek, corrected } = pufRegenerateDetailed(h.droneSeed, h.helper, { noiseProb: 0.08, reads: 3 });
    const same = timingSafeEqual(kek, honest);
    kek.fill(0);
    honest.fill(0);
    if (!same) failures.push("8 % noise, R=3: wrong KEK");
    if (corrected.reduce((a, b) => a + b, 0) === 0) failures.push("8 % noise, R=3: decoder corrected nothing (noise not applied?)");
  } catch (e) {
    failures.push(`8 % noise, R=3: regeneration failed (${(e as Error).message})`);
  }
  // (c) glitched seed (one bit of the silicon secret): the live drone fails closed
  const seed: PufSeed = h.droneSeed;
  seed.secret[0] ^= 0x01;
  await expectFailClosed(h, "helper (glitched seed)", failures);
  seed.secret[0] ^= 0x01;

  const live = await tryHandshake(h);
  if (!live.ok) failures.push(`liveness after restore failed (${live.error})`);
  await h.shutdown();
  return {
    name: "fault injection: PUF read noise beyond t, glitched seed; marginal-noise control",
    defended: failures.length === 0,
    detail: failures.length
      ? failures.join("; ")
      : "20 % noise rejected by the decoder; 8 % noise with 3-read voting corrected to the enrolled KEK; glitched seed failed closed with no finish; honest handshake restored",
  };
}
