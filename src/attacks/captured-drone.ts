// Captured drone storage without the PUF (cloned storage on different silicon).
//
// Attack: the attacker obtains the drone's non-volatile storage — the sealed
// wrapping-key record b_W, the sealed scalar record b_D, and the helper data
// h_D — but not the PUF, which exists only as silicon variation. The attacker
// tries (a) to regenerate the KEK on different silicon (the storage image
// cloned onto another device, i.e. a different seed), (b) to open b_D
// directly with a guessed K_W, and (c) to open b_W directly with a guessed
// KEK. Can they recover d_D?
//
// Defense: without the original PUF the fuzzy extractor cannot reconstruct
// K_D (helper tag mismatch), so K_W never exists; and each AEAD record
// authenticates only under its real key, so a guessed key fails at the GCM
// tag. A same-silicon capture (attacker holds the device WITH its PUF) is not
// this scenario: it is conceded for mutual authentication (the holder is the
// drone) and covered for past sessions by the forward-secrecy scenario.

import { aesGcmDecrypt, randBytes } from "../crypto/primitives.ts";
import { generatePufSeed } from "../crypto/puf.ts";
import {
  blackKeyAad,
  enrollDrone,
  unsealDroneScalar,
  wrapKeyAad,
} from "../services/drone.ts";
import type { AttackResult } from "./types.ts";

export async function attackCapturedDrone(): Promise<AttackResult> {
  const droneId = "drone-alpha";
  // A genuine drone is enrolled; the attacker copies {b_W, b_D, h_D}.
  const realSeed = generatePufSeed(droneId);
  const { sealed, helper } = enrollDrone(realSeed, droneId);

  const rejected: string[] = [];
  let unwrapped = false;

  // (a) Cloned storage on different silicon: a *different* PUF seed.
  const attackerSeed = generatePufSeed(droneId);
  try {
    const dD = unsealDroneScalar(attackerSeed, helper, sealed, droneId);
    dD.fill(0);
    unwrapped = true;
  } catch (e) {
    rejected.push(`different silicon -> ${(e as Error).message}`);
  }

  // (b) Guessed wrapping key against the scalar record b_D.
  const kwGuess = randBytes(32);
  try {
    const dD = aesGcmDecrypt(kwGuess, sealed.dD, blackKeyAad(droneId));
    dD.fill(0);
    unwrapped = true;
  } catch {
    rejected.push("guessed K_W -> b_D GCM tag rejected");
  } finally {
    kwGuess.fill(0);
  }

  // (c) Guessed KEK against the wrapping-key record b_W.
  const kekGuess = randBytes(32);
  try {
    const kw = aesGcmDecrypt(kekGuess, sealed.kw, wrapKeyAad(droneId));
    kw.fill(0);
    unwrapped = true;
  } catch {
    rejected.push("guessed KEK -> b_W GCM tag rejected");
  } finally {
    kekGuess.fill(0);
  }

  return {
    name: "captured drone storage without PUF (cloned onto different silicon)",
    defended: !unwrapped,
    detail: unwrapped
      ? "attacker extracted the ECDH private key — CATASTROPHIC"
      : `d_D stayed sealed at every level: ${rejected.join("; ")}`,
  };
}
