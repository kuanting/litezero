// Standards-aligned wrappers around Node's built-in crypto.
//
// All operations used by the LiteZero protocol are implemented here so the
// rest of the codebase never touches the low-level crypto API directly.
// Each primitive cites the standard it implements so that an auditor can
// trace a line of code to a published specification:
//
//   - ECDH on NIST P-384 ............... NIST SP 800-56A Rev.~3, sec.~5.7.1.2
//   - ECDSA on NIST P-384 .............. FIPS PUB 186-5, sec.~6
//   - HKDF (HMAC-SHA384) ............... RFC 5869 (Krawczyk 2010, CRYPTO)
//   - AES-256-GCM ...................... NIST SP 800-38D
//   - Key generation ................... NIST SP 800-133 Rev.~2
//   - Zeroization ...................... NIST SP 800-88 Rev.~1, sec.~2.5
//
// All MAC/tag comparisons route through Node's `crypto.timingSafeEqual`,
// which iterates the full buffer regardless of mismatch position
// (see Node docs and OpenSSL CRYPTO_memcmp).

import {
  createECDH,
  createHash,
  createHmac,
  createPublicKey,
  createSign,
  createVerify,
  generateKeyPairSync,
  hkdfSync,
  timingSafeEqual as nodeTimingSafeEqual,
  createCipheriv,
  createDecipheriv,
  KeyObject,
  ECDH,
} from "node:crypto";

import { KDF_LABEL } from "../config.ts";
import { assertUnseeded, randomBytes as seededRandomBytes } from "./rng.ts";

export type JWK = { kty: string; crv?: string; x?: string; y?: string; d?: string };

/* ------------------------------------------------------------------ */
/* Operation counting (flag-gated; used by scripts/bench-wire.ts)      */
/* ------------------------------------------------------------------ */

const OP_COUNTS = new Map<string, number>();
let OP_COUNTING = false;
// Attribution order matters: PUF code runs inside the drone's call stack, and
// the in-process cloud runs inside the user's call stack, so the more specific
// file is checked first. Drone and user never share a stack (the in-process
// transport delivers through queueMicrotask).
const PARTY_FILES: Array<[string, string]> = [
  ["crypto/puf.ts", "puf"],
  ["services/cloud.ts", "cloud"],
  ["services/drone.ts", "drone"],
  ["services/user.ts", "user"],
];

/** Start (or stop) counting primitive invocations per party; clears the counters. */
export function enableOpCounting(on = true): void {
  OP_COUNTING = on;
  OP_COUNTS.clear();
}

/** Snapshot of the counters as `{ "<party>:<op>": n }`, sorted by key. */
export function opCounts(): Record<string, number> {
  return Object.fromEntries([...OP_COUNTS.entries()].sort(([a], [b]) => (a < b ? -1 : 1)));
}

/** Record one primitive invocation; attribution by the calling party's file. */
export function countOp(op: string): void {
  if (!OP_COUNTING) return;
  const stack = (new Error().stack ?? "").replaceAll("\\", "/"); // Windows paths
  let party = "other";
  for (const [file, name] of PARTY_FILES) {
    if (stack.includes(file)) {
      party = name;
      break;
    }
  }
  const key = `${party}:${op}`;
  OP_COUNTS.set(key, (OP_COUNTS.get(key) ?? 0) + 1);
}

/* ------------------------------------------------------------------ */
/* Zeroizable buffer (SP 800-88 Rev.~1, sec.~2.5)                      */
/* ------------------------------------------------------------------ */

/**
 * Long-term or session-critical secrets should live in a Zeroizable wrapper
 * so that dispose() can overwrite the backing bytes before they become
 * garbage-collectable. This does not offer constant-time guarantees against
 * a local attacker, but it defensively limits the memory-residency window.
 */
export class Zeroizable {
  #bytes: Buffer;
  #disposed = false;
  constructor(bytes: Buffer) {
    // Copy: the caller may have obtained `bytes` from a Node API that
    // reuses its own buffer.
    this.#bytes = Buffer.from(bytes);
  }
  view(): Buffer {
    if (this.#disposed) throw new Error("Zeroizable: use-after-dispose");
    return this.#bytes;
  }
  /** Overwrite the backing bytes with zeros and mark the wrapper dead. */
  dispose(): void {
    if (this.#disposed) return;
    this.#bytes.fill(0);
    this.#disposed = true;
  }
  get length(): number {
    return this.#bytes.length;
  }
}

/* ------------------------------------------------------------------ */
/* ECDH P-384 ephemeral keys  (SP 800-56A Rev.~3)                      */
/* ------------------------------------------------------------------ */

export interface EphemeralKey {
  /** raw uncompressed public key (97 bytes, starts 0x04) */
  pub: Buffer;
  /** Node ECDH object that can compute a shared secret */
  ecdh: ECDH;
}

export function ephemeralEcdh(): EphemeralKey {
  // ECDH ephemerals must come from an unseeded CSPRNG in production.
  // The assertion makes misuse loud; tests that want reproducibility
  // call clearSeed() around ephemeral generation.
  assertUnseeded("ephemeralEcdh");
  countOp("ecdh_keygen");
  const ecdh = createECDH("secp384r1");
  const pub = ecdh.generateKeys();
  return { pub, ecdh };
}

/** Counted raw ECDH key generation for callers that manage the ECDH object themselves. */
export function ecdhKeygenRaw(): ECDH {
  assertUnseeded("ecdhKeygenRaw");
  countOp("ecdh_keygen");
  const ecdh = createECDH("secp384r1");
  ecdh.generateKeys();
  return ecdh;
}

/** Counted raw scalar multiplication; the caller has validated `peerPub` already. */
export function ecdhComputeRaw(ecdh: ECDH, peerPub: Buffer): Buffer {
  countOp("ecdh");
  return ecdh.computeSecret(peerPub);
}

/**
 * Validate an incoming P-384 public point before it is used in any scalar
 * multiplication (SP 800-56A Rev.~3, sec.~5.6.2.3.4). Rejects bad encodings,
 * the identity, and off-curve points; importing the point as a KeyObject
 * routes through OpenSSL's EC_POINT validation, which enforces the curve
 * equation. P-384 has cofactor one, so a valid on-curve, non-identity point
 * necessarily lies in the prime-order group (no small-subgroup check needed).
 * Throws on an invalid point so callers abort the handshake.
 */
export function assertValidP384Point(pub: Buffer): void {
  countOp("point_check");
  if (pub.length !== 97 || pub[0] !== 0x04) {
    throw new Error("invalid EC point: expected 97-byte uncompressed encoding");
  }
  const x = pub.subarray(1, 49);
  const y = pub.subarray(49, 97);
  // createPublicKey rejects points that are not on the curve (incl. identity).
  createPublicKey({
    key: { kty: "EC", crv: "P-384", x: x.toString("base64url"), y: y.toString("base64url") },
    format: "jwk",
  });
}

export function ecdhSharedSecret(self: EphemeralKey, peerPub: Buffer): Buffer {
  assertValidP384Point(peerPub);
  countOp("ecdh");
  return self.ecdh.computeSecret(peerPub);
}

/**
 * BEST-EFFORT destruction of the private scalar held inside a native ECDH
 * object. Node's public `crypto` API exposes no guaranteed zeroization of the
 * private key retained inside an `ECDH`/OpenSSL `EC_KEY`: `createECDH`,
 * `generateKeys`, and `setPrivateKey` all keep a native BIGNUM copy of the
 * scalar that a JavaScript `Buffer.fill(0)` cannot reach. We overwrite it by
 * reassigning the private key to the constant scalar 1 via `setPrivateKey`,
 * which on common OpenSSL builds releases the previous private BIGNUM through
 * its clearing free path. This is a mitigation, NOT a guarantee: the timing of
 * the release and whether the freed memory is scrubbed are OpenSSL/version
 * dependent, and a copy may already have been made by `computeSecret`.
 *
 * A production build that must enforce the forward-secrecy erasure premise of
 * the proof should use a crypto module with DOCUMENTED key destruction — an
 * HSM/PKCS#11 session object, or a WebCrypto non-extractable `CryptoKey` whose
 * lifetime it controls — rather than relying on this best-effort scrub. The
 * dead-secret lint (which tracks JS bindings, not native object state) cannot
 * observe this scalar, so we do not claim the simulator proves its erasure.
 */
const SCRUB_SCALAR = Buffer.concat([Buffer.alloc(47), Buffer.from([0x01])]);
export function destroyEcdh(ecdh: ECDH): void {
  try {
    ecdh.setPrivateKey(SCRUB_SCALAR);
  } catch {
    /* best-effort: some builds recompute/validate on set; ignore failures */
  }
}

/** Best-effort native-scalar destruction for an {@link EphemeralKey}. */
export function destroyEphemeral(self: EphemeralKey): void {
  destroyEcdh(self.ecdh);
  self.pub.fill(0);
}

/* ------------------------------------------------------------------ */
/* ECDSA P-384 long-term signing keys  (FIPS 186-5)                    */
/* ------------------------------------------------------------------ */

export interface SigningKeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

export function generateSigningKey(): SigningKeyPair {
  assertUnseeded("generateSigningKey");
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "secp384r1",
  });
  return { privateKey, publicKey };
}

/** DER-encoded signature over SHA-384 of msg. */
export function signEcdsa(priv: KeyObject, msg: Buffer): Buffer {
  countOp("ecdsa_sign");
  const s = createSign("SHA384");
  s.update(msg);
  s.end();
  return s.sign(priv);
}

export function verifyEcdsa(pub: KeyObject, msg: Buffer, sig: Buffer): boolean {
  countOp("ecdsa_verify");
  const v = createVerify("SHA384");
  v.update(msg);
  v.end();
  try {
    return v.verify(pub, sig);
  } catch {
    return false;
  }
}

export function exportPublicJwk(pub: KeyObject): JWK {
  return pub.export({ format: "jwk" }) as JWK;
}

export function importPublicJwk(jwk: JWK): KeyObject {
  return createPublicKey({ key: jwk, format: "jwk" });
}

/* ------------------------------------------------------------------ */
/* Hash / HMAC / HKDF  (FIPS 180-4, RFC 2104, RFC 5869)                */
/* ------------------------------------------------------------------ */

export function sha384(buf: Buffer): Buffer {
  countOp("sha384");
  return createHash("sha384").update(buf).digest();
}

export function hmacSha384(key: Buffer, msg: Buffer): Buffer {
  countOp("hmac");
  return createHmac("sha384", key).update(msg).digest();
}

export function hkdf(
  ikm: Buffer,
  salt: Buffer,
  info: string | Buffer,
  length = 32,
): Buffer {
  countOp("hkdf");
  const infoBuf = typeof info === "string" ? Buffer.from(info, "utf8") : info;
  // Node's hkdfSync returns an ArrayBuffer — convert to Buffer.
  const ab = hkdfSync("sha384", ikm, salt, infoBuf, length);
  return Buffer.from(ab);
}

/** Derive a labeled subkey from an already-uniform key. */
export function deriveSubkey(masterKey: Buffer, label: string, length = 32): Buffer {
  return hkdf(masterKey, Buffer.alloc(0), `${KDF_LABEL}/${label}`, length);
}

/* ------------------------------------------------------------------ */
/* AES-256-GCM  (NIST SP 800-38D)                                      */
/* ------------------------------------------------------------------ */

/** GCM parameters fixed by the protocol (SP 800-38D: 96-bit IV, 128-bit tag). */
export const GCM_IV_BYTES = 12;
export const GCM_TAG_BYTES = 16;

export interface GcmCiphertext {
  iv: Buffer; // 12 bytes — SP 800-38D Sec.~8.2
  ct: Buffer;
  tag: Buffer; // 16 bytes
}

export function aesGcmEncrypt(
  key: Buffer,
  plaintext: Buffer,
  aad: Buffer,
  iv: Buffer = randomBytes(12),
): GcmCiphertext {
  if (key.length !== 32) throw new Error("AES-256-GCM key must be 32 bytes");
  if (iv.length !== 12) throw new Error("GCM IV must be 12 bytes");
  countOp("aes_gcm_seal");
  const c = createCipheriv("aes-256-gcm", key, iv);
  if (aad.length > 0) c.setAAD(aad);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  const tag = c.getAuthTag();
  return { iv, ct, tag };
}

export function aesGcmDecrypt(
  key: Buffer,
  frame: GcmCiphertext,
  aad: Buffer,
): Buffer {
  if (key.length !== 32) throw new Error("AES-256-GCM key must be 32 bytes");
  // Enforce the analyzed parameters BEFORE touching the cipher: a 96-bit IV and
  // the full 128-bit tag. OpenSSL otherwise accepts correctly truncated tags
  // (12, 8, 4 bytes), which would void any forgery bound stated for tau = 128.
  if (frame.iv.length !== GCM_IV_BYTES) throw new Error("GCM IV must be 12 bytes");
  if (frame.tag.length !== GCM_TAG_BYTES) throw new Error("GCM tag must be 16 bytes");
  countOp("aes_gcm_open");
  const d = createDecipheriv("aes-256-gcm", key, frame.iv, { authTagLength: GCM_TAG_BYTES });
  if (aad.length > 0) d.setAAD(aad);
  d.setAuthTag(frame.tag);
  return Buffer.concat([d.update(frame.ct), d.final()]);
}

/* ------------------------------------------------------------------ */
/* Utilities                                                           */
/* ------------------------------------------------------------------ */

/** Random bytes — routes through the seeded RNG when a seed is active. */
export function randomBytes(n: number): Buffer {
  return seededRandomBytes(n);
}

export function randBytes(n: number): Buffer {
  return randomBytes(n);
}

export function u64be(n: number | bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
}

export function seqToIv(seq: number | bigint): Buffer {
  // 12-byte IV = 4 zero bytes || 8-byte BE sequence (SP 800-38D Sec.~8.2.1).
  return Buffer.concat([Buffer.alloc(4), u64be(seq)]);
}

/**
 * Constant-time equality — routes through Node's `crypto.timingSafeEqual`.
 * Returns false for mismatched lengths without timing leakage because the
 * length check precedes any timing-sensitive compare.
 */
export function timingSafeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) return false;
  return nodeTimingSafeEqual(a, b);
}
