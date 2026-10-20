// Single parsing chokepoint for untrusted wire messages.
//
// Every inbound byte stream goes through `parseMessage`. Schema is checked
// structurally AND dimensionally: every base64 field is decoded once here and
// its length compared with the fixed sizes of the LiteZero v1 specification
// (spec/litezero-v1.json), and every message kind admits exactly its declared
// set of keys. Any unknown key, wrong type, or wrong length turns the message
// into `{ kind: "error", reason: ... }`, which the services reject by closing
// the transport. Consumers still decode base64 on demand; the parser only
// guarantees that what they decode has the analyzed shape.

import type {
  HandshakeAck,
  HandshakeFinish,
  HandshakeHello,
  SessionFrame,
  WireMessage,
  AuthToken,
} from "./messages.ts";

/* ------------------------------------------------------------------ */
/* Fixed field sizes (bytes) of the v1 wire format                     */
/* ------------------------------------------------------------------ */

export const WIRE_LENGTHS = {
  nonce: 16, // n_U, n_D (128-bit)
  point: 65, // uncompressed P-256 point, 0x04 || x || y
  mac: 32, // HMAC-SHA256 confirmation tags tau_D, tau_U
  iv: 12, // AES-GCM IV (SP 800-38D 96-bit)
  tag: 16, // AES-GCM tag (128-bit)
  sigMin: 8, // DER ECDSA signature: minimal well-formed encoding
  sigMax: 72, // DER ECDSA P-256 signature: maximal encoding
} as const;

const ALLOWED_KEYS: Record<string, readonly string[]> = {
  hello: ["kind", "authToken", "cloudSig", "userPub", "nonceU", "userSig"],
  finish: ["kind", "dronePub", "nonceD", "macD"],
  ack: ["kind", "macU"],
  data: ["kind", "dir", "epoch", "chan", "seq", "iv", "ct", "tag"],
  error: ["kind", "reason"],
};
const TOKEN_KEYS = [
  "userId",
  "droneId",
  "nonceU",
  "iat",
  "exp",
  "policy",
  "userVerifyKeyJwk",
  "dronePubKey",
] as const;

function isB64(x: unknown): x is string {
  return typeof x === "string" && /^[A-Za-z0-9+/]*=*$/.test(x);
}

/** Decoded byte length of a base64 field, or -1 if not base64. */
function b64Len(x: unknown): number {
  return isB64(x) ? Buffer.from(x, "base64").length : -1;
}

function hasLen(x: unknown, n: number): boolean {
  return b64Len(x) === n;
}

function hasLenBetween(x: unknown, lo: number, hi: number): boolean {
  const n = b64Len(x);
  return n >= lo && n <= hi;
}

/** Uncompressed P-256 point: exactly 65 bytes starting with 0x04. */
function isPoint(x: unknown): boolean {
  if (!hasLen(x, WIRE_LENGTHS.point)) return false;
  return Buffer.from(x as string, "base64")[0] === 0x04;
}

function extraKey(o: Record<string, unknown>, allowed: readonly string[]): string | null {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) return k;
  return null;
}

function isAuthToken(x: unknown): x is AuthToken {
  if (typeof x !== "object" || x === null) return false;
  const t = x as Record<string, unknown>;
  if (extraKey(t, TOKEN_KEYS) !== null) return false;
  return (
    typeof t.userId === "string" &&
    typeof t.droneId === "string" &&
    hasLen(t.nonceU, WIRE_LENGTHS.nonce) &&
    typeof t.iat === "number" &&
    typeof t.exp === "number" &&
    typeof t.policy === "object" && t.policy !== null &&
    // userVerifyKeyJwk must be present (object); we check structure on import.
    typeof t.userVerifyKeyJwk === "object" && t.userVerifyKeyJwk !== null &&
    // dronePubKey must be a 65-byte point. Note: it is the user's owner-PINNED
    // P_D (cross-checked against this field), not the token copy alone, that
    // authenticates the drone's static key under Option A.
    isPoint(t.dronePubKey)
  );
}

export function parseMessage(raw: string): WireMessage {
  let m: unknown;
  try {
    m = JSON.parse(raw);
  } catch {
    return { kind: "error", reason: "json-parse" };
  }
  if (typeof m !== "object" || m === null) return { kind: "error", reason: "not-object" };
  const o = m as Record<string, unknown>;
  const kind = typeof o.kind === "string" ? o.kind : "";
  const allowed = ALLOWED_KEYS[kind];
  if (!allowed) return { kind: "error", reason: `unknown-kind: ${String(o.kind)}` };
  const extra = extraKey(o, allowed);
  if (extra !== null) return { kind: "error", reason: `extra-field:${extra}` };
  switch (kind) {
    case "hello":
      if (!isAuthToken(o.authToken)) return { kind: "error", reason: "bad-token" };
      if (!hasLenBetween(o.cloudSig, WIRE_LENGTHS.sigMin, WIRE_LENGTHS.sigMax))
        return { kind: "error", reason: "bad-hello-len:cloudSig" };
      if (!isPoint(o.userPub)) return { kind: "error", reason: "bad-hello-len:userPub" };
      if (!hasLen(o.nonceU, WIRE_LENGTHS.nonce)) return { kind: "error", reason: "bad-hello-len:nonceU" };
      if (!hasLenBetween(o.userSig, WIRE_LENGTHS.sigMin, WIRE_LENGTHS.sigMax))
        return { kind: "error", reason: "bad-hello-len:userSig" };
      return o as unknown as HandshakeHello;
    case "finish":
      if (!isPoint(o.dronePub)) return { kind: "error", reason: "bad-finish-len:dronePub" };
      if (!hasLen(o.nonceD, WIRE_LENGTHS.nonce)) return { kind: "error", reason: "bad-finish-len:nonceD" };
      if (!hasLen(o.macD, WIRE_LENGTHS.mac)) return { kind: "error", reason: "bad-finish-len:macD" };
      return o as unknown as HandshakeFinish;
    case "ack":
      if (!hasLen(o.macU, WIRE_LENGTHS.mac)) return { kind: "error", reason: "bad-ack-len:macU" };
      return o as unknown as HandshakeAck;
    case "data":
      if (o.dir !== "u2d" && o.dir !== "d2u")
        return { kind: "error", reason: "bad-dir" };
      if (typeof o.seq !== "number") return { kind: "error", reason: "bad-seq" };
      if (typeof o.epoch !== "number") return { kind: "error", reason: "bad-epoch" };
      if (o.chan !== undefined && o.chan !== "app" && o.chan !== "ctrl")
        return { kind: "error", reason: "bad-chan" };
      if (!hasLen(o.iv, WIRE_LENGTHS.iv)) return { kind: "error", reason: "bad-data-len:iv" };
      if (!isB64(o.ct)) return { kind: "error", reason: "bad-data" };
      if (!hasLen(o.tag, WIRE_LENGTHS.tag)) return { kind: "error", reason: "bad-data-len:tag" };
      return o as unknown as SessionFrame;
    case "error":
      return { kind: "error", reason: String(o.reason ?? "unspecified") };
    default:
      return { kind: "error", reason: `unknown-kind: ${String(o.kind)}` };
  }
}
