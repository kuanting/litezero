// Shared configuration for the LiteZero simulation.

export const CLOUD_PORT = 4000;
export const DRONE_PORT = 4100;

export const CLOUD_URL = `http://127.0.0.1:${CLOUD_PORT}`;
export const DRONE_URL = `ws://127.0.0.1:${DRONE_PORT}`;

// Authorization-token TTL, in milliseconds.
export const AUTH_TOKEN_TTL_MS = 30_000;

// Maximum out-of-order session frames we will accept (sliding window).
export const SESSION_REPLAY_WINDOW = 64;

// Hard cap on the number of AES-GCM operations performed under a single
// directional key within one epoch. The session-layer AEAD bound in the paper
// (§ "Session-layer AEAD bound") is stated for q_e, q_d <= 2^30 per direction
// per epoch; this constant enforces that premise operationally. It counts
// BOTH encryption calls (send) and decryption ATTEMPTS (including rejected
// ciphertexts), each against its own counter. When a counter reaches the cap
// the session tears down (or must rekey) rather than continue under a key that
// has exceeded its analyzed budget.
//
// Overridable via LZ_MAX_FRAMES_PER_EPOCH_KEY so the boundary tests can drive a
// tiny cap without sending 2^30 frames. Read through maxFramesPerEpochKey()
// (not cached) so an in-process test can set it before opening a session.
export const MAX_FRAMES_PER_EPOCH_KEY = 2 ** 30;

export function maxFramesPerEpochKey(): number {
  const v = Number(process.env.LZ_MAX_FRAMES_PER_EPOCH_KEY);
  return Number.isSafeInteger(v) && v > 0 ? v : MAX_FRAMES_PER_EPOCH_KEY;
}

// Sequence-number VALIDITY is deliberately decoupled from the per-epoch AEAD
// budget. A wire sequence number is valid iff it is a non-negative safe integer
// representable in the 64-bit IV format (seqToIv writes a BigUInt64BE); a safe
// integer is < 2^53 < 2^64, so this always fits. The per-epoch q_e/q_d budget is
// enforced SEPARATELY by the epoch counters (epochTxCount/epochRxAttempts),
// because txSeq is monotone ACROSS epochs while the budget resets on each rekey:
// tying validity to the budget would wrongly reject fresh-epoch frames once the
// cumulative counter passed the cap (the epoch's fresh key would be unusable).
export function isValidSeq(seq: unknown): seq is number {
  return typeof seq === "number" && Number.isSafeInteger(seq) && seq >= 0;
}

// Maximum number of half-open handshakes (hello accepted, ack not yet received)
// the drone will hold at once. When the bound is reached, the oldest half-open
// handshake is evicted (its pending key material zeroized and its transport
// closed) to admit the new one. This caps memory under a half-open flood while
// never starving a legitimate initiator, which will simply evict a stale
// attacker slot. A fielded drone would pair this with a per-source rate limit.
export const MAX_PENDING_HANDSHAKES = 32;

// Maximum number of live (unexpired) hello nonces the drone remembers for
// single-use enforcement. Entries expire with their token TTL, so the cache
// only approaches this bound if the cloud issues that many tokens for this
// drone within one TTL window. If the bound is ever hit the drone FAILS
// CLOSED and rejects new hellos rather than evicting a live nonce, since
// evicting would re-open a replay window for the evicted hello; the attacker
// cannot force this state without cloud-signed tokens, so the residual DoS is
// bounded by the cloud's own issuance rate.
export const MAX_SEEN_HELLO_NONCES =
  Number(process.env.LZ_MAX_SEEN_HELLO_NONCES) || 4096;

// Domain separation label for our HKDF-based KDF.
export const KDF_LABEL = "litezero/v1";

// Simulated PUF parameters.
//
// The software PUF models a ring-oscillator PUF whose clean response is a
// deterministic function of the per-device seed, with three realism knobs:
//
//   PUF_NOISE_PROB       per-bit flip probability of a single raw read (the
//                        intra-device bit-error rate). Published RO-PUF
//                        figures lie in the low percent range at nominal
//                        conditions and rise with temperature/voltage drift;
//                        the default 5 % is deliberately above nominal.
//   PUF_MAJORITY_READS   raw reads combined by bitwise majority vote before
//                        error correction; R = 3 reduces a 5 % raw rate to an
//                        effective rate of about 0.7 %.
//   PUF_UNSTABLE_FRACTION fraction of response bits that are "dark" (flip
//                        with probability 1/2 at every read, independent of
//                        PUF_NOISE_PROB); 0 by default, used by the
//                        characterization sweep.
//
// Error correction is a code-offset fuzzy extractor over three BCH
// [511,259,t=30] blocks (src/crypto/bch.ts), i.e. a 1533-bit response, with
// a seeded strong extractor (HKDF with a stored salt) and a keyed helper-data
// tag (src/crypto/puf.ts). Helper-data leakage is n-k = 252 bits per block.
// All three knobs can be overridden through the environment for sweeps.
function envNumber(name: string, fallback: number): number {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && process.env[name] !== undefined ? v : fallback;
}
export const PUF_ECC = { n: 511, k: 259, t: 30, blocks: 3 } as const;
export const PUF_RESPONSE_BITS = PUF_ECC.n * PUF_ECC.blocks; // 1533
export const PUF_NOISE_PROB = envNumber("LZ_PUF_NOISE", 0.05);
export const PUF_MAJORITY_READS = Math.max(1, Math.floor(envNumber("LZ_PUF_READS", 3)));
export const PUF_UNSTABLE_FRACTION = envNumber("LZ_PUF_UNSTABLE", 0);
