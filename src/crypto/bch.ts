// Binary narrow-sense BCH code [n, k, t] = [511, 259, 30] over GF(2^9).
//
// This is the error-correcting code of the PUF fuzzy extractor: a 259-bit
// secret is encoded into a 511-bit codeword and up to t = 30 bit flips
// (5.9% of the block) are corrected on regeneration.  Dependency-free; the
// only import is the field arithmetic in gf512.ts.  Nothing here touches
// node:crypto, primitives.ts or puf.ts.
//
// Bit convention (applies to every Uint8Array in this module): each element
// is 0 or 1, and index i holds the coefficient of x^i.  A codeword is thus
// c(x) = sum c[i] x^i with c[0] the lowest-order term.  Systematic encoding
// puts the message in the HIGH positions, c[252 .. 510] = m[0 .. 258], and
// the 252 parity bits in c[0 .. 251].
//
// Mathematics (Lin & Costello, "Error Control Coding", 2nd ed.):
//   * Generator polynomial (sec. 6.1): g(x) = lcm of the minimal polynomials
//     of alpha^1 .. alpha^{2t}.  alpha^i and alpha^{2i} share a minimal
//     polynomial, so only odd i matter; the 30 odd exponents 1..59 fall into
//     28 distinct cyclotomic cosets modulo 511 (33 lies in the coset of 17 and
//     49 in the coset of 35), and each coset has 9 elements because 511 = 7*73
//     has no divisor of the form 2^j - 1 with j | 9 other than 1 and 511.
//     Hence deg g = 28 * 9 = 252 and k = 511 - 252 = 259.  BCH_K below is
//     computed from the actual g(x) and checked against 259 at load time.
//   * Syndromes (sec. 6.2): S_i = r(alpha^i), i = 1..2t.  For binary codes
//     r(x)^2 = r(x^2), so S_{2i} = S_i^2 and only the odd syndromes are
//     evaluated directly.
//   * Error locator via Berlekamp-Massey (sec. 6.3, the binary simplification
//     of Table 6.5 that skips the even-syndrome steps where the discrepancy
//     is provably zero).
//   * Error positions via Chien search (sec. 6.4).
//
// Decoding beyond t: any received word within Hamming distance t of a
// codeword is decoded to that codeword.  A word with more than t errors
// either raises BchDecodeError (the locator degree and the number of roots
// disagree, or more than t errors are indicated) or is MISCORRECTED to a
// different codeword if it happens to lie within distance t of one.  The
// decoder cannot distinguish the second case; callers that need integrity
// must check a MAC or hash over the recovered message.

import { GF_EXP, GF_LOG, GF_ORDER, GF_SIZE, gfMul } from "./gf512.ts";

/** Code length n = 2^9 - 1. */
export const BCH_N = 511;
/** Guaranteed error-correction capability (designed distance 2t + 1 = 61). */
export const BCH_T = 30;
const TWO_T = 2 * BCH_T;

/** Raised by bchDecode when the received word is not within t errors of a codeword. */
export class BchDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BchDecodeError";
  }
}

/* ------------------------------------------------------------------ */
/* Generator polynomial                                                */
/* ------------------------------------------------------------------ */

/** Cyclotomic coset of i modulo GF_ORDER: {i, 2i, 4i, ...}. */
function cyclotomicCoset(i: number): number[] {
  const out: number[] = [];
  let x = i % GF_ORDER;
  do {
    out.push(x);
    x = (2 * x) % GF_ORDER;
  } while (x !== i);
  return out;
}

/** Product of two polynomials with GF(2^9) coefficients, index = degree. */
function polyMulGF(a: Uint16Array, b: Uint16Array): Uint16Array {
  const out = new Uint16Array(a.length + b.length - 1);
  for (let i = 0; i < a.length; i++) {
    if (a[i] === 0) continue;
    for (let j = 0; j < b.length; j++) out[i + j] ^= gfMul(a[i], b[j]);
  }
  return out;
}

/**
 * Minimal polynomial of alpha^i: prod_{j in coset(i)} (x + alpha^j).  The
 * product is computed in GF(2^9) but, being fixed by the Frobenius map,
 * its coefficients are 0 or 1.
 */
function minimalPolynomial(coset: number[]): Uint16Array {
  let p = new Uint16Array([1]);
  for (const j of coset) p = polyMulGF(p, new Uint16Array([GF_EXP[j], 1]));
  for (let d = 0; d < p.length; d++) {
    if (p[d] > 1) throw new Error("bch: minimal polynomial has a non-binary coefficient");
  }
  return p;
}

const { generator, cosetCount } = (function buildGenerator() {
  const seen = new Uint8Array(GF_ORDER);
  let g = new Uint16Array([1]);
  let count = 0;
  for (let i = 1; i <= TWO_T; i++) {
    if (seen[i]) continue; // already a root via an earlier coset
    const coset = cyclotomicCoset(i);
    for (const j of coset) seen[j] = 1;
    g = polyMulGF(g, minimalPolynomial(coset));
    count++;
  }
  const bits = new Uint8Array(g.length);
  for (let d = 0; d < g.length; d++) bits[d] = g[d] & 1;
  return { generator: bits, cosetCount: count };
})();

/** Generator polynomial g(x) as 0/1 coefficients, index = degree. Monic, deg 252. */
export const BCH_GENERATOR: Uint8Array = generator;
/** Number of distinct cyclotomic cosets among alpha^1..alpha^{2t} (28). */
export const BCH_COSETS = cosetCount;
/** Number of parity bits = deg g. */
export const BCH_PARITY = BCH_GENERATOR.length - 1;
/** Message length k = n - deg g. */
export const BCH_K = BCH_N - BCH_PARITY;

if (BCH_K !== 259 || BCH_COSETS !== 28) {
  throw new Error(
    `bch: expected [511,259,30] (28 cosets, deg g = 252) but got k=${BCH_K}, cosets=${BCH_COSETS}`,
  );
}

/* ------------------------------------------------------------------ */
/* Encoder                                                             */
/* ------------------------------------------------------------------ */

const encodeScratch = new Uint8Array(BCH_N);

/**
 * Systematic encoding: c(x) = x^252 m(x) + (x^252 m(x) mod g(x)).
 * @param message 259 bits (0/1), message[i] = coefficient of x^i in m(x).
 * @returns 511-bit codeword; message occupies indices 252..510, parity 0..251.
 */
export function bchEncode(message: Uint8Array): Uint8Array {
  if (message.length !== BCH_K) {
    throw new RangeError(`bch: message must be ${BCH_K} bits, got ${message.length}`);
  }
  const p = BCH_PARITY;
  const g = BCH_GENERATOR;
  const rem = encodeScratch;
  rem.fill(0, 0, p);
  for (let i = 0; i < BCH_K; i++) rem[p + i] = message[i] & 1;
  // Long division of x^p m(x) by the monic g(x): clear the leading term by
  // subtracting (= XOR) a shifted copy of g whenever it is set.
  for (let i = BCH_N - 1; i >= p; i--) {
    if (rem[i] === 0) continue;
    const base = i - p;
    for (let j = 0; j <= p; j++) rem[base + j] ^= g[j];
  }
  const cw = new Uint8Array(BCH_N);
  cw.set(rem.subarray(0, p), 0); // remainder r(x), deg < p
  for (let i = 0; i < BCH_K; i++) cw[p + i] = message[i] & 1;
  return cw;
}

/* ------------------------------------------------------------------ */
/* Decoder                                                             */
/* ------------------------------------------------------------------ */

// Syndrome evaluation uses Horner's rule with the constant multiplier
// alpha^i folded into a 512-entry table per odd i, so each step is a single
// load plus XOR: acc = MUL_ALPHA_I[acc] ^ r[j].
const SYN_MUL = (function buildSyndromeTables(): Uint16Array {
  const tab = new Uint16Array(BCH_T * GF_SIZE);
  for (let k = 0; k < BCH_T; k++) {
    const i = 2 * k + 1;
    const base = k * GF_SIZE;
    for (let a = 1; a < GF_SIZE; a++) tab[base + a] = GF_EXP[GF_LOG[a] + i];
  }
  return tab;
})();

// Module-level scratch so the hot path does no allocation except the two
// arrays returned to the caller.  JS is single-threaded, so this is safe.
const POLY_LEN = TWO_T + 2;
const syn = new Uint16Array(TWO_T + 1); // syn[1..2t]
const polyC = new Uint16Array(POLY_LEN); // sigma(x), connection polynomial
const polyB = new Uint16Array(POLY_LEN); // previous connection polynomial
const polyT = new Uint16Array(POLY_LEN); // temp
const chienReg = new Int32Array(POLY_LEN); // log(sigma_k) + k*i
const chienIdx = new Uint8Array(POLY_LEN); // k with sigma_k != 0
const errPos = new Uint16Array(POLY_LEN);
const work = new Uint8Array(BCH_N);

function gfSquare(a: number): number {
  return a === 0 ? 0 : GF_EXP[2 * GF_LOG[a]];
}

/**
 * Decode a received 511-bit word, correcting up to t = 30 bit errors.
 * @param received 511 bits (0/1), index = coefficient of x^i.
 * @returns the corrected codeword, the 259-bit message (codeword[252..510])
 *          and the number of corrected bits.
 * @throws BchDecodeError if more than t errors are detected.  Words with
 *         more than t errors may instead be miscorrected (see file header).
 */
export function bchDecode(received: Uint8Array): {
  codeword: Uint8Array;
  message: Uint8Array;
  errors: number;
} {
  if (received.length !== BCH_N) {
    throw new RangeError(`bch: received word must be ${BCH_N} bits, got ${received.length}`);
  }
  const r = work;
  for (let j = 0; j < BCH_N; j++) r[j] = received[j] & 1;

  /* --- 1. Syndromes S_i = r(alpha^i), odd i directly, even i by squaring. --- */
  let nonzero = 0;
  for (let k = 0; k < BCH_T; k++) {
    const base = k * GF_SIZE;
    let acc = 0;
    for (let j = BCH_N - 1; j >= 0; j--) acc = SYN_MUL[base + acc] ^ r[j];
    syn[2 * k + 1] = acc;
    nonzero |= acc;
  }
  if (nonzero === 0) {
    // Already a codeword.
    const codeword = new Uint8Array(r);
    return { codeword, message: codeword.slice(BCH_PARITY), errors: 0 };
  }
  for (let i = 1; i <= BCH_T; i++) syn[2 * i] = gfSquare(syn[i]); // ascending: syn[i] ready

  /* --- 2. Berlekamp-Massey for the error-locator sigma(x) = prod (1 + X_l x). ---
   * Standard Massey form (C = connection polynomial, B = last polynomial at
   * which L changed, b = its discrepancy, m = steps since).  For binary BCH
   * codes the discrepancy at every even-syndrome step is zero, so those steps
   * reduce to m += 1 and only the t odd-syndrome steps are evaluated. */
  polyC.fill(0);
  polyB.fill(0);
  polyC[0] = 1;
  polyB[0] = 1;
  let L = 0;
  let m = 1;
  let b = 1;
  for (let n = 0; n < TWO_T; n += 2) {
    // d = S_{n+1} + sum_{i=1..L} C_i S_{n+1-i}
    let d = syn[n + 1];
    for (let i = 1; i <= L; i++) {
      const c = polyC[i];
      const s = syn[n + 1 - i];
      if (c !== 0 && s !== 0) d ^= GF_EXP[GF_LOG[c] + GF_LOG[s]];
    }
    if (d !== 0) {
      // log(d / b) normalised to [0, ORDER) so coefLog + log(B_i) < 2*ORDER
      // indexes the doubled exp table directly.
      const coefLog = (GF_LOG[d] + GF_ORDER - GF_LOG[b]) % GF_ORDER;
      if (2 * L <= n) {
        polyT.set(polyC);
        for (let i = 0; i + m < POLY_LEN; i++) {
          const bi = polyB[i];
          if (bi !== 0) polyC[i + m] ^= GF_EXP[coefLog + GF_LOG[bi]];
        }
        L = n + 1 - L;
        polyB.set(polyT);
        b = d;
        m = 1;
      } else {
        for (let i = 0; i + m < POLY_LEN; i++) {
          const bi = polyB[i];
          if (bi !== 0) polyC[i + m] ^= GF_EXP[coefLog + GF_LOG[bi]];
        }
        m += 1;
      }
    } else {
      m += 1;
    }
    m += 1; // the skipped even-syndrome step
  }
  if (L > BCH_T) {
    throw new BchDecodeError(`bch: ${L} errors indicated, exceeds t = ${BCH_T}`);
  }
  let deg = 0;
  for (let i = POLY_LEN - 1; i > 0; i--) {
    if (polyC[i] !== 0) {
      deg = i;
      break;
    }
  }
  if (deg !== L) {
    throw new BchDecodeError(`bch: locator degree ${deg} != LFSR length ${L}`);
  }

  /* --- 3. Chien search: sigma(alpha^i) = 0  <=>  error at position (n - i) mod n. ---
   * Register k holds log(sigma_k) + k*i; stepping i -> i+1 adds k (mod 511). */
  let nz = 0;
  for (let k = 1; k <= deg; k++) {
    if (polyC[k] !== 0) {
      chienIdx[nz] = k;
      chienReg[nz] = GF_LOG[polyC[k]];
      nz++;
    }
  }
  let found = 0;
  for (let i = 0; i < BCH_N && found < deg; i++) {
    let sum = polyC[0];
    for (let q = 0; q < nz; q++) {
      sum ^= GF_EXP[chienReg[q]];
      let v = chienReg[q] + chienIdx[q];
      if (v >= GF_ORDER) v -= GF_ORDER;
      chienReg[q] = v;
    }
    if (sum === 0) errPos[found++] = i === 0 ? 0 : BCH_N - i;
  }
  if (found !== deg) {
    throw new BchDecodeError(`bch: locator of degree ${deg} has only ${found} roots in GF(512)`);
  }

  /* --- 4. Correct. --- */
  for (let e = 0; e < found; e++) r[errPos[e]] ^= 1;
  const codeword = new Uint8Array(r);
  return { codeword, message: codeword.slice(BCH_PARITY), errors: found };
}

/* ------------------------------------------------------------------ */
/* Bit/byte packing helpers                                            */
/* ------------------------------------------------------------------ */

/** Pack 0/1 bits MSB-first: bits[0] -> bit 7 of byte 0. The last byte is zero-padded. */
export function bitsToBytes(bits: Uint8Array): Uint8Array {
  const out = new Uint8Array((bits.length + 7) >>> 3);
  for (let i = 0; i < bits.length; i++) {
    if (bits[i] & 1) out[i >>> 3] |= 0x80 >>> (i & 7);
  }
  return out;
}

/** Inverse of bitsToBytes: the first nbits bits of `bytes`, MSB-first. */
export function bytesToBits(bytes: Uint8Array, nbits: number): Uint8Array {
  if (!Number.isInteger(nbits) || nbits < 0 || nbits > bytes.length * 8) {
    throw new RangeError(`bch: cannot take ${nbits} bits from ${bytes.length} bytes`);
  }
  const out = new Uint8Array(nbits);
  for (let i = 0; i < nbits; i++) out[i] = (bytes[i >>> 3] >>> (7 - (i & 7))) & 1;
  return out;
}

/* ------------------------------------------------------------------ */
/* Self-test                                                           */
/* ------------------------------------------------------------------ */

function randomBits(out: Uint8Array, rng: () => number): void {
  for (let i = 0; i < out.length; i++) out[i] = rng() < 0.5 ? 0 : 1;
}

/** Flip `count` distinct random positions of `word` (partial Fisher-Yates). */
function flipRandomBits(word: Uint8Array, count: number, rng: () => number, idx: Uint16Array): void {
  for (let i = 0; i < idx.length; i++) idx[i] = i;
  for (let i = 0; i < count; i++) {
    const j = i + Math.min(idx.length - 1 - i, Math.floor(rng() * (idx.length - i)));
    const tmp = idx[i];
    idx[i] = idx[j];
    idx[j] = tmp;
    word[idx[i]] ^= 1;
  }
}

function sameBits(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Round-trip self-test. Each trial: random message -> encode -> decode with
 * 0 errors (expects errors === 0) and with exactly t errors (expects the
 * original message and errors === t).  One extra trial injects t + 1 errors
 * and requires either a BchDecodeError or a codeword different from the
 * original (miscorrection is possible beyond t; see file header).
 * @param rng source of floats in [0, 1); defaults to Math.random, pass a
 *            seeded generator for reproducibility.
 * @throws Error on the first failing check.
 */
export function bchSelfTest(trials = 20, rng: () => number = Math.random): void {
  const msg = new Uint8Array(BCH_K);
  const idx = new Uint16Array(BCH_N);
  let cw = new Uint8Array(BCH_N);
  for (let tr = 0; tr < trials; tr++) {
    randomBits(msg, rng);
    cw = bchEncode(msg);
    if (!sameBits(cw.subarray(BCH_PARITY), msg)) {
      throw new Error(`bch selftest: trial ${tr}: encoding is not systematic`);
    }

    const clean = bchDecode(cw);
    if (clean.errors !== 0 || !sameBits(clean.message, msg) || !sameBits(clean.codeword, cw)) {
      throw new Error(`bch selftest: trial ${tr}: clean codeword decoded with errors=${clean.errors}`);
    }

    const rx = new Uint8Array(cw);
    flipRandomBits(rx, BCH_T, rng, idx);
    const fixed = bchDecode(rx);
    if (fixed.errors !== BCH_T) {
      throw new Error(`bch selftest: trial ${tr}: ${BCH_T} errors injected, decoder reported ${fixed.errors}`);
    }
    if (!sameBits(fixed.message, msg) || !sameBits(fixed.codeword, cw)) {
      throw new Error(`bch selftest: trial ${tr}: ${BCH_T}-error word decoded to the wrong codeword`);
    }
  }

  // t + 1 errors: must not silently return the original codeword.
  if (trials === 0) {
    randomBits(msg, rng);
    cw = bchEncode(msg);
  }
  const rx = new Uint8Array(cw);
  flipRandomBits(rx, BCH_T + 1, rng, idx);
  try {
    const res = bchDecode(rx); // miscorrection to another codeword is allowed...
    if (sameBits(res.codeword, cw)) {
      throw new Error(`bch selftest: ${BCH_T + 1}-error word was decoded to the original codeword`);
    }
  } catch (e) {
    if (!(e instanceof BchDecodeError)) throw e; // ...and so is detection.
  }

  // Packing helpers.
  const packed = bitsToBytes(cw);
  if (packed.length !== 64 || !sameBits(bytesToBits(packed, BCH_N), cw)) {
    throw new Error("bch selftest: bitsToBytes/bytesToBits round-trip failed");
  }
}
