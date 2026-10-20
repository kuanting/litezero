// GF(2^9) arithmetic for the BCH code in bch.ts.
//
// The field is GF(2)[x] / (x^9 + x^4 + 1).  That polynomial (0x211) is
// primitive, so alpha = x generates the multiplicative group of order
// 2^9 - 1 = 511 and every non-zero element is alpha^i for a unique
// i in [0, 511).  Elements are stored as 9-bit integers whose bit j is the
// coefficient of x^j.
//
// Multiplication and inversion go through exp/log tables (Lin & Costello,
// "Error Control Coding", 2nd ed., sec. 2.4): a * b = exp[log a + log b].
// The exp table is stored twice over so that `log a + log b` (at most 1020)
// never needs a modular reduction in the hot path.
//
// Dependency-free by design: nothing here touches node:crypto or the rest
// of the simulator.

/** Field extension degree m: GF(2^m). */
export const GF_M = 9;
/** Number of field elements, 2^m. */
export const GF_SIZE = 512;
/** Order of the multiplicative group, 2^m - 1. alpha^GF_ORDER = 1. */
export const GF_ORDER = 511;
/** Primitive polynomial x^9 + x^4 + 1, with the x^9 term as bit 9. */
export const GF_PRIM_POLY = 0x211;

/**
 * GF_EXP[i] = alpha^i for i in [0, 2*GF_ORDER). Entries i and i + GF_ORDER
 * are equal, so sums of two logs index it directly.
 */
export const GF_EXP: Uint16Array = new Uint16Array(2 * GF_ORDER);
/** GF_LOG[a] = i such that alpha^i = a, for a in [1, GF_SIZE). GF_LOG[0] is unused (0). */
export const GF_LOG: Uint16Array = new Uint16Array(GF_SIZE);

(function buildTables(): void {
  let x = 1;
  for (let i = 0; i < GF_ORDER; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    // x <- x * alpha, reducing by the primitive polynomial if bit 9 appears.
    x <<= 1;
    if (x & GF_SIZE) x ^= GF_PRIM_POLY;
  }
  if (x !== 1) {
    // alpha^511 must return to 1; if not, the polynomial is not primitive.
    throw new Error("gf512: 0x211 did not generate the full multiplicative group");
  }
  for (let i = GF_ORDER; i < 2 * GF_ORDER; i++) GF_EXP[i] = GF_EXP[i - GF_ORDER];
})();

/** Multiply two field elements. */
export function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

/** Multiplicative inverse. Throws on 0, which has no inverse. */
export function gfInv(a: number): number {
  if (a === 0) throw new RangeError("gf512: 0 has no inverse");
  return GF_EXP[GF_ORDER - GF_LOG[a]];
}

/** a^e for any integer exponent e (negative exponents use the inverse). 0^0 = 1. */
export function gfPow(a: number, e: number): number {
  if (!Number.isInteger(e)) throw new RangeError("gf512: exponent must be an integer");
  if (e === 0) return 1;
  if (a === 0) {
    if (e < 0) throw new RangeError("gf512: 0 has no inverse");
    return 0;
  }
  // log(a^e) = e * log a (mod GF_ORDER); normalise into [0, GF_ORDER).
  const l = ((GF_LOG[a] * e) % GF_ORDER + GF_ORDER) % GF_ORDER;
  return GF_EXP[l];
}

/** alpha^i for any integer i (reduced modulo GF_ORDER). */
export function gfExp(i: number): number {
  if (!Number.isInteger(i)) throw new RangeError("gf512: exponent must be an integer");
  return GF_EXP[((i % GF_ORDER) + GF_ORDER) % GF_ORDER];
}

/** Discrete log base alpha: the i in [0, GF_ORDER) with alpha^i = a. Throws on 0. */
export function gfLog(a: number): number {
  if (a === 0) throw new RangeError("gf512: log of 0 is undefined");
  if (!Number.isInteger(a) || a < 0 || a >= GF_SIZE) {
    throw new RangeError(`gf512: ${a} is not a field element`);
  }
  return GF_LOG[a];
}
