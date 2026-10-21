# LiteZero

[![CI](https://github.com/kuanting/litezero/actions/workflows/ci.yml/badge.svg)](https://github.com/kuanting/litezero/actions/workflows/ci.yml)

Reference implementation, attack battery, and verification artifacts for the paper

> **"LiteZero: A Provably Secure Hardware-Anchored AKE for MAVLink-Based Zero-Trust Internet of Drones"**
> Kuan-Ting Lai, *submitted to IEEE Internet of Things Journal*, 2026.

LiteZero is a lightweight three-party authenticated key exchange (AKE) for the
Internet of Drones in which:

- the **drone's** long-term ECC key is sealed under a key regenerated on demand
  from a physical unclonable function (PUF) — no long-term secret is ever stored
  in plaintext;
- the **cloud** is reduced to a zero-trust *authorization signer* — it issues
  short-lived signed tokens but is excluded from session-key derivation, so a
  breached cloud cannot recover any session key, past or future;
- the **user** and drone derive session keys directly via ephemeral ECDH, bound
  to the cloud token and the full handshake transcript;
- the secured session carries **real MAVLink v2** — the de facto drone
  command-and-control protocol of ArduPilot and PX4, which is plaintext on the
  wire by default — making LiteZero a drop-in secure channel for the traffic
  drones actually fly on.

This repository lets you verify, without an FPGA in hand, that the combined
design defeats every attacker class enumerated in the paper.

## Requirements

- **Node.js ≥ 22.7** (Node 24 LTS recommended; pinned in `.nvmrc`).
  The TypeScript sources run natively via `--experimental-transform-types` —
  there is **no build step and zero runtime dependencies** (`"dependencies": {}`;
  every cryptographic primitive is a direct call into Node's standards-validated
  `crypto` library).
- Optional: `python3` + `pip install pymavlink` for the MAVLink wire-compatibility
  check, [Bun](https://bun.sh) for the cross-runtime benchmark, and
  [Verifpal](https://verifpal.com) **0.53.0** for the symbolic models —
  the last release of the classic Verifpal language, and the version the
  models are verified under. Releases 0.60 and later (including 1.x) reserve
  `g` and reject the classic `G^` notation, so they do not parse these models;
  the older 0.27.x line parses them but its pre-rewrite engine is orders of
  magnitude slower.

## Quick start

```bash
git clone https://github.com/kuanting/litezero.git
cd litezero            # no npm install needed — zero dependencies

npm run attack         # 22-scenario attack battery, 40 reps each (880/880 defended)
npm run matrix         # 24-scenario capability matrix (18 capabilities x 7 security goals)
npm run spec:check     # code vs spec/litezero-v1.json: every label, salt, info, AAD, IV, length
npm run demo           # happy-path handshake + encrypted session (rekey, token refresh, policy push)
npm run demo:mavlink   # real MAVLink v2 C2/telemetry flown through the encrypted tunnel
npm run reproduce      # one command: re-runs every experiment in the paper, writes ./out/
```

## Repository layout

| Path | Contents |
| --- | --- |
| `src/protocol/` | The LiteZero AKE itself: handshake state machines (`litezero.ts`), wire messages (`messages.ts`), schema-validating parser (`parser.ts`) |
| `src/crypto/` | Primitives (ECDH/ECDSA P-256, HKDF-SHA256, AES-256-GCM), CSPRNG wrapper, zeroizable secret buffers, software PUF model with a code-offset fuzzy extractor over a dependency-free BCH[511,259,30] decoder (`bch.ts`, `gf512.ts`) |
| `spec/` | `litezero-v1.json`: the authoritative wire/key-schedule constants, checked against the code by `npm run spec:check` |
| `src/services/` | The three principals: `cloud.ts` (authorization signer), `drone.ts` (PUF-anchored responder), `user.ts` (initiator) |
| `src/mavlink/` | Hand-rolled, spec-accurate MAVLink v2 codec (~700 lines, zero dependencies): X.25 CRC with per-message `CRC_EXTRA`, streaming parser, common-dialect messages, flight stack + GCS mission generator |
| `src/attacks/` | 22 attack scenarios (MITM, replay, KCI, UKS, stolen cloud key, captured drone, MAVLink injection, PUF fault injection, ...) plus the capability matrix |
| `src/transport/` | In-process and WebSocket transports |
| `scripts/` | Entry points for every npm script, incl. `reproduce.sh` and the dead-secret lint |
| `models/` | Six Verifpal symbolic models (authentication, secrecy, key-compromise impersonation, intra-session forward secrecy, cloud compromise, post-session long-term-key leak) with field names/order matching `src/protocol/messages.ts` |
| `docs/` | `robust-verification.md` (verification methodology), `datasheet-audit.md` (20-row spec-vs-datasheet audit of every hardware claim) |
| `tools/` | `mavlink_interop_check.py` — byte-level interop check against reference pymavlink; `on-target/` — C/OpenSSL benchmark + power sampler for the ZCU104 |

## All commands

| Command | What it does |
| --- | --- |
| `npm run attack` (= `npm test`) | Attack battery: 22 scenarios x 40 repetitions, each must abort the handshake or fail to open a session with the intended peer |
| `npm run matrix` | Capability-based cross-check: 24 scenarios over 18 attacker capabilities and 7 security goals, with explicit concession list |
| `npm run harden` | Drone-hardening regression tests (reboot replay, nonce cache fail-closed, per-epoch AEAD caps, GCM tag/IV enforcement) |
| `npm run spec:check` / `spec:latex` | Verify every label, HKDF salt/info, AAD, IV layout, key split and field length against `spec/litezero-v1.json`; `spec:latex` also emits the paper's constants table |
| `npm run bench:wire` | Message sizes (JSON as sent, binary and compact lower bounds), per-party operation counts (checked against the paper's table), and storage per party |
| `npm run puf:characterize` | Simulated-PUF sweep: inter-/intra-device Hamming distance, false-rejection rate vs noise and voting depth (exact binomial + Monte Carlo), leakage budget, regeneration cost |
| `npm run bch:test` | Self-test and timing of the BCH[511,259,30] encoder/decoder |
| `npm run on-target:ingest` | Render the ZCU104 results from `tools/on-target/results/` into the paper's table |
| `npm run demo` | Single-process happy path: enrollment, authorization, handshake, encrypted commands, in-band rekey/refresh/policy |
| `npm run demo:ws` | Same flow over real HTTP (cloud, `:4000`) and WebSocket (drone, `:4100`) transports |
| `npm run demo:mavlink` | A full GCS mission (ARM, TAKEOFF, GOTO, LAND) as genuine MAVLink v2 frames inside the AEAD session |
| `npm run mavlink:test` | MAVLink codec self-test (CRC vectors, round-trips, parser resync) |
| `npm run mavlink:interop` | Byte-compatibility against pymavlink, both directions (`pip install pymavlink` first) |
| `npm run bench` / `bench:bun` | Microbenchmarks (handshake latency, AEAD seal/open) under Node / Bun |
| `npm run lint:secrets` | Dead-secret static lint: every secret-producing call must be zeroized in the same function, or carry a documented `@secret-escapes` exemption |
| `npm run verifpal` / `verifpal:rerun` | Verify the six Verifpal models (requires `verifpal` **0.53.0** on PATH — releases 0.60+ do not parse the classic language); `verifpal:rerun` runs them one at a time with a timeout and writes a dated verdict record |
| `npm run typecheck` | `tsc --noEmit` under `strict: true` |
| `npm run reproduce` | Re-runs demo, battery, matrix, hardening tests, spec check, accounting, PUF sweep, MAVLink self-test, lint and benchmarks; writes text artifacts and a pass/fail digest to `out/` |

## The four-layer verification stack

The paper's claim is not just "the protocol is proven secure" but "the
implementation is kept honest with the proof". Four independent layers enforce
that:

1. **Verifpal symbolic models** (`models/`) — six models, seventeen queries:
   session-root and MAC-key secrecy, key confirmation, user and authorization
   authentication, drone authentication under a pre-handshake leak of `sk_U`
   (key-compromise impersonation), intra-session forward secrecy across an
   in-band rekey, secrecy of both endpoints' keys under a leaked cloud
   signing key `sk_C` (the zero-trust lemma; see the model header for why the
   hello-signature authentication query is not used there), and session
   secrecy after a post-session leak of both long-term secrets `sk_U` and
   `d_D` (handshake forward secrecy). All verify under an active Dolev-Yao attacker. The models
   hash the transcript, split the 64-byte HKDF master into `ks || km` and
   derive the directional keys from `ks` exactly as the code does; message
   names and field order are identical to the TypeScript types.
2. **Attack battery + capability matrix** (`src/attacks/`) — every scenario
   instantiates a full protocol run and injects active-attacker behavior; each
   defense traces to a specific game hop, freshness rule, or lemma of the
   paper's proof. The matrix cross-checks the battery against compound
   capabilities no single hand-written scenario exercises. Three fault-
   injection scenarios corrupt the helper data, the sealed records and the PUF
   read itself and check that the drone fails closed and recovers.
   **Spec check** (`spec/litezero-v1.json`, `npm run spec:check`): the labels,
   HKDF salts and infos, AADs, IV layout, key split and field lengths the
   proof relies on are verified against the code on every commit.
3. **Dead-secret static lint** (`scripts/dead-secret-lint.ts`) — a
   zero-dependency lint that pins approved secret-producing primitives to
   approved zeroization sinks. It caught three real zeroization bugs during
   rollout and is clean over all source files; it runs in CI on every push.
4. **Spec-vs-datasheet audit** (`docs/datasheet-audit.md`) — every hardware
   claim in the papers is pinned to a vendor datasheet page or a code location.

## Cryptographic realism (and the one deliberate model)

All cryptography is real and standards-aligned (NIST SP 800-56A, SP 800-108,
SP 800-38D, SP 800-133, RFC 5869/8446): ECDH and ECDSA on `prime256v1`,
HKDF-SHA256, AES-256-GCM, constant-time tag comparison, CSPRNG-only key
generation (the RNG wrapper refuses to be seeded on the live key-generation
path).

The single simulated component is the PUF: a software model of a
ring-oscillator PUF whose raw reads flip each bit with probability
`PUF_NOISE_PROB` (default 5 %), recovered by majority voting over
`PUF_MAJORITY_READS` reads (default 3) and a code-offset fuzzy extractor over
three BCH[511,259,t=30] blocks (`src/crypto/bch.ts`), then fed to a seeded
strong extractor (HKDF with a stored 32-byte salt) with a keyed helper-data
tag. The drone's static scalar is sealed in a two-level hierarchy: the
PUF-derived KEK wraps a device wrapping key, which wraps the scalar, as in the
vendor black-key flow. `npm run puf:characterize` reports the model's
uniqueness, reliability, false-rejection rate and leakage budget. It
reproduces the *behavior* the protocol relies on — a stable per-device key
regenerated on demand, uncloneable without the seed, failing closed on
tampered helper data — but is **not** silicon: its entropy rate is 1 by
construction. The companion systems paper covers the real Zynq UltraScale+
hardware platform; `tools/on-target/` measures the handshake primitives on
that board.

## MAVLink integration

The application payload inside the secure session is **real MAVLink v2**,
encoded by the in-repo zero-dependency codec in `src/mavlink/`. Frames are
byte-compatible with reference `pymavlink` in both directions
(`npm run mavlink:interop`). Because bare MAVLink has no confidentiality and
only weak, rarely-deployed optional signing, the `mavlink-injection` scenario
demonstrates the point of the tunnel: a forged-but-valid disarm command — which
would kill a bare MAVLink link — is rejected without a session key, and no
plaintext C2 ever appears on the wire.

## Reproducing the paper's results

```bash
npm run reproduce
```

re-runs every experiment from a clean tree and writes the logs, the LaTeX
table fragments (`out/*.tex`), `out/bench-node.{json,csv}` (with the
measurement environment recorded inside), and a top-level `out/summary.txt`.
Nothing is seeded except the PUF characterization sweep: all key material
comes from the OS CSPRNG (the RNG wrapper refuses to be seeded on the key-
generation path), so a repetition reproduces verdicts and timing
distributions, not byte-identical traces. Expected results: 22/22 attack
scenarios defended over 40 repetitions each (880/880 individual runs), 24/24
capability-matrix scenarios defended with 10/10 expected-defense entries
covered, 6/6 hardening tests, spec check with 0 mismatches, op counts equal to
the paper's table.

## Development

CI (`.github/workflows/ci.yml`) runs the typecheck, the dead-secret lint, the
spec check, the full attack battery, the capability matrix, the hardening
tests, the BCH self-test, the quick PUF sweep, the accounting script, the
MAVLink self-test, and a benchmark smoke pass on every push and pull request.
To run the dead-secret lint and the spec check automatically before each
commit, enable the versioned hook once per clone:

```bash
git config core.hooksPath .githooks
```

## Citing

```bibtex
@article{Lai2026LiteZero,
  author  = {Kuan-Ting Lai},
  title   = {LiteZero: A Provably Secure Hardware-Anchored {AKE} for
             {MAVLink}-Based Zero-Trust Internet of Drones},
  journal = {IEEE Internet of Things Journal},
  year    = {2026},
  note    = {Under review}
}
```

See `PLAN.md` for the full design history, protocol diagram, and attack matrix.

## License

This code is released for academic and research use under the
[Creative Commons Attribution-NonCommercial 4.0 International](https://creativecommons.org/licenses/by-nc/4.0/)
license (see `LICENSE`). You may share and adapt it for non-commercial
purposes with attribution. For commercial licensing, contact the author.
