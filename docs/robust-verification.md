# Robust verification report — LiteZero v2

This document summarises the verification work that closes the post-mortem
"big miss" from v1 — where reviewers found two protocol flaws (stolen
`sk_C` sufficed; bearer-token splice with attacker-chosen `E_U`) that the
v1 battery did not enumerate.

## 1. What was insufficient in v1

The v1 verification stack had three quiet holes:

- **Prose-only formal argument.** Security goals were narrated rather than
  probed against a machine-checked model. A reviewer-typed query
  "does the drone accept a session opened by someone who has `sk_C` but
  not `sk_U`?" had no automated answer.
- **Scenario-based attack battery.** The seven v1 scenarios were chosen
  because they sounded representative (MITM, replay, spoof, ...). There
  was no enumeration of attacker *capabilities* — so compound capabilities
  that the v1 scenarios did not individually exercise (leaked `sk_C` +
  replay, captured token + attacker-chosen `E_U`) were silently outside
  coverage.
- **No spec-vs-datasheet audit.** The v1 paper asserted a P-256 ECC
  accelerator in the Zynq CSU. This is not what the silicon provides.
  The claim survived review because no one cross-checked it against
  UG1085.

## 2. What is in place now

### 2.1 Machine-checked symbolic models
Four Verifpal models under [`models/`](../models/) encode the v2 protocol —
two-branch ECDH with `ikm = (e_D · E_U) ∥ (d_D · E_U)`, drone-verified
`σ_U^hello` over `(tok ∥ E_U ∥ n_U)`, cloud-signed token binding `P_D` (and
no user key; the drone uses its pinned `pk_U`), and the transcript-bound key schedule
(`HKDF info = master-label ∥ transcript`, added in the 2026-09 major
revision) — under an active Dolev–Yao attacker. Eight queries in total:

- `litezero-auth.vp` (2): user → drone authentication via `σ_U` against the
  pinned user key; user → cloud authentication of the authorization request.
- `litezero-secrecy.vp` (3): session MAC-key confidentiality (`km_u`),
  application-data confidentiality (`m_u`), and user → drone authentication of
  the finished MAC (`macU`) against an active MITM.
- `litezero-kci.vp` (1): key-compromise impersonation — `sk_U` is `leaks`-ed
  to the attacker *before* the handshake, and drone → user authentication of
  `macD` must still hold: the attacker with the user's long-term key can
  impersonate the user, but not the drone, because `macD` requires the static
  PUF-anchored branch `d_D · E_U`.
- `litezero-fs.vp` (2): intra-session forward secrecy across an in-band epoch
  rekey — fresh ephemeral points are exchanged *inside* the authenticated AEAD
  channel, time advances via `phase[1]`, the retired epoch-0 keys are
  `leaks`-ed in `phase[2]`, and new-epoch key (`kU2_u`) and message (`m_u2`)
  confidentiality must survive.

Machine-checked coverage is stated candidly: unknown key-share and
post-compromise recovery are not modeled here — they are argued analytically
(the transcript, which enters the key schedule, binds both identities; recovery
is the owner re-pinning flow) and exercised by the executable battery below.

Run:

```
npm run verifpal        # = verifpal verify models/litezero-{auth,secrecy,kci,fs,cloud-compromise,ltk-fs}.vp
npm run verifpal:rerun  # one model at a time, with timeout; writes models/rerun-<date>.txt
```

Expected: all seventeen queries across the six models hold; the reference output
is `models/expected.txt`. The models hash the transcript, split the HKDF master
into `ks || km` and derive the directional keys from `ks` (as the code does),
and carry the `lz/authz/v1` label; `litezero-cloud-compromise.vp` leaks `sk_C`
from the start (the zero-trust lemma) and `litezero-ltk-fs.vp` leaks `sk_U`
and `d_D` after the session (handshake forward secrecy).
(**Classic-language Verifpal required; verified under 0.53.0**, the last
classic release — 0.60+ and 1.x reserve `g`, reject the classic `G^`
notation, and do not parse the models; the older 0.27.x line parses them but
is orders of magnitude slower. If verifpal is absent the symbolic check is
*pending* and the executable battery below is the operative evidence.)

### 2.2 Capability-based attack battery
`src/attacks/capabilities.ts` declares eighteen attacker capabilities and
seven security goals; `scripts/run-capability-matrix.ts` runs every
scenario and cross-checks both (a) per-scenario `defended` outcome
against the declared expectation and (b) coverage of
`EXPECTED_DEFENSES` entries via capability subsumption.

Capabilities (v1.1 added `replay_old_hello`, `inject_pre_session`,
`leak_old_epoch_key`; the 2026-10 resubmission added the three fault-injection
capabilities):

```
observe_transit, tamper_transit, replay_old_token, replay_old_frame,
leak_cloud_db, leak_sk_C, leak_sk_U,
capture_drone_diff_silicon, capture_drone_same_silicon,
rogue_peer, unknown_key_share, kci_drone_static,
replay_old_hello, inject_pre_session, leak_old_epoch_key,
tamper_helper_data, tamper_sealed_blob, fault_puf_read
```

Goals (`G1`-`G7`): session-key confidentiality, mutual auth, forward
secrecy, replay resistance, zero-trust, post-compromise recovery, fail-closed
under PUF/seal faults.

Scenarios now in battery: 21. The v1.1 continuous-verification hardening
added four — `hello-replay` (single-use `n_U` cache), `pre-ack-injection`
(no data actioned before `τ_U` confirms the session), `stale-epoch-rekey`
(retired-epoch frame rejected after an in-band rekey), and `forged-refresh`
(only cloud-signed refresh/policy is applied) — on top of the 16 from v2; and
`mavlink-injection` carries real MAVLink v2 as the session payload and shows a
forged-but-valid command is rejected with no plaintext C2 on the wire.

Current status (2026-10 resubmission):

```
capability matrix : 24/24 scenarios defended, 10/10 expected-defense entries covered
attack battery     : 22/22 scenarios defended, 40/40 runs → 880/880 outcomes
hardening tests    : 6/6
spec check         : 56 constants verified, 0 mismatches (spec/litezero-v1.json)
```

(The capability matrix adds `replay-and-tamper` and `powerful-attacker` on top
of the 22 in `run-attacks.ts`; the 40-run stability sweep is over the battery.
The three fault-injection scenarios — `fault-helper-data`, `fault-sealed-blob`,
`fault-puf-read` — corrupt the PUF helper data, the two sealed records and the
PUF read itself and check that the drone produces no key and no `finish`,
then recovers.)

Run:

```
npm run matrix
```

### 2.3 Dead-secret static lint
`scripts/dead-secret-lint.ts` scans `src/` for any binding whose
initializer is a secret-producing primitive (`pufRegenerate`,
`aesGcmDecrypt`, `ecdhSharedSecret`, `hkdf`) and requires the same
enclosing function to zeroize it via `.fill(0)`, `zeroize()`, or
`dispose()`. An `// @secret-escapes: <reason>` comment exempts bindings
that legitimately transfer ownership to the caller.

First run of this lint surfaced three real issues:

- `src/services/user.ts`: `z1`, `z2` (two-branch DH outputs) and `ikm`
  were not zeroized after session key extraction on the user side.
  Fixed.
- `src/attacks/captured-drone.ts`: `kek` from `pufRegenerate` not
  zeroized on the failure path. Fixed.
- `src/attacks/kci.ts`: same as above. Fixed.

Post-fix:

```
[dead-secret-lint] clean (43 files scanned)
```

Run:

```
npm run lint:secrets
```

### 2.4 Spec-vs-datasheet audit table
`docs/datasheet-audit.md` cross-references every hardware claim in both
papers against the Xilinx/AMD datasheets (UG1085, UG1283, XAPP1323,
XAPP1333) and the relevant NIST SPs. Twenty rows, all marked either
**CONFIRMED** or **REVISED** with the datasheet page or code location
that supports them. The "CSU has P-256 hardware" claim from v1 is
filed as row #4 with status **REVISED**.

### 2.5 Secret-type taxonomy (foundation)
`src/crypto/secret-types.ts` defines nominal brands for each kind of
secret (`UserSk`, `CloudSk`, `DronePufKek`, `DroneEcdhStatic`,
`EphemeralEcdhScalar`, `Z1`, `Z2`, `IkmTwoBranch`, `SessionMasterKm`,
`SessionSubKey`) and a lifecycle-audit registry. This is the hook for
later work: tagging sinks that accept only allowed kinds and running
`unDisposedSecrets()` at the end of each attack to flag leaks at
runtime in addition to the static scan.

## 3. Delta from v1

| Check | v1 | v2 / v1.1 |
|---|---|---|
| Symbolic formal model | none (prose) | Verifpal 0.53.0, six models, 17 queries (incl. KCI, `phase[1]` rekey FS, cloud compromise with drone-side key secrecy, post-session long-term-key leak) |
| Attack battery style | 7 named scenarios | 24 scenarios organised over 18 capabilities × 7 goals |
| Carried application protocol | toy strings | real MAVLink v2 (pymavlink wire-compatible), with a MAVLink-injection scenario |
| Attack battery catches reviewer flaws | no | yes — `stolen-cloud-key`, `token-bearer`, `powerful-attacker`, `replay-and-tamper` |
| Half-open / replay hardening | no | ack-gated session, single-use `n_U` cache, epoch gate (`hello-replay`, `pre-ack-injection`, `stale-epoch-rekey`) |
| Continuous verification | claimed, not implemented | in-band token refresh, epoch rekey, cloud-signed policy push (`forged-refresh`) |
| Hardware claims audited | no | 20-row table against UG1085/UG1283/XAPP1323/XAPP1333 |
| Secret-zeroization lint | none | zero-dep static scanner, clean over 43 files |
| Code-vs-spec consistency | none | `spec/litezero-v1.json` + `npm run spec:check` (labels, salts, infos, AADs, IVs, lengths, parser rules) |
| PUF model | zero noise, XOR sketch, unkeyed tag, one-level seal | 5 % read noise, 3-read voting, 3×BCH[511,259,30] code-offset extractor, seeded HKDF extractor, keyed tag, two-level seal (KEK → K_W → d_D) |
| Post-fix zeroization bugs found | n/a | 3 (user-side `z1`/`z2`/`ikm` + two `kek` paths) |
| Hardware ECC accelerator claim | asserted | REVISED: software P-256 in PS DRAM with mlock + XMPU-isolated aperture |

## 4. What is still out of scope

- **Side-channel analysis** on the physical board (power, timing,
  EM). The v2 threat model assumes a logical attacker; physical-access
  side channels are a separate piece of work and not part of this
  verification package.
- **Formal game-hop proof** with reductions to the Gap-DH and ECDSA-EUF
  assumptions. The LiteZero paper Section V gives a Theorem 1 statement
  in the Bellare-Rogaway multi-stage AKE model; a machine-checked proof
  in EasyCrypt or CryptoVerif is future work.
- **ProVerif / Tamarin port.** The Verifpal model is the symbolic check
  used here. A port to ProVerif or Tamarin (unbounded sessions, richer
  equational theory, injective-agreement lemmas for the rekey ratchet) is
  deferred to the companion protocol paper (`LiteZero_AKE_IoTJ`), which
  carries the full formal treatment.
- **Property-based and fuzz testing** (fast-check / Hypothesis). The
  capability matrix is the most targeted layer; compounded randomised
  inputs would add confidence against the "surprise" class of bug but
  are not yet integrated.
- **Independent red-team pass.** We rely on the reviewers' adversarial
  probing as the external check; a standing external-red-team policy
  would be an ongoing engineering investment, not a one-shot
  verification step.

## 5. Reproduce

```
cd LiteZero_sim
npm install            # no runtime deps, installs dev toolchain only
npm run attack         # 22/22 battery scenarios defended
npm run matrix         # 24/24 scenarios defended, 10/10 coverage entries
npm run harden         # 6/6 hardening tests
npm run spec:check     # 0 mismatches against spec/litezero-v1.json
npm run bench:wire     # message sizes, op counts (match the paper's table), storage
npm run puf:characterize --quick
npm run mavlink:test   # in-repo MAVLink v2 codec self-test
npm run lint:secrets   # dead-secret static scanner clean
npm run verifpal       # all 17 queries hold across the six models (Verifpal 0.53.0, installed separately)
python3 tools/mavlink_interop_check.py  # optional: pymavlink wire-compat (pip install pymavlink)
```
