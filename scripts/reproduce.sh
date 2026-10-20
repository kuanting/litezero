#!/usr/bin/env bash
# One-command reproduction script for the LiteZero artefact evaluation.
#
# Re-runs every experiment reported in the paper from a clean working tree and
# prints a pass/fail summary (ACM "Artifacts Evaluated — Reusable" style:
# pinned Node version, text-only outputs, single entry point).
#
# Usage:
#   bash scripts/reproduce.sh
#
# Output directory: ./out/
#   - demo-log.txt                 : successful single-session handshake log
#   - attack-log.txt               : PASS/FAIL for each of the 22 attack scenarios (40 runs each)
#   - matrix-log.txt               : 24-scenario capability matrix + expected-defense coverage
#   - harden-log.txt               : drone-hardening regression tests
#   - spec-check-log.txt           : code-vs-spec consistency check (+ out/spec-constants.tex)
#   - wire-accounting.json / *.tex : message sizes, per-party operation counts, storage
#   - puf-characterization.*       : simulated-PUF reliability / uniqueness / FRR sweep
#   - bench-node.{json,csv}        : microbenchmarks under Node (environment recorded inside)
#   - bench-bun.{json,csv}         : microbenchmarks under Bun (skipped if absent)
#   - mavlink-log.txt              : MAVLink codec self-test
#   - summary.txt                  : top-level pass/fail digest
#
# Nothing here is seeded except the PUF characterization sweep (whose seed is
# printed in its output): all key material comes from the OS CSPRNG, so a
# repetition reproduces verdicts and timing distributions, not byte-identical
# traces. The Verifpal models are run separately (npm run verifpal:rerun).
#
# Exit code: 0 iff every step passed.

set -euo pipefail

HERE=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$HERE"
mkdir -p out

RED='\033[0;31m'; GREEN='\033[0;32m'; NC='\033[0m'
pass() { printf "${GREEN}PASS${NC}  %s\n" "$1" | tee -a out/summary.txt; }
fail() { printf "${RED}FAIL${NC}  %s\n" "$1" | tee -a out/summary.txt; }
NODE="node --experimental-transform-types --no-warnings"

: > out/summary.txt
echo "[reproduce] node=$(node --version) openssl=$(node -p process.versions.openssl) commit=$(git rev-parse --short HEAD 2>/dev/null || echo n/a)"

step() { # step <label> <logfile> <command...>
  local label=$1 log=$2; shift 2
  if "$@" > "out/$log" 2>&1; then pass "$label"; else fail "$label"; fi
}

step "demo handshake"                               demo-log.txt        $NODE scripts/run-demo.ts
step "attack battery (22 scenarios x 40 runs)"      attack-log.txt      $NODE scripts/run-attacks.ts
step "capability matrix (24 scenarios)"             matrix-log.txt      $NODE scripts/run-capability-matrix.ts
step "drone-hardening regression tests"             harden-log.txt      $NODE scripts/run-hardening-tests.ts
step "spec consistency check (+ LaTeX table)"       spec-check-log.txt  $NODE scripts/spec-check.ts --latex
step "wire / op / storage accounting"               wire-log.txt        $NODE scripts/bench-wire.ts
step "PUF characterization sweep (quick)"           puf-log.txt         $NODE scripts/puf-characterize.ts --quick
step "MAVLink codec self-test"                      mavlink-log.txt     $NODE scripts/mavlink-selftest.ts
step "dead-secret lint"                             lint-log.txt        $NODE scripts/dead-secret-lint.ts
BENCH_TRIALS=${BENCH_TRIALS:-10000} step "bench (Node)" bench-node.log   $NODE scripts/bench.ts
if command -v bun >/dev/null 2>&1; then
  BENCH_TRIALS=${BENCH_TRIALS:-10000} step "bench (Bun)" bench-bun.log bun scripts/bench.ts
else
  echo "[reproduce] bun not installed — skipping Bun column"
fi

echo "[reproduce] artefacts written to $HERE/out/"
grep -q '^.*FAIL' out/summary.txt && exit 1 || exit 0
