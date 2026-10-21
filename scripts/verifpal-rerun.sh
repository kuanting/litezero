#!/usr/bin/env bash
# Run every Verifpal model one at a time and record a reproducible verdict log.
#
# Usage: bash scripts/verifpal-rerun.sh [model ...]
#   default models: auth secrecy kci fs cloud-compromise ltk-fs
#
# Each model runs under `timeout` (default 3 h, env VERIFPAL_TIMEOUT) and
# `nice`; its stdout is filtered on the fly to the verdict lines, so the logs
# stay small (raw Verifpal output can reach gigabytes). The record written to
# models/rerun-<date>.txt follows the format of the 2026-09-21 rerun and can be
# copied over models/expected.txt once reviewed.

set -uo pipefail
HERE=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$HERE"
VERIFPAL=${VERIFPAL:-verifpal}
TMO=${VERIFPAL_TIMEOUT:-3h}
MODELS=("$@")
[ ${#MODELS[@]} -eq 0 ] && MODELS=(auth secrecy kci fs cloud-compromise ltk-fs)
STAMP=$(date +%Y-%m-%d)
LOGDIR=models/rerun-logs; mkdir -p "$LOGDIR"
REC="models/rerun-$STAMP${RERUN_TAG:+-$RERUN_TAG}.txt"
EXP="models/expected.txt.new"

{
  echo "# Verifpal rerun of the LiteZero models (sequential, one model at a time, timeout $TMO each)"
  echo "# verifpal: $($VERIFPAL 2>&1 | grep -m1 -oE 'Verifpal [0-9.]+' || echo unknown) | host: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //') | threads: $(nproc)"
  echo "# started: $(date -Iseconds)"
  echo "# model file hashes (sha256):"
  for m in "${MODELS[@]}"; do echo "#   $(sha256sum models/litezero-$m.vp)"; done
  echo "# wall-clock per model (includes process start and log I/O):"
} > "$REC"

for m in "${MODELS[@]}"; do
  f="models/litezero-$m.vp"; log="$LOGDIR/$m.txt"
  t0=$(date +%s)
  timeout "$TMO" nice -n 10 "$VERIFPAL" verify "$f" 2>&1 \
    | grep -a --line-buffered -v -E '^[[:space:]]*│|Deduction|^[[:space:]]*$' > "$log"
  rc=${PIPESTATUS[0]}
  t1=$(date +%s); wall=$((t1 - t0))
  pass=$(grep -c 'Pass' "$log"); failn=$(grep -c 'Fail' "$log")
  printf '#   MODEL %s rc=%s wall=%dm%02ds pass_lines=%s fail_lines=%s\n' "$m" "$rc" $((wall/60)) $((wall%60)) "$pass" "$failn" >> "$REC"
done
echo "# finished: $(date -Iseconds)" >> "$REC"
echo "# Excerpt below: summary box + Pass/Fail lines per model (same filter as models/expected.txt)." >> "$REC"

: > "$EXP"
for m in "${MODELS[@]}"; do
  log="$LOGDIR/$m.txt"
  { echo "### litezero-$m ###"; grep -E 'queries pass|queries fail' "$log" | sed 's/[[:space:]]*$//' | head -1; grep -E '^\s*(Pass|Fail)' "$log" | sed 's/[[:space:]]*$//'; } | tee -a "$EXP" >> "$REC"
done
echo "ALL_DONE" | tee -a "$EXP" >> "$REC"
echo "[verifpal-rerun] record: $REC ; candidate expected file: $EXP"
grep -q 'Fail' "$EXP" && { echo "[verifpal-rerun] at least one query FAILED"; exit 1; }
grep -q 'rc=0' "$REC" || { echo "[verifpal-rerun] no model finished"; exit 1; }
exit 0
