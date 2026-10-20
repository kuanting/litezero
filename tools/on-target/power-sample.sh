#!/bin/bash
# power-sample.sh -- sample the board's hwmon power/current/voltage rails while
# lz_bench runs a steady stream of drone-side handshakes.
#
#   ./power-sample.sh [--n N] [--hz R] [--idle S] [--rails REGEX] [--bench PATH] [--out DIR]
#
#   --n N        drone_stage iterations for `lz_bench --loop N`   (default 2000)
#   --hz R       sample rate in Hz                                (default 20)
#   --idle S     idle-baseline duration in seconds               (default 5)
#   --rails RE   only sum rails whose name matches RE (extended regex, e.g.
#                'VCCPSINTFP|VCCPSAUX'); default: every power rail found
#   --bench P    path to the lz_bench binary        (default: next to this script)
#   --out DIR    where power.csv / power-summary.json are written (default .)
#
# Outputs
#   power.csv            t_s,rail,value_raw,unit   (unit = uW | mA | mV, raw hwmon values)
#   power-summary.json   idle_w, active_w, delta_w, loop_n, loop_seconds,
#                        energy_per_handshake_mj = delta_w*loop_seconds/loop_n*1000
#
# Works with bash >= 4 and BusyBox userland (awk, sleep, date).  If the board
# exposes no hwmon rails, it reports rails_found: 0 and still records timing.
# HWMON_ROOT (default /sys/class/hwmon) can be overridden for testing.
export LC_ALL=C
set -u
HWMON_ROOT=${HWMON_ROOT:-/sys/class/hwmon}

N=2000; HZ=20; IDLE_S=5; RAILS_RE=''
BENCH="$(dirname "$0")/lz_bench"; OUTDIR='.'

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --n)     N=${2:?--n needs a value};     shift 2 ;;
    --hz)    HZ=${2:?--hz needs a value};   shift 2 ;;
    --idle)  IDLE_S=${2:?--idle needs a value}; shift 2 ;;
    --rails) RAILS_RE=${2:?--rails needs a regex}; shift 2 ;;
    --bench) BENCH=${2:?--bench needs a path}; shift 2 ;;
    --out)   OUTDIR=${2:?--out needs a dir}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "power-sample.sh: unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done
case "$N$HZ$IDLE_S" in *[!0-9.]*) echo "power-sample.sh: --n/--hz/--idle must be numeric" >&2; exit 1;; esac
[ -x "$BENCH" ] || { echo "power-sample.sh: benchmark binary not found/executable: $BENCH (run make first)" >&2; exit 1; }
mkdir -p "$OUTDIR" || exit 1
POWER_CSV="$OUTDIR/power.csv"; SUMMARY="$OUTDIR/power-summary.json"

# --- clock: EPOCHREALTIME (bash >= 5, us resolution) or /proc/uptime (10 ms) ---
if [ -n "${EPOCHREALTIME:-}" ]; then
  CLOCK=EPOCHREALTIME
  get_t() { T=$EPOCHREALTIME; }
else
  CLOCK=/proc/uptime
  get_t() { read -r T _ < /proc/uptime; }
fi

# --- enumerate hwmon rails ------------------------------------------------------
RAIL_FILES=(); RAIL_NAMES=(); RAIL_UNITS=()
for d in "$HWMON_ROOT"/hwmon*; do
  [ -d "$d" ] || continue
  hname=$(cat "$d/name" 2>/dev/null); hname=${hname:-${d##*/}}
  for f in "$d"/power*_input "$d"/curr*_input "$d"/in*_input; do
    [ -f "$f" ] || continue
    base=${f##*/}; stem=${base%_input}
    case "$stem" in power*) unit=uW ;; curr*) unit=mA ;; in*) unit=mV ;; *) continue ;; esac
    read -r v 2>/dev/null < "$f" || { echo "  skip (unreadable): $f"; continue; }
    label=''
    [ -f "$d/${stem}_label" ] && label=$(tr -c 'A-Za-z0-9_.+-' '_' < "$d/${stem}_label" 2>/dev/null)
    label=${label%_}   # the trailing newline became '_'
    RAIL_FILES+=("$f"); RAIL_UNITS+=("$unit")
    RAIL_NAMES+=("${hname}/${stem}${label:+:$label}")
  done
done
NRAILS=${#RAIL_FILES[@]}

echo "== hwmon rails found: $NRAILS (clock: $CLOCK) =="
i=0
while [ "$i" -lt "$NRAILS" ]; do
  read -r v 2>/dev/null < "${RAIL_FILES[$i]}" || v='?'
  printf '  %-40s %12s %-3s  %s\n' "${RAIL_NAMES[$i]}" "$v" "${RAIL_UNITS[$i]}" "${RAIL_FILES[$i]}"
  i=$((i+1))
done
if [ "$NRAILS" -eq 0 ]; then
  echo "  (no power*/curr*/in*_input files under $HWMON_ROOT: the board exposes no"
  echo "   INA226/PMBus monitor to Linux; use an external meter. Timing is still recorded.)"
fi

# --- sampler --------------------------------------------------------------------
PERIOD=$(awk -v hz="$HZ" 'BEGIN { if (hz <= 0) hz = 1; printf "%.4f", 1 / hz }')
if ! sleep 0.01 2>/dev/null; then
  echo "warning: this sleep lacks fractional seconds; sampling at 1 Hz" >&2
  PERIOD=1; HZ=1
fi

sample_loop() {   # background: one row per rail per period until killed
  local i v
  while :; do
    get_t
    i=0
    while [ "$i" -lt "$NRAILS" ]; do
      if read -r v 2>/dev/null < "${RAIL_FILES[$i]}"; then
        printf '%s,%s,%s,%s\n' "$T" "${RAIL_NAMES[$i]}" "$v" "${RAIL_UNITS[$i]}"
      fi
      i=$((i+1))
    done
    sleep "$PERIOD"
  done
}

printf 't_s,rail,value_raw,unit\n' > "$POWER_CSV"
SAMPLER=''
if [ "$NRAILS" -gt 0 ]; then
  sample_loop >> "$POWER_CSV" &
  SAMPLER=$!
  trap '[ -n "$SAMPLER" ] && kill "$SAMPLER" 2>/dev/null' EXIT
fi

echo "== idle baseline: ${IDLE_S}s at ${HZ} Hz =="
get_t; T_IDLE0=$T
sleep "$IDLE_S"
get_t; T_ACT0=$T

echo "== active: $BENCH --loop $N =="
LOOP_JSON=$("$BENCH" --loop "$N" 2>&1 >/dev/null)
BENCH_RC=$?
get_t; T_ACT1=$T

if [ -n "$SAMPLER" ]; then
  kill "$SAMPLER" 2>/dev/null; wait "$SAMPLER" 2>/dev/null; SAMPLER=''
fi
if [ "$BENCH_RC" -ne 0 ]; then
  echo "power-sample.sh: lz_bench exited with status $BENCH_RC:" >&2
  printf '%s\n' "$LOOP_JSON" >&2
fi
LOOP_N=$(printf '%s\n' "$LOOP_JSON" | sed -n 's/.*"loop_n":\([0-9]*\).*/\1/p' | tail -n 1)
LOOP_SECONDS=$(printf '%s\n' "$LOOP_JSON" | sed -n 's/.*"loop_seconds":\([0-9.eE+-]*\).*/\1/p' | tail -n 1)
DATE_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)

# --- aggregate: per-rail idle/active means, then total power --------------------
# Power rails (uW) are summed directly.  If there are none, curr<k> (mA) is
# paired with in<k> (mV) of the same hwmon device and P = V*I is summed.
awk -F, -v t0="$T_IDLE0" -v t1="$T_ACT0" -v t2="$T_ACT1" -v re="$RAILS_RE" \
    -v loop_n="$LOOP_N" -v loop_s="$LOOP_SECONDS" -v idle_s="$IDLE_S" -v hz="$HZ" \
    -v clock="$CLOCK" -v date="$DATE_UTC" -v rc="$BENCH_RC" -v nrails="$NRAILS" '
NR > 1 && NF == 4 {
  t = $1 + 0; r = $2; v = $3 + 0
  if (!(r in unit)) { unit[r] = $4; order[++nr] = r }
  if (t >= t0 && t < t1)       { is[r] += v; ic[r]++ }
  else if (t >= t1 && t <= t2) { as[r] += v; ac[r]++ }
}
function mean(sum, cnt) { return cnt > 0 ? sum / cnt : 0 }
function jnum(x, ok)    { return ok ? sprintf("%.6f", x) : "null" }
END {
  method = "none"; nsum = 0; iw = 0; aw = 0
  for (k = 1; k <= nr; k++) {                       # 1. direct power rails
    r = order[k]
    if (unit[r] == "uW" && (re == "" || r ~ re) && ic[r] > 0 && ac[r] > 0) {
      iw += mean(is[r], ic[r]) / 1e6; aw += mean(as[r], ac[r]) / 1e6
      summed[++nsum] = r
    }
  }
  if (nsum > 0) method = "power_rails"
  else {                                            # 2. V*I pairs per hwmon device
    for (k = 1; k <= nr; k++) {
      r = order[k]; if (unit[r] != "mA" || !(re == "" || r ~ re)) continue
      split(r, a, "/"); split(a[2], b, ":"); stem = b[1]
      if (!match(stem, /[0-9]+$/)) continue
      idx = substr(stem, RSTART)
      vr = ""
      for (j = 1; j <= nr; j++) {
        split(order[j], c, "/"); split(c[2], e, ":")
        if (c[1] == a[1] && e[1] == "in" idx) { vr = order[j]; break }
      }
      if (vr == "" || ic[r] == 0 || ac[r] == 0 || ic[vr] == 0 || ac[vr] == 0) continue
      iw += mean(is[vr], ic[vr]) / 1000 * mean(is[r], ic[r]) / 1000
      aw += mean(as[vr], ac[vr]) / 1000 * mean(as[r], ac[r]) / 1000
      summed[++nsum] = vr "*" r
    }
    if (nsum > 0) method = "v_times_i"
  }
  ok = (method != "none"); have_loop = (loop_s != "" && loop_n + 0 > 0 && rc == 0)
  dw = aw - iw
  printf "{\n"
  printf "  \"rails_found\": %d,\n", nrails
  printf "  \"power_method\": \"%s\",\n", method
  printf "  \"rails_summed\": ["
  for (k = 1; k <= nsum; k++) printf "%s\"%s\"", (k > 1 ? ", " : ""), summed[k]
  printf "],\n"
  printf "  \"rails_filter\": %s,\n", (re == "" ? "null" : "\"" re "\"")
  printf "  \"idle_w\": %s,\n  \"active_w\": %s,\n  \"delta_w\": %s,\n", jnum(iw, ok), jnum(aw, ok), jnum(dw, ok)
  printf "  \"loop_n\": %s,\n", (loop_n == "" ? "null" : loop_n)
  printf "  \"loop_seconds\": %s,\n", (loop_s == "" ? "null" : loop_s)
  printf "  \"handshake_ms\": %s,\n", jnum(have_loop ? loop_s / loop_n * 1000 : 0, have_loop)
  printf "  \"energy_per_handshake_mj\": %s,\n", jnum(have_loop ? dw * loop_s / loop_n * 1000 : 0, ok && have_loop)
  printf "  \"idle_seconds\": %s,\n  \"sample_hz\": %s,\n  \"clock\": \"%s\",\n", idle_s, hz, clock
  printf "  \"t_idle_start\": %s,\n  \"t_active_start\": %s,\n  \"t_active_end\": %s,\n", t0, t1, t2
  printf "  \"bench_exit_code\": %d,\n  \"date_utc\": \"%s\",\n", rc, date
  printf "  \"rails\": [\n"
  for (k = 1; k <= nr; k++) {
    r = order[k]
    printf "    {\"rail\": \"%s\", \"unit\": \"%s\", \"idle_mean\": %s, \"idle_samples\": %d, \"active_mean\": %s, \"active_samples\": %d}%s\n", \
      r, unit[r], jnum(mean(is[r], ic[r]), ic[r] > 0), ic[r], jnum(mean(as[r], ac[r]), ac[r] > 0), ac[r], (k < nr ? "," : "")
  }
  printf "  ]\n}\n"
  # human-readable summary on stderr so stdout stays clean for the JSON file
  printf "== summary ==\n" > "/dev/stderr"
  printf "  rails_found=%d  power_method=%s  rails_summed=%d\n", nrails, method, nsum > "/dev/stderr"
  if (ok) printf "  idle %.4f W   active %.4f W   delta %.4f W\n", iw, aw, dw > "/dev/stderr"
  if (have_loop) printf "  loop_n=%s  loop_seconds=%s  handshake_ms=%.3f\n", loop_n, loop_s, loop_s / loop_n * 1000 > "/dev/stderr"
  if (ok && have_loop) printf "  energy_per_handshake_mj=%.4f\n", dw * loop_s / loop_n * 1000 > "/dev/stderr"
  if (have_loop && loop_s + 0 < 2) printf "  note: active window < 2 s; use a larger --n for more active samples\n" > "/dev/stderr"
}' "$POWER_CSV" > "$SUMMARY"

echo "wrote $POWER_CSV and $SUMMARY"
exit "$BENCH_RC"
