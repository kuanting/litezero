# LiteZero on-target benchmark (ZCU102 / ZCU104)

Self-contained harness that measures, on the drone's own processor, the
latency, memory footprint and power of the cryptographic primitives that make
up one LiteZero AKE handshake. It answers the reviewers' request for on-target
numbers; the TypeScript simulator in this repository measures protocol
behaviour, not hardware cost.

Target: AMD Zynq UltraScale+ ZCU104 or ZCU102 (same quad Cortex-A53 processing
system; name the results folder after the board you ran on, for example
`results/zcu102/`, and pass it to `npm run on-target:ingest`). The harness
needs OpenSSL >= 3.0. The stock PetaLinux 2022.2 image ships OpenSSL 1.1.1
(`/usr/lib/libcrypto.so.1.1`) and no compiler, so on that image the harness is
cross-compiled and run against its own `libcrypto.so.3`; see build option (d),
which is how the paper's numbers were taken. The harness runs on any Linux
with OpenSSL >= 3.0 and is validated on x86-64 as well, so a workstation can
be used for a dry run.

| File | Purpose |
| --- | --- |
| `lz_bench.c` | single-file C11 benchmark, OpenSSL 3.0 EVP API only |
| `Makefile` | native or PetaLinux-SDK cross build; `make size`, `make strip` |
| `power-sample.sh` | samples the board's hwmon power rails around a `--loop` run |
| `results/<board>/` | where the files from the board go (created on copy-back); `results/zcu102/` holds the run reported in the paper |

## What is measured

Every row is one complete call as a handshake implementation would issue it
(per-call OpenSSL context allocation, init and teardown included); all keys,
signatures, ciphertexts and inputs are generated once before timing, and the
algorithm implementations are fetched once at start-up. Each op runs 10
untimed warm-up iterations (`--warmup`) and then N timed trials (`--n`,
default 1000) with `clock_gettime(CLOCK_MONOTONIC_RAW)`.

| op | what one trial does |
| --- | --- |
| `ecdsa_sign` | ECDSA P-384, SHA-384 over a 48-byte message, DER output |
| `ecdsa_verify` | verify the signature above |
| `ecdh_keygen` | P-384 key pair (ephemeral `e_D` / `e_U`) |
| `ecdh_derive` | on-curve check of the peer point + one P-384 scalar multiplication |
| `ecdh_derive_fullcheck` | same, but through `EVP_PKEY_derive_set_peer()`: OpenSSL 3.0's default *full* public-key check adds a second scalar multiplication (about 2x). Reported so the stock-OpenSSL cost is visible; not used by the composites |
| `hkdf_80B` | HKDF-SHA384 extract+expand: 96-byte IKM, 32-byte salt, 66-byte info, 80-byte output (the master key) |
| `hkdf_32B` | HKDF-SHA384: 32-byte IKM, empty salt, 20-byte info, 32-byte output (a directional subkey) |
| `hmac_sha384` | 48-byte key, 56-byte message (a finished MAC) |
| `sha384_512B` | SHA-384 over 512 bytes |
| `aes_gcm_seal_16B` / `aes_gcm_open_16B` | AES-256-GCM, 12-byte IV, 32-byte AAD, 16-byte payload |
| `aes_gcm_seal_1KB` / `aes_gcm_open_1KB` | same with a 1024-byte payload |
| `puf_unseal_sw` | two chained AES-256-GCM opens (32 and 48 bytes): unwrap the wrapping key, then unwrap the scalar under it. This is only the software half of the PUF-anchored unwrap; see "Not measured" |
| `drone_stage` | 1 ECDSA verify over a 544-byte token + 1 ECDSA verify over a 48-byte digest + 2 AES-GCM opens (32 B and 48 B) + 1 ECDH keygen + 2 ECDH derives + 1 SHA-384 over 872 bytes + 3 HKDF (one 64-byte output with 32-byte salt and 64-byte info, two 32-byte outputs with empty salt) + 2 HMAC-SHA384 |
| `user_stage` | 2 ECDSA signs + 1 ECDSA verify over 544 B + 1 ECDH keygen + 2 ECDH derives + 1 SHA-384 over 872 B + 3 HKDF + 2 HMAC-SHA384 |
| `st1_user_request` ... `st6_drone_ack` | the handshake cut at its message boundaries: user request, cloud, user hello, drone hello, user finish, drone ack (`scripts/bench-stages.ts` times the same six stages in Node.js) |

The composites call exactly the same functions as the single-op rows, so a
composite's mean should equal the sum of its parts to within noise; that sum
is a useful consistency check on the board.

The CSV header is exactly
`op,n,mean_us,sd_us,p50_us,p95_us,p99_us,min_us,max_us` (microseconds;
`sd_us` is the sample standard deviation; percentiles are nearest-rank).

Metadata (`--meta meta.json`, or `key: value` lines on stderr without it):
`openssl_version` (runtime library), `openssl_header_version`, `uname`,
`cpu_model` (first `model name`/`CPU part` line of `/proc/cpuinfo`, part code
decoded, plus `Hardware`/`model` if present), `board`
(`/proc/device-tree/model`, when present), `nproc`, `cpu_governor` and
`cpu_khz` (when cpufreq is present), `max_rss_kb` (`getrusage` `ru_maxrss`),
`binary_bytes` (size of the executable via `/proc/self/exe`),
`libcrypto_path` / `libcrypto_bytes` (the shared library actually mapped),
`compiler`, `clock`, `n`, `warmup`, `date_utc`.

## Build

### (a) Natively on the board

Needs `gcc`, `make` and the OpenSSL 3 headers.

- PetaLinux rootfs: enable `packagegroup-core-buildessential` and
  `openssl-dev` in `petalinux-config -c rootfs` (Filesystem Packages), rebuild
  the image. Check with `gcc --version` and that
  `/usr/include/openssl/opensslv.h` reports 3.0 or later; PetaLinux 2022.2
  provides OpenSSL 1.1.1, which is too old (use option (d)).
- Certified Ubuntu 22.04 for the ZCU10x boards: `sudo apt install build-essential libssl-dev`
  (OpenSSL 3.0.2).

```sh
scp -r tools/on-target root@<board>:/home/root/   # or petalinux@<board>
ssh root@<board>
cd on-target && make && make size
```

### (b) Cross-compiling with a PetaLinux SDK that has OpenSSL 3

Build and install the SDK once (`petalinux-build --sdk`, then run the
generated `images/linux/sdk.sh`; the default install dir is
`images/linux/sdk`). Then, in a fresh shell:

```sh
source <sdk-install-dir>/environment-setup-cortexa72-cortexa53-xilinx-linux
cd tools/on-target
make            # honours CC, CFLAGS, LDFLAGS, SIZE and STRIP from the SDK environment
make size       # text/data/bss via the cross `size`
make strip      # optional: the SDK's CFLAGS include -g; strip before reporting binary_bytes
scp lz_bench power-sample.sh root@<board>:/home/root/on-target/
```

This works when the SDK sysroot contains OpenSSL 3 headers and
`libcrypto.so.3` (PetaLinux releases newer than 2022.2); the binary links
against it dynamically, so the board's rootfs must contain the same `openssl`
(libcrypto) package. If it does not, add `openssl-staticdev` to the SDK and
link statically: `make LDFLAGS=-static`.

Any other aarch64 toolchain works the same way as long as its sysroot has
OpenSSL >= 3.0 headers: `make CC=aarch64-linux-gnu-gcc CFLAGS="--sysroot=... -O2 -Wall -Wextra -std=c11"`.

### (c) Dry run on a workstation

`make && ./lz_bench --n 200` on any Linux with `libssl-dev` (OpenSSL >= 3.0).
The numbers are of course not the board's.

### (d) Board image with OpenSSL 1.1.1 (stock PetaLinux 2022.2)

This is how the numbers in the paper were taken (ZCU102, 31 Dec 2026). On an
x86-64 Linux host, with no root access needed:

1. Unpack the Arm GNU toolchain 11.2-2022.02 (`aarch64-none-linux-gnu`; GCC
   11.2 and glibc 2.34, the versions of the PetaLinux 2022.2 image).
2. Build OpenSSL from the release tarball:
   `./Configure linux-aarch64 --cross-compile-prefix=aarch64-none-linux-gnu- shared no-tests && make build_libs`.
3. Build the harness against it, with the library looked up next to the binary:
   `aarch64-none-linux-gnu-gcc -O2 -Wall -Wextra -std=c11 -I <openssl>/include -o lz_bench lz_bench.c -L <openssl> -lcrypto -lm -Wl,-rpath,'$ORIGIN'`.
4. Copy `lz_bench`, `libcrypto.so.3` and `power-sample.sh` into one directory
   on the board. `meta.json` then records the OpenSSL version actually loaded
   and the path of that `libcrypto.so.3`.

The reported run used OpenSSL 3.5.5, the version bundled in the Node.js
24.15.0 that runs the reference implementation on the board; one run each
with OpenSSL 3.0.2 and with 3.5.5 configured with `enable-ec_nistp_64_gcc_128`
(optimized P-384 field arithmetic) is in `results/zcu102/extra/`. The first has
the same drone stage within 0.1%; the second takes 12.4 ms instead of 35.6 ms.

## Run on the board

For reproducible numbers pin the process to one core and, if cpufreq is
enabled, use the `performance` governor (the harness records the governor and
frequency in `meta.json` either way). Frequency scaling shows up as a bimodal
distribution (`p50_us` well below `mean_us`, large `sd_us`); preemption shows
up as a few huge `max_us` outliers, which `chrt -f 50` in front of the
command suppresses on a quiet system. The stock PetaLinux 2022.2 image has
neither `taskset` nor `chrt`; the reported run was bound to CPU 1 by a
20-line helper that calls `sched_setaffinity` and then executes the harness
(`results/zcu102/extra/pin.c`; use `pin 1 ./lz_bench ...` in place of `taskset -c 1`):

```sh
cd /home/root/on-target
echo performance > /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null
taskset -c 1 ./lz_bench --n 1000 --csv results.csv --meta meta.json
make size                        # text/data/bss and file size of the harness binary
./power-sample.sh --n 2000       # idle baseline (5 s), then lz_bench --loop 2000 while sampling
```

`power-sample.sh` first lists every `power*_input`, `curr*_input` and
`in*_input` file under `/sys/class/hwmon` with its label, so you can see
whether the board exposes INA226 / PMBus rails to Linux at all. It then
samples every rail at `--hz` (default 20 Hz) during a 5-second idle baseline
and during `lz_bench --loop N`, writes `power.csv` (`t_s,rail,value_raw,unit`;
raw hwmon units: uW, mA, mV) and `power-summary.json`:

- `power_method`: `power_rails` (sum of all `power*_input` rails, W),
  `v_times_i` (no power rails: `curr<k>` paired with `in<k>` of the same hwmon
  device and summed as P = V x I, which the JSON states), or `none`.
- `idle_w`, `active_w`, `delta_w` (active minus idle), `loop_n`, `loop_seconds`,
  `handshake_ms = loop_seconds / loop_n * 1000`, and
  `energy_per_handshake_mj = delta_w * loop_seconds / loop_n * 1000`.
- `rails`: per-rail idle/active means and sample counts, so a single rail
  (e.g. the PS core rail) can be re-derived by hand.

`--rails REGEX` restricts the sum to matching rails, which is the right thing
to do when the board exposes many rails: summing every rail counts PL, DDR and
I/O supplies whose draw the handshake does not change, which only adds noise
to `delta_w`. On a ZCU104 the PS rails (`VCCPSINTFP`, `VCCPSINTLP`,
`VCCPSAUX`, `VCCPSDDR`...) are the relevant ones if they are exposed. If
`rails_found` is 0 the board has no software-visible monitor (the stock
ZCU104 device tree does not always enable its PMBus devices); the script still
records `loop_n`/`loop_seconds`, and `delta_w` must then come from an external
meter on the 12 V input, using the same `--loop` run.

## Copy the results back

```sh
mkdir -p tools/on-target/results/zcu104
scp root@<board>:/home/root/on-target/'{results.csv,meta.json,power.csv,power-summary.json}' \
    tools/on-target/results/zcu104/
```

`npm run on-target:ingest -- tools/on-target/results/<board>` reads
`results.csv` + `meta.json` + `power-summary.json` from that folder and renders
the paper table; keep the file names as above.

## Reading the numbers

- Latency: `mean_us` with `sd_us` for the table, `p50_us`/`p95_us`/`p99_us`
  for tail behaviour. `drone_stage` and `user_stage` are the per-side CPU cost
  of one handshake; `handshake_ms` from `power-summary.json` is the same thing
  measured as throughput over N back-to-back drone stages.
- `ecdh_derive` is the number to quote for "one scalar multiplication";
  `ecdh_derive_fullcheck` shows what a stock OpenSSL 3.0 `EVP_PKEY_derive_set_peer`
  call costs on this library version.
- Memory: `max_rss_kb` is the peak resident set of the whole process (harness,
  libc and the pages of `libcrypto.so.3` it touched), i.e. an upper bound on
  what the handshake code needs. `make size` gives text/data/bss of the harness
  itself; `binary_bytes` and `libcrypto_bytes` are on-disk sizes (strip before
  quoting `binary_bytes`).
- Power: `delta_w` is the extra draw of one core running handshakes
  continuously; `energy_per_handshake_mj` is that draw times the per-handshake
  time. Idle power (`idle_w`) is the board's baseline and is reported
  separately. hwmon sampling at 20 Hz averages over many handshakes; it cannot
  resolve a single one.

## Not measured

- PUF regeneration. On the ZynqMP the PUF runs inside the Configuration
  Security Unit (CSU) and is driven by the PMU firmware / Xilinx secure
  library, not from Linux user space, so its latency cannot be timed here.
  `puf_unseal_sw` covers only the two AES-GCM unwraps that follow it; the CSU
  part has to be taken from the vendor documentation or measured with a
  bare-metal test.
- Network: round-trip time, serialisation/parsing of the handshake messages
  (JSON/base64 in the simulator), peer public-key decoding (bytes to point),
  and nonce generation. The composites are pure cryptographic CPU time.
- Any cost of the Node.js runtime used by the simulator; this harness is C
  against the same OpenSSL algorithms, which is what a flight controller would
  run.

## Troubleshooting

- `openssl/evp.h: No such file` -> install `libssl-dev` / `openssl-dev`, or
  source the SDK environment so `CC` carries `--sysroot`.
- `#error lz_bench requires OpenSSL 3.0` -> the headers are 1.1.x; the EVP_KDF,
  EVP_MAC and `EVP_PKEY_Q_keygen` APIs need 3.0.
- `lz_bench: OpenSSL error in ...` (exit 2) -> the library call failed; the
  OpenSSL error queue is printed after the message.
- `make: gcc: not found` on the board -> build natively only with the
  buildessential package installed, otherwise cross-compile (b).
- `power-sample.sh` prints `rails_found: 0` -> no hwmon power monitor; see above.
