# End-to-end handshake runs (drone role on the ZCU102)

Measured with `npm run e2e` (`scripts/e2e-handshake.ts`). The P-384 / SHA-384 runs
(artifact commit `a8ec1c2`) are the ones the LiteZero paper reports. The accepted system
paper (Secure IoD, IEEE Internet of Things Journal) reports the earlier P-256 runs; the
last two folders hold those runs, which LiteZero no longer uses.

| Folder | Protocol | Network | Runs | Reported |
| --- | --- | --- | --- | --- |
| `e2e-20261231-170715-p384/` | P-384 | local network: user and cloud roles on one PC (Wi-Fi), drone role on the board (wired) | 3 | run 1 |
| `e2e-20261231-171150-p384-restart/` | P-384 | the same, after a restart of the drone process | 4 | -- |
| `e2e-cloud-20261231-171651-p384-5g/` | P-384 | cloud role on a public cloud VM; PC and board behind one 5G uplink; both hops in SSH tunnels | 3 | run 1 |
| `e2e-20261219-104114/` | P-256 (commit `a4a03a1`) | local network | 3 | system paper |
| `e2e-cloud-20261221-183234-5g/` | P-256 (commit `a4a03a1`) | cloud VM and 5G uplink | 3 | system paper |

Each run performs 220 handshakes; the first 20 are discarded. Per run:

- `*-runN-raw.csv`: one row per handshake (connect, handshake and total time in ms, success flag);
- `*-runN-raw.summary.json`: median, p95, mean, min and max after the warm-up;
- `board-unseal.json`: the drone's software-PUF unseal of `d_D` timed on the board;
- `manifest.json`: topology, Node.js versions, run count, and the run named as reported (`reported_run`).

The manifests are copies with the board's LAN address and the cloud VM's public
address removed; nothing else was changed. Logs, ping and Wi-Fi/board state dumps
are not included.
