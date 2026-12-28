# End-to-end handshake runs (drone role on the ZCU102)

The two run sets behind the end-to-end latency table of the LiteZero paper,
measured with `npm run e2e` (`scripts/e2e-handshake.ts`) at artifact commit
`a4a03a1` and first reported in the Secure IoD paper.

| Folder | Network | Runs | Reported |
| --- | --- | --- | --- |
| `e2e-20261219-104114/` | local network: user and cloud roles on one PC (Wi-Fi), drone role on the board (wired) | 3 | run 1 |
| `e2e-cloud-20261221-183234-5g/` | cloud role on a public cloud VM; PC and board behind one 5G uplink; both hops in SSH tunnels | 3 | run 1 |

Each run performs 220 handshakes; the first 20 are discarded. Per run:

- `*-runN-raw.csv`: one row per handshake (connect, handshake and total time in ms, success flag);
- `*-runN-raw.summary.json`: median, p95, mean, min and max after the warm-up;
- `board-unseal.json`: the drone's software-PUF unseal of `d_D` timed on the board;
- `manifest.json`: topology, Node.js versions, run count, and the run named as reported (`reported_run`).

The manifests are copies with the board's LAN address and the cloud VM's public
address removed; nothing else was changed. Logs, ping and Wi-Fi/board state dumps
are not included.

The paper's numbers are read from these files by `scripts/paper-numbers.py` of
the paper package, which also prints the range of the medians over the three runs.
