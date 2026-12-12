# Post-quantum cryptography on a home LAN

[Po polsku](README.pl.md) · [Results and figures](docs/findings.md) · [Data dictionary](data/README.md) · [Methods](docs/methods.md) · [Local benchmarks](benchmarks/README.md)

**What costs more, a hybrid key exchange or one extra certificate?** Across 100 paired Nginx requests, switching to X25519MLKEM768 added a median **0.406 ms** to TLS setup. In a separate experiment, sending an ML-DSA-65 intermediate certificate added **98.12 ms** at 100 ms of added round-trip delay. Doubling the initial TCP window in that experiment brought the median difference down to **0.08 ms**.

![Median time added by sending the intermediate. At 100 ms of added RTT the extra time is 98.12 ms with a ten-segment window and 0.08 ms with twenty.](figures/sweep.svg)

The same leaf certificate was used in both arms. The client already had the intermediate, so validation could succeed either way. The extra bytes pushed the server’s first flight beyond ten segments. Omitting a required intermediate on a public server could prevent a new client from validating the chain.

## Check the numbers

From the repository root, run these commands with Python 3.12. The default analysis uses the standard library, reads local files only and leaves the checkout unchanged.

```sh
python3 -B reproduce.py
python3 -B -m unittest discover -s tests -v
```

The first command rebuilds **19 descriptive tables and seven figures** in memory, compares them byte for byte and prints the six delay contrasts. Use `--export ../pqc-rebuilt` to save a fresh copy of the generated outputs in a new directory.

For publication, run `python3 -B reproduce.py --release` in a clean checkout. This additionally checks [SHA-256 checksums](SHA256SUMS), the file inventory, links, common identifier patterns and the Git index when present. Keep downloads, exports and virtual environments outside the tree. Review changes before updating checksums or staging files. Checksums by themselves cannot authenticate the release or guarantee privacy.

To recalculate the **six additional statistical tables** with percentile intervals and signed-rank tests, install the pinned packages in an environment outside the checkout. Installation may require internet access. Analysis stays offline.

```sh
python3 -m venv ../pqc-env
../pqc-env/bin/python -m pip install -r requirements-stats.txt
../pqc-env/bin/python -B reproduce.py --stats
```

## Find an experiment

| Main comparison | Measured connections | Observations | Results |
|---|---:|---|---|
| SSH, two devices and two runs each | 1,000 | [Sessions](data/ssh.csv) | [Pairs](results/ssh-paired.csv) · [Intervals](results/ci-ssh.csv) |
| Nginx with the same ECDSA identity | 200 | [HTTPS](data/nginx.csv) | [Effects](results/nginx.csv) · [Intervals](results/ci-nginx.csv) |
| Key exchange × certificate type | 400 | [Four arms](data/factorial.csv) | [Medians](results/factorial.csv) · [Contrasts](results/ci-factorial.csv) |
| Initial window changed and restored | 1,500 | [Five phases](data/chain.csv) | [ACK split](results/chain.csv) · [Intervals](results/ci-chain.csv) |
| Six delays × two windows × five certificate variants | 6,000 | [Socket snapshots](data/sweep.csv) | [Contrasts](results/sweep-effects.csv) · [Intervals](results/ci-sweep.csv) |
| **Total** | **9,100** | | |

Separate datasets cover [100 TCP_NODELAY pairs](results/nodelay.csv), [600 signature batches](results/signatures.csv), [key exchange CPU time](results/kem.csv), [DNS transport](results/dns-tcp.csv), [resolver timing](results/resolver.csv), [112 throughput runs](results/vpn.csv) and [key rotation failures](results/failure.csv). Warm-ups and diagnostics stay outside the main count.

## Scope and citation

This is the data companion to a home-network case study. Each measurement describes one setup. A median of paired differences can differ from a difference of medians. A confidence interval spanning zero cannot demonstrate equivalence.

The release contains reduced observations, new figures, analysis code and two optional local OpenSSL programs. Raw captures, full logs, site names, credentials and live deployment scripts are excluded. The original network and certificate validation cannot be reconstructed from these data.

To cite this snapshot, use *Post-quantum cryptography on a home LAN*, the repository URL, the commit identifier and the CSV path. No open licence is granted with this snapshot.
