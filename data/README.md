# Data dictionary

[Methods](../docs/methods.md) · [Outputs](../results) · [Overview](../README.md)

CSV files are UTF-8 compatible ASCII with a header, comma separators, a decimal point and LF line endings. Empty fields denote unavailable or inapplicable observations. No absolute measurement time is included. Each file has its own round numbering. Pair within a run or block and condition, never by row position across files.

**Units.** `_ms` denotes milliseconds, `_us` microseconds, `_s` seconds, `_bytes` or `_B` bytes, `_mbps` decimal megabits per second and `_pct` percent. `round` is the repetition index and `position` the randomized position in that round. `device` gives a role. `sbc` denotes the single-board computer. Device labels do not encode addresses.

## Main observations

| File | Rows | Identity of one observation |
|---|---:|---|
| [ssh.csv](ssh.csv) | 1,000 | device, run, round, algorithm |
| [nginx.csv](nginx.csv) | 200 | round, group |
| [factorial.csv](factorial.csv) | 400 | round, variant |
| [chain.csv](chain.csv) | 1,500 | phase, round, variant |
| [sweep.csv](sweep.csv) | 6,000 | block, added_ms, round, iw, variant |

**SSH.** `duration_ms` measures the process. `whole_session_ms` measures the capture. `pre_init_ms` ends when the client initiates key exchange. `kex_ms` spans the client message to the server reply. Each `gap` ends at the ACK, while `follow_us` is the delay from that ACK to the next client payload. `both_gaps_ms` uses the independent phase extraction for the router. Small differences from summing rounded gaps are expected. Frame bytes exclude the preamble and FCS. Client KEX and server reply lengths describe SSH packets.

For the SBC’s second run, `setup_ms` ends at the server KEXINIT, `kex_total_ms` ends at the client NEWKEYS-bearing write, and the pause precedes the following client data. `auth_ms` runs from that next client payload to the first inferred channel-opening request. `close_ms` covers the remaining session. Packet positions after NEWKEYS are heuristics. Intervals overlap and individual medians need not sum to the session median.

**Nginx.** `tcp_ms` is connect time. `tls_ms` excludes that time. `ttfb_ms` and `total_ms` start at the beginning of the transfer. `ssl_verify_result=0` means verification succeeded. `resumed=0` denotes a fresh handshake. Hello and key-share sizes are nested. Do not add them together. Frame counts and payload sizes use the full connection.

**Factorial.** A and B use ECDSA P-256, C and D use ML-DSA-65. A and C use X25519, B and D use X25519MLKEM768. `handshake_bytes` sums the seven messages from client hello through client finished. The DER certificate and signature are already inside the certificate and certificate-verify messages. TCP payload includes record framing.

**Chain.** `LAN` uses no added delay. `A` and `A2` use IW10, `B1` and `B2` IW20 with 25 ms added. B1 has no capture fields. Flight bytes are split around the first ACK of server data. ACK delay and send span start at the first server data. The longest gap is between successive writes observed on the wire.

**Sweep and [nodelay.csv](nodelay.csv).** `iw` is initial congestion window in segments. `added_ms` is one-way emulation added to RTT. `65-leaf` is the ML-DSA-65 leaf alone. `65-chain` and `44-chain` add the matching intermediate. `compressed` denotes a zlib-compressed chain. `cert_msg_bytes` includes the four-byte TLS message header. `flight_written`, `sent_at_read`, `acked_at_read` and `queued_at_read` are bytes. `unacked_at_read` and `cwnd_at_read` use segments. `retrans_at_accept` counts retransmissions by handshake completion. Pilot rows add `arm` (first or second) and `nodelay` (0 off, 1 on). The 200 pilot observations are separate. Pair by window, variant and round.

## Additional observations

| File | Rows | Interpretation |
|---|---:|---|
| [signatures.csv](signatures.csv) | 600 | One timed batch. `count` operations in `elapsed_s`, mean per operation in µs. SPKI is DER-encoded public-key length. Key generation has zero signature bytes. Verification reuses a single signature. |
| [sha256.csv](sha256.csv) | 15 | Three throughput readings per device and profile. Divide decimal kB/s by 1,000 for MB/s. |
| [kem.csv](kem.csv) | 18 | Three repetitions per device and algorithm. Key generation, encapsulation and decapsulation columns are rates in operations per CPU second. |
| [resolver.csv](resolver.csv) | 54 | Six round-zero controls plus 48 lookups. `max_reuse` is the lab setting. `ad` is the authenticated-data flag. `wall_ms` includes client overhead. |
| [dnssec.csv](dnssec.csv) | 4 | ML-DSA-44 validation control outcomes. `case` states expected signature validity. `response_bytes` includes any error reply. |
| [dns-tcp.csv](dns-tcp.csv) | 351 | 128 initial attempts and 223 strict diagnostics. `pause_ms` is scheduled delay. `query_no` distinguishes first and second questions. No question text or remote timing is retained. |
| [public-tls.csv](public-tls.csv) | 3 | Outcome counts per offer across four sites, 12 probes total. `both` offered hybrid and classical. All successes verified. No site mapping. |
| [vpn.csv](vpn.csv) | 112 | Each row is an iperf3 test. Forward goes from desktop to SBC. `cpu_pct` is mean SBC non-idle use. TCP has retransmits, UDP has loss percentages. |
| [pings.csv](pings.csv) | 1,125 | Response RTTs sorted within each mode. The continuous sample spans one rotation. Probe identity and order were removed. |
| [rotations.csv](rotations.csv) | 7 | Steady exchanges. The first interval is undefined. Frame and UDP byte totals cover four messages. |
| [failure.csv](failure.csv) | 119 | Probes relative to stopping one or both peers’ rotation services. `psk_match` stores only equality. `new_handshake` tracks a change from the preceding sample. |

`native` is the original unmodified CPU run. `baseline` is the separate explicit baseline of the masking experiment. `no-sha` hides SHA-256 support and `no-sha-neon` also hides NEON. In DNS, `do` in a label denotes DNSSEC OK. Path A and path B represent the two independent paths. The control endpoint is separate from other endpoints. The initial test has no pause column value.

## Generated columns

For contrasts, `median`, `p05`, `p95`, `ci_low` and `ci_high` inherit the metric unit. The sweep and socket pilot outputs express time in **milliseconds**, even though their inputs use integer microseconds. `positive`, `negative` and `ties` count round-level signs. The paired SSH direction is first minus reference. Nginx compares hybrid minus classical. The socket control compares off minus on.

The sweep uses `intermediate` for chain minus leaf, `compressed_vs_leaf` for compressed chain minus leaf, and `zlib65` and `zlib44` for compressed minus plain at the indicated level. `44_vs_65_leaf` compares the plain 44 chain with the 65 leaf. `same_chain` compares the plain 65 chain at IW10 minus IW20. `interaction` subtracts the IW20 intermediate effect from the IW10 effect within each round. `full_noack_queued_n` counts snapshots with a full window, no acknowledged data and a positive queue.
