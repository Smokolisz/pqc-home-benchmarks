# Experimental design and inference

[Overview](../README.md) · [Columns](../data/README.md) · [Results](findings.md)

A desktop client, an ARM single-board computer (SBC) and a router shared one wired LAN with normal background traffic. The SSH tests used OpenSSH and a router SSH implementation. The HTTPS tests used Nginx, curl and OpenSSL 3.5. Patch releases and build settings varied between experiments. Personal identifiers, exact builds and deployment information are outside this dataset.

## What was timed

* **SSH** measured a fresh client process, TCP setup, key exchange, public-key authentication and immediate exit. Connection multiplexing was off. The SBC ran a separate test listener for the classical comparison. Each run used five warm-up rounds and 100 measured rounds in randomized order. Capture timing for the second run of each device uses the first and last observed packets. The gap detector looked for at least 35 ms of silence, a server ACK without payload and more client data within 1 ms. The positions of encrypted exchanges only approximate the boundaries of authentication and command execution.
* **Nginx** served the same content with the same ECDSA identity and cipher suite. Each curl request used a fresh connection with resumption disabled. Subtracting TCP connect time from TLS app-connect time isolates the TLS portion. The study checked server negotiation and certificate verification before reducing the data.
* **Factorial TLS** used a dedicated C client measuring `SSL_connect` against OpenSSL test servers. Each of 100 rounds included A (X25519 and ECDSA), B (hybrid and ECDSA), C (X25519 and ML-DSA-65) and D (hybrid and ML-DSA-65). The server sent one leaf. Directly comparing these absolute times with curl timings would mix clients and servers.
* **Window intervention** used the same ML-DSA-65 leaf with and without its intermediate, plus an ML-DSA-44 chain. The client had the relevant intermediate in advance. The five 100-round phases were LAN, A, B1, B2, A2. A and A2 used ten initial segments, B1 and B2 used twenty. The four delayed phases added 25 ms in the server-to-client direction. B1 has timing data only.
* **Delay sweep** used the same validation design with fresh test hierarchies. Both windows and five variants were shuffled together in every round. Four blocks each contained the six delays in randomized order. Each block and delay had five warm-ups followed by 25 kept rounds. This gives 4 × 6 × 25 × 10 = 6,000 observations. One-way emulation added the indicated amount to the RTT. Zero added delay retains the baseline LAN time. The server enabled TCP_NODELAY. Ticket and session reuse were off. Different window and variant combinations had different lab listeners.
* **Socket control** used separate certificates and ten paired rounds per configuration at 25 ms. Each setting went first in five pairs. Timing and compression sizes can therefore differ from the main sweep. The control added 200 observations outside the main count.

## Contrasts and uncertainty

In each randomized round subtract the reference from the treatment, then take the median across rounds. For the factorial comparison, the main effects within a round are `((B − A) + (D − C)) / 2` and `((C − A) + (D − B)) / 2`. Their interaction is `D − C − B + A`. Timing, handshake bytes and TCP payload have separate units. Linear interpolation at rank `(n − 1) × p` gives sample percentiles.

| Analysis | Resampling | Seed | Results |
|---|---|---:|---|
| SSH process time, three original runs | 30,000 whole rounds per contrast | 42 | [SSH](../results/ci-ssh.csv) |
| Router repeat and intervals on the wire | 10,000 whole rounds per contrast | 42 | [Router](../results/ci-router.csv) |
| Nginx | 30,000 pairs per metric | 43 | [Nginx](../results/ci-nginx.csv) |
| Factorial | 30,000 rounds per contrast | 44 | [Factorial](../results/ci-factorial.csv) |
| Window intervention | 10,000 rounds within each phase | 45 | [Chain](../results/ci-chain.csv) |
| Delay sweep | 20,000 draws of 25 rounds within each of four blocks | 20261212 | [Delay sweep](../results/ci-sweep.csv) |

For the sweep, subtract integer microseconds. The same index matrix samples all ten observations of a round together and preserves each observed block’s contribution. Pointwise percentile intervals use the 2.5th and 97.5th percentiles. The router repeat and original chain analysis use Python’s seeded sampling and zero-based ordered positions 250 and 9,750. The other analyses use NumPy’s default generator and linear quantiles. Each interval describes sampling variation conditional on this setup. Multiple intervals have no simultaneous coverage guarantee.

Where reported, Wilcoxon signed-rank tests are two-sided. Holm adjustment covers the three SBC comparisons within a run, the six Nginx metrics as one family, or the eight factorial contrasts within a metric. The single router comparison has one member. The original Nginx discussion quotes the raw test. Exact decimal differencing preserves measurement ties, so unrounded p-values can differ slightly from calculations on binary floating-point times. The independent first and second router gap intervals are additional calculations in this release. The broader pre-init interval overlaps the first gap.

## Reading the TCP observations

The effective MSS was 1,448 bytes. Ten full segments provide 14,480 bytes of nominal space. Short segments may fill all ten slots earlier. The 15,878-byte flight exceeded nominal space by 1,398 bytes. In the delayed IW10 capture, 1,965 bytes actually followed the first ACK. These are different quantities.

The earlier captures group bytes by their position relative to the first ACK of server data. The sweep instead samples TCP_INFO when the server requests a read after writing its first flight. At IW20 the snapshot can still show 517 bytes queued even though the earlier capture shows a complete flight before the ACK. A single snapshot cannot date the last write. Counts refer to TCP payload. Offload can change apparent packet counts.

## Additional experiments

* **Signatures and key exchange.** Five equally weighted batch means per algorithm and operation describe a 1,024-byte message. A separate fixed-order experiment masked SHA-256 support, then SHA-256 and NEON, then restored the baseline. Frequency was not pinned. The CPU microbenchmark uses three OpenSSL rates per operation. The SHA-256 control used 64-byte blocks.
* **DNS.** Each isolated resolver phase started with a fresh process and empty cache. Two classical controls preceded four rounds of four test cases. The plotted metric is client wall time. The direct socket tests used two independent paths, one fixed and one mobile. The strict test required a complete authoritative answer. A failed first query prevented a second attempt on that socket. A separate redirected control path was excluded. The initial diagnostic used a different acceptance criterion and is kept separate. The two resolver snapshots report the flags received over an unauthenticated channel. Cryptographic replay would require the original signed records.
* **VPN.** The modes ran sequentially. For each, the study ran five TCP trials in each direction and three UDP trials per direction at each of three target rates. Receiver throughput and whole-system non-idle CPU were summarized separately. Two shutdown scenarios ran once each. Polling bounds the time of a change. The seven steady rotations exclude a restart event.

No concurrent-client load, deliberate packet loss or real long-distance route was studied. Cross-machine comparisons are descriptive. A working connection alone cannot establish that a desired algorithm or key rotation policy is in effect.

## Technical references

* NIST publishes [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) and [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final).
* [OpenSSH’s PQ overview](https://www.openssh.org/pq.html) covers hybrid key exchange. [OpenSSL group selection](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) defines group lists and key shares.
* [RFC 6928](https://www.rfc-editor.org/rfc/rfc6928.html) discusses the experimental ten-segment initial window. [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html) defines TLS certificate compression.
* [RFC 4035, section 5.2](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.2) discusses delegation authentication. [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html) describes DNS over TCP and reuse.
* The [WireGuard protocol](https://www.wireguard.com/protocol/) describes the optional pre-shared key.

These references explain the protocols. All timings in this repository come from the case study.
