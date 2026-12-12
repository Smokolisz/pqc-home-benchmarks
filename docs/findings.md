# From the article to the observations

[Overview](../README.md) · [Experimental design](methods.md) · [Column definitions](../data/README.md)

## 1. Why the longer chain cost nearly one RTT

The full ML-DSA-65 server flight was 15,878 bytes. The same leaf on its own required 10,304 bytes. With ten initial segments, the server could have sent at most 14,480 bytes before an ACK. With twenty segments the whole flight fit.

![The chain penalty grows with added RTT for IW10 and stays close to zero for IW20.](../figures/sweep.svg)

| Added RTT | IW10 median difference, ms | 95% interval, ms | IW20 median difference, ms | 95% interval, ms |
|---:|---:|---:|---:|---:|
| 0 | 0.1585 | −0.316 to 0.599 | 0.0615 | −0.354 to 0.497 |
| 5 | 3.0875 | 2.748 to 3.423 | −0.0305 | −0.5095 to 0.726 |
| 10 | 7.9025 | 7.343 to 8.289 | −0.1465 | −0.889 to 0.6145 |
| 25 | 23.161 | 22.54 to 23.361 | 0.0655 | −0.328 to 0.359 |
| 50 | 47.8985 | 47.371 to 48.112 | −0.091 | −0.356 to 0.741 |
| 100 | 98.1245 | 97.552 to 98.3005 | 0.0765 | −0.4795 to 0.485 |

Each row summarizes 100 paired rounds. At the three highest delays, the full chain took longer in **300 of 300** pairs under IW10. All 300 socket snapshots had a full window, no acknowledged server data and 1,965 bytes still queued.

At 100 ms, comparing the *same chain* across windows gave 97.7295 ms. Compressing the 65 chain saved 217 bytes. Its 15,661-byte flight still exceeded the nominal IW10 capacity. Directly pairing zlib with plain at IW10 gave +0.009 ms (95% interval −0.036 to +0.089 ms).

[Observations](../data/sweep.csv) · [Socket medians](../results/sweep.csv) · [Effects](../results/sweep-effects.csv) · [Block stability](../results/sweep-blocks.csv) · [Intervals](../results/ci-sweep.csv)

In the earlier 25 ms experiment, the paired chain effect went from +22.807 ms to −0.417 and −0.177 ms as the window grew, then returned to +22.657 ms when the original setting was restored. Packet data exist for all phases except B1. The separate socket pilot illustrates why a small contrast can arise when both variants wait.

[Earlier experiment](../results/chain.csv) · [Socket control](../results/nodelay.csv)

## 2. What hybrid key exchange added

![The empirical distribution for hybrid key exchange shifts to the right of classical X25519.](../figures/nginx.svg)

Nginx TLS medians were 2.949 and 3.351 ms. Their difference is 0.402 ms. The median of 100 within-round differences is **0.406 ms** (95% interval 0.379 to 0.425 ms). The hybrid took longer in 96 pairs. The TCP payload increase was 2,254 bytes. The two key shares grew by a combined 2,272 bytes, offset by 18 fewer bytes of extensions in the observed handshake layout.

[Paired comparisons](../results/nginx.csv) · [Intervals and tests](../results/ci-nginx.csv)

## 3. Which part of TLS grew

![Median handshake bytes rise from 997 to 11,615 when both key exchange and authentication change.](../figures/factorial.svg)

In the factorial experiment, authentication accounted for 8,364 of the 10,618 extra bytes, or about 79%. The certificate message grew by 5,126 bytes and CertificateVerify grew by 3,238 bytes. The paired time effects were +1.7785 ms for authentication and +0.3256 ms for key exchange, rounded to four decimal places.

[Variant summaries](../results/factorial.csv) · [Paired effects](../results/factorial-effects.csv) · [Confidence intervals](../results/ci-factorial.csv)

## 4. SSH phases can offset each other

![The roughly 42 ms ACK gap is longer than key exchange in each SBC group.](../figures/ssh.svg)

On the SBC, the two ML-KEM session contrasts were −0.244 and +0.715 ms, both with intervals spanning zero. Across the 300 measured sessions from the second run, the median time from the ACK to the next client payload was 14 µs. It exceeded 20 µs in 56 sessions. The gap pattern is consistent with a delayed ACK interacting with buffering. No socket toggle was applied in this SSH experiment.

In the second router run, the hybrid reply took 6.192 ms longer, while the second ACK gap shrank by 6.468 ms. The process-level difference was +0.002 ms. These are separate medians.

[Session measures](../results/ssh.csv) · [Pairing](../results/ssh-paired.csv) · [Router intervals](../results/ci-router.csv)

## 5. Signature sizes and CPU features

![Signature sizes range from 64 bytes for Ed25519 to 17,088 bytes for SLH-DSA-SHA2-128f.](../figures/signatures.svg)

The median native ML-DSA-65 signing batch averaged about 1,861 µs per operation on the SBC and 1,065 µs on the desktop. The signature occupied 3,309 bytes. The smaller-signature SLH-DSA-SHA2-128s variant required about 512 ms per signature on the SBC. Only ten signing operations contributed to that native result. Masking SHA-256 support in the additional experiment increased time per operation by roughly 2.3× for both SLH-DSA variants.

[Batch results](../results/signatures.csv) · [SHA-256 control](../results/sha256.csv) · [KEM rates converted to time](../results/kem.csv)

## 6. DNS transport and validation

![With reuse enabled, disabled and enabled again, median wall times were 3,133, 62 and 3,561 ms.](../figures/dns.svg)

The count of lookups over one second went from 9/16 to 0/16 and back to 9/16. All 48 test lookups lacked the authenticated-data flag. The independent DNSSEC control shows one resolver returning both answers without that flag. The comparison resolver returned the flag for the valid case and SERVFAIL for the broken one.

In stricter direct tests, the affected group answered 0/24 and 0/23 second queries on reused sockets. The control answered 4/4 on each path. The endpoint or network component responsible remains unknown. The results do not support disabling DNS TCP reuse generally.

[Resolver](../results/resolver.csv) · [Direct tests](../results/dns-tcp.csv) · [Validation controls](../data/dnssec.csv)

## 7. Throughput and key rotation

![Forward TCP rates were around 899 Mb/s in all three tunnels, compared with 937 Mb/s over Ethernet.](../figures/vpn.svg)

When both rotation services stopped, all 47 probes over 239 seconds succeeded. When one stopped, the first observed mismatch was at 177 seconds. The last success came at 286 seconds and the first failure at 292 seconds. Each scenario was tried once. The probes bound the transition. The observations do not establish an exact expiry timer.

[Throughput and CPU](../results/vpn.csv) · [Ping](../results/pings.csv) · [Steady rotations](../results/rotations.csv) · [Failure timeline](../data/failure.csv)

## 8. External TLS offers

Across four public services, all four classical offers succeeded. Two hybrid-only offers succeeded and two were refused. When both groups were available, two connections negotiated each group. This single sample has no predictive value for current service support.

[Counts by offer](../data/public-tls.csv)
