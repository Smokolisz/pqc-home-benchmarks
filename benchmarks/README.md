# Run a local OpenSSL experiment

Both programs run unprivileged on a POSIX host with a C11 compiler and OpenSSL 3.5 development headers and libraries. They generate temporary keys in memory and use no network sockets. Keep your own results in a separate directory. Your compiler, provider and CPU will affect the measurements.

```sh
mkdir -p ../pqc-local
cc -std=c11 -O2 -Wall -Wextra benchmarks/tls_groups.c -o ../pqc-local/tls_groups -lssl -lcrypto
cc -std=c11 -O2 -Wall -Wextra benchmarks/signatures.c -o ../pqc-local/signatures -lcrypto
```

## TLS 1.3 group selection

```sh
../pqc-local/tls_groups
../pqc-local/tls_groups --time > ../pqc-local/memory-tls.csv
```

The [group test](tls_groups.c) connects two OpenSSL state machines with a memory BIO pair. The client trusts only the temporary test certificate in its own context. The DNS label under `.test` is a synthetic identity for hostname verification. It is never resolved. The two dual offers contain explicit key shares in opposite orders.

| Server list | Classical share first | Hybrid share first | Classical only |
|---|---|---|---|
| `X25519MLKEM768:X25519` | Classical | Hybrid | Classical |
| `X25519MLKEM768/X25519` | Hybrid | Hybrid | Classical |
| `X25519MLKEM768` | Hybrid | Hybrid | Rejected |

The program checks all nine outcomes under the default OpenSSL 3.5 preferences. A configuration that changes preferences can change the result. See the [OpenSSL group selection rules](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/).

The optional timing mode is a separate demonstration added for this release. It alternates which group goes first, drops five warm-up pairs and reports 100 pairs. `both_peers_ms` measures the handshake loop across both peers in one process. It excludes socket setup, network latency and application traffic. Keep these observations separate from the Nginx study.

## Signature benchmark

```sh
../pqc-local/signatures 0.01 1 > ../pqc-local/smoke.csv
../pqc-local/signatures 1 5 > ../pqc-local/signatures.csv
```

The [EVP benchmark](signatures.c) follows the archived benchmark design. The two arguments set minimum seconds per batch and rounds. One round gives 24 rows. The longer run takes at least two minutes. An individual slow operation can exceed the batch target.

Each algorithm gets a new in-memory key and a 1,024-byte test message. An untimed check accepts the original message and rejects a one-bit change. The timed phases cover key generation, signing and verification. The fixed shuffle seed affects algorithm order only. OpenSSL generates the keys. Output contains measurements and byte lengths only. The public dataset adds device and profile labels and drops the redundant rate column.

## CPU time for key exchange

With the requisite algorithms compiled in, run the following command three times. For each operation, divide one million by the median rate in operations per second.

```sh
openssl speed -seconds 3 X25519 ML-KEM-768 X25519MLKEM768
```

The OpenSSL command can print local build information. Keep its full output private. These CPU figures and the elapsed times of network handshakes measure different quantities.
