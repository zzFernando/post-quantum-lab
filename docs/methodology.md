# Experimental methodology

## Controls and experimental unit

The treatment is the single TLS 1.3 group allowed at both endpoints. Every batch uses a new native client process and a fresh server process on the same host. Both use an ephemeral IPv4 loopback port and `TCP_NODELAY`. The same freshly generated ECDSA P-256 localhost certificate and key are reused across all batches in one experiment. The client verifies the certificate against the local trust anchor and checks the localhost identity. Both endpoints restrict the cipher suite to `TLS_AES_128_GCM_SHA256`. The private key is temporary and is removed after the experiment.

The server issues zero TLS 1.3 session tickets. Both caches are off, every connection uses a fresh SSL object, and the client never attaches a prior session. Both endpoints check the negotiated group reported by OpenSSL and verify that the session was not reused. A sample is successful only after the client receives a one-byte acknowledgement confirming that the server also completed and verified its handshake. Group names are compared case-insensitively to accommodate OpenSSL's display casing.

A run is one pair of group batches. Each pair independently shuffles its group order with the configured pseudorandom seed. Every batch warms up before measuring its fixed sample count. Connections are sequential and have no retries. Warm-up failures are counted separately. Measured connection failures remain in the raw data and in throughput denominators. The runner returns a nonzero status for any warm-up or measured failure after saving the data.

## Timing boundaries

| Metric | Measurement |
| --- | --- |
| TCP + TLS establishment | Monotonic wall time from immediately before TCP `connect` through the return of the client's `SSL_connect` |
| Client TLS handshake | Monotonic wall time after TCP connect returns through the return of `SSL_connect` |
| Verified handshakes per second | Verified successful connections divided by the measured batch wall time, including socket and SSL object setup, TCP, TLS, server acknowledgement, teardown and failed attempts |

Certificate generation, process startup, context initialization, warm-up and result serialization are outside these metrics. The latency timers stop before post-handshake verification and acknowledgement. The TLS interval includes protocol I/O, certificate verification, kernel overhead and scheduling, alongside cryptographic computation. It measures a client-observed TLS operation rather than the cost of a primitive.

Latency percentiles use NumPy's linear quantile interpolation on verified successes for each batch. Histograms use common bin edges and ECDFs pool verified samples by group for descriptive visualization. Relative overhead is computed within each pair as `100 × (hybrid p50 / baseline p50 − 1)`. The throughput figure connects the paired runs. Report exclusions and counts with any latency comparison. Treat the paired runs as the units of replication when estimating uncertainty.

## Reproducing and interpreting results

Keep raw CSV, JSON, the configuration, image ID if applicable, and the source commit together. Repeat on a quiet host under the same resource limits and record any CPU affinity, frequency controls, container limits and background workloads. The metadata records CPU affinity when the OS exposes it. Randomized order mitigates order effects without guaranteeing balanced arms or independence from shared machine conditions.

Loopback excludes realistic RTT, loss, MTU constraints, intermediaries and production certificate chains. CPU contention between the endpoints, virtualization and scheduling can dominate differences. The sequential throughput metric describes a single connection stream. It gives no estimate of server capacity under concurrent load. Tail quantiles can be unstable with small batches. The framework does not make statistical significance, compatibility across TLS stacks, or production readiness claims. The experiment covers hybrid key establishment with classical authentication.

## References

- [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://doi.org/10.6028/NIST.FIPS.203)
- [OpenSSL 3.5 TLS group configuration](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_groups_list/)
- [OpenSSL 3.5 negotiated group API](https://docs.openssl.org/3.5/man3/SSL_get0_group_name/)
- [OpenSSL 3.5 ticket configuration](https://docs.openssl.org/3.5/man3/SSL_CTX_set_num_tickets/)
- [OpenSSL 3.5 certificate request options](https://docs.openssl.org/3.5/man1/openssl-req/)
