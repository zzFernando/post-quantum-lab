# The practical cost of post-quantum cryptography

## Research question

What is the practical cost of adopting post-quantum cryptography in modern cloud-native infrastructure?

The evidence separates primitive cost, on-wire encoding and connection behavior. A deployment combines these with certificate policy, network conditions, load and compatibility. The measurements below bound particular configurations and do not determine production cost for an arbitrary fleet.

## Measured evidence

| Study | Observed result | Scope |
| --- | --- | --- |
| Full TLS 1.3 on loopback | Hybrid client TLS p50 increased by 0.192 ms, with 95% bounds of 0.164 to 0.220 ms. The paired relative estimate was +32.9% with bounds of +26.8% to +38.0%. | 24,000 verified connections, 12 order-balanced blocks, one host. |
| Sequential TLS throughput | Hybrid throughput changed by −305.2 handshakes/s, with 95% bounds of −372.9 to −213.0 handshakes/s. | Same loopback experiment. Sequential capacity is not concurrent service throughput. |
| On-wire handshake smoke | ClientHello was 179 bytes for X25519 and 1,355 bytes for the hybrid. ServerHello was 122 and 1,210 bytes respectively. | Twelve verified connections in one CI smoke profile. Public bytes exclude traffic secrets. |
| Native key establishment | Hosted median-of-batch-medians for ML-KEM-768 was 21.966 µs for encapsulation and 34.059 µs for decapsulation. The OpenSSL hybrid KEM was 81.790 µs and 63.814 µs respectively. | OpenSSL 3.5.5, one hosted x86-64 run, no general population inference. |
| Native signatures | In the hosted run, ML-DSA-65 signatures were 3,309 bytes and Ed25519 signatures were 64 bytes. Signing batch medians summarized to 704.048 µs and 26.733 µs respectively. | A separate hosted runner, 1 KiB inputs and different security constructions. |
| Registered network effects | Pending verified collection. | Do not infer effects of RTT, packet loss, bandwidth, or MTU from smoke or incomplete sessions. |

Sources and regeneration commands are available in the [v0.1 audit](audit-v0.1.md), [network methodology](network-impact.md), [microbenchmark study](microbenchmarks.md), and [signature study](signatures.md). The relative and absolute loopback estimates are calculated from paired changes independently and need not be ratios of separately pooled group medians.

## Migration priorities

1. Inventory where public-key cryptography protects data confidentiality and how long that data must remain confidential. Prioritize long-lived exposure and map every TLS termination hop.
2. Verify interoperability and fallback with actual clients, gateways, service meshes and backend links. Record the negotiated algorithm and certificate trust independently.
3. Measure packet-sensitive paths and production-shaped workloads in a controlled environment. Carry forward latency percentiles, failures, payload growth and throughput as separate metrics.
4. Plan signature and certificate migration separately. Account for message size, certificate rotation, verification throughput, trust anchors and client policy.
5. Stage rollout and preserve rollback with explicit monitoring thresholds and documented ownership. Re-evaluate assumptions after dependency or platform policy changes.

See the [readiness toolkit](readiness.md), [architecture](architecture.md), and [review gates](scientific-review.md).

## Hosted cross-architecture replication

Both architectures passed native regressions and reproduced the archived summary fields in [the same review workflow](https://github.com/zzFernando/post-quantum-lab/actions/runs/48405600775). The X25519 derivation medians of batch medians were 27.559 µs on its x86-64 runner and 39.373 µs on its ARM64 runner. Hybrid encapsulation was 81.671 and 99.358 µs respectively. ML-DSA-65 signing was 624.341 and 910.871 µs respectively. These are separate hosted experiments. The CPU model was unavailable on ARM64, and host differences preclude attributing these differences to architecture. See the [replication evidence](data/replication/README.md).
