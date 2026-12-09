# What does hybrid TLS cost in practice?

*Draft for Medium. Planned for publication after review of the full network campaign.*

A post-quantum migration changes more than a cryptographic operation. Public key shares get larger, connections traverse real networks, and infrastructure must preserve both interoperability and visibility into the negotiated policy.

We started with two TLS 1.3 groups under the same OpenSSL configuration. In 24,000 verified loopback connections, the hybrid group added a median paired 0.192 ms at the client TLS p50, with 95% bounds of 0.164 to 0.220 ms. That result is a useful starting point for understanding a measured host. It does not tell us what happens across a congested WAN or under production concurrency.

Packet captures describe a different cost. In our 25 ms, zero-loss smoke test, the ClientHello grew from 179 to 1,355 bytes and the ServerHello grew from 122 to 1,210 bytes. Changes at that scale can affect segmentation. The experiment must measure those effects under representative packet loss and MTU settings rather than infer them from message sizes alone.

The lab preserves evidence along the path from the underlying calls to the real handshake. Native ML-KEM and signature benchmarks provide narrower measurements. The registered network campaign varies RTT, loss, bandwidth and MTU, with independent sessions as its experimental units. Campaign findings will be added after the evidence passes capture replay and release review.

Hybrid TLS in this study uses classical certificate authentication. Before rolling out a policy, inventory where confidentiality has a long lifetime, inspect each TLS termination hop, validate fallback, and measure representative workloads.

The [Post-Quantum Cryptography Lab](https://github.com/zzFernando/post-quantum-lab) publishes the methodology and reviewed data so others can reproduce and challenge the results.
