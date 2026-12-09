# Draft LinkedIn post

What is the practical cost of adopting post-quantum cryptography in cloud-native infrastructure?

In the Post-Quantum Cryptography Lab, our audited loopback experiment measured 24,000 TLS 1.3 connections. On that host, X25519MLKEM768 added 0.192 ms to the paired client TLS p50 versus X25519, with 95% bounds of 0.164 to 0.220 ms.

The useful follow-up is to measure how larger handshakes behave across different RTTs, packet-loss conditions, bandwidths and MTUs. That is the focus of the registered network campaign. We still need those verified results before drawing network-performance conclusions.

The lab shares measurement code, raw evidence and reproduction steps. Its hybrid TLS results concern key establishment. Certificate authentication is a separate migration problem.

See [Post-Quantum Cryptography Lab](https://github.com/zzFernando/post-quantum-lab). Publication requires explicit approval.
