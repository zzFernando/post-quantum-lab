# Native key-establishment microbenchmarks

This experiment measures OpenSSL provider operations for X25519, ECDH P-256, ML-KEM-512, ML-KEM-768, ML-KEM-1024, and X25519MLKEM768. The hybrid is exposed by OpenSSL's native KEM provider and uses the standardized TLS group construction. It does not measure a TLS connection or establish equivalence between classical and post-quantum security levels.

```sh
make setup
make primitives
make primitives-analyze
```

The default experiment uses 12 rounds, with randomized algorithm order within each round. Every algorithm batch starts a fresh process and uses 50 warm-up and 500 measured iterations. The monotonic interval covers a native key-generation, derivation, encapsulation or decapsulation call. Context preparation, output serialization, comparison of shared secrets and CSV output are outside timed intervals. Each measured agreement checks the opposite peer's result. Each encapsulation produces a fresh ciphertext and the run compares the decapsulated secret. Private keys and shared secrets never enter output artifacts.

The CSV reports elapsed nanoseconds per operation. The summary reports median latency and the inverse of mean timed call duration as sequential timed-operation throughput. It is not application throughput. Linux process peak RSS covers the entire algorithm batch, including OpenSSL and process startup. It is not operation-specific memory allocation. The output reports SPKI and PKCS#8 DER sizes where the provider offers encoders, plus the provider's encoded public value, ciphertext and shared-secret lengths. Zero means unavailable or not applicable for the named representation. The private-key DER sizes depend on provider encoding choices.

Plots show each batch median, with the process batch as the unit of replication. Hosted CI measurements validate the pipeline and characterize its runner under shared scheduling. Dedicated-hardware repetition is required before making hardware performance claims.

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [OpenSSL EVP_PKEY ML-KEM](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/)
- [OpenSSL EVP_PKEY encapsulation API](https://docs.openssl.org/3.5/man3/EVP_PKEY_encapsulate/)
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
