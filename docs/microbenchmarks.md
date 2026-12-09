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

## Hosted validation measurements

The [CI run](https://github.com/zzFernando/post-quantum-lab/actions/runs/48403288752) collected 96,000 positive-duration native call records in 72 batches on an Intel Xeon 6975P-C runner with OpenSSL 3.5.5. The median of the 12 batch medians was 27.588 µs for X25519 derivation and 45.858 µs for P-256 derivation. ML-KEM-768 encapsulation and decapsulation were 21.966 µs and 34.059 µs. The hybrid provider's corresponding medians were 81.790 µs and 63.814 µs. These timings describe the measured native calls under CI conditions. ECDH derivation and KEM encapsulation remain different operations.

The [raw CSV](data/v0.3/raw.csv.gz), [metadata](data/v0.3/metadata.json), and [batch summary](data/v0.3/summary.csv) retain the test run with the source from PR #3. Regenerate the summary and figures with the locked environment.

```sh
run_dir=$(mktemp -d)
gzip -dc docs/data/v0.3/raw.csv.gz > "$run_dir/raw.csv"
cp docs/data/v0.3/metadata.json "$run_dir/"
make primitives-analyze PRIMITIVE_OUT="$run_dir"
```
