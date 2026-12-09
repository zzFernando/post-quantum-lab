# Native signature microbenchmarks

Run `make signatures` and `make signatures-analyze`. The native OpenSSL provider creates keys and signs a 1 KiB synthetic message. The message differs between iterations. Sign and verify use a fixed key per batch. Hashing is included in the native sign or verify call when the algorithm performs it. Context initialization, validation of a modified message, and output serialization are outside timed regions. The runner verifies every original message and rejects a modified message at the end of every batch.

| Algorithm | Construction and parameter context |
| --- | --- |
| RSA-2048 and RSA-3072 | RSA-PSS with SHA-256 and digest-length salt. These classical modulus sizes are reported separately. |
| ECDSA P-256 | SHA-256 and the P-256 curve. Signature size reflects the provider's variable-length DER encoding. |
| Ed25519 | Pure Ed25519 with its native hashing and signature format. |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | FIPS 204 parameter sets in NIST categories 2, 3, and 5. |
| SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128f | Representative FIPS 205 category 1 parameter sets with different hash functions and size/speed choices. |

Security categories and classical key lengths identify separate constructions. The experiment does not establish security equivalence. Default runs use six randomized rounds of separate algorithm processes, three warm-ups and 20 measured iterations per operation. Sizes include SPKI and PKCS#8 DER lengths and observed minimum and maximum signature bytes. Linux process peak RSS is batch-level. Throughput is computed from the sum of timed operations and excludes context setup. CI measurements describe one hosted environment and do not support production capacity claims.

[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

## Hosted validation evidence

The [hosted run](https://github.com/zzFernando/post-quantum-lab/actions/runs/48403560267) completed 54 native batches across the nine algorithms. There are 3,240 timed calls. Each batch verified original messages and rejected a modified message. The [raw CSV](data/v0.4/raw.csv.gz), [metadata](data/v0.4/metadata.json), and [batch summary](data/v0.4/summary.csv) preserve the measured results. Regenerate the summary by expanding the raw CSV to a new directory alongside metadata.json and running `make signatures-analyze SIGNATURE_OUT=<directory>`.
