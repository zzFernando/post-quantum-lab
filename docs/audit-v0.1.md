# v0.1 pre-release technical and methodological audit

The reviewed baseline was `a43f142`. The revised experiment supports a bounded claim about full TLS 1.3 handshakes over IPv4 loopback with OpenSSL 3.5.5 on one host. The hybrid group changes key establishment. The server still authenticates with ECDSA P-256.

## Findings and resolutions

| Severity | Finding | Resolution and evidence |
| --- | --- | --- |
| High | The five-pair pilot supported descriptive results only. Its 10,000 measured connections were subsamples, and independently shuffling each pair yielded a 4:1 imbalance in which group ran first. | Balance treatment order within randomized two-round blocks. Compute paired contrasts within rounds and aggregate contrasts within blocks. The audit collected 24 paired rounds in 12 complete blocks for exact sign intervals. |
| Medium | The original code configured TLS version and cipher while checking the negotiated group and resumption at runtime. There was no negative integration evidence for group fallback or hostname verification. | Both endpoints now also enforce the actual protocol version and cipher. The client requires successful peer and hostname validation. Negative tests verify a handshake failure for disjoint group lists and for a trusted certificate with the wrong DNS name. |
| Medium | The analyzer could accept mismatched batch indices or metadata throughput. It reported relative round-level overhead in a figure and had no machine-readable absolute or uncertainty summary. | Verify batch completeness, sample indices, success counts, group and resumption, elapsed times and throughput consistency. Recompute throughput from verified success counts and recorded batch duration. Export the paired effects and coverage. |
| Medium | Base images and Python dependencies were locked, but Ubuntu packages resolve at build time. The workflow exercised integration tests alone, leaving the documented non-root bind-mount path untested. | Record resolved container packages, pin Actions to commit hashes, and run the integration suite plus a non-root benchmark and analysis with networking disabled. Upload the container smoke outputs. Retain the built image for exact package reuse. |
| Low | The harness could collect OpenSSL build flags and configured directories, which can embed local paths in some builds. | Collect build timestamp and platform alongside the native version and fingerprints. The tracked audit files were checked for private keys, token patterns, home paths and company data. The public author attribution remains in the citation metadata. |

## TLS verification and timing

The OpenSSL CLI and linked library were checked on the measured host. The library recognizes both group names. A successful sample requires the client-side certificate and hostname checks, the expected negotiated group, TLS 1.3, `TLS_AES_128_GCM_SHA256`, and a fresh session. The server sends an acknowledgement only after it independently checks the same group, protocol, cipher and fresh-session conditions. The server issues zero tickets, caches are off and the client creates a new SSL object without supplying a previous session. Restricting both peers to a single common group prevents fallback to a different group.

The monotonic TCP + TLS interval starts immediately before TCP connect and ends at the return of the client handshake call. The TLS interval starts after TCP connect returns and ends at that same boundary. The acknowledgement confirms server completion outside the latency interval and is included in sequential throughput. Process launch, TLS context setup, certificate generation, warm-up and output serialization fall outside the timed samples. Throughput also includes per-connection setup, acknowledgement and teardown. TLS wall time includes protocol work, kernel I/O and scheduling. It cannot isolate primitive performance.

## Observed effects

The AMD Ryzen 7 2700 host used OpenSSL 3.5.5 and Python 3.12.16. Each group contributed 12,000 successful measured connections and 2,400 successful warm-ups, with zero measured failures and zero resumed measured sessions. Each batch used 100 warm-ups and 500 measured attempts. The default percentile routine uses linear interpolation per batch over successful full handshakes. Pooled plots are descriptive.

For each paired round, the absolute effect is hybrid minus baseline and the relative effect is that difference divided by baseline. Each block averages its two round contrasts. The table estimates the median of the 12 resulting contrasts for each scale. Intervals use order statistics 3 and 10 from the sorted block contrasts. The equal-tailed binomial procedure has 96.14% nominal coverage at this sample size under independent, common-median block sampling. Intervals are per metric, with no multiplicity adjustment.

| Metric | Absolute hybrid effect and 95% CI | Relative hybrid effect and 95% CI |
| --- | ---: | ---: |
| TCP + TLS p50 | +0.192 ms [0.166, 0.221] | +31.6% [26.3%, 36.7%] |
| Client TLS p50 | +0.192 ms [0.164, 0.220] | +32.9% [26.8%, 38.0%] |
| Sequential throughput | −305.2 handshakes/s [−372.9, −213.0] | −22.8% [−25.7%, −17.5%] |

The pilot cannot yield a finite symmetric sign interval at 95% because its widest sample-bounded interval covers only 93.75% even under independence. Six eligible units are the mathematical minimum for finite bounds, while 12 blocks supported narrower ranks in this audit. The new dataset supports a descriptive within-session estimate and conditional intervals. Additional independent sessions with a prespecified precision target are necessary for a stable host-level effect. Repetition across hosts and realistic network conditions is necessary before using the estimates for production planning. Adjacent blocks share one host and session, so independence and a common median are assumptions. Thermal state, CPU frequency, scheduler and shared-resource contention were not controlled or independently instrumented.

Loopback results measure sequential connection establishment under the tested conditions. RTT, packet loss, MTU, middleboxes, production trust chains and concurrent traffic can change latency, compatibility and throughput. The benchmark supports neither infrastructure-wide quantum resistance nor post-quantum authentication claims.

## Regenerate the audit

The tracked [compressed raw CSV](data/v0.1/raw.csv.gz) and [metadata](data/v0.1/metadata.json) reproduce the table without rerunning the experiment. Use the locked environment and keep the tracked data directory clean.

```sh
audit_dir=$(mktemp -d)
cp docs/data/v0.1/raw.csv.gz docs/data/v0.1/metadata.json "$audit_dir/"
make analyze OUT="$audit_dir"
cat "$audit_dir/paired_effects.csv"
```

To repeat measurement with freshly generated credentials, use `make benchmark CONFIG=configs/audit.toml OUT=results/audit-repeat` followed by `make analyze OUT=results/audit-repeat`. New measurements naturally vary across runs. The metadata records the seed, measured batches, certificate fingerprint, native source and binary hashes, and visible runtime information. The container is a controlled build and smoke test environment. The audit measurements came from a native host build.

## Authoritative references

- [NIST FIPS 203, ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final)
- [OpenSSL 3.5 TLS groups and negotiated group APIs](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [OpenSSL 3.5 negotiated group name](https://docs.openssl.org/3.5/man3/SSL_get0_group_name/)
- [OpenSSL 3.5 session ticket configuration](https://docs.openssl.org/3.5/man3/SSL_CTX_set_num_tickets/)
- [NIST Technical Note 2119, quantile confidence intervals](https://nvlpubs.nist.gov/nistpubs/TechnicalNotes/NIST.TN.2119.pdf)
