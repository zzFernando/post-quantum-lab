# Post-Quantum Cryptography Lab

*What is the practical cost of adopting post-quantum cryptography in modern cloud-native infrastructure?*

The v0.1 experiment compares full TLS 1.3 connections over IPv4 loopback using OpenSSL's native `X25519` and `X25519MLKEM768` groups. Both groups use the same ECDSA certificate and AES-128-GCM cipher suite. The hybrid group adds ML-KEM-768 to key establishment. Server authentication remains classical ECDSA, so these measurements establish no infrastructure-wide quantum-resistance claim.

## Run locally

Use Linux with Python 3.11 or newer, [uv](https://docs.astral.sh/uv/), a C compiler, make, OpenSSL 3.5 LTS or newer, and the corresponding libssl development headers. On Ubuntu 26.04, the system packages are `gcc libc6-dev libssl-dev make openssl python3`. Run from the repository root.

```sh
make setup
make test
make benchmark
make analyze
```

Use a new output directory for each experiment. The default is `results/local`. Override the parameters through a TOML file with `CONFIG=...` or pass individual overrides.

```sh
make benchmark OUT=results/quick BENCH_ARGS="--samples 100 --warmup 20 --runs 3 --seed 203"
make analyze OUT=results/quick
```

## Run in Docker

```sh
docker build -f infrastructure/Dockerfile -t pqlab .
docker run --rm --network none pqlab make test
mkdir -p results
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -e UV_NO_SYNC=1 -e UV_CACHE_DIR=/tmp/uv-cache \
  -v "$PWD/results:/lab/results" pqlab \
  sh -c 'make benchmark OUT=results/docker && make analyze OUT=results/docker'
```

The image installs the locked Python dependencies at build time. The base images are pinned by digest. Ubuntu's package repositories supply OpenSSL and security updates at build time. The container records resolved system package versions in the benchmark metadata. Retain the built image and record its ID to repeat an experiment with the same system packages.

## Outputs

| Path within the run directory | Contents |
| --- | --- |
| `raw.csv` | One row per measured attempt, including requested and observed group, resumption status, outcome and elapsed times |
| `metadata.json` | Configuration, CPU and software metadata, certificate and binary fingerprints, batch order, success counts and throughput |
| `summary.csv` | Per-run and per-group counts, throughput and p50, p95 and p99 for each latency metric |
| `paired_effects.csv` | Median absolute and relative paired effects and exact confidence bounds when enough complete blocks are available |
| `figures/` | Latency histograms, ECDFs, paired median latency overhead and throughput, each in SVG and 300 DPI PNG |

Results generated on your machine are ignored by Git. See the [experimental methodology](docs/methodology.md) for timing boundaries and interpretation, the [roadmap](docs/roadmap.md) for planned work, and [CITATION.cff](CITATION.cff) for citation metadata. The source is distributed under the [MIT license](LICENSE).

## Audit results

The [v0.1 audit](docs/audit-v0.1.md) reports the absolute and relative effects, confidence intervals, and data regeneration commands. The benchmark measures one sequential connection stream on a single machine. Network RTT, packet loss, production certificate chains and concurrent load can change the observed cost.

## Network impact and experimental replication

The [network methodology](docs/network-impact.md) describes the staged RTT, loss, bandwidth, and MTU treatments, the independent-session precision plan, and the packet capture and analysis commands. The routed experiment requires a disposable Linux environment with namespace and traffic-control privileges. Its loopback replication mode runs without elevated privileges.

The [v0.2 pre-release audit and runbook](docs/audit-v0.2.md) provides the host preparation, qualification, campaign resume, and evidence retention commands.

## Research archive

Read the [consolidated technical report](docs/technical-report.md), [experimental architecture](docs/architecture.md), and [scientific review gates](docs/scientific-review.md). The report marks unavailable network-campaign effects explicitly and identifies the scope of the published loopback, wire smoke, and hosted native measurements. See [CITATION.cff](CITATION.cff) for how to cite the project.
