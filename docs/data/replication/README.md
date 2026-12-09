# Hosted replication datasets

Both architecture jobs in [CI run 48405600775](https://github.com/zzFernando/post-quantum-lab/actions/runs/48405600775) completed native TLS regression tests and native key-establishment and signature batches on Linux. Each architecture yielded 36 key-establishment and 54 signature batches. The runner reported x86_64 with an Intel Xeon 6975P-C and aarch64 with the CPU model unavailable. Raw rows and runtime metadata are preserved, along with the per-batch summary.

Validate archive hashes with `sha256sum -c docs/DATA_SHA256SUMS`. Run `PYTHONPATH=src uv run --locked python infrastructure/validate_archives.py <new-directory>` from the repository root to regenerate published summary fields and their figures. Keep each hardware dataset distinct. The jobs used different hosted machines and cannot isolate the effect of architecture from CPU generation, runtime scheduling, or provider implementation details.
