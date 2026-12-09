# Creator Ads technical presentation outline

**Audience:** platform, infrastructure and security engineers. Use only public lab evidence.

1. Present the central research question and why confidentiality lifetime matters.
2. Show the difference between key establishment, authentication and signatures.
3. Walk through the verified loopback contrast and paired uncertainty.
4. Demonstrate where byte growth occurs in ClientHello and ServerHello.
5. Describe the independent-session network design and the capture replay. Include final campaign results only after evidence review.
6. Compare relevant native operation timings and signature sizes. Keep hosted CI and desktop results separate.
7. Use the readiness toolkit to map trust boundaries, characterize fallback, and prioritize candidate migration workloads.
8. Discuss operational mitigations and limits. Close with reproducible links and open decisions.

## Live demonstration

Build the project with `make setup`. Run a short, separate local benchmark:

```sh
make benchmark OUT=results/live-demo BENCH_ARGS="--samples 25 --warmup 5 --runs 2"
make analyze OUT=results/live-demo
```

Use a fresh output directory for each demo. Open its figures alongside the static dashboard generated from the reviewed evidence. Explain that the two-run demonstration illustrates execution and does not estimate study-level uncertainty. Keep any active readiness probe on an authorized lab endpoint.
