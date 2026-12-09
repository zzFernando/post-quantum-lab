# v0.2 pre-release audit and campaign runbook

The audit reviewed PR #2 at `3e7cd46`. The v0.1 raw archive, audit and methodology are byte-identical to the `v0.1.0` tag. This document records the registered campaign and the evidence required before claiming completion.

## Findings and dispositions

| Severity | Finding | Resolution or remaining limitation |
| --- | --- | --- |
| High | The analyzer silently skipped incomplete sessions and omitted all-missing success-only rows. A conditional latency result could appear to meet the precision target despite differential failures or lost observations. | The progress manifest lists every slot and attempt. Session summaries include both arms' successful, failed and failed warm-up counts and explicit missing blocks. Available estimates remain descriptive. Intervals and precision claims are withheld for incomplete or retried studies and for success-conditioned metrics affected by failures or missing blocks. Failure rate and sequential throughput retain all registered attempts in complete sessions. |
| High | An interruption could leave a study permanently blocked. Reusing partial observations after a long interruption would compromise session controls. | The runner resumes between complete sessions, locks each active collection, records progress after each condition and requires explicit review and retry of an incomplete slot. It archives the original evidence and reruns the entire slot after the gap. An unexplained interruption needs an explicit process and namespace check before recovery. |
| Medium | A Wilson approximation plus a separate zero-count rule obscured the acceptance probability at 0.1% loss. The original qdisc check only confirmed the qdisc type. | The audit uses an exact doubled-tail binomial test at 0.001 per lossy probe train. It checks both egress qdiscs' configured delay, rate, loss and queue limit, verifies the intended gateways and routes, and records post-run qdisc counters. |
| Medium | Wire summaries could not be independently replayed from the archived PCAPs. | Each successful flow was already checked against socket BIO counters and RFC 10024 share widths. The audit adds full-length IPv4 and SYN direction checks, evidence hashes and optional replay against every joined row. CI runs the replay on captured traffic. |
| Low | Reproducibility depended on unchecked order and batch plan metadata when analyzing a separate results directory. | The analyzer checks per-condition counts through the v0.1 parser, verifies the registered configuration and seeded group order, and rejects a different native binary hash. |

## Isolation, capture and statistical review

The only experiment links are two veth pairs wholly within three freshly created network namespaces. The router has no uplink or default route. Only its namespace receives the forwarding change and two egress netem qdiscs. Endpoint and router interfaces, routes, MTU probes, offload controls and namespace cleanup are covered by validation. Root with effective `NET_ADMIN`, `NET_RAW` and `SYS_ADMIN` is needed for the full testbed. Named namespace cleanup runs on normal exit and catchable failure. After an uncatchable kill, use `ip netns list` and inspect the affected names and processes before taking further action. Clean up only confirmed orphaned lab namespaces.

Two router ingress captures observe sender transmissions before shaping. Sequence-space reassembly suppresses duplicate payload while counting retransmitted SYNs and overlapping sends. A successful capture must contain the measured client and server TLS byte ranges and the first server application confirmation boundary. The boundary corroborates server processing of client Finished. It excludes application confirmation bytes and teardown. Capture statistics must show zero kernel drops. Counts are observed sends, including sends that may be dropped downstream. Relative wire metrics remain undefined when their baseline is zero.

The independent unit remains a session, with treatment order balanced in two-round blocks within each condition. Adjacent sessions may still share thermal, scheduler or host-load effects. The enforced gap and randomized order mitigate carryover but do not establish independence. Report the resulting interval as conditional on independent session contrasts with a common median. Finite-sample sign intervals apply per condition and metric. The primary width target is ±1 ms for TCP + TLS p50. Document deviations before interpreting estimates. Preserve the full missingness ledger even after a retry.

At 0.1% per-direction loss, the model predicts about eight lost round trips in 4,000 probes. A zero count gives a doubled-tail probability of approximately 0.00067 under independent drops and fails the gate. One lost round trip passes. This gate verifies consistency with an emulated path. It does not estimate either direction's loss in isolation or guarantee a global error rate across all tests. The rate-only goodput gate detects a gross mismatch and remains separate from the configured line rate. Queueing, kernel timers and shared host work still affect traffic. [Exact binomial limits](https://www.itl.nist.gov/div898/software/dataplot/refman2/auxillar/exacbici.htm) · [Linux netem](https://man7.org/linux/man-pages/man8/tc-netem.8.html) · [TCP sequence space](https://www.rfc-editor.org/rfc/rfc9293.html)

## Current host

| Check | Observed |
| --- | --- |
| TLS | OpenSSL 3.5.5 CLI and native benchmark recognized both groups. |
| Kernel and privilege | Linux 7.0.0-44-generic. Current account has no effective network administration, raw socket or system administration capabilities. Unprivileged namespace creation failed, and noninteractive sudo required authentication. |
| Kernel features | Both `sch_netem` and `veth` are installed modules. Neither was loaded at inspection. |
| Utilities | `ip`, `tc`, `tcpdump`, `ethtool`, `ping`, `ss`, `sysctl` and `uv` are available. `iperf3` and system `make` and `cc` were absent from PATH. Local regression validation used a previously extracted temporary toolchain. |
| Instrumentation | 16 frequency policies and one AMD `k10temp` CPU sensor are readable. No Linux thermal zones were exposed. |
| Space | About 422 GiB available on the results filesystem at inspection. |

Qualification and campaign measurement were blocked on this host. Production network interfaces, kernel modules and system settings were left untouched.

## Commands for the designated Linux host

Run from the repository root on the audited branch. On Ubuntu 26.04, the build and network dependencies can be installed with the following command if you authorize system package changes. `uv` should already be available to your user.

```sh
sudo apt-get install gcc libc6-dev libssl-dev make openssl iproute2 iputils-ping iperf3 ethtool procps tcpdump
```

If the designated host uses modules and they are unloaded, an authorized administrator can activate the required kernel features with `sudo modprobe veth` and `sudo modprobe sch_netem`. The preparation command checks the active state before attempting any isolated network operations. It leaves host interfaces and system-wide settings untouched.

```sh
./infrastructure/prepare-network-host
```

Qualify all 16 profiles in a separate study using the full per-session workload. Its data stays under `results/qualification`.

```sh
mkdir -p results/qualification results/campaign
sudo env PYTHONPATH=src .venv/bin/python -m pqlab.network \
  --out results/qualification --purpose qualification --session 1
make network-analyze NETWORK_OUT=results/qualification NETWORK_ANALYZE_ARGS=--verify-captures
```

Review qualification preflight evidence, PCAP validation and failures before beginning the campaign. The registered campaign comprises 16 profiles, 12 sessions, four paired rounds per profile, 50 measured attempts and five warm-ups per group and round, and at least 15 minutes between sessions. That is 76,800 measured attempts and 7,680 warm-up attempts. Start the campaign in the separate directory below. Rerun the same campaign command after a clean stop between sessions. For manually scheduled sessions, replace `--campaign` with `--session N`.

```sh
PYTHONPATH=src .venv/bin/python -m pqlab.network \
  --out results/campaign --purpose campaign --initialize
sudo env PYTHONPATH=src .venv/bin/python -m pqlab.network \
  --out results/campaign --purpose campaign --campaign
```

If a run stops during a session, inspect `results/campaign/progress.json`, the failed condition and host state. Retain the evidence. After resolving the infrastructure issue, an explicit retry of a slot such as 3 is:

```sh
sudo env PYTHONPATH=src .venv/bin/python -m pqlab.network \
  --out results/campaign --purpose campaign --session 3 --retry-incomplete
```

After an uncatchable interruption the first retry request records a conservative finish time and enforces the gap from that time. Repeat the command after the displayed wait. Older attempts move under `attempts/`. The analyzer preserves their existence in coverage and withholds confirmatory inference. Qualification and campaign have distinct registered purposes and cannot be written into the same study directory.

## Evidence retention and reproducible analysis

Keep each entire study root, including `study.json`, `progress.json`, `session.json` files, raw CSV and metadata, preflight and postflight JSON, paired PCAPs, native CSVs, wire CSVs, per-session `SHA256SUMS` and all interrupted attempts. Store a read-only copy on a restricted backup volume with the source commit and dependency lock. Avoid placing full packet captures in Git or public CI artifacts. Publish only reviewed, de-identified study data through an explicitly approved channel. Delete local evidence only after copy verification and the agreed retention period. The certificate key is temporary and TLS secrets are not collected.

At a planning allowance of 64 KiB per connection including both captures, 84,480 attempts occupy about 5.2 GiB before derived files, retries and backups. This is a capacity estimate. Check actual growth during qualification and keep at least 8 GiB free on the results filesystem before each registered session. Use a separate volume for the backup.

```sh
make network-analyze NETWORK_OUT=results/campaign NETWORK_ANALYZE_ARGS=--verify-captures
cat results/campaign/analysis/coverage.json
```

Verified analysis compares the evidence hashes, reconstructs wire measurements from PCAPs and checks completeness against the registered plan. It writes tables and figures from complete sessions and reports coverage for the entire campaign. The checked-in [initial progress snapshot](campaign-progress.json) has zero collected sessions. Runtime progress is always read from the results directory. The full campaign remains unrun.

## Capture-identity amendment after the first campaign attempt

The original qualification passed all 16 profiles at `ea46ab4`. In the first registered campaign attempt, six profiles completed and capture validation stopped on `r25-l0-b10-m1280`. Two TCP connections in the same capture reused the four-tuple while presenting different initial sequence numbers. The first was a warm-up. Replaying the retained PCAP showed that matching the measured sample by four-tuple alone selected traffic from that warm-up. No session from the interrupted campaign was accepted. Its original raw files, captures, and manifest remain in `results/campaign`.

The corrected collector records a real-time capture window for each attempt and selects packets by that window and the four-tuple. Real-time timestamps only identify packets. The monotonic latency clock and timing boundaries are unchanged. Existing verified files retain their original interpretation. No sample counts, loss gates, candidate profiles, minimum gaps, precision target, primary estimand or eligibility rules changed. Exact source and binary identity are recorded separately for the amended run. Requalify the corrected binary before collecting any results for the amended campaign. An invalid or discontinuous capture clock must fail validation.

Use new directories to preserve the original attempt without blending executable revisions:

```sh
./infrastructure/prepare-network-host
mkdir -p results/qualification-wire-v2 results/campaign-wire-v2
sudo env PYTHONPATH=src .venv/bin/python -m pqlab.network \
  --out results/qualification-wire-v2 --purpose qualification --session 1
make network-analyze NETWORK_OUT=results/qualification-wire-v2 NETWORK_ANALYZE_ARGS=--verify-captures
```

After reviewing the verified qualification, start the unchanged registered design in `results/campaign-wire-v2`. Keep the earlier attempt in the retention ledger when reporting campaign history.
