# Network impact and experimental replication

This study compares full TLS 1.3 handshakes using X25519 and X25519MLKEM768 over controlled routed IPv4 links. Authentication remains ECDSA P-256. The [v0.1 audit](audit-v0.1.md) and its raw dataset describe a separate loopback experiment.

## Prespecified design

| Stage | Profiles |
| --- | --- |
| RTT | 0, 10, 25, 50, 100 and 200 ms, with zero loss, 1,000 Mbps and MTU 1,500 |
| Loss | RTT 25 and 100 ms crossed with 0%, 0.1% and 1% per-direction loss, at 1,000 Mbps and MTU 1,500 |
| Link | RTT 25 ms and zero loss, with 10, 100 and 1,000 Mbps crossed with MTUs 1,280 and 1,500 |
| Stress | RTT 100 ms, loss 1%, 10 Mbps and MTU 1,280 |

The union has 16 unique profiles. Rates are symmetric targets and RTT is split evenly across the two directions. The default plan fixes 12 independently launched sessions with at least 15 minutes between them, four paired rounds per condition, 50 measured attempts and five warm-ups per group and round. Use the same quiet host, log any interventions, and separate sessions across time and preferably days. A time gap reduces carryover. Independence still depends on how sessions are scheduled and on shared host conditions. Record the intended host and design before gathering measurements. The runner freezes the plan and profile set per study directory, prevents concurrent sessions in that directory and enforces the configured gap.

Each session randomizes condition order and counterbalances group order in two-round blocks. Fresh processes execute each batch, and both groups share one test certificate within the condition and session. The primary estimand is the median across sessions of the session-level hybrid-minus-baseline change in TCP + TLS p50. Calculate round contrasts before averaging them within blocks and then sessions. Relative effects use the baseline denominator in each round. Latency and wire statistics describe verified successful connections. Failed attempts contribute to failure rate and sequential throughput. If an arm has no successful samples, omit the corresponding complete block for latency and wire contrasts and report the omission. Relative change is undefined when a baseline denominator is zero.

The primary precision target is that both bounds of the nominal 95% exact sign interval are within 1 ms of the estimate for each condition. Evaluate precision after all 12 planned sessions and report when it is unmet. Avoid outcome-dependent stopping or replacing failed runs silently. Plan a separate study if more replication is needed. Report within-session variability as the SD of complete block contrasts and between-session variability as the SD of independent session estimates. The interval uses session estimates as observations, never individual connections. With fewer than six informative sessions, finite bounds are unavailable. Intervals are per condition and metric, with no multiplicity adjustment. ECDFs are pooled descriptions.

## Testbed and validation

The runner creates client, router and server namespaces from scratch for each condition. Two veth pairs connect only those namespaces. The router has no uplink or default route. IPv4 forwarding is local to that namespace and netem is installed on its two egress interfaces. The runner checks interface membership, IPv4 routes, IPv6 default route absence, configured MTU, and a maximum-size versus oversized IPv4 don't-fragment probe. TCP segmentation and receive offloads are disabled and checked on the four veth devices. Cleanup removes the namespaces on normal exit and catchable failure. Abrupt process termination can leave isolated namespaces behind. In a disposable environment, list them with `ip netns list` and remove only the namespaces belonging to that interrupted run.

Before benchmarking, rate-only UDP calibration uses both directions with a 15% overload and requires receiver payload goodput between 60% and 110% of target. This broad gate detects a gross rate mismatch while allowing userspace and scheduler overhead. It measures attainable payload goodput, which is distinct from the configured link rate. After adding delay and loss, bidirectional ICMP probes check mean RTT within 2 ms or 15% of target, whichever is greater. Zero-loss profiles require zero probe loss. Lossy profiles require at least one loss in each direction of probing and use an approximate 99.9% Wilson acceptance band around the observed round-trip loss. For independently impaired directions the target probability is `1 − (1 − p)²`. Rate is calibrated without delay or loss to avoid conflating transport effects. MTU, route, qdisc, ICMP and UDP preflight evidence is written before collecting TLS samples. A failed preflight aborts the session. No special host network access is used during the experiment.

## Wire measurements

Two router ingress captures observe each sender's TCP traffic before router egress impairment. The runner checks that capture reported zero kernel drops. It joins captured flows to the native samples by their four-tuple, uses sequence numbers to reassemble first-seen TCP payload, and validates the parsed key-share group identifiers and lengths. ClientHello and ServerHello sizes include their four-byte TLS handshake headers. Total handshake bytes are the sum of unique TCP payload containing TLS records through the client Finished, including record headers, encryption expansion and compatibility records. The TLS socket BIO counters at client handshake completion locate the boundary. The first application confirmation record is excluded. The capture must contain complete, matching payloads and the confirmation boundary for a successful sample. No TLS traffic secrets are saved.

TCP segments count captured transmissions through that confirmation boundary, including SYN and ACK traffic and retransmissions, and exclude teardown and the standalone application confirmation. Retransmissions count repeated SYNs and transmissions with overlapping sequence-space payload. This is a capture-based count of sends, including retransmissions caused by emulated loss. It is not a claim about end-host congestion control. Failed attempts retain native outcomes and available TCP counts. Handshake latency is still measured with the native monotonic clock. Capture parsing and file I/O after a batch fall outside measured durations, although concurrent capture can affect scheduling.

RFC 10024 specifies a 1,216-byte hybrid client share and a 1,120-byte hybrid server share versus 32 bytes each for X25519, for theoretical share increases of 1,184 and 1,088 bytes. Total Hello and handshake differences also depend on surrounding TLS encoding, record boundaries and signatures. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [TLS 1.3 record format](https://www.rfc-editor.org/rfc/rfc9846.html)

## Run and analyze

Use a disposable Linux machine with OpenSSL 3.5+, the v0.1 build requirements, and `iproute2`, `iputils-ping`, `iperf3`, `ethtool`, `procps`, and `tcpdump`. Network mode requires root with network and mount-namespace capabilities and the host's `sch_netem` kernel support. The CI container uses elevated privileges on a disposable runner and runs without a Docker uplink.

```sh
make setup
mkdir -p results/network
sudo env PYTHONPATH=src .venv/bin/python -m pqlab.network \
  --out results/network --session 1 --stage all
# Run sessions 2 through 12 separately at the prespecified cadence.
make network-analyze NETWORK_OUT=results/network
```

For unprivileged session collection, use `make network NETWORK_OUT=results/replication SESSION=1 NETWORK_ARGS="--stage loopback"`. For a tooling smoke use `--config configs/network-smoke.toml --stage rtt --profile r25-l0-b1000-m1500` in a separate results directory. Smoke settings validate the pipeline and do not support publishable inference.

Each session records clock times, CPU frequency by policy, thermal zones and supported CPU hardware-monitor sensors, load averages, architecture and OpenSSL build information where exposed. These are session-boundary snapshots, so brief frequency or temperature excursions can be missed. Each condition stores raw CSV, paired-batch metadata, preflight evidence, per-direction PCAPs and joined wire metrics. Analysis exports session and condition CSVs, overhead by RTT, ECDFs, selected degradation heatmaps, handshake-byte comparisons, sequential throughput, and uncertainty by independent session. Missing treatments remain unmeasured and are never imputed. Figures are exported as SVG and PNG. Plot subsets depend on available measured conditions.

## Validation and limits

Local namespace creation was denied and noninteractive elevation was unavailable. Local execution can verify loopback collection and analysis and synthetic parser fixtures. The privileged CI smoke validates the routed namespaces, netem calibration, live captures and figure pipeline. At the 25 ms, zero-loss, 1,000 Mbps, MTU 1,500 profile, both ICMP probe directions averaged 25.1 ms with zero loss. Rate-only UDP payload goodput was about 965 Mbps in both directions. The smoke captured 12 successful TLS attempts. ClientHello sizes were 179 and 1,355 bytes, and ServerHello sizes were 122 and 1,210 bytes, in baseline and hybrid order. Both hybrid key shares matched RFC 10024. The observed ClientHello increase was 1,176 bytes because the baseline also carried an eight-byte encoded extension of type 11. The ServerHello increase matched the 1,088-byte key-share increase. [Baseline smoke run and artifacts](https://github.com/zzFernando/post-quantum-lab/actions/runs/48390303700)

These checks validate the measurement pipeline. The full network matrix and prespecified 12-session study have yet to be run.

Host load, kernel timing, scheduling, software version and CPU state can affect the measurement. The shaping and captures use the same kernel and CPU as the endpoints. The experiment excludes middleboxes, concurrent workloads and realistic burst-loss distributions. The raw PCAPs capture only the lab's ephemeral test flows. Production network behavior requires independent replication and validation under representative conditions. [Linux netem documentation](https://man7.org/linux/man-pages/man8/tc-netem.8.html) · [NIST Technical Note 2119](https://nvlpubs.nist.gov/nistpubs/TechnicalNotes/NIST.TN.2119.pdf)
