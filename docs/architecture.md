# Experimental architecture

```mermaid
flowchart LR
    Plan[Registered experiment plan] --> Native[Native OpenSSL measurement]
    Plan --> Net[Isolated router and netem]
    Native --> Raw[Raw CSV and runtime metadata]
    Net --> Capture[Router ingress captures]
    Capture --> Replay[Capture replay and checksum review]
    Raw --> Replay
    Raw --> Analysis[Unit-aware analysis]
    Replay --> Analysis
    Analysis --> Archive[Reviewed evidence archive]
    Archive --> Explorer[Static experiment explorer]
    Archive --> Report[Technical report]
```

The native programs measure TLS, key establishment, and signatures using OpenSSL APIs. Python registers and randomizes batches, validates measurements, and publishes CSV or JSON summaries. The network workflow uses a routed namespace testbed and independently replays capture-derived metrics. The availability and failure ledger travels with the dataset. Each dashboard entry is derived from a reviewed archive.

The repository contains public source and reviewed research datasets. Host PCAPs stay outside Git under the retention policy. TLS scanning is scoped to local or explicitly authorized endpoints. Release automation builds static content and has no access to private campaign captures.
