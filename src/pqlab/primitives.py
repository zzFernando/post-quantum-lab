"""Run isolated native key-establishment batches and summarize their measurements."""

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import random
from statistics import median
import subprocess

from pqlab.benchmark import environment
from pqlab.campaign import checksum

ALGORITHMS = ("X25519", "P-256", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768")
AGREEMENT = {"X25519", "P-256"}
NATIVE_OPERATIONS = {
    algorithm: {"keygen", "derive"} if algorithm in AGREEMENT else
    {"keygen", "encapsulate", "decapsulate"}
    for algorithm in ALGORITHMS
}
SIGNATURES = (
    "RSA-2048", "RSA-3072", "ECDSA-P256", "ED25519", "ML-DSA-44", "ML-DSA-65",
    "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128f",
)
SUITES = {
    "key-establishment": NATIVE_OPERATIONS,
    "signatures": {algorithm: {"keygen", "sign", "verify"} for algorithm in SIGNATURES},
}
FIELDS = ("run", "order", "algorithm", "operation", "sample", "elapsed_ns", "output_bytes")
SIZES = ("public_spki_der_bytes", "private_pkcs8_der_bytes", "encoded_public_bytes",
         "ciphertext_bytes", "shared_secret_bytes")


def collect(directory, binary, runs, samples, warmup, seed, suite):
    operations = SUITES[suite]
    directory.mkdir(parents=True)
    binary = binary.resolve()
    metadata = {
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": environment(),
        "openssl": subprocess.check_output([binary, "--version"], text=True).strip(),
        "native_sha256": checksum(binary),
        "config": {"runs": runs, "samples": samples, "warmup": warmup, "seed": seed},
        "batches": [],
        "complete": False,
        "suite": suite,
    }
    rng = random.Random(seed)
    try:
        with (directory / "raw.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(FIELDS)
            for run in range(1, runs + 1):
                order = list(operations)
                rng.shuffle(order)
                for position, algorithm in enumerate(order, 1):
                    batch = {"run": run, "order": position, "algorithm": algorithm, "status": "started"}
                    metadata["batches"].append(batch)
                    try:
                        process = subprocess.run([binary, algorithm, str(samples), str(warmup)],
                                                 capture_output=True, text=True, timeout=180)
                        if process.returncode:
                            batch["exit_code"] = process.returncode
                            batch["stderr"] = process.stderr
                            raise RuntimeError(f"{algorithm} native batch failed: {process.stderr.strip()}")
                        header, *measurements, trailer = list(csv.reader(process.stdout.splitlines()))
                        if header[0] != "key_sizes" or trailer[0] != "peak_rss_kib":
                            raise ValueError("Malformed native batch framing")
                        expected = {(op, number) for op in operations[algorithm]
                                    for number in range(1, samples + 1)}
                        observed = set()
                        cleaned = []
                        for row in measurements:
                            operation, sample, elapsed, *sizes_out = row
                            output = int(sizes_out[0]) if sizes_out else 0
                            if len(sizes_out) != int(suite == "signatures") or (
                                (operation in {"sign", "verify"}) != (output > 0)
                            ):
                                raise ValueError("Invalid signature output size")
                            cleaned.append((operation, sample, elapsed, output))
                            key = (operation, int(sample))
                            if key not in expected or key in observed or int(elapsed) <= 0:
                                raise ValueError("Invalid or duplicate native sample")
                            observed.add(key)
                        if observed != expected:
                            raise ValueError("Incomplete native batch")
                        sizes = dict(zip(SIZES, map(int, header[1:]), strict=True))
                        rss = int(trailer[1])
                        if rss <= 0 or (suite == "key-establishment" and (
                            sizes["shared_secret_bytes"] <= 0 or
                            (algorithm not in AGREEMENT and sizes["ciphertext_bytes"] <= 0)
                        )):
                            raise ValueError("Missing native batch metadata")
                        writer.writerows((run, position, algorithm, *row) for row in cleaned)
                        stream.flush()
                        batch.update(status="complete", peak_rss_kib=rss, sizes=sizes)
                    except BaseException:
                        batch["status"] = "failed"
                        raise
                    print(f"Batch {run}/{runs} · {algorithm} · {samples} samples per operation",
                          flush=True)
        metadata["complete"] = True
    finally:
        (directory / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")


def analyze(directory):
    from pqlab.analyze import plt, save, write_table

    metadata = json.loads((directory / "metadata.json").read_text())
    if not metadata["complete"]:
        raise ValueError("Incomplete experiment; raw samples and failure metadata were preserved")
    config = metadata["config"]
    operations = SUITES[metadata.get("suite", "key-establishment")]
    batches = {(b["run"], b["algorithm"]): b for b in metadata["batches"]}
    if (len(batches) != len(metadata["batches"]) or set(batches) != {
        (run, a) for run in range(1, config["runs"] + 1) for a in operations
    } or any(b["status"] != "complete" for b in batches.values())):
        raise ValueError("Invalid batch inventory")
    grouped = defaultdict(dict)
    with (directory / "raw.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            run, algorithm, operation = int(row["run"]), row["algorithm"], row["operation"]
            sample, ns = int(row["sample"]), int(row["elapsed_ns"])
            b = batches[run, algorithm]
            values = grouped[run, algorithm, operation]
            if (int(row["order"]) != b["order"] or operation not in operations[algorithm]
                    or sample in values or ns <= 0):
                raise ValueError("Invalid raw sample")
            output = int(row.get("output_bytes", 0))
            if (operation in {"sign", "verify"}) != (output > 0):
                raise ValueError("Invalid exported signature size")
            values[sample] = ns, output
    rows = []
    for (run, algorithm), b in batches.items():
        for operation in sorted(operations[algorithm]):
            values = grouped[run, algorithm, operation]
            if set(values) != set(range(1, config["samples"] + 1)):
                raise ValueError(f"Missing samples for {run}/{algorithm}/{operation}")
            durations, outputs = zip(*values.values())
            p50 = median(durations)
            rows.append(dict(run=run, algorithm=algorithm, operation=operation, p50_ns=p50,
                             timed_operations_per_second=len(values) * 1e9 / sum(durations),
                             min_output_bytes=min(outputs), max_output_bytes=max(outputs),
                             **b["sizes"], process_peak_rss_kib=b["peak_rss_kib"]))
    write_table(directory / "summary.csv", rows)
    fig, ax = plt.subplots(figsize=(8, 4), layout="constrained")
    labels = [(a, op) for a in operations for op in sorted(operations[a])]
    for i, (a, op) in enumerate(labels):
        values = [r["p50_ns"] / 1000 for r in rows if r["algorithm"] == a and r["operation"] == op]
        ax.scatter(values, [i] * len(values), alpha=0.65, color="#0072B2", s=18)
    ax.set(xscale="log", xlabel="Batch median operation time (µs, log scale)",
           yticks=range(len(labels)), yticklabels=[f"{a} · {op}" for a, op in labels])
    fig.set_size_inches(8, 7)
    save(fig, directory, "operation_latency")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("collect")
    run.add_argument("directory", type=Path)
    run.add_argument("--binary", type=Path)
    run.add_argument("--suite", choices=SUITES, default="key-establishment")
    run.add_argument("--runs", type=int, default=12)
    run.add_argument("--samples", type=int, default=500)
    run.add_argument("--warmup", type=int, default=50)
    run.add_argument("--seed", type=int, default=203)
    actions.add_parser("analyze").add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.action == "collect":
        if not 1 <= args.runs <= 100 or not 1 <= args.samples <= 100000 or not 0 <= args.warmup <= 100000:
            parser.error("run count or sample count outside bounds")
        binary = args.binary or Path(
            ".build/signatures" if args.suite == "signatures" else ".build/primitives"
        )
        collect(args.directory, binary, args.runs, args.samples, args.warmup, args.seed, args.suite)
    else:
        analyze(args.directory)


if __name__ == "__main__":
    main()
