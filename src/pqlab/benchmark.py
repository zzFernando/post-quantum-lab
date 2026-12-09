"""Run randomized pairs of OpenSSL TLS 1.3 benchmark batches."""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import ssl
import subprocess
import tempfile
import tomllib

GROUPS = ("X25519", "X25519MLKEM768")
CIPHER = "TLS_AES_128_GCM_SHA256"
FIELDS = (
    "run", "order", "group", "sample", "status", "negotiated_group",
    "resumed", "connection_ms", "handshake_ms",
)


def run_command(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def paired_orders(runs, seed):
    rng = random.Random(seed)
    for run in range(1, runs + 1, 2):
        orders = [GROUPS, GROUPS[::-1]]
        rng.shuffle(orders)
        yield orders[0]
        if run < runs:
            yield orders[1]


def environment():
    cpu = Path("/proc/cpuinfo")
    model = platform.processor()
    if cpu.exists():
        for line in cpu.read_text().splitlines():
            if line.split(":")[0].strip() in {"model name", "Hardware"}:
                model = line.partition(":")[2].strip()
                break
    return {
        "os": platform.platform(),
        "architecture": platform.machine(),
        "cpu_model": model or None,
        "logical_cpus": os.cpu_count(),
        "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "python": platform.python_version(),
    }


def run_experiment(config, out, binary, transport=None):
    binary = binary.resolve()
    native_version = run_command(binary, "--version")
    cli_version = run_command("openssl", "version", "-b", "-p")
    source = Path(__file__).resolve().parents[2] / "benchmarks" / "tls.c"
    packages = Path("/usr/local/share/pqlab-system-packages.tsv")
    metadata = {
        "schema_version": 1,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "config": config,
        "ordering": "randomized blocks of two paired rounds",
        "environment": environment(),
        "openssl_native": native_version,
        "openssl_cli": cli_version,
        "native_source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "system_packages": packages.read_text().splitlines() if packages.is_file() else None,
        "benchmark_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "transport": "IPv4 loopback" if transport is None else "IPv4 routed veth",
        "protocol": "TLSv1.3",
        "cipher_suite": CIPHER,
        "authentication": "ECDSA P-256, SHA-256, trusted self-signed localhost certificate",
        "batches": [],
    }
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as directory:
        cert = Path(directory) / "cert.pem"
        key = Path(directory) / "key.pem"
        run_command(
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-sha256", "-noenc", "-days", "2",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-keyout", key, "-out", cert,
        )
        metadata["certificate_sha256"] = hashlib.sha256(
            ssl.PEM_cert_to_DER_cert(cert.read_text())
        ).hexdigest()
        with (out / "raw.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(FIELDS)
            for run, groups in enumerate(paired_orders(config["runs"], config["seed"]), 1):
                for order, group in enumerate(groups, 1):
                    command = (binary, group, cert, key, str(config["warmup"]), str(config["samples"]))
                    output = (run_command(*command) if transport is None
                              else transport(command, run, order))
                    header, *samples = csv.reader(output.splitlines())
                    elapsed, warmup_failed = float(header[0]), int(header[1])
                    if len(samples) != config["samples"] or elapsed <= 0:
                        raise ValueError(f"Invalid native batch for run {run}, group {group}")
                    for i, (status, actual, resumed, connection, handshake) in enumerate(samples, 1):
                        writer.writerow((
                            run, order, group, i, status, actual, resumed if resumed != "-1" else "",
                            connection if status != "tcp_error" else "",
                            handshake if status != "tcp_error" else "",
                        ))
                    succeeded = sum(row[0] == "ok" for row in samples)
                    metadata["batches"].append({
                        "run": run, "order": order, "group": group,
                        "elapsed_ms": elapsed, "warmup_failed": warmup_failed,
                        "successful": succeeded, "failed": len(samples) - succeeded,
                        "handshakes_per_second": 1000 * succeeded / elapsed,
                    })
                    print(f"Run {run} · {group} · {succeeded}/{len(samples)} successful", flush=True)
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("configs/default.toml"))
    parser.add_argument("--out", type=Path, required=True, help="new results directory")
    parser.add_argument("--binary", type=Path, default=Path(".build/tls"))
    for name in ("samples", "warmup", "runs", "seed"):
        parser.add_argument(f"--{name}", type=int)
    args = parser.parse_args()
    with args.config.open("rb") as stream:
        defaults = tomllib.load(stream)
    config = {name: defaults.get(name) if getattr(args, name) is None else getattr(args, name)
              for name in ("samples", "warmup", "runs", "seed")}
    for name, minimum in (("samples", 1), ("warmup", 0), ("runs", 1), ("seed", 0)):
        if type(config[name]) is not int or not minimum <= config[name] <= 2_147_483_647:
            parser.error(f"{name} must be an integer from {minimum} through 2147483647")
    if args.out.exists():
        parser.error(f"Output already exists: {args.out}")
    metadata = run_experiment(config, args.out, args.binary)
    if any(batch["failed"] or batch["warmup_failed"] for batch in metadata["batches"]):
        parser.exit(1, f"Connection failures recorded in {args.out}\n")


if __name__ == "__main__":
    main()
