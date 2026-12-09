"""Build the static dashboard and derive its public data from tracked evidence."""

import csv
import gzip
import json
from pathlib import Path
import shutil
from statistics import median
import tempfile
import sys

from pqlab.analyze import paired_effects, summarize

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/zzFernando/post-quantum-lab"
DATA = ROOT / "docs" / "data"


def link(label, path):
    return {"label": label, "url": f"{REPO}/blob/main/{path}"}


def measured(metric, unit, rows):
    return {"title": metric, "unit": unit, "rows": rows}


def operation_data(version, title, methodology):
    source = DATA / version / "summary.csv"
    evidence = DATA / version / "metadata.json"
    dataset = {
        "title": title, "context": "No archived measurement is available for this experiment.",
        "links": [link("Methodology", methodology)], "metrics": {},
    }
    if not source.exists():
        return dataset
    metadata = json.loads(evidence.read_text())
    if not metadata["complete"]:
        raise ValueError(f"Refusing incomplete hosted dataset: {version}")
    env = metadata["environment"]
    machine = env["cpu_model"] or f"{env['architecture']} (CPU model unavailable)"
    dataset["context"] = (
        f"Hosted CI · {machine} · {metadata['openssl']}. "
        "Each value summarizes independent native process batches. No inferential bounds are shown."
    )
    dataset["links"] += [link("Raw samples", f"docs/data/{version}/raw.csv.gz"),
                         link("Run metadata", f"docs/data/{version}/metadata.json")]
    with source.open(newline="") as stream:
        records = list(csv.DictReader(stream))
    for op in sorted({row["operation"] for row in records}):
        rows = []
        for name in sorted({r["algorithm"] for r in records if r["operation"] == op}):
            matching = [r for r in records if r["operation"] == op and r["algorithm"] == name]
            rows.append(dict(name=name, value=median(float(r["p50_ns"]) for r in matching)/1000,
                             units=len(matching), family="post-quantum" if name.startswith(
                                 ("ML-", "SLH-")) or name == "X25519MLKEM768" else "classical"))
        dataset["metrics"][op] = measured(f"{op.capitalize()} median latency", "µs", rows)
    return dataset


def add_campaign(dataset):
    source = DATA / "v0.2" / "campaign-condition-effects.csv"
    provenance = DATA / "v0.2" / "campaign-provenance.json"
    if not source.is_file():
        return
    meta = json.loads(provenance.read_text())
    if meta.get("completed_sessions") != 12 or meta.get("capture_verification") != "passed":
        raise ValueError("Network results require 12 completed sessions and verified capture replay")
    with source.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    displayed = {
        "connection_p50_ms": ("TCP + TLS p50", "ms"),
        "handshake_p50_ms": ("Client TLS p50", "ms"),
        "handshakes_per_second": ("Sequential throughput", "handshakes/s"),
        "failure_percent": ("Failure proportion difference", "percentage points"),
    }
    dataset["context"] = "Registered network campaign · point estimates and bounds where eligible. Estimates compare hybrid against X25519."
    for column, (title, absolute_unit) in displayed.items():
        for scale in ("absolute", "relative_percent"):
            entries = [
                dict(name=r["condition"], value=float(r["estimate"]), units=r["sessions"],
                     lower=float(r["ci_lower"]) if r["ci_lower"] else None,
                     upper=float(r["ci_upper"]) if r["ci_upper"] else None,
                     family="hybrid")
                for r in rows if r["metric"] == column and r["scale"] == scale and r["estimate"]
            ]
            if entries:
                unit = absolute_unit if scale == "absolute" else "%"
                dataset["metrics"][f"{column}-{scale}"] = measured(f"{title} · {scale.replace('_', ' ')}", unit, entries)
    dataset["links"].extend([link("Verified condition effects", "docs/data/v0.2/campaign-condition-effects.csv"),
                             link("Campaign provenance", "docs/data/v0.2/campaign-provenance.json")])


def gather():
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        shutil.copy(DATA / "v0.1" / "metadata.json", directory)
        with gzip.open(DATA / "v0.1" / "raw.csv.gz", "rb") as source, (directory/"raw.csv").open("wb") as out:
            shutil.copyfileobj(source, out)
        _, batches = summarize(directory)
        results = list(paired_effects(batches, True))
    views = {
        "tls": {
            "title": "TLS 1.3 loopback", "context": "v0.1 audit · 24,000 verified connections in 12 order-balanced blocks on one OpenSSL host.",
            "links": [link("Audit and methodology", "docs/audit-v0.1.md"), link("Raw connections", "docs/data/v0.1/raw.csv.gz")],
            "metrics": {},
        },
        "network": {
            "title": "Registered network campaign",
            "context": "Campaign results are unavailable pending collection and verified replay of all registered sessions.",
            "links": [link("Network methodology", "docs/network-impact.md")], "metrics": {},
        },
        "primitives": operation_data("v0.3", "Native key establishment", "docs/microbenchmarks.md"),
        "signatures": operation_data("v0.4", "Native signatures", "docs/signatures.md"),
        "wire": {
            "title": "TLS wire overhead",
            "context": "Verified container smoke captures on the 25 ms, zero-loss profile. These are handshake-message sizes, based on one test session.",
            "links": [link("Wire methodology", "docs/network-impact.md")], "metrics": {},
        },
    }
    add_campaign(views["network"])
    for key, column, title in (("latency", "handshake_p50_ms", "TLS handshake p50"),
                               ("connection", "connection_p50_ms", "TCP + TLS p50"),
                               ("throughput", "handshakes_per_second", "Sequential throughput")):
        selected = [b for b in results if b["metric"] == column]
        for scale in selected:
            unit = scale["scale"]
            rows = [dict(name="Hybrid minus X25519", value=scale["estimate"], lower=scale["ci_lower"],
                         upper=scale["ci_upper"], units=scale["units"], family="post-quantum")]
            views["tls"]["metrics"][f"{key}-{unit}"] = measured(f"{title} · paired effect ({unit})", unit, rows)
        rows = []
        for algorithm in sorted({b["group"] for b in batches}):
            values = [b[column] for b in batches if b["group"] == algorithm]
            rows.append(dict(name=algorithm, value=median(values), units=f"{len(values)} rounds",
                             family="classical" if algorithm == "X25519" else "hybrid"))
        unit = "ms" if key != "throughput" else "handshakes/s"
        views["tls"]["metrics"][key] = measured(f"{title} · descriptive group medians", unit, rows)
    for arch in ("x86-64", "ARM64"):
        for suite, title, methodology in (
            ("primitives", "Native key establishment", "docs/microbenchmarks.md"),
            ("signatures", "Native signatures", "docs/signatures.md"),
        ):
            views[f"{suite}-{arch}"] = operation_data(
                f"replication/{arch}/{suite}", f"{title} · {arch} replication", methodology
            )
    wire_csv = DATA / "v0.2" / "wire-smoke.csv"
    if wire_csv.is_file():
        with wire_csv.open(newline="") as stream:
            wire_records = list(csv.DictReader(stream))
        views["wire"]["links"].append(link("Capture-derived measurements", "docs/data/v0.2/wire-smoke.csv"))
        for field, label in (("client_hello_bytes", "ClientHello"), ("server_hello_bytes", "ServerHello"),
                             ("handshake_bytes", "Full TLS handshake records")):
            rows = []
            for group in sorted({r["group"] for r in wire_records}):
                values = [int(r[field]) for r in wire_records if r["group"] == group and r["status"] == "ok"]
                if values:
                    rows.append(dict(name=group, value=median(values), units=f"{len(values)} connections",
                                     family="classical" if group == "X25519" else "hybrid"))
            views["wire"]["metrics"][field] = measured(label, "bytes", rows)
    else:
        views["wire"]["context"] = "Capture-derived measurements are unavailable."
    return views


def build(path):
    path.mkdir(parents=True, exist_ok=True)
    for filename in ("index.html", "style.css", "explorer.js"):
        shutil.copy(ROOT / "dashboard" / filename, path)
    (path / "measurements.json").write_text(json.dumps(gather(), indent=2, allow_nan=False) + "\n")
    (path / ".nojekyll").touch()


if __name__ == "__main__":
    build(Path(sys.argv[1]))
