"""Summarize verified TLS handshakes and render the experimental figures."""

import argparse
import csv
import gzip
import json
from math import comb, isclose, isfinite
from pathlib import Path
from statistics import mean, median

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from pqlab.benchmark import GROUPS

METRICS = ("connection_ms", "handshake_ms")
LABELS = ("TCP + TLS establishment (ms)", "Client TLS handshake (ms)")
COLORS = ("#0072B2", "#D55E00")


def summarize(directory):
    metadata = json.loads((directory / "metadata.json").read_text())
    batches = {(batch["run"], batch["group"]): batch for batch in metadata["batches"]}
    runs = range(1, metadata["config"]["runs"] + 1)
    if len(batches) != len(metadata["batches"]) or set(batches) != {
        (run, group) for run in runs for group in GROUPS
    }:
        raise ValueError("Expected one batch per run and group")
    for run in runs:
        if {batches[run, group]["order"] for group in GROUPS} != {1, 2}:
            raise ValueError(f"Invalid order in run {run}")
    samples = {key: {metric: [] for metric in METRICS} for key in batches}
    counts = dict.fromkeys(batches, 0)
    raw = directory / "raw.csv"
    stream = raw.open(newline="") if raw.exists() else gzip.open(
        directory / "raw.csv.gz", "rt", newline=""
    )
    with stream:
        for row in csv.DictReader(stream):
            key = int(row["run"]), row["group"]
            counts[key] += 1
            if int(row["order"]) != batches[key]["order"] or int(row["sample"]) != counts[key]:
                raise ValueError(f"Unexpected sample order for {key}")
            if row["status"] == "ok":
                if row["negotiated_group"].casefold() != key[1].casefold() or row["resumed"] != "0":
                    raise ValueError(f"Unverified successful sample: {row}")
                connection, handshake = (float(row[metric]) for metric in METRICS)
                if not (isfinite(connection) and 0 < handshake <= connection):
                    raise ValueError(f"Invalid successful latency for {key}")
                samples[key]["connection_ms"].append(connection)
                samples[key]["handshake_ms"].append(handshake)

    stats = []
    for key, batch in batches.items():
        successful = len(samples[key][METRICS[0]])
        if (counts[key] != metadata["config"]["samples"] or
                counts[key] != batch["successful"] + batch["failed"] or
                successful != batch["successful"]):
            raise ValueError(f"CSV counts disagree with metadata for {key}")
        elapsed = batch["elapsed_ms"]
        if not isfinite(elapsed) or elapsed <= 0:
            raise ValueError(f"Invalid batch duration for {key}")
        row = dict(batch)
        row["handshakes_per_second"] = 1000 * successful / elapsed
        if not isclose(batch["handshakes_per_second"], row["handshakes_per_second"]):
            raise ValueError(f"Throughput disagrees with batch duration for {key}")
        for metric in METRICS:
            values = samples[key][metric]
            percentiles = np.percentile(values, [50, 95, 99], method="linear") if values else [None] * 3
            row.update({f"{metric[:-3]}_p{p}_ms": value
                        for p, value in zip((50, 95, 99), percentiles)})
        stats.append(row)
    return samples, stats


def median_interval(values):
    """Shortest equal-tailed order-statistic interval with at least 95% coverage."""
    ordered = sorted(values)
    denominator = 2 ** len(ordered)
    tail = 0
    rank = 0
    for k in range(len(ordered) // 2):
        tail += comb(len(ordered), k)
        if 40 * tail > denominator:
            break
        rank = k + 1
    if not rank:
        return None, None, None
    excluded = sum(comb(len(ordered), k) for k in range(rank))
    return ordered[rank - 1], ordered[-rank], 1 - 2 * excluded / denominator


def paired_effects(stats, block_order):
    by_group = {(row["run"], row["group"]): row for row in stats}
    runs = sorted({row["run"] for row in stats})
    blocks = [runs[i:i + 2] for i in range(0, len(runs) - 1, 2)] if block_order else [
        [run] for run in runs
    ]
    measures = (
        ("connection_p50_ms", "ms"),
        ("handshake_p50_ms", "ms"),
        ("handshakes_per_second", "handshakes/s"),
    )
    for metric, unit in measures:
        absolute, relative = [], []
        for block in blocks:
            pairs = [[by_group[run, group] for group in GROUPS] for run in block]
            if block_order and pairs[0][0]["order"] == pairs[1][0]["order"]:
                raise ValueError(f"Unbalanced complete block: {block}")
            # Failed batches remain in descriptive outputs. Excluding complete
            # blocks avoids estimating effects on incomparable successful subsets.
            if any(row["failed"] or row["warmup_failed"] for pair in pairs for row in pair):
                continue
            baseline, hybrid = zip(*[(a[metric], b[metric]) for a, b in pairs])
            absolute.append(mean(b - a for a, b in zip(baseline, hybrid)))
            relative.append(mean(100 * (b / a - 1) for a, b in zip(baseline, hybrid)))
        for values, scale in ((absolute, unit), (relative, "%")):
            lower, upper, coverage = median_interval(values)
            yield {
                "metric": metric, "scale": scale,
                "unit": "two-round block" if block_order else "paired round",
                "units": len(values), "excluded_complete_units": len(blocks) - len(values),
                "unblocked_rounds": len(runs) % 2 if block_order else 0,
                "estimate": median(values) if values else None,
                "ci_lower": lower, "ci_upper": upper, "ci_coverage": coverage,
            }


def write_table(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def save(fig, output, name):
    for extension in ("svg", "png"):
        fig.savefig(output / f"{name}.{extension}", dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot(samples, stats, output):
    plt.rcParams.update({
        "font.size": 11, "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "axes.axisbelow": True, "grid.alpha": 0.2,
        "svg.fonttype": "none",
    })
    pooled = {
        (group, metric): [value for (_, batch_group), batch in samples.items() if batch_group == group
                          for value in batch[metric]]
        for group in GROUPS for metric in METRICS
    }
    if any(not values for values in pooled.values()):
        raise ValueError("Both groups need verified successful samples to plot a comparison")

    distribution, hist_axes = plt.subplots(1, 2, figsize=(10, 4), layout="constrained")
    ecdf, ecdf_axes = plt.subplots(1, 2, figsize=(10, 4), layout="constrained")
    for metric, label, hist, cumulative in zip(METRICS, LABELS, hist_axes, ecdf_axes):
        bins = np.histogram_bin_edges(pooled[GROUPS[0], metric] + pooled[GROUPS[1], metric], bins=40)
        for group, color in zip(GROUPS, COLORS):
            values = np.sort(pooled[group, metric])
            hist.hist(values, bins=bins, histtype="step", density=True,
                      linewidth=1.8, color=color, label=group)
            cumulative.step(np.r_[values[0], values], np.arange(len(values) + 1) / len(values),
                            where="post", color=color, linewidth=1.8, label=group)
        hist.set(xlabel=label, ylabel="Probability density (1/ms)")
        cumulative.set(xlabel=label, ylabel="Empirical cumulative probability", ylim=(-0.02, 1.02))
    hist_axes[0].legend(frameon=False)
    ecdf_axes[0].legend(frameon=False, loc="lower right")
    save(distribution, output, "latency_distribution")
    save(ecdf, output, "latency_ecdf")

    runs = sorted({row["run"] for row in stats})
    by_group = {(row["run"], row["group"]): row for row in stats}
    fig, ax = plt.subplots(figsize=(7, 4), layout="constrained")
    ax.axhline(0, linewidth=1, color="#444444")
    for metric, label, color in zip(METRICS, ("TCP + TLS", "TLS only"), COLORS):
        field = f"{metric[:-3]}_p50_ms"
        pairs = [(run, *(by_group[run, group][field] for group in GROUPS)) for run in runs]
        valid = [(run, 100 * (hybrid / baseline - 1)) for run, baseline, hybrid in pairs
                 if baseline and hybrid is not None]
        if valid:
            x, y = zip(*valid)
            ax.plot(x, y, "o-", color=color, label=f"{label} (median {median(y):+.1f}%)")
    ax.set(xlabel="Paired run", ylabel="Hybrid change in median latency (%)", xticks=runs)
    if ax.get_legend_handles_labels()[0]:
        ax.legend(frameon=False)
    save(fig, output, "relative_overhead")

    fig, ax = plt.subplots(figsize=(7, 4), layout="constrained")
    for run in runs:
        rates = [by_group[run, group]["handshakes_per_second"] for group in GROUPS]
        ax.plot([0, 1], rates, "-", color="#999999", alpha=0.55)
        ax.scatter([0, 1], rates, c=COLORS, zorder=3)
    ax.set(xticks=[0, 1], xticklabels=GROUPS, ylabel="Verified handshakes per second",
           xlim=(-0.25, 1.25))
    save(fig, output, "throughput")


def analyze(directory):
    samples, stats = summarize(directory)
    write_table(directory / "summary.csv", stats)
    metadata = json.loads((directory / "metadata.json").read_text())
    write_table(directory / "paired_effects.csv", list(paired_effects(
        stats, metadata.get("ordering") == "randomized blocks of two paired rounds"
    )))
    output = directory / "figures"
    output.mkdir(exist_ok=True)
    plot(samples, stats, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="benchmark output directory")
    analyze(parser.parse_args().directory)


if __name__ == "__main__":
    main()
