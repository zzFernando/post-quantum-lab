"""Summarize verified TLS handshakes and render the experimental figures."""

import argparse
import csv
import json
from pathlib import Path
from statistics import median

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
    samples = {key: {metric: [] for metric in METRICS} for key in batches}
    counts = dict.fromkeys(batches, 0)
    with (directory / "raw.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            key = int(row["run"]), row["group"]
            counts[key] += 1
            if row["status"] == "ok":
                if row["negotiated_group"].casefold() != key[1].casefold() or row["resumed"] != "0":
                    raise ValueError(f"Unverified successful sample: {row}")
                for metric in METRICS:
                    samples[key][metric].append(float(row[metric]))

    stats = []
    for key, batch in batches.items():
        successful = len(samples[key][METRICS[0]])
        if counts[key] != batch["successful"] + batch["failed"] or successful != batch["successful"]:
            raise ValueError(f"CSV counts disagree with metadata for {key}")
        row = dict(batch)
        for metric in METRICS:
            values = samples[key][metric]
            percentiles = np.percentile(values, [50, 95, 99]) if values else [None] * 3
            row.update({f"{metric[:-3]}_p{p}_ms": value
                        for p, value in zip((50, 95, 99), percentiles)})
        stats.append(row)
    return samples, stats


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
    with (directory / "summary.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(stats[0]))
        writer.writeheader()
        writer.writerows(stats)
    output = directory / "figures"
    output.mkdir(exist_ok=True)
    plot(samples, stats, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="benchmark output directory")
    analyze(parser.parse_args().directory)


if __name__ == "__main__":
    main()
