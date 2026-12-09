"""Analyze balanced contrasts with sessions as the independent units."""

import argparse
from collections import defaultdict
import csv
import json
from math import isfinite
from pathlib import Path
from statistics import mean, median, stdev

import numpy as np

from pqlab.analyze import median_interval, plt, save, summarize, write_table
from pqlab.benchmark import GROUPS
from pqlab.network_design import matrix, validate_plan
from pqlab.wire import FIELDS

LATENCY = "connection_p50_ms"
METRICS = (LATENCY, "handshake_p50_ms", "handshakes_per_second", "failure_percent", *FIELDS)
COLORS = ("#0072B2", "#D55E00")


def wire_batches(directory, condition, samples):
    if condition == "loopback":
        return {}
    path = directory / (condition + "-wire") / "wire.csv"
    with (directory / condition / "raw.csv").open(newline="") as f:
        raw = {(int(r["run"]), r["group"], int(r["sample"])): (r["status"], int(r["order"]))
               for r in csv.DictReader(f)}
    observed = defaultdict(lambda: defaultdict(list))
    with path.open(newline="") as stream:
        for row in csv.DictReader(stream):
            run, group, index = int(row["run"]), row["group"], int(row["sample"])
            status, order = raw.pop((run, group, index))
            if row["status"] != status or int(row["order"]) != order:
                raise ValueError("Wire and native result rows disagree")
            if status == "ok":
                for field in FIELDS:
                    value = int(row[field])
                    if value < 0:
                        raise ValueError("Invalid wire measurement")
                    observed[run, group][field].append(value)
    if raw or any(len(observed[key]["handshake_bytes"]) != len(values["connection_ms"])
                  for key, values in samples.items()):
        raise ValueError("Wire results do not cover all native samples")
    return {key: {field: median(values) for field, values in measurements.items()}
            for key, measurements in observed.items()}


def session_rows(session, condition, stats, wire):
    grouped = {(row["run"], row["group"]): row for row in stats}
    runs = sorted({row["run"] for row in stats})
    for key, row in grouped.items():
        row["failure_percent"] = 100 * row["failed"] / (row["successful"] + row["failed"])
        row.update(wire.get(key, {}))
    if len(runs) % 2:
        raise ValueError("Expected complete randomized blocks")
    for first, second in zip(runs[::2], runs[1::2]):
        if grouped[first, GROUPS[0]]["order"] == grouped[second, GROUPS[0]]["order"]:
            raise ValueError("Unbalanced treatment order in recorded block")
    for metric in METRICS:
        blocks = []
        for first, second in zip(runs[::2], runs[1::2]):
            values = [[grouped[run, group].get(metric) for group in GROUPS]
                      for run in (first, second)]
            if any(value is None for pair in values for value in pair):
                continue
            baseline, hybrid = zip(*values)
            blocks.append((mean(baseline), mean(hybrid),
                           mean(b - a for a, b in values),
                           mean(100 * (b / a - 1) for a, b in values) if all(baseline) else None))
        if not blocks:
            continue
        baseline, hybrid, absolute, relative = zip(*blocks)
        yield {
            "session": session, "condition": condition, "metric": metric,
            "blocks": len(blocks), "excluded_blocks": len(runs)//2 - len(blocks),
            "baseline": mean(baseline), "hybrid": mean(hybrid), "absolute": mean(absolute),
            "relative_percent": mean(relative) if all(value is not None for value in relative) else None,
            "within_session_absolute_sd": stdev(absolute) if len(blocks) >= 2 else None,
            "within_session_relative_sd": stdev(relative) if (
                len(blocks) >= 2 and all(value is not None for value in relative)
            ) else None,
        }


def effects(rows, plan, *, complete):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["condition"], row["metric"]].append(row)
    for (condition, metric), observations in sorted(grouped.items()):
        for scale, variability in (("absolute", "within_session_absolute_sd"),
                                   ("relative_percent", "within_session_relative_sd")):
            values = [row[scale] for row in observations if row[scale] is not None]
            within = [row[variability] for row in observations if row[variability] is not None]
            lower, upper, coverage = median_interval(values)
            estimate = median(values) if values else None
            precision = None
            if metric == LATENCY and scale == "absolute":
                if not complete or len(values) != plan["sessions"]:
                    precision = "incomplete"
                elif lower is None:
                    precision = "insufficient sessions"
                else:
                    distance = max(estimate - lower, upper - estimate)
                    precision = "met" if distance <= plan["precision_ms"] else "not met"
            yield {
                "condition": condition, "metric": metric, "scale": scale, "sessions": len(values),
                "estimate": estimate, "ci_lower": lower, "ci_upper": upper, "ci_coverage": coverage,
                "between_session_sd": stdev(values) if len(values) >= 2 else None,
                "median_within_session_block_sd": median(within) if within else None,
                "precision_status": precision,
            }


def collect_data(root):
    study = json.loads((root / "study.json").read_text())
    validate_plan(study["plan"])
    rows, distributions, completed = [], defaultdict(lambda: defaultdict(list)), set()
    for directory in sorted(root.glob("session-*")):
        session = json.loads((directory / "session.json").read_text())
        if not session["complete"]:
            continue
        number = session["session"]
        if number in completed or not 1 <= number <= study["plan"]["sessions"]:
            raise ValueError("Invalid or duplicate completed session")
        if sorted(session["condition_order"]) != study["conditions"]:
            raise ValueError("Completed session has a different set of conditions")
        completed.add(number)
        for condition in study["conditions"]:
            samples, stats = summarize(directory / condition)
            if condition != "loopback":
                validation = directory / (condition + "-preflight.json")
                if not validation.is_file():
                    raise ValueError(f"No validated preflight for {condition}")
            rows.extend(session_rows(number, condition, stats, wire_batches(directory, condition, samples)))
            for (_, group), metrics in samples.items():
                distributions[condition][group].extend(metrics["connection_ms"])
    if not rows:
        raise ValueError("No complete sessions to analyze")
    return rows, distributions, study["plan"], len(completed)


def figure_set(rows, intervals, distributions, output):
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                         "axes.grid": True, "grid.alpha": 0.2, "svg.fonttype": "none"})
    profiles = {profile.name: profile for stage in matrix().values() for profile in stage}
    conditions = sorted(distributions, key=lambda name: profiles.get(name, ()))
    baseline = [name for name in conditions if name in profiles and (
        profiles[name].loss == 0 and profiles[name].rate == 1000 and profiles[name].mtu == 1500
    )]
    latency = {(r["condition"], r["scale"]): r for r in intervals if r["metric"] == LATENCY}

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8), layout="constrained")
    for ax, scale, label in zip(axes, ("absolute", "relative_percent"), ("Overhead (ms)", "Overhead (%)")):
        plotted = baseline or conditions
        for name in plotted:
            row = latency.get((name, scale))
            if row and row["estimate"] is not None:
                x = profiles[name].rtt if baseline else name
                ax.scatter(x, row["estimate"], color=COLORS[1], zorder=3)
                if row["ci_lower"] is not None:
                    # Exact median intervals contain their corresponding median.
                    ax.vlines(x, row["ci_lower"], row["ci_upper"], color=COLORS[1], linewidth=1.8)
        ax.axhline(0, color="0.4", linewidth=0.8)
        ax.set(xlabel="Configured RTT (ms)" if baseline else "Condition", ylabel=label)
        if not baseline:
            ax.tick_params(axis="x", labelrotation=35)
    save(fig, output, "overhead_vs_rtt")

    plotted = [name for name in conditions if name in baseline] or conditions[:6]
    fig, axes = plt.subplots((len(plotted)+2)//3, min(3, len(plotted)), figsize=(10, 5),
                             squeeze=False, layout="constrained")
    for ax, name in zip(axes.flat, plotted):
        for group, color in zip(GROUPS, COLORS):
            values = np.sort(distributions[name][group])
            if len(values):
                ax.step(np.r_[values[0], values], np.arange(len(values)+1)/len(values),
                        where="post", label=group, color=color)
        ax.set(title=name, xlabel="TCP + TLS (ms)", ylabel="Cumulative probability")
    for ax in list(axes.flat)[len(plotted):]:
        ax.set_visible(False)
    if axes.flat[0].get_legend_handles_labels()[0]:
        axes.flat[0].legend(frameon=False)
    save(fig, output, "latency_ecdf")

    heat = [(profiles[name], latency[name, "absolute"]["estimate"])
            for name in conditions if name in profiles and profiles[name].rate == 1000 and
            profiles[name].mtu == 1500 and (name, "absolute") in latency]
    if heat:
        rtts = sorted({profile.rtt for profile, _ in heat})
        losses = sorted({profile.loss for profile, _ in heat})
        values = np.full((len(losses), len(rtts)), np.nan)
        for profile, estimate in heat:
            values[losses.index(profile.loss), rtts.index(profile.rtt)] = estimate
        fig, ax = plt.subplots(figsize=(8, 3.5), layout="constrained")
        img = ax.imshow(values, aspect="auto", cmap="coolwarm")
        ax.grid(False)
        ax.set(xticks=range(len(rtts)), xticklabels=rtts, yticks=range(len(losses)),
               yticklabels=losses, xlabel="Configured RTT (ms)", ylabel="Per-direction loss (%)")
        for (y, x), value in np.ndenumerate(values):
            ax.text(x, y, f"{value:+.2f}" if isfinite(value) else "—",
                    ha="center", va="center", color="black")
        fig.colorbar(img, ax=ax, label="Hybrid latency overhead (ms)")
        save(fig, output, "network_degradation")

    anchors = [name for name in conditions if name in profiles and
               profiles[name].rtt == 25 and profiles[name].loss == 0]
    wire_rows = [r for r in rows if r["metric"] == "handshake_bytes"]
    if wire_rows:
        name = next((n for n in anchors if profiles[n].rate == 1000 and profiles[n].mtu == 1500),
                    wire_rows[0]["condition"])
        metrics = ("client_hello_bytes", "server_hello_bytes", "handshake_bytes")
        fig, ax = plt.subplots(figsize=(8, 4), layout="constrained")
        for i, (group, color, field) in enumerate(zip(GROUPS, COLORS, ("baseline", "hybrid"))):
            heights = [median(r[field] for r in rows if r["condition"] == name and r["metric"] == metric)
                       for metric in metrics]
            ax.bar(np.arange(3) + (i - .5)*.35, heights, width=.35, color=color, label=group)
        ax.set(xticks=range(3), xticklabels=("ClientHello", "ServerHello", "Full TLS records"),
               ylabel="Bytes", title=name)
        ax.legend(frameon=False)
        save(fig, output, "handshake_bytes")

    fig, ax = plt.subplots(figsize=(9, max(3.5, .35*len(conditions)+1)), layout="constrained")
    for i, (field, group, color) in enumerate(zip(("baseline", "hybrid"), GROUPS, COLORS)):
        for index, name in enumerate(conditions):
            points = [r[field] for r in rows if r["condition"] == name and
                      r["metric"] == "handshakes_per_second"]
            ax.scatter(points, [index + (i-.5)*.28]*len(points), color=color, s=18, alpha=.7,
                       label=group if index == 0 else None)
    ax.set(yticks=range(len(conditions)), yticklabels=conditions, xlabel="Verified handshakes/s")
    ax.legend(frameon=False)
    save(fig, output, "throughput_by_condition")

    fig, ax = plt.subplots(figsize=(9, max(3.5, .35*len(conditions)+1)), layout="constrained")
    for index, name in enumerate(conditions):
        points = [r["absolute"] for r in rows if r["condition"] == name and r["metric"] == LATENCY]
        ax.scatter(points, [index]*len(points), s=14, color="0.42", alpha=.65)
        row = latency.get((name, "absolute"))
        if row and row["ci_lower"] is not None:
            ax.hlines(index, row["ci_lower"], row["ci_upper"], color=COLORS[1], linewidth=2)
        if row and row["estimate"] is not None:
            ax.scatter(row["estimate"], index, marker="D", color=COLORS[1], zorder=3)
    ax.axvline(0, color="0.4", linewidth=.8)
    ax.set(yticks=range(len(conditions)), yticklabels=conditions,
           xlabel="Session-level hybrid TCP + TLS p50 overhead (ms)")
    save(fig, output, "session_uncertainty")


def analyze(root):
    rows, distributions, plan, completed = collect_data(root)
    intervals = list(effects(rows, plan, complete=completed == plan["sessions"]))
    target = root / "analysis"
    target.mkdir(exist_ok=True)
    write_table(target / "session_effects.csv", rows)
    write_table(target / "condition_effects.csv", intervals)
    figure_set(rows, intervals, distributions, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    analyze(parser.parse_args().directory)


if __name__ == "__main__":
    main()
