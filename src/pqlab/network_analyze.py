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
from pqlab.benchmark import GROUPS, paired_orders
from pqlab.campaign import inventory, verify_seal
from pqlab.network_design import matrix, validate_plan
from pqlab.wire import FIELDS, capture_window, measure_flow, read_flows

LATENCY = "connection_p50_ms"
METRICS = (LATENCY, "handshake_p50_ms", "handshakes_per_second", "failure_percent", *FIELDS)
COLORS = ("#0072B2", "#D55E00")


def wire_batches(directory, condition, samples, verify_captures=False):
    if condition == "loopback":
        return {}
    path = directory / (condition + "-wire") / "wire.csv"
    with (directory / condition / "raw.csv").open(newline="") as f:
        raw = {(int(r["run"]), r["group"], int(r["sample"])): (r["status"], int(r["order"]))
               for r in csv.DictReader(f)}
    observed = defaultdict(lambda: defaultdict(list))
    capture_batch = None
    flows = {}
    with path.open(newline="") as stream:
        for row in csv.DictReader(stream):
            run, group, index = int(row["run"]), row["group"], int(row["sample"])
            status, order = raw.pop((run, group, index))
            if row["status"] != status or int(row["order"]) != order:
                raise ValueError("Wire and native result rows disagree")
            if verify_captures:
                if capture_batch != (run, order):
                    capture_batch = run, order
                    flows = read_flows([
                        path.parent / "captures" / f"run-{run:03d}-order-{order}-{device}.pcap"
                        for device in ("from-c", "from-s")
                    ])
                ports = tuple(int(row[field]) for field in ("client_port", "server_port"))
                limits = tuple(int(row[field]) for field in ("client_bio_bytes", "server_bio_bytes"))
                segments = flows.get(ports, [])
                if "capture_start_ns" in row:
                    segments = capture_window(segments, int(row["capture_start_ns"]),
                                              int(row["capture_end_ns"]))
                captured = measure_flow(segments, limits, group, status == "ok")
                if any(str(captured.get(field, "")) != row[field] for field in FIELDS):
                    raise ValueError(f"Capture-derived metric mismatch in {condition}, run {run}, row {index}")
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
    failures = {group: sum(grouped[run, group]["failed"] for run in runs) for group in GROUPS}
    successes = {group: sum(grouped[run, group]["successful"] for run in runs) for group in GROUPS}
    warmup_failures = {group: sum(grouped[run, group].get("warmup_failed", 0) for run in runs)
                       for group in GROUPS}
    for metric in METRICS:
        if metric in FIELDS and condition == "loopback":
            continue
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
        baseline, hybrid, absolute, relative = zip(*blocks) if blocks else ((), (), (), ())
        has_relative = bool(blocks) and all(value is not None for value in relative)
        yield {
            "session": session, "condition": condition, "metric": metric,
            "blocks": len(blocks), "excluded_blocks": len(runs)//2 - len(blocks),
            "baseline_successful": successes[GROUPS[0]], "hybrid_successful": successes[GROUPS[1]],
            "baseline_failed": failures[GROUPS[0]], "hybrid_failed": failures[GROUPS[1]],
            "baseline_warmup_failed": warmup_failures[GROUPS[0]],
            "hybrid_warmup_failed": warmup_failures[GROUPS[1]],
            "baseline": mean(baseline) if blocks else None, "hybrid": mean(hybrid) if blocks else None,
            "absolute": mean(absolute) if blocks else None,
            "relative_percent": mean(relative) if has_relative else None,
            "within_session_absolute_sd": stdev(absolute) if len(blocks) >= 2 else None,
            "within_session_relative_sd": stdev(relative) if len(blocks) >= 2 and has_relative else None,
        }


def effects(rows, plan, *, complete, incomplete_attempts=0):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["condition"], row["metric"]].append(row)
    for (condition, metric), observations in sorted(grouped.items()):
        for scale, variability in (("absolute", "within_session_absolute_sd"),
                                   ("relative_percent", "within_session_relative_sd")):
            values = [row[scale] for row in observations if row[scale] is not None]
            within = [row[variability] for row in observations if row[variability] is not None]
            success_only = metric not in {"handshakes_per_second", "failure_percent"}
            affected = sum(bool(row.get("excluded_blocks") or row.get("baseline_failed") or
                                row.get("hybrid_failed") or row.get("baseline_warmup_failed") or
                                row.get("hybrid_warmup_failed")) for row in observations)
            if incomplete_attempts:
                status = "incomplete attempt retained"
            elif not complete:
                status = "study incomplete"
            elif success_only and affected:
                status = "conditional on successful attempts"
            elif len(values) != plan["sessions"]:
                status = "missing or undefined session effects"
            else:
                status = "eligible"
            lower, upper, coverage = median_interval(values) if status == "eligible" else (None,) * 3
            estimate = median(values) if values else None
            precision = None
            if metric == LATENCY and scale == "absolute":
                if status != "eligible":
                    precision = status
                elif lower is None:
                    precision = "insufficient sessions"
                else:
                    distance = max(estimate - lower, upper - estimate)
                    precision = "met" if distance <= plan["precision_ms"] else "not met"
            yield {
                "condition": condition, "metric": metric, "scale": scale, "sessions": len(values),
                "registered_sessions": plan["sessions"], "observed_sessions": len(observations),
                "sessions_with_failures_or_missing_blocks": affected,
                "incomplete_attempts": incomplete_attempts, "inference_status": status,
                "estimate": estimate, "ci_lower": lower, "ci_upper": upper, "ci_coverage": coverage,
                "between_session_sd": stdev(values) if len(values) >= 2 else None,
                "median_within_session_block_sd": median(within) if within else None,
                "precision_status": precision,
            }


def collect_data(root, verify_captures=False):
    study = json.loads((root / "study.json").read_text())
    validate_plan(study["plan"])
    progress = inventory(root, study)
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
        if verify_captures:
            verify_seal(directory)
        for condition in study["conditions"]:
            metadata = json.loads((directory / condition / "metadata.json").read_text())
            plan = study["plan"]
            seed = plan["seed"] + number * 101 + session["condition_order"].index(condition)
            expected = {"runs": plan["rounds"], "seed": seed, "samples": plan["samples"],
                        "warmup": plan["warmup"]}
            if metadata["config"] != expected:
                raise ValueError(f"Condition data disagree with the registered plan: {condition}")
            if study.get("binary_sha256", metadata["benchmark_sha256"]) != metadata["benchmark_sha256"]:
                raise ValueError("Condition used a different native benchmark binary")
            batches = {(b["run"], b["order"]): b for b in metadata["batches"]}
            for run, orders in enumerate(paired_orders(plan["rounds"], seed), 1):
                for order, group in enumerate(orders, 1):
                    if batches[run, order]["group"] != group:
                        raise ValueError("Condition order disagrees with the registered seed")
            samples, stats = summarize(directory / condition)
            if condition != "loopback":
                validation = directory / (condition + "-preflight.json")
                if not validation.is_file():
                    raise ValueError(f"No validated preflight for {condition}")
            wire = wire_batches(directory, condition, samples, verify_captures)
            rows.extend(session_rows(number, condition, stats, wire))
            for (_, group), metrics in samples.items():
                distributions[condition][group].extend(metrics["connection_ms"])
    return rows, distributions, study["plan"], progress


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
    wire_rows = [r for r in rows if r["metric"] == "handshake_bytes" and r["absolute"] is not None]
    if wire_rows:
        name = next((n for n in anchors if profiles[n].rate == 1000 and profiles[n].mtu == 1500),
                    wire_rows[0]["condition"])
        metrics = ("client_hello_bytes", "server_hello_bytes", "handshake_bytes")
        fig, ax = plt.subplots(figsize=(8, 4), layout="constrained")
        for i, (group, color, field) in enumerate(zip(GROUPS, COLORS, ("baseline", "hybrid"))):
            heights = [median(r[field] for r in rows if r["condition"] == name and r["metric"] == metric and r[field] is not None)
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
        points = [r["absolute"] for r in rows if r["condition"] == name and r["metric"] == LATENCY and r["absolute"] is not None]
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


def analyze(root, verify_captures=False):
    rows, distributions, plan, progress = collect_data(root, verify_captures)
    incomplete = sum(attempt["state"] != "complete" for slot in progress["slots"]
                     for attempt in slot["attempts"])
    intervals = list(effects(rows, plan, complete=progress["completed_sessions"] == plan["sessions"],
                             incomplete_attempts=incomplete))
    target = root / "analysis"
    target.mkdir(exist_ok=True)
    (target / "coverage.json").write_text(json.dumps(progress, indent=2) + "\n")
    if not rows:
        print("No complete sessions. See analysis/coverage.json.")
        return
    write_table(target / "session_effects.csv", rows)
    write_table(target / "condition_effects.csv", intervals)
    figure_set(rows, intervals, distributions, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--verify-captures", action="store_true",
                        help="verify evidence hashes and reconstruct every measured flow")
    args = parser.parse_args()
    analyze(args.directory, args.verify_captures)


if __name__ == "__main__":
    main()
