#!/usr/bin/env python3
"""Aggregate the tracked v0.1 audit data into web/src/data.json.

Standard library only. Mirrors the validation and the paired-effect method of
src/pqlab/analyze.py (per-batch linear-interpolation percentiles, two-round
blocks, median of block contrasts, order-statistic interval), so the page
shows the same numbers as `make analyze` on docs/data/v0.1.
"""
import csv
import gzip
import json
from math import comb, isclose, isfinite
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "docs" / "data" / "v0.1"
OUT = Path(__file__).resolve().parents[1] / "src" / "data.json"
GROUPS = ("X25519", "X25519MLKEM768")
METRICS = ("connection_ms", "handshake_ms")
BINS = 90


def percentile(values, p):
    ordered = sorted(values)
    k = (len(ordered) - 1) * p / 100
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def median_interval(values):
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


meta = json.loads((DATA / "metadata.json").read_text())
batches = {(b["run"], b["group"]): b for b in meta["batches"]}
runs = list(range(1, meta["config"]["runs"] + 1))
assert set(batches) == {(r, g) for r in runs for g in GROUPS}

samples = {k: {m: [] for m in METRICS} for k in batches}
counts = dict.fromkeys(batches, 0)
with gzip.open(DATA / "raw.csv.gz", "rt", newline="") as stream:
    for row in csv.DictReader(stream):
        key = int(row["run"]), row["group"]
        counts[key] += 1
        assert int(row["order"]) == batches[key]["order"] and int(row["sample"]) == counts[key]
        if row["status"] == "ok":
            assert row["negotiated_group"].casefold() == key[1].casefold() and row["resumed"] == "0"
            c, h = float(row["connection_ms"]), float(row["handshake_ms"])
            assert isfinite(c) and 0 < h <= c
            samples[key]["connection_ms"].append(c)
            samples[key]["handshake_ms"].append(h)
for key, b in batches.items():
    assert counts[key] == meta["config"]["samples"] == b["successful"] + b["failed"]
    assert len(samples[key]["connection_ms"]) == b["successful"]
    assert isclose(b["handshakes_per_second"], 1000 * b["successful"] / b["elapsed_ms"])

# Per-batch statistics
stats = {}
for key, b in batches.items():
    row = {"run": key[0], "group": key[1], "order": b["order"], "tps": b["handshakes_per_second"]}
    for m in METRICS:
        for p in (50, 95, 99):
            row[f"{m[:-3]}_p{p}"] = percentile(samples[key][m], p)
    stats[key] = row

# Paired effects on two-round blocks
blocks = [runs[i:i + 2] for i in range(0, len(runs) - 1, 2)]
measures = (("connection_p50", "ms"), ("handshake_p50", "ms"), ("tps", "handshakes/s"))
effects = []
for metric, unit in measures:
    absolute, relative = [], []
    for block in blocks:
        pairs = [[stats[r, g] for g in GROUPS] for r in block]
        assert pairs[0][0]["order"] != pairs[1][0]["order"]
        base, hyb = zip(*[(a[metric], b[metric]) for a, b in pairs])
        absolute.append(mean(b - a for a, b in zip(base, hyb)))
        relative.append(mean(100 * (b / a - 1) for a, b in zip(base, hyb)))
    for values, scale in ((absolute, unit), (relative, "%")):
        lo, hi, cov = median_interval(values)
        effects.append({"metric": metric, "scale": scale, "units": len(values),
                        "estimate": median(values), "lo": lo, "hi": hi, "coverage": cov})

# Pooled distributions: shared bins for the histogram, quantile grid for the ECDF
dist = {}
for m in METRICS:
    pooled = {g: [v for r in runs for v in samples[r, g][m]] for g in GROUPS}
    allv = sorted(v for g in GROUPS for v in pooled[g])
    lo = allv[0]
    hi = percentile(allv, 99.5)
    width = (hi - lo) / BINS
    d = {"lo": lo, "hi": hi, "bins": BINS, "groups": {}}
    for g in GROUPS:
        counts_ = [0] * BINS
        over = 0
        for v in pooled[g]:
            if v >= hi:
                over += 1
            else:
                counts_[int((v - lo) / width)] += 1
        grid = [round(percentile(pooled[g], p / 10), 4) for p in range(0, 1001)]
        d["groups"][g] = {"counts": counts_, "over": over, "n": len(pooled[g]),
                          "p50": percentile(pooled[g], 50), "p95": percentile(pooled[g], 95),
                          "p99": percentile(pooled[g], 99), "max": max(pooled[g]),
                          "quantiles": grid}
    dist[m] = d

rounds = []
for r in runs:
    b, h = stats[r, GROUPS[0]], stats[r, GROUPS[1]]
    rounds.append({"run": r, "block": (r - 1) // 2 + 1,
                   "first": GROUPS[0] if b["order"] == 1 else GROUPS[1],
                   "connection": [round(b["connection_p50"], 4), round(h["connection_p50"], 4)],
                   "handshake": [round(b["handshake_p50"], 4), round(h["handshake_p50"], 4)],
                   "tps": [round(b["tps"], 1), round(h["tps"], 1)]})

out = {
    "groups": GROUPS,
    "config": meta["config"],
    "environment": meta["environment"],
    "started_at_utc": meta["started_at_utc"],
    "openssl": meta["openssl_native"],
    "protocol": meta["protocol"], "cipher": meta["cipher_suite"],
    "authentication": meta["authentication"], "transport": meta["transport"],
    "dist": dist, "rounds": rounds,
    "effects": effects,
    "hybrid_slower_rounds": sum(1 for x in rounds if x["connection"][1] > x["connection"][0]),
}
OUT.write_text(json.dumps(out, separators=(",", ":")) + "\n")
print("wrote", OUT, OUT.stat().st_size, "bytes")
for e in effects:
    print(e["metric"], e["scale"], round(e["estimate"], 3), [round(e["lo"], 3), round(e["hi"], 3)], round(e["coverage"], 4), e["units"])
print("hybrid slower p50 in", out["hybrid_slower_rounds"], "of", len(rounds), "rounds")
print({k: meta[k] for k in ("openssl_native","protocol","cipher_suite","authentication","transport","started_at_utc")})
