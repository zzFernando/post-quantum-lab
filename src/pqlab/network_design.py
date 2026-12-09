"""Prespecified network treatments and runtime observations."""

from dataclasses import dataclass
import os
from pathlib import Path
import random

from pqlab.benchmark import environment, run_command

RTTS = (0, 10, 25, 50, 100, 200)
LOSSES = (0, 0.1, 1)
RATES = (10, 100, 1000)
MTUS = (1280, 1500)


@dataclass(frozen=True, order=True)
class Profile:
    rtt: int
    loss: float
    rate: int
    mtu: int

    def __post_init__(self):
        if any(type(field) is not int for field in (self.rtt, self.rate, self.mtu)):
            raise ValueError("RTT, rate and MTU must be integers")
        for field, choices in ((self.rtt, RTTS), (self.loss, LOSSES),
                               (self.rate, RATES), (self.mtu, MTUS)):
            if type(field) not in (int, float) or field not in choices:
                raise ValueError(f"Invalid network treatment: {field!r}, expected {choices}")

    @property
    def name(self):
        return f"r{self.rtt}-l{self.loss:g}-b{self.rate}-m{self.mtu}"


def matrix():
    stages = {
        "rtt": [Profile(rtt, 0, 1000, 1500) for rtt in RTTS],
        "loss": [Profile(rtt, loss, 1000, 1500) for rtt in (25, 100) for loss in LOSSES],
        "link": [Profile(25, 0, rate, mtu) for rate in RATES for mtu in MTUS],
        "stress": [Profile(100, 1, 10, 1280)],
    }
    return stages


def profiles(stage, seed):
    stages = matrix()
    wanted = list(stages) if stage == "all" else [stage]
    selected = list(dict.fromkeys(profile for name in wanted for profile in stages[name]))
    random.Random(seed).shuffle(selected)
    return selected


def validate_plan(plan):
    bounds = {
        "sessions": (6, 100), "min_gap_seconds": (1, 86400),
        "rounds": (2, 100), "samples": (1, 1000), "warmup": (0, 1000),
        "seed": (0, 2147483500), "loss_probes": (4000, 100000),
    }
    if plan.keys() != {*bounds, "precision_ms"}:
        raise ValueError("Unexpected or missing sampling plan fields")
    for name, (low, high) in bounds.items():
        if type(plan[name]) is not int or not low <= plan[name] <= high:
            raise ValueError(f"{name} must be an integer between {low} and {high}")
    if plan["rounds"] % 2 or type(plan["precision_ms"]) not in (int, float) or not (
        0 < plan["precision_ms"] <= 1000
    ):
        raise ValueError("Use an even round count and a positive finite precision target")


def read_sensors(pattern, divisor):
    values = {}
    for path in sorted(Path("/sys").glob(pattern)):
        try:
            values[path.parent.name] = int(path.read_text()) / divisor
        except (OSError, ValueError):
            continue
    return values


def cpu_temperatures():
    values = {}
    for path in sorted(Path("/sys/class/hwmon").glob("hwmon*/temp*_input")):
        try:
            driver = (path.parent / "name").read_text().strip()
            if driver not in {"coretemp", "k10temp", "zenpower", "cpu_thermal"}:
                continue
            values[f"{driver}:{path.parent.name}:{path.stem}"] = int(path.read_text()) / 1000
        except (OSError, ValueError):
            continue
    return values


def runtime():
    return {
        **environment(),
        "load_average_1_5_15": os.getloadavg(),
        "cpu_frequency_mhz_by_policy": read_sensors(
            "devices/system/cpu/cpufreq/policy*/scaling_cur_freq", 1000
        ),
        "temperature_c_by_thermal_zone": read_sensors("class/thermal/thermal_zone*/temp", 1000),
        "cpu_temperature_c_by_hwmon": cpu_temperatures(),
        "openssl_cli_build": run_command("openssl", "version", "-v", "-b", "-p", "-o"),
    }
