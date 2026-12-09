"""Inspect host prerequisites and optionally exercise a temporary isolated testbed."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

from pqlab.benchmark import GROUPS
from pqlab.netns import Testbed
from pqlab.network_design import Profile, runtime

TOOLS = ("openssl", "ip", "tc", "tcpdump", "ethtool", "iperf3", "ping", "ss", "sysctl")
MIN_FREE = 8 * 1024**3


def nearby_filesystem(path):
    while not path.exists():
        path = path.parent
    return path


def kernel_features():
    boot_config = Path(f"/boot/config-{platform.release()}")
    config = boot_config.read_text().splitlines() if boot_config.is_file() else []
    features = {}
    for module, symbol in (("veth", "CONFIG_VETH"), ("sch_netem", "CONFIG_NET_SCH_NETEM")):
        installed = None
        if shutil.which("modinfo"):
            probe = subprocess.run(["modinfo", "-F", "filename", module], text=True,
                                   capture_output=True, check=False)
            installed = probe.stdout.strip() if probe.returncode == 0 else None
        state = "built-in" if f"{symbol}=y" in config or installed == "(builtin)" else (
            "loaded" if Path("/sys/module", module).is_dir() else
            "available but unloaded" if installed or f"{symbol}=m" in config else "unverified"
        )
        features[module] = {"state": state, "module_file": installed}
    return features


def inspect(path):
    cap = next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
               if line.startswith("CapEff:"))
    capabilities = {name: bool(int(cap, 16) & (1 << bit))
                    for name, bit in (("NET_ADMIN", 12), ("NET_RAW", 13), ("SYS_ADMIN", 21))}
    tools = {tool: shutil.which(tool) is not None for tool in TOOLS}
    groups = None
    if tools["openssl"]:
        probe = subprocess.run(["openssl", "list", "-tls1_3", "-tls-groups"], text=True,
                               check=False, capture_output=True)
        if probe.returncode == 0:
            groups = probe.stdout.strip().lower().split(":")
    return {"linux": platform.system() == "Linux", "root": os.geteuid() == 0,
            "effective_capabilities": capabilities, "kernel_features": kernel_features(),
            "tools": tools, "openssl_groups_available": (
                all(group.lower() in groups for group in GROUPS) if groups else False
            ), "available_bytes": shutil.disk_usage(nearby_filesystem(path)).free,
            "minimum_free_bytes": MIN_FREE, "telemetry": runtime() if tools["openssl"] else None}


def require_ready(report):
    problems = []
    if not report["root"] or not all(report["effective_capabilities"].values()):
        problems.append("requires root with effective NET_ADMIN, NET_RAW and SYS_ADMIN")
    missing = [tool for tool, available in report["tools"].items() if not available]
    if missing:
        problems.append("missing tools: " + ", ".join(missing))
    if not report["openssl_groups_available"]:
        problems.append("OpenSSL CLI must list both TLS 1.3 groups")
    for module, details in report["kernel_features"].items():
        if details["state"] not in {"loaded", "built-in"}:
            problems.append(f"{module}: {details['state']}; use a host where this feature is already active")
    if report["available_bytes"] < MIN_FREE:
        problems.append("at least 8 GiB of free space is required on the results filesystem")
    if problems:
        raise RuntimeError("; ".join(problems))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("results"))
    parser.add_argument("--validate", action="store_true")
    args = parser.parse_args()
    report = inspect(args.out.resolve())
    print(json.dumps(report, indent=2), flush=True)
    if args.validate:
        require_ready(report)
        with Testbed().open() as testbed:
            evidence = testbed.validate(Profile(25, 0, 1000, 1500), 4000)
        print(json.dumps({"validation": "passed", "preflight": evidence}, indent=2))


if __name__ == "__main__":
    main()
