"""Collect one independently launched session of a registered network study."""

import argparse
from contextlib import ExitStack, nullcontext
import csv
from dataclasses import asdict
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import tomllib

from pqlab import wire
from pqlab.benchmark import run_experiment
from pqlab.netns import Testbed
from pqlab.network_design import profiles, runtime, validate_plan


def now():
    return datetime.now(timezone.utc)


def write_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n")
    temporary.replace(path)


def collect_wire(testbed, directory):
    captures = directory / "captures"
    captures.mkdir(parents=True)
    stream = (directory / "wire.csv").open("w", newline="")
    writer = csv.DictWriter(stream, fieldnames=(
        "run", "order", "group", "sample", "status", "client_port", "server_port",
        "client_bio_bytes", "server_bio_bytes", *wire.FIELDS,
    ))
    writer.writeheader()

    def batch(args, run, order):
        paths = [captures / f"run-{run:03d}-order-{order}-{device}.pcap"
                 for device in ("from-c", "from-s")]
        with ExitStack() as active:
            for device, path in zip(("from-c", "from-s"), paths):
                active.enter_context(testbed.capture(device, path))
            execute = ["ip", "netns", "exec", testbed.client, *args, "--network",
                       f"/run/netns/{testbed.server}", wire.SERVER]
            output = subprocess.run(execute, check=True, text=True, capture_output=True,
                                    timeout=15 * (int(args[-1]) + int(args[-2])) + 30)
            (captures / f"run-{run:03d}-order-{order}-native.csv").write_text(output.stdout)
            # Give capture readers time to drain after the measured process exits.
            time.sleep(0.1)
        flows = wire.read_flows(paths)
        header, *rows = list(csv.reader(output.stdout.splitlines()))
        seen = set()
        for index, row in enumerate(rows, 1):
            status = row[0]
            client_port, sent, received, server_port = map(int, row[5:])
            ports = client_port, server_port
            if client_port and ports in seen:
                raise ValueError("Native TLS samples reused a captured TCP tuple")
            if client_port:
                seen.add(ports)
            success = status == "ok"
            data = wire.measure_flow(flows.get(ports, []), (sent, received), args[1], success)
            writer.writerow(dict(
                run=run, order=order, group=args[1], sample=index, status=status,
                client_port=client_port, server_port=server_port,
                client_bio_bytes=sent, server_bio_bytes=received, **data,
            ))
        stream.flush()
        return "\n".join([",".join(header), *(",".join(row[:5]) for row in rows)])

    return stream, batch


def select_profiles(stage, name, seed):
    if stage == "loopback":
        if name:
            raise ValueError("A network profile cannot be used with loopback")
        return []
    selected = profiles(stage, seed)
    if name:
        selected = [profile for profile in selected if profile.name == name]
        if not selected:
            raise ValueError(f"Profile {name} is absent from stage {stage}")
    return selected


def collect(root, session, stage, profile_name, plan, binary):
    validate_plan(plan)
    if not 1 <= session <= plan["sessions"]:
        raise ValueError("Session index is outside the prespecified plan")
    selected = select_profiles(stage, profile_name, plan["seed"] + session)
    if selected and os.geteuid():
        raise PermissionError("Network measurements require root with CAP_NET_ADMIN and CAP_SYS_ADMIN")
    study = {"plan": plan, "stage": stage, "profile": profile_name,
             "conditions": sorted(p.name for p in selected) if selected else ["loopback"]}
    root.mkdir(parents=True, exist_ok=True)
    with (root / ".study.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        study_path = root / "study.json"
        if study_path.exists():
            if json.loads(study_path.read_text()) != study:
                raise ValueError("Study is already registered with a different design")
        else:
            write_json(study_path, study)
        for existing in root.glob("session-*"):
            saved = json.loads((existing / "session.json").read_text())
            if not saved.get("finished_at"):
                raise ValueError("A prior session was interrupted. Preserve its files and use a new study")
            elapsed = (now() - datetime.fromisoformat(saved["finished_at"])).total_seconds()
            if elapsed < plan["min_gap_seconds"]:
                raise ValueError("The prespecified gap since the previous session has not elapsed")
        directory = root / f"session-{session:03d}"
        directory.mkdir()
        meta = {"session": session, "started_at": now().isoformat(), "complete": False,
                "condition_order": [p.name for p in selected] if selected else ["loopback"],
                "before": runtime()}
        write_json(directory / "session.json", meta)
        try:
            for index, profile in enumerate(selected or [None]):
                target = directory / (profile.name if profile else "loopback")
                config = {"runs": plan["rounds"], "seed": plan["seed"] + session * 101 + index,
                          "samples": plan["samples"], "warmup": plan["warmup"]}
                if profile is None:
                    run_experiment(config, target, binary)
                    continue
                with Testbed().open() as testbed:
                    preflight = target.with_name(target.name + "-preflight.json")
                    write_json(preflight, {"profile": asdict(profile),
                                           "observed": testbed.validate(profile, plan["loss_probes"])})
                    # The v0.1 runner owns creation of the raw results directory.
                    wire_dir = target.with_name(target.name + "-wire")
                    stream, batch = collect_wire(testbed, wire_dir)
                    with stream:
                        run_experiment(config, target, binary, transport=batch)
            meta["complete"] = True
        except BaseException as error:
            meta["error_type"] = type(error).__name__
            raise
        finally:
            meta["finished_at"] = now().isoformat()
            meta["after"] = runtime()
            write_json(directory / "session.json", meta)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--session", type=int, required=True)
    parser.add_argument("--stage", choices=("all", "rtt", "loss", "link", "stress", "loopback"),
                        default="all")
    parser.add_argument("--profile")
    parser.add_argument("--config", type=Path, default=Path("configs/network.toml"))
    parser.add_argument("--binary", type=Path, default=Path(".build/tls"))
    args = parser.parse_args()
    with args.config.open("rb") as stream:
        plan = tomllib.load(stream)

    def terminate(_signal, _frame):
        raise KeyboardInterrupt("Network session interrupted")

    signal.signal(signal.SIGTERM, terminate)
    collect(args.out.resolve(), args.session, args.stage, args.profile, plan, args.binary)


if __name__ == "__main__":
    main()
