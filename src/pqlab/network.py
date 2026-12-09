"""Collect one independently launched session of a registered network study."""

import argparse
from contextlib import ExitStack, contextmanager
import csv
from dataclasses import asdict
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import tomllib

from pqlab import wire
from pqlab.benchmark import run_command, run_experiment
from pqlab.campaign import checkpoint, checksum, gap_remaining, now, seal, write_json
from pqlab.host_check import inspect, require_ready
from pqlab.netns import Testbed
from pqlab.network_design import profiles, runtime, validate_plan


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


def registration(stage, profile_name, plan, binary, purpose):
    validate_plan(plan)
    selected = select_profiles(stage, profile_name, plan["seed"])
    if purpose in {"campaign", "qualification"}:
        registered = {"sessions": 12, "min_gap_seconds": 900, "rounds": 4,
                      "samples": 50, "warmup": 5, "seed": 10024,
                      "precision_ms": 1.0, "loss_probes": 4000}
        if plan != registered or stage != "all" or profile_name or len(selected) != 16:
            raise ValueError("Campaign and qualification require the unchanged 16-profile registered plan")
    return {"plan": plan, "stage": stage, "profile": profile_name, "purpose": purpose,
            "conditions": sorted(p.name for p in selected) if selected else ["loopback"],
            "binary_sha256": checksum(binary),
            "openssl_native": run_command(binary.resolve(), "--version")}


@contextmanager
def locked_study(root, study):
    root.mkdir(parents=True, exist_ok=True)
    with (root / ".study.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        study_path = root / "study.json"
        if study_path.exists():
            if json.loads(study_path.read_text()) != study:
                raise ValueError("Study is already registered with a different design or native binary")
        else:
            write_json(study_path, study)
        yield


def collect(root, session, study, binary, *, retry=False):
    plan = study["plan"]
    if not 1 <= session <= plan["sessions"]:
        raise ValueError("Session index is outside the prespecified plan")
    selected = select_profiles(study["stage"], study["profile"], plan["seed"] + session)
    if selected and os.geteuid():
        raise PermissionError("Network measurements require root with CAP_NET_ADMIN and CAP_SYS_ADMIN")
    if study["purpose"] in {"campaign", "qualification"}:
        require_ready(inspect(root))
    with locked_study(root, study):
        progress = checkpoint(root, study)
        current = progress["slots"][session - 1]
        if current["state"] == "complete":
            raise ValueError("Completed sessions are immutable")
        if current["state"] == "planned" and retry:
            raise ValueError("There is no incomplete attempt in this slot")
        if current["state"] != "planned" and not retry:
            raise ValueError("Incomplete slot requires explicit --retry-incomplete")
        directory = root / f"session-{session:03d}"
        for slot in progress["slots"]:
            if slot["state"] != "interrupted_or_active":
                continue
            if slot["session"] != session or not retry:
                raise ValueError(f"Resolve interrupted session {slot['session']} before continuing")
            marker = directory / "session.json"
            meta = json.loads(marker.read_text()) if marker.exists() else {"session": session}
            meta.update(complete=False, error_type="Interrupted", finished_at=now().isoformat())
            write_json(marker, meta)
            progress = checkpoint(root, study)
        remaining = gap_remaining(progress, plan["min_gap_seconds"])
        if remaining:
            raise ValueError(f"Wait {int(remaining) + 1} seconds before starting another session")
        if directory.exists():
            archives = root / "attempts"
            archives.mkdir(exist_ok=True)
            destination = archives / f"{directory.name}-attempt-{len(current['attempts']):03d}"
            if destination.exists():
                raise ValueError("Campaign archive already exists")
            directory.rename(destination)
        directory.mkdir()
        meta = {"session": session, "started_at": now().isoformat(), "complete": False,
                "condition_order": [p.name for p in selected] if selected else ["loopback"],
                "completed_conditions": [], "active_condition": None}
        write_json(directory / "session.json", meta)
        checkpoint(root, study)
        try:
            meta["before"] = runtime()
            for index, profile in enumerate(selected or [None]):
                name = profile.name if profile else "loopback"
                target = directory / name
                meta["active_condition"] = name
                write_json(directory / "session.json", meta)
                checkpoint(root, study)
                config = {"runs": plan["rounds"], "seed": plan["seed"] + session * 101 + index,
                          "samples": plan["samples"], "warmup": plan["warmup"]}
                if profile is None:
                    run_experiment(config, target, binary)
                else:
                    with Testbed().open() as testbed:
                        preflight = target.with_name(target.name + "-preflight.json")
                        write_json(preflight, {"profile": asdict(profile),
                                               "observed": testbed.validate(profile, plan["loss_probes"])})
                        stream, batch = collect_wire(testbed, target.with_name(name + "-wire"))
                        with stream:
                            run_experiment(config, target, binary, transport=batch)
                        write_json(target.with_name(name + "-postflight.json"),
                                   {"qdiscs": testbed.qdiscs(profile)})
                meta["completed_conditions"].append(name)
                meta["active_condition"] = None
                write_json(directory / "session.json", meta)
                checkpoint(root, study)
            meta["after"] = runtime()
            seal(directory)
            meta["complete"] = True
        except BaseException as error:
            meta["error_type"] = type(error).__name__
            raise
        finally:
            meta["finished_at"] = now().isoformat()
            write_json(directory / "session.json", meta)
            checkpoint(root, study)


def run_campaign(root, study, binary):
    if study["purpose"] != "campaign":
        raise ValueError("Automatic campaign execution requires --purpose campaign")
    while True:
        with locked_study(root, study):
            progress = checkpoint(root, study)
        if any(slot["state"] not in {"planned", "complete"} for slot in progress["slots"]):
            raise ValueError("An incomplete slot requires explicit review. See progress.json")
        pending = next((slot["session"] for slot in progress["slots"] if slot["state"] == "planned"), None)
        if pending is None:
            print("All registered sessions collected. Run capture verification and analysis.")
            return
        delay = gap_remaining(progress, study["plan"]["min_gap_seconds"])
        if delay:
            print(f"Waiting {int(delay) + 1} seconds before session {pending}", flush=True)
            time.sleep(delay + 0.1)
        collect(root, pending, study, binary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--session", type=int)
    action.add_argument("--initialize", action="store_true")
    action.add_argument("--campaign", action="store_true")
    parser.add_argument("--retry-incomplete", action="store_true")
    parser.add_argument("--purpose", choices=("campaign", "qualification", "exploratory"),
                        default="exploratory")
    parser.add_argument("--stage", choices=("all", "rtt", "loss", "link", "stress", "loopback"),
                        default="all")
    parser.add_argument("--profile")
    parser.add_argument("--config", type=Path, default=Path("configs/network.toml"))
    parser.add_argument("--binary", type=Path, default=Path(".build/tls"))
    args = parser.parse_args()
    if args.retry_incomplete and args.session is None:
        parser.error("--retry-incomplete requires --session")
    with args.config.open("rb") as stream:
        plan = tomllib.load(stream)
    root = args.out.resolve()
    study = registration(args.stage, args.profile, plan, args.binary, args.purpose)

    def terminate(_signal, _frame):
        raise KeyboardInterrupt("Network session interrupted")

    signal.signal(signal.SIGTERM, terminate)
    if args.initialize:
        with locked_study(root, study):
            checkpoint(root, study)
        print(root / "progress.json")
    elif args.campaign:
        run_campaign(root, study, args.binary)
    else:
        collect(root, args.session, study, args.binary, retry=args.retry_incomplete)


if __name__ == "__main__":
    main()
