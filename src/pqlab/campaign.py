"""Inspect and checkpoint registered network-study slots."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path


def now():
    return datetime.now(timezone.utc)


def write_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n")
    temporary.replace(path)


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksum_manifest(directory):
    files = sorted(p for p in directory.rglob("*") if p.is_file() and p.name not in {
        "session.json", "SHA256SUMS"
    })
    return "".join(f"{checksum(path)}  {path.relative_to(directory).as_posix()}\n" for path in files)


def seal(directory):
    (directory / "SHA256SUMS").write_text(checksum_manifest(directory))


def verify_seal(directory):
    if (directory / "SHA256SUMS").read_text() != checksum_manifest(directory):
        raise ValueError(f"Raw evidence checksum mismatch in {directory.name}")


def inventory(root, study):
    count = study["plan"]["sessions"]
    conditions = study["conditions"]
    slots = {i: [] for i in range(1, count + 1)}
    directories = sorted((root / "attempts").glob("session-*-attempt-*"))
    directories += sorted(root.glob("session-*"))
    for directory in directories:
        _, number, *_ = directory.name.split("-")
        path = directory / "session.json"
        meta = json.loads(path.read_text()) if path.exists() else {}
        number = int(number)
        if meta.get("session", number) != number or number not in slots:
            raise ValueError("Session directory disagrees with its registered slot")
        archived = directory.parent.name == "attempts"
        finished = meta.get("finished_at")
        complete = meta.get("complete", False)
        if archived and complete:
            raise ValueError("A completed attempt cannot be archived")
        completed = meta.get("completed_conditions", conditions if complete else [])
        if complete and (not finished or sorted(completed) != conditions):
            raise ValueError("Completed session metadata is inconsistent")
        slots[number].append({
            "directory": directory.relative_to(root).as_posix(),
            "state": "complete" if complete else ("incomplete" if finished else "interrupted_or_active"),
            "archived": archived,
            "started_at": meta.get("started_at"),
            "finished_at": finished,
            "completed_conditions": completed,
            "active_condition": meta.get("active_condition"),
            "error_type": meta.get("error_type"),
        })
    results = []
    for number, attempts in slots.items():
        active = next((attempt for attempt in attempts if not attempt["archived"]), None)
        results.append({"session": number, "state": active["state"] if active else (
            "incomplete" if attempts else "planned"
        ), "attempts": attempts})
    return {
        "purpose": study.get("purpose", "exploratory"), "registered_sessions": count,
        "registered_conditions": conditions, "plan": study["plan"],
        "completed_sessions": sum(slot["state"] == "complete" for slot in results),
        "slots": results,
    }


def checkpoint(root, study):
    result = inventory(root, study)
    write_json(root / "progress.json", result)
    return result


def gap_remaining(progress, gap):
    ends = [datetime.fromisoformat(attempt["finished_at"]) for slot in progress["slots"]
            for attempt in slot["attempts"] if attempt["finished_at"]]
    return max(0, gap - (now() - max(ends)).total_seconds()) if ends else 0
