"""Assess declared cryptographic inventory and explicitly scoped TLS endpoints."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from pqlab.benchmark import GROUPS

USES = {"key_establishment", "signature", "symmetric", "unknown"}
FAMILIES = {"classical", "hybrid", "post_quantum", "symmetric", "unknown"}
RETENTION = {"short", "long", "unknown"}


def normalize_host(host):
    if host.lower() == "localhost":
        return "127.0.0.1", True, True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        candidate = host.rstrip(".").encode("idna").decode("ascii").lower()
        if not candidate or len(candidate) > 253 or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in candidate.split(".")
        ):
            raise ValueError("Invalid TLS endpoint hostname") from None
        return candidate, False, False
    if address.version == 6 and address.scope_id:
        raise ValueError("Scoped IPv6 addresses are unsupported")
    return str(address), address.is_loopback, True


def certificate_summary(output):
    match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", output, re.S)
    if not match:
        return None
    result = subprocess.run(["openssl", "x509", "-noout", "-text"], input=match[0],
                            capture_output=True, text=True, check=True, timeout=5)
    def value(name):
        found = re.search(rf"^\s*{name}:\s*([^\n]+)", result.stdout, re.M)
        return found[1].strip() if found else None
    return {"public_key_algorithm": value("Public Key Algorithm"),
            "issuer_signature_algorithm": value("Signature Algorithm")}


def probe(host, port, group, cafile, *, name_override=None):
    destination = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    verification_name = name_override or host
    _, _, literal = normalize_host(verification_name)
    # Preserve an explicit localhost verification name as DNS SAN, even though
    # its connection destination is pinned to a loopback address.
    literal = literal and verification_name.lower() != "localhost"
    args = ["openssl", "s_client", "-connect", destination, "-showcerts", "-no_ign_eof",
            "-verify_return_error", "-verify_ip" if literal else "-verify_hostname",
            verification_name]
    if not literal:
        args.extend(["-servername", verification_name])
    if cafile:
        args.extend(["-CAfile", cafile])
    if group:
        args.extend(["-tls1_3", "-groups", group])
    try:
        result = subprocess.run(args, input="", capture_output=True, text=True, timeout=12)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "requested_group": group}
    output = result.stdout + "\n" + result.stderr
    report = {"requested_group": group}
    if result.returncode != 0:
        report["status"] = "certificate_validation_failed" if "certificate verify failed" in output else (
            "handshake_failed"
        )
        return report
    protocol = re.search(r"\b(?:Protocol\s*:\s*|New,\s*)(TLSv[\d.]+)", output)
    negotiated = re.search(r"^Negotiated TLS1\.3 group:\s*(\S+)", output, re.M)
    if negotiated is None and protocol and protocol[1] == "TLSv1.3":
        negotiated = re.search(r"^(?:Peer|Server) Temp Key:\s*(X25519)(?:,|\s|$)", output, re.M | re.I)
    handshake_signature = re.search(r"^Peer signature type:\s*(.+)", output, re.M)
    report.update(
        status="verified" if protocol and "Verify return code: 0 (ok)" in output else "unverified",
        protocol=protocol[1] if protocol else None,
        negotiated_group=negotiated[1] if negotiated else None,
        peer_handshake_signature_type=handshake_signature[1].strip() if handshake_signature else None,
        leaf_certificate=certificate_summary(result.stdout),
    )
    if group and (not negotiated or negotiated[1].lower() != group.lower()):
        report["status"] = "group_unconfirmed" if not negotiated else "group_mismatch"
    return report


def assess(host, port, authorized_endpoint=None, cafile=None):
    normalized, loopback, _ = normalize_host(host)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be 1 through 65535")
    # Local DNS names are not silently treated as loopback. An external
    # connection requires explicit scope for the exact hostname and port.
    endpoint = f"[{normalized}]:{port}" if ":" in normalized else f"{normalized}:{port}"
    if not loopback and authorized_endpoint != endpoint:
        raise ValueError(f"Explicit authorization required for {endpoint}")
    name = "localhost" if host.lower() == "localhost" else None
    tests = {key: probe(normalized, port, group, cafile, name_override=name)
             for key, group in [("default", None), *((group, group) for group in GROUPS)]}
    hybrid = tests[GROUPS[1]]["status"] == "verified"
    conventional = tests[GROUPS[0]]["status"] == "verified"
    return {"scope": "loopback" if loopback else "explicitly_authorized",
            "compatibility_observed": {
                "conventional_tls13": conventional, "hybrid_tls13": hybrid,
            },
            "tests": tests,
            "next_action": (
                "Measure fallback and authorization boundaries on each TLS termination hop."
                if hybrid else
                "Review TLS policy, trust, and client support before changing the endpoint."
            )}


def inventory_report(records):
    if not isinstance(records, list):
        raise ValueError("Inventory input must be a list")
    findings = []
    for number, item in enumerate(records, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Inventory row {number} must be an object")
        use, family, retention = (item.get(key) for key in ("use", "family", "retention"))
        if use not in USES or family not in FAMILIES or retention not in RETENTION:
            raise ValueError(f"Invalid classification in inventory row {number}")
        hndl = use == "key_establishment" and family in {"classical", "unknown"} and retention == "long"
        if hndl:
            priority, action = "high", "Map key-establishment hops and trial interoperable hybrid configurations."
        elif "unknown" in (use, family, retention):
            priority, action = "review", "Confirm algorithm, workload purpose and confidentiality lifetime."
        elif use == "signature" and family == "classical":
            priority, action = "plan", "Inventory trust anchors and plan compatible signature migration separately."
        else:
            priority, action = "monitor", "Retain evidence and reassess when the cryptographic policy changes."
        findings.append({"row": number, "use": use, "family": family, "retention": retention,
                         "priority": priority, "potential_harvest_now_decrypt_later": hndl,
                         "next_action": action})
    return {"findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    tls = sub.add_parser("tls")
    tls.add_argument("host")
    tls.add_argument("--port", type=int, default=443)
    tls.add_argument("--authorize-endpoint")
    tls.add_argument("--cafile", type=Path)
    inventory = sub.add_parser("inventory")
    inventory.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        report = (assess(args.host, args.port, args.authorize_endpoint, args.cafile)
                  if args.action == "tls" else inventory_report(json.loads(args.file.read_text())))
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
