"""Create, validate and tear down an isolated routed veth testbed."""

from contextlib import ExitStack, contextmanager
import json
import math
import os
import re
import secrets
import select
import signal
import subprocess
import time

from pqlab.wire import CLIENT, SERVER

CLIENT_GATEWAY = "192.0.2.1"
SERVER_GATEWAY = "198.51.100.1"


def command(*args, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=True, timeout=180,
                          env={**os.environ, "LC_ALL": "C"})


def ping_measurements(text):
    received = re.search(r"(\d+) packets transmitted, (\d+) received", text)
    timing = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/[\d.]+ ms", text)
    if not received or not timing:
        raise ValueError("Ping did not return packet counts and RTT")
    sent, replies = map(int, received.groups())
    return sent, replies, float(timing[1])


def binomial_lower(n, k, p):
    """Inclusive lower tail, used only on the side nearer zero."""
    log_p, log_q = math.log(p), math.log1p(-p)
    log_mass = (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
                + k * log_p + (n - k) * log_q)
    total = relative = 1.0
    for i in range(k, 0, -1):
        relative *= i * (1 - p) / ((n - i + 1) * p)
        total += relative
        if relative < 1e-16 * total:
            break
    return math.exp(log_mass) * total


def validate_ping(sent, replies, mean_rtt, rtt, loss):
    if not 0 <= replies <= sent or sent <= 0 or not math.isfinite(mean_rtt):
        raise ValueError("Invalid ping probe statistics")
    dropped = sent - replies
    observed = dropped / sent
    expected = 1 - (1 - loss / 100) ** 2
    if not loss:
        p_value = 0.0 if dropped else 1.0
    elif dropped <= sent * expected:
        p_value = min(1.0, 2 * binomial_lower(sent, dropped, expected))
    else:
        p_value = min(1.0, 2 * binomial_lower(sent, replies, 1 - expected))
    if p_value < 0.001:
        raise ValueError(f"Probe loss outside acceptance range: {dropped}/{sent}, "
                         f"target {expected:.3%}, exact p={p_value:.6g}")
    if abs(mean_rtt - rtt) > max(2, rtt * 0.15):
        raise ValueError(f"Probe RTT outside acceptance range: {mean_rtt} ms, target {rtt} ms")
    return {"sent": sent, "received": replies, "mean_rtt_ms": mean_rtt,
            "observed_roundtrip_loss": observed, "target_roundtrip_loss": expected,
            "loss_p_value": p_value, "loss_rejection_alpha": 0.001}


def check_qdisc(qdiscs, profile):
    for device, items in qdiscs.items():
        roots = [q for q in items if q.get("root")]
        if len(roots) != 1 or roots[0]["kind"] != "netem":
            raise ValueError(f"Missing isolated root netem on {device}")
        options = roots[0]["options"]
        delay = options.get("delay", {})
        loss = options.get("loss-random", {})
        observed = (delay.get("delay", 0), loss.get("loss", 0), options["rate"]["rate"])
        expected = (profile.rtt / 2000, profile.loss / 100, profile.rate * 125000)
        if (not all(math.isclose(a, b, rel_tol=0.001, abs_tol=1e-8)
                    for a, b in zip(observed, expected))
                or options["limit"] != 30000 or any((delay.get("jitter"),
                    delay.get("correlation"), loss.get("correlation")))):
            raise ValueError(f"Unexpected netem options on {device}: {options}")


class Testbed:
    def __init__(self):
        prefix = "pql-" + secrets.token_hex(5)
        self.client, self.router, self.server = (f"{prefix}-{end}" for end in ("c", "r", "s"))
        self.links = ((self.client, "edge", CLIENT), (self.router, "from-c", CLIENT_GATEWAY),
                      (self.server, "edge", SERVER), (self.router, "from-s", SERVER_GATEWAY))

    def ip(self, ns, *args, **kwargs):
        return command("ip", "-n", ns, *args, **kwargs).stdout

    def inside(self, ns, *args, **kwargs):
        return command("ip", "netns", "exec", ns, *args, **kwargs).stdout

    @contextmanager
    def open(self):
        if os.geteuid():
            raise PermissionError("Network experiments require root with Linux network namespace capabilities")
        with ExitStack() as cleanup:
            for ns in (self.client, self.router, self.server):
                command("ip", "netns", "add", ns)
                cleanup.callback(command, "ip", "netns", "delete", ns)
                self.ip(ns, "link", "set", "lo", "up")
            for endpoint, router_link in ((self.client, "from-c"), (self.server, "from-s")):
                self.ip(self.router, "link", "add", router_link, "type", "veth",
                        "peer", "name", "edge", "netns", endpoint)
            for ns, device, address in self.links:
                self.ip(ns, "address", "add", address + "/30", "dev", device)
                self.ip(ns, "link", "set", device, "up")
                self.inside(ns, "ethtool", "-K", device, "tso", "off", "gso", "off", "gro", "off")
                features = self.inside(ns, "ethtool", "-k", device)
                for name in ("tcp-segmentation-offload", "generic-segmentation-offload",
                             "generic-receive-offload"):
                    if not re.search(rf"^{name}: off\b", features, flags=re.M):
                        raise ValueError(f"Could not disable {name} on isolated veth")
            self.ip(self.client, "route", "add", "198.51.100.0/30", "via", CLIENT_GATEWAY)
            self.ip(self.server, "route", "add", "192.0.2.0/30", "via", SERVER_GATEWAY)
            self.inside(self.router, "sysctl", "-qw", "net.ipv4.ip_forward=1")
            yield self

    def check_isolation(self, mtu):
        evidence = {}
        left, right = "192.0.2.0/30", "198.51.100.0/30"
        topology = (
            (self.client, {"edge"}, {(left, "edge", None), (right, "edge", CLIENT_GATEWAY)}),
            (self.server, {"edge"}, {(right, "edge", None), (left, "edge", SERVER_GATEWAY)}),
            (self.router, {"from-c", "from-s"}, {(left, "from-c", None), (right, "from-s", None)}),
        )
        for ns, expected, expected_routes in topology:
            links = json.loads(self.ip(ns, "-j", "link", "show"))
            routes = json.loads(self.ip(ns, "-j", "route", "show", "table", "main"))
            observed = {link["ifname"]: link["mtu"] for link in links if link["ifname"] != "lo"}
            actual_routes = {(route.get("dst"), route.get("dev"), route.get("gateway"))
                             for route in routes}
            if (observed != dict.fromkeys(expected, mtu) or actual_routes != expected_routes
                    or len(routes) != len(expected_routes)):
                raise ValueError("Unexpected interface, MTU or route in the isolated topology")
            if json.loads(self.ip(ns, "-6", "-j", "route", "show", "default")):
                raise ValueError("Unexpected IPv6 default route in isolated topology")
            evidence[ns.rsplit("-", 1)[-1]] = {"links": observed, "routes": routes}
        self.inside(self.client, "ping", "-4", "-c", "2", "-W", "2", "-M", "do",
                    "-s", str(mtu - 28), SERVER)
        oversize = command("ip", "netns", "exec", self.client, "ping", "-4", "-c", "1",
                           "-W", "1", "-M", "do", "-s", str(mtu - 27), SERVER, check=False)
        oversized = oversize.stdout + oversize.stderr
        if not re.search(r"1 packets transmitted, 0 received", oversized) or not re.search(
            r"message too long|mtu", oversized, re.I
        ):
            raise ValueError("Oversized don't-fragment probe did not fail")
        return evidence

    def shape(self, profile, *, rate_only=False):
        for device in ("from-c", "from-s"):
            qdisc = ["tc", "qdisc", "replace", "dev", device, "root", "netem", "limit", "30000",
                     "rate", f"{profile.rate}mbit"]
            if not rate_only:
                if profile.rtt:
                    qdisc += ["delay", f"{profile.rtt / 2:g}ms"]
                if profile.loss:
                    qdisc += ["loss", f"{profile.loss:g}%"]
            self.inside(self.router, *qdisc)

    def measure_rate(self, profile, reverse):
        with subprocess.Popen(
            ["ip", "netns", "exec", self.server, "iperf3", "-s", "-1", "-J", "-B", SERVER],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as server:
            try:
                for _ in range(50):
                    if self.inside(self.server, "ss", "-Hltn", "sport = :5201"):
                        break
                    if server.poll() is not None:
                        raise RuntimeError("iperf3 server exited before readiness")
                    time.sleep(0.05)
                else:
                    raise TimeoutError("iperf3 server did not become ready")
                args = ["iperf3", "-c", SERVER, "-u", "-b", f"{profile.rate * 1.15:g}M",
                        "-l", "1200", "-t", "2", "-J"]
                if reverse:
                    args.append("-R")
                client = json.loads(self.inside(self.client, *args))
                server_output, _ = server.communicate(timeout=10)
                receiver = client if reverse else json.loads(server_output)
                end = receiver["end"]
                result = end.get("sum_received") or end["sum"]
                rate = result["bits_per_second"] / 1_000_000
                if not 0.60 * profile.rate <= rate <= 1.10 * profile.rate:
                    raise ValueError(f"Rate calibration measured {rate:.1f}, target {profile.rate} Mbps")
                return {"received_payload_mbps": rate, "receiver_summary": result}
            finally:
                if server.poll() is None:
                    server.kill()

    def validate(self, profile, loss_probes):
        for ns, device, _ in self.links:
            self.ip(ns, "link", "set", device, "mtu", str(profile.mtu))
        # Prove reachability and MTU before adding any loss.
        isolation = self.check_isolation(profile.mtu)
        self.shape(profile, rate_only=True)
        rates = {direction: self.measure_rate(profile, reverse)
                 for direction, reverse in (("client_to_server", False), ("server_to_client", True))}
        self.shape(profile)
        count = loss_probes if profile.loss else 50
        interval = ".001" if profile.loss else ".025"
        validation = {}
        for name, ns, target in (("client_to_server", self.client, SERVER),
                                 ("server_to_client", self.server, CLIENT)):
            observed = self.inside(ns, "ping", "-4", "-q", "-c", str(count),
                                   "-i", interval, "-W", "2", target, check=False)
            observed = ping_measurements(observed)
            if observed[0] != count:
                raise ValueError("Ping did not transmit the prespecified number of probes")
            validation[name] = validate_ping(*observed, profile.rtt, profile.loss)
        return {"isolation": isolation, "rate_only_calibration": rates, "ping": validation,
                "qdiscs": self.qdiscs(profile)}

    def qdiscs(self, profile):
        qdiscs = {dev: json.loads(self.inside(self.router, "tc", "-s", "-j", "qdisc",
                                             "show", "dev", dev)) for dev in ("from-c", "from-s")}
        check_qdisc(qdiscs, profile)
        return qdiscs

    @contextmanager
    def capture(self, device, path):
        with subprocess.Popen(
            ["ip", "netns", "exec", self.router, "tcpdump", "-Z", "root", "-Q", "in", "-U", "--immediate-mode",
             "--time-stamp-precision=nano", "-i", device, "-s", "0", "-w", str(path),
             "ip", "and", "tcp", "and", "host", CLIENT, "and", "host", SERVER],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            env={**os.environ, "LC_ALL": "C"},
        ) as process:
            started = b""
            deadline = time.monotonic() + 5
            try:
                while b"listening on " not in started:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([process.stderr], [], [], remaining)[0]:
                        raise TimeoutError("tcpdump did not become ready")
                    chunk = os.read(process.stderr.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError(f"tcpdump failed: {started.decode(errors='replace')}")
                    started += chunk
                yield
            finally:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                try:
                    _, final = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    raise
            stderr = started + final
            if process.returncode or not re.search(rb"^0 packets dropped by kernel", stderr, re.M):
                raise RuntimeError(f"Capture failed or lost packets: {stderr.decode(errors='replace')}")
