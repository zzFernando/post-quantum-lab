import json
from pathlib import Path
import socket
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import dpkt

from pqlab.benchmark import GROUPS
from pqlab.netns import Testbed, ping_measurements, validate_ping
from pqlab.network_analyze import effects, session_rows
from pqlab.network_design import Profile, matrix, profiles, validate_plan
from pqlab.wire import CLIENT, SERVER, measure_flow, read_flows


def uint(value, size=2):
    return value.to_bytes(size, "big")


def make_hello(kind, group, size):
    share = uint(group) + uint(size) + bytes(size)
    if kind == 1:
        share = uint(len(share)) + share
    extension = uint(51) + uint(len(share)) + share
    cipher = bytes.fromhex("000213010100" if kind == 1 else "130100")
    body = bytes(35) + cipher + uint(len(extension)) + extension
    handshake = uint(kind, 1) + uint(len(body), 3) + body
    return bytes.fromhex("160303") + uint(len(handshake)) + handshake


def packet(client, seq, flags, data=b""):
    addresses = [socket.inet_aton(addr) for addr in (CLIENT, SERVER)]
    ports = [43123, 4433]
    if not client:
        addresses.reverse()
        ports.reverse()
    tcp = dpkt.tcp.TCP(sport=ports[0], dport=ports[1], seq=seq, flags=flags, data=data)
    ip = dpkt.ip.IP(src=addresses[0], dst=addresses[1], p=6, data=tcp)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


class NetworkTests(unittest.TestCase):
    def test_design_and_calibration_validation(self):
        plan = tomllib.loads(Path("configs/network.toml").read_text())
        validate_plan(plan)
        for changes in ({"rounds": 3}, {"precision_ms": float("nan")}, {"loss_probes": 30}):
            with self.assertRaises(ValueError):
                validate_plan(plan | changes)
        with self.assertRaises(ValueError):
            Profile(20, 0, 100, 1500)
        samples = profiles("all", 123)
        self.assertEqual(len(samples), 16)
        self.assertEqual(set(samples), {p for profiles_ in matrix().values() for p in profiles_})
        self.assertEqual(samples, profiles("all", 123))
        ping = "4000 packets transmitted, 3992 received\nrtt min/avg/max/mdev = 23.1/25.1/26.1/0.5 ms"
        self.assertAlmostEqual(validate_ping(*ping_measurements(ping), 25, 0.1)["mean_rtt_ms"], 25.1)
        with self.assertRaises(ValueError):
            validate_ping(*ping_measurements(ping), 50, 0.1)
        with self.assertRaises(ValueError):
            validate_ping(4000, 4000, 25, 25, 1)

    def test_isolation_rejects_extra_network(self):
        testbed = Testbed()
        routes = json.dumps([{"dst": "192.0.2.0/30"}, {"dst": "default"}])
        links = json.dumps([{"ifname": "lo", "mtu": 65536}, {"ifname": "edge", "mtu": 1500}])
        with patch.object(testbed, "ip", side_effect=[links, routes]):
            with self.assertRaisesRegex(ValueError, "isolated topology"):
                testbed.check_isolation(1500)
        with patch("pqlab.netns.os.geteuid", return_value=1000):
            with self.assertRaises(PermissionError), testbed.open():
                pass

    def test_wire_reassembles_and_counts_retransmitted_payload(self):
        syn, ack = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK
        client, server = make_hello(1, 4588, 1216), make_hello(2, 4588, 1120)
        packets = [
            packet(True, 0xfffffffe, syn), packet(False, 200, syn | ack),
            packet(True, 0xffffffff, ack, client[:1000]),
            packet(True, 0xffffffff, ack, client[:1000]),
            packet(True, 999, ack, client[1000:]),
            packet(False, 201, ack, server),
            packet(False, 201 + len(server), ack, b"confirmation"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.pcap"
            with path.open("wb") as stream:
                writer = dpkt.pcap.Writer(stream)
                for time, payload in enumerate(packets, 1):
                    writer.writepkt(payload, time)
            segments = read_flows([path])[43123, 4433]
        measured = measure_flow(segments, (len(client), len(server)), GROUPS[1], True)
        self.assertEqual(measured["client_hello_bytes"], len(client) - 5)
        self.assertEqual(measured["handshake_bytes"], len(client) + len(server))
        self.assertEqual(measured["retransmissions"], 1)
        self.assertEqual(measured["tcp_segments"], 6)
        with self.assertRaises(ValueError):
            measure_flow(segments[:-1], (len(client), len(server)), GROUPS[1], True)

    def test_between_session_inference_uses_session_contrasts(self):
        stats = [
            {"run": run, "order": order, "group": group, "failed": 0, "successful": 7,
             "connection_p50_ms": 10 + (run if group == GROUPS[1] else 0)}
            for run in range(1, 5)
            for order, group in enumerate(GROUPS if run % 2 else GROUPS[::-1], 1)
        ]
        rows = list(session_rows(1, "loopback", stats, {}))
        latency = next(row for row in rows if row["metric"] == "connection_p50_ms")
        self.assertEqual(latency["absolute"], 2.5)
        self.assertAlmostEqual(latency["within_session_absolute_sd"], 2 ** 0.5)
        sessions = [dict(latency, session=i, absolute=i) for i in range(1, 7)]
        estimates = list(effects(sessions, {"sessions": 6, "precision_ms": 1}, complete=True))
        absolute = estimates[0]
        self.assertEqual(absolute["sessions"], 6)
        self.assertEqual((absolute["ci_lower"], absolute["ci_upper"]), (1, 6))
        self.assertEqual(absolute["precision_status"], "not met")
