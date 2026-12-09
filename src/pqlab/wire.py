"""Reassemble captured TLS handshakes without collecting traffic secrets."""

from collections import defaultdict
from dataclasses import dataclass
import socket

import dpkt

CLIENT = "192.0.2.2"
SERVER = "198.51.100.2"
SHARES = {"X25519": (29, 32, 32), "X25519MLKEM768": (4588, 1216, 1120)}
FIELDS = (
    "client_hello_bytes", "server_hello_bytes", "client_share_bytes", "server_share_bytes",
    "handshake_bytes", "tcp_segments", "retransmissions",
)


@dataclass
class Segment:
    time: object
    client: bool
    seq: int
    flags: int
    data: bytes


def read_flows(paths):
    flows = defaultdict(list)
    addresses = {socket.inet_aton(CLIENT), socket.inet_aton(SERVER)}
    for path in paths:
        with path.open("rb") as stream:
            capture = dpkt.pcap.Reader(stream)
            if capture.datalink() != dpkt.pcap.DLT_EN10MB:
                raise ValueError("The capture must contain Ethernet frames")
            for timestamp, packet in capture:
                ip = dpkt.ethernet.Ethernet(packet).data
                if not isinstance(ip, dpkt.ip.IP) or {ip.src, ip.dst} != addresses:
                    continue
                if ip.len != len(ip):
                    raise ValueError("Truncated IPv4 packet in full-length capture")
                if ip.offset or ip.mf:
                    raise ValueError("Unexpected IPv4 fragmentation in TCP capture")
                tcp = ip.data
                if isinstance(tcp, dpkt.tcp.TCP):
                    client = ip.src == socket.inet_aton(CLIENT)
                    ports = (tcp.sport, tcp.dport) if client else (tcp.dport, tcp.sport)
                    flows[ports].append(Segment(timestamp, client, tcp.seq, tcp.flags, tcp.data))
    return {ports: sorted(segments, key=lambda segment: segment.time)
            for ports, segments in flows.items()}


def uint16(data):
    if len(data) < 2:
        raise ValueError("Truncated TLS vector")
    return int.from_bytes(data[:2], "big")


def hello(stream, expected_type, expected_code, expected_size):
    handshake = bytearray()
    while stream and (len(handshake) < 4 or len(handshake) < 4 + int.from_bytes(handshake[1:4], "big")):
        length = uint16(stream[3:5])
        if stream[0] != 22 or len(stream) < 5 + length:
            raise ValueError("Expected a complete plaintext TLS handshake record")
        handshake.extend(stream[5:5 + length])
        stream = stream[5 + length:]
    size = 4 + int.from_bytes(handshake[1:4], "big")
    if len(handshake) < size or handshake[0] != expected_type:
        raise ValueError("Unexpected TLS Hello message")
    body = handshake[4:size]
    pos = 35 + body[34]  # legacy version, random, legacy session ID
    if expected_type == 1:
        pos += 2 + uint16(body[pos:])
        pos += 1 + body[pos]  # compression methods
    else:
        pos += 3  # selected cipher suite and compression method
    total = uint16(body[pos:])
    extensions = body[pos + 2:]
    if total != len(extensions):
        raise ValueError("Invalid TLS extension vector")
    while extensions:
        kind, length = uint16(extensions), uint16(extensions[2:])
        if len(extensions) < 4 + length:
            raise ValueError("Truncated TLS extension")
        if kind == 51:
            share = extensions[4:4 + length]
            if expected_type == 1:
                if uint16(share) != len(share) - 2:
                    raise ValueError("Invalid ClientHello key-share vector")
                share = share[2:]
            if (uint16(share), uint16(share[2:]), len(share) - 4) != (
                expected_code, expected_size, expected_size
            ):
                raise ValueError("Captured key share disagrees with the expected TLS group")
            return size
        extensions = extensions[4 + length:]
    raise ValueError("Missing key-share extension")


def capture_window(segments, start, end):
    """Select one native attempt from a TCP tuple that may have been reused."""
    if start <= 0 or end < start:
        raise ValueError("Invalid native capture time window")
    return [segment for segment in segments if start <= int(segment.time * 1_000_000_000) <= end]


def measure_flow(segments, limits, group, success):
    """Count pre-netem sends through client Finished, excluding the application marker."""
    streams = {True: {}, False: {}}
    origins = {}
    count = retransmissions = 0
    marker = False
    for segment in segments:
        direction = segment.client
        syn = bool(segment.flags & dpkt.tcp.TH_SYN)
        if syn:
            if bool(segment.flags & dpkt.tcp.TH_ACK) == direction:
                raise ValueError("Invalid TCP handshake flags for capture direction")
            origin = (segment.seq + 1) & 0xffffffff
            if direction in origins:
                if origins[direction] != origin:
                    raise ValueError("TCP tuple was reused within a captured batch")
                retransmissions += 1
            origins[direction] = origin
        if direction not in origins:
            continue
        if segment.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST) and not segment.data:
            continue
        offset = (segment.seq + syn - origins[direction]) & 0xffffffff
        if offset >= 2**31:
            offset -= 2**32
        if success and not direction and segment.data and offset >= limits[1]:
            marker = True
            break
        data = segment.data
        if success:
            limit = limits[0 if direction else 1]
            if not direction and offset + len(data) > limit:
                marker = True
            data = data[:max(0, limit - offset)]
        count += 1
        stream = streams[direction]
        if any(offset + i in stream for i in range(len(data))):
            retransmissions += 1
        for i, value in enumerate(data, offset):
            if i < 0 or stream.setdefault(i, value) != value:
                raise ValueError("Conflicting TCP payload in capture")
        if marker:
            break
    if not success:
        return dict(tcp_segments=count, retransmissions=retransmissions) if segments else {}
    if not marker or any(len(streams[d]) != limit for d, limit in zip((True, False), limits)):
        captured = tuple(len(streams[direction]) for direction in (True, False))
        raise ValueError(
            f"Incomplete handshake capture: {len(segments)} segments, "
            f"TCP payload {captured}, BIO limits {limits}, confirmation boundary {marker}"
        )
    payloads = [bytes(streams[d][i] for i in range(limit))
                for d, limit in zip((True, False), limits)]
    code, client_share, server_share = SHARES[group]
    return dict(
        client_hello_bytes=hello(payloads[0], 1, code, client_share),
        server_hello_bytes=hello(payloads[1], 2, code, server_share),
        client_share_bytes=client_share, server_share_bytes=server_share,
        handshake_bytes=sum(map(len, payloads)), tcp_segments=count, retransmissions=retransmissions,
    )
