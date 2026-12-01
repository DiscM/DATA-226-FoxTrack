"""Python PCAP reader and flow-snapshot feature extractor."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import math
import struct
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

SCHEMA_PATH = Path(__file__).with_name("flow_feature_schema.json")
CHECKPOINTS = (1, 3, 5, 10, 20, 50)
RETAINED_PACKETS = 8
MAX_DPI_BYTES = 512
TIME_CHECKPOINT_NS = 5_000_000_000


@dataclass
class _ParsedPacket:
    key: tuple
    source: tuple | bytes
    protocol: int
    source_port: int
    destination_port: int
    tcp_flags: int
    payload: bytes
    payload_length: int
    ttl: int
    ethertype: int
    icmp_type: int | None = None
    icmp_code: int | None = None


@dataclass
class _PacketRecord:
    timestamp_ns: int
    wire_length: int
    direction: int
    tcp_flags: int
    payload_length: int
    ttl: int
    dpi: dict


@dataclass
class _FlowState:
    flow_id: str
    parsed: _ParsedPacket
    initiator: tuple | bytes
    started_ns: int
    last_ns: int
    packet_count: int
    bytes_forward: int
    bytes_backward: int
    malicious_packets: int
    partial_start: bool
    records: list[_PacketRecord] = field(default_factory=list)
    emitted_checkpoints: set[int] = field(default_factory=set)
    fin_seen: list[bool] = field(default_factory=lambda: [False, False])
    snapshot_id: int = 0
    last_time_snapshot_ns: int = 0
    last_periodic_packet_snapshot: int = 0
    description: str = ""


@lru_cache(maxsize=1)
def load_feature_schema() -> dict:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    features = schema.get("features")
    if not isinstance(features, list) or not features:
        raise ValueError(f"Invalid flow feature schema at {SCHEMA_PATH}")
    names = [feature.get("name") for feature in features]
    if any(not isinstance(name, str) for name in names) or len(names) != len(set(names)):
        raise ValueError(f"Invalid flow feature names at {SCHEMA_PATH}")
    return schema


def feature_names(schema: dict | None = None) -> list[str]:
    schema = schema or load_feature_schema()
    return [feature["name"] for feature in schema["features"]]


def read_packet_labels(path: str | Path) -> list[int]:
    """Read binary packet labels from the last CSV column."""
    labels = []
    with Path(path).open("r", newline="", encoding="utf-8-sig") as source:
        for row in csv.reader(source):
            if not row:
                continue
            value = row[-1].strip().strip('"')
            if value.lower() in {"label", "labels", "x"}:
                continue
            if value not in {"0", "1"}:
                raise ValueError(f"{path}: invalid packet label {value!r}")
            labels.append(int(value))
    if not labels:
        raise ValueError(f"{path}: no packet labels found")
    return labels


def _ipv6_transport(data: bytes, offset: int, packet_end: int, protocol: int) -> tuple[int, int] | None:
    cursor = offset
    for _ in range(8):
        if protocol in (0, 43, 60):
            if cursor + 2 > packet_end:
                return None
            extension_length = (data[cursor + 1] + 1) * 8
        elif protocol == 44:
            if cursor + 8 > packet_end:
                return None
            fragment = struct.unpack_from("!H", data, cursor + 2)[0]
            if fragment & 0xFFF8:
                return None
            extension_length = 8
        elif protocol == 51:
            if cursor + 2 > packet_end:
                return None
            extension_length = (data[cursor + 1] + 2) * 4
        else:
            return protocol, cursor
        if cursor + extension_length > packet_end:
            return None
        protocol = data[cursor]
        cursor += extension_length
    return None


def _parse_frame(data: bytes) -> _ParsedPacket | None:
    if len(data) < 14:
        return None
    destination_mac, source_mac = data[:6], data[6:12]
    ethertype = struct.unpack_from("!H", data, 12)[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(data) < offset + 4:
            return None
        ethertype = struct.unpack_from("!H", data, offset + 2)[0]
        offset += 4

    source_ip = destination_ip = None
    protocol = 0
    ttl = 0
    transport_offset = offset
    packet_end = len(data)

    if ethertype == 0x0800:
        if len(data) < offset + 20 or data[offset] >> 4 != 4:
            return None
        ip_header_length = (data[offset] & 0x0F) * 4
        total_length = struct.unpack_from("!H", data, offset + 2)[0]
        if ip_header_length < 20 or len(data) < offset + ip_header_length:
            return None
        fragment = struct.unpack_from("!H", data, offset + 6)[0]
        if fragment & 0x1FFF:
            return None
        source_ip = data[offset + 12:offset + 16]
        destination_ip = data[offset + 16:offset + 20]
        protocol = data[offset + 9]
        ttl = data[offset + 8]
        transport_offset = offset + ip_header_length
        packet_end = min(len(data), offset + total_length) if total_length >= ip_header_length else len(data)
    elif ethertype == 0x86DD:
        if len(data) < offset + 40 or data[offset] >> 4 != 6:
            return None
        payload_length = struct.unpack_from("!H", data, offset + 4)[0]
        source_ip = data[offset + 8:offset + 24]
        destination_ip = data[offset + 24:offset + 40]
        ttl = data[offset + 7]
        packet_end = min(len(data), offset + 40 + payload_length)
        next_header = _ipv6_transport(data, offset + 40, packet_end, data[offset + 6])
        if next_header is None:
            return None
        protocol, transport_offset = next_header
    else:
        a, b = sorted((source_mac, destination_mac))
        return _ParsedPacket(
            ("l2", a, b, ethertype), source_mac, 0, 0, 0, 0, b"", 0, 0, ethertype,
        )

    source_port = destination_port = tcp_flags = 0
    payload = b""
    payload_length = 0
    icmp_type = icmp_code = None

    if protocol in (6, 17):
        if packet_end < transport_offset + 4:
            return None
        source_port, destination_port = struct.unpack_from("!HH", data, transport_offset)
        if protocol == 6:
            if packet_end >= transport_offset + 14:
                tcp_flags = data[transport_offset + 13]
            if packet_end >= transport_offset + 20:
                tcp_header_length = (data[transport_offset + 12] >> 4) * 4
                if 20 <= tcp_header_length <= packet_end - transport_offset:
                    payload_start = transport_offset + tcp_header_length
                    payload = data[payload_start:packet_end]
                    payload_length = len(payload)
        elif packet_end >= transport_offset + 8:
            udp_length = struct.unpack_from("!H", data, transport_offset + 4)[0]
            udp_end = min(packet_end, transport_offset + udp_length) if udp_length >= 8 else transport_offset + 8
            payload = data[transport_offset + 8:udp_end]
            payload_length = len(payload)

        source_endpoint = (source_ip, source_port)
        destination_endpoint = (destination_ip, destination_port)
        endpoint_a, endpoint_b = sorted((source_endpoint, destination_endpoint))
        key = ("ip", endpoint_a, endpoint_b, protocol)
        source = source_endpoint
    elif protocol in (1, 58):
        if packet_end < transport_offset + 2:
            return None
        icmp_type, icmp_code = data[transport_offset], data[transport_offset + 1]
        identifier = (
            struct.unpack_from("!H", data, transport_offset + 4)[0]
            if protocol == 1 and packet_end >= transport_offset + 6 else 0
        )
        a, b = sorted((source_ip, destination_ip))
        key = ("icmp", a, b, icmp_type, icmp_code, identifier, protocol)
        source = source_ip
        source_port, destination_port = icmp_type, icmp_code
    else:
        source_endpoint = (source_ip, 0)
        destination_endpoint = (destination_ip, 0)
        endpoint_a, endpoint_b = sorted((source_endpoint, destination_endpoint))
        key = ("ip", endpoint_a, endpoint_b, protocol)
        source = source_endpoint

    return _ParsedPacket(
        key, source, protocol, source_port, destination_port, tcp_flags,
        payload, payload_length, ttl, ethertype, icmp_type, icmp_code,
    )


def _inspect_payload(packet: _ParsedPacket) -> dict:
    payload = packet.payload[:MAX_DPI_BYTES]
    app_protocol = http_method = tls_version = dns_query_type = 0
    if payload:
        starts = payload.startswith
        rtsp_methods = (
            b"OPTIONS ", b"DESCRIBE ", b"SETUP ", b"PLAY ",
            b"PAUSE ", b"TEARDOWN ", b"ANNOUNCE ", b"RECORD ",
        )
        if starts(b"RTSP/") or (
            (packet.source_port == 554 or packet.destination_port == 554)
            and any(starts(method) for method in rtsp_methods)
        ):
            app_protocol = 4
        elif packet.protocol == 17 and (
            packet.source_port == 1900 or packet.destination_port == 1900
        ) and any(starts(prefix) for prefix in (b"M-SEARCH ", b"NOTIFY ", b"HTTP/1.")):
            app_protocol = 5
        else:
            http_methods = (
                b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ",
            )
            for index, method in enumerate(http_methods, 1):
                if starts(method):
                    app_protocol, http_method = 1, index
                    break
            if app_protocol == 0 and starts(b"HTTP/"):
                app_protocol, http_method = 1, 10
            elif app_protocol == 0 and packet.protocol == 17 and (
                packet.source_port == 53 or packet.destination_port == 53
            ) and len(payload) >= 12:
                app_protocol = 3
            elif app_protocol == 0 and packet.protocol == 6 and (
                packet.source_port == 53 or packet.destination_port == 53
            ) and len(payload) >= 14:
                app_protocol = 3
            elif app_protocol == 0 and packet.protocol == 6 and len(payload) >= 5 and (
                payload[0] in range(0x14, 0x18)
                and payload[1] == 3 and payload[2] in range(1, 5)
            ):
                app_protocol = 2
            elif app_protocol == 0 and packet.protocol == 17 and len(payload) >= 12 and (
                payload[0] >> 6 == 2
                and (packet.source_port in (5004, 5005) or packet.destination_port in (5004, 5005))
            ):
                app_protocol = 6

        if app_protocol == 2:
            tls_version = int.from_bytes(payload[1:3], "big")
        elif app_protocol == 3:
            dns_data = payload[2:] if packet.protocol == 6 else payload
            dns_query_type = _dns_query_type(dns_data)

    frequencies = [0] * 256
    printable = 0
    for byte in payload:
        frequencies[byte] += 1
        printable += int(byte >= 0x20 and byte <= 0x7E or byte in (9, 10, 13))
    if payload:
        entropy = sum(
            -(count / len(payload)) * math.log2(count / len(payload))
            for count in frequencies if count
        )
        distinct_fraction = sum(count > 0 for count in frequencies) / len(payload)
        printable_fraction = printable / len(payload)
    else:
        entropy = distinct_fraction = printable_fraction = 0.0
    return {
        "application_protocol": app_protocol,
        "payload_bytes": len(payload),
        "payload_entropy": entropy,
        "printable_fraction": printable_fraction,
        "byte_diversity": distinct_fraction,
        "http_method": http_method,
        "tls_version": tls_version,
        "dns_query_type": dns_query_type,
    }


def _dns_query_type(payload: bytes) -> int:
    if len(payload) < 17 or int.from_bytes(payload[4:6], "big") == 0:
        return 0
    offset = 12
    while offset < len(payload):
        length = payload[offset]
        offset += 1
        if length == 0:
            if offset + 2 > len(payload):
                return 0
            return int.from_bytes(payload[offset:offset + 2], "big")
        if length & 0xC0 or offset + length > len(payload):
            return 0
        offset += length
    return 0


def _packet_record(packet: _ParsedPacket, timestamp_ns: int, wire_length: int, direction: int) -> _PacketRecord:
    return _PacketRecord(
        timestamp_ns, wire_length, direction, packet.tcp_flags,
        packet.payload_length, packet.ttl, _inspect_payload(packet),
    )


def _stats(values: list[float]) -> tuple[float, float, float, float]:
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    mean = sum(values) / len(values)
    std = math.sqrt(sum((value - mean) ** 2 for value in values) / len(values))
    return min(values), max(values), mean, std


def _feature_values(state: _FlowState) -> list[float]:
    records = state.records
    forward = [record for record in records if record.direction == 0]
    backward = [record for record in records if record.direction == 1]
    forward_sizes = [float(record.wire_length) for record in forward]
    backward_sizes = [float(record.wire_length) for record in backward]
    forward_payload = [float(record.payload_length) for record in forward]
    backward_payload = [float(record.payload_length) for record in backward]
    forward_iat = [float(max(0, b.timestamp_ns - a.timestamp_ns)) for a, b in zip(forward, forward[1:])]
    backward_iat = [float(max(0, b.timestamp_ns - a.timestamp_ns)) for a, b in zip(backward, backward[1:])]
    f_size = _stats(forward_sizes)
    b_size = _stats(backward_sizes)
    f_payload = _stats(forward_payload)
    b_payload = _stats(backward_payload)
    f_iat = _stats(forward_iat)
    b_iat = _stats(backward_iat)

    duration_ns = max(0, state.last_ns - state.started_ns)
    duration_seconds = duration_ns / 1_000_000_000
    packets_per_second = state.packet_count / duration_seconds if duration_seconds else state.packet_count
    ttl = [float(record.ttl) for record in records if record.ttl > 0]
    ttl_stats = _stats(ttl)
    flags = [record.tcp_flags for record in records]

    syn_ack = next(
        (i for i, record in enumerate(records)
         if record.direction == 0 and record.tcp_flags & 0x12 == 0x02),
        None,
    )
    syn_ack_reply = None
    if syn_ack is not None:
        syn_ack_reply = next(
            (i for i, record in enumerate(records[syn_ack + 1:], syn_ack + 1)
             if record.direction == 1 and record.tcp_flags & 0x12 == 0x12),
            None,
        )
    handshake = int(
        syn_ack_reply is not None
        and any(record.direction == 0 and record.tcp_flags & 0x10 for record in records[syn_ack_reply + 1:])
    )

    dpi_bytes = sum(record.dpi["payload_bytes"] for record in records)
    dpi_entropy = sum(record.dpi["payload_entropy"] * record.dpi["payload_bytes"] for record in records)
    dpi_printable = sum(record.dpi["printable_fraction"] * record.dpi["payload_bytes"] for record in records)
    dpi_diversity = sum(record.dpi["byte_diversity"] * record.dpi["payload_bytes"] for record in records)
    app_protocol = next((record.dpi["application_protocol"] for record in records if record.dpi["application_protocol"]), 0)
    http_method = next((record.dpi["http_method"] for record in records if record.dpi["http_method"]), 0)
    tls_version = next((record.dpi["tls_version"] for record in records if record.dpi["tls_version"]), 0)
    dns_query_type = next((record.dpi["dns_query_type"] for record in records if record.dpi["dns_query_type"]), 0)

    parsed = state.parsed
    if parsed.key[0] == "l2":
        protocol, port_a, port_b, ethertype = 0, 0, 0, parsed.ethertype
    elif parsed.key[0] == "icmp":
        protocol, port_a, port_b, ethertype = 1, parsed.icmp_type or 0, parsed.icmp_code or 0, 0
    else:
        _, endpoint_a, endpoint_b, protocol = parsed.key
        port_a, port_b, ethertype = endpoint_a[1], endpoint_b[1], 0

    def port_class(port: int) -> int:
        if port in (22, 53, 80, 443, 554, 1900):
            return 1
        if port < 1024:
            return 2
        if port < 49152:
            return 3
        return 4

    return [
        state.packet_count,
        state.bytes_forward,
        state.bytes_backward,
        duration_ns,
        packets_per_second,
        *f_size,
        *b_size,
        f_payload[0], f_payload[1], f_payload[2],
        b_payload[0], b_payload[1], b_payload[2],
        *f_iat,
        *b_iat,
        sum(bool(flag & 0x02) for flag in flags),
        sum(bool(flag & 0x10) for flag in flags),
        sum(bool(flag & 0x01) for flag in flags),
        sum(bool(flag & 0x04) for flag in flags),
        sum(bool(flag & 0x08) for flag in flags),
        sum(bool(flag & 0x20) for flag in flags),
        handshake,
        protocol,
        port_class(port_a),
        port_class(port_b),
        ttl_stats[0], ttl_stats[1], ttl_stats[2],
        parsed.icmp_type if parsed.icmp_type is not None else -1,
        parsed.icmp_code if parsed.icmp_code is not None else -1,
        ethertype,
        int(state.partial_start),
        sum(record.payload_length for record in records),
        records[0].wire_length if records else 0,
        records[0].tcp_flags if records else 0,
        records[1].wire_length if len(records) > 1 else 0,
        records[2].wire_length if len(records) > 2 else 0,
        records[3].wire_length if len(records) > 3 else 0,
        records[3].tcp_flags if len(records) > 3 else 0,
        records[4].wire_length if len(records) > 4 else 0,
        records[7].wire_length if len(records) > 7 else 0,
        records[7].tcp_flags if len(records) > 7 else 0,
        app_protocol,
        dpi_bytes,
        dpi_entropy / dpi_bytes if dpi_bytes else 0.0,
        max((record.dpi["payload_entropy"] for record in records), default=0.0),
        dpi_printable / dpi_bytes if dpi_bytes else 0.0,
        dpi_diversity / dpi_bytes if dpi_bytes else 0.0,
        http_method,
        tls_version,
        dns_query_type,
    ]


def _snapshot(state: _FlowState, attack_name: str, tau: float, checkpoint: int, closed: bool) -> dict:
    names = feature_names()
    values = _feature_values(state)
    if len(names) != len(values):
        raise RuntimeError(f"Flow schema has {len(names)} fields but extractor produced {len(values)} values")
    malicious_fraction = state.malicious_packets / state.packet_count
    label = int(malicious_fraction >= tau)
    row = dict(zip(names, values))
    row.update({
        "flow_id": state.flow_id,
        "snapshot_id": state.snapshot_id,
        "timestamp_ns": state.last_ns,
        "checkpoint": checkpoint,
        "n_pkts": state.packet_count,
        "n_mal_pkts": state.malicious_packets,
        "mal_fraction": malicious_fraction,
        "label_binary": label,
        "label_class": attack_name if label else "benign",
        "partial_start": state.partial_start,
        "closed": closed,
        "capture": attack_name,
        "flow": state.description,
    })
    return row


def _new_state(packet: _ParsedPacket, flow_id: str, timestamp_ns: int, wire_length: int, label: int) -> _FlowState:
    direction = 0
    flags = packet.tcp_flags
    syn_without_ack = flags & 0x02 != 0 and flags & 0x10 == 0
    state = _FlowState(
        flow_id=flow_id,
        parsed=packet,
        initiator=packet.source,
        started_ns=timestamp_ns,
        last_ns=timestamp_ns,
        packet_count=1,
        bytes_forward=wire_length,
        bytes_backward=0,
        malicious_packets=int(label != 0),
        partial_start=packet.protocol == 6 and not syn_without_ack and flags != 0,
        last_time_snapshot_ns=timestamp_ns,
        description=describe_flow(packet),
    )
    state.records.append(_packet_record(packet, timestamp_ns, wire_length, direction))
    state.fin_seen[0] = bool(flags & 0x01)
    return state


def extract_pcap(
    pcap_path: str | Path,
    attack_name: str,
    labels_path: str | Path | None = None,
    tau: float = 0.5,
):
    """Extract version-2 flow snapshots from a PCAP or pcapng file."""
    try:
        import dpkt
    except ImportError as error:
        raise RuntimeError("dpkt is required for PCAP extraction; install requirements.txt.") from error
    import pandas as pd

    if not 0 <= tau <= 1:
        raise ValueError("tau must be between 0 and 1")
    labels = read_packet_labels(labels_path) if labels_path is not None else None
    path = Path(pcap_path)
    flows: dict[tuple, _FlowState] = {}
    rows = []
    packet_index = 0
    with path.open("rb") as source:
        magic = source.read(4)
        source.seek(0)
        reader = dpkt.pcapng.Reader(source) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(source)
        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError(f"{path}: only Ethernet PCAP input is supported")

        for timestamp, frame in reader:
            if labels is None:
                label = 0
            elif packet_index < len(labels):
                label = labels[packet_index]
            else:
                raise ValueError(f"{path}: packet label file is shorter than the capture")
            packet_index += 1

            parsed = _parse_frame(bytes(frame))
            if parsed is None:
                continue
            timestamp_ns = max(0, int(timestamp * 1_000_000_000))
            wire_length = len(frame)
            state = flows.get(parsed.key)
            if state is None:
                state = _new_state(parsed, _stable_flow_id(parsed.key), timestamp_ns, wire_length, label)
                flows[parsed.key] = state
                if 1 in CHECKPOINTS:
                    state.emitted_checkpoints.add(1)
                    state.snapshot_id += 1
                    rows.append(_snapshot(state, attack_name, tau, 1, False))
                if parsed.tcp_flags & 0x04:
                    rows.append(_snapshot(state, attack_name, tau, 1, True))
                    del flows[parsed.key]
            else:
                direction = 0 if state.initiator == parsed.source else 1
                state.packet_count += 1
                state.last_ns = timestamp_ns
                state.malicious_packets += int(label != 0)
                if direction == 0:
                    state.bytes_forward += wire_length
                else:
                    state.bytes_backward += wire_length
                if parsed.tcp_flags & 0x01:
                    state.fin_seen[direction] = True
                if len(state.records) < RETAINED_PACKETS:
                    state.records.append(_packet_record(parsed, timestamp_ns, wire_length, direction))

                if state.packet_count in CHECKPOINTS and state.packet_count not in state.emitted_checkpoints:
                    state.emitted_checkpoints.add(state.packet_count)
                    state.snapshot_id += 1
                    rows.append(_snapshot(state, attack_name, tau, state.packet_count, False))
                if state.packet_count >= state.last_periodic_packet_snapshot + 100 and state.packet_count % 100 == 0:
                    state.last_periodic_packet_snapshot = state.packet_count
                    state.snapshot_id += 1
                    rows.append(_snapshot(state, attack_name, tau, state.packet_count, False))
                if timestamp_ns - state.last_time_snapshot_ns >= TIME_CHECKPOINT_NS:
                    state.last_time_snapshot_ns = timestamp_ns
                    state.snapshot_id += 1
                    rows.append(_snapshot(state, attack_name, tau, state.packet_count, False))

                if parsed.tcp_flags & 0x04 or all(state.fin_seen):
                    rows.append(_snapshot(state, attack_name, tau, state.packet_count, True))
                    del flows[parsed.key]

    if labels is not None and packet_index != len(labels):
        raise ValueError(f"{path}: {packet_index} packets do not match {len(labels)} labels")
    if not rows:
        raise ValueError(f"{path}: flow extraction returned no snapshots")
    frame = pd.DataFrame(rows)
    frame.attrs["packets"] = packet_index
    return frame


PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


def _address(raw: bytes) -> str:
    if len(raw) == 6:
        return ":".join(f"{b:02x}" for b in raw)
    return str(ipaddress.ip_address(raw))


def describe_flow(packet: _ParsedPacket) -> str:
    """Readable name of a flow, from its first packet: source -> destination and protocol."""
    key = packet.key
    if key[0] == "l2":
        a, b = key[1], key[2]
        return f"{_address(a)} <-> {_address(b)} (EtherType 0x{key[3]:04x})"
    if key[0] == "icmp":
        a, b = key[1], key[2]
        return f"{_address(a)} <-> {_address(b)} {PROTOCOLS.get(key[6], key[6])} type {key[3]}"
    (src_ip, src_port) = packet.source
    a, b = key[1], key[2]
    dst_ip, dst_port = b if a == packet.source else a
    name = PROTOCOLS.get(packet.protocol, f"IP protocol {packet.protocol}")
    if packet.protocol in (6, 17):
        return f"{_address(src_ip)}:{src_port} -> {_address(dst_ip)}:{dst_port} {name}"
    return f"{_address(src_ip)} -> {_address(dst_ip)} {name}"


def _stable_flow_id(key: tuple) -> str:
    return hashlib.sha256(repr(key).encode("utf-8")).hexdigest()[:16]
