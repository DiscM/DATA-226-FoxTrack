import csv
import struct

import pytest

from foxtrack.flow_extract import (
    extract_pcap,
    feature_names,
    load_feature_schema,
    read_packet_labels,
)


def _udp_frame(source, destination, source_port, destination_port, payload):
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    udp = struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
    ip = (
        b"\x45\x00"
        + struct.pack("!H", 20 + len(udp))
        + b"\x00\x00\x00\x00\x40\x11\x00\x00"
        + bytes(source)
        + bytes(destination)
    )
    return ethernet + ip + udp


def _write_pcap(path, packets):
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    records = [
        struct.pack("<IIII", timestamp, 0, len(packet), len(packet)) + packet
        for timestamp, packet in packets
    ]
    path.write_bytes(header + b"".join(records))


def test_flow_schema_matches_expected_portable_shape():
    schema = load_feature_schema()
    names = feature_names(schema)
    assert schema["version"] == 2
    assert len(names) == 63
    assert len(names) == len(set(names))


def test_read_packet_labels_accepts_header_and_index_column(tmp_path):
    path = tmp_path / "labels.csv"
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerows((("index", "label"), (0, 0), (1, 1)))
    assert read_packet_labels(path) == [0, 1]


def test_read_packet_labels_rejects_non_binary_values(tmp_path):
    path = tmp_path / "labels.csv"
    path.write_text("0\n2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid packet label"):
        read_packet_labels(path)


def test_extract_pcap_groups_bidirectional_packets_and_labels_snapshots(tmp_path):
    path = tmp_path / "capture.pcap"
    labels = tmp_path / "labels.csv"
    first = _udp_frame((10, 0, 0, 1), (10, 0, 0, 2), 12345, 80, b"GET / HTTP/1.1")
    reverse = _udp_frame((10, 0, 0, 2), (10, 0, 0, 1), 80, 12345, b"HTTP/1.1 200")
    last = _udp_frame((10, 0, 0, 1), (10, 0, 0, 2), 12345, 80, b"body")
    _write_pcap(path, [(1, first), (2, reverse), (3, last)])
    labels.write_text("0\n1\n1\n", encoding="utf-8")

    frame = extract_pcap(path, "capture", labels)
    assert len(frame) == 2
    first_snapshot, third_snapshot = frame.iloc[0], frame.iloc[1]
    assert first_snapshot["checkpoint"] == 1
    assert first_snapshot["label_binary"] == 0
    assert third_snapshot["checkpoint"] == 3
    assert third_snapshot["label_binary"] == 1
    assert first_snapshot["flow_id"] == third_snapshot["flow_id"]
    assert third_snapshot["packet_count"] == 3
    assert third_snapshot["bytes_forward"] == len(first) + len(last)
    assert third_snapshot["bytes_backward"] == len(reverse)
    assert third_snapshot["application_protocol"] == 1
    assert third_snapshot["http_method"] == 1
    assert len(frame.columns.intersection(feature_names())) == 63


def test_extract_pcap_unlabeled_traffic_defaults_to_benign(tmp_path):
    path = tmp_path / "arp.pcap"
    packet = bytes.fromhex("ffffffffffff0011223344550806") + bytes(28)
    _write_pcap(path, [(1, packet)])

    frame = extract_pcap(path, "arp")
    assert len(frame) == 1
    assert frame.iloc[0]["label_binary"] == 0
    assert frame.iloc[0]["ethertype"] == 0x0806
    assert frame.iloc[0]["checkpoint"] == 1


def test_extract_pcap_rejects_label_count_mismatch(tmp_path):
    path = tmp_path / "capture.pcap"
    labels = tmp_path / "labels.csv"
    packet = bytes.fromhex("ffffffffffff0011223344550806") + bytes(28)
    _write_pcap(path, [(1, packet)])
    labels.write_text("0\n1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="do not match"):
        extract_pcap(path, "capture", labels)
