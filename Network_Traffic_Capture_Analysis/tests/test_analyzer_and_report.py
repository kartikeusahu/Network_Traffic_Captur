"""
test_analyzer_and_report.py
Automated verification tests for packet parsing, protocol classification,
filtering, statistics calculation, and PDF report generation.
"""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from analyzer import (
    compute_capture_summary,
    compute_dns_queries,
    compute_endpoint_pairs,
    compute_ip_activity,
    compute_port_activity,
    compute_protocol_stats,
    compute_time_series,
    detect_notable_observations,
    extract_packet_records,
    filter_packets,
    load_capture_packets,
)
from report import generate_pdf_report
from sample_data.generate_lab_dataset import build_lab_packets


SAMPLE_PCAP = PROJECT_ROOT / "sample_data" / "authorized_lab_traffic.pcap"
SAMPLE_PCAPNG = PROJECT_ROOT / "sample_data" / "authorized_lab_traffic.pcapng"


def test_load_pcap_and_pcapng():
    assert SAMPLE_PCAP.exists(), "Sample .pcap file missing"
    assert SAMPLE_PCAPNG.exists(), "Sample .pcapng file missing"

    pcap_pkts = load_capture_packets(SAMPLE_PCAP.read_bytes(), SAMPLE_PCAP.name)
    pcapng_pkts = load_capture_packets(SAMPLE_PCAPNG.read_bytes(), SAMPLE_PCAPNG.name)

    assert len(pcap_pkts) > 50
    assert len(pcap_pkts) == len(pcapng_pkts)


def test_invalid_capture_rejected():
    with pytest.raises(ValueError):
        load_capture_packets(b"", "empty.pcap")

    with pytest.raises(ValueError):
        load_capture_packets(b"not a pcap", "bad.txt")

    with pytest.raises(ValueError):
        load_capture_packets(b"corrupt-bytes-here", "corrupt.pcap")


def test_protocol_classification_and_statistics():
    df = extract_packet_records(build_lab_packets())
    assert not df.empty

    protocols_present = set(df["app_protocol"].unique())
    for expected in {"TCP", "UDP", "DNS", "HTTP", "HTTPS", "ICMP"}:
        assert expected in protocols_present, f"Missing protocol {expected}"

    summary = compute_capture_summary(df)
    assert summary["total_packets"] == len(df)
    assert summary["total_bytes"] == int(df["packet_size"].sum())
    assert summary["unique_src_ips"] >= 4
    assert summary["unique_dst_ips"] >= 4
    assert summary["capture_duration_s"] > 0

    proto_stats = compute_protocol_stats(df)
    assert int(proto_stats["packet_count"].sum()) == len(df)
    assert abs(float(proto_stats["packet_share_pct"].sum()) - 100.0) < 0.2

    src_stats, dst_stats = compute_ip_activity(df)
    assert not src_stats.empty
    assert not dst_stats.empty

    pairs = compute_endpoint_pairs(df)
    assert not pairs.empty

    ports = compute_port_activity(df)
    assert 443 in ports["dst_port"].tolist()
    assert 53 in ports["dst_port"].tolist()

    dns_df = compute_dns_queries(df)
    assert "intranet.lab.local" in dns_df["dns_query"].tolist()

    ts_df = compute_time_series(df, bucket_seconds=2)
    assert not ts_df.empty

    observations = detect_notable_observations(df)
    assert len(observations) >= 1


def test_filtering_behaviour():
    df = extract_packet_records(build_lab_packets())

    dns_only = filter_packets(df, protocols=["DNS"])
    assert not dns_only.empty
    assert set(dns_only["app_protocol"].unique()) == {"DNS"}

    port_443 = filter_packets(df, port_query="443")
    assert not port_443.empty
    assert all((port_443["src_port"] == 443) | (port_443["dst_port"] == 443))

    ip_filtered = filter_packets(df, src_ip="192.168.50.10")
    assert not ip_filtered.empty
    assert all(ip_filtered["src_ip"] == "192.168.50.10")

    keyword_filtered = filter_packets(df, search_text="intranet.lab.local")
    assert not keyword_filtered.empty


def test_pdf_report_generation():
    df = extract_packet_records(build_lab_packets())
    summary = compute_capture_summary(df)
    proto_stats = compute_protocol_stats(df)
    src_stats, dst_stats = compute_ip_activity(df)
    pairs = compute_endpoint_pairs(df)
    ports = compute_port_activity(df)
    dns_df = compute_dns_queries(df)
    observations = detect_notable_observations(df)

    pdf_bytes = generate_pdf_report(
        source_filename="authorized_lab_traffic.pcap",
        summary=summary,
        protocol_stats=proto_stats,
        top_src_ips=src_stats,
        top_dst_ips=dst_stats,
        endpoint_pairs=pairs,
        port_activity=ports,
        dns_queries=dns_df,
        observations=observations,
    )

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 2000
