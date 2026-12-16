"""
analyzer.py
Packet capture parsing and network traffic analysis module.

Uses Scapy to decode PCAP/PCAPNG files and Pandas to aggregate protocol,
endpoint, port, packet-size, DNS, HTTP/HTTPS, TCP, UDP, and ICMP statistics.
"""

from __future__ import annotations

from datetime import datetime, timezone
import io
from pathlib import Path
from typing import Iterable

import pandas as pd
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, Raw, TCP, UDP, rdpcap


SUPPORTED_EXTENSIONS = (".pcap", ".pcapng")

# Common TCP/UDP port numbers mapped to readable service labels.
WELL_KNOWN_SERVICES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-TLS",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5140: "SYSLOG",
    5432: "PostgreSQL",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
}

HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"HTTP/",
)


def load_capture_packets(file_bytes: bytes, filename: str) -> list:
    """
    Load packets from uploaded PCAP or PCAPNG bytes using Scapy.

    Uses an in-memory BytesIO stream so no temporary capture files remain on disk.
    """
    if not file_bytes:
        raise ValueError("The uploaded capture file is empty.")

    suffix = Path(filename).suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file type '{suffix or 'unknown'}'. "
            "Please upload a .pcap or .pcapng capture file."
        )

    try:
        packets = list(rdpcap(io.BytesIO(file_bytes)))
    except Exception as exc:
        raise ValueError(f"Unable to parse capture file '{filename}': {exc}") from exc

    if not packets:
        raise ValueError(f"Capture file '{filename}' contains zero packets.")

    return packets


def _format_tcp_flags(flags_value) -> str:
    """Convert Scapy TCP flags into a readable hyphenated label."""
    flag_map = [
        ("F", "FIN"),
        ("S", "SYN"),
        ("R", "RST"),
        ("P", "PSH"),
        ("A", "ACK"),
        ("U", "URG"),
    ]
    raw_flags = str(flags_value)
    active = [label for short_code, label in flag_map if short_code in raw_flags]
    return "-".join(active) if active else raw_flags


def _extract_raw_bytes(packet) -> bytes:
    """Safely return raw payload bytes if the packet carries a Raw layer."""
    if packet.haslayer(Raw):
        return bytes(packet[Raw].load)
    return b""


def _looks_like_http(payload: bytes) -> bool:
    """Check whether a TCP payload begins with an HTTP request or response line."""
    return any(payload.startswith(prefix) for prefix in HTTP_METHODS)


def _looks_like_tls(payload: bytes) -> bool:
    """
    Check for a TLS record header (ContentType 0x14-0x17 followed by TLS 1.x version bytes).
    """
    if len(payload) < 3:
        return False
    return payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0x03


def _summarize_http_payload(payload: bytes) -> str:
    """Extract the first status/request line from plaintext HTTP traffic."""
    if not payload:
        return ""
    first_line = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
    decoded = first_line.decode("utf-8", errors="replace").strip()
    return decoded[:90]


def _classify_packet(packet) -> dict:
    """
    Inspect a single Scapy packet and extract network, transport, and application fields.
    """
    src_ip = "N/A"
    dst_ip = "N/A"
    ip_version = "L2/Other"

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ip_version = "IPv4"
    elif packet.haslayer(IPv6):
        ipv6_layer = packet[IPv6]
        src_ip = ipv6_layer.src
        dst_ip = ipv6_layer.dst
        ip_version = "IPv6"
    elif packet.haslayer(ARP):
        arp_layer = packet[ARP]
        src_ip = arp_layer.psrc
        dst_ip = arp_layer.pdst
        ip_version = "ARP"

    src_port = None
    dst_port = None
    transport_protocol = "Other"
    app_protocol = "Other"
    tcp_flags = ""
    dns_query = ""
    info = "Non-IP or link-layer frame"

    payload = _extract_raw_bytes(packet)

    # Check DNS first because DNS can travel over either UDP or TCP port 53.
    if packet.haslayer(DNS):
        dns_layer = packet[DNS]
        if packet.haslayer(UDP):
            transport_protocol = "UDP"
            src_port = int(packet[UDP].sport)
            dst_port = int(packet[UDP].dport)
        elif packet.haslayer(TCP):
            transport_protocol = "TCP"
            src_port = int(packet[TCP].sport)
            dst_port = int(packet[TCP].dport)
        app_protocol = "DNS"
        if packet.haslayer(DNSQR) and packet[DNSQR].qname:
            dns_query = packet[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
        direction_tag = "Response" if dns_layer.qr == 1 else "Query"
        info = f"DNS {direction_tag}: {dns_query}" if dns_query else f"DNS {direction_tag}"

    elif packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        transport_protocol = "TCP"
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        tcp_flags = _format_tcp_flags(tcp_layer.flags)

        if 443 in (src_port, dst_port) or 8443 in (src_port, dst_port) or _looks_like_tls(payload):
            app_protocol = "HTTPS"
            if payload.startswith(b"\x16\x03"):
                info = f"HTTPS TLS Handshake ({tcp_flags})"
            elif payload:
                info = f"HTTPS Encrypted Application Data ({len(payload)} B)"
            else:
                info = f"HTTPS Control [{tcp_flags}] ({src_port} -> {dst_port})"

        elif 80 in (src_port, dst_port) or 8080 in (src_port, dst_port) or _looks_like_http(payload):
            app_protocol = "HTTP"
            http_line = _summarize_http_payload(payload)
            if http_line:
                info = f"HTTP {http_line}"
            else:
                info = f"HTTP Control [{tcp_flags}] ({src_port} -> {dst_port})"

        elif 53 in (src_port, dst_port):
            app_protocol = "DNS"
            info = f"DNS over TCP [{tcp_flags}]"

        else:
            app_protocol = "TCP"
            service = WELL_KNOWN_SERVICES.get(dst_port) or WELL_KNOWN_SERVICES.get(src_port)
            service_label = f" ({service})" if service else ""
            info = f"TCP{service_label} [{tcp_flags}] {src_port} -> {dst_port}"

    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        transport_protocol = "UDP"
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)

        if 53 in (src_port, dst_port):
            app_protocol = "DNS"
            info = f"DNS over UDP ({src_port} -> {dst_port})"
        elif 443 in (src_port, dst_port):
            app_protocol = "HTTPS"
            info = f"UDP/443 Encrypted Datagram ({src_port} -> {dst_port})"
        else:
            app_protocol = "UDP"
            service = WELL_KNOWN_SERVICES.get(dst_port) or WELL_KNOWN_SERVICES.get(src_port)
            service_label = f" ({service})" if service else ""
            info = f"UDP{service_label} {src_port} -> {dst_port} ({len(payload)} B payload)"

    elif packet.haslayer(ICMP):
        icmp_layer = packet[ICMP]
        transport_protocol = "ICMP"
        app_protocol = "ICMP"
        icmp_type = int(icmp_layer.type)
        icmp_labels = {
            0: "Echo Reply",
            3: "Destination Unreachable",
            8: "Echo Request",
            11: "Time Exceeded",
        }
        icmp_desc = icmp_labels.get(icmp_type, f"Type {icmp_type} Code {icmp_layer.code}")
        info = f"ICMP {icmp_desc}"

    elif ip_version == "IPv6" and getattr(packet[IPv6], "nh", None) == 58:
        transport_protocol = "ICMP"
        app_protocol = "ICMP"
        info = "ICMPv6 Control Message"

    elif packet.haslayer(ARP):
        arp_layer = packet[ARP]
        transport_protocol = "ARP"
        app_protocol = "ARP"
        op_label = "Request" if arp_layer.op == 1 else "Reply"
        info = f"ARP {op_label}: {arp_layer.psrc} -> {arp_layer.pdst}"

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ip_version": ip_version,
        "src_port": src_port,
        "dst_port": dst_port,
        "transport_protocol": transport_protocol,
        "app_protocol": app_protocol,
        "tcp_flags": tcp_flags,
        "dns_query": dns_query,
        "info": info,
    }


def extract_packet_records(packets: Iterable) -> pd.DataFrame:
    """
    Convert a sequence of Scapy packets into a structured Pandas DataFrame.
    """
    packet_list = list(packets)
    if not packet_list:
        return pd.DataFrame()

    base_timestamp = float(packet_list[0].time)
    records = []

    for index, pkt in enumerate(packet_list, start=1):
        pkt_time = float(pkt.time)
        utc_str = datetime.fromtimestamp(pkt_time, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S.%f"
        )[:-3]
        details = _classify_packet(pkt)

        records.append(
            {
                "packet_no": index,
                "timestamp": pkt_time,
                "timestamp_utc": utc_str,
                "relative_time_s": round(max(0.0, pkt_time - base_timestamp), 4),
                "src_ip": details["src_ip"],
                "dst_ip": details["dst_ip"],
                "ip_version": details["ip_version"],
                "src_port": details["src_port"],
                "dst_port": details["dst_port"],
                "transport_protocol": details["transport_protocol"],
                "app_protocol": details["app_protocol"],
                "packet_size": int(len(pkt)),
                "tcp_flags": details["tcp_flags"],
                "dns_query": details["dns_query"],
                "info": details["info"],
            }
        )

    df = pd.DataFrame(records)
    # Keep port columns nullable integer so missing ports remain NaN cleanly.
    df["src_port"] = df["src_port"].astype("Int64")
    df["dst_port"] = df["dst_port"].astype("Int64")
    return df


def compute_capture_summary(df: pd.DataFrame) -> dict:
    """Calculate top-level traffic KPIs and timing metadata from packet records."""
    if df.empty:
        return {
            "total_packets": 0,
            "total_bytes": 0,
            "capture_duration_s": 0.0,
            "avg_packet_size": 0.0,
            "min_packet_size": 0,
            "max_packet_size": 0,
            "median_packet_size": 0.0,
            "std_packet_size": 0.0,
            "unique_src_ips": 0,
            "unique_dst_ips": 0,
            "unique_endpoints": 0,
            "packets_per_second": 0.0,
            "bytes_per_second": 0.0,
            "protocol_counts": {},
            "start_time_utc": "N/A",
            "end_time_utc": "N/A",
        }

    total_packets = int(len(df))
    total_bytes = int(df["packet_size"].sum())
    duration_s = float(df["timestamp"].max() - df["timestamp"].min())

    valid_src = set(df.loc[df["src_ip"] != "N/A", "src_ip"].unique())
    valid_dst = set(df.loc[df["dst_ip"] != "N/A", "dst_ip"].unique())
    all_endpoints = valid_src | valid_dst

    pps = (total_packets / duration_s) if duration_s > 0 else float(total_packets)
    bps = (total_bytes / duration_s) if duration_s > 0 else float(total_bytes)

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "capture_duration_s": round(duration_s, 3),
        "avg_packet_size": round(float(df["packet_size"].mean()), 2),
        "min_packet_size": int(df["packet_size"].min()),
        "max_packet_size": int(df["packet_size"].max()),
        "median_packet_size": round(float(df["packet_size"].median()), 2),
        "std_packet_size": round(float(df["packet_size"].std(ddof=0)), 2),
        "unique_src_ips": len(valid_src),
        "unique_dst_ips": len(valid_dst),
        "unique_endpoints": len(all_endpoints),
        "packets_per_second": round(pps, 2),
        "bytes_per_second": round(bps, 2),
        "protocol_counts": df["app_protocol"].value_counts().to_dict(),
        "start_time_utc": str(df["timestamp_utc"].iloc[0]),
        "end_time_utc": str(df["timestamp_utc"].iloc[-1]),
    }


def compute_protocol_stats(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate packet count, byte volume, share percentages, and size metrics per protocol."""
    if df.empty:
        return pd.DataFrame(
            columns=[
                "protocol",
                "packet_count",
                "packet_share_pct",
                "total_bytes",
                "byte_share_pct",
                "avg_size_bytes",
                "min_size_bytes",
                "max_size_bytes",
            ]
        )

    total_packets = len(df)
    total_bytes = max(1, int(df["packet_size"].sum()))

    grouped = (
        df.groupby("app_protocol", as_index=False)
        .agg(
            packet_count=("packet_no", "count"),
            total_bytes=("packet_size", "sum"),
            avg_size_bytes=("packet_size", "mean"),
            min_size_bytes=("packet_size", "min"),
            max_size_bytes=("packet_size", "max"),
        )
        .rename(columns={"app_protocol": "protocol"})
        .sort_values(by="packet_count", ascending=False)
        .reset_index(drop=True)
    )

    grouped["packet_share_pct"] = (grouped["packet_count"] / total_packets * 100).round(2)
    grouped["byte_share_pct"] = (grouped["total_bytes"] / total_bytes * 100).round(2)
    grouped["avg_size_bytes"] = grouped["avg_size_bytes"].round(2)

    return grouped[
        [
            "protocol",
            "packet_count",
            "packet_share_pct",
            "total_bytes",
            "byte_share_pct",
            "avg_size_bytes",
            "min_size_bytes",
            "max_size_bytes",
        ]
    ]


def compute_ip_activity(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Compute separate statistics for top source IPs and top destination IPs.
    """
    empty_src = pd.DataFrame(
        columns=["ip_address", "packets_sent", "bytes_sent", "unique_destinations", "protocols_used"]
    )
    empty_dst = pd.DataFrame(
        columns=["ip_address", "packets_received", "bytes_received", "unique_sources", "protocols_used"]
    )

    ip_df = df[(df["src_ip"] != "N/A") & (df["dst_ip"] != "N/A")]
    if ip_df.empty:
        return empty_src, empty_dst

    src_stats = (
        ip_df.groupby("src_ip", as_index=False)
        .agg(
            packets_sent=("packet_no", "count"),
            bytes_sent=("packet_size", "sum"),
            unique_destinations=("dst_ip", "nunique"),
            protocols_used=("app_protocol", lambda vals: ", ".join(sorted(set(vals)))),
        )
        .rename(columns={"src_ip": "ip_address"})
        .sort_values(by="packets_sent", ascending=False)
        .reset_index(drop=True)
    )

    dst_stats = (
        ip_df.groupby("dst_ip", as_index=False)
        .agg(
            packets_received=("packet_no", "count"),
            bytes_received=("packet_size", "sum"),
            unique_sources=("src_ip", "nunique"),
            protocols_used=("app_protocol", lambda vals: ", ".join(sorted(set(vals)))),
        )
        .rename(columns={"dst_ip": "ip_address"})
        .sort_values(by="packets_received", ascending=False)
        .reset_index(drop=True)
    )

    return src_stats, dst_stats


def compute_endpoint_pairs(df: pd.DataFrame) -> pd.DataFrame:
    """
    Summarize bidirectional-aware communication pairs (source IP -> destination IP).
    """
    ip_df = df[(df["src_ip"] != "N/A") & (df["dst_ip"] != "N/A")]
    if ip_df.empty:
        return pd.DataFrame(
            columns=[
                "src_ip",
                "dst_ip",
                "packet_count",
                "total_bytes",
                "avg_packet_size",
                "protocols",
                "dst_ports",
            ]
        )

    def _format_ports(port_series: pd.Series) -> str:
        ports = sorted({int(p) for p in port_series.dropna().tolist()})
        if not ports:
            return "-"
        preview = ", ".join(str(p) for p in ports[:5])
        return f"{preview} (+{len(ports) - 5})" if len(ports) > 5 else preview

    pairs = (
        ip_df.groupby(["src_ip", "dst_ip"], as_index=False)
        .agg(
            packet_count=("packet_no", "count"),
            total_bytes=("packet_size", "sum"),
            avg_packet_size=("packet_size", "mean"),
            protocols=("app_protocol", lambda vals: ", ".join(sorted(set(vals)))),
            dst_ports=("dst_port", _format_ports),
        )
        .sort_values(by=["packet_count", "total_bytes"], ascending=False)
        .reset_index(drop=True)
    )
    pairs["avg_packet_size"] = pairs["avg_packet_size"].round(2)
    return pairs


def compute_port_activity(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate traffic volume by destination port and known service name."""
    port_df = df.dropna(subset=["dst_port"]).copy()
    if port_df.empty:
        return pd.DataFrame(columns=["dst_port", "service", "packet_count", "total_bytes", "protocols"])

    port_df["dst_port"] = port_df["dst_port"].astype(int)
    grouped = (
        port_df.groupby("dst_port", as_index=False)
        .agg(
            packet_count=("packet_no", "count"),
            total_bytes=("packet_size", "sum"),
            protocols=("app_protocol", lambda vals: ", ".join(sorted(set(vals)))),
        )
        .sort_values(by="packet_count", ascending=False)
        .reset_index(drop=True)
    )
    grouped["service"] = grouped["dst_port"].map(lambda p: WELL_KNOWN_SERVICES.get(p, "Unassigned/Ephemeral"))
    return grouped[["dst_port", "service", "packet_count", "total_bytes", "protocols"]]


def compute_dns_queries(df: pd.DataFrame) -> pd.DataFrame:
    """Summarize unique DNS domain queries observed in the capture."""
    dns_df = df[df["dns_query"].astype(str).str.len() > 0]
    if dns_df.empty:
        return pd.DataFrame(columns=["dns_query", "packet_count", "requesting_ips"])

    return (
        dns_df.groupby("dns_query", as_index=False)
        .agg(
            packet_count=("packet_no", "count"),
            requesting_ips=("src_ip", lambda vals: ", ".join(sorted(set(vals)))),
        )
        .sort_values(by="packet_count", ascending=False)
        .reset_index(drop=True)
    )


def compute_time_series(df: pd.DataFrame, bucket_seconds: int = 1) -> pd.DataFrame:
    """
    Group packets into fixed-width relative time buckets for timeline charting.
    """
    if df.empty:
        return pd.DataFrame(columns=["time_bucket_s", "app_protocol", "packet_count", "total_bytes"])

    step = max(1, int(bucket_seconds))
    temp = df[["relative_time_s", "app_protocol", "packet_no", "packet_size"]].copy()
    temp["time_bucket_s"] = (temp["relative_time_s"] // step) * step

    return (
        temp.groupby(["time_bucket_s", "app_protocol"], as_index=False)
        .agg(packet_count=("packet_no", "count"), total_bytes=("packet_size", "sum"))
        .sort_values(by="time_bucket_s")
        .reset_index(drop=True)
    )


def filter_packets(
    df: pd.DataFrame,
    protocols: list[str] | None = None,
    src_ip: str = "",
    dst_ip: str = "",
    port_query: str = "",
    search_text: str = "",
    min_size: int | None = None,
    max_size: int | None = None,
) -> pd.DataFrame:
    """
    Filter packet records by protocol, source/destination IP, port, packet size, and text query.
    """
    if df.empty:
        return df.copy()

    mask = pd.Series(True, index=df.index)

    if protocols:
        mask &= df["app_protocol"].isin(protocols)

    src_ip_clean = src_ip.strip().lower()
    if src_ip_clean:
        mask &= df["src_ip"].str.lower().str.contains(src_ip_clean, regex=False, na=False)

    dst_ip_clean = dst_ip.strip().lower()
    if dst_ip_clean:
        mask &= df["dst_ip"].str.lower().str.contains(dst_ip_clean, regex=False, na=False)

    port_clean = port_query.strip()
    if port_clean:
        src_port_str = df["src_port"].astype(str)
        dst_port_str = df["dst_port"].astype(str)
        mask &= (src_port_str == port_clean) | (dst_port_str == port_clean)

    if min_size is not None:
        mask &= df["packet_size"] >= int(min_size)

    if max_size is not None:
        mask &= df["packet_size"] <= int(max_size)

    query_clean = search_text.strip().lower()
    if query_clean:
        combined = (
            df["src_ip"].astype(str)
            + " "
            + df["dst_ip"].astype(str)
            + " "
            + df["app_protocol"].astype(str)
            + " "
            + df["tcp_flags"].astype(str)
            + " "
            + df["dns_query"].astype(str)
            + " "
            + df["info"].astype(str)
        ).str.lower()
        mask &= combined.str.contains(query_clean, regex=False, na=False)

    return df.loc[mask].reset_index(drop=True)


def detect_notable_observations(df: pd.DataFrame) -> list[dict]:
    """
    Compute deterministic, rule-based observations strictly from observed packet counts.
    """
    if df.empty:
        return []

    observations = []
    total_packets = len(df)

    # 1. Check for plaintext HTTP traffic.
    http_count = int((df["app_protocol"] == "HTTP").sum())
    if http_count > 0:
        pct = round(http_count / total_packets * 100, 1)
        observations.append(
            {
                "category": "Protocol Security",
                "severity": "Medium",
                "finding": f"Plaintext HTTP traffic observed: {http_count} packets ({pct}% of capture).",
            }
        )

    # 2. Check for TCP RST packets (refused connections or abrupt resets).
    rst_count = int(df["tcp_flags"].str.contains("RST", na=False).sum())
    if rst_count > 0:
        observations.append(
            {
                "category": "Transport Health",
                "severity": "Low",
                "finding": f"TCP reset (RST) flags recorded in {rst_count} packet(s), indicating closed ports or terminated sessions.",
            }
        )

    # 3. Check for high SYN-only proportion relative to SYN-ACK replies.
    syn_only = int((df["tcp_flags"] == "SYN").sum())
    syn_ack = int((df["tcp_flags"] == "SYN-ACK").sum())
    if syn_only >= 5 and syn_only > (syn_ack * 2):
        observations.append(
            {
                "category": "Connection Pattern",
                "severity": "Medium",
                "finding": f"Unanswered connection attempts detected: {syn_only} TCP SYN packets versus {syn_ack} SYN-ACK replies.",
            }
        )

    # 4. Check for large payloads near Ethernet MTU (>1400 bytes).
    large_packets = int((df["packet_size"] >= 1400).sum())
    if large_packets > 0:
        observations.append(
            {
                "category": "Payload Volume",
                "severity": "Info",
                "finding": f"{large_packets} large packet(s) (>= 1400 bytes) observed, typical of bulk data transfer.",
            }
        )

    # 5. Check endpoint concentration.
    src_stats, _ = compute_ip_activity(df)
    if not src_stats.empty:
        top_src = src_stats.iloc[0]
        top_share = round(int(top_src["packets_sent"]) / total_packets * 100, 1)
        if top_share >= 50.0 and total_packets >= 10:
            observations.append(
                {
                    "category": "Traffic Concentration",
                    "severity": "Info",
                    "finding": f"Single source {top_src['ip_address']} generated {top_share}% ({int(top_src['packets_sent'])}) of captured packets.",
                }
            )

    if not observations:
        observations.append(
            {
                "category": "Baseline Check",
                "severity": "Info",
                "finding": "No plaintext HTTP spikes, excessive TCP resets, or unanswered SYN imbalances exceeded rule thresholds.",
            }
        )

    return observations
