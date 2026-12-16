"""
generate_lab_dataset.py
Generates an authorized synthetic lab dataset in both .pcap and .pcapng formats
using Scapy so the dashboard can be tested offline without capturing external traffic.

All IP addresses follow RFC 1918 private ranges and RFC 5737 documentation ranges:
- Lab workstations: 192.168.50.10, 192.168.50.14, 192.168.50.22
- Lab servers/gateway: 192.168.50.1 (gateway), 10.20.30.5 (DNS), 10.20.30.20 (Web),
  10.20.30.25 (App/SSH), 203.0.113.44 (Simulated external HTTPS endpoint)
"""

from pathlib import Path
from scapy.all import (
    DNS,
    DNSQR,
    DNSRR,
    Ether,
    ICMP,
    IP,
    Raw,
    TCP,
    UDP,
    wrpcap,
    wrpcapng,
)


BASE_EPOCH = 1765785600.0  # Fixed UTC timestamp for reproducible lab traces


def build_lab_packets() -> list:
    """Create a realistic sequence of authorized lab packets covering 6 protocols."""
    packets = []
    t = BASE_EPOCH

    def add_pkt(pkt, delta: float = 0.25):
        nonlocal t
        t += delta
        pkt.time = t
        packets.append(pkt)

    ws1 = "192.168.50.10"
    ws2 = "192.168.50.14"
    ws3 = "192.168.50.22"
    gw = "192.168.50.1"
    dns_srv = "10.20.30.5"
    web_srv = "10.20.30.20"
    app_srv = "10.20.30.25"
    ext_https = "203.0.113.44"

    # 1. ICMP reachability checks (ping)
    for seq in range(1, 5):
        add_pkt(
            Ether() / IP(src=ws1, dst=gw) / ICMP(type=8, id=1001, seq=seq) / Raw(b"lab-ping-check"),
            0.35,
        )
        add_pkt(
            Ether() / IP(src=gw, dst=ws1) / ICMP(type=0, id=1001, seq=seq) / Raw(b"lab-ping-check"),
            0.05,
        )

    # 2. DNS lookups for internal lab services and example.net
    domains = [
        ("intranet.lab.local", web_srv, ws1, 101),
        ("api.lab.local", app_srv, ws2, 102),
        ("portal.example.net", ext_https, ws1, 103),
        ("telemetry.lab.local", app_srv, ws3, 104),
    ]
    for idx, (domain, resolved_ip, client_ip, tx_id) in enumerate(domains):
        sport = 51000 + idx
        add_pkt(
            Ether()
            / IP(src=client_ip, dst=dns_srv)
            / UDP(sport=sport, dport=53)
            / DNS(id=tx_id, rd=1, qd=DNSQR(qname=domain)),
            0.40,
        )
        add_pkt(
            Ether()
            / IP(src=dns_srv, dst=client_ip)
            / UDP(sport=53, dport=sport)
            / DNS(
                id=tx_id,
                qr=1,
                aa=1,
                rd=1,
                qd=DNSQR(qname=domain),
                an=DNSRR(rrname=domain, ttl=300, rdata=resolved_ip),
            ),
            0.06,
        )

    # 3. HTTP plaintext session (GET /dashboard and POST /submit on port 80)
    http_client_port = 52410
    add_pkt(Ether() / IP(src=ws1, dst=web_srv) / TCP(sport=http_client_port, dport=80, flags="S", seq=1000), 0.30)
    add_pkt(Ether() / IP(src=web_srv, dst=ws1) / TCP(sport=80, dport=http_client_port, flags="SA", seq=2000, ack=1001), 0.04)
    add_pkt(Ether() / IP(src=ws1, dst=web_srv) / TCP(sport=http_client_port, dport=80, flags="A", seq=1001, ack=2001), 0.03)

    http_get = b"GET /status HTTP/1.1\r\nHost: intranet.lab.local\r\nUser-Agent: LabClient/1.0\r\n\r\n"
    add_pkt(
        Ether()
        / IP(src=ws1, dst=web_srv)
        / TCP(sport=http_client_port, dport=80, flags="PA", seq=1001, ack=2001)
        / Raw(http_get),
        0.18,
    )
    http_ok = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 512\r\n\r\n"
        + b"<html><body>Lab Service Healthy</body></html>"
        + (b"A" * 420)
    )
    add_pkt(
        Ether()
        / IP(src=web_srv, dst=ws1)
        / TCP(sport=80, dport=http_client_port, flags="PA", seq=2001, ack=1001 + len(http_get))
        / Raw(http_ok),
        0.12,
    )
    add_pkt(Ether() / IP(src=ws1, dst=web_srv) / TCP(sport=http_client_port, dport=80, flags="FA", seq=1085, ack=2520), 0.20)
    add_pkt(Ether() / IP(src=web_srv, dst=ws1) / TCP(sport=80, dport=http_client_port, flags="FA", seq=2520, ack=1086), 0.04)

    # 4. HTTPS / TLS encrypted sessions on port 443
    tls_client_hello = b"\x16\x03\x01\x00\x45" + (b"\x01" * 68)
    tls_server_hello = b"\x16\x03\x03\x00\x50" + (b"\x02" * 80)

    for session_idx, (client_ip, server_ip, cport) in enumerate(
        [(ws1, ext_https, 53100), (ws2, ext_https, 53104), (ws3, web_srv, 53108)]
    ):
        add_pkt(Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=cport, dport=443, flags="S", seq=3000), 0.50)
        add_pkt(Ether() / IP(src=server_ip, dst=client_ip) / TCP(sport=443, dport=cport, flags="SA", seq=4000, ack=3001), 0.05)
        add_pkt(Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=cport, dport=443, flags="A", seq=3001, ack=4001), 0.03)
        add_pkt(
            Ether()
            / IP(src=client_ip, dst=server_ip)
            / TCP(sport=cport, dport=443, flags="PA", seq=3001, ack=4001)
            / Raw(tls_client_hello),
            0.15,
        )
        add_pkt(
            Ether()
            / IP(src=server_ip, dst=client_ip)
            / TCP(sport=443, dport=cport, flags="PA", seq=4001, ack=3074)
            / Raw(tls_server_hello),
            0.14,
        )
        # Simulated encrypted application data chunks (varied sizes including large MTU frames)
        for chunk in range(4 + session_idx):
            payload_len = 320 + (chunk * 260)
            tls_app_data = b"\x17\x03\x03\x04\x00" + (b"\xaa" * payload_len)
            add_pkt(
                Ether()
                / IP(src=server_ip, dst=client_ip)
                / TCP(sport=443, dport=cport, flags="PA", seq=4100 + chunk * 500, ack=3200)
                / Raw(tls_app_data),
                0.35,
            )
            add_pkt(
                Ether()
                / IP(src=client_ip, dst=server_ip)
                / TCP(sport=cport, dport=443, flags="A", seq=3200, ack=4600 + chunk * 500),
                0.08,
            )
        add_pkt(Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=cport, dport=443, flags="FA", seq=3200, ack=6000), 0.25)

    # 5. UDP telemetry and NTP synchronization traffic
    for idx in range(8):
        add_pkt(
            Ether()
            / IP(src=ws2, dst=app_srv)
            / UDP(sport=49200 + idx, dport=5140)
            / Raw(f"LAB_TELEMETRY seq={idx} status=ok cpu=24%".encode()),
            0.65,
        )
    for client_ip in (ws1, ws2, ws3):
        add_pkt(
            Ether() / IP(src=client_ip, dst=dns_srv) / UDP(sport=123, dport=123) / Raw(b"\x1b" + b"\x00" * 47),
            0.45,
        )
        add_pkt(
            Ether() / IP(src=dns_srv, dst=client_ip) / UDP(sport=123, dport=123) / Raw(b"\x1c" + b"\x00" * 47),
            0.05,
        )

    # 6. TCP administrative SSH traffic (port 22) and closed-port RST events (port 8080)
    add_pkt(Ether() / IP(src=ws2, dst=app_srv) / TCP(sport=54200, dport=22, flags="S", seq=7000), 0.40)
    add_pkt(Ether() / IP(src=app_srv, dst=ws2) / TCP(sport=22, dport=54200, flags="SA", seq=8000, ack=7001), 0.04)
    add_pkt(
        Ether()
        / IP(src=ws2, dst=app_srv)
        / TCP(sport=54200, dport=22, flags="PA", seq=7001, ack=8001)
        / Raw(b"SSH-2.0-OpenSSH_Lab\r\n"),
        0.15,
    )
    add_pkt(
        Ether()
        / IP(src=app_srv, dst=ws2)
        / TCP(sport=22, dport=54200, flags="PA", seq=8001, ack=7022)
        / Raw(b"SSH-2.0-OpenSSH_Server\r\n"),
        0.10,
    )

    # Connection attempts to closed port 8080 receiving TCP RST-ACK
    for probe_port in (55001, 55002, 55003):
        add_pkt(Ether() / IP(src=ws3, dst=app_srv) / TCP(sport=probe_port, dport=8080, flags="S", seq=9000), 0.55)
        add_pkt(Ether() / IP(src=app_srv, dst=ws3) / TCP(sport=8080, dport=probe_port, flags="RA", seq=0, ack=9001), 0.03)

    return packets


def main() -> None:
    output_dir = Path(__file__).resolve().parent
    packets = build_lab_packets()

    pcap_path = output_dir / "authorized_lab_traffic.pcap"
    pcapng_path = output_dir / "authorized_lab_traffic.pcapng"

    wrpcap(str(pcap_path), packets)
    wrpcapng(str(pcapng_path), packets)
    print(f"Generated {len(packets)} lab packets -> {pcap_path.name} and {pcapng_path.name}")


if __name__ == "__main__":
    main()
