"""pcap-ингест: парсер capture.pcap и загрузка кейса с дампом через API.

Дампы генерируются scapy прямо в тесте - бинарные фикс-туры не нужны.
"""
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from fastapi.testclient import TestClient
from scapy.all import DNS, DNSQR, IP, TCP, UDP, wrpcap

from app.main import app
from app.parsers.pcapfile import parse_pcap_file

client = TestClient(app)

BASE_TS = 1728735240.0


def build_capture(path: Path) -> None:
    """3 DNS-транзакции (2 ответа NXDOMAIN, 1 NOERROR) + один TCP-поток."""
    packets = []
    for i in range(3):
        packets.append(IP(src="10.0.0.7", dst="198.51.100.53") / UDP(sport=40000 + i, dport=53) / DNS(
            id=i + 1, rd=1, qr=0,
            qd=DNSQR(qname=f"aaa{i}.evil.net", qtype="TXT"),
        ))
        packets.append(IP(src="198.51.100.53", dst="10.0.0.7") / UDP(sport=53, dport=40000 + i) / DNS(
            id=i + 1, qr=1,
            qd=DNSQR(qname=f"aaa{i}.evil.net", qtype="TXT"),
            rcode=3 if i < 2 else 0,
        ))
    for i in range(3):
        packets.append(IP(src="10.0.0.7", dst="203.0.113.66") / TCP(sport=51000, dport=443, flags="PA") / (b"A" * 100))
    for i, packet in enumerate(packets):
        packet.time = BASE_TS + i * 20  # пакеты с разными временами - поток растянется на ~100s
    wrpcap(str(path), packets)


def test_parse_pcap_file(tmp_path):
    capture = tmp_path / "capture.pcap"
    build_capture(capture)

    conn, dns = parse_pcap_file(str(capture))

    # TCP: 3 пакета одного 5-тюпла = 1 соединение, 300 байт payload, ~80s
    assert len(conn) == 1
    flow = conn[0]
    assert (flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port, flow.proto) == ("10.0.0.7", "203.0.113.66", 51000, 443, "tcp")
    assert flow.service == "https"
    assert flow.bytes_sent == 300
    assert flow.duration is not None and flow.duration > 0
    assert flow.uid == "pcap-conn-1"

    # DNS: 3 транзакции, rcode из ответов, время - от запроса
    assert len(dns) == 3
    assert [d.query for d in dns] == [f"aaa{i}.evil.net" for i in range(3)]
    assert {d.rcode for d in dns} == {"NXDOMAIN", "NOERROR"}
    assert all(d.qtype == "TXT" for d in dns)
    assert all(d.proto == "udp" for d in dns)
    assert dns[0].uid == "pcap-dns-1"
    # rcode у запроса без ответа был бы None; здесь ответы есть у всех
    assert all(d.rcode is not None for d in dns)


def test_upload_case_with_pcap(tmp_path):
    """Кейс = alert.json + capture.pcap: события из дампа попадают в API."""
    capture = tmp_path / "capture.pcap"
    build_capture(capture)

    alert = {
        "timestamp": "1728735300.0",
        "description": "DNS tunneling over TXT queries",
        "severity": 8,
        "src_ip": "10.0.0.7",
        "dst_ip": "198.51.100.53",
    }

    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        archive.writestr("alert.json", __import__("json").dumps(alert))
        archive.write(capture, "capture.pcap")

    response = client.post("/cases", content=buf.getvalue(), headers={"Content-Type": "application/zip"})
    assert response.status_code == 201, response.text
    case_id = response.json()["id"]

    data = client.get(f"/cases/{case_id}").json()
    assert data["status"] == "ready"

    sources = {event["source"] for event in data["events"]}
    assert sources == {"pcap_conn", "pcap_dns"}

    # события отсортированы по времени; dns - от запроса, conn - от первого пакета
    timestamps = [event["timestamp"] for event in data["events"]]
    assert timestamps == sorted(timestamps)

    dns_events = [event for event in data["events"] if event["type"] == "dns"]
    assert len(dns_events) == 3
    assert all(event["id"].startswith("pcap-dns-") for event in dns_events)
    conn_events = [event for event in data["events"] if event["type"] == "conn"]
    assert len(conn_events) == 1
    assert conn_events[0]["bytes"] == 300


def test_pcap_extension_rejected_others():
    """Левое расширение всё ещё отклоняется - whitelist расширен точечно."""
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        archive.writestr("malware.exe", b"MZ")
    response = client.post("/cases", content=buf.getvalue(), headers={"Content-Type": "application/zip"})
    assert response.status_code == 400
