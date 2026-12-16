"""Тесты по зафиксированным pcap/pcapng-фикстурам (backend/testdata/pcap/).

В отличие от test_pcap.py, здесь не генерируются пакеты на лету - тесты
парсят те же файлы, что открывает Wireshark. Если фикс-тура поменялась,
падает тест, а не молча меняются ожидания детекторов.
"""
from io import BytesIO
import json
from pathlib import Path
from statistics import median
from zipfile import ZipFile

from fastapi.testclient import TestClient

from app.main import app
from app.parsers.pcapfile import parse_pcap_file

client = TestClient(app)

FIXTURES = Path(__file__).resolve().parent.parent / "testdata" / "pcap"
DEMO_006 = Path(__file__).resolve().parent.parent / "testdata" / "demo-case_006-pcap"


def conn_gaps_to(events, dst_ip):
    """Медиана интервалов (сек) между conn-событиями к одному назначению."""
    times = sorted(float(e.timestamp) for e in events if e.dst_ip == dst_ip)
    return [b - a for a, b in zip(times, times[1:])]


def test_beacon_fixture():
    conn, dns = parse_pcap_file(str(FIXTURES / "beacon-60s.pcap"))
    gaps = conn_gaps_to(conn, "203.0.113.66")

    assert len(gaps) == 23                       # 24 соединения к C2
    assert median(gaps) == 60.0                  # строгое шаг 60 c
    assert max(gaps) - min(gaps) < 0.1           # джиттер почти нулевой - beacon
    assert len(conn) == 29                       # 24 beacon + 5 шумовых потоков
    assert len(dns) == 6                         # шумовой DNS на месте
    beacon_bytes = [e.bytes_sent for e in conn if e.dst_ip == "203.0.113.66"]
    assert min(beacon_bytes) >= 295 and max(beacon_bytes) <= 425


def test_dns_tunnel_fixture():
    conn, dns = parse_pcap_file(str(FIXTURES / "dns-tunnel-txt.pcap"))
    txt = [e for e in dns if e.qtype == "TXT"]
    labels = [e.query.split(".")[0] for e in txt]

    assert len(dns) == 33 and len(txt) == 30     # 30 туннельных + 3 обычных A
    assert all(e.rcode == "NOERROR" for e in txt)
    assert min(len(label) for label in labels) == 28   # длинные base32-метки
    assert all(e.query.endswith("tunnel.evil.net") for e in txt)
    assert len(conn) == 0                        # туннель живёт только по DNS


def test_dga_fixture_pcapng():
    """pcapng (нативный формат Wireshark) парсится тем же PcapReader."""
    conn, dns = parse_pcap_file(str(FIXTURES / "dga-nxdomain.pcapng"))

    assert len(dns) == 40 and len(conn) == 0
    assert {e.rcode for e in dns} == {"NXDOMAIN"}
    assert {e.qtype for e in dns} == {"A"}
    labels = {e.query.split(".")[0] for e in dns}
    assert len(labels) == 40                     # все поддомены уникальны


def test_normal_office_fixture_negative():
    """Контроль на false positive: рваные интервалы и короткие имена."""
    conn, dns = parse_pcap_file(str(FIXTURES / "normal-office.pcap"))

    # крупная группа к 198.51.100.10: интервалы нерегулярные
    gaps = conn_gaps_to(conn, "198.51.100.10")
    assert len(gaps) >= 4
    assert max(gaps) / median(gaps) > 3          # разброс - не beacon

    # длинных DNS-меток нет
    longest = max(len(e.query.split(".")[0]) for e in dns)
    assert longest <= 16
    assert all(e.rcode == "NOERROR" for e in dns)


def test_mixed_fixture():
    conn, dns = parse_pcap_file(str(FIXTURES / "mixed-c2-session.pcap"))

    assert median(conn_gaps_to(conn, "198.51.100.23")) == 45.0
    txt = [e for e in dns if e.qtype == "TXT"]
    assert len(txt) == 12
    assert max(len(e.query.split(".")[0]) for e in txt) == 26
    assert all(e.query.endswith("c2relay.evil.net") for e in txt)


def test_demo_case_006_full_loop():
    """demo-case_006-pcap: ZIP с pcap вместо zeek-логов до скоринга."""
    alert = json.loads((DEMO_006 / "alert.json").read_text())
    ground_truth = json.loads((DEMO_006 / "ground_truth.json").read_text())

    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        archive.writestr("alert.json", json.dumps(alert))
        archive.writestr("ground_truth.json", json.dumps(ground_truth))
        archive.write(DEMO_006 / "mixed-c2-session.pcap", "mixed-c2-session.pcap")

    response = client.post("/cases", content=buf.getvalue(),
                           headers={"Content-Type": "application/zip"})
    assert response.status_code == 201, response.text
    case_id = response.json()["id"]

    case = client.get(f"/cases/{case_id}").json()
    sources = {event["source"] for event in case["events"]}
    assert sources == {"pcap_conn", "pcap_dns"}   # логов zeek нет - только дамп

    by_id = {event["id"]: event for event in case["events"]}
    dns_events = [e for e in case["events"] if e["type"] == "dns" and e["qtype"] == "TXT"]
    conn_events = [e for e in case["events"] if e["type"] == "conn" and e["dst_ip"] == "198.51.100.23"]
    assert len(dns_events) == 12 and len(conn_events) == 10

    # мини-расследование: доказательства на артефакты + поддержанная гипотеза
    evidence_ids = [dns_events[0]["id"], conn_events[0]["id"]]
    made = client.post(f"/cases/{case_id}/evidence", json={
        "description": "TXT-туннель на evil.net и beacon к 198.51.100.23",
        "event_ids": evidence_ids,
    })
    assert made.status_code == 201, made.text
    evidence_id = made.json()["id"]

    hyp = client.post(f"/cases/{case_id}/hypotheses",
                      json={"title": "DNS tunnel + C2 beacon to 198.51.100.23",
                            "description": "Хост 10.0.0.42: TXT-запросы на c2relay.evil.net и beacon каждые 45 c"})
    assert hyp.status_code == 201
    hypothesis_id = hyp.json()["id"]

    link = client.post(f"/cases/{case_id}/hypotheses/{hypothesis_id}/evidence/{evidence_id}")
    assert link.status_code == 201
    status = client.patch(f"/cases/{case_id}/hypotheses/{hypothesis_id}/status",
                          json={"status": "Supported"})
    assert status.status_code == 200

    score = client.post(f"/cases/{case_id}/score")
    assert score.status_code == 200
    body = score.json()
    assert body["verdict_agreed"] is True
    assert body["score"] == 100, body
