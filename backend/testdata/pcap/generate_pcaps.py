"""Генератор тестовых Wireshark-дампов для TraceGraph.

Все файлы детерминированы: фиксированные времена, размеры payload и имена
доменов задаются индексными формулами, а не random - перегенерация даёт
байт-в-байт тот же результат, и тесты не плывут.

Запуск из папки backend/:
    python testdata/pcap/generate_pcaps.py

Файлы читаются Wireshark (libpcap) и парсером backend/app/parsers/pcapfile.py.
"""
from pathlib import Path  # куда складывать дампы

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, wrpcap  # сборка пакетов
from scapy.utils import PcapNgWriter  # pcapng - нативный формат Wireshark

OUT_DIR = Path(__file__).resolve().parent

BASE_TS = 1728735240.0  # 2024-10-12 09:34:00 UTC - как в демо-кейсах

CLIENT = "10.0.0.42"       # рабочая станция жертвы
RESOLVER = "10.0.0.53"     # внутренний DNS-сервер
C2_IP = "203.0.113.66"     # C2 в сценарии beacon
C2_IP_2 = "198.51.100.23"  # C2 в смешанном сценарии
NOISE_IP = "198.51.100.10" # легитимный HTTPS-шум


def tls_payload(seq: int, size: int) -> bytes:
    """Похожий на TLS application record payload: детерминированные байты."""
    body = bytes(((seq * 13 + j) % 251) + 1 for j in range(max(size - 5, 0)))
    return b"\x17\x03\x03" + len(body).to_bytes(2, "big") + body


def dns_query(txn_id, src, dst, sport, qname, qtype="A"):
    return IP(src=src, dst=dst) / UDP(sport=sport, dport=53) / DNS(
        id=txn_id, rd=1, qr=0, qd=DNSQR(qname=qname, qtype=qtype),
    )


def dns_answer(txn_id, dst, src, sport, qname, qtype="A", rcode=0, rdata=None):
    """Ответ: qr=1, src/dst зеркальны запросу. rdata - для TXT/A-секций."""
    answer = None
    if rcode == 0 and rdata is not None:
        answer = DNSRR(rrname=qname, type=qtype, rdata=rdata)
    return IP(src=src, dst=dst) / UDP(sport=53, dport=sport) / DNS(
        id=txn_id, rd=0, qr=1, qd=DNSQR(qname=qname, qtype=qtype),
        rcode=rcode, an=answer,
    )


def benign_dns(times, names, start_id=100):
    """Обычные A-запросы клиента к резолверу с ответами (шум во всех дампа)."""
    packets = []
    for i, (ts, name) in enumerate(zip(times, names)):
        packets.append(dns_query(start_id + i, CLIENT, RESOLVER, 40000 + i, name))
        packets.append(dns_answer(start_id + i, CLIENT, RESOLVER, 40000 + i,
                                  name, rdata="93.184.216.34"))
        packets[-2].time = BASE_TS + ts
        packets[-1].time = BASE_TS + ts + 0.02
    return packets


def noise_flows(times, size=1200):
    """HTTPS-потоки к NOISE_IP с разными портами источника (не beacon)."""
    packets = []
    for i, ts in enumerate(times):
        pkt = IP(src=CLIENT, dst=NOISE_IP) / TCP(sport=52000 + i, dport=443,
                                                 flags="PA", seq=1000)
        pkt = pkt / tls_payload(i, size)
        pkt.time = BASE_TS + ts
        packets.append(pkt)
    return packets


# ---------------------------------------------------------------- beacon-60s
def build_beacon():
    """C2 beacon: 24 TCP-соединения к 203.0.113.66:443 ровно каждые 60 c.

    Каждое соединение = отдельный 5-тюпл (спорт растёт), payload 300-420 байт.
    Плюс HTTPS-шум с рваными интервалами и обычный DNS - детектор beacon
    должен сработать именно на 203.0.113.66.
    """
    packets = []
    for i in range(24):
        pkt = IP(src=CLIENT, dst=C2_IP) / TCP(sport=51000 + i, dport=443,
                                              flags="PA", seq=1000)
        pkt = pkt / tls_payload(i, 300 + (i % 5) * 30)
        pkt.time = BASE_TS + i * 60.0
        packets.append(pkt)
    packets += noise_flows([3.5, 71.2, 194.8, 487.1, 901.6])
    packets += benign_dns(
        [15.1, 62.4, 171.9, 233.3, 419.7, 887.0],
        ["update.microsoft.com", "portal.office.com", "cdn.jsdelivr.net",
         "www.google.com", "graph.microsoft.com", "api.github.com"],
    )
    wrpcap(str(OUT_DIR / "beacon-60s.pcap"), packets)


# ------------------------------------------------------------ dns-tunnel-txt
def tunnel_label(i: int, length: int) -> str:
    """Детерминированная base32-подобная метка заданной длины.

    64-битное перемножение (константа Кнута) посегментно по 12 символов:
    одной 64-битной последовательности не хватает на 28+ символов, а простой
    линейный шаг по i зацикливается раньше 40 уникальных меток.
    """
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    chars = []
    for chunk in range((length + 11) // 12):
        seed = (i + 1) * 0x9E3779B185EBCA87 ^ (chunk + 1) * 0xC2B2AE3D27D4EB4F
        seed ^= seed >> 29
        for j in range(min(12, length - chunk * 12)):
            chars.append(alphabet[(seed >> (5 * j)) & 31])
    return "".join(chars)


def build_dns_tunnel():
    """DNS-туннель: 30 TXT-запросов с метками по 28 символов на tunnel.evil.net.

    Шаг 10 c, ответы NOERROR с TXT-payload (команды C2). Плюс 3 обычных
    A-запроса на короткие имена - объёмного гейта они не проходят.
    """
    packets = []
    tunnel = "tunnel.evil.net"
    for i in range(30):
        qname = f"{tunnel_label(i, 28)}.{tunnel}"
        ts = BASE_TS + i * 10.0
        query = dns_query(i + 1, CLIENT, RESOLVER, 41000 + i, qname, qtype="TXT")
        query.time = ts
        response = dns_answer(i + 1, CLIENT, RESOLVER, 41000 + i, qname,
                              qtype="TXT", rdata=b"cmd=sync;i=" + str(i).encode())
        response.time = ts + 0.05
        packets += [query, response]
    packets += benign_dns(
        [24.0, 145.5, 277.8],
        ["portal.office.com", "www.google.com", "cdn.jsdelivr.net"],
    )
    wrpcap(str(OUT_DIR / "dns-tunnel-txt.pcap"), packets)


# ------------------------------------------------------------ dga-nxdomain
def build_dga():
    """DGA/скан поддоменов в формате pcapng: 40 A-запросов, все NXDOMAIN.

    Уникальные 12-символьные метки на dga-serv.su, шаг 15 c, ответов без
    секции ответов (rcode=3). Формат pcapng - родной для Wireshark 1.2+.
    """
    packets = []
    for i in range(40):
        qname = f"{tunnel_label(i, 12)}.dga-serv.su"
        ts = BASE_TS + i * 15.0
        query = dns_query(2000 + i, CLIENT, RESOLVER, 42000 + i, qname)
        query.time = ts
        response = dns_answer(2000 + i, CLIENT, RESOLVER, 42000 + i, qname, rcode=3)
        response.time = ts + 0.04
        packets += [query, response]

    writer = PcapNgWriter(str(OUT_DIR / "dga-nxdomain.pcapng"))
    for pkt in packets:
        writer.write(pkt)
    writer.close()


# ------------------------------------------------------------ normal-office
def build_normal_office():
    """Легитимный офисный трафик: рваные интервалы, короткие имена, без C2.

    Контрольный дамп: ни beacon, ни туннель, ни DGA не должны сработать.
    Группа к 140.82.121.4 имеет интервалы 41/56/253/850 c - MAD отсекает её,
    вторая группа короче 5 соединений.
    """
    packets = noise_flows([0.0, 41.3, 97.6, 350.2, 1200.5], size=1400)
    packets += noise_flows([12.7, 500.1, 705.9], size=260)
    # разные назначения - групп нет вовсе
    for i, ts in enumerate([30.2, 240.8, 640.4]):
        pkt = IP(src=CLIENT, dst=f"151.101.1.{69 + i}") / TCP(
            sport=53000 + i, dport=443, flags="PA", seq=1000)
        pkt = pkt / tls_payload(i, 900)
        pkt.time = BASE_TS + ts
        packets.append(pkt)
    packets += benign_dns(
        [5.0, 68.3, 132.7, 210.9, 355.1, 512.6, 690.4, 833.2, 977.8, 1090.1,
         1180.6, 1245.3],
        ["www.google.com", "portal.office.com", "mail.google.com",
         "cdn.jsdelivr.net", "www.wikipedia.org", "api.github.com",
         "stack.imgur.com", "graph.microsoft.com", "teams.microsoft.com",
         "www.nytimes.com", "static.reddit.com", "media.github.com"],
    )
    wrpcap(str(OUT_DIR / "normal-office.pcap"), packets)


# -------------------------------------------------------- mixed-c2-session
def build_mixed():
    """Смешанная сессия для demo-case_006: DNS-туннель + beacon 45 c + шум.

    12 TXT-запросов (метки 26 символов) на c2relay.evil.net каждые 15 c,
    10 beacon-соединений к 198.51.100.23:443 каждые 45 c.
    """
    packets = []
    tunnel = "c2relay.evil.net"
    for i in range(12):
        qname = f"{tunnel_label(i, 26)}.{tunnel}"
        ts = BASE_TS + i * 15.0
        query = dns_query(3000 + i, CLIENT, RESOLVER, 43000 + i, qname, qtype="TXT")
        query.time = ts
        response = dns_answer(3000 + i, CLIENT, RESOLVER, 43000 + i, qname,
                              qtype="TXT", rdata=b"task=" + str(i).encode())
        response.time = ts + 0.05
        packets += [query, response]

    for i in range(10):
        pkt = IP(src=CLIENT, dst=C2_IP_2) / TCP(sport=54000 + i, dport=443,
                                                flags="PA", seq=1000)
        pkt = pkt / tls_payload(i, 380 + (i % 4) * 40)
        pkt.time = BASE_TS + i * 45.0
        packets.append(pkt)

    packets += noise_flows([22.5, 310.7, 522.3], size=1100)
    packets += benign_dns(
        [40.2, 180.9, 365.4, 540.8],
        ["www.google.com", "cdn.jsdelivr.net", "portal.office.com",
         "www.wikipedia.org"],
    )
    wrpcap(str(OUT_DIR / "mixed-c2-session.pcap"), packets)


if __name__ == "__main__":
    build_beacon()
    build_dns_tunnel()
    build_dga()
    build_normal_office()
    build_mixed()
    for path in sorted(OUT_DIR.glob("*.pcap*")):
        print(f"{path.name}: {path.stat().st_size} bytes")
