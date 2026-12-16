"""Разбор pcap/pcapng-дампов (Wireshark, tcpdump) в события кейса.

Семантика повторяет zeek-логи, чтобы весь остальной конвейер
(граф, скоринг, CLI) работал без изменений:
- TCP/UDP-пакеты агрегируются по 5-тюплу в "соединения" - как conn.log
  (первый пакет = время соединения, payload-байты = bytes_sent);
- DNS-пакеты парсятся в транзакции запрос->ответ - как dns.log
  (время берётся от ЗАПРОСА, rcode прилетает из ответа).
"""
from pydantic import BaseModel  # модели в том же стиле, что и zeek-парсеры
from typing import Optional  # поля, которых может не быть
from scapy.all import PcapReader  # потоковое чтение - дамп не грузится в память целиком
from scapy.layers.dns import DNS, DNSQR  # DNS-заголовок и секция вопросов
from scapy.layers.inet import IP, TCP, UDP  # сетевой и транспортный уровни


# самые частые типы/коды: словарь вместо scapy-хелперов, чтобы ответ
# парсера был детерминированным и предсказуемым в тестах
QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
               15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL",
               3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class PcapConnEvent(BaseModel):
    """Соединение = все пакеты одного 5-тюпла (как запись conn.log)."""
    timestamp: str                 # первый пакет, unix epoch строкой (как в zeek)
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str                     # tcp / udp
    service: Optional[str] = None  # угадываем по порту: dns/https/http
    duration: Optional[float] = None
    bytes_sent: Optional[int] = None
    uid: str


class PcapDnsEvent(BaseModel):
    """DNS-транзакция = запрос + его ответ (как запись dns.log)."""
    timestamp: str                 # время запроса
    src_ip: str
    dst_ip: str
    proto: str
    query: str
    qtype: Optional[str] = None
    rcode: Optional[str] = None    # из ответа; у запроса без ответа None
    uid: str


def _dns_name(raw) -> str:
    # scapy отдаёт qname как bytes с точкой на конце: b"evil.net." -> "evil.net"
    if isinstance(raw, (bytes, bytearray)):
        return raw.decode("utf-8", errors="replace").rstrip(".")
    return str(raw).rstrip(".")


def parse_pcap_file(file_path: str) -> tuple[list[PcapConnEvent], list[PcapDnsEvent]]:
    flows: dict[tuple, dict] = {}       # (src, sport, dst, dport, proto) -> агрегат
    dns_txns: dict[tuple, dict] = {}    # (dns id, src, dst, sport, dport) -> запрос
    dns_order: list[tuple] = []         # порядок запросов = порядок uid

    with PcapReader(file_path) as packets:
        for packet in packets:
            try:
                if IP not in packet:
                    continue
                ip_layer = packet[IP]
                trans = packet[TCP] if packet.haslayer(TCP) else packet[UDP] if packet.haslayer(UDP) else None
                if trans is None:
                    continue
                proto = "tcp" if isinstance(trans, TCP) else "udp"
                moment = float(packet.time)

                dns = packet[DNS] if packet.haslayer(DNS) else None
                if dns is not None and dns.qd is not None:
                    # DNS-транзакция: запрос открывает запись, ответ закрывает rcode.
                    # Ключ всегда строим в направлении ЗАПРОСА: у ответа src/dst
                    # и порты поменяли местами
                    if dns.qr == 0:
                        key = (int(dns.id), ip_layer.src, ip_layer.dst, int(trans.sport), int(trans.dport))
                        qtype = QTYPE_NAMES.get(int(dns.qd.qtype), str(int(dns.qd.qtype)))
                        dns_txns[key] = {
                            "ts": moment, "proto": proto,
                            "query": _dns_name(dns.qd.qname), "qtype": qtype,
                        }
                        dns_order.append(key)
                    else:
                        key = (int(dns.id), ip_layer.dst, ip_layer.src, int(trans.dport), int(trans.sport))
                        if key in dns_txns:
                            dns_txns[key]["rcode"] = RCODE_NAMES.get(int(dns.rcode), str(int(dns.rcode)))
                    continue

                # обычный поток: один 5-тюпл = одна запись conn.log
                key = (ip_layer.src, int(trans.sport), ip_layer.dst, int(trans.dport), proto)
                payload_len = len(bytes(trans.payload))
                flow = flows.get(key)
                if flow is None:
                    flows[key] = {"ts": moment, "last": moment, "bytes": payload_len}
                else:
                    flow["last"] = max(flow["last"], moment)
                    flow["bytes"] += payload_len

            except Exception:  # битый/неожиданный пакет - пропускаем, как zeek-парсер битые строки
                continue

    conn_events = []
    for seq, (key, flow) in enumerate(sorted(flows.items(), key=lambda kv: kv[1]["ts"]), start=1):
        src, sport, dst, dport, proto = key
        service = {53: "dns", 443: "https", 80: "http", 8080: "http"}.get(dport)
        conn_events.append(PcapConnEvent(
            timestamp=str(flow["ts"]), src_ip=src, dst_ip=dst,
            src_port=sport, dst_port=dport, proto=proto, service=service,
            duration=round(flow["last"] - flow["ts"], 6),
            bytes_sent=flow["bytes"] or None,
            uid=f"pcap-conn-{seq}",
        ))

    dns_events = []
    for seq, key in enumerate(dns_order, start=1):
        txn = dns_txns[key]
        _, src, dst, _, _ = key
        dns_events.append(PcapDnsEvent(
            timestamp=str(txn["ts"]), src_ip=src, dst_ip=dst, proto=txn["proto"],
            query=txn["query"], qtype=txn["qtype"], rcode=txn.get("rcode"),
            uid=f"pcap-dns-{seq}",
        ))

    return conn_events, dns_events


if __name__ == "__main__":
    parsed_conn, parsed_dns = parse_pcap_file("testdata/capture.pcap")
    print(f"conn: {len(parsed_conn)}, dns: {len(parsed_dns)}")
