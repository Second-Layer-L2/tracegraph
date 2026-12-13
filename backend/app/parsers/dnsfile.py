import csv  # разбор tab-separated логов dns.log
from pydantic import BaseModel  # базовый класс для моделей pydantic
from typing import Optional  # пометка полей, которых может не быть в логе


# Модель dns-события из dns.log (формат Zeek)
class DnsEvent(BaseModel):
    timestamp: str                 # ts - время события (unix epoch строкой)
    src_ip: str                    # id.orig_h - хост, который спрашивал
    dst_ip: str                    # id.resp_h - DNS-сервер
    proto: str                     # proto - udp/tcp
    query: str                     # query - само доменное имя в запросе
    qtype: Optional[str] = None    # qtype_name - тип запроса (A, TXT, ...)
    rcode: Optional[str] = None    # rcode_name - ответ сервера (NOERROR, NXDOMAIN, ...)
    uid: str                       # uid - идентификатор соединения в логах Zeek


# Парсинг dns.log

# принимает путь к файлу, возвращает список готовых объектов DnsEvent
def parse_dns_log(file_path: str) -> list[DnsEvent]:
    events = []  # сюда складываем успешно разобранные события
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            fieldnames = []  # имена колонок из строки #fields
            data_lines = []  # строки с данными (не комментарии)

            for line in f:
                if line.startswith('#fields'):
                    # отрезаем перенос строки и слово "#fields", остальное - имена колонок
                    fieldnames = line.strip().split('\t')[1:]
                elif not line.startswith('#'):
                    data_lines.append(line)

            reader = csv.DictReader(data_lines, fieldnames=fieldnames, delimiter='\t')
            for row in reader:
                try:
                    # Zeek ставит '-', если значения нет: превращаем его в None
                    events.append(DnsEvent(
                        timestamp=row.get('ts', ''),
                        src_ip=row.get('id.orig_h', ''),
                        dst_ip=row.get('id.resp_h', ''),
                        proto=row.get('proto', ''),
                        query=row.get('query', ''),
                        qtype=row.get('qtype_name') or None,
                        rcode=row.get('rcode_name') or None,
                        uid=row.get('uid', ''),
                    ))
                except Exception:  # битая строка - пропускаем и идём дальше
                    continue

    except Exception as file_error:
        print(f'Ошибка при открытии файла {file_path}: {file_error}')
    return events


if __name__ == "__main__":
    # быстрая проверка: python -m app.parsers.dnsfile из папки backend/
    parsed = parse_dns_log("testdata/demo-case_001/dns.log")
    print(f"Распарсено dns-событий: {len(parsed)}")
    for event in parsed:
        print(event)
