import json  # ground_truth.json - обычный JSON
import re  # извлечение IP/доменов из текста фактов
from pydantic import BaseModel  # валидация структуры ground truth


# Модель ground_truth.json: что произошло на самом деле
class GroundTruth(BaseModel):
    scenario: str            # имя сценария, например "dns_tunneling_c2"
    verdict: str             # true_positive / false_positive / ...
    facts: list[str]         # проверенные факты расследования


# Парсинг ground_truth.json

# принимает путь к файлу, возвращает GroundTruth или None (файл битый/не тот формат)
def parse_ground_truth_file(file_path: str) -> GroundTruth | None:
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return GroundTruth(**data)
    except Exception:  # нет файла, не JSON, не те поля - считаем ground truth отсутствующим
        return None


# --- извлечение индикаторов из текста факта/гипотезы ---

# 10.0.0.5, 198.51.100.23, ...
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# bad-domain.com, c2-server.evil.net, keepalive.update-cdn.biz, ...
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b")


# возвращает (set IP-адресов, set доменов), найденных в тексте
def extract_entities(text: str) -> tuple[set[str], set[str]]:
    ips = set(IP_RE.findall(text))
    domains = {d.lower() for d in DOMAIN_RE.findall(text) if not IP_RE.fullmatch(d)}
    return ips, domains


# регистрируемый домен - те же последние две метки, что и в graph.ts фронтенда
def registrable_domain(query: str) -> str:
    labels = query.lower().rstrip('.').split('.')
    if len(labels) <= 2:
        return '.'.join(labels)
    return '.'.join(labels[-2:])


if __name__ == "__main__":
    # быстрая проверка: python -m app.parsers.groundtruth из папки backend/
    parsed = parse_ground_truth_file("testdata/demo-case_001/ground_truth.json")
    print(parsed)
    print(extract_entities(parsed.facts[0] if parsed else ""))
