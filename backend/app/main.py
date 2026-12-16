from app.parsers.cborfile import parse_alert_file, parse_conn_log
from app.parsers.dnsfile import parse_dns_log
from app.parsers.groundtruth import extract_entities, parse_ground_truth_file, registrable_domain
from app.parsers.pcapfile import parse_pcap_file
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Path, Request
from fastapi.middleware.cors import CORSMiddleware
from io import BytesIO
from os import getenv
from pathlib import Path as FilePath
from pydantic import BaseModel, Field
from shutil import rmtree
from zipfile import BadZipFile, ZipFile


CASE_UPLOAD_DIR = FilePath(getenv("CASE_UPLOAD_DIR", "/tmp/tracegraph-cases"))
MAX_EXTRACTED_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_BYTES = 12 * 1024 * 1024
# кейсы живут в памяти процесса: без потолка бесконечные POST /cases - это
# прямой memory-DoS (каждый кейс до ~10 МБ событий плюс папка на диске)
MAX_CASES = int(getenv("TRACEGRAPH_MAX_CASES", "200"))

HYPOTHESIS_STATUSES = {"Supported", "Rejected", "Unresolved"}

# дев-сервер Vite по умолчанию; через vite proxy CORS не нужен, но пусть backend
# не мешает и прямым запросам из браузера
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# кейс 1 - встроенная заглушка для проверки живости API
cases = {1: {"id": "1", "status": "done", "alert": None, "events": [], "hypotheses": [], "evidence": [], "ground_truth": None}}


# ---------- помощники для выравнивания ответов с контрактом фронтенда ----------

def iso_timestamp(raw: str) -> str:
    # Zeek пишет время unix epoch строкой ("1728735240.12"), фронт ждёт ISO 8601.
    # Если время уже ISO - возвращаем как есть. OverflowError/OSError ловим тоже:
    # timestamp вида 1e300 из рукотворного лога иначе роняет всю загрузку на 500.
    try:
        moment = datetime.fromtimestamp(float(raw), tz=timezone.utc)
        return moment.isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return raw


def severity_label(value: int) -> str:
    # числовая severity из alert.json -> enum фронтенда
    if value >= 9:
        return "critical"
    if value >= 7:
        return "high"
    if value >= 4:
        return "medium"
    return "low"


def alert_response(case_id: int, alert) -> dict | None:
    # у фронтендовой модели Alert есть id, title и severity-enum
    if alert is None:
        return None

    title = alert.description.split(". ")[0].strip() or "Incident alert"
    if len(title) > 80:
        title = title[:77] + "..."

    return {
        "id": f"alert-{case_id}",
        "title": title,
        "severity": severity_label(alert.severity),
        "timestamp": iso_timestamp(alert.timestamp),
        "src_ip": alert.src_ip,
        "dst_ip": alert.dst_ip,
        "description": alert.description,
    }


def conn_event_response(index: int, event, source: str = "zeek_conn") -> dict:
    # каждое событие обязано иметь id/source/type (контракт CaseEvent во фронтенде),
    # поле bytes_sent переименовано в bytes, время - ISO 8601
    return {
        "id": event.uid or f"conn-{index}",
        "timestamp": iso_timestamp(event.timestamp),
        "source": source,
        "type": "conn",
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "src_port": event.src_port,
        "dst_port": event.dst_port,
        "proto": event.proto,
        "service": event.service,
        "duration": event.duration,
        "bytes": event.bytes_sent,
    }


def dns_event_response(index: int, event, source: str = "zeek_dns") -> dict:
    return {
        "id": event.uid or f"dns-{index}",
        "timestamp": iso_timestamp(event.timestamp),
        "source": source,
        "type": "dns",
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "proto": event.proto,
        "query": event.query,
        "qtype": event.qtype,
        "rcode": event.rcode,
    }


def get_case_or_404(case_id: int) -> dict:
    case = cases.get(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


# ---------- модели запросов ----------

class HypothesisIn(BaseModel):
    # потолки на поля запросов: uvicorn не режет размер JSON-тела, а гипотеза
    # на 50 МБ в памяти - дешёвый способ положить backend
    title: str = Field(max_length=200)
    description: str = Field(default="", max_length=5000)


class StatusIn(BaseModel):
    status: str


class EvidenceIn(BaseModel):
    description: str = Field(default="", max_length=5000)
    event_ids: list[str] = Field(default_factory=list, max_length=500)


# ---------- эндпоинты кейсов ----------

@app.get("/cases/{case_id}", summary="Get a case by ID")
async def get_case_by_id(case_id: int = Path(title="Case ID", gt=0)):

    case = get_case_or_404(case_id)
    # ground truth - эталон скоринга: утекать в GET он не должен, иначе любой
    # читающий кейс видит "ответы" до того, как расследовал их. Скоринг берёт
    # эталон из хранилища, поэтому эндпоинту /score удаление поле не мешает.
    return {key: value for key, value in case.items() if key != "ground_truth"}


@app.get("/cases/{case_id}/status", summary="Get a case's status")
async def get_case_status_by_id(case_id: int = Path(title="Case ID", gt=0)):

    case = get_case_or_404(case_id)
    return {"id": str(case_id), "status": case["status"]}


@app.post("/cases", summary="Upload a case", status_code=201)
async def upload_case(request: Request):

    archive_bytes = bytearray()

    async for chunk in request.stream():
        if len(archive_bytes) + len(chunk) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="ZIP upload is too large")

        archive_bytes.extend(chunk)

    CASE_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    file_names = []

    try:
        if len(cases) >= MAX_CASES:
            raise HTTPException(status_code=429, detail="Too many stored cases")

        case_id = max(cases, default=0) + 1
        case_dir = CASE_UPLOAD_DIR / str(case_id)
        if case_dir.exists():  # остался мусор от прерванной загрузки - id новый, значит папку можно почистить
            rmtree(case_dir)
        case_dir.mkdir()

        try:
            with ZipFile(BytesIO(archive_bytes)) as archive:  # Open the uploaded ZIP directly in memory

                remaining_bytes = MAX_EXTRACTED_BYTES
                for entry in archive.infolist():
                    if entry.is_dir():
                        continue

                    archive_name = entry.filename.replace("\\", "/")
                    name = FilePath(archive_name).name
                    if name in file_names:
                        continue

                    extension = FilePath(archive_name).suffix.lower()
                    if extension not in {".json", ".log", ".pcap", ".pcapng"}:
                        raise HTTPException(status_code=400, detail="Invalid file extension")  # Return 400 when a file has an unsupported extension

                    with archive.open(entry) as source:
                        file_bytes = source.read(remaining_bytes + 1)

                    if len(file_bytes) > remaining_bytes:
                        raise HTTPException(status_code=413, detail="Extracted files are too large")

                    remaining_bytes -= len(file_bytes)

                    with (case_dir / name).open("xb") as target:
                        target.write(file_bytes)

                    file_names.append(name)

            # разбор загруженных файлов в контракт фронтенда
            alert_path = case_dir / "alert.json"
            alert = None
            conn_path = case_dir / "conn.log"
            dns_path = case_dir / "dns.log"

            if alert_path.is_file():
                alert = parse_alert_file(str(alert_path))

            alert_data = alert_response(case_id, alert)

            conn_events = []
            if conn_path.is_file():
                for index, event in enumerate(parse_conn_log(str(conn_path)), start=1):
                    conn_events.append(conn_event_response(index, event))

            dns_events = []
            if dns_path.is_file():
                for index, event in enumerate(parse_dns_log(str(dns_path)), start=1):
                    dns_events.append(dns_event_response(index, event))

            # pcap-дампы (Wireshark) - альтернативный источник conn/dns-событий:
            # соединения агрегируются по 5-тюплу, DNS - по транзакциям запрос->ответ
            pcap_paths = sorted(
                path for path in case_dir.iterdir()
                if path.suffix.lower() in {".pcap", ".pcapng"}
            )
            for pcap_path in pcap_paths:
                pcap_conn, pcap_dns = parse_pcap_file(str(pcap_path))
                for index, event in enumerate(pcap_conn, start=len(conn_events) + 1):
                    conn_events.append(conn_event_response(index, event, source="pcap_conn"))
                for index, event in enumerate(pcap_dns, start=len(dns_events) + 1):
                    dns_events.append(dns_event_response(index, event, source="pcap_dns"))

            events = sorted(conn_events + dns_events, key=lambda event: event["timestamp"])

            # ground_truth.json не обязателен: битый/отсутствующий = None, кейс всё равно создаётся
            ground_truth = parse_ground_truth_file(str(case_dir / "ground_truth.json"))

        except Exception:
            if case_id not in cases:
                rmtree(case_dir)
            raise

        # парсинг синхронный, поэтому статус сразу "ready" (а не "processing")
        cases[case_id] = {
            "id": str(case_id),
            "status": "ready",
            "alert": alert_data,
            "events": events,
            "hypotheses": [],
            "evidence": [],
            "ground_truth": ground_truth.model_dump() if ground_truth else None,
        }

    except BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid ZIP archive")  # Return 400 when the request body is not a valid ZIP archive
    except (RuntimeError, NotImplementedError):
        # RuntimeError - зашифрованная запись, NotImplementedError - неизвестный
        # метод сжатия: это проблема содержимого архива, а не сервера (не 500)
        raise HTTPException(status_code=400, detail="ZIP archive cannot be unpacked (encrypted or unsupported method)")

    return {"id": str(case_id), "status": cases[case_id]["status"]}


# ---------- эндпоинты гипотез и доказательств ----------

@app.post("/cases/{case_id}/hypotheses", summary="Add a hypothesis", status_code=201)
async def add_hypothesis(hypothesis_in: HypothesisIn, case_id: int = Path(title="Case ID", gt=0)):

    case = get_case_or_404(case_id)
    hypotheses = case["hypotheses"]

    hypothesis = {
        "id": f"hyp-{len(hypotheses) + 1}",
        "title": hypothesis_in.title.strip() or "Untitled hypothesis",
        "description": hypothesis_in.description,
        "status": "Unresolved",
        "evidence_ids": [],
    }
    hypotheses.append(hypothesis)
    return hypothesis


@app.patch("/cases/{case_id}/hypotheses/{hypothesis_id}/status", summary="Set hypothesis status")
async def set_hypothesis_status(status_in: StatusIn, case_id: int = Path(title="Case ID", gt=0), hypothesis_id: str = Path(title="Hypothesis ID")):

    case = get_case_or_404(case_id)

    if status_in.status not in HYPOTHESIS_STATUSES:  # Return 400 when the status is not one of Supported / Rejected / Unresolved
        raise HTTPException(status_code=400, detail="Invalid status")

    for hypothesis in case["hypotheses"]:
        if hypothesis["id"] == hypothesis_id:
            hypothesis["status"] = status_in.status
            return hypothesis

    raise HTTPException(status_code=404, detail="Hypothesis not found")


@app.post("/cases/{case_id}/evidence", summary="Add evidence", status_code=201)
async def add_evidence(evidence_in: EvidenceIn, case_id: int = Path(title="Case ID", gt=0)):

    case = get_case_or_404(case_id)

    known_event_ids = {event["id"] for event in case["events"]}
    unknown_ids = [event_id for event_id in evidence_in.event_ids if event_id not in known_event_ids]
    if unknown_ids:  # Return 400 when evidence refers to events that do not exist in the case
        raise HTTPException(status_code=400, detail=f"Unknown event ids: {', '.join(unknown_ids)}")

    evidence = {
        "id": f"ev-{len(case['evidence']) + 1}",
        "description": evidence_in.description,
        "event_ids": evidence_in.event_ids,
    }
    case["evidence"].append(evidence)
    return evidence


@app.post("/cases/{case_id}/hypotheses/{hypothesis_id}/evidence/{evidence_id}", summary="Link evidence to hypothesis", status_code=201)
async def link_evidence(case_id: int = Path(title="Case ID", gt=0), hypothesis_id: str = Path(title="Hypothesis ID"), evidence_id: str = Path(title="Evidence ID")):

    case = get_case_or_404(case_id)
    hypothesis = next((h for h in case["hypotheses"] if h["id"] == hypothesis_id), None)
    if hypothesis is None:
        raise HTTPException(status_code=404, detail="Hypothesis not found")  # Return 404 when no hypothesis matches the requested ID

    if not any(e["id"] == evidence_id for e in case["evidence"]):
        raise HTTPException(status_code=404, detail="Evidence not found")  # Return 404 when no evidence matches the requested ID

    if evidence_id not in hypothesis["evidence_ids"]:  # повторная привязка не дублирует запись
        hypothesis["evidence_ids"].append(evidence_id)
    return hypothesis


@app.delete("/cases/{case_id}/hypotheses/{hypothesis_id}/evidence/{evidence_id}", summary="Unlink evidence from hypothesis")
async def unlink_evidence(case_id: int = Path(title="Case ID", gt=0), hypothesis_id: str = Path(title="Hypothesis ID"), evidence_id: str = Path(title="Evidence ID")):

    case = get_case_or_404(case_id)
    hypothesis = next((h for h in case["hypotheses"] if h["id"] == hypothesis_id), None)
    if hypothesis is None:
        raise HTTPException(status_code=404, detail="Hypothesis not found")

    if evidence_id in hypothesis["evidence_ids"]:
        hypothesis["evidence_ids"].remove(evidence_id)
    return hypothesis


# ---------- скоринг расследования по ground truth ----------

def investigation_entities(case: dict) -> set[str]:
    # сущности, которые аналитик уже "покрыл": IP/домены событий из evidence
    # плюс индикаторы из текстов гипотез. Эвристика, не LLM.
    covered = set()
    events_by_id = {event["id"]: event for event in case["events"]}

    for evidence in case["evidence"]:
        for event_id in evidence["event_ids"]:
            event = events_by_id.get(event_id)
            if event is None:
                continue
            covered.add(event["src_ip"])
            covered.add(event["dst_ip"])
            query = event.get("query")
            if query:
                covered.add(query)
                covered.add(registrable_domain(query))

    for hypothesis in case["hypotheses"]:
        ips, domains = extract_entities(f'{hypothesis["title"]} {hypothesis["description"]}')
        covered |= ips
        covered |= {registrable_domain(domain) for domain in domains}

    return covered


@app.post("/cases/{case_id}/score", summary="Score the investigation against ground truth")
async def score_case(case_id: int = Path(title="Case ID", gt=0)):

    case = get_case_or_404(case_id)
    ground_truth = case.get("ground_truth")
    if not ground_truth:
        raise HTTPException(status_code=404, detail="Case has no ground truth")

    facts = ground_truth["facts"]
    expected = ground_truth["verdict"]
    statuses = {hypothesis["status"] for hypothesis in case["hypotheses"]}

    # вывод аналитика согласован с ground truth:
    # true_positive - есть подтверждённая гипотеза, false_positive - есть опровергнутая
    agreed = (expected == "true_positive" and "Supported" in statuses) or (
        expected == "false_positive" and "Rejected" in statuses
    )

    covered = investigation_entities(case)
    matched, missed = [], []
    for fact in facts:
        ips, domains = extract_entities(fact)
        entities = ips | {registrable_domain(domain) for domain in domains}
        # факт без индикаторов засчитывается через согласованность вердикта:
        # "правильный вывод" закрывает текстовые факты
        if not entities:
            (matched if agreed else missed).append(fact)
        elif entities & covered:
            matched.append(fact)
        else:
            missed.append(fact)

    return {
        "expected": expected,
        "verdict_agreed": agreed,
        "investigated": bool(case["hypotheses"] or case["evidence"]),
        "score": round(len(matched) / len(facts) * 100) if facts else 0,
        "matched_facts": matched,
        "missed_facts": missed,
    }
