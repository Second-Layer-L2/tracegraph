from app.parsers.cborfile import parse_alert_file, parse_conn_log
from fastapi import FastAPI, HTTPException, Path, Request
from io import BytesIO
from os import getenv
from pathlib import Path as FilePath
from shutil import rmtree
from zipfile import BadZipFile, ZipFile




CASE_UPLOAD_DIR = FilePath(getenv("CASE_UPLOAD_DIR", "/tmp/tracegraph-cases"))
MAX_EXTRACTED_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_BYTES = 12 * 1024 * 1024


app = FastAPI()
cases = {1: {"status": "done"}}


@app.get("/cases/{case_id}", summary="Get a case by ID")
async def get_case_by_id(case_id: int = Path(title="Case ID", gt=0)):

    case = cases.get(case_id)

    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")  # Return 404 when no case matches the requested ID
    return case


@app.get("/cases/{case_id}/status", summary="Get a case's status")
async def get_case_status_by_id(case_id: int = Path(title="Case ID", gt=0)):

    case = cases.get(case_id)

    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")  # Return 404 when no case matches the requested ID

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
        case_id = max(cases, default=0) + 1
        case_dir = CASE_UPLOAD_DIR / str(case_id)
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
                    if extension not in {".json", ".log"}:
                        raise HTTPException(status_code=400, detail="Invalid file extension")  # Return 400 when a file has an unsupported extension

                    with archive.open(entry) as source:
                        file_bytes = source.read(remaining_bytes + 1)

                    if len(file_bytes) > remaining_bytes:
                        raise HTTPException(status_code=413, detail="Extracted files are too large")

                    remaining_bytes -= len(file_bytes)

                    with (case_dir / name).open("xb") as target:
                        target.write(file_bytes)

                    file_names.append(name)

            alert_path = case_dir / "alert.json"
            alert = None
            conn_path = case_dir / "conn.log"
            events = []

            if alert_path.is_file():
                alert = parse_alert_file(str(alert_path))

            alert_data = alert.model_dump() if alert is not None else None

            if conn_path.is_file():
                for event in parse_conn_log(str(conn_path)):
                    events.append(event.model_dump())

        except Exception:
            if case_id not in cases:
                rmtree(case_dir)
            raise

        cases[case_id] = {"status": "processing", "alert": alert_data, "events": events}

    except BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid ZIP archive")  # Return 400 when the request body is not a valid ZIP archive

    return {"id": str(case_id), "status": cases[case_id]["status"]}

