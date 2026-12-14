"""Тесты на hardening загрузки и ответов API (security-фиксы ветки feat/graph).

Каждый тест фиксирует конкретную найденную уязвимость/дефект:
- ground truth не утекает через GET /cases/{id};
- аномальный timestamp в логе не роняет загрузку (было: OverflowError -> 500);
- зашифрованный/неподдерживаемый zip -> 400 (было: RuntimeError -> 500);
- потолки на поля гипотез/доказательств (uvicorn сам не режет тело запроса).
"""
import zipfile
from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

CONN_HEADER = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\n"
ALERT = (
    '{"timestamp": "2025-01-01T00:00:00Z", "description": "hardening poc", '
    '"severity": 5, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}'
).encode()
CONN = (
    CONN_HEADER + "1730000000.0\tC1\t10.0.0.1\t1234\t10.0.0.2\t80\ttcp\t-http\t0.1\t100\n"
).encode()
GROUND_TRUTH = (
    '{"scenario": "hardening", "verdict": "true_positive", "facts": ["10.0.0.1 touched 10.0.0.2"]}'
).encode()


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def upload(files: dict[str, bytes]) -> str:
    response = client.post("/cases", content=make_zip(files))
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_get_case_does_not_leak_ground_truth():
    case_id = upload({"alert.json": ALERT, "conn.log": CONN, "ground_truth.json": GROUND_TRUTH})

    body = client.get(f"/cases/{case_id}").json()

    assert "ground_truth" not in body
    # скоринг при этом продолжает работать: эталон он берёт из хранилища
    fresh = client.post(f"/cases/{case_id}/score")
    assert fresh.status_code == 200
    assert fresh.json()["score"] == 0  # факт ещё не покрыт расследованием

    # гипотеза с индикатором из факта закрывает его
    client.post(f"/cases/{case_id}/hypotheses", json={"title": "touch 10.0.0.1 -> 10.0.0.2"})
    scored = client.post(f"/cases/{case_id}/score")
    assert scored.json()["score"] == 100


def test_abnormal_timestamp_does_not_break_upload():
    # ts=1e300 раньше вызывал OverflowError из datetime.fromtimestamp -> 500
    weird_conn = CONN_HEADER + "1e300\tC2\t10.0.0.1\t1234\t10.0.0.2\t80\ttcp\t-\t0.1\t100\n"
    case_id = upload({"alert.json": ALERT, "conn.log": weird_conn.encode()})

    body = client.get(f"/cases/{case_id}").json()
    assert len(body["events"]) == 1
    # значение не конвертируется в ISO и честно остаётся как есть
    assert body["events"][0]["timestamp"] == "1e300"


def test_encrypted_zip_returns_400():
    raw = bytearray(make_zip({"alert.json": ALERT, "conn.log": CONN}))
    # ставим бит шифрования в local headers (PK\x03\x04, offset 6)
    # и central directory (PK\x01\x02, offset 8)
    signature = 0
    while True:
        signature = raw.find(b"PK\x03\x04", signature)
        if signature == -1:
            break
        raw[signature + 6] |= 0x01
        signature += 4
    signature = 0
    while True:
        signature = raw.find(b"PK\x01\x02", signature)
        if signature == -1:
            break
        raw[signature + 8] |= 0x01
        signature += 4

    response = client.post("/cases", content=bytes(raw))

    assert response.status_code == 400
    assert "encrypted" in response.json()["detail"].lower()


def test_hypothesis_fields_have_length_limits():
    case_id = upload({"alert.json": ALERT, "conn.log": CONN})

    too_long_title = client.post(
        f"/cases/{case_id}/hypotheses", json={"title": "x" * 201}
    )
    assert too_long_title.status_code == 422

    too_long_description = client.post(
        f"/cases/{case_id}/hypotheses", json={"title": "ok", "description": "x" * 5001}
    )
    assert too_long_description.status_code == 422

    ok = client.post(f"/cases/{case_id}/hypotheses", json={"title": "x" * 200})
    assert ok.status_code == 201


def test_evidence_event_ids_have_count_limit():
    case_id = upload({"alert.json": ALERT, "conn.log": CONN})

    response = client.post(
        f"/cases/{case_id}/evidence",
        json={"description": "bulk", "event_ids": [f"e{i}" for i in range(501)]},
    )
    assert response.status_code == 422
