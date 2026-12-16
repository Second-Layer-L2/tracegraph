from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app


client = TestClient(app)
DEMO_ZIP = Path(__file__).resolve().parents[1] / "testdata" / "demo-case_001.zip"


def upload_demo_case() -> str:
    with DEMO_ZIP.open("rb") as archive:
        response = client.post(
            "/cases",
            content=archive.read(),
            headers={"Content-Type": "application/zip"},
        )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_upload_and_parse_demo_case():
    case_id = upload_demo_case()

    data = client.get(f"/cases/{case_id}").json()

    assert data["id"] == case_id
    assert data["status"] == "ready"

    # alert выровнен под контракт фронтенда
    assert data["alert"] is not None
    assert data["alert"]["severity"] == "high"
    assert data["alert"]["timestamp"].endswith("Z")
    assert data["alert"]["src_ip"] == "10.0.0.5"

    # 5 conn + 5 dns, у каждого события есть id, source, type
    assert len(data["events"]) == 10
    assert {event["type"] for event in data["events"]} == {"conn", "dns"}
    for event in data["events"]:
        assert event["id"]
        assert event["source"] in ("zeek_conn", "zeek_dns")
        assert event["timestamp"].endswith("Z")

    # dns-события содержат query/qtype/rcode
    dns_events = [event for event in data["events"] if event["type"] == "dns"]
    assert any(event["rcode"] == "NXDOMAIN" for event in dns_events)
    assert all("query" in event for event in dns_events)

    # пустые коллекции для нового кейса на месте
    assert data["hypotheses"] == []
    assert data["evidence"] == []

    # время отсортировано по возрастанию
    timestamps = [event["timestamp"] for event in data["events"]]
    assert timestamps == sorted(timestamps)


def test_hypothesis_and_evidence_workflow():
    case_id = upload_demo_case()
    events = client.get(f"/cases/{case_id}").json()["events"]
    dns_ids = [event["id"] for event in events if event["type"] == "dns"][:2]

    # создание гипотезы
    created = client.post(
        f"/cases/{case_id}/hypotheses",
        json={"title": "DNS Tunneling", "description": "Exfiltration via TXT queries"},
    )
    assert created.status_code == 201
    hypothesis = created.json()
    assert hypothesis["id"] == "hyp-1"
    assert hypothesis["status"] == "Unresolved"
    assert hypothesis["evidence_ids"] == []

    # невалидный статус -> 400
    bad_status = client.patch(
        f"/cases/{case_id}/hypotheses/{hypothesis['id']}/status",
        json={"status": "Maybe"},
    )
    assert bad_status.status_code == 400

    # валидный статус -> 200 и обновлённая гипотеза
    good_status = client.patch(
        f"/cases/{case_id}/hypotheses/{hypothesis['id']}/status",
        json={"status": "Supported"},
    )
    assert good_status.status_code == 200
    assert good_status.json()["status"] == "Supported"

    # evidence с несуществующим событием -> 400
    bad_evidence = client.post(
        f"/cases/{case_id}/evidence",
        json={"description": "broken", "event_ids": ["no-such-event"]},
    )
    assert bad_evidence.status_code == 400

    # корректное evidence + привязка/отвязка
    evidence = client.post(
        f"/cases/{case_id}/evidence",
        json={"description": "Suspicious TXT queries to bad-domain.com", "event_ids": dns_ids},
    )
    assert evidence.status_code == 201
    evidence_id = evidence.json()["id"]

    link = client.post(f"/cases/{case_id}/hypotheses/{hypothesis['id']}/evidence/{evidence_id}")
    assert link.status_code == 201
    assert link.json()["evidence_ids"] == [evidence_id]

    case = client.get(f"/cases/{case_id}").json()
    assert len(case["hypotheses"]) == 1
    assert len(case["evidence"]) == 1

    unlink = client.delete(f"/cases/{case_id}/hypotheses/{hypothesis['id']}/evidence/{evidence_id}")
    assert unlink.status_code == 200
    assert unlink.json()["evidence_ids"] == []


def test_missing_case_returns_404():
    assert client.get("/cases/999").status_code == 404
    assert client.get("/cases/999/status").status_code == 404
    assert client.post("/cases/999/hypotheses", json={"title": "x"}).status_code == 404


def test_invalid_status_case_1_stub():
    # кейс 1 - заглушка без alert: отдаётся без ошибок, но с пустыми коллекциями
    data = client.get("/cases/1").json()
    assert data["status"] == "done"
    assert data["alert"] is None
    assert data["events"] == []
