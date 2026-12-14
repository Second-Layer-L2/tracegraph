"""Скоринг расследования по ground truth - regression на демо-кейсе."""
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

TESTDATA = Path(__file__).resolve().parent.parent / "testdata" / "demo-case_001.zip"


def _upload_demo_case() -> str:
    response = client.post(
        "/cases",
        content=TESTDATA.read_bytes(),
        headers={"Content-Type": "application/zip"},
    )
    assert response.status_code == 201
    return response.json()["id"]


def test_case_1_stub_has_no_ground_truth():
    # встроенная заглушка без ground_truth -> скоринг невозможен
    response = client.post("/cases/1/score")
    assert response.status_code == 404


def test_fresh_case_scores_zero():
    case_id = _upload_demo_case()

    response = client.post(f"/cases/{case_id}/score")
    assert response.status_code == 200
    body = response.json()

    assert body["expected"] == "true_positive"
    assert body["investigated"] is False
    assert body["verdict_agreed"] is False
    assert body["score"] == 0
    # все 5 фактов пока не раскрыты
    assert len(body["missed_facts"]) == 5
    assert body["matched_facts"] == []


def test_full_investigation_scores_and_agrees():
    case_id = _upload_demo_case()

    # гипотеза упоминает домены из фактов
    hypothesis = client.post(
        f"/cases/{case_id}/hypotheses",
        json={
            "title": "DNS tunneling to bad-domain.com with C2 fallback",
            "description": "TXT queries to bad-domain.com and beacon to c2-server.evil.net at 5.6.7.8",
        },
    ).json()

    # доказательства покрывают туннель (Cdns002/003), бикон (Cdns005, Cabc126) и exfil (Cabc125)
    evidence = client.post(
        f"/cases/{case_id}/evidence",
        json={
            "description": "tunnel and beacon traffic",
            "event_ids": ["Cdns002", "Cdns003", "Cdns005", "Cabc125", "Cabc126"],
        },
    )
    assert evidence.status_code == 201

    link = client.post(f"/cases/{case_id}/hypotheses/{hypothesis['id']}/evidence/{evidence.json()['id']}")
    assert link.status_code == 201

    status = client.patch(f"/cases/{case_id}/hypotheses/{hypothesis['id']}/status", json={"status": "Supported"})
    assert status.status_code == 200

    body = client.post(f"/cases/{case_id}/score").json()

    assert body["investigated"] is True
    assert body["verdict_agreed"] is True
    # факты 1-3 раскрыты (туннель, разрешение bad-domain -> 198.51.100.23, C2 5.6.7.8);
    # false leads SMB и google.com остаются нераскрытыми - это осознанное поведение
    assert body["score"] == 60
    assert len(body["matched_facts"]) == 3
    assert any("SMB" in fact for fact in body["missed_facts"])
    assert any("google.com" in fact for fact in body["missed_facts"])
