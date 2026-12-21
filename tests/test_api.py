"""End-to-end API integration tests for projects, scans, persistence, explanations, and ACLs."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_healthz_and_dashboard_served(client: TestClient) -> None:
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.json()["status"] == "ok"

    home = client.get("/")
    assert home.status_code == 200
    assert "DevPilot" in home.text


def test_project_crud_flow(client: TestClient, auth_headers: dict[str, str]) -> None:
    create = client.post(
        "/api/v1/projects",
        json={"name": "Payments API", "description": "Core checkout service"},
        headers=auth_headers,
    )
    assert create.status_code == 201
    pid = create.json()["id"]

    listed = client.get("/api/v1/projects", headers=auth_headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    patched = client.patch(
        f"/api/v1/projects/{pid}",
        json={"name": "Payments API v2"},
        headers=auth_headers,
    )
    assert patched.status_code == 200
    assert patched.json()["name"] == "Payments API v2"

    deleted = client.delete(f"/api/v1/projects/{pid}", headers=auth_headers)
    assert deleted.status_code == 204
    assert client.get(f"/api/v1/projects/{pid}", headers=auth_headers).status_code == 404


def test_analyze_persist_and_explain_report(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    pid = client.post(
        "/api/v1/projects",
        json={"name": "Security Audit"},
        headers=auth_headers,
    ).json()["id"]

    code = (SAMPLES / "insecure_api.py").read_text(encoding="utf-8")
    scan = client.post(
        f"/api/v1/projects/{pid}/analyze",
        json={"filename": "insecure_api.py", "source_code": code},
        headers=auth_headers,
    )
    assert scan.status_code == 201
    report = scan.json()
    rid = report["id"]
    assert report["total_issues"] >= 6
    assert report["high_count"] >= 4
    assert len(report["issues"]) == report["total_issues"]

    explain = client.post(
        f"/api/v1/reports/{rid}/explain",
        json={"prefer_llm": False, "max_findings": 8},
        headers=auth_headers,
    )
    assert explain.status_code == 200
    exp_data = explain.json()
    assert exp_data["all_grounded"] is True
    assert exp_data["secrets_redacted"] >= 3

    # Explanation should persist on GET /reports/{id}
    fetched = client.get(f"/api/v1/reports/{rid}", headers=auth_headers)
    assert fetched.status_code == 200
    assert fetched.json()["ai_explanation"]["all_grounded"] is True


def test_cross_user_access_returns_403(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    pid = client.post(
        "/api/v1/projects",
        json={"name": "Private Repo"},
        headers=auth_headers,
    ).json()["id"]

    report_id = client.post(
        f"/api/v1/projects/{pid}/analyze",
        json={"filename": "mod.py", "source_code": "import os\n"},
        headers=auth_headers,
    ).json()["id"]

    other_token = client.post(
        "/api/v1/auth/register",
        json={
            "email": "other@example.com",
            "full_name": "Other User",
            "password": "OtherPassword123!",
        },
    ).json()["access_token"]
    other_headers = {"Authorization": f"Bearer {other_token}"}

    assert client.get(f"/api/v1/projects/{pid}", headers=other_headers).status_code == 403
    assert client.get(f"/api/v1/reports/{report_id}", headers=other_headers).status_code == 403
    assert client.delete(f"/api/v1/projects/{pid}", headers=other_headers).status_code == 403


def test_analyze_oversized_payload_returns_413(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    pid = client.post(
        "/api/v1/projects",
        json={"name": "Limit Test"},
        headers=auth_headers,
    ).json()["id"]
    huge_code = "# " + ("a" * 210_000)
    resp = client.post(
        f"/api/v1/projects/{pid}/analyze",
        json={"filename": "huge.py", "source_code": huge_code},
        headers=auth_headers,
    )
    assert resp.status_code == 413


def test_missing_report_returns_404(client: TestClient, auth_headers: dict[str, str]) -> None:
    assert client.get("/api/v1/reports/999999", headers=auth_headers).status_code == 404


def test_analyze_via_api_key_works_end_to_end(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    raw_key = client.post(
        "/api/v1/auth/api-keys",
        json={"name": "cli-key"},
        headers=auth_headers,
    ).json()["api_key"]
    key_headers = {"X-API-Key": raw_key}

    pid = client.post(
        "/api/v1/projects",
        json={"name": "CLI Scan Project"},
        headers=key_headers,
    ).json()["id"]
    res = client.post(
        f"/api/v1/projects/{pid}/analyze",
        json={"filename": "sample.py", "source_code": "def add(a, b):\n    return a + b\n"},
        headers=key_headers,
    )
    assert res.status_code == 201
    assert res.json()["quality_score"] == 100
