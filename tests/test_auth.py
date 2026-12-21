"""Tests for JWT authentication, password hashing, and scoped X-API-Key lifecycle."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_register_and_get_me(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "dev@example.com",
            "full_name": "Dev User",
            "password": "Password123!",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["token_type"] == "bearer"
    assert data["user"]["email"] == "dev@example.com"

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {data['access_token']}"})
    assert me.status_code == 200
    assert me.json()["full_name"] == "Dev User"


def test_duplicate_register_rejected(client: TestClient, auth_headers: dict[str, str]) -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "suhani@example.com",
            "full_name": "Duplicate",
            "password": "AnotherPassword123!",
        },
    )
    assert resp.status_code == 409


def test_login_valid_and_invalid_password(client: TestClient, auth_headers: dict[str, str]) -> None:
    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "suhani@example.com", "password": "WrongPassword!"},
    )
    assert bad.status_code == 401

    ok = client.post(
        "/api/v1/auth/login",
        json={"email": "suhani@example.com", "password": "StrongPassword123!"},
    )
    assert ok.status_code == 200
    assert "access_token" in ok.json()


def test_missing_and_invalid_bearer_token_return_401(client: TestClient) -> None:
    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not.a.real.jwt"}).status_code
        == 401
    )


def test_api_key_create_authenticate_list_and_revoke(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    created = client.post(
        "/api/v1/auth/api-keys",
        json={"name": "ci-pipeline", "scope": "analyze:read_write"},
        headers=auth_headers,
    )
    assert created.status_code == 201
    payload = created.json()
    raw_key = payload["api_key"]
    key_id = payload["id"]
    assert raw_key.startswith("dp_")

    # Authenticate strictly via X-API-Key (no Bearer token)
    me = client.get("/api/v1/auth/me", headers={"X-API-Key": raw_key})
    assert me.status_code == 200
    assert me.json()["email"] == "suhani@example.com"

    # List should never leak plaintext api_key
    listed = client.get("/api/v1/auth/api-keys", headers=auth_headers)
    assert listed.status_code == 200
    assert "api_key" not in listed.json()[0]

    # Revoke and confirm immediate 401
    rev = client.delete(f"/api/v1/auth/api-keys/{key_id}", headers=auth_headers)
    assert rev.status_code == 204
    assert client.get("/api/v1/auth/me", headers={"X-API-Key": raw_key}).status_code == 401


def test_invalid_api_key_returns_401(client: TestClient) -> None:
    resp = client.get("/api/v1/auth/me", headers={"X-API-Key": "dp_invalid_key_00000"})
    assert resp.status_code == 401
