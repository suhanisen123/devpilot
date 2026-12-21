"""Shared pytest fixtures using an isolated temporary SQLite database."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configure isolated test DB before importing app modules
_TMP_DB_DIR = tempfile.TemporaryDirectory(prefix="devpilot_test_db_")
_TEST_DB_PATH = Path(_TMP_DB_DIR.name) / "test_devpilot.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_PATH.as_posix()}"
os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-devpilot-pytest-suite-12345"

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _dispose_engine_and_cleanup() -> Generator[None, None, None]:
    yield
    engine.dispose()
    _TMP_DB_DIR.cleanup()


@pytest.fixture(autouse=True)
def _reset_db() -> Generator[None, None, None]:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture()
def client() -> Generator[TestClient, None, None]:
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def auth_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "suhani@example.com",
            "full_name": "Suhani Sen",
            "password": "StrongPassword123!",
        },
    )
    assert resp.status_code == 201
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
