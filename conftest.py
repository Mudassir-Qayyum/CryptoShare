import base64
import os
import secrets

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault(
    "CRYPTOSHARE_MASTER_KEY",
    base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="),
)

from backend.main import create_app


@pytest.fixture
def app(tmp_path):
    return create_app(
        database_path=str(tmp_path / "test.sqlite3"),
        storage_dir=str(tmp_path / "encrypted"),
        master_key=secrets.token_bytes(32),
        secure_cookie=False,
    )


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        test_client.get("/api/csrf")
        yield test_client


def register(client, username, email):
    response = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": "Correct horse battery staple!"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()


def csrf_headers(client):
    return {
        "X-CSRF-Token": client.cookies["cryptoshare_csrf"],
        "Origin": "http://testserver",
    }
