from argon2 import PasswordHasher

from backend.auth import hash_password, verify_password
from tests.conftest import csrf_headers, register


def test_registration_and_login(client):
    user = register(client, "alice", "alice@example.com")
    assert user["username"] == "alice"
    assert user["email"] == "alice@example.com"
    assert client.get("/api/auth/me").json()["id"] == user["id"]

    client.post("/api/auth/logout", headers=csrf_headers(client))
    client.get("/api/csrf")
    response = client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "Correct horse battery staple!"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    assert response.json()["id"] == user["id"]


def test_password_hashing_uses_argon2id():
    encoded = hash_password("Correct horse battery staple!")
    assert encoded.startswith("$argon2id$")
    assert PasswordHasher().verify(encoded, "Correct horse battery staple!")
    assert verify_password(encoded, "wrong password") is False


def test_registration_validation_and_duplicate_email(client):
    register(client, "alice", "alice@example.com")
    duplicate = client.post(
        "/api/auth/register",
        json={"username": "alice2", "email": "alice@example.com", "password": "Correct horse battery staple!"},
        headers=csrf_headers(client),
    )
    assert duplicate.status_code == 409
    invalid = client.post(
        "/api/auth/register",
        json={"username": "x", "email": "not-an-email", "password": "short"},
        headers=csrf_headers(client),
    )
    assert invalid.status_code == 422


def test_mutating_requests_require_origin_and_csrf(client):
    headers = csrf_headers(client)
    headers["Origin"] = "https://attacker.example"
    response = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "password"},
        headers=headers,
    )
    assert response.status_code == 403


def test_login_recovers_from_a_stale_session_cookie(client, app):
    register(client, "alice", "alice@example.com")
    from fastapi.testclient import TestClient

    with TestClient(app) as fresh_client:
        fresh_client.get("/api/csrf")
        fresh_client.cookies.set("cryptoshare_session", "stale-session")
        response = fresh_client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "Correct horse battery staple!"},
            headers=csrf_headers(fresh_client),
        )
    assert response.status_code == 200


def test_frontend_and_health_endpoints_are_served(client):
    homepage = client.get("/")
    assert homepage.status_code == 200
    assert "CryptoShare" in homepage.text
    assert client.get("/styles.css").status_code == 200
    assert client.get("/api/health").json() == {"status": "ok"}
