from pathlib import Path

from fastapi.testclient import TestClient

from tests.conftest import csrf_headers, register


def upload(client, filename="notes.txt", content=b"confidential notes"):
    return client.post(
        "/api/files",
        content=content,
        headers={
            **csrf_headers(client),
            "X-File-Name": filename,
            "Content-Type": "application/octet-stream",
        },
    )


def test_upload_encrypts_and_authorized_download_works(client, app):
    register(client, "owner", "owner@example.com")
    result = upload(client)
    assert result.status_code == 201, result.text
    file_info = result.json()
    stored = (Path(app.state.storage_dir) / file_info["id"]).read_bytes()
    assert stored != b"confidential notes"
    assert client.get(f"/api/files/{file_info['id']}/download").content == b"confidential notes"
    assert client.get("/api/files").json()[0]["filename"] == "notes.txt"


def test_share_and_revoke_authorization(client, app):
    register(client, "owner", "owner@example.com")
    file_info = upload(client).json()
    with TestClient(app) as recipient_client:
        recipient_client.get("/api/csrf")
        register(recipient_client, "recipient", "recipient@example.com")
        assert recipient_client.get(f"/api/files/{file_info['id']}/download").status_code == 404

        response = client.post(
            f"/api/files/{file_info['id']}/shares",
            json={"email": "recipient@example.com"},
            headers=csrf_headers(client),
        )
        assert response.status_code == 201, response.text
        recipient_id = response.json()["id"]

        assert recipient_client.get(f"/api/files/{file_info['id']}/download").content == b"confidential notes"
        assert recipient_client.get("/api/shared").json()[0]["id"] == file_info["id"]

        revoked = client.delete(
            f"/api/files/{file_info['id']}/shares/{recipient_id}",
            headers=csrf_headers(client),
        )
        assert revoked.status_code == 204
        assert recipient_client.get(f"/api/files/{file_info['id']}/download").status_code == 404


def test_invalid_file_uploads(client):
    register(client, "owner", "owner@example.com")
    missing_name = client.post(
        "/api/files", content=b"data",
        headers={**csrf_headers(client), "Content-Type": "application/octet-stream"},
    )
    assert missing_name.status_code == 422
    wrong_type = client.post(
        "/api/files", content=b"data",
        headers={
            **csrf_headers(client),
            "X-File-Name": "notes.txt",
            "Content-Type": "text/plain",
        },
    )
    assert wrong_type.status_code == 422
    oversized = client.post(
        "/api/files", content=b"x",
        headers={
            **csrf_headers(client),
            "X-File-Name": "big.bin",
            "Content-Type": "application/octet-stream",
            "Content-Length": str(25 * 1024 * 1024 + 1),
        },
    )
    assert oversized.status_code == 413


def test_delete_removes_file_and_access(client, app):
    register(client, "owner", "owner@example.com")
    response = upload(client, filename="../private-notes.txt")
    assert response.status_code == 201
    file_id = response.json()["id"]
    assert response.json()["filename"] == "private-notes.txt"
    stored_path = Path(app.state.storage_dir) / file_id
    assert stored_path.exists()

    deleted = client.delete(f"/api/files/{file_id}", headers=csrf_headers(client))
    assert deleted.status_code == 204
    assert not stored_path.exists()
    assert client.get(f"/api/files/{file_id}/download").status_code == 404
