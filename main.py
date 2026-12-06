import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from .auth import (
    _DUMMY_PASSWORD_HASH, get_session, hash_password, issue_session, revoke_session,
    verify_password,
)
from .crypto_utils import decode_master_key
from .database import connect, initialize
from .file_handler import (
    IntegrityError, InvalidUpload, decrypt_file, download_headers,
    encrypt_upload,
)
from .models import FileResponse as FileOut
from .models import LoginRequest, RegisterRequest, ShareRequest, UserResponse

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; object-src 'none'; form-action 'self'",
        )
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        return response


def create_app(database_path: str | None = None, storage_dir: str | None = None,
               master_key: bytes | None = None, secure_cookie: bool | None = None) -> FastAPI:
    db_path = str(database_path or os.getenv("CRYPTOSHARE_DB_PATH", PROJECT_ROOT / "data" / "cryptoshare.sqlite3"))
    files_dir = str(storage_dir or os.getenv("CRYPTOSHARE_STORAGE_DIR", PROJECT_ROOT / "data" / "encrypted"))
    if master_key is None:
        master_key = decode_master_key(os.environ["CRYPTOSHARE_MASTER_KEY"])
    if len(master_key) != 32:
        raise ValueError("The CryptoShare master key must be exactly 32 bytes.")
    secure_cookie = (
        secure_cookie if secure_cookie is not None
        else os.getenv("CRYPTOSHARE_COOKIE_SECURE", "false").lower() == "true"
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        initialize(db_path)
        Path(files_dir).mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(files_dir, 0o700)
        yield

    app = FastAPI(title="CryptoShare", version="1.0.0", lifespan=lifespan)
    app.add_middleware(SecurityHeadersMiddleware)
    app.state.db_path = db_path
    app.state.storage_dir = files_dir
    app.state.master_key = master_key
    app.state.secure_cookie = secure_cookie
    app.state.login_attempts = defaultdict(deque)

    def set_session_cookie(response: Response, token: str, csrf: str) -> None:
        response.set_cookie(
            "cryptoshare_session", token, httponly=True, secure=secure_cookie,
            samesite="strict", max_age=7 * 24 * 60 * 60, path="/",
        )
        response.set_cookie(
            "cryptoshare_csrf", csrf, httponly=False, secure=secure_cookie,
            samesite="strict", max_age=7 * 24 * 60 * 60, path="/",
        )

    def session_for(request: Request):
        session = get_session(db_path, request.cookies.get("cryptoshare_session"))
        if not session:
            raise HTTPException(status_code=401, detail="Please sign in to continue.")
        return session

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path.startswith("/api/"):
            expected_origin = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if request.headers.get("origin") != expected_origin:
                return JSONResponse({"detail": "Request origin could not be verified."}, status_code=403)
            csrf_cookie = request.cookies.get("cryptoshare_csrf")
            csrf_header = request.headers.get("x-csrf-token")
            if not csrf_cookie or not csrf_header or not secrets.compare_digest(csrf_cookie, csrf_header):
                return JSONResponse({"detail": "CSRF token is missing or invalid."}, status_code=403)
            if request.cookies.get("cryptoshare_session") and request.url.path not in {
                "/api/auth/login", "/api/auth/register", "/api/auth/logout",
            }:
                session = get_session(db_path, request.cookies.get("cryptoshare_session"))
                if not session or not secrets.compare_digest(session["csrf_token"], csrf_header):
                    return JSONResponse({"detail": "CSRF token is missing or invalid."}, status_code=403)
        return await call_next(request)

    @app.get("/api/csrf")
    def csrf_token(request: Request, response: Response):
        existing = request.cookies.get("cryptoshare_csrf")
        if existing:
            return {"csrf_token": existing}
        token = secrets.token_urlsafe(32)
        response.set_cookie(
            "cryptoshare_csrf", token, httponly=False, secure=secure_cookie,
            samesite="strict", max_age=60 * 60, path="/",
        )
        return {"csrf_token": token}

    @app.post("/api/auth/register", response_model=UserResponse, status_code=201)
    def register(payload: RegisterRequest, response: Response):
        try:
            with connect(db_path) as db:
                cursor = db.execute(
                    "INSERT INTO users(username, email, password_hash) VALUES (?, ?, ?)",
                    (payload.username, payload.email.lower(), hash_password(payload.password)),
                )
                user_id = cursor.lastrowid
                user = db.execute(
                    "SELECT id, username, email FROM users WHERE id = ?", (user_id,)
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise HTTPException(status_code=409, detail="Username or email is already registered.") from exc
            raise
        token, csrf = issue_session(db_path, user_id)
        set_session_cookie(response, token, csrf)
        return dict(user)

    @app.post("/api/auth/login", response_model=UserResponse)
    def login(payload: LoginRequest, request: Request, response: Response):
        now = time.monotonic()
        ip = request.client.host if request.client else "unknown"
        if ip not in app.state.login_attempts and len(app.state.login_attempts) >= 10000:
            for old_ip, history in list(app.state.login_attempts.items()):
                if not history or now - history[-1] > 15 * 60:
                    del app.state.login_attempts[old_ip]
                if len(app.state.login_attempts) < 10000:
                    break
            if len(app.state.login_attempts) >= 10000:
                del app.state.login_attempts[next(iter(app.state.login_attempts))]
        attempts = app.state.login_attempts[ip]
        while attempts and now - attempts[0] > 15 * 60:
            attempts.popleft()
        if len(attempts) >= 10:
            raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again in 15 minutes.")
        with connect(db_path) as db:
            user = db.execute(
                "SELECT id, username, email, password_hash FROM users WHERE email = ?",
                (payload.email.lower(),),
            ).fetchone()
        password_matches = verify_password(
            user["password_hash"] if user else _DUMMY_PASSWORD_HASH,
            payload.password,
        )
        if not user or not password_matches:
            attempts.append(now)
            raise HTTPException(status_code=401, detail="Email or password is incorrect.")
        attempts.clear()
        token, csrf = issue_session(db_path, user["id"])
        set_session_cookie(response, token, csrf)
        return {"id": user["id"], "username": user["username"], "email": user["email"]}

    @app.post("/api/auth/logout", status_code=204)
    def logout(request: Request, response: Response):
        revoke_session(db_path, request.cookies.get("cryptoshare_session"))
        response.delete_cookie("cryptoshare_session", path="/", httponly=True, secure=secure_cookie, samesite="strict")
        response.delete_cookie("cryptoshare_csrf", path="/", secure=secure_cookie, samesite="strict")
        response.status_code = 204
        return response

    @app.get("/api/auth/me", response_model=UserResponse)
    def current_user(request: Request):
        user = session_for(request)
        return {"id": user["id"], "username": user["username"], "email": user["email"]}

    @app.get("/api/files", response_model=list[FileOut])
    def list_files(request: Request):
        user = session_for(request)
        with connect(db_path) as db:
            rows = db.execute(
                """SELECT f.*, u.username owner_username FROM files f
                   JOIN users u ON u.id = f.owner_id WHERE f.owner_id = ?
                   ORDER BY f.created_at DESC""",
                (user["id"],),
            ).fetchall()
        return [_file_output(row, True) for row in rows]

    @app.get("/api/shared", response_model=list[FileOut])
    def list_shared(request: Request):
        user = session_for(request)
        with connect(db_path) as db:
            rows = db.execute(
                """SELECT f.*, u.username owner_username FROM shared_files s
                   JOIN files f ON f.id = s.file_id JOIN users u ON u.id = f.owner_id
                   WHERE s.recipient_id = ? ORDER BY s.created_at DESC""",
                (user["id"],),
            ).fetchall()
        return [_file_output(row, False) for row in rows]

    @app.post("/api/files", status_code=201)
    async def upload_file(request: Request):
        user = session_for(request)
        filename = unquote(request.headers.get("x-file-name", ""))
        if not filename:
            raise HTTPException(status_code=422, detail="The X-File-Name header is required.")
        try:
            return await encrypt_upload(
                request, db_path, files_dir, user["id"], filename, master_key,
            )
        except InvalidUpload as exc:
            raise HTTPException(status_code=413 if "25 MB" in str(exc) else 422, detail=str(exc)) from exc

    @app.get("/api/files/{file_id}/shares")
    def list_file_shares(file_id: str, request: Request):
        user = session_for(request)
        with connect(db_path) as db:
            owned = db.execute("SELECT id FROM files WHERE id = ? AND owner_id = ?", (file_id, user["id"])).fetchone()
            if not owned:
                raise HTTPException(status_code=404, detail="File not found.")
            rows = db.execute(
                """SELECT u.id, u.username, u.email, s.created_at FROM shared_files s
                   JOIN users u ON u.id = s.recipient_id WHERE s.file_id = ? ORDER BY u.username""",
                (file_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    @app.post("/api/files/{file_id}/shares", status_code=201)
    def share_file(file_id: str, payload: ShareRequest, request: Request):
        user = session_for(request)
        with connect(db_path) as db:
            owned = db.execute("SELECT id FROM files WHERE id = ? AND owner_id = ?", (file_id, user["id"])).fetchone()
            if not owned:
                raise HTTPException(status_code=404, detail="File not found.")
            recipient = db.execute(
                "SELECT id, username FROM users WHERE email = ?", (payload.email.lower(),)
            ).fetchone()
            if not recipient:
                raise HTTPException(status_code=404, detail="No registered user has that email.")
            if recipient["id"] == user["id"]:
                raise HTTPException(status_code=400, detail="You already own this file.")
            try:
                db.execute(
                    "INSERT INTO shared_files(file_id, recipient_id) VALUES (?, ?)",
                    (file_id, recipient["id"]),
                )
            except sqlite3.IntegrityError as exc:
                if "UNIQUE constraint failed" in str(exc):
                    raise HTTPException(status_code=409, detail="This file is already shared with that user.") from exc
                raise
            return {"id": recipient["id"], "username": recipient["username"], "email": payload.email.lower()}

    @app.delete("/api/files/{file_id}/shares/{recipient_id}", status_code=204)
    def revoke_share(file_id: str, recipient_id: int, request: Request):
        user = session_for(request)
        with connect(db_path) as db:
            owned = db.execute("SELECT id FROM files WHERE id = ? AND owner_id = ?", (file_id, user["id"])).fetchone()
            if not owned:
                raise HTTPException(status_code=404, detail="File not found.")
            result = db.execute(
                "DELETE FROM shared_files WHERE file_id = ? AND recipient_id = ?",
                (file_id, recipient_id),
            )
            if result.rowcount == 0:
                raise HTTPException(status_code=404, detail="Share not found.")
        return Response(status_code=204)

    @app.get("/api/files/{file_id}/download")
    def download_file(file_id: str, request: Request):
        user = session_for(request)
        with connect(db_path) as db:
            row = db.execute(
                """SELECT f.*, u.username owner_username FROM files f
                   JOIN users u ON u.id = f.owner_id
                   WHERE f.id = ? AND (f.owner_id = ? OR EXISTS (
                     SELECT 1 FROM shared_files s
                     WHERE s.file_id = f.id AND s.recipient_id = ?
                   ))""",
                (file_id, user["id"], user["id"]),
            ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="File not found.")
        try:
            content = decrypt_file(row, files_dir, master_key)
        except IntegrityError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        return StreamingResponse(
            iter([content]), media_type="application/octet-stream",
            headers=download_headers(row["filename"]),
        )

    @app.delete("/api/files/{file_id}", status_code=204)
    def delete_file(file_id: str, request: Request):
        user = session_for(request)
        with connect(db_path) as db:
            row = db.execute("SELECT id FROM files WHERE id = ? AND owner_id = ?", (file_id, user["id"])).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="File not found.")
            db.execute("DELETE FROM files WHERE id = ?", (file_id,))
        (Path(files_dir) / file_id).unlink(missing_ok=True)
        return Response(status_code=204)

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    frontend = PROJECT_ROOT / "frontend"
    if frontend.is_dir():
        app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
    return app


def _file_output(row, is_owner: bool):
    return {
        "id": row["id"], "filename": row["filename"], "size": row["size"],
        "created_at": row["created_at"], "owner_username": row["owner_username"],
        "is_owner": is_owner,
    }


app = create_app()
