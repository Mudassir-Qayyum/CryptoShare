# CryptoShare

CryptoShare is a local-first file-sharing application built with FastAPI, SQLite, vanilla HTML/CSS/JavaScript, Argon2id, and AES-256-GCM. Users can register, upload files, share them with registered accounts, revoke access, and download files after integrity and authentication checks.

## What is protected

- Passwords are hashed with Argon2id; authentication uses random, opaque session tokens stored only as SHA-256 hashes in SQLite.
- Session cookies are `HttpOnly`, `SameSite=Strict`, and configurable as `Secure` for HTTPS deployments. State-changing API calls require a same-origin request and a CSRF token.
- Each upload receives a fresh 256-bit data-encryption key and a unique 96-bit AES-GCM nonce. The encrypted file key is wrapped with a separate 256-bit master key. Only the wrapped key and its nonce are stored in SQLite; the master key is supplied through the environment.
- Upload bytes are encrypted as they stream into storage. The server does not write an uploaded plaintext file to disk. Downloads are size-limited, checked against a stored SHA-256 digest, authenticated by AES-GCM, and only then returned.
- Authorization is checked on every list, share, revoke, delete, and download operation. Files are returned as attachments with `application/octet-stream`, not rendered inline.
- Uploads are limited to 25 MiB. Names are reduced to a safe basename and bounded in length. File contents are treated as opaque bytes: CryptoShare does not execute, preview, or trust client-supplied MIME types.

**Deployment model:** this is server-side encryption, not end-to-end encryption. The running server needs the master key to decrypt authorized downloads, so a server administrator who controls the application process and its environment can access files. Use a unique, backed-up master key and protect the host and backups.

## Requirements

- Python 3.10 or newer
- pip
<<<<<<< HEAD
- Python 3.10 or newer (the npm shortcut uses Python's built-in `venv` module)
- Node.js and npm (only if you want to use the `npm run dev` shortcut)
=======
>>>>>>> abed07991f0b1c486bf8173eb677e105efe4d5e3
- A modern browser

## Run locally (Linux/macOS)

Run these commands from the project directory:

```bash
<<<<<<< HEAD
# 1. (Optional) Create a virtual environment and install dependencies manually.
#    `npm run dev` can create .venv and install dependencies for you.
=======
# 1. Create a virtual environment
>>>>>>> abed07991f0b1c486bf8173eb677e105efe4d5e3
python3 -m venv .venv

# 2. Activate it
source .venv/bin/activate

# 3. Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 4. Create local configuration and generate a master key
cp .env.example .env
python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('='))"
```

<<<<<<< HEAD
Copy the printed key into `.env`, replacing the value of `CRYPTOSHARE_MASTER_KEY`. Keep `.env` private and do not commit it. The sample `.env` uses local paths and HTTP cookie settings appropriate only for development.

```bash
# 5. Start the FastAPI server and frontend. If needed, this creates .venv,
#    installs requirements.txt, and opens the site in your default browser.
npm run dev
```

```bash
# 6. Open the frontend in a browser
xdg-open http://127.0.0.1:8000
```

`npm run dev` is only a convenience script: it creates a project-local `.venv` (and rebuilds it if its Python executable is broken), installs `requirements.txt` there if needed, then starts Uvicorn and opens the site in your default browser. It does not install Node packages; the frontend itself uses plain HTML, CSS, and JavaScript. Press Ctrl+C in the terminal to stop the server. If you prefer not to use npm, first create/activate a Python virtual environment and install `requirements.txt`, then load `.env` into your shell and run Uvicorn directly:
=======
Copy the printed key into `.env`, replacing the value of `CRYPTOSHARE_MASTER_KEY`. Keep `.env` private and do not commit it. The sample `.env` uses local paths and HTTP cookie settings appropriate only for development. Activate its values in the current terminal and start the application:
>>>>>>> abed07991f0b1c486bf8173eb677e105efe4d5e3

```bash
set -a
source .env
set +a
<<<<<<< HEAD
python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
=======

# 5. Start the FastAPI server (it also serves the frontend)
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

```bash
# 6. Open the frontend in a second terminal or browser
xdg-open http://127.0.0.1:8000
>>>>>>> abed07991f0b1c486bf8173eb677e105efe4d5e3
```

On macOS use `open http://127.0.0.1:8000`. On Windows PowerShell, create/activate the environment with:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

<<<<<<< HEAD
Generate a key with the Python command above and paste it into `.env`. Then start the app with:

```powershell
npm run dev
=======
Generate a key with the Python command above, paste it into `.env`, then set the variables in the PowerShell terminal:

```powershell
Get-Content .env | Where-Object { $_ -match '^[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object {
  $name, $value = $_ -split '=', 2
  Set-Item -Path "Env:$name" -Value $value
}
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
>>>>>>> abed07991f0b1c486bf8173eb677e105efe4d5e3
```

Open `http://127.0.0.1:8000` in a browser. Do not open `frontend/index.html` directly: the frontend needs the same-origin API served by FastAPI.

## Run tests

With the virtual environment activated:

```bash
pytest -q
```

The test suite covers registration, login, password hashing, CSRF/origin enforcement, key wrapping, encryption and integrity checks, file upload constraints, access control, sharing, and revocation. Tests use temporary databases and encrypted-file directories.

## Configuration

| Variable | Purpose |
|---|---|
| `CRYPTOSHARE_MASTER_KEY` | Required URL-safe Base64 encoding of exactly 32 random bytes. Generate it with the command above. |
| `CRYPTOSHARE_DB_PATH` | SQLite database path; defaults to `./data/cryptoshare.sqlite3`. |
| `CRYPTOSHARE_STORAGE_DIR` | Directory for encrypted file blobs; defaults to `./data/encrypted`. |
| `CRYPTOSHARE_COOKIE_SECURE` | Set to `true` when the site is served over HTTPS. Defaults to `false` for local HTTP. |

Keep the master key stable: replacing or losing it makes existing file keys, and therefore their files, unrecoverable. Back up the key separately from the database and encrypted file directory. Protect all three. The application creates the database and encrypted storage directory on startup.

The login throttle allows up to 10 failures per client IP in a rolling 15-minute window. It is in-process memory and resets on restart; for multi-worker or public deployments, place a shared rate limiter at the reverse proxy or use a shared service. SQLite and the local filesystem are intended for a single-host deployment.

## API overview

- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/files`, `POST /api/files`, `GET /api/files/{id}/download`, `DELETE /api/files/{id}`
- `GET /api/files/{id}/shares`, `POST /api/files/{id}/shares`, `DELETE /api/files/{id}/shares/{recipient_id}`
- `GET /api/shared`, `GET /api/csrf`, `GET /api/health`

The upload endpoint accepts the raw file body, an `X-File-Name` URL-encoded header, and `Content-Type: application/octet-stream`. State-changing API calls also require the CSRF cookie/header and a same-origin `Origin` header.

## Before deploying

Do not expose the development server directly to the internet. Use HTTPS through a trusted reverse proxy, set `CRYPTOSHARE_COOKIE_SECURE=true`, restrict access to the environment key and data directory, configure backups, and add an external/shared rate limiter if running multiple workers. The app deliberately has no public share links or third-party analytics.
