import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import venv
import webbrowser
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
VENV = ROOT / ".venv"
REQUIREMENTS = ROOT / "requirements.txt"
ENV_FILE = ROOT / ".env"
URL = "http://127.0.0.1:8000"


def run(command: list[str]) -> None:
    subprocess.run(command, cwd=ROOT, check=True)


def python_is_usable(python: Path) -> bool:
    if not python.is_file():
        return False
    try:
        return subprocess.run(
            [str(python), "-c", "import sys; print(sys.version_info[:2])"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode == 0
    except OSError:
        return False


def create_virtual_environment() -> None:
    if VENV.is_symlink():
        raise SystemExit(
            f"{VENV} is a symlink, not a normal project virtual environment. "
            "Move it aside and run npm run dev again."
        )
    if VENV.exists():
        print("The existing .venv Python is unusable; rebuilding the project environment...", flush=True)
        shutil.rmtree(VENV)
    else:
        print("Creating the project virtual environment (.venv)...", flush=True)
    venv.EnvBuilder(with_pip=True, symlinks=(os.name != "nt")).create(VENV)


def main() -> None:
    if not ENV_FILE.is_file():
        raise SystemExit(
            "CryptoShare configuration is missing. Copy .env.example to .env, "
            "set CRYPTOSHARE_MASTER_KEY, then run npm run dev again."
        )

    if os.name == "nt":
        venv_python = VENV / "Scripts" / "python.exe"
    else:
        venv_python = VENV / "bin" / "python"

    if not python_is_usable(venv_python):
        create_virtual_environment()
    if not python_is_usable(venv_python):
        raise SystemExit(
            "Could not start Python from .venv after rebuilding it. "
            "Check your system Python installation and run: python3 -m venv .venv"
        )

    check_dependencies = [
        str(venv_python),
        "-c",
        "import argon2, cryptography, dotenv, email_validator, fastapi, uvicorn",
    ]
    dependencies_ready = subprocess.run(
        check_dependencies, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode == 0
    if not dependencies_ready:
        print("Installing CryptoShare's Python dependencies...", flush=True)
        run([str(venv_python), "-m", "pip", "install", "-r", str(REQUIREMENTS)])

    command = [
        str(venv_python), "-m", "uvicorn", "backend.main:app",
        "--reload", "--host", "127.0.0.1", "--port", "8000",
        "--env-file", str(ENV_FILE),
    ]
    print("Starting CryptoShare at http://127.0.0.1:8000 ...", flush=True)
    server = subprocess.Popen(command, cwd=ROOT)
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if server.poll() is not None:
                raise SystemExit(
                    f"CryptoShare server exited with status {server.returncode}. "
                    "Check whether port 8000 is already in use."
                )
            try:
                with urllib.request.urlopen(f"{URL}/api/health", timeout=1) as response:
                    if response.status == 200:
                        break
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(0.25)
        else:
            raise SystemExit("CryptoShare did not become ready within 45 seconds.")

        print(f"Opening {URL} in your default browser...", flush=True)
        opened = webbrowser.open(URL, new=2)
        if not opened:
            opener = "open" if sys.platform == "darwin" else "xdg-open"
            opener_path = shutil.which(opener) if os.name != "nt" else None
            if opener_path:
                subprocess.Popen(
                    [opener_path, URL],
                    cwd=ROOT,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                opened = True
        if not opened:
            print(f"Could not launch a browser automatically. Open {URL} manually.", flush=True)
        print("CryptoShare is running. Press Ctrl+C to stop it.", flush=True)
        server.wait()
    except KeyboardInterrupt:
        print("\nStopping CryptoShare...", flush=True)
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
