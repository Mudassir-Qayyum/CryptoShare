import hashlib
import os
import re
import tempfile
import uuid
from pathlib import Path
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from .crypto_utils import new_file_key, unwrap_file_key, wrap_file_key
from .database import connect

MAX_FILE_SIZE = 25 * 1024 * 1024
SAFE_FILENAME = re.compile(r"[\x00-\x1f\x7f/\\]")


class InvalidUpload(Exception):
    pass


class IntegrityError(Exception):
    pass


def clean_filename(filename: str) -> str:
    filename = Path(filename.replace("\\", "/")).name
    filename = SAFE_FILENAME.sub("_", filename).strip(" .")
    if not filename or len(filename) > 180:
        raise InvalidUpload("Filename must be between 1 and 180 characters.")
    return filename


async def encrypt_upload(request, db_path: str, storage_dir: str, owner_id: int,
                         filename: str, master_key: bytes) -> dict:
    filename = clean_filename(filename)
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/octet-stream":
        raise InvalidUpload("Uploads must use application/octet-stream.")
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_FILE_SIZE:
                raise InvalidUpload("Files must be 25 MB or smaller.")
        except ValueError as exc:
            raise InvalidUpload("Invalid content length.") from exc

    file_id = uuid.uuid4().hex
    file_key = new_file_key()
    nonce = os.urandom(12)
    encryptor = Cipher(algorithms.AES(file_key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(b"cryptoshare-file-v1:" + file_id.encode("ascii"))
    digest = hashlib.sha256()
    size = 0
    root = Path(storage_dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".upload-", dir=root)
    final_path = root / file_id
    try:
        with os.fdopen(fd, "wb") as target:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_FILE_SIZE:
                    raise InvalidUpload("Files must be 25 MB or smaller.")
                encrypted = encryptor.update(chunk)
                if encrypted:
                    target.write(encrypted)
                    digest.update(encrypted)
            final_chunk = encryptor.finalize()
            if final_chunk:
                target.write(final_chunk)
                digest.update(final_chunk)
            target.write(encryptor.tag)
            digest.update(encryptor.tag)
            target.flush()
            os.fsync(target.fileno())

        wrapped_nonce, wrapped_key = wrap_file_key(file_key, master_key, file_id)
        os.replace(temporary_name, final_path)
        try:
            with connect(db_path) as db:
                db.execute(
                    """INSERT INTO files
                       (id, owner_id, filename, size, nonce, wrapped_key,
                        wrapped_key_nonce, ciphertext_sha256)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (file_id, owner_id, filename, size, nonce, wrapped_key,
                     wrapped_nonce, digest.hexdigest()),
                )
        except Exception:
            final_path.unlink(missing_ok=True)
            raise
    except Exception:
        Path(temporary_name).unlink(missing_ok=True)
        raise
    return {"id": file_id, "filename": filename, "size": size}


def decrypt_file(file_row, storage_dir: str, master_key: bytes) -> bytes:
    path = Path(storage_dir) / file_row["id"]
    try:
        ciphertext = path.read_bytes()
        if not hashlib.sha256(ciphertext).hexdigest() == file_row["ciphertext_sha256"]:
            raise IntegrityError("Stored file integrity verification failed.")
        if len(ciphertext) < 16:
            raise IntegrityError("Stored file is truncated.")
        file_key = unwrap_file_key(
            file_row["wrapped_key"], file_row["wrapped_key_nonce"], master_key, file_row["id"]
        )
        return _decrypt_gcm(file_key, file_row["nonce"], ciphertext, file_row["size"], file_row["id"])
    except IntegrityError:
        raise
    except Exception as exc:
        raise IntegrityError("Unable to authenticate or decrypt this file.") from exc


def _decrypt_gcm(file_key: bytes, nonce: bytes, ciphertext_and_tag: bytes, size: int,
                 file_id: str) -> bytes:
    if len(ciphertext_and_tag) != size + 16:
        raise IntegrityError("Stored file is truncated.")
    decryptor = Cipher(
        algorithms.AES(file_key), modes.GCM(nonce, ciphertext_and_tag[-16:])
    ).decryptor()
    decryptor.authenticate_additional_data(b"cryptoshare-file-v1:" + file_id.encode("ascii"))
    plaintext = decryptor.update(ciphertext_and_tag[:-16]) + decryptor.finalize()
    if len(plaintext) != size:
        raise IntegrityError("Stored file size does not match its metadata.")
    return plaintext


def download_headers(filename: str) -> dict[str, str]:
    return {
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
