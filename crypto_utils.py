import base64
import binascii
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def decode_master_key(value: str) -> bytes:
    try:
        key = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError("CRYPTOSHARE_MASTER_KEY must be URL-safe base64.") from exc
    if len(key) != 32:
        raise ValueError("CRYPTOSHARE_MASTER_KEY must decode to exactly 32 bytes.")
    return key


def generate_master_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")


def new_file_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def wrap_file_key(file_key: bytes, master_key: bytes, file_id: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    aad = b"cryptoshare-file-key-v1:" + file_id.encode("ascii")
    return nonce, AESGCM(master_key).encrypt(nonce, file_key, aad)


def unwrap_file_key(wrapped_key: bytes, nonce: bytes, master_key: bytes, file_id: str) -> bytes:
    aad = b"cryptoshare-file-key-v1:" + file_id.encode("ascii")
    return AESGCM(master_key).decrypt(nonce, wrapped_key, aad)


def ciphertext_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
