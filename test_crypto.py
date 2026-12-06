import hashlib

import pytest
from cryptography.exceptions import InvalidTag

from backend.crypto_utils import (
    decode_master_key, generate_master_key, new_file_key, unwrap_file_key,
    wrap_file_key,
)
from backend.file_handler import IntegrityError, decrypt_file


def test_master_key_round_trip_and_validation():
    encoded = generate_master_key()
    assert len(decode_master_key(encoded)) == 32
    with pytest.raises(ValueError):
        decode_master_key("not-a-key")


def test_file_key_wrapping_round_trip():
    master = b"M" * 32
    file_key = new_file_key()
    nonce, wrapped = wrap_file_key(file_key, master, "file-1")
    assert unwrap_file_key(wrapped, nonce, master, "file-1") == file_key
    with pytest.raises(InvalidTag):
        unwrap_file_key(wrapped, nonce, master, "file-2")


def test_authenticated_decryption_and_ciphertext_integrity(tmp_path):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from backend.crypto_utils import wrap_file_key

    plaintext = b"private document contents"
    file_key, master_key, nonce = new_file_key(), b"K" * 32, b"N" * 12
    encryptor = Cipher(algorithms.AES(file_key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(b"cryptoshare-file-v1:file-test")
    encrypted = encryptor.update(plaintext) + encryptor.finalize() + encryptor.tag
    wrapped_nonce, wrapped_key = wrap_file_key(file_key, master_key, "file-test")
    file_id = "file-test"
    (tmp_path / file_id).write_bytes(encrypted)
    row = {
        "id": file_id, "size": len(plaintext), "nonce": nonce,
        "wrapped_key": wrapped_key, "wrapped_key_nonce": wrapped_nonce,
        "ciphertext_sha256": hashlib.sha256(encrypted).hexdigest(),
    }

    assert decrypt_file(row, str(tmp_path), master_key) == plaintext
    (tmp_path / file_id).write_bytes(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
    with pytest.raises(IntegrityError, match="integrity"):
        decrypt_file(row, str(tmp_path), master_key)
    tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
    row["ciphertext_sha256"] = hashlib.sha256(tampered).hexdigest()
    (tmp_path / file_id).write_bytes(tampered)
    with pytest.raises(IntegrityError, match="authenticate"):
        decrypt_file(row, str(tmp_path), master_key)
