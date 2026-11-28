"""Encryption for credential profiles.

Profiles hold BYO provider secrets, so the database stores ciphertext and the
key lives in its own file beside it. A stolen ``console.db`` is useless without
``secrets.key``, and the operator can rotate or remove it deliberately.
"""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Any

from cryptography.fernet import Fernet, InvalidToken


if TYPE_CHECKING:
    from pathlib import Path


KEY_FILE = "secrets.key"


class SecretError(RuntimeError):
    """The key is missing, unreadable, or the payload cannot be decrypted."""


def _key_path(data_dir: Path) -> Path:
    return data_dir / KEY_FILE


def load_key(data_dir: Path) -> bytes:
    """Read the console key, creating it owner-only on first use."""
    path = _key_path(data_dir)
    if path.is_file():
        payload = path.read_bytes().strip()
        if not payload:
            raise SecretError(f"{path} is empty; restore it or delete it to rotate")
        return payload
    key = Fernet.generate_key()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Create with 0600 from the start rather than chmod after the fact, so the
    # key is never world-readable, even briefly.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(key)
    return key


def cipher(data_dir: Path) -> Fernet:
    return Fernet(load_key(data_dir))


def encrypt_fields(data_dir: Path, fields: dict[str, Any]) -> str:
    payload = json.dumps(fields, sort_keys=True).encode("utf-8")
    return cipher(data_dir).encrypt(payload).decode("ascii")


def decrypt_fields(data_dir: Path, token: str) -> dict[str, Any]:
    try:
        payload = cipher(data_dir).decrypt(token.encode("ascii"))
    except (InvalidToken, ValueError) as exc:
        raise SecretError("stored credentials cannot be decrypted with this key") from exc
    decoded = json.loads(payload.decode("utf-8"))
    if not isinstance(decoded, dict):
        raise SecretError("stored credentials are malformed")
    return decoded


__all__ = ["KEY_FILE", "SecretError", "cipher", "decrypt_fields", "encrypt_fields", "load_key"]
