"""Password hashing, opaque tokens, and constant-time comparison."""

from __future__ import annotations

import hashlib
import hmac
import secrets


# ~16 MB per hash at these parameters: slow enough to matter, fast enough that
# a login costs a few tens of milliseconds on a small VPS.
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_KEY_LEN = 32
MIN_PASSWORD_LENGTH = 12


def new_salt() -> str:
    """Return a fresh hex salt."""
    return secrets.token_hex(16)


def hash_password(password: str, *, salt: str) -> str:
    """Derive the stored password hash (hex) for ``password``."""
    if not password:
        raise ValueError("password must not be empty")
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=bytes.fromhex(salt),
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=_KEY_LEN,
        maxmem=_SCRYPT_MAXMEM,
    )
    return digest.hex()


def verify_password(password: str, *, salt: str, expected_hash: str) -> bool:
    """Constant-time check of ``password`` against a stored hash."""
    try:
        candidate = hash_password(password, salt=salt)
    except ValueError:
        return False
    return hmac.compare_digest(candidate, expected_hash)


def new_token(nbytes: int = 32) -> str:
    """Return a URL-safe opaque token."""
    return secrets.token_urlsafe(nbytes)


def token_fingerprint(token: str) -> str:
    """Hash a bearer token before it is stored, so the DB never holds it."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def tokens_equal(left: str, right: str) -> bool:
    """Compare two tokens without leaking their length or prefix by timing."""
    return hmac.compare_digest(left, right)


__all__ = [
    "MIN_PASSWORD_LENGTH",
    "hash_password",
    "new_salt",
    "new_token",
    "token_fingerprint",
    "tokens_equal",
    "verify_password",
]
