"""Secure Password Hashing and Verification for VAJRA-SHIELD-NEXT.

Uses PBKDF2-HMAC-SHA256 with 100,000 iterations, 32-byte cryptographic salts,
and constant-time verification using secrets.compare_digest.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from typing import Tuple

PBKDF2_ITERATIONS = 100_000
SALT_BYTES = 32


def hash_password(password: str, salt_hex: str | None = None) -> Tuple[str, str]:
    """Hashes a password with PBKDF2-HMAC-SHA256.

    Returns:
        (password_hash_hex, salt_hex)
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    if salt_hex is None:
        salt = secrets.token_bytes(SALT_BYTES)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)

    derived = hashlib.pbkdf2_hmac(
        hash_name="sha256",
        password=password.encode("utf-8"),
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return derived.hex(), salt_hex


def verify_password(password: str, expected_hash_hex: str, salt_hex: str) -> bool:
    """Verifies a password against the expected hash using constant-time comparison."""
    if not password or not expected_hash_hex or not salt_hex:
        return False
    try:
        calculated_hash, _ = hash_password(password, salt_hex=salt_hex)
        return secrets.compare_digest(calculated_hash, expected_hash_hex)
    except Exception:
        return False
