"""Cryptographic Session Tokens and Revocation for VAJRA-SHIELD-NEXT.

Implements HMAC-SHA256 signed bearer session tokens with expiration timestamps,
unique token identifiers (JTI), and memory/database revocation tracking.
"""

from __future__ import annotations

import base64
import hmac
import hashlib
import json
import secrets
import time
from typing import Any, Dict, Optional, Set


class SessionManager:
    """Signs, validates, and revokes HMAC-SHA256 session tokens."""

    def __init__(self, secret_key: str, default_ttl_seconds: int = 3600) -> None:
        self.secret_bytes = secret_key.encode("utf-8")
        self.default_ttl = default_ttl_seconds
        self._revoked_jtis: Set[str] = set()

    def create_token(
        self,
        user_id: str,
        username: str,
        role: str,
        ttl_seconds: Optional[int] = None,
    ) -> str:
        """Generates a cryptographically signed session token."""
        now = int(time.time())
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl
        jti = secrets.token_hex(16)

        payload = {
            "sub": user_id,
            "username": username,
            "role": role,
            "iat": now,
            "exp": now + ttl,
            "jti": jti,
        }

        payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        b64_payload = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")

        sig = hmac.new(self.secret_bytes, b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64_payload}.{sig}"

    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verifies an HMAC-SHA256 token and returns the payload if valid and unexpired."""
        if not token or "." not in token:
            return None

        parts = token.split(".", 1)
        if len(parts) != 2:
            return None

        b64_payload, signature = parts

        # Verify signature in constant time
        expected_sig = hmac.new(
            self.secret_bytes, b64_payload.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not secrets.compare_digest(expected_sig, signature):
            return None

        # Decode payload
        try:
            # Re-pad base64
            padded = b64_payload + "=" * (-len(b64_payload) % 4)
            payload_json = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
            payload = json.loads(payload_json)
        except Exception:
            return None

        # Check expiration
        now = int(time.time())
        if payload.get("exp", 0) <= now:
            return None

        # Check revocation
        if payload.get("jti") in self._revoked_jtis:
            return None

        return payload

    def revoke_token(self, token: str) -> bool:
        """Revokes a token by adding its unique JTI to the revocation list."""
        payload = self.verify_token(token)
        if payload and "jti" in payload:
            self._revoked_jtis.add(payload["jti"])
            return True
        return False
