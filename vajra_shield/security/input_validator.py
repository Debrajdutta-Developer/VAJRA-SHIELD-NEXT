"""Server-Side Input Validation and Sanitization for VAJRA-SHIELD-NEXT.

Enforces strict trust boundaries, prevents directory traversal, null-byte injection,
and validates IP addresses and field constraints.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional


class ValidationError(Exception):
    """Raised when an untrusted input fails validation checks."""
    pass


RE_SAFE_FILENAME = re.compile(r"^[a-zA-Z0-9_\-\.]{1,255}$")
RE_SAFE_IDENTIFIER = re.compile(r"^[a-zA-Z0-9_\-]{1,64}$")


def validate_ip(ip: str | None) -> Optional[str]:
    """Validates IPv4 or IPv6 address string. Returns normalized IP or raises ValidationError."""
    if ip is None:
        return None
    ip_clean = ip.strip()
    try:
        addr = ipaddress.ip_address(ip_clean)
        return str(addr)
    except ValueError as err:
        raise ValidationError(f"Invalid IP address format: {ip}") from err


def validate_filename(filename: str) -> str:
    """Validates that a filename contains no directory traversal, null bytes, or dangerous symbols."""
    if not filename:
        raise ValidationError("Filename cannot be empty.")
    if "\0" in filename:
        raise ValidationError("Null byte detected in filename.")
    if "/" in filename or "\\" in filename or ".." in filename:
        raise ValidationError("Path traversal sequence detected in filename.")
    clean = filename.strip()
    if not RE_SAFE_FILENAME.match(clean):
        raise ValidationError(f"Filename contains illegal characters: {filename}")
    return clean


def validate_identifier(val: str, field_name: str = "identifier") -> str:
    """Validates alphanumeric identifiers (IDs, usernames, keys)."""
    if not val:
        raise ValidationError(f"{field_name} cannot be empty.")
    clean = val.strip()
    if not RE_SAFE_IDENTIFIER.match(clean):
        raise ValidationError(f"{field_name} contains invalid characters: {val}")
    return clean


def validate_string_length(val: str, min_len: int, max_len: int, field_name: str) -> str:
    """Ensures string length is within safe bounds."""
    if not isinstance(val, str):
        raise ValidationError(f"{field_name} must be a string.")
    if len(val) < min_len or len(val) > max_len:
        raise ValidationError(
            f"{field_name} length must be between {min_len} and {max_len} characters."
        )
    return val
