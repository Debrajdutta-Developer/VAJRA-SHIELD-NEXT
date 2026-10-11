"""Storage Provider Interface and Mock Implementation for VAJRA-SHIELD-NEXT."""

from __future__ import annotations

import abc
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass
class StoredObjectMetadata:
    object_id: str
    tenant_id: str
    filename: str
    content_type: str
    size_bytes: int
    sha256_checksum: str
    created_at: str


class StorageProvider(abc.ABC):
    """Abstract interface for evidence and object storage providers."""

    @abc.abstractmethod
    def save_object(
        self,
        tenant_id: str,
        filename: str,
        data: bytes,
        content_type: str,
    ) -> StoredObjectMetadata:
        pass

    @abc.abstractmethod
    def get_object(self, tenant_id: str, object_id: str) -> Tuple[StoredObjectMetadata, bytes]:
        pass

    @abc.abstractmethod
    def delete_object(self, tenant_id: str, object_id: str) -> bool:
        pass

    @abc.abstractmethod
    def generate_signed_token(
        self,
        tenant_id: str,
        object_id: str,
        ttl_seconds: int = 300,
    ) -> str:
        pass

    @abc.abstractmethod
    def verify_signed_token(self, token: str) -> Optional[Tuple[str, str]]:
        """Verifies signed token and returns (tenant_id, object_id) or None."""
        pass


class MockStorageProvider(StorageProvider):
    """In-memory mock storage provider for testing."""

    def __init__(self) -> None:
        self.store: Dict[Tuple[str, str], Tuple[StoredObjectMetadata, bytes]] = {}

    def save_object(
        self,
        tenant_id: str,
        filename: str,
        data: bytes,
        content_type: str,
    ) -> StoredObjectMetadata:
        import hashlib
        import uuid
        from datetime import datetime, timezone

        obj_id = f"obj_{uuid.uuid4().hex[:12]}"
        checksum = hashlib.sha256(data).hexdigest()
        meta = StoredObjectMetadata(
            object_id=obj_id,
            tenant_id=tenant_id,
            filename=filename,
            content_type=content_type,
            size_bytes=len(data),
            sha256_checksum=checksum,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self.store[(tenant_id, obj_id)] = (meta, data)
        return meta

    def get_object(self, tenant_id: str, object_id: str) -> Tuple[StoredObjectMetadata, bytes]:
        key = (tenant_id, object_id)
        if key not in self.store:
            raise KeyError(f"Object {object_id} not found in tenant {tenant_id}")
        return self.store[key]

    def delete_object(self, tenant_id: str, object_id: str) -> bool:
        key = (tenant_id, object_id)
        if key in self.store:
            del self.store[key]
            return True
        return False

    def generate_signed_token(
        self,
        tenant_id: str,
        object_id: str,
        ttl_seconds: int = 300,
    ) -> str:
        return f"mock_token_{tenant_id}_{object_id}"

    def verify_signed_token(self, token: str) -> Optional[Tuple[str, str]]:
        if token.startswith("mock_token_"):
            parts = token.split("_", 3)
            if len(parts) == 4:
                return parts[2], parts[3]
        return None
