"""Unit and Security Tests for Storage Layer, Access Control, and Tenant Isolation."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from vajra_shield.security.input_validator import ValidationError
from vajra_shield.storage.local_storage import LocalStorageProvider


class TestLocalStorage(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage = LocalStorageProvider(
            base_dir=self.temp_dir.name,
            signing_key="test-storage-key-secret-32-chars-long!",
            max_file_bytes=1024,  # 1 KB limit for testing
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_save_and_retrieve_object(self):
        tenant = "tenant_alpha"
        data = b'{"log": "incident snapshot"}'
        meta = self.storage.save_object(
            tenant_id=tenant,
            filename="incident_101.json",
            data=data,
            content_type="application/json",
        )
        self.assertEqual(meta.size_bytes, len(data))
        self.assertEqual(meta.tenant_id, tenant)

        fetched_meta, fetched_data = self.storage.get_object(tenant, meta.object_id)
        self.assertEqual(fetched_data, data)
        self.assertEqual(fetched_meta.sha256_checksum, meta.sha256_checksum)

    def test_reject_oversized_file(self):
        oversized = b"A" * 2048  # Exceeds 1024 bytes limit
        with self.assertRaises(ValidationError):
            self.storage.save_object(
                tenant_id="tenant_beta",
                filename="large.txt",
                data=oversized,
                content_type="text/plain",
            )

    def test_reject_prohibited_mime_type(self):
        data = b"MZ\x90\x00..."  # Executable
        with self.assertRaises(ValidationError):
            self.storage.save_object(
                tenant_id="tenant_beta",
                filename="payload.exe",
                data=data,
                content_type="application/x-msdownload",
            )

    def test_path_traversal_in_filename_rejected(self):
        with self.assertRaises(ValidationError):
            self.storage.save_object(
                tenant_id="tenant_gamma",
                filename="../../etc/passwd",
                data=b"test",
                content_type="text/plain",
            )

    def test_signed_token_lifecycle(self):
        tenant = "tenant_delta"
        data = b"forensic report content"
        meta = self.storage.save_object(
            tenant_id=tenant,
            filename="report.txt",
            data=data,
            content_type="text/plain",
        )

        # Generate signed token valid for 5 seconds
        token = self.storage.generate_signed_token(tenant, meta.object_id, ttl_seconds=5)
        self.assertIsNotNone(token)

        # Verify token
        verified = self.storage.verify_signed_token(token)
        self.assertEqual(verified, (tenant, meta.object_id))

        # Tampered token rejected
        tampered = token[:-4] + "ffff"
        self.assertIsNone(self.storage.verify_signed_token(tampered))

        # Expired token rejected
        expired_token = self.storage.generate_signed_token(tenant, meta.object_id, ttl_seconds=-1)
        self.assertIsNone(self.storage.verify_signed_token(expired_token))

    def test_tenant_isolation(self):
        data = b"Confidential Tenant A artifact"
        meta_a = self.storage.save_object(
            tenant_id="tenant_a",
            filename="artifact_a.json",
            data=data,
            content_type="application/json",
        )

        # Tenant B should NOT be able to access Tenant A's object
        with self.assertRaises(KeyError):
            self.storage.get_object("tenant_b", meta_a.object_id)

    def test_secure_deletion(self):
        meta = self.storage.save_object(
            tenant_id="tenant_shred",
            filename="sensitive.txt",
            data=b"Highly secret key material",
            content_type="text/plain",
        )
        deleted = self.storage.delete_object("tenant_shred", meta.object_id)
        self.assertTrue(deleted)
        with self.assertRaises(KeyError):
            self.storage.get_object("tenant_shred", meta.object_id)


if __name__ == "__main__":
    unittest.main()
