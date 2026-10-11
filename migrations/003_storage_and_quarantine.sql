-- ==============================================================================
-- VAJRA-SHIELD-NEXT — Migration 003: Quarantined IPs and Storage Registry
-- ==============================================================================

CREATE TABLE IF NOT EXISTS quarantined_ips (
    ip_address TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    quarantined_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    quarantined_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_quarantine_expires ON quarantined_ips (expires_at);

CREATE TABLE IF NOT EXISTS storage_objects (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256_checksum TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_storage_tenant ON storage_objects (tenant_id);
