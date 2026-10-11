# VAJRA-SHIELD-NEXT — STRIDE Threat Model

**Platform:** VAJRA-SHIELD-NEXT
**Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
**Target:** Threat Ingestion, Detection Engine, Quarantine System, Cryptographic Audit Trail, Evidence Storage

---

## 1. System Assets & Trust Boundaries

```
[ External Untrusted Zone ]
   | (Web Clients, Log Sources, Attackers)
===|=============================================================================
[ Trust Boundary 1: Perimeter & Rate Limiter ]
   | (ThreatDefenseGuard, SlidingWindowRateLimiter, IP Quarantine Check)
   v
[ Trust Boundary 2: Authentication & Authorization ]
   | (HMAC Bearer Verification, Role-Based Access Control Matrices)
   v
[ Application Core ]
   | (EventIngestionPipeline, RuleEngine, CorrelationEngine, ResponseEngine)
===|=============================================================================
[ Trust Boundary 3: Persistence & Cryptographic Storage ]
   | (SQLite Database, SHA-256 Chained Audit Trail, Local Storage Provider)
```

### Critical Assets:
1. **Cryptographic Audit Trail**: Immutable historical records of security events and analyst actions.
2. **Detection Rules**: Threat signatures and correlation configurations.
3. **Forensic Evidence Artifacts**: Stored PCAPs, raw attack logs, and incident reports.
4. **User Credentials & Session Tokens**: Passwords, session secrets, and HMAC signing keys.
5. **Quarantine State**: Active IP blocklists and containment rules.

---

## 2. STRIDE Threat Analysis Matrix

| STRIDE Category | Threat Description | Architectural Mitigation | Residual Risk / Assumption |
|---|---|---|---|
| **Spoofing (Identity)** | Attacker attempts to forge session tokens to impersonate an Admin or Analyst. | Tokens signed using HMAC-SHA256 with 32-byte secret. Signatures verified with constant-time `secrets.compare_digest`. Passwords hashed with PBKDF2-HMAC-SHA256 (100k iterations). | Secret key compromise if `.env` is improperly exposed on the host filesystem. |
| **Tampering (Data)** | Attacker attempts to modify historical audit log records to conceal malicious activity. | Cryptographic append-only hash chaining (`prev_hash`). Changing any historical record breaks the SHA-256 link to the tip hash. | Direct physical disk destruction cannot be prevented purely by application software; off-site log replication required. |
| **Repudiation** | Analyst or Operator denies having triaged an alert or quarantined a host. | Every administrative, triage, and mitigation action logs the authenticated actor, action, timestamp, and details into the chained audit log. | Requires audit trail verification to be run routinely by Auditor role. |
| **Information Disclosure** | Attacker probes for database contents or leaks secrets via error messages. | Parameterized SQLite queries throughout; strict input validation; centralized `mask_secret()` preventing credential leakage; generic safe error responses (`_send_error_json`). | Debug mode must remain disabled (`VAJRA_DEBUG=false`) in production. |
| **Denial of Service** | Attacker floods event ingestion or login endpoints with high-volume traffic. | Sliding-window rate limiter per client IP enforcing 120 RPM and 30 req/sec burst limits; active automated IP quarantine upon repeated attack detection. | Volumetric layer-3/4 DDoS attacks require upstream network filtering (CDN, BGP Anycast, edge WAF). |
| **Elevation of Privilege** | Low-privileged Operator attempts to release IP quarantine or access Admin configuration. | Strict server-side RBAC enforcement using `check_permission()` on every protected route. Missing permission triggers immediate HTTP 403 and logged denial event. | Compromise of an Admin's primary credentials. |

---

## 3. Attack Surface & Trust Boundary Defenses

### 1. Ingestion Pipeline
- **Vector**: Maliciously crafted syslog/CEF/JSON payloads containing format string exploits or oversized buffers.
- **Mitigation**: Strict regex length bounds, defensive parsing, exception wrapping (`IngestionError`), payload sanitization.

### 2. Evidence Storage Provider
- **Vector**: Path traversal via `filename="../etc/shadow"` or `tenant_id="../../root"`.
- **Mitigation**: Filename sanitization rejecting `/`, `\`, null bytes, and regex matching `^[a-zA-Z0-9_\-\.]{1,255}$`. Tenant paths resolved and strictly validated to remain inside `base_dir`.

### 3. Database Access
- **Vector**: SQL injection via search parameters or raw event strings.
- **Mitigation**: Zero string interpolation in SQL statements. 100% parameterized query execution with tuples `(param1, param2)`.

---

## 4. Threat Model Sign-off & Recommendations
- **Periodic Key Rotation**: Implement an annual rotation procedure for `VAJRA_SECRET_KEY` and `VAJRA_STORAGE_KEY`.
- **Dual-Control on Quarantine**: For high-impact industrial operations, implement four-eyes approval before executing permanent CIDR blocks.
- **WORM Storage**: Stream audit logs to Write-Once-Read-Many (WORM) storage or external SIEM for multi-cloud redundancy.
