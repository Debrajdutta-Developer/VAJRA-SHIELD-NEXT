# VAJRA-SHIELD-NEXT — Production-Minded Cybersecurity Engineering Platform

Generated with Antigravity. Review code, test results, and security findings before production use.

## Security expectations
- Keep secrets out of source control; use environment variables or a secret manager.
- Validate untrusted input at trust boundaries and use parameterized database queries.
- Enforce authorization server-side on every protected operation.
- Use least privilege, secure sessions, safe errors, and rate limits where appropriate.
- Test denied access, permissions, and tenant isolation where relevant.
- Document setup, configuration, migrations, backups, restore, and limitations.

---

## 1. Executive Summary & Mission
**VAJRA-SHIELD-NEXT** is a unified, production-minded defensive security engineering platform designed for real-time threat detection, security-event ingestion, stateful correlation, automated incident mitigation, and tamper-evident audit logging.

Named after the mythical *Vajra* (symbolizing impenetrable defense and swift precision), VAJRA-SHIELD-NEXT operates as a lightweight, zero-external-dependency SOC engine and SIEM/SOAR core suitable for high-assurance, air-gapped, or cloud-native infrastructure.

---

## 2. Architecture & Modular Design

```
+-----------------------------------------------------------------------------------+
|                            VAJRA-SHIELD-NEXT ARCHITECTURE                         |
+-----------------------------------------------------------------------------------+
                                          |
  [ Ingestion Pipeline ]                  |   [ Defense & Control Engine ]
  - Syslog (RFC 5424 / RFC 3164)          |   - Detection Rule Engine (Sigma/JSON)
  - Common Event Format (CEF)             |   - Stateful Correlation Engine (Sliding Windows)
  - Web Server & WAF Combined Logs        |   - Active Mitigation (IP Quarantine / Lockout)
  - JSON Structured Security Events       |   - Threat Defense Guard & Rate Limiter
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                              Modular REST & Web API                               |
|   GET /api/v1/health       POST /api/v1/auth/login      POST /api/v1/events/ingest |
|   GET /api/v1/alerts       POST /api/v1/alerts/:id/triage  GET /api/v1/quarantine |
|   GET /api/v1/audit/verify POST /api/v1/storage/upload   GET /api/v1/storage/:t/:o|
+-----------------------------------------------------------------------------------+
         |                                  |                               |
         v                                  v                               v
[ Cryptographic Core ]             [ Relational Database ]         [ Evidence Storage ]
- SHA-256 Hash Chain Audit         - SQLite 3 with WAL Mode        - Local Storage Provider
- PBKDF2-HMAC-SHA256 Auth          - Strict Foreign Keys           - Tenant Directory Isolation
- HMAC-SHA256 Session Tokens       - Versioned Migrations (001-003)- MIME Whitelist & Size Limit
- Constant-Time Comparison         - Atomic Backup & Restore       - Signed HMAC Download Tokens
```

### Key Modules:
- **`vajra_shield/core/`**:
  - `event_ingestion.py`: Normalizes RFC 5424/3164 Syslog, CEF, Apache/Nginx WAF logs, and JSON events.
  - `rule_engine.py`: Declarative attack pattern matcher with MITRE ATT&CK technique mapping.
  - `correlation_engine.py`: Stateful sliding-window aggregator detecting brute-force bursts and scan sweeps.
  - `response_engine.py`: Active defense dispatcher managing dynamic IP quarantine with CIDR support and automated incident escalation.
  - `crypto_audit.py`: Append-only, SHA-256 chained hash audit log (mathematically detects log tampering).
- **`vajra_shield/auth/`**:
  - `password.py`: PBKDF2-HMAC-SHA256 (100,000 iterations, 32-byte salt, constant-time compare).
  - `sessions.py`: HMAC-SHA256 signed bearer session tokens with expiration and instant revocation list.
  - `rbac.py`: Role-Based Access Control matrix (`admin`, `analyst`, `auditor`, `operator`).
- **`vajra_shield/security/`**:
  - `rate_limiter.py`: Sliding-window rate limiter enforcing RPM and burst thresholds.
  - `input_validator.py`: Server-side boundary validation, path-traversal prevention, filename sanitization.
  - `threat_defense.py`: Pre-flight security guard blocking quarantined hosts and rate-limit abusers.
- **`vajra_shield/database/`**:
  - `connection.py`: Parameterized SQL queries, WAL journal mode, and atomic transactions.
  - `migrations.py`: Versioned migration runner tracking applied scripts in `_schema_migrations`.
  - `backup.py`: Online atomic database snapshots with restore verification.
- **`vajra_shield/storage/`**:
  - `local_storage.py`: Encrypted/authenticated object storage, tenant isolation, SHA-256 integrity, HMAC signed URLs, secure zeroization deletion.
- **`vajra_shield/web/`**:
  - Accessible WCAG 2.1 AA dashboard (dark mode, ARIA live regions, keyboard navigation).

---

## 3. Quick Start & Setup

### Requirements
- Python 3.10+ (Standard Library only; no external compiled packages required).
- Optional: Node.js 18+ (for running Node-based CI verification scripts).

### Environment Configuration
Copy the template and review settings:
```bash
cp .env.example .env
```

### Initialize Database & Migrations
```bash
python3 run_server.py --init-db
```

### Bootstrap Initial Admin User
```bash
python3 run_server.py --create-admin --username secadmin --password "VajraShield#SecurePass2026"
```

### Launch Production Server
```bash
python3 run_server.py --host 127.0.0.1 --port 8443
```
Access the dashboard at `http://127.0.0.1:8443/`.

---

## 4. Running Tests & Automated Verification

### Unified Test Harness
```bash
python3 run_tests.py
```

### Run via Pytest (when pytest is installed)
```bash
pytest -q
```

### Run Full Verification Script
```bash
bash scripts/verify_system.sh
```

### Run CI Layer Checks
```bash
npm run build         # Production frontend build & asset validation
npm test              # Frontend accessibility & contract tests
npm run lint          # Syntax & rule linting
npm run test:db       # Database migration & transaction tests
npm run test:storage  # Object storage & tenant isolation tests
```

---

## 5. Defensive Threat Detection Rules
The system ships with default detection rules in `rules/`:
| Rule ID | Threat / Attack Vector | MITRE ATT&CK | Engine | Default Action |
|---|---|---|---|---|
| `RULE-001` | Authentication Brute Force | T1110 (Credential Access) | Correlation (5 events / 60s) | IP Quarantine |
| `RULE-002` | SQL Injection Signature | T1190 (Initial Access) | Stateless Regex Signature | IP Quarantine & Critical Alert |
| `RULE-003` | Cross-Site Scripting (XSS) | T1190 (Initial Access) | Stateless Regex Signature | Alert & Rate-Throttle |
| `RULE-004` | Path Traversal / File Read | T1083 (Discovery) | Stateless Regex Signature | IP Quarantine |
| `RULE-005` | Network Port Sweep | T1046 (Network Discovery) | Correlation (10 events / 30s) | IP Quarantine |
| `RULE-006` | Unauthorized Privilege Escalation | T1078 (Privilege Escalation) | RBAC Denial Rule | Critical Incident Escalation |
| `RULE-007` | C2 Periodic Beaconing | T1071 (Command & Control) | Egress Correlation | Alert & Quarantine |

---

## 6. Cryptographic Audit Trail Verification
Every administrative, triage, and mitigation action is hashed and chained into an append-only sequence:
```
entry_hash = SHA-256(sequence_num | timestamp | actor | action | resource | details_json | prev_hash)
```
To verify the audit log integrity via API:
```bash
curl -s -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8443/api/v1/audit/verify
```
If any record is tampered with, truncated, or inserted, the verification returns `chain_valid: false` and the exact failing sequence number.

---

## 7. Reports & Documentation
- [TEST-REPORT.md](file:///data/data/com.termux/files/home/.agy-temp-workspaces/project.zqyRIU/reports/TEST-REPORT.md): Comprehensive test execution evidence across all layers.
- [SECURITY-REPORT.md](file:///data/data/com.termux/files/home/.agy-temp-workspaces/project.zqyRIU/reports/SECURITY-REPORT.md): Static analysis, dependency review, and security posture audit.
- [THREAT-MODEL.md](file:///data/data/com.termux/files/home/.agy-temp-workspaces/project.zqyRIU/reports/THREAT-MODEL.md): STRIDE threat modeling and mitigation matrix.
