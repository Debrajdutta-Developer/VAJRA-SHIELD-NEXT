# VAJRA-SHIELD-NEXT
## Modular Defensive Security Engineering Platform

VAJRA-SHIELD-NEXT is a modular defensive-security research project for exploring security-event ingestion, rule-based detection, event correlation, access control, audit integrity, evidence storage, and analyst-facing workflows.

The repository contains a Python backend, a web interface, versioned SQLite migrations, rule definitions, automated tests, and GitHub Actions workflows. It is a research and engineering project—not a certified SIEM/SOAR product or a production security guarantee.

## Project scope

- **Event ingestion:** normalize structured JSON, Syslog, CEF, and web-server security events.
- **Detection:** evaluate configurable defensive detection rules.
- **Correlation:** group related events over bounded time windows.
- **Incident workflow:** represent alerts and controlled quarantine state.
- **Identity and access:** authenticate users and enforce role-based permissions.
- **Audit integrity:** link audit records with cryptographic hashes and verify the chain.
- **Evidence storage:** apply input validation, tenant-oriented path separation, and upload constraints.
- **Operator interface:** provide a browser dashboard for project workflows.

## Architecture

```text
Security Event Sources
        |
        v
Ingestion + Normalization
        |
        v
Detection Rules ---> Correlation Engine
        |                    |
        +---------+----------+
                  v
          Alert / Incident State
                  |
        +---------+----------+
        |                    |
        v                    v
 Access Control        Audit Ledger
        |                    |
        +---------+----------+
                  v
        Analyst API + Web UI
                  |
                  v
       Local Evidence Storage
```

Main source areas:

| Path | Responsibility |
|---|---|
| `vajra_shield/core/` | ingestion, detection, correlation, response, audit |
| `vajra_shield/auth/` | password handling, sessions, RBAC |
| `vajra_shield/api/` | HTTP API and request handlers |
| `vajra_shield/database/` | SQLite access, migrations, backup |
| `vajra_shield/storage/` | local evidence-storage provider |
| `vajra_shield/security/` | validation, rate limiting, defensive guards |
| `vajra_shield/web/` | dashboard assets |
| `rules/` | example detection-rule definitions |
| `tests/` | automated unit and integration tests |
| `reports/` | project test notes, security review notes, and threat model |

## Technology

- Python 3.10+
- SQLite
- Standard-library cryptographic primitives
- HTML, CSS, and JavaScript dashboard
- Node.js scripts for selected build and verification tasks
- GitHub Actions

## Quick start

Use a supported Python 3.10+ environment.

```bash
git clone https://github.com/Debrajdutta-Developer/VAJRA-SHIELD-NEXT.git
cd VAJRA-SHIELD-NEXT

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Review `.env.example` and the configuration code before running the application. Do not commit a populated `.env` file or reuse example credentials.

Initialize the database:

```bash
python3 run_server.py --init-db
```

For the initial administrator, use the application's supported bootstrap flow and provide a unique secret through a secure local prompt or environment configuration. Never place a real password in shell history, documentation, or source control.

Start the local development server:

```bash
python3 run_server.py --host 127.0.0.1 --port 8443
```

The configured port does not by itself imply HTTPS. Confirm the server's actual transport implementation before exposing it beyond localhost; use a correctly configured TLS-terminating reverse proxy for any authorized remote deployment.

## Tests and verification

Run the repository's test harness:

```bash
python3 run_tests.py
```

If the development dependency is installed:

```bash
pytest -q
```

Additional project checks:

```bash
bash scripts/verify_system.sh
npm run build
npm test
npm run lint
npm run test:db
npm run test:storage
```

The repository includes historical test and security reports in `reports/`. Their recorded results are point-in-time evidence for the commit and environment named in each report; rerun the checks against the current commit before relying on them. Passing tests and static-analysis checks do not constitute an independent security audit.

## Example detection coverage

The `rules/` directory contains examples covering authentication abuse, web input patterns, network discovery, and privilege-related events. Rule names and mappings are illustrative detection content; validate each rule against its implementation and test cases before operational use.

## Security boundaries

- Use only on systems, telemetry, and test environments you own or are explicitly authorized to assess.
- Keep secrets, tokens, private logs, and personal data out of Git.
- Treat automated alerts as leads for human investigation, not proof of compromise.
- Review quarantine and response behavior before enabling it in any environment.
- Do not expose the development server directly to the public internet.
- Do not treat the project as production-ready without a deployment-specific threat review, independent testing, secure secrets management, TLS configuration, monitoring, backup validation, and operational procedures.

## Current status

**Status: Active engineering / research project.**

The repository contains substantial application modules, tests, reports, and CI workflows. Feature completeness, deployment readiness, and security effectiveness must be assessed against the current source and a fresh test run. This README intentionally does not claim certification, guaranteed protection, or production readiness.

## Documentation

- [Test report](reports/TEST-REPORT.md)
- [Security review notes](reports/SECURITY-REPORT.md)
- [STRIDE threat model](reports/THREAT-MODEL.md)
- [Example rules](rules/)

## License

Apache-2.0. See [LICENSE](LICENSE).
