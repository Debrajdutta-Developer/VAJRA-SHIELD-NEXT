"""HTTP REST API Server and Static Asset Handler for VAJRA-SHIELD-NEXT.

Standard library http.server based architecture for zero external runtime dependencies,
hardened with security headers, RBAC verification, and rate limiting.
"""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from vajra_shield.api.handlers import VajraApp
from vajra_shield.auth.rbac import Permission, check_permission
from vajra_shield.core.models import AlertStatus

logger = logging.getLogger("vajra.server")


class VajraHTTPRequestHandler(BaseHTTPRequestHandler):
    """Hardened HTTP request handler for VAJRA-SHIELD-NEXT."""

    server_version = "VAJRA-SHIELD/1.0"
    sys_version = ""

    @property
    def app(self) -> VajraApp:
        return self.server.app  # type: ignore

    def _send_security_headers(self, content_type: str = "application/json") -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'",
        )
        self.send_header("Cache-Control", "no-store, max-age=0")

    def _send_json_response(self, status_code: int, data: Any) -> None:
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self._send_security_headers("application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _send_error_json(self, status_code: int, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        body: Dict[str, Any] = {"error": message, "status": status_code}
        if details:
            body["details"] = details
        self._send_json_response(status_code, body)

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        try:
            content_len = int(self.headers.get("Content-Length", 0))
            if content_len == 0:
                return {}
            raw_body = self.rfile.read(content_len).decode("utf-8")
            return json.loads(raw_body)
        except Exception as exc:
            logger.warning("Failed to parse request JSON: %s", exc)
            return None

    def _get_authenticated_user(self) -> Optional[Dict[str, Any]]:
        """Extracts and validates the bearer token from the Authorization header."""
        auth_hdr = self.headers.get("Authorization", "")
        if not auth_hdr.startswith("Bearer "):
            return None
        token = auth_hdr.split(" ", 1)[1].strip()
        return self.app.session_manager.verify_token(token)

    def _check_pre_flight_defense(self) -> bool:
        """Evaluates IP quarantine and rate limiting before routing."""
        client_ip = self.client_address[0]
        allowed, status, reason = self.app.threat_guard.evaluate_client(client_ip, self.path)
        if not allowed:
            self._send_error_json(status, reason)
            return False
        return True

    # --------------------------------------------------------------------------
    # GET Routing
    # --------------------------------------------------------------------------
    def do_GET(self) -> None:
        if not self._check_pre_flight_defense():
            return

        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path

        # 1. Static UI routes
        if path in ("/", "/index.html"):
            self._serve_static_file("vajra_shield/web/index.html", "text/html; charset=utf-8")
            return
        elif path.startswith("/static/"):
            rel_path = path.lstrip("/")
            full_path = Path("vajra_shield/web") / rel_path
            mime, _ = mimetypes.guess_type(str(full_path))
            self._serve_static_file(str(full_path), mime or "text/plain")
            return

        # 2. Public health check
        if path == "/api/v1/health":
            self._send_json_response(200, {
                "status": "HEALTHY",
                "version": "1.0.0",
                "database": "OK" if self.app.db.check_integrity() else "DEGRADED",
                "quarantined_ips": len(self.app.response_engine.quarantine_registry),
                "total_alerts": len(self.app.alerts),
                "total_events": len(self.app.events),
            })
            return

        # 3. Authenticated API endpoints
        user = self._get_authenticated_user()

        if path == "/api/v1/alerts":
            if not user or not check_permission(user["role"], Permission.ALERTS_READ):
                self._send_error_json(403, "Forbidden: Insufficient privileges to view alerts.")
                return
            self._send_json_response(200, [a.to_dict() for a in self.app.alerts])
            return

        elif path == "/api/v1/events":
            if not user or not check_permission(user["role"], Permission.EVENTS_READ):
                self._send_error_json(403, "Forbidden: Insufficient privileges to view events.")
                return
            self._send_json_response(200, [e.to_dict() for e in self.app.events])
            return

        elif path == "/api/v1/incidents":
            if not user or not check_permission(user["role"], Permission.INCIDENTS_READ):
                self._send_error_json(403, "Forbidden: Insufficient privileges to view incidents.")
                return
            self._send_json_response(200, [i.to_dict() for i in self.app.response_engine.incidents])
            return

        elif path == "/api/v1/quarantine":
            if not user or not check_permission(user["role"], Permission.QUARANTINE_READ):
                self._send_error_json(403, "Forbidden: Insufficient privileges to view quarantine.")
                return
            self.app.response_engine.prune_expired()
            self._send_json_response(200, [q.to_dict() for q in self.app.response_engine.quarantine_registry.values()])
            return

        elif path == "/api/v1/audit/verify":
            if not user or not check_permission(user["role"], Permission.AUDIT_VERIFY):
                self._send_error_json(403, "Forbidden: Auditor or Admin role required.")
                return
            valid, msg, bad_seq = self.app.audit_trail.verify_chain(self.app.audit_trail.records)
            self._send_json_response(200, {
                "chain_valid": valid,
                "message": msg,
                "invalid_sequence": bad_seq,
                "total_records": len(self.app.audit_trail.records),
                "tip_hash": self.app.audit_trail.tip_hash,
            })
            return

        elif path == "/api/v1/audit":
            if not user or not check_permission(user["role"], Permission.AUDIT_READ):
                self._send_error_json(403, "Forbidden: Auditor or Admin role required.")
                return
            self._send_json_response(200, [r.to_dict() for r in self.app.audit_trail.records])
            return

        elif path.startswith("/api/v1/storage/"):
            # Format: /api/v1/storage/{tenant_id}/{object_id}
            parts = path.strip("/").split("/")
            if len(parts) == 5:
                tenant_id, object_id = parts[3], parts[4]
                # Check signed token in query params or bearer user
                query = urllib.parse.parse_qs(parsed_url.query)
                token = query.get("token", [None])[0]

                is_authorized = False
                if token:
                    verified = self.app.storage.verify_signed_token(token)
                    if verified and verified == (tenant_id, object_id):
                        is_authorized = True

                if not is_authorized:
                    if user and check_permission(user["role"], Permission.STORAGE_READ):
                        is_authorized = True

                if not is_authorized:
                    self._send_error_json(403, "Forbidden: Missing valid download token or session.")
                    return

                try:
                    meta, data = self.app.storage.get_object(tenant_id, object_id)
                    self.send_response(200)
                    self._send_security_headers(meta.content_type)
                    self.send_header("Content-Disposition", f'attachment; filename="{meta.filename}"')
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                except KeyError:
                    self._send_error_json(404, "Artifact object not found.")
                    return
                except Exception as exc:
                    self._send_error_json(500, f"Error retrieving object: {exc}")
                    return

        self._send_error_json(404, "Endpoint not found.")

    # --------------------------------------------------------------------------
    # POST Routing
    # --------------------------------------------------------------------------
    def do_POST(self) -> None:
        if not self._check_pre_flight_defense():
            return

        path = urllib.parse.urlparse(self.path).path

        # 1. Authentication: Login
        if path == "/api/v1/auth/login":
            body = self._read_json_body()
            if not body or "username" not in body or "password" not in body:
                self._send_error_json(400, "Missing username or password.")
                return
            ok, token, user_data = self.app.authenticate_user(body["username"], body["password"])
            if not ok or not token:
                self._send_error_json(401, "Invalid credentials.")
                return
            self._send_json_response(200, {"token": token, "user": user_data})
            return

        # 2. Authentication: Logout
        elif path == "/api/v1/auth/logout":
            auth_hdr = self.headers.get("Authorization", "")
            if auth_hdr.startswith("Bearer "):
                token = auth_hdr.split(" ", 1)[1].strip()
                self.app.session_manager.revoke_token(token)
            self._send_json_response(200, {"message": "Logged out successfully."})
            return

        # 3. Security Event Ingestion
        elif path == "/api/v1/events/ingest":
            user = self._get_authenticated_user()
            if not user or not check_permission(user["role"], Permission.EVENTS_INGEST):
                self._send_error_json(403, "Forbidden: Ingestion privileges required.")
                return

            body = self._read_json_body()
            if not body:
                self._send_error_json(400, "Empty payload.")
                return

            # Support single event or batch events
            events_data = body.get("events") if "events" in body else [body]
            processed_count = 0
            generated_alerts = []

            for item in events_data:
                raw_str = json.dumps(item) if isinstance(item, dict) else str(item)
                try:
                    event, alerts = self.app.ingest_event(raw_str, fmt="json" if isinstance(item, dict) else None)
                    processed_count += 1
                    generated_alerts.extend([a.to_dict() for a in alerts])
                except Exception as exc:
                    logger.warning("Event ingestion failed: %s", exc)

            self._send_json_response(200, {
                "ingested": processed_count,
                "alerts_triggered": len(generated_alerts),
                "alerts": generated_alerts,
            })
            return

        # 4. Alert Triage
        elif path.startswith("/api/v1/alerts/") and path.endswith("/triage"):
            user = self._get_authenticated_user()
            if not user or not check_permission(user["role"], Permission.ALERTS_WRITE):
                self._send_error_json(403, "Forbidden: Analyst or Admin privileges required.")
                return

            parts = path.strip("/").split("/")
            alert_id = parts[3]
            body = self._read_json_body()
            new_status = body.get("status", "").upper() if body else ""

            valid_statuses = [s.value for s in AlertStatus]
            if new_status not in valid_statuses:
                self._send_error_json(400, f"Invalid status. Must be one of: {valid_statuses}")
                return

            found = False
            for a in self.app.alerts:
                if a.id == alert_id:
                    a.status = AlertStatus[new_status]
                    found = True
                    break

            if not found:
                self._send_error_json(404, "Alert ID not found.")
                return

            self.app.log_audit(user["username"], "TRIAGE_ALERT", f"alert:{alert_id}", {"new_status": new_status})
            self._send_json_response(200, {"message": f"Alert {alert_id} triaged to {new_status}"})
            return

        # 5. Quarantine Management: Add IP
        elif path == "/api/v1/quarantine":
            user = self._get_authenticated_user()
            if not user or not check_permission(user["role"], Permission.QUARANTINE_MANAGE):
                self._send_error_json(403, "Forbidden: Admin privileges required to manage quarantine.")
                return

            body = self._read_json_body()
            if not body or "ip" not in body or "reason" not in body:
                self._send_error_json(400, "Missing required fields: ip, reason.")
                return

            try:
                rec = self.app.response_engine.quarantine_ip(
                    ip=body["ip"],
                    reason=body["reason"],
                    duration_seconds=body.get("duration_seconds"),
                    actor=user["username"],
                )
                self._send_json_response(201, rec.to_dict())
            except ValueError as exc:
                self._send_error_json(400, str(exc))
            return

        # 6. Storage: Artifact Upload
        elif path == "/api/v1/storage/upload":
            user = self._get_authenticated_user()
            if not user or not check_permission(user["role"], Permission.STORAGE_UPLOAD):
                self._send_error_json(403, "Forbidden: Storage upload privileges required.")
                return

            body = self._read_json_body()
            if not body or "filename" not in body or "data_base64" not in body:
                self._send_error_json(400, "Missing required fields: filename, data_base64.")
                return

            import base64
            try:
                raw_bytes = base64.b64decode(body["data_base64"])
                content_type = body.get("content_type", "application/octet-stream")
                tenant_id = body.get("tenant_id", "default_tenant")

                meta = self.app.storage.save_object(
                    tenant_id=tenant_id,
                    filename=body["filename"],
                    data=raw_bytes,
                    content_type=content_type,
                )

                # Generate signed token
                signed_token = self.app.storage.generate_signed_token(tenant_id, meta.object_id)
                self.app.log_audit(
                    user["username"],
                    "UPLOAD_ARTIFACT",
                    f"artifact:{meta.object_id}",
                    {"filename": meta.filename, "size": meta.size_bytes},
                )

                self._send_json_response(201, {
                    "object_id": meta.object_id,
                    "filename": meta.filename,
                    "size_bytes": meta.size_bytes,
                    "checksum": meta.sha256_checksum,
                    "download_url": f"/api/v1/storage/{tenant_id}/{meta.object_id}?token={signed_token}",
                })
            except Exception as exc:
                self._send_error_json(400, f"Upload error: {exc}")
            return

        self._send_error_json(404, "Endpoint not found.")

    # --------------------------------------------------------------------------
    # DELETE Routing
    # --------------------------------------------------------------------------
    def do_DELETE(self) -> None:
        if not self._check_pre_flight_defense():
            return

        path = urllib.parse.urlparse(self.path).path

        if path.startswith("/api/v1/quarantine/"):
            user = self._get_authenticated_user()
            if not user or not check_permission(user["role"], Permission.QUARANTINE_MANAGE):
                self._send_error_json(403, "Forbidden: Admin privileges required to release quarantine.")
                return

            ip_to_release = path.split("/api/v1/quarantine/")[1].strip()
            released = self.app.response_engine.release_ip(ip_to_release, actor=user["username"])
            if released:
                self._send_json_response(200, {"message": f"IP {ip_to_release} released from quarantine."})
            else:
                self._send_error_json(404, f"IP {ip_to_release} was not in active quarantine.")
            return

        self._send_error_json(404, "Endpoint not found.")

    def _serve_static_file(self, rel_path: str, content_type: str) -> None:
        p = Path(rel_path)
        if not p.is_file():
            self._send_error_json(404, "File not found.")
            return
        content = p.read_bytes()
        self.send_response(200)
        self._send_security_headers(content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress standard http.server stdout noisy logging."""
        pass
