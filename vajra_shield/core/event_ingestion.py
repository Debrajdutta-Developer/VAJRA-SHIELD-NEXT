"""Security Event Ingestion Pipeline for VAJRA-SHIELD-NEXT.

Parses and normalizes multi-format inputs:
- Structured JSON events
- Syslog RFC 5424 and RFC 3164
- ArcSight Common Event Format (CEF)
- Web Server Access / WAF logs (Apache/Nginx Combined Format)
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional

from vajra_shield.core.models import SecurityEvent, Severity


class IngestionError(Exception):
    """Raised when an incoming event format cannot be parsed."""
    pass


class EventIngestionPipeline:
    """Multi-format parsing and normalization engine."""

    # Regex patterns for fast, robust parsing
    RE_RFC5424 = re.compile(
        r"^<(?P<pri>\d+)>(?P<ver>\d+)\s+(?P<time>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<proc>\S+)\s+(?P<msgid>\S+)\s+(?P<msg>.*)$"
    )
    RE_RFC3164 = re.compile(
        r"^<(?P<pri>\d+)>(?P<time>[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<tag>[^:\s]+):\s*(?P<msg>.*)$"
    )
    RE_CEF = re.compile(
        r"^CEF:(?P<ver>\d+)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|(?P<dev_ver>[^|]*)\|(?P<sig_id>[^|]*)\|(?P<name>[^|]*)\|(?P<severity>[^|]*)\|(P<ext>.*)$"
    )
    RE_COMBINED_LOG = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+(?P<proto>[^"]+)"\s+(?P<status>\d+)\s+(?P<bytes>\S+)\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)"'
    )

    @classmethod
    def ingest(cls, raw: str, fmt: Optional[str] = None) -> SecurityEvent:
        """Ingests a raw log line or payload, auto-detecting the format if unspecified."""
        raw_clean = raw.strip()
        if not raw_clean:
            raise IngestionError("Cannot ingest empty payload.")

        if fmt == "json" or (fmt is None and (raw_clean.startswith("{") and raw_clean.endswith("}"))):
            return cls.parse_json(raw_clean)
        elif fmt == "cef" or (fmt is None and raw_clean.startswith("CEF:")):
            return cls.parse_cef(raw_clean)
        elif fmt == "syslog" or (fmt is None and raw_clean.startswith("<")):
            return cls.parse_syslog(raw_clean)
        elif fmt == "web" or (fmt is None and cls.RE_COMBINED_LOG.match(raw_clean)):
            return cls.parse_web_log(raw_clean)
        else:
            # Fallback to generic raw text ingestion
            return SecurityEvent(
                event_type="generic_text",
                raw_data=raw_clean,
                severity=Severity.INFO,
                payload={"raw_line": raw_clean},
            )

    @classmethod
    def parse_json(cls, raw: str) -> SecurityEvent:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise IngestionError(f"Invalid JSON payload: {exc}") from exc

        if not isinstance(data, dict):
            raise IngestionError("JSON root must be an object/dict.")

        event_type = data.get("event_type", "generic_json")
        severity = Severity.from_str(data.get("severity", "INFO"))
        source_ip = data.get("source_ip") or data.get("src_ip")
        dest_ip = data.get("dest_ip") or data.get("dst_ip")
        user = data.get("user") or data.get("username") or data.get("user_identity")
        action = data.get("action")
        protocol = data.get("protocol")
        tags = data.get("tags", [])
        payload = data.get("payload") if isinstance(data.get("payload"), dict) else data

        event = SecurityEvent(
            event_type=event_type,
            raw_data=raw,
            severity=severity,
            source_ip=str(source_ip) if source_ip else None,
            dest_ip=str(dest_ip) if dest_ip else None,
            user_identity=str(user) if user and user != "-" else None,
            action=str(action) if action else None,
            protocol=str(protocol) if protocol else None,
            payload=payload,
            tags=list(tags) if isinstance(tags, list) else [],
        )
        if "timestamp" in data and isinstance(data["timestamp"], str):
            event.timestamp = data["timestamp"]
        return event

    @classmethod
    def parse_syslog(cls, raw: str) -> SecurityEvent:
        match5424 = cls.RE_RFC5424.match(raw)
        if match5424:
            g = match5424.groupdict()
            pri = int(g["pri"])
            sev_num = pri & 7
            sev_map = {0: Severity.CRITICAL, 1: Severity.CRITICAL, 2: Severity.CRITICAL,
                       3: Severity.HIGH, 4: Severity.MEDIUM, 5: Severity.LOW, 6: Severity.INFO, 7: Severity.INFO}
            return SecurityEvent(
                event_type=f"syslog_{g['app']}",
                raw_data=raw,
                severity=sev_map.get(sev_num, Severity.INFO),
                source_ip=g["host"],
                timestamp=g["time"],
                payload={"app": g["app"], "procid": g["proc"], "msgid": g["msgid"], "message": g["msg"]},
                tags=["syslog", "rfc5424"],
            )

        match3164 = cls.RE_RFC3164.match(raw)
        if match3164:
            g = match3164.groupdict()
            pri = int(g["pri"])
            sev_num = pri & 7
            sev_map = {0: Severity.CRITICAL, 1: Severity.CRITICAL, 2: Severity.CRITICAL,
                       3: Severity.HIGH, 4: Severity.MEDIUM, 5: Severity.LOW, 6: Severity.INFO, 7: Severity.INFO}
            return SecurityEvent(
                event_type=f"syslog_{g['tag']}",
                raw_data=raw,
                severity=sev_map.get(sev_num, Severity.INFO),
                source_ip=g["host"],
                payload={"tag": g["tag"], "message": g["msg"]},
                tags=["syslog", "rfc3164"],
            )

        raise IngestionError("Unrecognized Syslog format.")

    @classmethod
    def parse_cef(cls, raw: str) -> SecurityEvent:
        # CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        parts = raw.split("|", 7)
        if len(parts) < 8:
            raise IngestionError("Malformed CEF string: insufficient header fields.")

        cef_ver, vendor, product, dev_ver, sig_id, name, raw_sev, ext = parts
        sev_int = 0
        try:
            sev_int = int(raw_sev)
        except ValueError:
            pass

        if sev_int >= 8:
            sev = Severity.CRITICAL
        elif sev_int >= 6:
            sev = Severity.HIGH
        elif sev_int >= 4:
            sev = Severity.MEDIUM
        elif sev_int >= 2:
            sev = Severity.LOW
        else:
            sev = Severity.INFO

        # Parse key=value pairs in extension
        payload: Dict[str, Any] = {
            "vendor": vendor,
            "product": product,
            "sig_id": sig_id,
            "name": name,
        }
        src_ip = None
        dst_ip = None
        src_user = None

        ext_pairs = re.findall(r'(\w+)=(?:(?:"([^"]*)")|(\S+))', ext)
        for key, v1, v2 in ext_pairs:
            val = v1 if v1 else v2
            payload[key] = val
            if key in ("src", "sourceIp", "shost"):
                src_ip = val
            elif key in ("dst", "destinationIp", "dhost"):
                dst_ip = val
            elif key in ("suser", "srcUser", "user"):
                src_user = val

        return SecurityEvent(
            event_type="cef_event",
            raw_data=raw,
            severity=sev,
            source_ip=src_ip,
            dest_ip=dst_ip,
            user_identity=src_user,
            action=name,
            payload=payload,
            tags=["cef", vendor.lower()],
        )

    @classmethod
    def parse_web_log(cls, raw: str) -> SecurityEvent:
        m = cls.RE_COMBINED_LOG.match(raw)
        if not m:
            raise IngestionError("Does not match combined web log regex.")
        d = m.groupdict()
        status_code = int(d["status"])

        sev = Severity.INFO
        if 400 <= status_code < 500:
            sev = Severity.LOW
        elif status_code >= 500:
            sev = Severity.MEDIUM

        return SecurityEvent(
            event_type="web_request",
            raw_data=raw,
            severity=sev,
            source_ip=d["ip"],
            user_identity=d["user"] if d["user"] != "-" else None,
            action=f"{d['method']} {d['uri']}",
            protocol=d["proto"],
            payload={
                "method": d["method"],
                "uri": d["uri"],
                "status": status_code,
                "bytes": d["bytes"],
                "referrer": d["referrer"],
                "user_agent": d["user_agent"],
            },
            tags=["web", "access_log"],
        )
