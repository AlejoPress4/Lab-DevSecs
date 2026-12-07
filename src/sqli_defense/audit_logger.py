"""Registro estructurado de eventos de seguridad (OWASP A09 / CloudSecurity §6)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class SecurityAuditLogger:
    """Registra eventos de seguridad en formato JSON Lines (JSONL)."""

    def __init__(self, log_path: str | Path = "logs/security_events.jsonl") -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.events: list[dict[str, Any]] = []

    def log_event(
        self,
        event_type: str,
        severity: str,
        endpoint: str,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "severity": severity,
            "endpoint": endpoint,
            "details": details,
        }
        self.events.append(record)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record
