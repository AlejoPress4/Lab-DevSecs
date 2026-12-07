"""Repositorio SEGURO con Defensa en Profundidad contra SQL Injection.

Capas implementadas según OWASP SQL Injection Prevention Cheat Sheet:
  - Capa 1 (Primaria): Consultas parametrizadas (Prepared Statements con `?`).
  - Capa 2 (Preventiva): `SQLiGuard` (allow-list + detección de anomalías SQLi).
  - Capa 3 (Detección/Auditoría): Registro JSON de eventos bloqueados (OWASP A09).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any

from .audit_logger import SecurityAuditLogger
from .database import verify_password
from .sqli_guard import InspectionResult, SQLiGuard


@dataclass(frozen=True)
class SecureResponse:
    """Resultado de una operación segura con trazabilidad de bloqueo."""

    success: bool
    blocked_by_guard: bool
    inspection: InspectionResult
    rows: list[dict[str, Any]]
    message: str


class SecureRepository:
    """Implementación segura usando SQLiGuard + Consultas Parametrizadas."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        guard: SQLiGuard | None = None,
        audit_logger: SecurityAuditLogger | None = None,
    ) -> None:
        self.conn = conn
        self.guard = guard or SQLiGuard()
        self.audit_logger = audit_logger or SecurityAuditLogger()

    def secure_login(self, username: str, password: str) -> SecureResponse:
        # Capa 2: Inspección y validación estricta del nombre de usuario
        inspection = self.guard.inspect(username, context="username")
        if not inspection.allowed:
            self.audit_logger.log_event(
                event_type="SQLI_BLOCKED",
                severity=inspection.risk_level,
                endpoint="secure_login",
                details={
                    "field": "username",
                    "raw_input_preview": username[:80],
                    "matched_rules": list(inspection.matched_rules),
                    "reason": inspection.reason,
                },
            )
            return SecureResponse(
                success=False,
                blocked_by_guard=True,
                inspection=inspection,
                rows=[],
                message=f"Solicitud bloqueada: {inspection.reason}",
            )

        # Capa 1: Consulta parametrizada (separa código SQL de los datos)
        cursor = self.conn.execute(
            "SELECT id, username, email, role, password_hash FROM users WHERE username = ?",
            (inspection.normalized_input,),
        )
        row = cursor.fetchone()
        if row is None or not verify_password(password, row["password_hash"]):
            self.audit_logger.log_event(
                event_type="AUTH_FAILED",
                severity="LOW",
                endpoint="secure_login",
                details={"username": inspection.normalized_input},
            )
            return SecureResponse(
                success=False,
                blocked_by_guard=False,
                inspection=inspection,
                rows=[],
                message="Credenciales inválidas.",
            )

        safe_user = {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"],
        }
        return SecureResponse(
            success=True,
            blocked_by_guard=False,
            inspection=inspection,
            rows=[safe_user],
            message="Autenticación exitosa.",
        )

    def secure_search_products(self, search_term: str) -> SecureResponse:
        # Capa 2: Validación y detección de anomalías SQLi
        inspection = self.guard.inspect(search_term, context="search_term")
        if not inspection.allowed:
            self.audit_logger.log_event(
                event_type="SQLI_BLOCKED",
                severity=inspection.risk_level,
                endpoint="secure_search_products",
                details={
                    "field": "search_term",
                    "raw_input_preview": search_term[:80],
                    "matched_rules": list(inspection.matched_rules),
                    "reason": inspection.reason,
                },
            )
            return SecureResponse(
                success=False,
                blocked_by_guard=True,
                inspection=inspection,
                rows=[],
                message=f"Búsqueda bloqueada: {inspection.reason}",
            )

        # Capa 1: Consulta parametrizada (incluso entradas legítimas como "O'Connor" son seguras)
        like_param = f"%{inspection.normalized_input}%"
        cursor = self.conn.execute(
            "SELECT id, name, category, price FROM products WHERE name LIKE ?",
            (like_param,),
        )
        rows = [dict(r) for r in cursor.fetchall()]
        return SecureResponse(
            success=True,
            blocked_by_guard=False,
            inspection=inspection,
            rows=rows,
            message=f"{len(rows)} producto(s) encontrado(s).",
        )
