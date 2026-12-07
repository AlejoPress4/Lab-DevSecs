"""Repositorio VULNERABLE controlado para evidenciar ataques de SQL Injection.

ADVERTENCIA: Este módulo existe EXCLUSIVAMENTE con fines educativos dentro del
laboratorio para demostrar el impacto de construir sentencias SQL mediante
concatenación directa (OWASP Top 10:2025 A03: Injection).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class VulnerableResponse:
    """Resultado de una consulta vulnerable incluyendo el SQL ejecutado."""

    success: bool
    executed_sql: str
    rows: list[dict[str, Any]]
    error: str | None = None


class VulnerableRepository:
    """Implementación insegura basada en concatenación directa de strings SQL."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def vulnerable_login(self, username: str, password: str) -> VulnerableResponse:
        # VULNERABILIDAD CRÍTICA: concatenación directa de entrada no confiable
        sql = (
            "SELECT id, username, email, role FROM users "
            f"WHERE username = '{username}' AND password_hash = '{password}'"
        )
        try:
            cursor = self.conn.execute(sql)
            rows = [dict(row) for row in cursor.fetchall()]
            return VulnerableResponse(
                success=len(rows) > 0,
                executed_sql=sql,
                rows=rows,
            )
        except sqlite3.Error as exc:
            return VulnerableResponse(
                success=False,
                executed_sql=sql,
                rows=[],
                error=str(exc),
            )

    def vulnerable_search_products(self, search_term: str) -> VulnerableResponse:
        # VULNERABILIDAD CRÍTICA: permite inyección UNION SELECT y volcado de tablas
        sql = (
            "SELECT id, name, category, price FROM products "
            f"WHERE name LIKE '%{search_term}%'"
        )
        try:
            cursor = self.conn.execute(sql)
            rows = [dict(row) for row in cursor.fetchall()]
            return VulnerableResponse(
                success=True,
                executed_sql=sql,
                rows=rows,
            )
        except sqlite3.Error as exc:
            return VulnerableResponse(
                success=False,
                executed_sql=sql,
                rows=[],
                error=str(exc),
            )
