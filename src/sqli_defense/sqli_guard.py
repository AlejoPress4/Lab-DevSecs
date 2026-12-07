"""Filtro aplicativo y detector de anomalías de SQL Injection (Capa 2 de defensa).

Complementa a las consultas parametrizadas (Capa 1, defensa primaria OWASP)
aplicando:
  1. Normalización de entrada (URL-decoding + control de longitud y bytes nulos).
  2. Validación estricta por lista blanca (allow-listing) según el tipo de campo.
  3. Detección heurística de cadenas y caracteres anómalos típicos de SQLi.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote

FieldContext = Literal["username", "search_term"]

# Listas blancas estrictas por contexto de negocio
_ALLOWLIST_PATTERNS: dict[FieldContext, re.Pattern[str]] = {
    "username": re.compile(r"^[A-Za-z0-9_.-]{3,32}$"),
    # Permite letras (con tildes), números, espacios, guiones y apóstrofe simple interno (ej. O'Connor)
    "search_term": re.compile(r"^[A-Za-z0-9ÁÉÍÓÚáéíóúÑñ _.'-]{1,64}$"),
}

# Reglas de detección de patrones / caracteres anómalos de SQL Injection
_SQLI_ANOMALY_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("NULL_BYTE", re.compile(r"\x00|%00", re.IGNORECASE)),
    ("SQL_COMMENT", re.compile(r"(--|#|/\*|\*/)")),
    ("STACKED_QUERY", re.compile(r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC)\b", re.IGNORECASE)),
    ("UNION_INJECTION", re.compile(r"\bUNION\b\s+(ALL\s+)?\bSELECT\b", re.IGNORECASE)),
    ("BOOLEAN_TAUTOLOGY", re.compile(r"(['\"`]\s*|\b)(OR|AND)\s+(['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?|TRUE|1\b)", re.IGNORECASE)),
    ("DDL_DML_KEYWORD", re.compile(r"\b(DROP\s+TABLE|DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|INFORMATION_SCHEMA|SQLITE_MASTER)\b", re.IGNORECASE)),
    ("TIME_BASED_BLIND", re.compile(r"\b(SLEEP|WAITFOR\s+DELAY|BENCHMARK|PG_SLEEP)\b", re.IGNORECASE)),
    ("SUSPICIOUS_QUOTE_CHAIN", re.compile(r"(['\"`].*(--|;|\bOR\b|\bAND\b|\bUNION\b))|('{2,})", re.IGNORECASE)),
]


@dataclass(frozen=True)
class InspectionResult:
    """Resultado estructurado de la inspección de una entrada de usuario."""

    allowed: bool
    normalized_input: str
    risk_level: Literal["NONE", "MEDIUM", "HIGH"]
    matched_rules: tuple[str, ...]
    reason: str


class SQLiGuard:
    """Validador de entradas y detector de anomalías de SQL Injection."""

    def __init__(self, max_length: int = 128) -> None:
        self.max_length = max_length

    def inspect(self, raw_value: str, context: FieldContext) -> InspectionResult:
        if not isinstance(raw_value, str):
            return InspectionResult(
                allowed=False,
                normalized_input="",
                risk_level="HIGH",
                matched_rules=("INVALID_TYPE",),
                reason="La entrada debe ser una cadena de texto.",
            )

        # Normalización: decodificar intentos de evasión vía URL-encoding (%27, %20, etc.)
        normalized = unquote(raw_value).strip()

        if not normalized:
            return InspectionResult(
                allowed=False,
                normalized_input=normalized,
                risk_level="MEDIUM",
                matched_rules=("EMPTY_INPUT",),
                reason="La entrada no puede estar vacía.",
            )

        if len(normalized) > self.max_length:
            return InspectionResult(
                allowed=False,
                normalized_input=normalized[: self.max_length],
                risk_level="MEDIUM",
                matched_rules=("MAX_LENGTH_EXCEEDED",),
                reason=f"La entrada supera el límite máximo permitido ({self.max_length} caracteres).",
            )

        matched: list[str] = []
        for rule_name, pattern in _SQLI_ANOMALY_RULES:
            if pattern.search(raw_value) or pattern.search(normalized):
                matched.append(rule_name)

        if matched:
            return InspectionResult(
                allowed=False,
                normalized_input=normalized,
                risk_level="HIGH",
                matched_rules=tuple(matched),
                reason=f"Posible intento de SQL Injection detectado ({', '.join(matched)}).",
            )

        allowlist = _ALLOWLIST_PATTERNS[context]
        if not allowlist.match(normalized):
            return InspectionResult(
                allowed=False,
                normalized_input=normalized,
                risk_level="MEDIUM",
                matched_rules=("ALLOWLIST_VIOLATION",),
                reason=f"Caracteres o formato no permitidos para el campo '{context}'.",
            )

        return InspectionResult(
            allowed=True,
            normalized_input=normalized,
            risk_level="NONE",
            matched_rules=(),
            reason="Entrada válida.",
        )
