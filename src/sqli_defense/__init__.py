"""Módulo de evidencia de SQL Injection y contramedida en defensa en profundidad."""

from .audit_logger import SecurityAuditLogger
from .database import create_lab_database, hash_password, verify_password
from .secure_repo import SecureRepository, SecureResponse
from .sqli_guard import InspectionResult, SQLiGuard
from .vulnerable_repo import VulnerableRepository, VulnerableResponse

__all__ = [
    "InspectionResult",
    "SQLiGuard",
    "SecureRepository",
    "SecureResponse",
    "SecurityAuditLogger",
    "VulnerableRepository",
    "VulnerableResponse",
    "create_lab_database",
    "hash_password",
    "verify_password",
]
