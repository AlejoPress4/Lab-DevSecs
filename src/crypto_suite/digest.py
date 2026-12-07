"""1.a Resumen Digital (Message Digest) y Código de Autenticación (HMAC).

Reemplaza MD5/SHA-1 (deprecados por NIST SP 800-131A Rev. 2 y vulnerables a
colisiones) por SHA-256, SHA3-256 y HMAC-SHA256 con comparación en tiempo
constante para mitigar ataques de temporización (timing attacks).
"""

from __future__ import annotations

import hmac
from typing import Literal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as crypto_hmac

DigestAlgorithm = Literal["sha256", "sha3_256"]

_ALGORITHMS: dict[DigestAlgorithm, type[hashes.HashAlgorithm]] = {
    "sha256": hashes.SHA256,
    "sha3_256": hashes.SHA3_256,
}


def _to_bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else data


def compute_digest(message: str | bytes, algorithm: DigestAlgorithm = "sha256") -> str:
    """Calcula el resumen digital (hash) en formato hexadecimal."""
    if algorithm not in _ALGORITHMS:
        supported = ", ".join(_ALGORITHMS.keys())
        raise ValueError(f"Algoritmo no soportado: {algorithm}. Use: {supported}")

    digest = hashes.Hash(_ALGORITHMS[algorithm]())
    digest.update(_to_bytes(message))
    return digest.finalize().hex()


def verify_digest(
    message: str | bytes,
    expected_hex: str,
    algorithm: DigestAlgorithm = "sha256",
) -> bool:
    """Verifica integridad comparando el digest en tiempo constante."""
    actual_hex = compute_digest(message, algorithm=algorithm)
    return hmac.compare_digest(actual_hex, expected_hex.lower())


def compute_hmac_sha256(message: str | bytes, key: bytes) -> str:
    """Genera un HMAC-SHA256 para integridad autenticada con clave compartida."""
    if len(key) < 16:
        raise ValueError("La clave HMAC debe tener al menos 16 bytes (128 bits).")

    mac = crypto_hmac.HMAC(key, hashes.SHA256())
    mac.update(_to_bytes(message))
    return mac.finalize().hex()


def verify_hmac_sha256(message: str | bytes, key: bytes, expected_hex: str) -> bool:
    """Verifica un HMAC-SHA256 en tiempo constante."""
    actual_hex = compute_hmac_sha256(message, key)
    return hmac.compare_digest(actual_hex, expected_hex.lower())
