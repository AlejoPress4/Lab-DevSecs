"""1.c Cifrado y descifrado con Clave Privada (Criptografía Simétrica).

Reemplaza DES/ECB/PKCS5Padding (clave de 56 bits rompible por fuerza bruta y
modo ECB sin autenticación) por AES-256-GCM (AEAD, NIST SP 800-38D), que
garantiza confidencialidad, integridad y autenticidad simultáneamente.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE_BYTES = 32  # 256 bits
GCM_NONCE_SIZE_BYTES = 12  # 96 bits (recomendación NIST SP 800-38D)


@dataclass(frozen=True)
class EncryptedPayload:
    """Contenedor serializable para texto cifrado autenticado con AES-256-GCM."""

    nonce: bytes
    ciphertext_with_tag: bytes

    def to_b64_dict(self) -> dict[str, str]:
        return {
            "algorithm": "AES-256-GCM",
            "nonce_b64": base64.b64encode(self.nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(self.ciphertext_with_tag).decode("ascii"),
        }


def generate_aes_key() -> bytes:
    """Genera una clave simétrica de 256 bits usando el CSPRNG del sistema."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_aes_gcm(
    plaintext: str | bytes,
    key: bytes,
    associated_data: bytes | None = None,
) -> EncryptedPayload:
    """Cifra un mensaje con AES-256-GCM y un nonce único de 96 bits."""
    if len(key) != AES_KEY_SIZE_BYTES:
        raise ValueError("La clave AES-256 debe tener exactamente 32 bytes (256 bits).")

    data = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    nonce = os.urandom(GCM_NONCE_SIZE_BYTES)
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, data, associated_data)
    return EncryptedPayload(nonce=nonce, ciphertext_with_tag=ciphertext_with_tag)


def decrypt_aes_gcm(
    payload: EncryptedPayload,
    key: bytes,
    associated_data: bytes | None = None,
) -> str:
    """Descifra y valida la etiqueta de autenticación GCM.

    Lanza `cryptography.exceptions.InvalidTag` si el ciphertext, el nonce,
    la clave o el AAD fueron alterados.
    """
    if len(key) != AES_KEY_SIZE_BYTES:
        raise ValueError("La clave AES-256 debe tener exactamente 32 bytes (256 bits).")

    aesgcm = AESGCM(key)
    plaintext_bytes = aesgcm.decrypt(
        payload.nonce,
        payload.ciphertext_with_tag,
        associated_data,
    )
    return plaintext_bytes.decode("utf-8")
