"""1.e Firma y verificación usando Criptografía de Curvas Elípticas (ECC).

Implementa ECDSA sobre la curva NIST P-256 (SECP256R1) con SHA-256 según
FIPS 186-5. Ofrece un nivel de seguridad equivalente (~128 bits) a RSA-3072
con claves y firmas significativamente más compactas y eficientes.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def _to_bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else data


def generate_ecc_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Genera un par de claves ECC sobre la curva estándar NIST P-256 (SECP256R1)."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key, private_key.public_key()


def export_ecc_public_pem(public_key: ec.EllipticCurvePublicKey) -> str:
    """Serializa la llave pública ECC en formato PEM estándar."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def sign_ecdsa(message: str | bytes, private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """Firma un mensaje usando ECDSA (SECP256R1 + SHA-256)."""
    return private_key.sign(
        _to_bytes(message),
        ec.ECDSA(hashes.SHA256()),
    )


def verify_ecdsa(
    message: str | bytes,
    signature: bytes,
    public_key: ec.EllipticCurvePublicKey,
) -> bool:
    """Verifica una firma ECDSA con la llave pública correspondiente."""
    try:
        public_key.verify(
            signature,
            _to_bytes(message),
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except InvalidSignature:
        return False
